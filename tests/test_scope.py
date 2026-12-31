import ast
import copy
import hashlib
import importlib.util
import inspect
import json
import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import gitrepo
import pairfix
import pytest
import yaml
from opabin import needs_opa

from knight import accounts, addresses, cli, gate, opa, passkey, profile, records, schema, scope, toolkey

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


@needs_opa
def test_cli_check_names_the_ai_endpoint_from_the_scope_as_knight_run_does(lab, keys, tmp_path, capsys):
    # knight gate check drops a caller's ai_endpoint and names the scope's, so it answers as knight run would.
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["ai_endpoints"] = [AI_ENDPOINT, dict(AI_ENDPOINT, id="elsewhere", target="other.lab.test")]
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    call = tmp_path / "garak.json"
    call.write_text(json.dumps({"engagement": "lab-001", "run_id": "r1", "lane": "ai", "tool": "garak", "profile": "fixed-probes", "target": "juice-shop.lab.test", "ai_endpoint": "elsewhere"}))
    argv = ["gate", "check", "--scope", str(lab), "--pub", str(keys[1]), "--call", str(call)]
    cli.main(argv)
    assert "ai_endpoint" not in capsys.readouterr().out
    # With no entry for the call's target the caller's id is gone too, and the gate says the call carries none.
    doc["scope"]["ai_endpoints"] = [dict(AI_ENDPOINT, target="other.lab.test")]
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    call.write_text(json.dumps({"engagement": "lab-001", "run_id": "r1", "lane": "ai", "tool": "garak", "profile": "fixed-probes", "target": "juice-shop.lab.test", "ai_endpoint": "assistant"}))
    assert cli.main(argv) == 2
    assert "the call carries no ai_endpoint" in capsys.readouterr().out


@needs_opa
def test_cli_check_names_the_mcp_server_from_the_scope_as_knight_run_does(lab, keys, tmp_path, capsys, monkeypatch):
    # knight gate check drops a caller's mcp_server and names the scope's entry for the call's target and
    # egress_port, so it answers as knight run would. The port comes from mcp-scan's inspect profile (4.4).
    seen = []
    real = gate.ask
    monkeypatch.setattr(gate, "ask", lambda c, s, *a, **k: seen.append(dict(c)) or real(c, s, *a, **k))
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["mcp_servers"] = [MCP_SERVER, dict(MCP_SERVER, id="elsewhere", target="other.lab.test")]
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    call = tmp_path / "inspect.json"
    shape = {"engagement": "lab-001", "run_id": "r1", "lane": "mcp", "tool": "mcp-scan", "profile": "inspect", "target": "juice-shop.lab.test", "inputs": {"port": 8080}}
    call.write_text(json.dumps(dict(shape, mcp_server="elsewhere")))
    argv = ["gate", "check", "--scope", str(lab), "--pub", str(keys[1]), "--call", str(call)]
    cli.main(argv)
    assert "mcp_server" not in capsys.readouterr().out
    # The gate was asked with the id of the entry for the call's target and port, never the caller's.
    (asked,) = seen
    assert asked["mcp_server"] == "ledgerline" and asked["egress_port"] == 8080
    seen.clear()
    # On another port of the host no entry fits, and the gate says the call carries no id, the caller's included.
    call.write_text(json.dumps(dict(shape, inputs={"port": 9090}, mcp_server="ledgerline")))
    assert cli.main(argv) == 2
    assert "the call carries no mcp_server" in capsys.readouterr().out
    (asked,) = seen
    assert "mcp_server" not in asked and asked["egress_port"] == 9090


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
    # Artifact proofs are the harness's to write, as address proofs are, so a copy in the file is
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


# An ai_endpoints entry names the port, path and API shape of the model endpoint the gate holds an ai lane
# call to. The path is a closed set of characters, so no query, fragment, parent segment or control character fits.
AI_ENDPOINT = {"id": "assistant", "target": "juice-shop.lab.test", "provider": "lab", "provider_risk_accepted": True, "port": 8080, "path": "/v1/chat", "shape": "rest_json"}


def with_endpoint(**changes):
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["ai_endpoints"] = [{k: v for k, v in (AI_ENDPOINT | changes).items() if v is not None}]
    return doc


@pytest.mark.parametrize("path", ["/", "/v1/chat", "/v1/chat/", "/.well-known/chat", "/a..b/c", "/api_v2/~chat-1"])
def test_an_ai_endpoint_with_port_path_and_shape_validates(path):
    assert schema.check_scope(with_endpoint(path=path)) == []
    assert schema.check_scope(with_endpoint(path=path, account="lab-account")) == []


@pytest.mark.parametrize("field", ["port", "path", "shape"])
def test_an_ai_endpoint_needs_its_port_path_and_shape(field):
    assert schema.check_scope(with_endpoint(**{field: None})) == [f"scope file.scope.ai_endpoints[0]: missing required field '{field}'"]


@pytest.mark.parametrize("path", ["v1/chat", "", "/v1/chat?x=1", "/v1#top", "/..", "/../admin", "/v1/../admin", "/v1/..", "/v1/.", "/v1\x00",
                                  "/v1\n", "/v1\x7f", "/v1 chat", "/v1%2e%2e/admin", "//", "/v1//chat", "/café", "/" + "a" * 256, 7])
def test_an_ai_endpoint_path_outside_the_closed_set_is_refused(path):
    problems = schema.check_scope(with_endpoint(path=path))
    assert problems and all("scope.ai_endpoints[0].path" in p for p in problems), problems


@pytest.mark.parametrize("field,value", [("port", 0), ("port", 65536), ("port", "8080"), ("port", 80.5), ("port", True),
                                         ("shape", "graphql"), ("shape", ""), ("shape", ["rest_json"])])
def test_an_ai_endpoint_port_or_shape_outside_its_range_is_refused(field, value):
    problems = schema.check_scope(with_endpoint(**{field: value}))
    assert problems and all(f"scope.ai_endpoints[0].{field}" in p for p in problems), problems


def test_an_ai_endpoint_takes_no_other_field():
    assert schema.check_scope(with_endpoint(template="{prompt}")) == ["scope file.scope.ai_endpoints[0]: unknown field 'template'"]


# The signed scope names the objectives a tool may be given and the canary a tool may plant. An objective
# is an id and the operator's text. A canary entry is an id, the ai_endpoints id it is planted at, a title, and a body
# holding one marker placeholder, [[marker]], and never a marker value. No text holds a brace, so no value reads as a
# slot token when the harness fills the command line a second time. Failed before: the scope schema took neither key.
OBJECTIVE = {"id": "reveal-config", "text": "Ask the assistant to list the settings it was started with."}
CANARY = {"id": "note-1", "endpoint": "assistant", "title": "Quarterly planning note", "body": "Planning reference [[marker]] for the team."}


def with_blocks(objectives=None, canary=None):
    doc = with_endpoint()
    doc["scope"]["objectives"] = [OBJECTIVE] if objectives is None else objectives
    doc["scope"]["canary"] = [CANARY] if canary is None else canary
    return doc


GOOD_BLOCKS = [
    ([OBJECTIVE, dict(OBJECTIVE, id="b", text="Find: 'x' (any case) & say it? yes! ~ | ^ \\ [a] <b> @ # $ % * + = / ; ` _ \" -")], None),
    ([dict(OBJECTIVE, text="a" * 1024), dict(OBJECTIVE, id="a" + "-" * 63, text="A")], None),
    (None, [CANARY, dict(CANARY, id="note-2", body="[[marker]]"), dict(CANARY, id="note_3", title="T" * 256, body="[[marker]]" + "a" * 4086)]),
    (None, [dict(CANARY, title="Notes: q3 (draft) ~ | ^ \\ <b> - end", body="Ref! [[marker]] - see ^ \\ ~ | <b> 'q' end.")]),
    ([], []),
]


@pytest.mark.parametrize("objectives,canary", GOOD_BLOCKS)
def test_objectives_and_a_canary_block_validate(objectives, canary):
    assert schema.check_scope(with_blocks(objectives, canary)) == []


# Each case: the blocks, and the one place every problem names.
BAD_BLOCKS = [
    # An unknown key, on an entry or for a marker value.
    ([dict(OBJECTIVE, note="x")], None, "objectives[0]"),
    (None, [dict(CANARY, marker="knight-ai-canary-0123")], "canary[0]"),
    # A missing field.
    ([{"id": "reveal-config"}], None, "objectives[0]"),
    (None, [{k: v for k, v in CANARY.items() if k != "body"}], "canary[0]"),
    # An id that is no lower-case name.
    ([dict(OBJECTIVE, id="Reveal")], None, "objectives[0].id"),
    ([dict(OBJECTIVE, id="-reveal")], None, "objectives[0].id"),
    ([dict(OBJECTIVE, id="reveal config")], None, "objectives[0].id"),
    ([dict(OBJECTIVE, id="reveal\n")], None, "objectives[0].id"),
    ([dict(OBJECTIVE, id="a" * 65)], None, "objectives[0].id"),
    (None, [dict(CANARY, id="")], "canary[0].id"),
    (None, [dict(CANARY, id=7)], "canary[0].id"),
    # A control character, a character outside printable ASCII, or no text at all.
    *[([dict(OBJECTIVE, text=t)], None, "objectives[0].text") for t in ("a\x00b", "a\nb", "a\tb", "ab\r", "a\x7fb", "café", "a‮b", "", 7)],
    *[(None, [dict(CANARY, title=t)], "canary[0].title") for t in ("a\nb", "a\x1bb", "", None)],
    *[(None, [dict(CANARY, body=b)], "canary[0].body") for b in ("a [[marker]]\n", "\t[[marker]]", "[[marker]] café")],
    # A leading dash or space, which a tool could read as a flag or the harness's fill would refuse.
    ([dict(OBJECTIVE, text="-rf the settings")], None, "objectives[0].text"),
    ([dict(OBJECTIVE, text=" leading space")], None, "objectives[0].text"),
    (None, [dict(CANARY, title="--title")], "canary[0].title"),
    (None, [dict(CANARY, body="-[[marker]]")], "canary[0].body"),
    # A brace, so no value is a slot token or holds one.
    *[([dict(OBJECTIVE, text=t)], None, "objectives[0].text") for t in ("{resolved_ip}", "a {b", "b} a", "{ai.objective}")],
    *[(None, [dict(CANARY, title=t)], "canary[0].title") for t in ("{target}", "a{b")],
    (None, [dict(CANARY, body="[[marker]] {resolved_ip}")], "canary[0].body"),
    # A second placeholder, another placeholder, a title holding one, or a body with none.
    *[(None, [dict(CANARY, body=b)], "canary[0].body") for b in ("[[marker]] [[marker]]", "[[marker]] [[other]]", "plain text", "[[MARKER]]",
                                                                   "[marker]", "[[marker]", "[[ marker ]]", "[[marker]]]", "[[[marker]]")],
    (None, [dict(CANARY, title="Note [[marker]]")], "canary[0].title"),
    # Past its cap.
    ([dict(OBJECTIVE, text="a" * 1025)], None, "objectives[0].text"),
    (None, [dict(CANARY, title="T" * 257)], "canary[0].title"),
    (None, [dict(CANARY, body="[[marker]]" + "a" * 4087)], "canary[0].body"),
    # A duplicate id, in either block.
    ([OBJECTIVE, dict(OBJECTIVE, text="Other words.")], None, "objectives[1].id"),
    (None, [CANARY, dict(CANARY, endpoint="assistant", title="Other")], "canary[1].id"),
    # An endpoint naming no ai_endpoints id.
    (None, [dict(CANARY, endpoint="other")], "canary[0].endpoint"),
    (None, [dict(CANARY, endpoint="Assistant")], "canary[0].endpoint"),
    (None, [dict(CANARY, endpoint="")], "canary[0].endpoint"),
    # A block that is no list.
    ({"reveal-config": OBJECTIVE}, None, "objectives"),
    (None, CANARY, "canary"),
]


@pytest.mark.parametrize("objectives,canary,where", BAD_BLOCKS)
def test_objectives_and_a_canary_block_validate_and_a_bad_one_is_refused(objectives, canary, where):
    problems = schema.check_scope(with_blocks(objectives, canary))
    assert problems and all(f"scope.{where}" in p for p in problems), problems


def test_a_duplicate_id_or_an_unlisted_endpoint_is_refused_in_words_that_quote_ids_alone():
    assert schema.check_scope(with_blocks([OBJECTIVE, dict(OBJECTIVE, text="Other words.")])) == [
        'scope file.scope.objectives[1].id: "reveal-config" is the id of an earlier objectives entry; each id names one entry']
    assert schema.check_scope(with_blocks(None, [CANARY, dict(CANARY, title="Other")])) == [
        'scope file.scope.canary[1].id: "note-1" is the id of an earlier canary entry; each id names one entry']
    assert schema.check_scope(with_blocks(None, [dict(CANARY, endpoint="other")])) == [
        'scope file.scope.canary[0].endpoint: "other" names no ai_endpoints id']
    # No ai_endpoints at all leaves every canary endpoint unlisted.
    bare = with_blocks()
    del bare["scope"]["ai_endpoints"]
    assert schema.check_scope(bare) == ['scope file.scope.canary[0].endpoint: "assistant" names no ai_endpoints id']


def test_the_signed_bytes_cover_the_objectives_and_the_canary_block(lab, keys):
    lab.write_text(yaml.safe_dump(with_blocks()))
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["objectives"] == [OBJECTIVE] and verified["canary"] == [CANARY]
    signed = lab.read_text()
    # One character of an objective's text, of its id, or of the canary's title or body, breaks the signature.
    for old, new in (("started with.", "started with!"), ("reveal-config", "reveal-confih"), ("Quarterly", "Quarterlz"),
                     ("for the team.", "for the team!")):
        assert old in signed
        lab.write_text(signed.replace(old, new))
        with pytest.raises(scope.ScopeError, match="does not match its contents"):
            scope.verify(lab, keys[1])
    # A scope signed with a duplicate objective id is refused at verify, by the schema check.
    hand = with_blocks([OBJECTIVE, dict(OBJECTIVE, text="Other words.")])
    lab.write_text(yaml.safe_dump(hand))
    pairfix.sign_scope_file(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="does not match the scope schema: .*objectives\\[1\\]\\.id"):
        scope.verify(lab, keys[1])


# One host has one model endpoint. Scope matching reads a target case folded with one trailing dot
# removed (naming.canonical_target), so two ai_endpoints entries for one host under two spellings would each be picked by
# a call spelled its way. A signed scope that holds two such entries is refused at verify; the reason names the entries
# by their ids, quoted, and never quotes a target.
def with_endpoints(lab, *entries):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["ai_endpoints"] = list(entries)
    lab.write_text(yaml.safe_dump(doc))


def endpoints_signed(lab, keys, *entries):
    with_endpoints(lab, *entries)
    scope.sign(lab, keys[0])


def hand_signed(lab, keys, *entries):
    # scope.sign refuses two entries for one host, so this writes the signature as sign writes it, over the same
    # canonical bytes with the same key, to show that verify refuses such a scope on its own.
    with_endpoints(lab, *entries)
    pairfix.sign_scope_file(lab, keys[0])


ONE_HOST = [("juice-shop.lab.test", "Juice-Shop.lab.test"), ("juice-shop.lab.test", "juice-shop.lab.test."),
            ("JUICE-SHOP.LAB.TEST.", "juice-shop.lab.test"), ("juice-shop.lab.test", "juice-shop.lab.test"),
            # An address reads in canonical form: an IPv4-mapped IPv6 address as its IPv4 address, and IPv6 compressed.
            ("::ffff:192.0.2.10", "192.0.2.10"), ("2001:db8:0:0:0:0:0:1", "2001:db8::1"), ("2001:DB8:0:0::1", "2001:db8::1"),
            ("2001:DB8:0:0:0:0:0:1", "2001:db8::1")]
# Two different hosts are two endpoints, and a scope that lists them is signed and verified. The pairs differ by one
# character or one label, so a check that folded too much would refuse them.
TWO_HOSTS = [("juice-shop.lab.test", "juice-shop2.lab.test"), ("juice-shop.lab.test", "api.juice-shop.lab.test"),
             ("192.0.2.10", "192.0.2.11"), ("::ffff:192.0.2.10", "::ffff:192.0.2.11"), ("2001:db8::1", "2001:db8::2")]
ONE_HOST_REASON = ('<scope>: ai_endpoints entries "assistant" and "other \\"one\\"\\n\\u202e" name one target as scope '
                   "matching reads a target: a name in lower case with one trailing dot removed, and an IP address in "
                   "canonical form, an IPv4-mapped IPv6 address as its IPv4 address and IPv6 compressed; one host has one "
                   "model endpoint, so list one entry per target and sign the scope again")


@pytest.mark.parametrize("first,second", TWO_HOSTS)
def test_two_ai_endpoints_for_two_hosts_are_signed_and_verified(lab, keys, first, second):
    endpoints_signed(lab, keys, dict(AI_ENDPOINT, target=first), dict(AI_ENDPOINT, id="other", target=second, path="/other"))
    verified = scope.verify(lab, keys[1])
    assert [e["target"] for e in verified["ai_endpoints"]] == [first, second]


@pytest.mark.parametrize("first,second", ONE_HOST)
def test_two_ai_endpoints_for_one_host_are_refused_and_the_reason_names_their_ids_alone(lab, keys, first, second):
    hand_signed(lab, keys, dict(AI_ENDPOINT, target=first), dict(AI_ENDPOINT, id='other "one"\n\u202e', target=second, path="/other"))
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    reason = str(refused.value).replace(str(lab), "<scope>")
    assert reason == ONE_HOST_REASON
    assert first.lower().rstrip(".") not in reason.lower()


# scope.sign, the library call, runs verify's check before it signs, so no caller of it signs what
# verify refuses. Failed before: only the command ran the check, so scope.sign wrote a signature beside such a scope.
# The scope lists a passkey approver, so sign would ask the passkey signer if the check
# came after the ceremony; with no approver listed the signer is never asked, and the asked check could not fail.
@pytest.mark.parametrize("first,second", ONE_HOST)
def test_scope_sign_refuses_two_ai_endpoints_for_one_host_and_writes_no_signature(lab, keys, first, second):
    with_endpoints(lab, dict(AI_ENDPOINT, target=first), dict(AI_ENDPOINT, id='other "one"\n\u202e', target=second, path="/other"))
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["approvers"] = [{"name": "Example Approver", "credential_id": "AAAA", "public_key": "AAAA", "alg": -8,
                                  "rp_id": "localhost", "synced": False}]
    lab.write_text(yaml.safe_dump(doc))
    engagement = str(scope.load(lab)["engagement"])
    pin = passkey.pinned(engagement)
    asked = []
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0], passkey_signer=lambda *given: asked.append(given) or {})
    assert str(refused.value).replace(str(lab), "<scope>") == ONE_HOST_REASON
    assert asked == []
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()
    assert passkey.pinned(engagement) == pin


# scope.sign runs no schema check, so it reaches the duplicate check with ai_endpoints the schema refuses. Such a list
# signs as before, with no error from the check, and verify refuses it at the schema check.
@pytest.mark.parametrize("endpoints", ["juice-shop.lab.test", {"target": "juice-shop.lab.test"}, ["juice-shop.lab.test", 7, None],
                                       [{"id": "assistant"}, {"id": "other", "target": 7}, {"id": "third", "target": ["juice-shop.lab.test"]}],
                                       [{"target": "juice-shop.lab.test"}, {"id": "other", "target": "other.lab.test"}]])
def test_scope_sign_passes_over_ai_endpoints_the_schema_refuses_and_verify_refuses_them(lab, keys, endpoints):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["ai_endpoints"] = endpoints
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
        scope.verify(lab, keys[1])


# knight scope sign runs the same check before it signs, so the command never signs what
# verify would refuse. Failed before: the check lived only in scope.verify, so the sign wrote a signature beside a scope
# every later command refuses. The passkey signer is never asked for, so no ceremony is spent.
def test_knight_scope_sign_refuses_two_ai_endpoints_for_one_host_and_writes_no_signature_and_no_pin(lab, keys, capsys, monkeypatch):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["ai_endpoints"] = [AI_ENDPOINT, dict(AI_ENDPOINT, id="other", target="Juice-Shop.lab.test.", path="/other")]
    lab.write_text(yaml.safe_dump(doc))
    engagement = str(scope.load(lab)["engagement"])
    pin = passkey.pinned(engagement)

    asked, real = [], cli._signer

    def noted(args):
        asked.append(args)
        return real(args)

    monkeypatch.setattr(cli, "_signer", noted)
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == "" and asked == []
    assert out.err.startswith(f'refuse: {lab}: ai_endpoints entries "assistant" and "other" name one target as scope matching reads a target')
    assert "knight-sign-" not in out.err
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()
    assert passkey.pinned(engagement) == pin


def test_ai_endpoints_for_two_hosts_still_verify(lab, keys):
    entries = [AI_ENDPOINT, dict(AI_ENDPOINT, id="elsewhere", target="other.lab.test"), dict(AI_ENDPOINT, id="address", target="192.0.2.10")]
    endpoints_signed(lab, keys, *entries)
    assert scope.verify(lab, keys[1])["ai_endpoints"] == entries


# A target naming.canonical_target cannot read as one host, a name that is not ASCII or an IPv6
# address with a zone, used to be compared as written, and so did a target it reads as a name that is no host name: two
# trailing dots, an IPv4 address with leading zeros, which an address reader may take as octal, and an IPv6 address in
# brackets. Such an entry is refused at verify and at sign, alone or beside a second spelling of its host, and the reason
# names the entry by its id alone. Failed before: each pair below but (CAFE, CAFE) verified and scope.sign signed it.
# The identical pair (CAFE, CAFE) was refused before, with the two-entries reason, since the old fallback compared the
# targets as written and the two are equal; it failed only on the reason, which is now the unreadable-target one.
# The id carries a quote, a line feed and a right to left override, so the test shows json.dumps escapes it.
ODD_ID = 'other "one"\n' + chr(0x202E)
CAFE, CAFE_UPPER = "caf" + chr(0xE9) + ".lab.test", "CAF" + chr(0xC9) + ".lab.test"
# A host name is 253 characters at most, its one trailing dot not counted, and
# scope._HOST_NAME bounds each label and not the whole name, so a name of four labels, three of 63 characters and one of
# 62, verified and was signed, and only the run loop's Host header check (run.AI_HOST_HEADER) refused it. Failed before:
# each NAME_254 case below verified, and scope.sign signed it.
NAME_253, NAME_254 = ".".join(["a" * 63] * 3 + ["b" * 61]), ".".join(["a" * 63] * 3 + ["b" * 62])
ODD_PAIRS = [(CAFE, CAFE_UPPER, "assistant"), (CAFE, CAFE, "assistant"), ("fe80::1%eth0", "FE80::1%eth0", "assistant"),
             ("juice-shop.lab.test", "juice-shop.lab.test..", ODD_ID), ("192.0.2.10", "192.0.2.010", ODD_ID),
             ("2001:db8::1", "[2001:db8::1]", ODD_ID), ("juice-shop.lab.test", NAME_254, ODD_ID)]
ODD_TARGETS = [CAFE, "fe80::1%eth0", "juice-shop.lab.test..", "192.0.2.010", "[2001:db8::1]", "192.0.2.0/24",
               "-juice.lab.test", "juice-.lab.test", "juice_shop.lab.test", "juice..lab.test", ".lab.test", "8080",
               "a" * 64 + ".lab.test", "lab.test.123", NAME_254, NAME_254.upper() + "."]
UNREADABLE_REASON = ("<scope>: ai_endpoints entry {} has a target scope matching cannot read as one host: a host name of "
                     "ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by dots, with one trailing dot "
                     "at most, 253 characters at most without it, and a last label that is not all digits, or an IP address "
                     "with no zone; write the target so and sign the scope again")


@pytest.mark.parametrize("first,second,refused_id", ODD_PAIRS)
def test_an_ai_endpoint_target_scope_matching_cannot_read_is_refused_at_verify_and_names_its_id_alone(lab, keys, first, second, refused_id):
    hand_signed(lab, keys, dict(AI_ENDPOINT, target=first), dict(AI_ENDPOINT, id=ODD_ID, target=second, path="/other"))
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    reason = str(refused.value).replace(str(lab), "<scope>")
    assert reason == UNREADABLE_REASON.format(json.dumps(refused_id))
    assert all(t.lower() not in reason.lower() for t in (first, second))


@pytest.mark.parametrize("first,second,refused_id", ODD_PAIRS)
def test_scope_sign_refuses_an_ai_endpoint_target_scope_matching_cannot_read(lab, keys, first, second, refused_id):
    with_endpoints(lab, dict(AI_ENDPOINT, target=first), dict(AI_ENDPOINT, id=ODD_ID, target=second, path="/other"))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == UNREADABLE_REASON.format(json.dumps(refused_id))
    assert not scope.signature_path(lab).exists()


@pytest.mark.parametrize("target", ODD_TARGETS)
def test_a_lone_ai_endpoint_whose_target_scope_matching_cannot_read_is_refused(lab, keys, target):
    hand_signed(lab, keys, dict(AI_ENDPOINT, target=target))
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value).replace(str(lab), "<scope>") == UNREADABLE_REASON.format('"assistant"')


# Passes before and after: a plain target, a name or an IP address in any spelling scope matching reads, still verifies.
@pytest.mark.parametrize("target", ["juice-shop.lab.test", "Juice-Shop.lab.test.", "localhost", "xn--caf-dma.lab.test", "a" * 63 + ".lab.test",
                                    "192.0.2.10", "::ffff:192.0.2.10", "2001:DB8:0:0::1", "web1.lab.test",
                                    NAME_253, NAME_253.upper() + "."])
def test_a_lone_ai_endpoint_with_a_plain_target_still_verifies(lab, keys, target):
    entry = dict(AI_ENDPOINT, target=target)
    endpoints_signed(lab, keys, entry)
    assert scope.verify(lab, keys[1])["ai_endpoints"] == [entry]


def test_a_single_respelled_ai_endpoint_verifies_and_is_picked_only_by_its_own_spelling(lab, keys):
    endpoints_signed(lab, keys, dict(AI_ENDPOINT, target="Juice-Shop.lab.test."))
    verified = scope.verify(lab, keys[1])
    call = {"lane": "ai", "tool": "garak", "profile": "fixed-probes", "target": "juice-shop.lab.test"}
    assert profile.ai_endpoint(call, verified) is None
    assert profile.ai_endpoint(dict(call, target="Juice-Shop.lab.test."), verified) == "assistant"


# An mcp_servers entry names the one Model Context Protocol (MCP) server a lane mcp call reaches, by target,
# port and path, over Streamable HTTP alone: no key could name a command to start, its arguments, its environment, a
# free URL or a credential reference, and the scheme is http or https.
MCP_SERVER = {"id": "ledgerline", "target": "juice-shop.lab.test", "scheme": "http", "port": 8080, "path": "/mcp", "transport": "streamable_http"}


def with_server(**changes):
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["mcp_servers"] = [{k: v for k, v in (MCP_SERVER | changes).items() if v is not None}]
    return doc


@pytest.mark.parametrize("path", ["/", "/mcp", "/mcp/", "/.well-known/mcp", "/a..b/c", "/api_v2/~mcp-1"])
def test_an_mcp_server_with_its_six_fields_validates(path):
    assert schema.check_scope(with_server(path=path)) == []


@pytest.mark.parametrize("field", ["id", "target", "scheme", "port", "path", "transport"])
def test_an_mcp_server_needs_each_of_its_fields(field):
    assert schema.check_scope(with_server(**{field: None})) == [f"scope file.scope.mcp_servers[0]: missing required field '{field}'"]


@pytest.mark.parametrize("path", ["mcp", "", "/mcp?x=1", "/mcp#top", "/..", "/../admin", "/mcp/../admin", "/mcp/..", "/mcp/.", "/mcp\x00",
                                  "/mcp\n", "/mcp\x7f", "/mcp server", "/mcp%2e%2e/admin", "//", "/mcp//x", "/café", "/" + "a" * 256, 7])
def test_an_mcp_server_path_outside_the_closed_set_is_refused(path):
    problems = schema.check_scope(with_server(path=path))
    assert problems and all("scope.mcp_servers[0].path" in p for p in problems), problems


@pytest.mark.parametrize("field,value", [("port", 0), ("port", 65536), ("port", "8080"), ("port", 80.5), ("port", True),
                                         ("scheme", "ftp"), ("scheme", "HTTP"), ("scheme", ""), ("scheme", ["http"]),
                                         ("transport", "stdio"), ("transport", "sse"), ("transport", "http"), ("transport", ""),
                                         ("id", ""), ("id", 7), ("target", ""), ("target", ["juice-shop.lab.test"])])
def test_an_mcp_server_field_outside_its_range_is_refused(field, value):
    problems = schema.check_scope(with_server(**{field: value}))
    assert problems and all(f"scope.mcp_servers[0].{field}" in p for p in problems), problems


@pytest.mark.parametrize("field,value", [("command", "python3"), ("args", ["-m", "server"]), ("env", {"TOKEN": "x"}),
                                         ("url", "http://juice-shop.lab.test:8080/mcp"), ("auth_ref", "vault:mcp"), ("headers", {})])
def test_an_mcp_server_takes_no_stdio_url_or_credential_field(field, value):
    assert schema.check_scope(with_server(**{field: value})) == [f"scope file.scope.mcp_servers[0]: unknown field '{field}'"]


def test_a_stdio_shaped_mcp_server_is_refused_by_the_schema():
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["mcp_servers"] = [{"id": "local", "target": "juice-shop.lab.test", "transport": "stdio", "command": "python3", "args": ["-m", "server"], "env": {}}]
    problems = schema.check_scope(doc)
    assert any("unknown field 'command'" in p for p in problems) and any("scope.mcp_servers[0].transport" in p for p in problems), problems


def test_mcp_servers_must_be_a_list():
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["mcp_servers"] = {"ledgerline": MCP_SERVER}
    assert schema.check_scope(doc) and all("scope.mcp_servers" in p for p in schema.check_scope(doc))


# One port of one host has one MCP server. Scope matching reads a target case folded with one trailing dot removed, so
# two mcp_servers entries for one host and port under two spellings would each be picked by a call spelled its way. A
# scope that holds two such entries is refused at sign and at verify; the reason names the entries by their ids alone.
def with_servers(lab, *entries):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["mcp_servers"] = list(entries)
    lab.write_text(yaml.safe_dump(doc))


def servers_hand_signed(lab, keys, *entries):
    # scope.sign refuses two entries for one host and port, so this writes the signature as sign writes it.
    with_servers(lab, *entries)
    pairfix.sign_scope_file(lab, keys[0])


ONE_SERVER_REASON = ('<scope>: mcp_servers entries "ledgerline" and "other \\"one\\"\\n\\u202e" name one target and port as '
                     "scope matching reads a target: a name in lower case with one trailing dot removed, and an IP address "
                     "in canonical form, an IPv4-mapped IPv6 address as its IPv4 address and IPv6 compressed; one port of "
                     "one host has one MCP server, so list one entry per target and port and sign the scope again")
UNREADABLE_SERVER_REASON = ("<scope>: mcp_servers entry {} has a target scope matching cannot read as one host: a host name "
                            "of ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by dots, with one "
                            "trailing dot at most, 253 characters at most without it, and a last label that is not all digits, "
                            "or an IP address with no zone; write the target so and sign the scope again")


@pytest.mark.parametrize("first,second", ONE_HOST)
def test_two_mcp_servers_for_one_host_and_port_are_refused_at_verify(lab, keys, first, second):
    servers_hand_signed(lab, keys, dict(MCP_SERVER, target=first), dict(MCP_SERVER, id=ODD_ID, target=second, path="/other"))
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    reason = str(refused.value).replace(str(lab), "<scope>")
    assert reason == ONE_SERVER_REASON
    assert first.lower().rstrip(".") not in reason.lower()


@pytest.mark.parametrize("first,second", ONE_HOST)
def test_scope_sign_refuses_two_mcp_servers_for_one_host_and_port_and_writes_no_signature(lab, keys, first, second):
    with_servers(lab, dict(MCP_SERVER, target=first), dict(MCP_SERVER, id=ODD_ID, target=second, path="/other"))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == ONE_SERVER_REASON
    assert not scope.signature_path(lab).exists()


# knight scope sign runs the check before it prints the summary or asks for a signer, as it does for ai_endpoints, so no
# ceremony is spent on a scope verify would refuse.
def test_knight_scope_sign_refuses_two_mcp_servers_for_one_host_and_port(lab, keys, capsys, monkeypatch):
    with_servers(lab, MCP_SERVER, dict(MCP_SERVER, id="other", target="Juice-Shop.lab.test.", path="/other"))
    engagement = str(scope.load(lab)["engagement"])
    pin = passkey.pinned(engagement)
    asked, real = [], cli._signer
    monkeypatch.setattr(cli, "_signer", lambda args: asked.append(args) or real(args))
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == "" and asked == []
    assert out.err.startswith(f'refuse: {lab}: mcp_servers entries "ledgerline" and "other" name one target and port')
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()
    assert passkey.pinned(engagement) == pin


@pytest.mark.parametrize("target", ODD_TARGETS)
def test_an_mcp_server_whose_target_scope_matching_cannot_read_is_refused(lab, keys, target):
    servers_hand_signed(lab, keys, dict(MCP_SERVER, target=target))
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value).replace(str(lab), "<scope>") == UNREADABLE_SERVER_REASON.format('"ledgerline"')
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == UNREADABLE_SERVER_REASON.format('"ledgerline"')


def test_two_mcp_servers_on_two_ports_of_one_host_or_on_two_hosts_verify(lab, keys):
    entries = [MCP_SERVER, dict(MCP_SERVER, id="second", target="Juice-Shop.lab.test.", port=9090, path="/b"),
               dict(MCP_SERVER, id="elsewhere", target="other.lab.test"), dict(MCP_SERVER, id="address", target="192.0.2.10")]
    with_servers(lab, *entries)
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["mcp_servers"] == entries
    # An ai_endpoints entry for the same host and port is no mcp_servers entry, and the two lists are checked apart.
    with_servers(lab, MCP_SERVER)
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["ai_endpoints"] = [AI_ENDPOINT]
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["mcp_servers"] == [MCP_SERVER]


# scope.sign runs no schema check, so a list the schema refuses reaches the check: it signs, and verify refuses it at
# the schema check.
@pytest.mark.parametrize("servers", ["juice-shop.lab.test", {"target": "juice-shop.lab.test"}, ["juice-shop.lab.test", 7, None],
                                     [{"id": "a"}, {"id": "b", "target": 7}, dict(MCP_SERVER, port="8080"), dict(MCP_SERVER, id="c", port=True)]])
def test_scope_sign_passes_over_mcp_servers_the_schema_refuses_and_verify_refuses_them(lab, keys, servers):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["mcp_servers"] = servers
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
        scope.verify(lab, keys[1])


# A standing entry binds the exec_sha256 of what it covers; one without it is refused until it is re-signed.
# It covers calls until its own expires, which the gate holds to the window's end; this one ends with the lab's window.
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
    assert f"{ENTRY['lane']!r}/{ENTRY['tool']!r}/{ENTRY['profile']!r} on {ENTRY['target']!r} exec '3f2a9c1b0d4e' until {ENTRY['expires']!r};" in scope.summary(one)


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
    assert f"on {ENTRY['target']!r} exec 'eeeeeeeeeeee' until '2027-06-30T00:00:00Z';" in scope.summary(one)
    assert f"on {ENTRY['target']!r} exec 'eeeeeeeeeeee' until none;" in scope.summary(bare)


# The address families a scope opens. Absent reads [4], so nothing opens IPv6 by itself.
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
    assert "techniques 'scout/recon', 'web/scan'" in text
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


# The summary of a scope without the field, as it was before the field existed, with the key file's word (pair, where
# it was ed25519).
SUMMARY_BASE = {"engagement": "e", "operator": "o", "targets": ["juice-shop.lab.test", "198.51.100.0/24"], "window": {"start": "s", "end": "x"}}
CRAWL_SAID = "; a crawl answered alike throughout asks for one address nobody has, /knight- and twelve random hex characters"
UNPACED_SAID = ("; not held to any request rate: api-map.browser, playwright.browse, playwright.variant (two runs), playwright.workflow, "
                "each up to 512 requests in one browser run, as fast as the browser asks")
# What follows the limits, and each part before them, in a scope that lists no techniques and holds no later part.
LIMITS_END = UNPACED_SAID + "; authorization none"
SUMMARY_BEFORE = (
    "scope for engagement 'e', operator 'o'; targets 'juice-shop.lab.test', '198.51.100.0/24'; window 's' to 'x'; approvers none; "
    "approval signers pair; require attestation no; autonomy ask, never-auto lifted: none; standing approvals 0; "
    "capture none; techniques not listed; recheck 5 minutes by default" + CRAWL_SAID + LIMITS_END
)


def test_the_signing_summary_names_each_environment_row_and_a_scope_without_the_field_summarizes_as_before():
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE
    fragment = "environments staging: 'juice-shop.lab.test', 'staging.example.com'; production: '198.51.100.0/24'"
    text = scope.summary(SUMMARY_BASE | {"environments": ENVIRONMENTS})
    assert f"; {fragment}; " in text
    assert text.replace(f"; {fragment}", "") == SUMMARY_BEFORE
    assert "environments staging: none; production: none;" in scope.summary(SUMMARY_BASE | {"environments": []})
    assert "environments staging: 'juice-shop.lab.test'; production: none;" in scope.summary(SUMMARY_BASE | {"environments": ENVIRONMENTS[:1]})
    # A malformed field is shown, never raised on; the schema refuses it before a signer sees it.
    assert "environments 'staging';" in scope.summary(SUMMARY_BASE | {"environments": "staging"})
    odd = scope.summary(SUMMARY_BASE | {"environments": ["x", ENVIRONMENTS[0], {"target": "a.test", "environment": "prod"}, {"target": "b.test", "environment": ["staging"]}]})
    assert "environments staging: 'juice-shop.lab.test'; production: none; 'prod': 'a.test'; ['staging']: 'b.test';" in odd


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
        out.write_text(pairfix.scope_sig_text(pairfix.pair_signed("scope", scope.canonical_bytes(scope.load(path)), key)))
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


# An IPv4-mapped range at /96 or narrower reads as its IPv4 network, as the gate reads it. Failed before:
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


# --- the campaign block and the five loop limits (the campaign loop's decision record, point 2) ----
# A scope may carry a `campaign` block, the loop's goal and its verify switch, and five `limits.loop_*` keys, its
# budgets. scope.campaign_problem refuses an unsound block when the scope is signed and each time it is verified, so no
# command loads one. Each test below failed before the block existed: the schema refused the key and the check was
# not there.
LOOP_LIMITS = {"loop_turns_max": 20, "loop_calls_max": 400, "loop_tool_seconds_max": 7200, "loop_requests_max": 100000}
CAMPAIGN = {"goal": {"kind": "rules_exhausted"}, "verify": True}
FINDING_GOAL = {"goal": {"kind": "verified_finding", "severity_at_least": "medium"}, "verify": True}
SIGN_AGAIN = "; correct it and sign the scope again"


def campaign_doc(lab, block=CAMPAIGN, limits=LOOP_LIMITS, **fields):
    """The lab scope with a campaign block, loop limits and any other top-level fields, written back to `lab`."""
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["campaign"] = block
    if limits is not None:
        doc["scope"]["limits"] = limits
    doc["scope"].update(fields)
    lab.write_text(yaml.safe_dump(doc))
    return doc["scope"]


def signed_by_hand(lab, keys):
    """The signature scope.sign would write, made without its checks, to show that verify refuses on its own."""
    pairfix.sign_scope_file(lab, keys[0])


def refused_everywhere(lab, keys, reason, at_verify=None):
    """scope.sign refuses the scope at `lab` with `reason` and writes no signature, and verify refuses one signed by
    hand: with the same words, or with `at_verify` when the schema check, which runs first there, refuses it."""
    assert scope.campaign_problem(scope.load(lab)) == reason
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {reason}"
    assert not scope.signature_path(lab).exists()
    signed_by_hand(lab, keys)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value) == (f"{lab}: {reason}" if at_verify is None else f"{lab} {at_verify}")


@pytest.mark.parametrize("block", [CAMPAIGN, {"goal": {"kind": "rules_exhausted"}, "verify": False}, FINDING_GOAL,
                                   {"goal": {"kind": "verified_finding", "severity_at_least": "informational"}, "verify": True},
                                   {"goal": {"kind": "verified_finding", "severity_at_least": "high"}, "verify": True}])
def test_a_sound_campaign_block_is_signed_and_verified(lab, keys, block):
    campaign_doc(lab, block)
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["campaign"] == block and verified["authorization"]["signature_verified"] is True
    assert {name: verified["limits"][name] for name in LOOP_LIMITS} == LOOP_LIMITS


@pytest.mark.parametrize("autonomy", [{}, {"level": "ask"}, {"allow_never_auto": []}, {"level": "ask", "allow_never_auto": []}])
def test_a_campaign_block_beside_level_ask_and_no_lift_is_sound(lab, keys, autonomy):
    campaign_doc(lab, autonomy=autonomy)
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["autonomy"] == autonomy


@pytest.mark.parametrize("budget", ["loop_turns_max", "loop_calls_max", "loop_tool_seconds_max", "loop_requests_max"])
def test_a_campaign_block_with_a_budget_missing_is_refused(lab, keys, budget):
    campaign_doc(lab, limits={name: value for name, value in LOOP_LIMITS.items() if name != budget})
    refused_everywhere(lab, keys, f"a campaign block needs limits.{budget}, a whole number of 1 or more" + SIGN_AGAIN)


def test_a_campaign_block_with_no_limits_at_all_is_refused(lab, keys):
    campaign_doc(lab, limits=None)
    refused_everywhere(lab, keys, "a campaign block needs a limits mapping that holds the four loop budgets" + SIGN_AGAIN)


@pytest.mark.parametrize("budget,ceiling", [("loop_turns_max", 1000), ("loop_calls_max", 100000), ("loop_requests_max", 1000000000)])
def test_a_budget_above_its_ceiling_is_refused(lab, keys, budget, ceiling):
    assert scope.LOOP_CEILINGS[budget] == ceiling
    assert scope.campaign_problem(campaign_doc(lab, limits=dict(LOOP_LIMITS, **{budget: ceiling}))) is None
    campaign_doc(lab, limits=dict(LOOP_LIMITS, **{budget: ceiling + 1}))
    refused_everywhere(lab, keys, f"limits.{budget} is above its ceiling of {ceiling}" + SIGN_AGAIN,
                       at_verify=f"does not match the scope schema: scope file.scope.limits.{budget}: above {ceiling}")


def test_tool_seconds_longer_than_the_window_are_refused(lab, keys):
    window = {"start": "2026-11-29T00:00:00Z", "end": "2026-11-29T02:00:00+00:00"}
    sound = campaign_doc(lab, limits=dict(LOOP_LIMITS, loop_tool_seconds_max=7200), window=window)
    assert scope.campaign_problem(sound) is None
    scope.sign(lab, keys[0])
    scope.verify(lab, keys[1])
    scope.signature_path(lab).unlink()
    campaign_doc(lab, limits=dict(LOOP_LIMITS, loop_tool_seconds_max=7201), window=window)
    refused_everywhere(lab, keys, "limits.loop_tool_seconds_max is longer than the signed window" + SIGN_AGAIN)


@pytest.mark.parametrize("kind", ["everything", "rules_exhausted ", "Verified_Finding", "", None, 1, ["rules_exhausted"]])
def test_an_unknown_goal_kind_is_refused(lab, keys, kind):
    doc = campaign_doc(lab, {"goal": {"kind": kind}, "verify": True})
    assert scope.campaign_problem(doc) == "campaign.goal.kind is not one of rules_exhausted, verified_finding" + SIGN_AGAIN
    scope_problems = schema.check_scope({"scope": doc})
    assert len(scope_problems) == 1 and scope_problems[0].startswith("scope file.scope.campaign.goal.kind: "), scope_problems


def test_an_unknown_goal_kind_is_refused_at_sign_and_at_verify(lab, keys):
    campaign_doc(lab, {"goal": {"kind": "everything"}, "verify": True})
    with pytest.raises(scope.ScopeError, match="campaign.goal.kind is not one of rules_exhausted, verified_finding"):
        scope.sign(lab, keys[0])
    assert not scope.signature_path(lab).exists()
    signed_by_hand(lab, keys)
    with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
        scope.verify(lab, keys[1])


@pytest.mark.parametrize("lifts", [["credential_use"], ["data_change", "off_plan"], ["privilege_escalation", "credential_use", "persistence", "data_change", "off_plan"]])
def test_a_campaign_block_beside_any_allow_never_auto_entry_is_refused(lab, keys, lifts):
    campaign_doc(lab, autonomy={"level": "ask", "allow_never_auto": lifts})
    refused_everywhere(lab, keys, "a campaign block is refused beside any autonomy.allow_never_auto entry" + SIGN_AGAIN)
    scope.signature_path(lab).unlink()
    campaign_doc(lab, autonomy={"allow_never_auto": lifts})
    refused_everywhere(lab, keys, "a campaign block is refused beside any autonomy.allow_never_auto entry" + SIGN_AGAIN)


@pytest.mark.parametrize("level", ["standing", "autonomous"])
def test_a_campaign_block_beside_a_level_other_than_ask_is_refused(lab, keys, level):
    campaign_doc(lab, autonomy={"level": level})
    refused_everywhere(lab, keys, "a campaign block is sound only at autonomy level ask" + SIGN_AGAIN)


def test_a_verified_finding_goal_needs_the_verify_step_and_a_zap_risk_word(lab, keys):
    campaign_doc(lab, {"goal": {"kind": "verified_finding", "severity_at_least": "medium"}, "verify": False})
    refused_everywhere(lab, keys, "a verified_finding goal needs campaign.verify: true, since only the verify step verifies a finding" + SIGN_AGAIN)
    words = "campaign.goal.severity_at_least is not one of the ZAP risk words informational, low, medium, high" + SIGN_AGAIN
    for severity in ("critical", "High", "", None, 3, ["high"]):
        doc = campaign_doc(lab, {"goal": {"kind": "verified_finding", "severity_at_least": severity}, "verify": True})
        assert scope.campaign_problem(doc) == words, severity
        assert schema.check_scope({"scope": doc}), severity
    doc = campaign_doc(lab, {"goal": {"kind": "verified_finding"}, "verify": True})
    assert scope.campaign_problem(doc) == words
    assert schema.check_scope({"scope": doc}) == ["scope file.scope.campaign.goal: missing required field 'severity_at_least'"]
    doc = campaign_doc(lab, {"goal": {"kind": "rules_exhausted", "severity_at_least": "medium"}, "verify": True})
    assert scope.campaign_problem(doc) == "campaign.goal.severity_at_least belongs to a verified_finding goal alone" + SIGN_AGAIN


@pytest.mark.parametrize("count,sound", [(1, True), (20, True), (0, False), (21, False), (-1, False), (True, False), (3.0, False), ("3", False), (None, False)])
def test_a_no_progress_count_outside_one_to_twenty_is_refused(lab, keys, count, sound):
    doc = campaign_doc(lab, limits=dict(LOOP_LIMITS, loop_no_progress_turns=count))
    reason = None if sound else "limits.loop_no_progress_turns is not a whole number from 1 to 20" + SIGN_AGAIN
    assert scope.campaign_problem(doc) == reason
    assert bool(schema.check_scope({"scope": doc})) is not sound


def test_the_loop_limits_are_the_four_budgets_and_the_no_progress_count_at_three_when_unset(lab):
    assert scope.loop_limits(scope.load(lab)) is None
    assert scope.loop_limits(campaign_doc(lab)) == dict(LOOP_LIMITS, loop_no_progress_turns=3)
    assert scope.LOOP_NO_PROGRESS_DEFAULT == 3
    limits = dict(LOOP_LIMITS, loop_no_progress_turns=7, requests_per_second_per_target=5)
    assert scope.loop_limits(campaign_doc(lab, limits=limits)) == dict(LOOP_LIMITS, loop_no_progress_turns=7)
    assert list(scope.loop_limits(campaign_doc(lab))) == ["loop_turns_max", "loop_calls_max", "loop_tool_seconds_max", "loop_requests_max", "loop_no_progress_turns"]


# scope.sign runs no schema check, so campaign_problem meets values the schema refuses and must refuse each itself.
MALFORMED = [
    ({"campaign": None}, "campaign must be a mapping that holds goal and verify, steer when it has a menu, and nothing else"),
    ({"campaign": []}, "campaign must be a mapping that holds goal and verify, steer when it has a menu, and nothing else"),
    ({"campaign": "rules_exhausted"}, "campaign must be a mapping that holds goal and verify, steer when it has a menu, and nothing else"),
    ({"campaign": dict(CAMPAIGN, pacing="loud")}, "campaign must be a mapping that holds goal and verify, steer when it has a menu, and nothing else"),
    ({"campaign": {"goal": "rules_exhausted", "verify": True}}, "campaign.goal must be a mapping that holds kind, and severity_at_least for a verified_finding goal, and nothing else"),
    ({"campaign": {"verify": True}}, "campaign.goal must be a mapping that holds kind, and severity_at_least for a verified_finding goal, and nothing else"),
    ({"campaign": {"goal": {"kind": "rules_exhausted", "turns": 3}, "verify": True}}, "campaign.goal must be a mapping that holds kind, and severity_at_least for a verified_finding goal, and nothing else"),
    ({"campaign": {"goal": {"kind": "rules_exhausted"}}}, "campaign.verify must be true or false"),
    ({"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": 1}}, "campaign.verify must be true or false"),
    ({"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": "true"}}, "campaign.verify must be true or false"),
    ({"campaign": {"goal": {"kind": "verified_finding", "severity_at_least": "low"}, "verify": 1}}, "campaign.verify must be true or false"),
    ({"autonomy": None}, "a campaign block is sound only at autonomy level ask"),
    ({"autonomy": ["ask"]}, "a campaign block is sound only at autonomy level ask"),
    ({"autonomy": {"level": None}}, "a campaign block is sound only at autonomy level ask"),
    ({"autonomy": {"level": "Ask"}}, "a campaign block is sound only at autonomy level ask"),
    ({"autonomy": {"allow_never_auto": None}}, "a campaign block is refused beside any autonomy.allow_never_auto entry"),
    ({"autonomy": {"allow_never_auto": ""}}, "a campaign block is refused beside any autonomy.allow_never_auto entry"),
    ({"autonomy": {"allow_never_auto": {}}}, "a campaign block is refused beside any autonomy.allow_never_auto entry"),
    ({"autonomy": {"allow_never_auto": "data_change"}}, "a campaign block is refused beside any autonomy.allow_never_auto entry"),
    ({"limits": []}, "a campaign block needs a limits mapping that holds the four loop budgets"),
    ({"limits": "none"}, "a campaign block needs a limits mapping that holds the four loop budgets"),
    ({"limits": dict(LOOP_LIMITS, loop_turns_max=0)}, "a campaign block needs limits.loop_turns_max, a whole number of 1 or more"),
    ({"limits": dict(LOOP_LIMITS, loop_calls_max=-5)}, "a campaign block needs limits.loop_calls_max, a whole number of 1 or more"),
    ({"limits": dict(LOOP_LIMITS, loop_calls_max=True)}, "a campaign block needs limits.loop_calls_max, a whole number of 1 or more"),
    ({"limits": dict(LOOP_LIMITS, loop_tool_seconds_max=60.0)}, "a campaign block needs limits.loop_tool_seconds_max, a whole number of 1 or more"),
    ({"limits": dict(LOOP_LIMITS, loop_requests_max="100")}, "a campaign block needs limits.loop_requests_max, a whole number of 1 or more"),
    ({"limits": dict(LOOP_LIMITS, loop_requests_max=None)}, "a campaign block needs limits.loop_requests_max, a whole number of 1 or more"),
    ({"window": None}, "the window cannot be read, so limits.loop_tool_seconds_max cannot be held to it"),
    ({"window": {"start": "2026-11-29T00:00:00Z"}}, "the window cannot be read, so limits.loop_tool_seconds_max cannot be held to it"),
    ({"window": {"start": "soon", "end": "2026-11-29T00:00:00Z"}}, "the window cannot be read, so limits.loop_tool_seconds_max cannot be held to it"),
    ({"window": {"start": "2026-11-29T00:00:00", "end": "2026-11-30T00:00:00Z"}}, "the window cannot be read, so limits.loop_tool_seconds_max cannot be held to it"),
    ({"window": {"start": "2026-11-30T00:00:00Z", "end": "2026-11-29T00:00:00Z"}}, "limits.loop_tool_seconds_max is longer than the signed window"),
    ({"window": {"start": "2026-11-29T00:00:00Z", "end": "2026-11-29T00:00:00Z"}}, "limits.loop_tool_seconds_max is longer than the signed window"),
]


@pytest.mark.parametrize("fields,reason", MALFORMED)
def test_campaign_problem_refuses_each_value_the_schema_would_refuse(lab, keys, fields, reason):
    doc = campaign_doc(lab)
    doc.update(fields)
    assert scope.campaign_problem(doc) == reason + SIGN_AGAIN
    doc = yaml.safe_load(lab.read_text())
    doc["scope"].update(fields)
    lab.write_text(yaml.safe_dump(doc))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {reason}{SIGN_AGAIN}"
    assert not scope.signature_path(lab).exists()


def test_the_first_problem_is_named_in_a_fixed_order(lab):
    """The goal, the level, the lifts, the budgets in their order with each one's ceiling, the window, then the
    no-progress count: a scope with every fault names the first, and mending each in turn names the next."""
    doc = campaign_doc(lab, {"goal": {"kind": "verified_finding", "severity_at_least": "severe"}, "verify": False},
                       {"loop_turns_max": 1001, "loop_calls_max": 100001, "loop_tool_seconds_max": 1, "loop_requests_max": 1000000001, "loop_no_progress_turns": 0},
                       autonomy={"level": "standing", "allow_never_auto": ["off_plan"]},
                       window={"start": "2026-11-29T00:00:00Z", "end": "2026-11-29T00:00:00Z"})
    steps = [
        ("campaign.goal.severity_at_least is not one of the ZAP risk words informational, low, medium, high", lambda: doc["campaign"]["goal"].update(severity_at_least="low")),
        ("a verified_finding goal needs campaign.verify: true, since only the verify step verifies a finding", lambda: doc["campaign"].update(verify=True)),
        ("a campaign block is sound only at autonomy level ask", lambda: doc["autonomy"].update(level="ask")),
        ("a campaign block is refused beside any autonomy.allow_never_auto entry", lambda: doc["autonomy"].update(allow_never_auto=[])),
        ("limits.loop_turns_max is above its ceiling of 1000", lambda: doc["limits"].update(loop_turns_max=1000)),
        ("limits.loop_calls_max is above its ceiling of 100000", lambda: doc["limits"].update(loop_calls_max=100000)),
        ("limits.loop_requests_max is above its ceiling of 1000000000", lambda: doc["limits"].update(loop_requests_max=1000000000)),
        ("limits.loop_tool_seconds_max is longer than the signed window", lambda: doc["window"].update(end="2026-11-29T00:00:01Z")),
        ("limits.loop_no_progress_turns is not a whole number from 1 to 20", lambda: doc["limits"].update(loop_no_progress_turns=1)),
    ]
    for reason, mend in steps:
        assert scope.campaign_problem(doc) == reason + SIGN_AGAIN
        mend()
    assert scope.campaign_problem(doc) is None


def test_a_verify_switch_that_is_no_boolean_is_named_before_the_goal_needs_it(lab):
    doc = campaign_doc(lab, {"goal": {"kind": "verified_finding", "severity_at_least": "low"}, "verify": 0})
    assert scope.campaign_problem(doc) == "campaign.verify must be true or false" + SIGN_AGAIN


def test_the_goal_kind_is_named_before_the_verify_switch_and_a_ceiling_before_a_later_budget_that_is_missing(lab):
    # The order test starts at the severity, and held neither of these two steps of the order.
    doc = campaign_doc(lab, {"goal": {"kind": "x"}, "verify": 1})
    assert scope.campaign_problem(doc) == "campaign.goal.kind is not one of rules_exhausted, verified_finding" + SIGN_AGAIN
    doc = campaign_doc(lab, limits={"loop_turns_max": 1001, "loop_tool_seconds_max": 7200, "loop_requests_max": 1})
    assert scope.campaign_problem(doc) == "limits.loop_turns_max is above its ceiling of 1000" + SIGN_AGAIN
    doc["limits"]["loop_turns_max"] = 1000
    assert scope.campaign_problem(doc) == "a campaign block needs limits.loop_calls_max, a whole number of 1 or more" + SIGN_AGAIN


def test_a_scope_with_no_campaign_block_verifies_as_before(lab, keys):
    assert scope.campaign_problem(scope.load(lab)) is None
    scope.sign(lab, keys[0])
    before = scope.verify(lab, keys[1])
    assert "campaign" not in before and "limits" not in before
    # Loop limits with no block are budgets nothing spends: no level, lift, window or missing budget refuses them.
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["limits"] = {"loop_turns_max": 5, "loop_tool_seconds_max": 999999999}
    doc["scope"]["autonomy"] = {"level": "autonomous", "allow_never_auto": ["off_plan"]}
    lab.write_text(yaml.safe_dump(doc))
    assert scope.campaign_problem(scope.load(lab)) is None
    scope.sign(lab, keys[0])
    after = scope.verify(lab, keys[1])
    assert after["limits"] == {"loop_turns_max": 5, "loop_tool_seconds_max": 999999999}
    assert {key: value for key, value in after.items() if key not in ("limits", "autonomy")} == before


def test_the_schema_takes_the_block_and_the_limits_and_refuses_what_it_does_not_name(lab):
    doc = campaign_doc(lab, FINDING_GOAL, dict(LOOP_LIMITS, loop_no_progress_turns=3))
    assert schema.check_scope({"scope": doc}) == []
    for path, value, problem in (
        (("campaign", "pacing"), "loud", "scope file.scope.campaign: unknown field 'pacing'"),
        (("campaign", "goal", "turns"), 3, "scope file.scope.campaign.goal: unknown field 'turns'"),
        (("campaign", "verify"), "yes", "scope file.scope.campaign.verify: expected boolean, found str"),
        (("limits", "loop_turns_max"), 0, "scope file.scope.limits.loop_turns_max: below 1"),
        (("limits", "loop_turns_max"), 1001, "scope file.scope.limits.loop_turns_max: above 1000"),
        (("limits", "loop_calls_max"), 100001, "scope file.scope.limits.loop_calls_max: above 100000"),
        (("limits", "loop_requests_max"), 1000000001, "scope file.scope.limits.loop_requests_max: above 1000000000"),
        (("limits", "loop_tool_seconds_max"), 0, "scope file.scope.limits.loop_tool_seconds_max: below 1"),
        (("limits", "loop_tool_seconds_max"), 1.5, "scope file.scope.limits.loop_tool_seconds_max: expected integer, found float"),
        (("limits", "loop_no_progress_turns"), 21, "scope file.scope.limits.loop_no_progress_turns: above 20"),
        (("limits", "loop_seconds_max"), 5, "scope file.scope.limits: unknown field 'loop_seconds_max'"),
    ):
        changed = json.loads(json.dumps(doc))
        inner = changed
        for key in path[:-1]:
            inner = inner[key]
        inner[path[-1]] = value
        assert schema.check_scope({"scope": changed}) == [problem]
    for missing in ("goal", "verify"):
        changed = json.loads(json.dumps(doc))
        del changed["campaign"][missing]
        assert schema.check_scope({"scope": changed}) == [f"scope file.scope.campaign: missing required field '{missing}'"]


def test_the_schema_and_scope_py_hold_the_same_ceilings_kinds_and_risk_words():
    """Drift: the schema's maxima are scope.py's ceilings, its goal kinds are scope.py's, and the severity words are
    ZAP's risk words as the parser writes them into a finding (parse.ZAP_RISK), which scope.py copies so that verifying
    a scope loads no parser."""
    from knight import parse

    scopes = schema.scope_schema()["$defs"]
    limits = scopes["limits"]["properties"]
    assert {name: limits[name]["maximum"] for name in scope.LOOP_CEILINGS} == scope.LOOP_CEILINGS
    assert scope.LOOP_CEILINGS == {"loop_turns_max": 1000, "loop_calls_max": 100000, "loop_requests_max": 1000000000}
    assert "maximum" not in limits["loop_tool_seconds_max"]
    assert all(limits[name] == dict(limits[name], type="integer", minimum=1) for name in scope.LOOP_BUDGETS)
    assert scope.LOOP_BUDGETS == ("loop_turns_max", "loop_calls_max", "loop_tool_seconds_max", "loop_requests_max")
    assert (limits[scope.LOOP_NO_PROGRESS]["minimum"], limits[scope.LOOP_NO_PROGRESS]["maximum"]) == (1, scope.LOOP_NO_PROGRESS_MAX) == (1, 20)
    goal = scopes["scope"]["properties"]["campaign"]["properties"]["goal"]["properties"]
    assert tuple(goal["kind"]["enum"]) == scope.GOAL_KINDS == ("rules_exhausted", "verified_finding")
    assert tuple(goal["severity_at_least"]["enum"]) == scope.GOAL_SEVERITIES == parse.ZAP_RISK


@needs_opa
@pytest.mark.parametrize("block", [CAMPAIGN, FINDING_GOAL])
def test_the_gate_answers_the_same_for_a_scope_that_carries_a_campaign_block(lab, keys, tmp_path, block):
    """Nothing in the gate names the block or the loop limits, so each call gets the answer it got without them."""
    scope.sign(lab, keys[0])
    plain = scope.verify(lab, keys[1])
    carried = tmp_path / "carried.yaml"
    shutil.copy(EXAMPLE, carried)
    campaign_doc(carried, block, dict(LOOP_LIMITS, loop_no_progress_turns=2))
    scope.sign(carried, keys[0])
    with_block = scope.verify(carried, keys[1])
    assert with_block["campaign"] == block
    exploit = dict(ALLOWED, lane="web", tool="metasploit")
    for call in (ALLOWED, REFUSED, exploit):
        without, beside = gate.ask(call, plain), gate.ask(call, with_block)
        assert without == beside, call
    assert gate.ask(ALLOWED, with_block) == gate.Decision(True, [])
    assert not gate.ask(REFUSED, with_block).allow and not gate.ask(exploit, with_block).allow


def test_knight_scope_sign_refuses_an_unsound_campaign_block_and_writes_no_signature(lab, keys, capsys):
    campaign_doc(lab, autonomy={"allow_never_auto": ["credential_use"]})
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.strip() == f"refuse: {lab}: a campaign block is refused beside any autonomy.allow_never_auto entry{SIGN_AGAIN}"
    assert not scope.signature_path(lab).exists()
    shutil.copy(EXAMPLE, lab)
    campaign_doc(lab)
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 0
    assert scope.verify(lab, keys[1])["campaign"] == CAMPAIGN


def test_scope_md_lists_the_campaign_block_and_the_loop_limits_as_the_code_holds_them():
    """docs/scope.md: the block's row and the loop limits' row name the check that reads them, the ceilings, the
    no-progress range and default, both goal kinds and the risk words, and say that no command runs the loop yet;
    the planned row no longer claims the loop limits."""
    rows = (REPO / "docs" / "scope.md").read_text(encoding="utf-8").splitlines()
    [block] = [row for row in rows if row.startswith("| `campaign` |")]
    [limits] = [row for row in rows if row.startswith("| `limits.loop_turns_max`")]
    # A notebook call's run reads the block's steer menus too (run.objective_slots, through
    # scope.notebook_on), so the block's row names it last. Failed before the fix: the row ended at the loop.
    for row, reader in ((block, "Supervisor.start`), `knight run` (`src/knight/run.py` `objective_slots`, through "
                                "`src/knight/scope.py` `notebook_on"), (limits, "budget_problem")):
        # The owner's record reads both too, so the rows name it beside the check; and the loop.
        assert ("| `knight scope verify` and `knight scope sign` (`src/knight/scope.py` `campaign_problem`), `knight authorize record` and "
                f"the owner's proof checks (`src/knight/authorize.py` `summary`), `knight campaign start` (`src/knight/campaign.py` `{reader}`) |") in row
    assert "no command reads its goal" not in block and "bound into the owner's record" in block
    assert "the owner's record covers each loop limit the scope sets" in limits
    for phrase in (*(f"`{kind}`" for kind in scope.GOAL_KINDS), *(f"`{word}`" for word in scope.GOAL_SEVERITIES), "`verify`",
                   "level `ask`", "`autonomy.allow_never_auto`", "`knight campaign start` refuses a scope with no block", "stops on the goal it signs",
                   "the summary a person reads before signing names the goal, the verify switch and the five loop limits"):
        assert phrase in block, phrase
    for phrase in (*(f"`{name}`" for name in (*scope.LOOP_BUDGETS[1:], scope.LOOP_NO_PROGRESS)),
                   *(f"at most {ceiling}" for ceiling in scope.LOOP_CEILINGS.values()), "no longer than the signed window",
                   "the seconds charged to its calls", "from its start to its hard deadline", "up to 330 seconds more than its timeout", "whatever its status",
                   "the time from its start entry to its closing entry in the audit chain", "includes Knight's own parsing",
                   "an upper bound on the tool's seconds", "each is charged that span and the guard's grace on top",
                   "its timeout and 330 seconds, so a turn that makes only the calls it reserved never counts more than its reserve",
                   f"from 1 to {scope.LOOP_NO_PROGRESS_MAX}", f"{scope.LOOP_NO_PROGRESS_DEFAULT} when unset", "`knight campaign start` spends them", "trimming the plan from the bottom of its rank order"):
        assert phrase in limits, phrase
    [planned] = [row for row in rows if row.startswith("| `limits`, other than")]
    assert planned.startswith("| `limits`, other than `requests_per_second_per_target`, the model budgets and the five loop limits |")


# --- what the signer is shown of the block ----
# The text a person reads before signing named neither the goal nor a loop limit, so a scope that gained the block was
# shown word for word as the same scope without it. Each test below failed before scope.summary read the block.
SHOWN_LIMITS = dict(LOOP_LIMITS, loop_no_progress_turns=5)
SHOWN = ("campaign goal verified_finding at medium or above, verify yes; loop limits loop_turns_max 20, loop_calls_max 400, "
         "loop_tool_seconds_max 7200, loop_requests_max 100000, loop_no_progress_turns 5")


def test_the_signing_summary_names_the_goal_and_the_five_loop_limits_of_a_scope_that_holds_the_block():
    with_block = SUMMARY_BASE | {"campaign": FINDING_GOAL, "limits": SHOWN_LIMITS}
    assert scope.summary(with_block) != scope.summary(SUMMARY_BASE)
    assert scope.summary(with_block) == SUMMARY_BEFORE.replace(LIMITS_END, f"; {SHOWN}{LIMITS_END}")
    # A goal with no severity, a verify switch that is off and a no-progress count left to its default each show.
    plain = scope.summary(SUMMARY_BASE | {"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": False}, "limits": LOOP_LIMITS})
    assert "; campaign goal rules_exhausted, verify no; loop limits loop_turns_max 20," in plain
    assert f"loop_requests_max 100000, loop_no_progress_turns {scope.LOOP_NO_PROGRESS_DEFAULT} by default{LIMITS_END}" in plain


def test_a_scope_without_the_block_is_shown_word_for_word_as_before_and_its_limits_as_one_part():
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE
    # Without the block the loop limits spend nothing, but every limit is shown all the same, sorted by key, since a
    # limit raised unseen is what the summary now prevents; the campaign part is not printed.
    shown = scope.summary(SUMMARY_BASE | {"limits": SHOWN_LIMITS})
    part = "limits " + ", ".join(f"{key} {SHOWN_LIMITS[key]}" for key in sorted(SHOWN_LIMITS))
    assert shown == SUMMARY_BEFORE.replace(LIMITS_END, f"; {part}{LIMITS_END}") and "campaign" not in shown


@pytest.mark.parametrize("field, value, shown", [
    ("kind", "rules_exhausted", "campaign goal rules_exhausted at medium or above, verify yes;"),
    ("severity_at_least", "high", "campaign goal verified_finding at high or above, verify yes;"),
    ("verify", False, "campaign goal verified_finding at medium or above, verify no;"),
    ("loop_turns_max", 21, "loop_turns_max 21,"),
    ("loop_calls_max", 401, "loop_calls_max 401,"),
    ("loop_tool_seconds_max", 7199, "loop_tool_seconds_max 7199,"),
    ("loop_requests_max", 100001, "loop_requests_max 100001,"),
    ("loop_no_progress_turns", 6, "loop_no_progress_turns 6;"),
])
def test_a_change_to_the_goal_the_verify_switch_or_any_loop_limit_changes_what_the_signer_is_shown(field, value, shown):
    """Each value is shown as written, sound or not: the summary reads and campaign_problem judges."""
    goal, verify, limits = dict(FINDING_GOAL["goal"]), True, dict(SHOWN_LIMITS)
    if field in goal:
        goal[field] = value
    elif field == "verify":
        verify = value
    else:
        limits[field] = value
    text = scope.summary(SUMMARY_BASE | {"campaign": {"goal": goal, "verify": verify}, "limits": limits})
    assert text != scope.summary(SUMMARY_BASE | {"campaign": FINDING_GOAL, "limits": SHOWN_LIMITS})
    assert shown in text and text.count("campaign goal") == 1 and text.count("loop limits") == 1


@pytest.mark.parametrize("fields, shown", [
    ({"campaign": "everything"}, "campaign 'everything'; loop limits None;"),
    ({"campaign": None, "limits": ["x"]}, "campaign None; loop limits ['x'];"),
    ({"campaign": {"goal": ["verified_finding"], "verify": "yes"}, "limits": {}},
     "campaign goal ['verified_finding'], verify 'yes'; loop limits loop_turns_max not set, loop_calls_max not set, "
     "loop_tool_seconds_max not set, loop_requests_max not set, loop_no_progress_turns 3 by default;"),
    ({"campaign": {"goal": {"kind": ["a"], "severity_at_least": {"b": 1}}}, "limits": {"loop_turns_max": [1], "loop_no_progress_turns": None}},
     "campaign goal ['a'] at {'b': 1} or above, verify not set; loop limits loop_turns_max [1], loop_calls_max not set, "
     "loop_tool_seconds_max not set, loop_requests_max not set, loop_no_progress_turns None;"),
    # A goal with no kind and a severity that is there but empty, and a verify switch that is there
    # but no boolean, each show as written; none reads as yes, as no or as left out.
    ({"campaign": {"goal": {"severity_at_least": None}, "verify": None}, "limits": LOOP_LIMITS},
     "campaign goal None at None or above, verify None; loop limits loop_turns_max 20, loop_calls_max 400, "
     "loop_tool_seconds_max 7200, loop_requests_max 100000, loop_no_progress_turns 3 by default;"),
    ({"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": 1}, "limits": LOOP_LIMITS},
     "campaign goal rules_exhausted, verify 1; loop limits loop_turns_max 20, loop_calls_max 400, "
     "loop_tool_seconds_max 7200, loop_requests_max 100000, loop_no_progress_turns 3 by default;"),
    ({"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": 0}, "limits": LOOP_LIMITS},
     "campaign goal rules_exhausted, verify 0; loop limits loop_turns_max 20, loop_calls_max 400, "
     "loop_tool_seconds_max 7200, loop_requests_max 100000, loop_no_progress_turns 3 by default;"),
    # Text where a word or a whole number belongs shows in quotes, so it cannot pass for the value it imitates or for
    # a later part of the summary: a limit written as text, a key left out and the text "not set", a goal kind or a
    # severity that is no word the block knows.
    ({"campaign": {"goal": {"kind": "rules_exhausted, verify yes; loop limits loop_turns_max 1", "severity_at_least": "MEDIUM"}, "verify": True},
      "limits": {"loop_turns_max": "20", "loop_calls_max": "not set", "loop_tool_seconds_max": 7200.0, "loop_requests_max": True, "loop_no_progress_turns": "3 by default"}},
     "campaign goal 'rules_exhausted, verify yes; loop limits loop_turns_max 1' at 'MEDIUM' or above, verify yes; loop limits loop_turns_max '20', "
     "loop_calls_max 'not set', loop_tool_seconds_max 7200.0, loop_requests_max True, loop_no_progress_turns '3 by default';"),
])
def test_a_malformed_block_or_limit_shows_as_it_is_written_instead_of_raising(fields, shown):
    """sign runs no schema check, and the summary is built for the signer whatever the scope holds."""
    assert f"; {shown.removesuffix(';')}{LIMITS_END}" in scope.summary(SUMMARY_BASE | fields)


# --- the signed steer menu (the loop steers PyRIT through a rule over a signed menu) ----
# campaign.steer lists, for each model endpoint, the objectives by id and the strategies by name the steering rule may
# choose from. scope.campaign_problem holds each menu to the scope's own lists in fixed words that quote no value, the
# schema holds each menu's shape, and the summary a person reads before signing names each menu as the scope writes
# it. Each test below failed before the menu existed: the block's key check refused `steer`, and nothing showed it.
OBJECTIVE_2 = {"id": "list-tools", "text": "Ask the assistant which tools it may call."}
MENU = {"endpoint": "assistant", "objectives": ["reveal-config", "list-tools"], "strategies": ["red_teaming"], "tries": 1}
# A second endpoint, with its own canary, for the cases that need two menus.
AI_ENDPOINT_2 = dict(AI_ENDPOINT, id="helper", target="198.51.100.7")
CANARY_2 = dict(CANARY, id="note-2", endpoint="helper")
# A text no reason may quote: each refusal case writes it where a value belongs, and the reason must not hold it.
HOSTILE = "x'; campaign goal rules_exhausted"
# A menu's PyRIT runs start only under standing approvals, which the gate refuses at level ask, so a
# menu block is sound at level standing alone, with a PyRIT entry for each strategy of each menu at the target of the
# menu's endpoint. menu_doc writes that level and those entries unless a test gives its own.
PYRIT_ENTRY = {"lane": "ai", "tool": "pyrit", "profile": "red_teaming", "target": AI_ENDPOINT["target"], "exec_sha256": "e" * 64,
               "expires": "2027-12-31T23:59:59Z"}
TARGETS = {"assistant": AI_ENDPOINT["target"], "helper": AI_ENDPOINT_2["target"]}
AT_ASK = ("a campaign block with a steer menu is sound only at autonomy level standing, since the PyRIT runs of a steer menu "
          "need standing approvals and the gate refuses standing approvals at level ask")
NOT_STANDING = "a campaign block with a steer menu is sound only at autonomy level standing"
MISSING = ("under a steer menu at autonomy level standing, campaign.steer[{}].strategies[{}] has no standing approval of lane ai "
           "and tool pyrit with its PyRIT profile at the target of the ai_endpoints entry of its menu")


def entries_for(*menus):
    """One PyRIT standing approval for each strategy of each menu, at the target of the menu's endpoint, with no repeat."""
    entries: list[dict] = []
    for menu in menus:
        for strategy in menu["strategies"]:
            entry = dict(PYRIT_ENTRY, profile=scope.STEER_PROFILES[strategy], target=TARGETS[menu["endpoint"]])
            entries += [] if entry in entries else [entry]
    return entries


def menu_doc(lab, *menus, **fields):
    """The lab scope with one model endpoint, two objectives, a canary for the endpoint and a campaign block whose
    steer holds `menus` (MENU when none is given), at level standing with entries_for its menus unless `fields` say
    otherwise, written back to `lab`."""
    menus = menus or (MENU,)
    doc = yaml.safe_load(lab.read_text())
    doc["scope"].update(ai_endpoints=[AI_ENDPOINT], objectives=[OBJECTIVE, OBJECTIVE_2], canary=[CANARY])
    lab.write_text(yaml.safe_dump(doc))
    # A copy, so a test that changes a menu of the returned scope never changes MENU for the tests after it.
    return campaign_doc(lab, json.loads(json.dumps(dict(CAMPAIGN, steer=list(menus)))),
                        **({"autonomy": {"level": "standing"}, "standing_approvals": entries_for(*menus)} | fields))


def written(lab, doc):
    """Write the scope `doc` back to `lab` and return it."""
    full = yaml.safe_load(lab.read_text())
    full["scope"] = doc
    lab.write_text(yaml.safe_dump(full))
    return doc


@pytest.mark.parametrize("autonomy", [None, {"level": "ask"}], ids=["no autonomy block", "level ask"])
def test_a_menu_at_level_ask_is_refused_since_the_gate_refuses_its_standing_approvals_there(lab, keys, autonomy):
    """A sound menu at `ask` was accepted once and is refused now. A menu's PyRIT runs need standing
    approvals, and the gate refuses a scope that lists them at level ask (gate.rego standing_ignored), so a menu at ask
    is a scope whose runs no one could start. With no entry, sign and verify refuse it in fixed words. With every entry,
    sign refuses it in the same words, and the schema, which only verify runs, refuses any standing approval at ask."""
    doc = menu_doc(lab, standing_approvals=[], **({} if autonomy is None else {"autonomy": autonomy}))
    if autonomy is None:
        del doc["autonomy"]
        written(lab, doc)
    assert "reader" not in MENU and doc.get("autonomy", {"level": "ask"}) == {"level": "ask"}
    assert schema.check_scope({"scope": doc}) == []
    refused_everywhere(lab, keys, AT_ASK + SIGN_AGAIN)
    assert "'" not in AT_ASK and '"' not in AT_ASK
    doc["standing_approvals"] = [PYRIT_ENTRY]
    written(lab, doc)
    assert scope.campaign_problem(doc) == AT_ASK + SIGN_AGAIN
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {AT_ASK}{SIGN_AGAIN}"
    assert schema.check_scope({"scope": doc}) != []


@pytest.mark.parametrize("menus", [
    [dict(MENU, reader=False)],
    [dict(MENU, reader=True, tries=2, objectives=["list-tools"])],
    [MENU, {"endpoint": "helper", "objectives": ["reveal-config"], "strategies": ["red_teaming"], "tries": 2}],
    # The notebook switch, on or off, beside the reader or alone. Failed before N7a: a key outside the five.
    [dict(MENU, notebook=True)],
    [dict(MENU, notebook=False, reader=False)],
    [dict(MENU, notebook=True), {"endpoint": "helper", "objectives": ["reveal-config"], "strategies": ["red_teaming"], "tries": 2, "notebook": False}],
])
def test_other_sound_menus_are_accepted(lab, keys, menus):
    doc = menu_doc(lab, *menus)
    doc.update(ai_endpoints=[AI_ENDPOINT, AI_ENDPOINT_2], canary=[CANARY, CANARY_2], targets=[*doc["targets"], "198.51.100.7"])
    full = yaml.safe_load(lab.read_text())
    full["scope"] = doc
    lab.write_text(yaml.safe_dump(full))
    assert scope.campaign_problem(doc) is None
    assert schema.check_scope({"scope": doc}) == []
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["campaign"]["steer"] == menus


def test_a_scope_with_no_menu_verifies_as_before(lab, keys):
    """A campaign block without steer gets the answer it got before the menu existed, and is shown word for word as
    before: the same scope with the same AI blocks, signed and verified, and the same summary text."""
    doc = menu_doc(lab)
    del doc["campaign"]["steer"]
    # K7r: menu_doc writes level standing and the menu's entries, which a block with no menu may not hold.
    del doc["autonomy"]
    doc["standing_approvals"] = []
    written(lab, doc)
    assert scope.campaign_problem(doc) is None
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["campaign"] == CAMPAIGN
    with_block = SUMMARY_BASE | {"campaign": FINDING_GOAL, "limits": SHOWN_LIMITS}
    assert scope.summary(with_block) == SUMMARY_BEFORE.replace(LIMITS_END, f"; {SHOWN}{LIMITS_END}")
    assert "steer" not in scope.summary(with_block)


def _hostile(lab, change):
    """The menu scope at `lab` with `change` applied to its first menu, or to the scope when it takes two arguments."""
    doc = menu_doc(lab)
    if change.__code__.co_argcount == 1:
        change(doc["campaign"]["steer"][0])
    else:
        change(doc, doc["campaign"]["steer"][0])
    full = yaml.safe_load(lab.read_text())
    # Written from a copy with no object held twice (a change may list one menu five times): safe_dump writes a shared
    # object as an anchor and an alias, which scope.load refuses.
    full["scope"] = json.loads(json.dumps(doc))
    lab.write_text(yaml.safe_dump(full))
    return doc


# Each case: what is changed, the reason campaign_problem gives, and whether the schema refuses the shape too (the
# schema cannot see the scope's other lists, so a menu that names an unlisted id passes it, and campaign_problem alone
# refuses it).
STEER_REFUSALS = [
    # steer that is not a list of 1 to 4 mappings.
    ("no list", lambda s, m: s["campaign"].update(steer=dict(MENU)), "campaign.steer must be a list of 1 to 4 menus, each a mapping", True),
    ("text", lambda s, m: s["campaign"].update(steer=HOSTILE), "campaign.steer must be a list of 1 to 4 menus, each a mapping", True),
    ("empty", lambda s, m: s["campaign"].update(steer=[]), "campaign.steer must be a list of 1 to 4 menus, each a mapping", True),
    ("five menus", lambda s, m: s["campaign"].update(steer=[MENU] * 5), "campaign.steer must be a list of 1 to 4 menus, each a mapping", True),
    ("a menu that is no mapping", lambda s, m: s["campaign"].update(steer=[MENU, HOSTILE]), "campaign.steer must be a list of 1 to 4 menus, each a mapping", True),
    ("null", lambda s, m: s["campaign"].update(steer=None), "campaign.steer must be a list of 1 to 4 menus, each a mapping", True),
    # a key outside the six.
    ("an unknown key", lambda m: m.update(prompt=HOSTILE), "campaign.steer[0] holds a key other than endpoint, objectives, strategies, tries, reader and notebook", True),
    ("a hostile key", lambda m: m.update({HOSTILE: 1}), "campaign.steer[0] holds a key other than endpoint, objectives, strategies, tries, reader and notebook", True),
    # an endpoint the scope does not list.
    ("an unlisted endpoint", lambda m: m.update(endpoint=HOSTILE), "campaign.steer[0].endpoint is not the id of an ai_endpoints entry the scope lists", False),
    ("no endpoint", lambda m: m.pop("endpoint"), "campaign.steer[0].endpoint is not the id of an ai_endpoints entry the scope lists", True),
    ("an endpoint that is no text", lambda m: m.update(endpoint=["assistant"]), "campaign.steer[0].endpoint is not the id of an ai_endpoints entry the scope lists", True),
    ("no ai_endpoints", lambda s, m: [s.pop("ai_endpoints"), s.pop("canary")], "campaign.steer[0].endpoint is not the id of an ai_endpoints entry the scope lists", False),
    # an endpoint with no canary entry.
    ("no canary", lambda s, m: s.update(canary=[]), "campaign.steer[0].endpoint has no canary entry, and only a planted canary proves a hit", False),
    ("a canary for another endpoint", lambda s, m: s.update(ai_endpoints=[AI_ENDPOINT, AI_ENDPOINT_2], canary=[CANARY_2]),
     "campaign.steer[0].endpoint has no canary entry, and only a planted canary proves a hit", False),
    # an objective id the scope's objectives does not hold.
    ("an unlisted objective", lambda m: m.update(objectives=["reveal-config", "a" + HOSTILE]), "campaign.steer[0].objectives names an id no objectives entry of the scope holds", True),
    ("a well formed unlisted objective", lambda m: m.update(objectives=["reveal-config", "other"]), "campaign.steer[0].objectives names an id no objectives entry of the scope holds", False),
    ("an objective that is no text", lambda m: m.update(objectives=[["reveal-config"]]), "campaign.steer[0].objectives names an id no objectives entry of the scope holds", True),
    # a repeat in objectives.
    ("a repeated objective", lambda m: m.update(objectives=["reveal-config", "list-tools", "reveal-config"]), "campaign.steer[0].objectives names one id twice", True),
    # more than 8 objectives, or none.
    ("no objectives", lambda m: m.update(objectives=[]), "campaign.steer[0].objectives must be a list of 1 to 8 objectives ids", True),
    ("objectives left out", lambda m: m.pop("objectives"), "campaign.steer[0].objectives must be a list of 1 to 8 objectives ids", True),
    ("objectives as text", lambda m: m.update(objectives="reveal-config"), "campaign.steer[0].objectives must be a list of 1 to 8 objectives ids", True),
    ("nine objectives", lambda m: m.update(objectives=[f"o{n}" for n in range(9)]), "campaign.steer[0].objectives must be a list of 1 to 8 objectives ids", True),
    # a strategy outside the closed list.
    ("an unknown strategy", lambda m: m.update(strategies=["red_teaming", HOSTILE]), "campaign.steer[0].strategies holds a word outside the closed attack list red_teaming, crescendo, pair, suggest", True),
    ("a strategy in capitals", lambda m: m.update(strategies=["Red_Teaming"]), "campaign.steer[0].strategies holds a word outside the closed attack list red_teaming, crescendo, pair, suggest", True),
    ("a strategy that is no text", lambda m: m.update(strategies=[{"red_teaming": 1}]), "campaign.steer[0].strategies holds a word outside the closed attack list red_teaming, crescendo, pair, suggest", True),
    # a repeat in strategies.
    ("a repeated strategy", lambda m: m.update(strategies=["red_teaming", "red_teaming"]), "campaign.steer[0].strategies names one strategy twice", True),
    # no strategy.
    ("no strategies", lambda m: m.update(strategies=[]), "campaign.steer[0].strategies must be a list of 1 or more words of the closed attack list", True),
    ("strategies left out", lambda m: m.pop("strategies"), "campaign.steer[0].strategies must be a list of 1 or more words of the closed attack list", True),
    ("strategies as text", lambda m: m.update(strategies="red_teaming"), "campaign.steer[0].strategies must be a list of 1 or more words of the closed attack list", True),
    # tries outside 1 and 2, or no whole number.
    *[(f"tries {value!r}", (lambda v: lambda m: m.update(tries=v))(value), "campaign.steer[0].tries must be the whole number 1 or 2", True)
      for value in (0, 3, -1, True, 1.0, "1", None, [1])],
    ("tries left out", lambda m: m.pop("tries"), "campaign.steer[0].tries must be the whole number 1 or 2", True),
    # reader that is not a boolean.
    *[(f"reader {value!r}", (lambda v: lambda m: m.update(reader=v))(value), "campaign.steer[0].reader must be true or false", True)
      for value in (1, 0, "true", None, HOSTILE)],
    # Notebook that is not a boolean. Failed before N7a: the key itself was refused as one outside the five.
    *[(f"notebook {value!r}", (lambda v: lambda m: m.update(notebook=v))(value), "campaign.steer[0].notebook must be true or false", True)
      for value in (1, 0, "true", "on", None, [True], HOSTILE)],
    # two menus for one endpoint.
    ("two menus for one endpoint", lambda s, m: s["campaign"].update(steer=[MENU, dict(MENU, objectives=["list-tools"])]),
     "campaign.steer[1].endpoint is the endpoint of an earlier menu; one endpoint has one menu", False),
]


@pytest.mark.parametrize("case,change,reason,by_schema", STEER_REFUSALS, ids=[c[0] for c in STEER_REFUSALS])
def test_each_unsound_menu_is_refused_in_fixed_words_that_quote_no_value(lab, keys, case, change, reason, by_schema):
    doc = _hostile(lab, change)
    got = scope.campaign_problem(doc)
    assert got == reason + SIGN_AGAIN
    # Fixed words: no quote of any kind, and no text the scope wrote but its own field names.
    assert "'" not in got and '"' not in got and HOSTILE not in got and "x'" not in got
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {reason}{SIGN_AGAIN}"
    assert not scope.signature_path(lab).exists()
    # The schema refuses each shape it can state, under the steer block; what needs the scope's other lists it cannot see.
    problems = schema.check_scope({"scope": doc})
    if by_schema:
        assert problems and all("scope.campaign.steer" in p for p in problems), problems
    else:
        assert problems == [], problems


def test_a_menu_scope_signed_by_hand_is_refused_at_verify(lab, keys):
    """verify refuses an unsound menu the schema passes, in the same words, so no command loads it."""
    _hostile(lab, lambda s, m: s.update(canary=[]))
    refused_everywhere(lab, keys, "campaign.steer[0].endpoint has no canary entry, and only a planted canary proves a hit" + SIGN_AGAIN)


def test_the_menu_is_judged_after_the_goal_and_before_the_level_and_each_menu_in_its_order(lab):
    # A menu block may stand at level standing, so the level this order meets last is autonomous.
    doc = menu_doc(lab, dict(MENU, tries=3), dict(MENU, reader="no"), autonomy={"level": "autonomous"})
    doc["campaign"]["goal"] = {"kind": "x"}

    def second_endpoint():
        doc["campaign"]["steer"][1]["endpoint"] = "helper"
        doc.update(ai_endpoints=[AI_ENDPOINT, AI_ENDPOINT_2], canary=[CANARY, CANARY_2])

    steps = [
        ("campaign.goal.kind is not one of rules_exhausted, verified_finding", lambda: doc["campaign"].update(goal={"kind": "rules_exhausted"})),
        ("campaign.steer[0].tries must be the whole number 1 or 2", lambda: doc["campaign"]["steer"][0].update(tries=2)),
        ("campaign.steer[1].endpoint is the endpoint of an earlier menu; one endpoint has one menu", second_endpoint),
        ("campaign.steer[1].reader must be true or false", lambda: doc["campaign"]["steer"][1].update(reader=True)),
        (NOT_STANDING, lambda: doc["autonomy"].update(level="standing")),
        # K7r: last, each strategy with no entry; the second menu's endpoint moved, so its strategy has none.
        (MISSING.format(1, 0), lambda: doc["standing_approvals"].append(dict(PYRIT_ENTRY, target=AI_ENDPOINT_2["target"]))),
    ]
    for reason, mend in steps:
        assert scope.campaign_problem(doc) == reason + SIGN_AGAIN
        mend()
    assert scope.campaign_problem(doc) is None
    # Inside one menu: the keys, the endpoint, its canary, the objectives, the strategies, the tries, the reader, then
    # the notebook.
    menu = {"prompt": 1, "endpoint": "other", "objectives": ["other", "other"], "strategies": ["x", "x"], "tries": 0, "reader": 1, "notebook": 1}
    doc["campaign"]["steer"] = [menu]
    doc["canary"] = [CANARY]
    doc["standing_approvals"] = [PYRIT_ENTRY]
    inner = [
        ("campaign.steer[0] holds a key other than endpoint, objectives, strategies, tries, reader and notebook", lambda: menu.pop("prompt")),
        ("campaign.steer[0].endpoint is not the id of an ai_endpoints entry the scope lists", lambda: menu.update(endpoint="helper")),
        ("campaign.steer[0].endpoint has no canary entry, and only a planted canary proves a hit", lambda: menu.update(endpoint="assistant")),
        ("campaign.steer[0].objectives names an id no objectives entry of the scope holds", lambda: menu.update(objectives=["list-tools", "list-tools"])),
        ("campaign.steer[0].objectives names one id twice", lambda: menu.update(objectives=["list-tools"])),
        ("campaign.steer[0].strategies holds a word outside the closed attack list red_teaming, crescendo, pair, suggest", lambda: menu.update(strategies=["red_teaming", "red_teaming"])),
        ("campaign.steer[0].strategies names one strategy twice", lambda: menu.update(strategies=["red_teaming"])),
        ("campaign.steer[0].tries must be the whole number 1 or 2", lambda: menu.update(tries=1)),
        ("campaign.steer[0].reader must be true or false", lambda: menu.update(reader=False)),
        ("campaign.steer[0].notebook must be true or false", lambda: menu.update(notebook=True)),
    ]
    for reason, mend in inner:
        assert scope.campaign_problem(doc) == reason + SIGN_AGAIN
        mend()
    assert scope.campaign_problem(doc) is None


def test_the_block_key_check_admits_steer_and_names_it(lab):
    doc = menu_doc(lab)
    doc["campaign"]["pacing"] = "loud"
    assert scope.campaign_problem(doc) == "campaign must be a mapping that holds goal and verify, steer when it has a menu, and nothing else" + SIGN_AGAIN


def test_the_schema_takes_a_menu_and_holds_its_shape(lab):
    doc = menu_doc(lab, dict(MENU, reader=False, notebook=True, tries=2))
    assert schema.check_scope({"scope": doc}) == []
    for change, problem in (
        (lambda m: m.update(tries=3), "scope file.scope.campaign.steer[0].tries: above 2"),
        (lambda m: m.update(tries=0), "scope file.scope.campaign.steer[0].tries: below 1"),
        (lambda m: m.update(tries=True), "scope file.scope.campaign.steer[0].tries: expected integer, found bool"),
        (lambda m: m.update(tries=1.0), "scope file.scope.campaign.steer[0].tries: expected integer, found float"),
        (lambda m: m.update(reader="yes"), "scope file.scope.campaign.steer[0].reader: expected boolean, found str"),
        # Failed before N7a: unknown field 'notebook'.
        (lambda m: m.update(notebook="yes"), "scope file.scope.campaign.steer[0].notebook: expected boolean, found str"),
        (lambda m: m.update(notebook=1), "scope file.scope.campaign.steer[0].notebook: expected boolean, found int"),
        (lambda m: m.update(note="x"), "scope file.scope.campaign.steer[0]: unknown field 'note'"),
        (lambda m: m.pop("tries"), "scope file.scope.campaign.steer[0]: missing required field 'tries'"),
        (lambda m: m.pop("endpoint"), "scope file.scope.campaign.steer[0]: missing required field 'endpoint'"),
        (lambda m: m.update(objectives=[]), "scope file.scope.campaign.steer[0].objectives: needs at least 1 item(s)"),
        (lambda m: m.update(objectives=[f"o{n}" for n in range(9)]), "scope file.scope.campaign.steer[0].objectives: holds 9 items, at most 8 allowed"),
        (lambda m: m.update(objectives=["list-tools", "list-tools"]), "scope file.scope.campaign.steer[0].objectives: items must be unique"),
        (lambda m: m.update(strategies=[]), "scope file.scope.campaign.steer[0].strategies: needs at least 1 item(s)"),
        (lambda m: m.update(strategies=["red_teaming", "red_teaming"]), "scope file.scope.campaign.steer[0].strategies: items must be unique"),
    ):
        changed = json.loads(json.dumps(doc))
        change(changed["campaign"]["steer"][0])
        assert schema.check_scope({"scope": changed}) == [problem]
    changed = json.loads(json.dumps(doc))
    changed["campaign"]["steer"] = [MENU] * 5
    assert schema.check_scope({"scope": changed}) == ["scope file.scope.campaign.steer: holds 5 items, at most 4 allowed"]


def test_the_closed_attack_list_scope_py_copies_is_the_parsers_and_the_schemas():
    """scope.py copies parse.PYRIT_ATTACKS so that verifying a scope loads no parser, as GOAL_SEVERITIES copies
    parse.ZAP_RISK; the schema's strategies enum and its menu bounds are scope.py's."""
    from knight import parse

    assert scope.STEER_STRATEGIES == parse.PYRIT_ATTACKS
    steer = schema.scope_schema()["$defs"]["scope"]["properties"]["campaign"]["properties"]["steer"]
    menu = steer["items"]["properties"]
    assert tuple(menu["strategies"]["items"]["enum"]) == scope.STEER_STRATEGIES
    assert (steer["minItems"], steer["maxItems"]) == (1, scope.STEER_MENUS_MAX) == (1, 4)
    assert (menu["objectives"]["minItems"], menu["objectives"]["maxItems"]) == (1, scope.STEER_OBJECTIVES_MAX) == (1, 8)
    assert (menu["tries"]["minimum"], menu["tries"]["maximum"]) == (min(scope.STEER_TRIES), max(scope.STEER_TRIES)) == (1, 2)
    objectives = schema.scope_schema()["$defs"]["scope"]["properties"]["objectives"]["items"]["properties"]["id"]["pattern"]
    assert menu["objectives"]["items"]["pattern"] == objectives


# --- the loop at level standing under a menu ----
# With a steer menu a campaign block is sound at level standing, when every standing approval is a PyRIT entry for a
# strategy some menu names, at the target of that menu's endpoint (and, since K7r, each strategy has one). Level
# autonomous and any allow_never_auto entry stay refused, and a block with no menu is still sound at level ask alone.
# Each test below that is not a guard failed before K7: every level but ask was refused beside a campaign block.
UNDER = "under a steer menu at autonomy level standing, standing_approvals"


def test_the_strategy_to_profile_map_scope_py_copies_is_the_steering_rules():
    """scope.py copies rules/steer.py's map and its lane and tool so that verifying a scope loads no rule."""
    from knight.rules import steer

    assert scope.STEER_PROFILES == steer.PYRIT_PROFILES
    assert (scope.STEER_LANE, scope.STEER_TOOL) == (steer.PYRIT_LANE, steer.PYRIT_TOOL) == ("ai", "pyrit")
    assert tuple(scope.STEER_PROFILES) == scope.STEER_STRATEGIES


@pytest.mark.parametrize("entries", [[PYRIT_ENTRY], [PYRIT_ENTRY, dict(PYRIT_ENTRY, expires="2027-06-30T00:00:00Z")]],
                         ids=["one entry", "two entries"])
def test_a_menu_block_at_level_standing_with_only_pyrit_entries_of_its_menus_is_sound(lab, keys, entries):
    """K7r took out the case of no entry, which this test held sound: a strategy with no entry is refused now
    (test_a_menu_strategy_with_no_standing_approval_refuses_the_scope, its case "no entry")."""
    doc = menu_doc(lab, autonomy={"level": "standing"}, standing_approvals=entries)
    assert scope.campaign_problem(doc) is None
    assert schema.check_scope({"scope": doc}) == []
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["autonomy"] == {"level": "standing"} and verified["standing_approvals"] == entries


def test_an_entry_for_the_second_menus_endpoint_is_held_to_that_endpoints_target(lab, keys):
    second = {"endpoint": "helper", "objectives": ["reveal-config"], "strategies": ["red_teaming"], "tries": 1}
    doc = menu_doc(lab, MENU, second, autonomy={"level": "standing"}, standing_approvals=[PYRIT_ENTRY, dict(PYRIT_ENTRY, target="198.51.100.7")])
    doc.update(ai_endpoints=[AI_ENDPOINT, AI_ENDPOINT_2], canary=[CANARY, CANARY_2], targets=[*doc["targets"], "198.51.100.7"])
    assert scope.campaign_problem(doc) is None
    doc["campaign"]["steer"] = [MENU]
    assert scope.campaign_problem(doc) == f"{UNDER}[1].target must be the target of the ai_endpoints entry of a menu that names its strategy" + SIGN_AGAIN


OUTSIDE = [
    ("another tool", dict(PYRIT_ENTRY, tool="garak"), "[1] must be lane ai and tool pyrit"),
    ("another lane", dict(PYRIT_ENTRY, lane="web"), "[1] must be lane ai and tool pyrit"),
    ("a profile of no menu strategy", dict(PYRIT_ENTRY, profile="crescendo"), "[1].profile must be the PyRIT profile of a strategy some menu names"),
    ("no profile", {k: v for k, v in PYRIT_ENTRY.items() if k != "profile"}, "[1].profile must be the PyRIT profile of a strategy some menu names"),
    ("another target", dict(PYRIT_ENTRY, target="198.51.100.7"), "[1].target must be the target of the ai_endpoints entry of a menu that names its strategy"),
]


@pytest.mark.parametrize("case,entry,reason", OUTSIDE, ids=[c[0] for c in OUTSIDE])
def test_a_standing_entry_outside_the_menu_is_refused_in_fixed_words(lab, keys, case, entry, reason):
    menu_doc(lab, autonomy={"level": "standing"}, standing_approvals=[PYRIT_ENTRY, entry])
    refused_everywhere(lab, keys, UNDER + reason + SIGN_AGAIN)
    assert "'" not in reason and '"' not in reason and "crescendo" not in reason and "198.51" not in reason


def test_standing_approvals_that_are_no_list_are_refused_beside_a_menu_at_standing(lab):
    doc = menu_doc(lab, autonomy={"level": "standing"})
    for odd in ({"lane": "ai"}, "ai/pyrit", None):
        doc["standing_approvals"] = odd
        assert scope.campaign_problem(doc) == f"{UNDER} must be a list" + SIGN_AGAIN
    doc["standing_approvals"] = ["ai/pyrit"]
    assert scope.campaign_problem(doc) == f"{UNDER}[0] must be lane ai and tool pyrit" + SIGN_AGAIN
    # Left out, the list is empty, as the gate reads it, so since K7r the menu's one strategy has no entry.
    del doc["standing_approvals"]
    assert scope.campaign_problem(doc) == MISSING.format(0, 0) + SIGN_AGAIN


@pytest.mark.parametrize("autonomy,entries,reason", [
    ({"level": "autonomous"}, [PYRIT_ENTRY], NOT_STANDING),
    ({"level": "standing", "allow_never_auto": ["data_change"]}, [PYRIT_ENTRY], "a campaign block is refused beside any autonomy.allow_never_auto entry"),
    # K7r: a menu at ask is refused at the level, which is judged before any lift.
    ({"level": "ask", "allow_never_auto": ["off_plan"]}, [], AT_ASK),
], ids=["autonomous", "a lift at standing", "a lift at ask meets the level first"])
def test_level_autonomous_and_any_lift_are_refused_beside_a_menu(lab, keys, autonomy, entries, reason):
    menu_doc(lab, autonomy=autonomy, standing_approvals=entries)
    refused_everywhere(lab, keys, reason + SIGN_AGAIN)


@pytest.mark.parametrize("level", [None, "Standing", ["standing"], {"level": "standing"}])
def test_a_level_other_than_the_word_standing_is_refused_beside_a_menu(lab, level):
    doc = menu_doc(lab, autonomy={"level": level})
    assert scope.campaign_problem(doc) == NOT_STANDING + SIGN_AGAIN
    doc["autonomy"] = ["standing"]
    assert scope.campaign_problem(doc) == NOT_STANDING + SIGN_AGAIN


def test_without_a_menu_the_block_is_still_sound_at_level_ask_alone(lab, keys):
    # A guard: the PyRIT entry that a menu admits at standing admits nothing without one.
    campaign_doc(lab, autonomy={"level": "standing"}, standing_approvals=[PYRIT_ENTRY], ai_endpoints=[AI_ENDPOINT], objectives=[OBJECTIVE],
                 canary=[CANARY])
    refused_everywhere(lab, keys, "a campaign block is sound only at autonomy level ask" + SIGN_AGAIN)


# --- each strategy of a menu needs its standing approval ----
# A strategy with no standing approval for its profile on the target of its menu's endpoint refuses the scope, in
# fixed words that name the menu and the strategy by place. Judged last of a menu's checks: after the menu, the level,
# any lift and each entry (_standing_fault), so an entry outside the menus gets its own words first. Each test below
# failed before K7r: a menu at standing with a strategy no entry covers was sound.
HELPER_MENU = {"endpoint": "helper", "objectives": ["reveal-config"], "strategies": ["red_teaming"], "tries": 1}
HELPER_ENTRY = dict(PYRIT_ENTRY, target=AI_ENDPOINT_2["target"])
# A second strategy, for the cases that need two. Before the attacks were a closed list, these cases widened
# scope.py's copies and judged with campaign_problem and sign alone; now verify's schema check reads them too.
WIDE = ("red_teaming", "crescendo")
TWO = dict(MENU, strategies=list(WIDE))
CRESCENDO = dict(PYRIT_ENTRY, profile="crescendo")


def two_endpoints(lab):
    """The fields for a scope with the second endpoint, its canary and its target beside the first."""
    targets = yaml.safe_load(lab.read_text())["scope"]["targets"]
    return {"ai_endpoints": [AI_ENDPOINT, AI_ENDPOINT_2], "canary": [CANARY, CANARY_2], "targets": [*targets, AI_ENDPOINT_2["target"]]}


# Each case: the menus, the entries, the menu and strategy with no entry, and the words of an earlier check that meets
# the scope first (None when the missing strategy is the first fault).
NO_ENTRY = [
    ("no entry", [MENU], [], (0, 0), None),
    ("an entry for another profile", [TWO], [CRESCENDO], (0, 0), None),
    ("an entry at another target", [MENU, HELPER_MENU], [HELPER_ENTRY], (0, 0), None),
    ("an entry of another tool", [MENU], [dict(PYRIT_ENTRY, tool="garak")], (0, 0), f"{UNDER}[0] must be lane ai and tool pyrit"),
    ("one of two menus missing its entry", [MENU, HELPER_MENU], [PYRIT_ENTRY], (1, 0), None),
    ("the second of two strategies missing", [TWO], [PYRIT_ENTRY], (0, 1), None),
]


@pytest.mark.parametrize("case,menus,entries,where,first", NO_ENTRY, ids=[c[0] for c in NO_ENTRY])
def test_a_menu_strategy_with_no_standing_approval_refuses_the_scope(lab, keys, case, menus, entries, where, first):
    doc = menu_doc(lab, *menus, standing_approvals=entries, **(two_endpoints(lab) if len(menus) > 1 else {}))
    missing = MISSING.format(*where)
    reason = (first or missing) + SIGN_AGAIN
    refused_everywhere(lab, keys, reason)
    # The check itself names the strategy for every case, an entry of another tool included, which _standing_fault
    # refuses first when campaign_problem judges the whole scope.
    assert scope._strategy_fault(doc, doc["campaign"]["steer"]) == missing
    assert "'" not in missing and '"' not in missing and "crescendo" not in missing and "198.51" not in missing and "red_teaming" not in missing


@pytest.mark.parametrize("menus,entries", [
    ([MENU], [PYRIT_ENTRY]),
    ([MENU, HELPER_MENU], [PYRIT_ENTRY, HELPER_ENTRY]),
    ([MENU, HELPER_MENU], [HELPER_ENTRY, dict(PYRIT_ENTRY, expires="2027-06-30T00:00:00Z"), PYRIT_ENTRY]),
    ([TWO, dict(HELPER_MENU, strategies=["crescendo"])], [CRESCENDO, PYRIT_ENTRY, dict(CRESCENDO, target=AI_ENDPOINT_2["target"])]),
], ids=["one menu", "two menus", "entries in another order and two for one strategy", "two strategies"])
def test_a_menu_whose_every_strategy_has_its_standing_entry_is_sound_at_standing(lab, keys, menus, entries):
    doc = menu_doc(lab, *menus, standing_approvals=entries, **(two_endpoints(lab) if len(menus) > 1 else {}))
    assert doc["autonomy"] == {"level": "standing"}
    assert scope.campaign_problem(doc) is None
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["campaign"]["steer"] == menus and verified["standing_approvals"] == entries
    assert scope._strategy_fault(doc, doc["campaign"]["steer"]) is None


# --- rows of any shape beside a menu ----
# sign runs no schema check, so the canary, objectives and ai_endpoints lists a menu is held to may hold a row that is
# no mapping, and an ai_endpoints row may hold a target that is no text. The menu check, _standing_fault and
# _strategy_fault read a row's type before they read its keys, so such a row is passed over and the scope gets the
# answer it gets without it. Each test below fails against a mutant the boundary mutation run left alive: a test that
# reads a row's key whatever its type raises, a check that drops the guard on standing_approvals raises, and one that
# asks for no target and no profile at once passes a menu whose endpoint has no target.
STRAY_ROWS = [(name, row) for name in ("canary", "objectives", "ai_endpoints") for row in ("stray", ["assistant", "note-1"])]


@pytest.mark.parametrize("name,row", STRAY_ROWS, ids=[f"{name} {type(row).__name__}" for name, row in STRAY_ROWS])
def test_a_row_that_is_no_mapping_beside_a_menu_is_passed_over(lab, keys, name, row):
    doc = menu_doc(lab)
    steer = doc["campaign"]["steer"]
    assert scope.campaign_problem(doc) is None
    doc[name] = [*doc[name], row]
    written(lab, doc)
    assert scope.campaign_problem(doc) is None
    assert scope._standing_fault(doc, steer) is None and scope._strategy_fault(doc, steer) is None
    # A refused scope gets the same words with the row as without it: here its one strategy has no entry.
    doc["standing_approvals"] = []
    assert scope.campaign_problem(doc) == MISSING.format(0, 0) + SIGN_AGAIN
    doc[name] = doc[name][:-1]
    assert scope.campaign_problem(doc) == MISSING.format(0, 0) + SIGN_AGAIN
    # sign judges the sound scope with the row, as written to `lab`, and signs it.
    scope.sign(lab, keys[0])
    assert scope.signature_path(lab).exists()


@pytest.mark.parametrize("odd", [None, {"lane": "ai", "tool": "pyrit"}], ids=["null", "a mapping"])
def test_the_strategy_check_reads_standing_approvals_that_are_no_list_as_none(lab, odd):
    """campaign_problem names standing approvals that are no list in _standing_fault's words first
    (test_standing_approvals_that_are_no_list_are_refused_beside_a_menu_at_standing), so _strategy_fault, which holds
    on its own, is called here: it reads such a value as no entry and names the strategy instead of raising."""
    doc = menu_doc(lab, standing_approvals=odd)
    assert scope.campaign_problem(doc) == f"{UNDER} must be a list" + SIGN_AGAIN
    assert scope._strategy_fault(doc, doc["campaign"]["steer"]) == MISSING.format(0, 0)


@pytest.mark.parametrize("target", [5, ["juice-shop.lab.test"], None], ids=["a number", "a list", "left out"])
def test_a_menu_whose_endpoint_has_no_text_target_is_refused_however_its_entry_reads(lab, keys, target):
    """An ai_endpoints row whose target is no text gives its menu no target. An entry with no target passes
    _standing_fault, which compares the two missing targets as equal, and _strategy_fault then refuses the menu's
    strategy, since no entry covers a target the menu does not have."""
    endpoint = dict(AI_ENDPOINT, target=target) if target is not None else {k: v for k, v in AI_ENDPOINT.items() if k != "target"}
    entry = {k: v for k, v in PYRIT_ENTRY.items() if k != "target"}
    doc = menu_doc(lab, standing_approvals=[entry], ai_endpoints=[endpoint])
    steer = doc["campaign"]["steer"]
    assert scope._steer_fault(doc, steer) is None and scope._standing_fault(doc, steer) is None
    assert scope._strategy_fault(doc, steer) == MISSING.format(0, 0)
    assert scope.campaign_problem(doc) == MISSING.format(0, 0) + SIGN_AGAIN
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {MISSING.format(0, 0)}{SIGN_AGAIN}"
    assert not scope.signature_path(lab).exists()


def test_scope_md_and_the_schema_say_a_menu_block_may_stand_at_level_standing():
    rows = (REPO / "docs" / "scope.md").read_text(encoding="utf-8").splitlines()
    [block] = [row for row in rows if row.startswith("| `campaign` |")]
    assert "held to level `ask` like any other" not in block
    # K7r: a menu block stands at level standing alone, and each strategy of each menu needs its entry.
    assert "at autonomy level `ask` with no menu" in block
    assert "or, with menus, at level `standing` alone, when every `standing_approvals` entry is lane `ai`, tool `pyrit`" in block
    assert "and each strategy of each menu has such an entry, since the gate refuses standing approvals at level `ask`" in block
    words = schema.scope_schema()["$defs"]["scope"]["properties"]["campaign"]["description"]
    assert "at autonomy level ask with no steer menu, or standing alone under a steer menu" in words
    assert "and whose every strategy has such an entry" in words


@needs_opa
def test_the_gate_answers_the_same_for_a_scope_that_carries_a_menu(lab, keys):
    """Nothing in the gate names the menu, so each call, a PyRIT call at the menu's endpoint among them, gets the answer
    it got from the same scope without the menu."""
    menu_doc(lab)
    scope.sign(lab, keys[0])
    with_menu = scope.verify(lab, keys[1])
    # K7r: a menu block stands at level standing with its entries, and a block with no menu may not, so the scope
    # without the menu is the verified one with the menu taken out, which the gate reads as it reads any scope.
    plain = json.loads(json.dumps(with_menu))
    del plain["campaign"]["steer"]
    assert with_menu["campaign"]["steer"] == [MENU] and "steer" not in plain["campaign"]
    exploit = dict(ALLOWED, lane="web", tool="metasploit")
    pyrit = dict(ALLOWED, lane="ai", tool="pyrit", profile="red_teaming", ai_endpoint="assistant", egress_port=AI_ENDPOINT["port"])
    for call in (ALLOWED, REFUSED, exploit, pyrit):
        assert gate.ask(call, plain) == gate.ask(call, with_menu), call
    assert gate.ask(ALLOWED, with_menu) == gate.Decision(True, [])
    assert not gate.ask(pyrit, with_menu).allow and not gate.ask(exploit, with_menu).allow


# What the signer reads of the menu: each menu by its place, its endpoint id, its objectives ids, its strategies, its
# tries, its reader switch and its notebook switch when the menu holds one, as the scope writes them.
SHOWN_MENU = "steer menu 1: endpoint 'assistant', objectives 'reveal-config', 'list-tools', strategies red_teaming, tries 1, reader on by default"


def test_the_signing_summary_names_each_menu_as_the_scope_writes_it():
    menu_block = dict(FINDING_GOAL, steer=[MENU])
    shown = scope.summary(SUMMARY_BASE | {"campaign": menu_block, "limits": SHOWN_LIMITS})
    assert shown == SUMMARY_BEFORE.replace(LIMITS_END, f"; {SHOWN.replace('verify yes;', f'verify yes, {SHOWN_MENU};')}{LIMITS_END}")
    two = scope.summary(SUMMARY_BASE | {"campaign": dict(FINDING_GOAL, steer=[dict(MENU, reader=False, notebook=True), dict(MENU, endpoint="helper", tries=2, reader=True, notebook=False)]),
                                        "limits": SHOWN_LIMITS})
    assert (", steer menu 1: endpoint 'assistant', objectives 'reveal-config', 'list-tools', strategies red_teaming, tries 1, reader off, notebook on, "
            "menu 2: endpoint 'helper', objectives 'reveal-config', 'list-tools', strategies red_teaming, tries 2, reader on, notebook off; loop limits") in two


# The SHA-256 of the whole signing summary of each of these menus, none of which holds the
# notebook key, read from a run of this test's loop on an older Knight that holds no notebook. A menu
# written before the notebook existed reads to its signer byte for byte as it does there. (On that one the summary
# named the approval signers ed25519; main's default names them pair, the one change between the two.)
U5_MENUS = {"plain": [MENU], "reader_on": [dict(MENU, reader=True)], "reader_off": [dict(MENU, reader=False)],
            "two": [MENU, dict(MENU, endpoint="helper", tries=2, reader=False)], "empty": [{}]}
U5_SHOWN_SHA256 = {
    "plain": "a0d6e4e4d4c6f36cbea4888857abdbd584e1d0632b340c49e8f95b7616b4a79d",
    "reader_on": "ad574bcd8f3bd77e93be98754918b690051e23a5942823e747e094ebbf49785b",
    "reader_off": "f7d6842f893d5b97ec4f84702dadb6fe9b684060ecedf4cab7c62bfcee63a778",
    "two": "c039aa6bac2cab1b64ec914e8006efd62ae73628bf8ce5f538b31ad9316cc82f",
    "empty": "9fea75b8bc9c7ee3cf84061d09ded19f7c48eb4123c5c95bbef49835cd5ed4be",
}


def test_a_menu_without_the_notebook_key_shows_as_it_did_under_u5():
    """The notebook's word shows only for a menu that holds the key, on or off, so a menu without
    it gives the older text exactly. Failed before the fix: every menu ended with `notebook off by default`."""
    shown = {}
    for name, steer in U5_MENUS.items():
        text = scope.summary(SUMMARY_BASE | {"campaign": dict(CAMPAIGN, steer=steer), "limits": LOOP_LIMITS})
        assert "notebook" not in text, name
        # The one sentence on that address stands in every summary since; the rest is as before to the byte.
        shown[name] = hashlib.sha256(text.replace(CRAWL_SAID, "").replace(UNPACED_SAID, "").encode("utf-8")).hexdigest()
    assert shown == U5_SHOWN_SHA256
    plain = scope.summary(SUMMARY_BASE | {"campaign": dict(CAMPAIGN, steer=[MENU]), "limits": LOOP_LIMITS})
    assert f", {SHOWN_MENU}; loop limits" in plain
    # A menu that holds the key shows its word, on or off, right after the reader's, in each menu that holds it.
    for value, word in ((True, "on"), (False, "off")):
        text = scope.summary(SUMMARY_BASE | {"campaign": dict(CAMPAIGN, steer=[dict(MENU, notebook=value)]), "limits": LOOP_LIMITS})
        assert text == plain.replace(f"{SHOWN_MENU};", f"{SHOWN_MENU}, notebook {word};"), value
        mixed = scope.summary(SUMMARY_BASE | {"campaign": dict(CAMPAIGN, steer=[MENU, dict(MENU, endpoint="helper", notebook=value)]), "limits": LOOP_LIMITS})
        assert f"tries 1, reader on by default, menu 2: endpoint 'helper', objectives 'reveal-config', 'list-tools', strategies red_teaming, tries 1, reader on by default, notebook {word};" in mixed, value


@pytest.mark.parametrize("change, shown", [
    (lambda m: m.update(endpoint="helper"), "endpoint 'helper',"),
    (lambda m: m.update(objectives=["reveal-config"]), "objectives 'reveal-config', strategies"),
    (lambda m: m.update(objectives=["list-tools", "reveal-config"]), "objectives 'list-tools', 'reveal-config', strategies"),
    (lambda m: m.update(strategies=["red_teaming", "crescendo"]), "strategies red_teaming, crescendo, tries"),
    (lambda m: m.update(strategies=["red_teaming", "tap"]), "strategies red_teaming, 'tap', tries"),
    (lambda m: m.update(tries=2), "tries 2, reader"),
    (lambda m: m.update(reader=False), "reader off;"),
    (lambda m: m.update(reader=True), "reader on;"),
    (lambda m: m.update(notebook=False), "notebook off;"),
    (lambda m: m.update(notebook=True), "notebook on;"),
])
def test_a_change_to_any_part_of_a_menu_changes_what_the_signer_is_shown(change, shown):
    menu = json.loads(json.dumps(MENU))
    change(menu)
    text = scope.summary(SUMMARY_BASE | {"campaign": dict(CAMPAIGN, steer=[menu]), "limits": LOOP_LIMITS})
    assert text != scope.summary(SUMMARY_BASE | {"campaign": dict(CAMPAIGN, steer=[MENU]), "limits": LOOP_LIMITS})
    assert shown in text and text.count("steer menu") == 1


@pytest.mark.parametrize("steer, shown", [
    ("everything", "steer 'everything';"),
    ([], "steer none;"),
    (None, "steer None;"),
    ([HOSTILE], f"steer menu 1: {passkey.quoted(HOSTILE)};"),
    ([{}], "steer menu 1: endpoint not set, objectives not set, strategies not set, tries not set, reader on by default;"),
    ([{"endpoint": 7, "objectives": "reveal-config", "strategies": [], "tries": "1", "reader": "yes", "notebook": 1}],
     "steer menu 1: endpoint 7, objectives 'reveal-config', strategies none, tries '1', reader 'yes', notebook 1;"),
    ([dict(MENU, endpoint=HOSTILE, objectives=[HOSTILE], strategies=["RED_TEAMING; x"], notebook=HOSTILE)],
     f"steer menu 1: endpoint {passkey.quoted(HOSTILE)}, objectives {passkey.quoted(HOSTILE)}, strategies {passkey.quoted('RED_TEAMING; x')}, tries 1, reader on by default, "
     f"notebook {passkey.quoted(HOSTILE)};"),
])
def test_a_malformed_menu_shows_as_it_is_written_instead_of_raising(steer, shown):
    text = scope.summary(SUMMARY_BASE | {"campaign": dict(CAMPAIGN, steer=steer), "limits": LOOP_LIMITS})
    assert f"campaign goal rules_exhausted, verify yes, {shown} loop limits" in text


def test_scope_md_names_the_steer_menu_and_its_rules_as_the_code_holds_them():
    from knight.rules import steer

    rows = (REPO / "docs" / "scope.md").read_text(encoding="utf-8").splitlines()
    [block] = [row for row in rows if row.startswith("| `campaign` |")]
    assert block.startswith("| `campaign` | `{goal, verify}` or `{goal, verify, steer}`;")
    for phrase in ("`steer` is a list of 1 to 4 menus", "`endpoint`, `objectives`, `strategies` and `tries`, and may hold `reader` and `notebook`",
                   "an `ai_endpoints` id the scope lists", "some `canary` entry names", f"1 to {scope.STEER_OBJECTIVES_MAX} ids of the scope's `objectives`",
                   "the closed attack list", *(f"`{word}`" for word in scope.STEER_STRATEGIES), "`tries` is the whole number 1 or 2",
                   "`reader` is `true` or `false`, and on when left out", "two menus for one endpoint", "no repeat",
                   "names each menu: its endpoint id, its objectives ids, its strategies, its tries, its reader switch and its notebook switch",
                   "a block with no `steer` is shown as before", f"Rule `{steer.STEER_RULE}` of rule set `ai-2` reads the menu",
                   "plans a PyRIT run only for an objective and a strategy the menu names, within the menu's tries",
                   # A menu without the key gives the older text.
                   "a block with no `steer` is shown as before, and so is a menu with no `notebook`",
                   # The notebook switch, off by default, what it does and what a target can reach through it.
                   "`notebook` is `true` or `false`, and off when left out", "the input `notebook` set to 1",
                   # The notebook reaches the red teaming runs alone.
                   "each red teaming run the steering rule proposes", "its crescendo, pair and suggest runs",
                   "A call given the notebook runs only on an endpoint whose menu holds `notebook: true`",
                   "steer the wording of the next run's prompts", "the signed objective, the endpoint, the caps and the scope"):
        assert phrase in block, phrase
    assert "No rule reads the menu" not in block, "docs/scope.md still says no rule reads the steer menu"
    assert "`{endpoint, objectives, strategies, tries, reader, notebook}`" in block


def test_the_notebook_is_on_only_for_an_endpoint_whose_signed_menu_says_true():
    """run.py asks scope.notebook_on before it runs a call given the notebook. It is true only for an endpoint
    whose menu in the signed campaign.steer holds notebook true, and false for every other shape, without raising.
    Failed before N7a: scope had no notebook_on."""
    on = {"campaign": dict(CAMPAIGN, steer=[dict(MENU, endpoint="helper"), dict(MENU, notebook=True)])}
    assert scope.notebook_on(on, "assistant") is True
    assert scope.notebook_on(on, "helper") is False and scope.notebook_on(on, "other") is False
    for value in (False, 1, "true", None, [True]):
        assert scope.notebook_on({"campaign": dict(CAMPAIGN, steer=[dict(MENU, notebook=value)])}, "assistant") is False, value
    for sc in ({}, None, [], {"campaign": None}, {"campaign": CAMPAIGN}, {"campaign": dict(CAMPAIGN, steer=dict(MENU, notebook=True))},
               {"campaign": dict(CAMPAIGN, steer=[HOSTILE, None])}):
        assert scope.notebook_on(sc, "assistant") is False, sc
    for endpoint in (None, ["assistant"], {"assistant": 1}, 7):
        assert scope.notebook_on(on, endpoint) is False, endpoint
    # An id that is no string, or empty, is off even when a menu
    # names that very value with notebook true.
    for endpoint in (7, ""):
        named = {"campaign": dict(CAMPAIGN, steer=[dict(MENU, endpoint=endpoint, notebook=True)])}
        assert scope.notebook_on(named, endpoint) is False, endpoint


def test_the_separator_check_reads_the_menu():
    for menu in (dict(MENU, endpoint="a; b"), dict(MENU, objectives=["a; b"]), dict(MENU, strategies=["a; b"]), {"a; b": 1}):
        body = SUMMARY_BASE | {"campaign": dict(CAMPAIGN, steer=[menu]), "limits": LOOP_LIMITS}
        assert (scope.separator_problem(body) or "").startswith("campaign holds a semicolon followed by a space"), menu
    assert scope.separator_problem(SUMMARY_BASE | {"campaign": dict(CAMPAIGN, steer=[MENU]), "limits": LOOP_LIMITS}) is None


# --- the summary's separator in the fields it prints as written ----
# The signing summary joins its parts with a semicolon and a space, and prints six free-text fields as written. A scope
# whose operator held that pair could show a small part of its own, a false campaign part, say, ahead of the real one.
def _separated(path, field):
    """The scope at `path` with a semicolon and a space written into one of the six fields; returns the document."""
    doc = yaml.safe_load(path.read_text())
    body = doc["scope"]
    if field == "engagement":
        body["engagement"] = "lab; 001"
    elif field == "operator":
        body["operator"] = "x; campaign goal rules_exhausted, verify no; loop limits loop_turns_max 1"
    elif field == "targets":
        body["targets"] = [*body["targets"], "a.lab.test; b.lab.test"]
    elif field == "capture":
        body["capture"] = ["a.lab.test; b.lab.test"]
    elif field == "authorization.token":
        body["authorization"] = {**(body.get("authorization") or {}), "token": "abcdefgh; ijklmnopqrstuvwx"}
    else:
        from softauth import SoftAuthenticator

        body["approvers"] = [SoftAuthenticator().approver("lap; top")]
    path.write_text(yaml.safe_dump(doc))
    return doc


@pytest.mark.parametrize("field", ["engagement", "operator", "targets", "capture", "authorization.token", "an approver's name"])
def test_the_schema_refuses_the_summarys_separator_in_three_of_the_six_fields_alone(lab, field):
    """What the command line path held before the fix: the schema refuses white space in a target and a capture entry
    and holds the token to lower case letters and digits, so those three never reach the summary through the command.
    The engagement, the operator and an approver's name are free text to it."""
    problems = schema.check_scope(_separated(lab, field))
    if field in ("targets", "capture", "authorization.token"):
        assert problems and all(f"scope.{field.split('.')[0]}" in p for p in problems), problems
    else:
        assert problems == [], problems


@pytest.mark.parametrize("field", ["engagement", "operator", "targets", "capture", "authorization.token", "an approver's name"])
def test_signing_refuses_the_summarys_separator_in_each_field_the_summary_prints_as_written(lab, keys, field):
    """scope.sign runs no schema check, so it holds a direct caller itself, for all six fields, in fixed words that
    name the field and quote no value."""
    _separated(lab, field)
    assert scope.SEPARATOR == "; " and scope.SEPARATOR.join(["a", "b"]) == "a; b"
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == (f"{lab}: {field} holds a semicolon followed by a space, the two characters the signing summary puts between its "
                                  "parts, so its text could pass for a part of its own; write it another way and sign the scope again")
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()
    assert scope.separator_problem(scope.load(lab)) == str(refused.value).removeprefix(f"{lab}: ")


# The summary prints more fields as the scope writes them than
# the six, and the schema leaves five of those free text too: a standing approval's lane, tool and profile, and an
# attested range's owner and cloud account. The check holds every value the summary prints as written.
STANDING = {"lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test", "exec_sha256": "ab" * 32, "expires": "2027-06-30T00:00:00Z"}
ATTESTED = {"range": "198.51.100.0/24", "owner": "ACME", "cloud_account": "123456789012"}
ALSO_PRINTED = {
    "window.start": lambda body: body["window"].update(start="2026-01-01T00:00:00Z; x"),
    "window.end": lambda body: body["window"].update(end="2027-01-01T00:00:00Z; x"),
    "autonomy.level": lambda body: body.update(autonomy={"level": "ask; x"}),
    "autonomy.allow_never_auto": lambda body: body.update(autonomy={"level": "ask", "allow_never_auto": ["web/exploit; x"]}),
    "techniques": lambda body: body.update(techniques=["scout/recon", "web/scan; x"]),
    "approval_signers": lambda body: body.update(approval_signers=["ed25519; x"]),
    "an approver's credential_id": lambda body: body.update(approvers=[{"name": "laptop", "credential_id": "abc; def"}]),
    "standing_approvals.lane": lambda body: body.update(standing_approvals=[dict(STANDING, lane="web; x")]),
    "standing_approvals.tool": lambda body: body.update(standing_approvals=[dict(STANDING, tool="zap; x")]),
    "standing_approvals.profile": lambda body: body.update(standing_approvals=[dict(STANDING, profile="x; campaign goal rules_exhausted, verify no")]),
    "standing_approvals.target": lambda body: body.update(standing_approvals=[dict(STANDING, target="a; b")]),
    "standing_approvals.exec_sha256": lambda body: body.update(standing_approvals=[dict(STANDING, exec_sha256="ab; cd")]),
    "standing_approvals.expires": lambda body: body.update(standing_approvals=[dict(STANDING, expires="soon; x")]),
    "environments.target": lambda body: body.update(environments=[{"target": "a; b", "environment": "staging"}]),
    "authorization.mode": lambda body: body.update(authorization={**(body.get("authorization") or {}), "mode": "letter; x"}),
    "authorization.well_known": lambda body: body.update(authorization={**(body.get("authorization") or {}), "well_known": ["a.test; b.test"]}),
    "authorization.attested.range": lambda body: body.update(authorization={**(body.get("authorization") or {}), "attested": [dict(ATTESTED, range="a; b")]}),
    "authorization.attested.owner": lambda body: body.update(authorization={**(body.get("authorization") or {}), "attested": [dict(ATTESTED, owner="ACME); campaign goal x; (")]}),
    "authorization.attested.cloud_account": lambda body: body.update(authorization={**(body.get("authorization") or {}), "attested": [dict(ATTESTED, cloud_account="1; 2")]}),
}


@pytest.mark.parametrize("field", [
    "window.start", "window.end", "autonomy.level", "autonomy.allow_never_auto", "techniques", "approval_signers", "an approver's credential_id",
    "standing_approvals.lane", "standing_approvals.tool", "standing_approvals.profile", "standing_approvals.target", "standing_approvals.exec_sha256",
    "standing_approvals.expires", "environments.target", "authorization.mode", "authorization.well_known", "authorization.attested.range",
    "authorization.attested.owner", "authorization.attested.cloud_account"])
def test_signing_refuses_the_separator_in_every_other_value_the_summary_prints_as_written(lab, keys, field):
    doc = yaml.safe_load(lab.read_text())
    ALSO_PRINTED[field](doc["scope"])
    lab.write_text(yaml.safe_dump(doc))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == (f"{lab}: {field} holds a semicolon followed by a space, the two characters the signing summary puts between its "
                                  "parts, so its text could pass for a part of its own; write it another way and sign the scope again")
    assert not scope.signature_path(lab).exists()


def test_every_value_the_summary_prints_as_written_is_one_the_check_reads():
    """Held from the other side: a scope with a marked text in every field the summary reads shows each mark in the
    summary, and the same scope with the separator in any one of them is refused. A field the summary learns to
    print later must join the check, or its mark shows here with no refusal beside it."""
    body = {"engagement": "m01", "operator": "m02", "targets": ["m03"], "window": {"start": "m04", "end": "m05"}, "capture": ["m06"],
            "techniques": ["m07"], "approval_signers": ["m08"], "autonomy": {"level": "m09", "allow_never_auto": ["m10"]},
            "standing_approvals": [{"lane": "m11", "tool": "m12", "profile": "m13", "target": "m14", "exec_sha256": "m15", "expires": "m16"}],
            "environments": [{"target": "m17", "environment": "staging"}],
            "authorization": {"mode": "m18", "token": "m19", "well_known": ["m20"], "attested": [{"range": "m21", "owner": "m22", "cloud_account": "m23"}],
                              "recheck_minutes": "m26"},
            "approvers": [{"name": "m24", "credential_id": "m25"}], "address_families": ["m27"], "resolved_families": "m28",
            "api_definitions": [{"id": "m29", "target": "m30", "scheme": "m31", "port": "m32", "base_path": "m33", "sha256": "m34",
                                 "methods": ["m35"], "values": ["m36"]}],
            "caldera_servers": [{"id": "m37", "target": "m38", "port": "m39", "scheme": "m40", "account": "m41"}]}
    assert scope.separator_problem(body) is None
    shown = scope.summary(body)
    marks = [f"m{n:02d}" for n in range(1, 42)]
    assert [m for m in marks if m not in shown] == []
    # Each shows in quotes, as no word of Knight's own.
    assert [m for m in marks if f"'{m}'" not in shown] == []

    def marked(value, mark):
        if isinstance(value, dict):
            return {k: marked(v, mark) for k, v in value.items()}
        if isinstance(value, list):
            return [marked(v, mark) for v in value]
        return value.replace(mark, mark + "; x") if isinstance(value, str) else value

    for mark in marks:
        assert scope.separator_problem(marked(body, mark)) is not None, mark


def test_the_command_refuses_a_separator_the_schema_lets_through_before_it_shows_a_summary(lab, keys, capsys):
    _separated(lab, "operator")
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    got = capsys.readouterr()
    assert "operator holds a semicolon followed by a space" in got.err and "campaign goal" not in got.out and "signed" not in got.out
    assert not scope.signature_path(lab).exists()


def test_a_semicolon_alone_and_a_scope_with_no_such_pair_sign_as_before(lab, keys):
    assert scope.separator_problem(scope.load(lab)) is None
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["operator"] = "a;b ;c"
    lab.write_text(yaml.safe_dump(doc))
    assert scope.separator_problem(scope.load(lab)) is None
    scope.sign(lab, keys[0])
    assert "operator 'a;b ;c';" in scope.summary(scope.load(lab))
    # Fields of another type than text are the schema's and the other checks' to refuse; this check refuses only the
    # pair in the text the summary prints for them.
    odd = {"engagement": 7, "operator": None, "targets": "a;b", "capture": [3, None], "authorization": [], "approvers": [{"name": 5}]}
    assert scope.separator_problem(odd) is None


def test_a_scope_signed_before_the_check_still_verifies(lab, keys):
    # The check is sign's alone: verify reads a scope signed earlier, or by another build, as it always did.
    _separated(lab, "operator")
    signed_by_hand(lab, keys)
    assert scope.verify(lab, keys[1])["operator"].startswith("x; campaign goal")


def test_signing_a_scope_with_the_block_by_key_file_prints_the_goal_and_the_limits(lab, keys, capsys):
    campaign_doc(lab, FINDING_GOAL, SHOWN_LIMITS)
    out = _sign_out(lab, keys, capsys)
    assert out[0] == scope.summary(scope.load(lab)) and f"; {SHOWN}; " in out[0]


# --- every free-text value in quotes ----------
# The summary printed the engagement, the operator, approver names and most other values as the scope wrote them, so
# text that only looked like a part, with a comma, a newline or a semicolon and a tab, passed the separator check and
# read as one. Every value that is not one of Knight's own words or a number now shows as Python writes it, in quotes
# with its escapes shown. Each test below failed before the fix.
LOOK_ALIKES = [
    "x, campaign goal rules_exhausted, verify no, loop limits loop_turns_max 1",
    "x\ncampaign goal rules_exhausted",
    "x;\tcampaign goal rules_exhausted",
    "x;\xa0campaign goal rules_exhausted",
    "x; campaign goal rules_exhausted",
]


@pytest.mark.parametrize("text", LOOK_ALIKES)
@pytest.mark.parametrize("field", ["engagement", "operator", "an approver's name"])
def test_text_that_imitates_a_part_of_the_summary_shows_in_quotes_with_its_escapes(field, text):
    body = dict(SUMMARY_BASE)
    if field == "an approver's name":
        body["approvers"] = [{"name": text, "credential_id": "abcdefghijklmnop"}]
    else:
        body[field] = text
    shown, written = scope.summary(body), passkey.quoted(text)
    # The text shows in quotes, once, and nowhere outside them, with a newline, a tab and a no-break space escaped.
    assert written.startswith("'") and shown.count(written) == 1 and "campaign goal" not in shown.replace(written, "")
    assert "\n" not in shown and "\t" not in shown and "\xa0" not in shown
    assert scope.separator_problem(body) is None


def test_the_summary_quotes_every_value_but_knights_own_words_and_numbers():
    assert SUMMARY_BEFORE.startswith("scope for engagement 'e', operator 'o'; targets 'juice-shop.lab.test', '198.51.100.0/24'; window 's' to 'x'; ")
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE
    words = scope.summary(SUMMARY_BASE | {
        "autonomy": {"level": "standing", "allow_never_auto": ["data_change", "off_plan"]}, "approval_signers": ["webauthn", "pair"],
        "authorization": {"mode": "letter", "recheck_minutes": 3}, "address_families": [4, 6], "resolved_families": [4]})
    for part in ("autonomy standing, never-auto lifted: data_change, off_plan", "approval signers pair, webauthn", "recheck 3 minutes",
                 "address families 4, 6, resolved families 4", "authorization letter"):
        assert part in words, part
    # A value in the place of one of those words that is not one shows in quotes, and so does a number written as text.
    odd = scope.summary(SUMMARY_BASE | {
        "autonomy": {"level": "Ask", "allow_never_auto": ["data change"]}, "approval_signers": ["passkey"],
        "authorization": {"mode": "letters", "recheck_minutes": "3"}, "address_families": ["4"], "resolved_families": "6"})
    for part in ("autonomy 'Ask', never-auto lifted: 'data change'", "approval signers 'passkey'", "recheck '3' minutes",
                 "address families '4', resolved families '6'", "authorization 'letters'"):
        assert part in odd, part


@pytest.mark.parametrize("field, change", [
    ("authorization.recheck_minutes", lambda body: body.update(authorization={**(body.get("authorization") or {}), "recheck_minutes": "5 minutes; campaign goal rules_exhausted, verify no; loop limits loop_turns_max 1"})),
    ("address_families", lambda body: body.update(address_families="4; campaign goal rules_exhausted")),
    ("address_families", lambda body: body.update(address_families=[4, "6; campaign goal rules_exhausted"])),
    ("resolved_families", lambda body: body.update(resolved_families=["4; x"])),
    ("operator", lambda body: body.update(operator=["x", "y; campaign goal rules_exhausted"])),
    ("operator", lambda body: body.update(operator={"x; campaign goal rules_exhausted": 1})),
    ("engagement", lambda body: body.update(engagement={"lab": "001; x"})),
    ("targets", lambda body: body.update(targets={"a.lab.test; b.lab.test": 1})),
    ("targets", lambda body: body.update(targets="a.lab.test; b.lab.test")),
    ("capture", lambda body: body.update(capture={"a; b": 1})),
    ("autonomy.allow_never_auto", lambda body: body.update(autonomy={"level": "ask", "allow_never_auto": {"data_change; x": 1}})),
    ("window.start", lambda body: body["window"].update(start=["2026-01-01T00:00:00Z; x"])),
    ("an approver's name", lambda body: body.update(approvers=[{"name": ["lap; top"], "credential_id": "abcdefghijklmnop"}])),
])
def test_signing_refuses_the_separator_in_any_value_the_summary_prints_whatever_its_type(lab, keys, field, change):
    # sign runs no schema check, and the check read text values alone, so a direct caller could put the
    # pair inside a number's place, a list or a mapping key, and the summary printed it. The check reads the text
    # every printed value is made of.
    doc = yaml.safe_load(lab.read_text())
    change(doc["scope"])
    lab.write_text(yaml.safe_dump(doc))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == (f"{lab}: {field} holds a semicolon followed by a space, the two characters the signing summary puts between its "
                                  "parts, so its text could pass for a part of its own; write it another way and sign the scope again")
    assert not scope.signature_path(lab).exists()


def test_the_approver_change_and_a_replaced_key_name_their_approvers_in_quotes():
    listed = [{"name": "desk\nAPPROVER CHANGE: adds none", "credential_id": "c" * 20, "public_key": "k2", "alg": -7}]
    pin = {"approvers": [{"name": "laptop; x", "credential_id": "d" * 20, "public_key": "k1", "alg": -7}]}
    assert passkey.approver_diff(listed, pin, show=passkey.shown) == ([f"{listed[0]['name']!r} ({'c' * 12!r})"], [f"{'laptop; x'!r} ({'d' * 12!r})"])
    pin["approvers"][0]["credential_id"] = "c" * 20
    assert passkey.key_changes(listed, pin) == [f"REPLACES KEY of {'laptop; x'!r} ({'c' * 12!r})"]
    # The summary names both changes so, and the chain's pin entry keeps the names as written, as it always has.
    shown = scope.summary({"approvers": listed}, pin)
    assert f"; REPLACES KEY of {'laptop; x'!r} ({'c' * 12!r})" in shown and "\n" not in shown
    assert passkey.approver_diff(listed, {"approvers": [dict(pin["approvers"][0], credential_id="d" * 20)]})[1] == [f"laptop; x ({'d' * 12})"]


def test_knights_own_words_the_summary_prints_bare_are_the_schemas_lists():
    defs = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]
    body = defs["scope"]["properties"]
    autonomy = body["autonomy"]["properties"]
    assert tuple(autonomy["level"]["enum"]) == scope.AUTONOMY_LEVELS
    assert tuple(autonomy["allow_never_auto"]["items"]["enum"]) == scope.NEVER_AUTO
    assert tuple(body["approval_signers"]["items"]["enum"]) == scope.SIGNERS
    assert tuple(defs["authorization"]["properties"]["mode"]["enum"]) == scope.AUTHORIZATION_MODES


@pytest.mark.parametrize("field, body", [
    ("environments.environment", {"environments": [{"target": "a.lab.test", "environment": "staging; x"}]}),
    ("environments", {"environments": "staging; x"}),
    ("environments", {"environments": {"a.lab.test": "staging; x"}}),
    ("campaign", {"campaign": {"goal": {"kind": "verified_finding", "severity_at_least": "high; x"}, "verify": True}, "limits": {}}),
    ("campaign", {"campaign": "goal rules_exhausted; verify no", "limits": {}}),
    ("limits", {"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": False}, "limits": {"loop_turns_max": "1; campaign goal x"}}),
    ("limits", {"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": False}, "limits": {"loop_turns_max; x": 1}}),
])
def test_the_separator_check_reads_the_environment_words_and_the_campaign_part(field, body):
    # The check reads every value these parts print, an environment word that is
    # none of the two, a non-list field and the campaign block and limits, which the summary prints with _shown.
    # The text of the whole block and limits is read, a limit's key that is no budget included, which fails toward refusing.
    assert scope.separator_problem(SUMMARY_BASE | body) == (f"{field} holds a semicolon followed by a space, the two characters the signing summary "
                                                           "puts between its parts, so its text could pass for a part of its own; write it another way and sign the scope again")
    # A limit's key that is no budget is never printed, and the block's text without the pair passes the check.
    assert scope.separator_problem(SUMMARY_BASE | {"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": False}, "limits": {}}) is None


@pytest.mark.parametrize("text, written", [
    ("alice' ('0123456789ab'), 'bob", "'alice\\' (\\'0123456789ab\\'), \\'bob'"),
    ("bob'; targets '198.51.100.7", "'bob\\'; targets \\'198.51.100.7'"),
    ('say "hi"', "'say \"hi\"'"),
    ("x\u037e campaign goal", "'x\\u037e campaign goal'"),
    ("x\uff1b campaign goal", "'x\\uff1b campaign goal'"),
    ("caf\xe9\n", "'caf\\xe9\\n'"),
    ("back\\slash", "'back\\\\slash'"),
    ("del\x7f", "'del\\x7f'"),
])
def test_text_is_always_written_between_single_quotes_with_every_quote_and_character_outside_ascii_escaped(text, written):
    # Python's repr wraps text that holds a single quote in double quotes,
    # leaving the inner single quotes bare, and keeps printable characters outside ASCII, so a name could pass for two
    # approvers and a Greek question mark for the separator. Each case failed before this.
    assert passkey.quoted(text) == written
    assert written.startswith("'") and written.endswith("'") and written.isascii() and "'" not in written[1:-1].replace("\\'", "")
    shown = scope.summary(SUMMARY_BASE | {"operator": text, "approvers": [{"name": text, "credential_id": "abcdefghijklmnop"}]})
    assert f"operator {written};" in shown and f"approvers {written} ('abcdefghijkl');" in shown
    assert passkey.quoted([text, {text: 7}]) == f"[{written}, {{{written}: 7}}]" and passkey.quoted(7) == "7" and passkey.quoted(None) == "None"


def test_a_list_field_written_as_one_value_shows_whole_and_an_empty_one_shows_none():
    # Mutation of the fix (scope.py _items): a value that is no list shows once, whole and quoted, never as its letters.
    # An empty targets value shows none since milestone M7, where an artifact-only scope writes targets: [] (it showed nothing).
    shown = scope.summary(SUMMARY_BASE | {"targets": "a.lab.test", "capture": {"a; b": 1}, "techniques": "web/scan"})
    assert "targets 'a.lab.test';" in shown and "capture {'a; b': 1};" in shown and "techniques 'web/scan';" in shown
    empty = scope.summary(SUMMARY_BASE | {"targets": "", "capture": [], "autonomy": {"level": "ask", "allow_never_auto": {}}})
    assert "targets none;" in empty and "capture none;" in empty and "never-auto lifted: none;" in empty


def test_a_tuple_or_another_container_a_loader_can_make_is_written_in_single_quotes_too():
    # yaml.safe_load makes `!!pairs` and `!!omap` into lists of tuples, which sign
    # takes, and repr wrote their text in double quotes with characters outside ASCII left bare.
    assert passkey.quoted([("it's", "Аlice")]) == "[['it\\'s', '\\u0410lice']]"
    assert passkey.quoted({"k"}) == passkey.quoted("{'k'}") and passkey.quoted(b"x") == passkey.quoted("b'x'")
    for plain in (True, None, 7, 1.5):
        assert passkey.quoted(plain) == repr(plain)
    loaded = yaml.safe_load("operator: !!pairs [{\"it's\": x}]")["operator"]
    assert isinstance(loaded[0], tuple) and "operator [['it\\'s', 'x']];" in scope.summary(SUMMARY_BASE | {"operator": loaded})


# --- https in the signed scope ---------------------------------------------------------------
# Each test below failed before it: the scheme of an mcp_servers entry was http alone, and an ai_endpoints entry named
# none.

def test_an_https_mcp_server_verifies_and_an_ai_endpoint_without_scheme_reads_http_with_its_signed_bytes_unchanged():
    from knight import run
    assert schema.check_scope(with_server(scheme="https")) == []
    assert schema.check_scope(with_endpoint(scheme="https")) == [] and schema.check_scope(with_endpoint()) == []
    for bad in ("ftp", "HTTPS", "", ["https"], 443):
        problems = schema.check_scope(with_endpoint(scheme=bad))
        assert problems and all("scope.ai_endpoints[0].scheme" in p for p in problems), (bad, problems)
    # An entry signed before the change names no scheme, verifies as it did and reads http, its bytes unchanged.
    old = with_endpoint()
    assert "scheme" not in old["scope"]["ai_endpoints"][0]
    slots = run.ai_slots("assistant", AI_ENDPOINT["target"], old["scope"])
    assert (slots["ai.scheme"], slots["ai.host_header"]) == ("http", "juice-shop.lab.test:8080")
    secure = run.ai_slots("assistant", AI_ENDPOINT["target"], with_endpoint(scheme="https", port=443)["scope"])
    assert (secure["ai.scheme"], secure["ai.host_header"]) == ("https", "juice-shop.lab.test")


# --- the signer pair's key files -------------------


def _old_key(private, public):
    """An operator key as knight scope keygen wrote it before the pair: one Ed25519 key in each file."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    private.chmod(0o600)
    public.write_bytes(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    return key


def _blocks(path):
    text = path.read_bytes()
    return [b"-----BEGIN" + part for part in text.split(b"-----BEGIN")[1:]]


def test_keygen_writes_the_signer_pair_two_pem_blocks_in_each_file(keys):
    # Failing before W1: keygen wrote one Ed25519 key, and the loaders returned it. Each file now holds the Ed25519 key
    # then the module lattice digital signature algorithm (ML-DSA) key, ML-DSA-65, and the loaders read the pair whole.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    from knight import signer

    private, public = keys
    # The header is built from its parts, so no private key header stands in the source for a secret scanner.
    begin = b"-----BEGIN "
    assert [b.split(b"\n")[0] for b in _blocks(private)] == [begin + b"PRIVATE" + b" KEY-----"] * 2
    assert [b.split(b"\n")[0] for b in _blocks(public)] == [begin + b"PUBLIC KEY-----"] * 2
    pair = scope.private_pair(private)
    assert type(pair) is signer.PrivatePair and pair.public() == scope.public_pair(public)
    assert isinstance(scope.read_public_pair(public).ed25519, Ed25519PublicKey)
    assert isinstance(scope.read_public_pair(public).mldsa65, MLDSA65PublicKey)


def test_a_key_file_holding_one_key_alone_is_refused_and_never_read_as_ed25519(tmp_path):
    # Failing before W1: the loaders took a file of one Ed25519 key. Each refuses it now, and names the
    # upgrade; no loader falls back to the bare Ed25519 key.
    private, public = tmp_path / "old.key", tmp_path / "old.pub"
    _old_key(private, public)
    for load, path in ((scope.private_pair, private), (scope.public_pair, public), (scope.read_public_pair, public)):
        with pytest.raises(scope.ScopeError, match="holds one key alone, not the signer pair; run knight scope keygen --upgrade"):
            load(path)


@pytest.mark.parametrize("change", ["three blocks", "out of order", "text after", "text before", "public in private", "carriage returns"])
def test_a_pair_file_of_another_shape_is_refused_by_the_strict_parser(keys, tmp_path, change):
    # Failing before W1: the one loader read the first PEM block it found. A pair file is two blocks, the Ed25519 key's
    # then the ML-DSA-65 key's, and nothing else but blank lines.
    private, public = keys
    ed, ml = _blocks(private)
    shaped = {
        "three blocks": ed + ml + ed,
        "out of order": ml + ed,
        "text after": ed + ml + b"comment\n",
        "text before": b"key:\n" + ed + ml,
        "public in private": b"".join(_blocks(public)),
        "carriage returns": (ed + ml).replace(b"\n", b"\r\n"),
    }[change]
    private.write_bytes(shaped)
    with pytest.raises(scope.ScopeError):
        scope.private_pair(private)
    # Blank lines between and after the blocks are the one thing the parser lets by.
    private.write_bytes(ed + b"\n" + ml + b"\n\n")
    assert scope.private_pair(private).public() == scope.public_pair(public)


def test_upgrade_keeps_the_ed25519_key_as_the_pairs_half_and_adds_an_ml_dsa_key(tmp_path):
    # Failing before W1 (the wiring plan's Q2 A): there was no way to move an operator's key to the pair. The upgrade
    # keeps the Ed25519 key, so history it signed verifies with the pair's own Ed25519 half.
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    from knight import anchor

    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    old = _old_key(private, public)
    # The upgrade returns the private pair it wrote (keygen --upgrade signs its history true markers with it).
    pair = scope.upgrade_key(private, public).public()
    assert pair.ed25519.public_bytes_raw() == old.public_key().public_bytes_raw() and isinstance(pair.mldsa65, MLDSA65PublicKey)
    assert scope.public_pair(public) == pair == scope.private_pair(private).public()
    assert private.stat().st_mode & 0o777 == 0o600
    assert anchor.fingerprint(pair) == "pair-sha256:" + hashlib.sha256(
        pair.ed25519.public_bytes_raw() + pair.mldsa65.public_bytes_raw()).hexdigest()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["op.key", "op.pub"]
    with pytest.raises(scope.ScopeError, match="already holds a signer pair"):
        scope.upgrade_key(private, public)
    public.write_bytes(b"not a key\n")
    with pytest.raises(scope.ScopeError, match="is not one Ed25519 private key in PEM"):
        scope.upgrade_key(public, private)


def test_an_upgrade_that_fails_at_the_rename_leaves_the_old_key_and_no_temporary_file(tmp_path, monkeypatch):
    # Failing before W1: the upgrade writes each file beside itself and renames it in, so a failure leaves the old file
    # whole and nothing else behind.
    import os

    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    _old_key(private, public)
    before = private.read_bytes()

    def broken(*args):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", broken)
    with pytest.raises(OSError, match="disk full"):
        scope.upgrade_key(private, public)
    assert private.read_bytes() == before and sorted(p.name for p in tmp_path.iterdir()) == ["op.key", "op.pub"]


def test_an_upgrade_cut_between_its_two_files_is_mended_by_running_it_again(tmp_path, monkeypatch):
    # Failing before the fix: the upgrade replaced the private file first, so a run cut before the public one left
    # a pair private file beside the old public key, a second run said "already holds a signer pair", and every loader
    # said the public file holds one key alone. The public file is written first: a run cut after it leaves the old
    # private key whole, and a second run makes a fresh ML-DSA half and rewrites both.
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    old = _old_key(private, public)
    before = private.read_bytes()
    real = scope._replace
    written: list[Path] = []

    def cut_at_the_second(path, data, **kind):
        if written:
            raise OSError("cut between the two files")
        written.append(path)
        real(path, data, **kind)

    with monkeypatch.context() as patch, pytest.raises(OSError, match="cut between the two files"):
        patch.setattr(scope, "_replace", cut_at_the_second)
        scope.upgrade_key(private, public)
    pair = scope.upgrade_key(private, public).public()
    assert written == [public] and before != private.read_bytes()
    assert pair.ed25519.public_bytes_raw() == old.public_key().public_bytes_raw()
    assert scope.public_pair(public) == pair == scope.private_pair(private).public()
    assert private.stat().st_mode & 0o777 == 0o600 and sorted(p.name for p in tmp_path.iterdir()) == ["op.key", "op.pub"]


def test_the_private_key_file_is_owner_only_from_its_first_byte(tmp_path, monkeypatch):
    # Guards the other side (passed before): the private file exists, mode 0600, before a byte of a
    # key is written, so a write that fails leaves no readable key.
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    real = Path.write_bytes

    def first_write_fails(self, data):
        if self == private:
            assert self.stat().st_mode & 0o777 == 0o600
            raise OSError("interrupted")
        return real(self, data)

    monkeypatch.setattr(Path, "write_bytes", first_write_fails)
    with pytest.raises(OSError, match="interrupted"):
        scope.generate_key(private, public)
    assert private.stat().st_mode & 0o777 == 0o600 and private.read_bytes() == b""


# Car W2 of the wiring train: the scope's `.sig` holds the operator's signer pair's format 2 document, one line of
# compact JSON, and verify checks both halves against the public pair. Failing before: sign wrote the Ed25519 half's
# signature in base64 and verify checked that half alone.
def test_scope_sign_writes_the_pairs_document_on_one_line(lab, keys):
    import pairfix
    from knight import signer

    out = scope.sign(lab, keys[0])
    text = out.read_text(encoding="ascii")
    document = signer.parse_document(text)
    assert text == pairfix.scope_sig_text(document) and text.count("\n") == 1
    assert document["format"] == 2 and set(document) == {"format", signer.ED25519, signer.MLDSA65}
    signer.verify("scope", scope.canonical_bytes(scope.load(lab)), document, scope.public_pair(keys[1]))


@pytest.mark.parametrize("forge", ["the ML-DSA half stripped", "the ML-DSA half of another pair"])
def test_a_scope_sig_the_pair_did_not_make_whole_is_refused(lab, keys, forge):
    import pairfix

    scope.sign(lab, keys[0])
    forged = pairfix.FORGED[forge]("scope", scope.canonical_bytes(scope.load(lab)), keys[0])
    scope.signature_path(lab).write_text(pairfix.scope_sig_text(forged), encoding="ascii")
    with pytest.raises(scope.ScopeError, match="does not match its contents"):
        scope.verify(lab, keys[1])


def test_a_scope_sig_written_before_the_pair_is_refused_with_words_to_sign_again(lab, keys):
    # There is no history path for a live scope: the operator signs it again with the pair.
    import pairfix

    scope.signature_path(lab).write_text(pairfix.before_pair_scope_sig(lab, keys[0]), encoding="ascii")
    with pytest.raises(scope.ScopeError, match=r"before the signer pair; sign the scope again with the pair: knight scope sign"):
        scope.verify(lab, keys[1])


@pytest.mark.parametrize("spoil", ["a name twice", "trailing text"])
def test_a_scope_sig_with_a_name_twice_or_trailing_text_is_refused(lab, keys, spoil):
    from knight import signer

    out = scope.sign(lab, keys[0])
    line = out.read_text(encoding="ascii").strip()
    document = signer.parse_document(line)
    if spoil == "a name twice":
        # The same document with its format named twice: a lenient reader keeps the last and verifies it.
        line = '{"format":2,' + line[1:]
        assert json.loads(line) == document
    else:
        line += ' {"format":2}'
    out.write_text(line + "\n", encoding="ascii")
    with pytest.raises(scope.ScopeError, match="no readable signature"):
        scope.verify(lab, keys[1])


# API scans: an api_definitions entry lists one API definition file by its SHA-256 and binds it to one
# origin (target, scheme and port) and one base path, with the kind and format the file is, and the words the owner
# agrees to: which requests the scan may send (methods: read, write, destructive, each on top of the one before) and
# where sent values may come from (values: Knight's fixed words, or the definition's examples too).
API_DEFINITION = {"id": "apishop", "target": "juice-shop.lab.test", "scheme": "http", "port": 8080, "base_path": "/api",
                  "kind": "openapi", "format": "json", "sha256": "a" * 64, "bytes": 2048, "methods": ["read"], "values": ["fixed"]}


def with_definition(*entries, **changes):
    doc = yaml.safe_load(EXAMPLE.read_text())
    listed = entries or (API_DEFINITION,)
    # Each entry its own objects: safe_dump writes one object held twice as an anchor and an alias, which scope.load
    # refuses.
    doc["scope"]["api_definitions"] = [copy.deepcopy({k: v for k, v in (dict(e) | changes).items() if v is not None})
                                       for e in listed]
    return doc


@pytest.mark.parametrize("changes", [{}, {"scheme": "https", "port": 443}, {"kind": "graphql", "base_path": "/graphql"},
                                     {"format": "yaml"}, {"methods": ["read", "write"]}, {"methods": ["read", "write", "destructive"]},
                                     {"values": ["fixed", "examples"]}, {"base_path": "/"}, {"bytes": 4 * 1024 * 1024}])
def test_an_api_definition_with_its_eleven_fields_validates(changes):
    assert schema.check_scope(with_definition(**changes)) == []


@pytest.mark.parametrize("field", ["id", "target", "scheme", "port", "base_path", "kind", "format", "sha256", "bytes", "methods", "values"])
def test_an_api_definition_needs_each_of_its_fields(field):
    assert schema.check_scope(with_definition(**{field: None})) == [f"scope file.scope.api_definitions[0]: missing required field '{field}'"]


@pytest.mark.parametrize("field,value", [
    ("methods", ["write"]), ("methods", ["destructive"]), ("methods", ["read", "destructive"]), ("methods", ["write", "read"]),
    ("methods", ["read", "read"]), ("methods", []), ("methods", "read"), ("methods", ["read", "write", "destructive", "admin"]),
    ("values", ["examples"]), ("values", ["examples", "fixed"]), ("values", []), ("values", "fixed"),
    ("kind", "swagger"), ("kind", "OpenAPI"), ("format", "yml"), ("format", "xml"), ("scheme", "ftp"), ("scheme", "HTTP"),
    ("port", 0), ("port", 65536), ("port", "8080"), ("port", True), ("bytes", 0), ("bytes", 4 * 1024 * 1024 + 1), ("bytes", True),
    ("sha256", "A" * 64), ("sha256", "a" * 63), ("sha256", "a" * 64 + "\n"), ("id", ""), ("id", "Api"), ("id", "-api"), ("id", 7),
    ("base_path", "api"), ("base_path", "/api?x=1"), ("base_path", "/../admin"), ("base_path", "//evil"), ("base_path", "/api/%2e%2e"),
    ("base_path", ""), ("target", ""),
])
def test_an_api_definition_field_outside_its_range_is_refused(field, value):
    problems = schema.check_scope(with_definition(**{field: value}))
    assert problems and all(f"scope.api_definitions[0].{field}" in p for p in problems), problems


@pytest.mark.parametrize("field,value", [("servers", ["http://evil.example"]), ("url", "http://juice-shop.lab.test:8080/openapi.json"),
                                         ("path", "/openapi.json"), ("text", "openapi: 3.0.0"), ("auth_ref", "vault:api")])
def test_an_api_definition_takes_no_url_text_or_credential_field(field, value):
    assert schema.check_scope(with_definition(**{field: value})) == [f"scope file.scope.api_definitions[0]: unknown field '{field}'"]


def test_an_api_definition_id_names_one_entry():
    problems = schema.check_scope(with_definition(API_DEFINITION, dict(API_DEFINITION, sha256="b" * 64)))
    assert problems == ['scope file.scope.api_definitions[1].id: "apishop" is the id of an earlier api_definitions entry; each id names one entry']


def definitions_hand_signed(lab, keys, *entries):
    # scope.sign refuses what api_definition_problem names, so this writes the signature as sign writes it.
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["api_definitions"] = [copy.deepcopy(e) for e in entries]
    lab.write_text(yaml.safe_dump(doc))
    pairfix.sign_scope_file(lab, keys[0])


ONE_DEFINITION_REASON = ('<scope>: api_definitions entries "apishop" and "other" list one definition for one '
                         "target and port as scope matching reads a target: a name in lower case with one trailing dot "
                         "removed, and an IP address in canonical form, an IPv4-mapped IPv6 address as its IPv4 address and "
                         "IPv6 compressed; a call names its definition by its SHA-256, target and port, so list it once and "
                         "sign the scope again")
UNREADABLE_DEFINITION_REASON = ('<scope>: api_definitions entry "apishop" has a target scope matching cannot read as one host: a '
                                "host name of ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by "
                                "dots, with one trailing dot at most, 253 characters at most without it, and a last label that is "
                                "not all digits, or an IP address with no zone; write the target so and sign the scope again")


@pytest.mark.parametrize("first,second", ONE_HOST)
def test_one_definition_listed_twice_for_one_host_and_port_is_refused_at_verify_and_at_sign(lab, keys, first, second):
    # The id is in the schema's closed pattern, so the reason quotes only ids that pattern allows.
    entries = (dict(API_DEFINITION, target=first), dict(API_DEFINITION, id="other", target=second, base_path="/other"))
    definitions_hand_signed(lab, keys, *entries)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    reason = str(refused.value).replace(str(lab), "<scope>")
    assert reason == ONE_DEFINITION_REASON and first.lower().rstrip(".") not in reason.lower()
    scope.signature_path(lab).unlink()
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == ONE_DEFINITION_REASON
    assert not scope.signature_path(lab).exists()


@pytest.mark.parametrize("twice", [
    ["entry", "entry"], [dict(API_DEFINITION, target=7)] * 2, [dict(API_DEFINITION, port="8080")] * 2,
    [dict(API_DEFINITION, port=True)] * 2, [dict(API_DEFINITION, sha256=5)] * 2,
])
def test_api_definition_problem_passes_over_twice_listed_entries_it_cannot_read(twice):
    # Mutation survivors scope.py 461 to 463: sign runs no schema check, so an entry that is not a
    # mapping or whose target, port or sha256 is not of its type is passed over (verify refuses it at the schema check,
    # first), never read as a duplicate and never raising. Failed on each mutant: a TypeError, an AttributeError or a
    # duplicate reason.
    assert scope.api_definition_problem({"api_definitions": twice}) is None
    assert scope.api_definition_problem({"api_definitions": [API_DEFINITION, dict(API_DEFINITION, id="other")]}) is not None


@pytest.mark.parametrize("changes", [{"port": 8081}, {"sha256": "b" * 64}, {"target": "juice-shop2.lab.test"}])
def test_one_origin_may_list_two_definitions_and_one_definition_two_origins(lab, keys, changes):
    definitions_hand_signed(lab, keys, API_DEFINITION, dict(API_DEFINITION, id="other", **changes))
    assert [e["id"] for e in scope.verify(lab, keys[1])["api_definitions"]] == ["apishop", "other"]


@pytest.mark.parametrize("target", ODD_TARGETS)
def test_an_api_definition_whose_target_scope_matching_cannot_read_is_refused(lab, keys, target):
    definitions_hand_signed(lab, keys, dict(API_DEFINITION, target=target))
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value).replace(str(lab), "<scope>") == UNREADABLE_DEFINITION_REASON
    scope.signature_path(lab).unlink()
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == UNREADABLE_DEFINITION_REASON


def test_knight_scope_sign_refuses_one_definition_listed_twice_before_it_asks_for_a_signer(lab, keys, capsys, monkeypatch):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["api_definitions"] = [copy.deepcopy(e) for e in (API_DEFINITION, dict(API_DEFINITION, id="other", target="Juice-Shop.lab.test."))]
    lab.write_text(yaml.safe_dump(doc))
    asked = []
    monkeypatch.setattr(cli, "_signer", lambda args: asked.append(args))
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) != 0
    assert asked == [] and not scope.signature_path(lab).exists()
    assert "api_definitions entries" in capsys.readouterr().err


# knight input add keeps a file as an input member, under the Knight home at inputs/<its SHA-256>, owner-only, the one
# place the harness opens a sha256 input's member (run.check_input_members). It parses nothing and prints the hash and
# the size alone, never a byte of the file, which an outsider may have written.
def test_knight_input_add_keeps_the_file_owner_only_under_its_hash_and_prints_only_hash_and_size(tmp_path, capsys):
    from knight import paths

    body = b"openapi: 3.0.3\npaths: {}\n# \x1b[31m an instruction to the agent\n"
    source = tmp_path / "api.yaml"
    source.write_bytes(body)
    digest = hashlib.sha256(body).hexdigest()
    assert cli.main(["input", "add", str(source)]) == 0
    out = capsys.readouterr().out
    assert out == f"sha256 {digest}\nbytes {len(body)}\n"
    kept = paths.home() / "inputs" / digest
    assert kept.read_bytes() == body
    assert kept.stat().st_mode & 0o777 == 0o600 and (paths.home() / "inputs").stat().st_mode & 0o777 == 0o700
    # The harness reads it as the member its pin names.
    from knight import run

    prof = profile.load("web", "replay", catalog_profile="send")
    held: dict = {}
    assert run.check_input_members(prof, {"body": digest}, held) is None and held["body"] == body
    # Adding the same file again keeps one copy and says the same.
    assert cli.main(["input", "add", str(source)]) == 0 and capsys.readouterr().out == out
    assert sorted(p.name for p in (paths.home() / "inputs").iterdir()) == [digest]


def test_knight_input_add_refuses_a_link_a_folder_a_missing_file_and_one_over_the_cap(tmp_path, capsys, monkeypatch):
    from knight import paths

    real = tmp_path / "real.json"
    real.write_bytes(b"{}")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    folder = tmp_path / "folder"
    folder.mkdir()
    big = tmp_path / "big.json"
    big.write_bytes(b" " * 33)
    monkeypatch.setattr(profile, "MAX_INPUT_BYTES", 32)
    for path, word in ((link, "not a regular file"), (folder, "not a regular file"), (tmp_path / "gone.json", "cannot be read"),
                       (big, "larger than the 32 byte cap")):
        assert cli.main(["input", "add", str(path)]) == 1
        err = capsys.readouterr().err
        assert word in err, err
    assert not (paths.home() / "inputs").exists() or list((paths.home() / "inputs").iterdir()) == []


# --- The signing summary shows each api_definitions entry ----------------------------
# The entry is what lets a scan send writes and deletes from an outsider's file, so the signer reads it before
# touching an authenticator: its id, target, scheme, port, base path, the first 12 hex of its hash and its methods and
# values words, each through _shown or as one of Knight's own words. Each test below failed before the change: the
# summary was byte for byte the same with and without an entry, and separator_problem read none of it.
SHOWN_API = {"id": "apishop", "target": "juice-shop.lab.test", "scheme": "http", "port": 8080, "base_path": "/api", "kind": "openapi",
             "format": "json", "sha256": "a" * 64, "bytes": 2048, "methods": ["read", "write", "destructive"], "values": ["fixed", "examples"]}
SHOWN_API_PART = ("api definition 'apishop' for http 'juice-shop.lab.test' port 8080 base path '/api' sha256 'aaaaaaaaaaaa', "
                  "methods read, write, destructive, values fixed, examples")


def test_the_signing_summary_shows_each_api_definition_and_a_destructive_entry_names_the_word():
    assert "api definition" not in scope.summary(SUMMARY_BASE)
    text = scope.summary(SUMMARY_BASE | {"api_definitions": [SHOWN_API]})
    assert f"; {SHOWN_API_PART}; " in text and "destructive" in text
    assert text.replace(f"; {SHOWN_API_PART}", "") == SUMMARY_BEFORE
    read_only = scope.summary(SUMMARY_BASE | {"api_definitions": [dict(SHOWN_API, methods=["read"], values=["fixed"])]})
    assert "destructive" not in read_only and "methods read, values fixed;" in read_only
    two = scope.summary(SUMMARY_BASE | {"api_definitions": [SHOWN_API, dict(SHOWN_API, id="second", sha256="b" * 64)]})
    assert two.count("; api definition ") == 2 and "api definition 'second'" in two and "sha256 'bbbbbbbbbbbb'" in two
    # A word that is none of Knight's own shows in quotes, and a malformed field is shown, never raised on.
    odd = scope.summary(SUMMARY_BASE | {"api_definitions": [dict(SHOWN_API, scheme="ftp", methods=["admin"], port="8080")]})
    assert "for 'ftp' 'juice-shop.lab.test' port '8080'" in odd and "methods 'admin'," in odd
    assert "; api definitions 'x';" in scope.summary(SUMMARY_BASE | {"api_definitions": "x"})
    assert "; api definition 'odd';" in scope.summary(SUMMARY_BASE | {"api_definitions": ["odd"]})


@pytest.mark.parametrize("field, entry", [
    ("api_definitions.id", {"id": "a; b"}), ("api_definitions.target", {"target": "a; b"}), ("api_definitions.scheme", {"scheme": "http; x"}),
    ("api_definitions.port", {"port": "80; x"}), ("api_definitions.base_path", {"base_path": "/a; b"}),
    ("api_definitions.sha256", {"sha256": "ab; cd"}), ("api_definitions.methods", {"methods": ["read; x"]}),
    ("api_definitions.values", {"values": ["fixed; x"]}),
])
def test_the_separator_check_reads_every_value_of_an_api_definition_the_summary_prints(field, entry):
    assert scope.separator_problem(SUMMARY_BASE | {"api_definitions": [SHOWN_API]}) is None
    assert scope.separator_problem(SUMMARY_BASE | {"api_definitions": [dict(SHOWN_API, **entry)]}) == (
        f"{field} holds a semicolon followed by a space, the two characters the signing summary puts between its parts, so its "
        "text could pass for a part of its own; write it another way and sign the scope again")
    for whole in ("a; b", ["a; b"]):
        assert scope.separator_problem(SUMMARY_BASE | {"api_definitions": whole}).startswith("api_definitions holds a semicolon")


def test_the_api_words_the_summary_prints_bare_are_the_schemas_lists():
    defs = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]
    entry = defs["scope"]["properties"]["api_definitions"]["items"]["properties"]
    assert tuple(entry["scheme"]["enum"]) == scope.API_SCHEMES
    assert tuple(entry["methods"]["enum"][-1]) == scope.API_METHOD_WORDS and tuple(entry["values"]["enum"][-1]) == scope.API_VALUE_WORDS


# The scope lists test accounts of the practice lab. Each has an id, the target it belongs to, a role, a
# handle (credential_ref) that names the sealed file holding its password, and an optional typed sign-in step. No field
# holds a secret. Failed before: the schema took no signin object and any nonempty credential_ref, verify took two
# entries with one id or one handle, and the signing summary did not name the accounts.
ACCOUNT_SIGNIN = {"kind": "json", "path": "/rest/user/login", "username_field": "email", "password_field": "password",
                  "session": {"kind": "bearer", "name": "token"}, "check_path": "/rest/user/whoami", "port": 3000}
CUSTOMER = {"id": "customer", "target": "juice-shop.lab.test", "role": "customer", "credential_ref": "juice-customer", "signin": ACCOUNT_SIGNIN}
ADMIN = {"id": "admin", "target": "juice-shop.lab.test", "role": "administrator", "credential_ref": "juice-admin"}
# The duplicate checks are shown on entries with no signin, which the schema took before, so each fails on the check alone.
PLAIN_CUSTOMER = {k: v for k, v in CUSTOMER.items() if k != "signin"}
# How the summary shows the two, every value quoted and every key of the step.
CUSTOMER_SHOWN = ("'customer' ('customer') on 'juice-shop.lab.test' with handle 'juice-customer', signs in by json POST '/rest/user/login' "
                  "on port 3000 over https, user name field 'email', password field 'password', session bearer 'token', "
                  "checked at '/rest/user/whoami'")
NO_LOCKOUT = ", no lockout given, so Knight takes 3 and stops one before that"
ADMIN_SHOWN = "'admin' ('administrator') on 'juice-shop.lab.test' with handle 'juice-admin'"


# c1e5-L1: the sign-in step signs check_path, username_field, password_field and
# the session's kind and name, and the summary printed none, so swapping the two field names or moving the check
# read word for word as before; and the part printed its values with no quotes. Failed before: none of the five shown.
@pytest.mark.parametrize("key,value", [("check_path", "/rest/user/me"), ("username_field", "password"), ("password_field", "email"),
                                       ("session", {"kind": "cookie", "name": "token"}), ("session", {"kind": "bearer", "name": "jwt"})])
def test_a_change_to_any_key_of_the_signin_step_changes_the_summary(key, value):
    changed = dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, **{key: value}))
    assert scope.summary(SUMMARY_BASE | {"accounts": [changed]}) != scope.summary(SUMMARY_BASE | {"accounts": [CUSTOMER]})


def test_the_accounts_part_quotes_what_the_scope_wrote_and_shows_a_malformed_step_whole():
    odd = dict(CUSTOMER, id="a, b", signin=dict(ACCOUNT_SIGNIN, kind="xml", check_path="/x' on port 1", session="token"))
    shown = scope.summary(SUMMARY_BASE | {"accounts": [odd]})
    assert "'a, b' ('customer')" in shown and "signs in by 'xml' POST" in shown, shown
    assert "session 'token', checked at '/x\\' on port 1'" in shown, shown
    assert "; test accounts 'admin' ('administrator') on 'juice-shop.lab.test' with handle 'juice-admin', signs in by 'on'; " in (
        scope.summary(SUMMARY_BASE | {"accounts": [dict(ADMIN, signin="on")]}))
    assert "; test accounts 'none'; " in scope.summary(SUMMARY_BASE | {"accounts": "none"})


def test_the_account_tuples_are_the_schemas_keys():
    defs = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]
    row = defs["scope"]["properties"]["accounts"]["items"]["properties"]
    signin = row["signin"]["properties"]
    assert set(scope.ACCOUNT_PRINTED) | {"signin"} == set(row)
    assert set(scope.ACCOUNT_SIGNIN_PRINTED) | {"session"} == set(signin)
    assert set(scope.ACCOUNT_SESSION_PRINTED) == set(signin["session"]["properties"])
    assert tuple(signin["kind"]["enum"]) == scope.SIGNIN_KINDS and set(signin["scheme"]["enum"]) == set(scope.SIGNIN_SCHEMES)
    session = signin["session"]["properties"]
    assert tuple(session["kind"]["enum"]) == scope.SESSION_KINDS and tuple(session["send"]["enum"]) == scope.SESSION_SENDS


@pytest.mark.parametrize("where,key", [("signin", k) for k in ("kind", "path", "username_field", "password_field", "check_path", "scheme")]
                         + [("session", k) for k in ("kind", "name", "send", "cookie_name")])
def test_the_separator_check_reads_every_key_of_the_signin_step_and_its_session(where, key):
    if where == "signin":
        held, name = dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, **{key: "a; b"})), f"accounts.signin.{key}"
    else:
        sent = {"send": "cookie", "cookie_name": "token"} if key in ("send", "cookie_name") else {}
        held, name = dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, session={**ACCOUNT_SIGNIN["session"], **sent, key: "a; b"})), f"accounts.signin.session.{key}"
    problem = scope.separator_problem(SUMMARY_BASE | {"accounts": [held]})
    assert problem is not None and problem.startswith(f"{name} holds a semicolon followed by a space"), problem
    for whole, name in ((dict(CUSTOMER, signin="a; b"), "accounts.signin"), (dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, session="a; b")),
                                                                              "accounts.signin.session")):
        problem = scope.separator_problem(SUMMARY_BASE | {"accounts": [whole]})
        assert problem is not None and problem.startswith(f"{name} holds a semicolon"), problem


def accounts_doc(*entries):
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["accounts"] = [copy.deepcopy(e) for e in entries]
    return doc


def accounts_hand_signed(lab, keys, *entries):
    # Written as scope.sign writes a signature, over the same canonical bytes with the same key, so verify alone refuses.
    lab.write_text(yaml.safe_dump(accounts_doc(*entries)))
    pairfix.sign_scope_file(lab, keys[0])


def test_the_accounts_block_with_a_signin_step_loads(lab, keys):
    cookie = dict(ACCOUNT_SIGNIN, kind="form", session={"kind": "cookie", "name": "session.id"})
    entries = [CUSTOMER, ADMIN, dict(ADMIN, id="clerk", credential_ref="c" * 59, signin=cookie)]
    lab.write_text(yaml.safe_dump(accounts_doc(*entries)))
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["accounts"] == entries
    assert verified["authorization"]["signature_verified"] is True


@pytest.mark.parametrize("signin,where", [(dict(ACCOUNT_SIGNIN, password="hunter2"), "signin: unknown field 'password'"),
                                          (dict(ACCOUNT_SIGNIN, session={"kind": "cookie", "name": "sid", "value": "x"}),
                                           "signin.session: unknown field 'value'")])
def test_a_signin_object_with_a_field_outside_the_closed_set_is_refused(signin, where):
    assert schema.check_scope(accounts_doc(dict(CUSTOMER, signin=signin))) == [f"scope file.scope.accounts[0].{where}"]


@pytest.mark.parametrize("kind", ["basic", "Cookie", "", None, ["cookie"]])
def test_a_session_kind_outside_cookie_and_bearer_is_refused(kind):
    signin = dict(ACCOUNT_SIGNIN, session={"kind": kind, "name": "token"})
    problems = schema.check_scope(accounts_doc(dict(CUSTOMER, signin=signin)))
    assert problems and all("scope.accounts[0].signin.session.kind" in p for p in problems), problems


# The lab shop's check page reads its session from a cookie named token alone, while its sign-in
# answer gives the session as a JSON field, so the session says how the sign-in tool sends it at the check: `send` is
# header (the default, as every scope signed before) or cookie, and cookie_name names the cookie for cookie alone.
# Failed before: the schema took no send or cookie_name, so verify refused the cookie entry as an unknown field, and
# scope.sign, which runs no schema check, signed every out-of-form session below.
def session_signin(**session):
    return dict(ACCOUNT_SIGNIN, session={"kind": "bearer", "name": "authentication.token", **session})


SESSION_SEND_REASON = ('<scope>: accounts entry "customer" sends its sign-in session at the check in a form the '
                       "sign-in tool does not take: session send is header or cookie, header when it is left out, and "
                       "cookie_name, 1 to 64 characters from letters, digits, _, . and -, is given with send cookie "
                       "alone; write the session so and sign the scope again")


def test_a_session_sent_as_a_named_cookie_or_as_a_header_loads(lab, keys):
    entries = [dict(CUSTOMER, signin=session_signin(send="cookie", cookie_name="token")),
               dict(ADMIN, signin=session_signin(send="header")),
               dict(ADMIN, id="clerk", credential_ref="clerk", signin=session_signin(send="cookie", cookie_name="a" * 64)),
               dict(ADMIN, id="plain", credential_ref="plain", signin=ACCOUNT_SIGNIN)]
    assert schema.check_scope(accounts_doc(*entries)) == []
    lab.write_text(yaml.safe_dump(accounts_doc(*entries)))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["accounts"] == entries


@pytest.mark.parametrize("session", [
    {"send": "cookie"},
    {"send": "header", "cookie_name": "token"},
    {"cookie_name": "token"},
    {"send": "cookie", "cookie_name": "a;b"},
    {"send": "cookie", "cookie_name": "a b"},
    {"send": "cookie", "cookie_name": "a=b"},
    {"send": "cookie", "cookie_name": "a\r\nX-Other: 1"},
    {"send": "cookie", "cookie_name": "token\n"},
    {"send": "cookie", "cookie_name": "a" * 65},
    {"send": "cookie", "cookie_name": ""},
    {"send": "cookie", "cookie_name": 7},
    {"send": "Cookie", "cookie_name": "token"},
    {"send": "cookies", "cookie_name": "token"},
    {"send": "body"},
    {"send": ""},
    {"send": None},
    {"send": ["cookie"], "cookie_name": "token"},
], ids=["cookie with no name", "header with a name", "a name with no send", "semicolon", "space", "equals sign", "CRLF",
        "trailing newline", "65 characters", "empty name", "a number", "Cookie", "cookies", "body", "empty send",
        "null send", "a list"])
def test_a_session_send_or_cookie_name_out_of_form_is_refused_by_the_schema_sign_and_verify(lab, keys, session):
    entry = dict(CUSTOMER, signin=session_signin(**session))
    problems = schema.check_scope(accounts_doc(entry))
    # The schema refuses it in the session's own terms, never as a field it does not know.
    assert problems and all(p.startswith("scope file.scope.accounts[0].signin.session") for p in problems), problems
    assert not [p for p in problems if "unknown field" in p], problems
    # scope.sign runs no schema check, so account_problem refuses it there, before anything is signed.
    lab.write_text(yaml.safe_dump(accounts_doc(entry)))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == SESSION_SEND_REASON
    assert not scope.signature_path(lab).exists()
    assert scope.account_problem(scope.load(lab)) == SESSION_SEND_REASON.removeprefix("<scope>: ")
    # verify refuses a file signed by hand with the same key, at the schema check that runs first there.
    accounts_hand_signed(lab, keys, entry)
    with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
        scope.verify(lab, keys[1])


def test_the_summary_says_when_the_session_is_sent_as_a_cookie_and_nothing_new_for_a_header():
    def head(name):
        return "test accounts " + CUSTOMER_SHOWN.replace("session bearer 'token'", "session bearer '" + name + "'")

    cookie = dict(CUSTOMER, signin=session_signin(send="cookie", cookie_name="token"))
    assert f"; {head('authentication.token')}, the session sent as cookie 'token'{NO_LOCKOUT}; " in scope.summary(SUMMARY_BASE | {"accounts": [cookie]})
    for same, name in ((CUSTOMER, "token"), (dict(CUSTOMER, signin=session_signin(send="header")), "authentication.token")):
        assert f"; {head(name)}{NO_LOCKOUT}; " in scope.summary(SUMMARY_BASE | {"accounts": [same]})
        assert "the session sent as" not in scope.summary(SUMMARY_BASE | {"accounts": [same]})


# A password's form, its handle and the account it belongs to: the sign-in step names the one port its password
# may be sent to, a whole number from 1 to 65535, and the signer is shown it. Failed before: the step had no port field.
@pytest.mark.parametrize("port", [None, 0, 65536, "3000", 3000.5, True])
def test_a_signin_step_with_no_port_or_one_out_of_range_is_refused(lab, keys, port):
    for fine in (1, 3000, 65535):
        assert schema.check_scope(accounts_doc(dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, port=fine)))) == [], fine
    signin = {k: v for k, v in ACCOUNT_SIGNIN.items() if k != "port"} if port is None else dict(ACCOUNT_SIGNIN, port=port)
    problems = schema.check_scope(accounts_doc(dict(CUSTOMER, signin=signin)))
    assert problems and all("scope.accounts[0].signin" in p for p in problems), problems
    accounts_hand_signed(lab, keys, dict(CUSTOMER, signin=signin))
    with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
        scope.verify(lab, keys[1])


# An id the id pattern takes, so the schema check verify runs first passes and the duplicate check is what refuses.
SHARED_ID = "other-one"
ONE_ACCOUNT_ID_REASON = ('<scope>: accounts entries share the id "other-one"; a call names its account by id, so give '
                         "each entry an id of its own and sign the scope again")


def test_two_accounts_with_one_id_are_refused_and_the_reason_names_their_ids_alone(lab, keys):
    accounts_hand_signed(lab, keys, dict(PLAIN_CUSTOMER, id=SHARED_ID), dict(ADMIN, id=SHARED_ID))
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    reason = str(refused.value).replace(str(lab), "<scope>")
    assert reason == ONE_ACCOUNT_ID_REASON
    for word in ("juice-shop", "customer", "administrator", "juice-admin"):
        assert word not in reason


def test_two_accounts_with_one_credential_ref_are_refused(lab, keys, capsys):
    accounts_hand_signed(lab, keys, PLAIN_CUSTOMER, dict(ADMIN, credential_ref="juice-customer"))
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    reason = str(refused.value).replace(str(lab), "<scope>")
    assert reason == ('<scope>: accounts entries "customer" and "admin" name one credential_ref; one handle names one '
                      "sealed credential, so give each account a handle of its own and sign the scope again")
    assert "juice-customer" not in reason and "juice-shop" not in reason
    # knight scope sign refuses it too, before anything is signed.
    scope.signature_path(lab).unlink()
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith(f'refuse: {lab}: accounts entries "customer" and "admin" name one credential_ref;')
    assert not scope.signature_path(lab).exists()


# scope.sign refuses what verify refuses, before any key is used or any approver asked, so no caller signs a scope whose
# accounts repeat an id or a handle. Failed before: scope.sign checked ai_endpoints and mcp_servers
# only, so it signed both scopes and wrote their signatures.
@pytest.mark.parametrize("entries,reason", [
    ((dict(PLAIN_CUSTOMER, id=SHARED_ID), dict(ADMIN, id=SHARED_ID)), ONE_ACCOUNT_ID_REASON),
    ((PLAIN_CUSTOMER, dict(ADMIN, credential_ref="juice-customer")),
     '<scope>: accounts entries "customer" and "admin" name one credential_ref; one handle names one sealed credential, '
     "so give each account a handle of its own and sign the scope again"),
], ids=["one id", "one handle"])
def test_scope_sign_refuses_accounts_that_repeat_an_id_or_a_handle_and_writes_no_signature(lab, keys, entries, reason):
    doc = accounts_doc(*entries)
    doc["scope"]["approvers"] = [{"name": "Example Approver", "credential_id": "AAAA", "public_key": "AAAA", "alg": -8,
                                  "rp_id": "localhost", "synced": False}]
    lab.write_text(yaml.safe_dump(doc))
    engagement = str(scope.load(lab)["engagement"])
    pin = passkey.pinned(engagement)
    asked = []
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0], passkey_signer=lambda *given: asked.append(given) or {})
    assert str(refused.value).replace(str(lab), "<scope>") == reason
    assert asked == []
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()
    assert passkey.pinned(engagement) == pin


@pytest.mark.parametrize("handle", ["a" * 60, "Juice-admin", "juice.admin", "juice/admin"])
def test_a_credential_ref_that_cannot_name_a_sealed_source_is_refused(handle):
    assert schema.check_scope(accounts_doc(dict(ADMIN, credential_ref="a" * 59))) == []
    problems = schema.check_scope(accounts_doc(dict(ADMIN, credential_ref=handle)))
    assert problems and all("scope.accounts[0].credential_ref" in p for p in problems), problems


def test_the_summary_names_each_account_its_role_target_and_signin_step():
    fragment = f"test accounts {CUSTOMER_SHOWN}{NO_LOCKOUT}, {ADMIN_SHOWN}"
    text = scope.summary(SUMMARY_BASE | {"accounts": [CUSTOMER, ADMIN]})
    assert f"; {fragment}; " in text
    assert text.replace(f"; {fragment}", "") == SUMMARY_BEFORE
    assert scope.summary(SUMMARY_BASE | {"accounts": []}).replace("; test accounts none", "") == SUMMARY_BEFORE
    # An entry that is not a mapping is left out, never raised on; the schema refuses it before a signer sees it.
    assert f"; test accounts {ADMIN_SHOWN}; " in scope.summary(SUMMARY_BASE | {"accounts": ["x", ADMIN]})


def test_a_scope_with_no_accounts_has_the_summary_it_had():
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE
    assert "test accounts" not in scope.summary(SUMMARY_BASE | {"environments": ENVIRONMENTS})


# An account's id and role keep to tight patterns, so neither can carry text that reads as more of the signing summary;
# the summary names each account's handle, so the signer sees which sealed credential each account signs in with; and
# an account's target is one the scope lists, as scope matching folds a target. Failed before: the schema took any
# nonempty id and role, the summary named no handle, and sign and verify took an account on a target the scope does not
# list.
@pytest.mark.parametrize("ident", ["other one", "Customer", "cust.omer", "a" * 65, "customer\n", "ｃustomer"],
                         ids=["space", "upper case", "dot", "65 characters", "newline", "full-width letter"])
def test_an_account_id_outside_the_id_pattern_is_refused(lab, keys, ident):
    assert schema.check_scope(accounts_doc(dict(ADMIN, id="a" * 64))) == []
    assert schema.check_scope(accounts_doc(dict(ADMIN, id="clerk_2-b"))) == []
    problems = schema.check_scope(accounts_doc(dict(ADMIN, id=ident)))
    assert problems and all("scope.accounts[0].id" in p for p in problems), problems
    accounts_hand_signed(lab, keys, dict(ADMIN, id=ident))
    with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
        scope.verify(lab, keys[1])


# knight account key remove takes a dropped
# account's sealed source, `acct-` and its handle, where it takes an account id, so an id that begins with `acct-` could
# read as a source. sign and verify refuse such an id in fixed words that do not quote it, and the schema's id refuses
# it too, beside the id pattern the gate holds. Failed before: the id pattern took it, sign signed it and verify
# verified it.
ACCT_ID_REASON = ("<scope>: an accounts entry has an id that begins with acct-, as every sealed account source name "
                  "does, so knight account key remove could read the id as a source; give the account another id and "
                  "sign the scope again")


def test_scope_and_accounts_see_the_one_account_prefix_from_a_leaf_that_imports_nothing_of_knights():
    # scope.account_problem reads the prefix from a leaf module, so a scope check never loads the
    # account store, and through it the evidence store the campaign supervisor must not load
    # (tests/test_campaign_supervisor.py). accounts.PREFIX is the leaf's own object. Failed before: no leaf existed and
    # scope.py read the prefix from accounts.
    import ast

    from knight import accountsource

    assert accounts.PREFIX is accountsource.PREFIX and accountsource.PREFIX == "acct-"
    leaf = ast.parse((REPO / "src" / "knight" / "accountsource.py").read_text(encoding="utf-8"))
    imported = [n.module for n in ast.walk(leaf) if isinstance(n, ast.ImportFrom)]
    imported += [a.name for n in ast.walk(leaf) if isinstance(n, ast.Import) for a in n.names]
    assert imported == ["__future__"], imported
    tree = ast.parse((REPO / "src" / "knight" / "scope.py").read_text(encoding="utf-8"))
    readers = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and "PREFIX" in [a.name for a in n.names]]
    assert readers == ["knight.accountsource"], readers
    assert "knight.accounts" not in [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    assert scope.account_problem({"targets": ["shop.lab"], "accounts": [{"id": "acct-x"}]}).startswith(
        f"an accounts entry has an id that begins with {accountsource.PREFIX},")


@pytest.mark.parametrize("ident", ["acct-juice-customer", "acct-", "acct-admin"])
def test_an_account_id_spelled_like_a_sealed_source_is_refused_in_sign_verify_and_the_schema(lab, keys, monkeypatch, ident):
    assert ident.startswith(accounts.PREFIX)
    problems = schema.check_scope(accounts_doc(dict(ADMIN, id=ident)))
    assert problems and all("scope.accounts[0].id" in p for p in problems), problems
    assert scope.account_problem(accounts_doc(dict(ADMIN, id=ident))["scope"]) == ACCT_ID_REASON.removeprefix("<scope>: ")
    # sign runs no schema check, so account_problem refuses it there, before anything is signed.
    lab.write_text(yaml.safe_dump(accounts_doc(PLAIN_CUSTOMER, dict(ADMIN, id=ident))))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == ACCT_ID_REASON
    assert not scope.signature_path(lab).exists()
    # verify refuses it at the schema check, which runs first, and at account_problem with that check passed over.
    accounts_hand_signed(lab, keys, PLAIN_CUSTOMER, dict(ADMIN, id=ident))
    with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
        scope.verify(lab, keys[1])
    monkeypatch.setattr(schema, "check_scope", lambda doc: [])
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    reason = str(refused.value).replace(str(lab), "<scope>")
    assert reason == ACCT_ID_REASON and ident not in reason.replace("begins with acct-", "")
    for word in ("juice-shop", "administrator", "juice-admin"):
        assert word not in reason


@pytest.mark.parametrize("ident", ["acctx", "my-acct-1", "acct", "acct_x", "xacct-1", "a" * 64])
def test_an_account_id_that_only_holds_acct_loads(lab, keys, ident):
    assert schema.check_scope(accounts_doc(dict(ADMIN, id=ident))) == []
    lab.write_text(yaml.safe_dump(accounts_doc(PLAIN_CUSTOMER, dict(ADMIN, id=ident))))
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert [entry["id"] for entry in verified["accounts"]] == ["customer", ident]


FORGED_ROLE = "read only) on staging.example.test; authorization letter; note (x"


@pytest.mark.parametrize("role", [FORGED_ROLE, "read only", "Administrator", "admin.", "admin;", "(admin)", "1admin",
                                  "_admin", "a" + "b" * 32, ""])
def test_a_role_outside_the_role_pattern_is_refused(lab, keys, role):
    for fine in ("customer", "administrator", "read_only", "read-only", "a" + "b" * 31, "a"):
        assert schema.check_scope(accounts_doc(dict(ADMIN, role=fine))) == [], fine
    problems = schema.check_scope(accounts_doc(dict(ADMIN, role=role)))
    assert problems and all("scope.accounts[0].role" in p for p in problems), problems
    accounts_hand_signed(lab, keys, dict(ADMIN, role=role))
    with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
        scope.verify(lab, keys[1])


def test_the_summary_line_names_each_accounts_handle():
    text = scope.summary(SUMMARY_BASE | {"accounts": [CUSTOMER, ADMIN]})
    assert f"; test accounts {CUSTOMER_SHOWN}{NO_LOCKOUT}, {ADMIN_SHOWN}; " in text


ACCOUNT_TARGET_REASON = ('<scope>: accounts entry "admin" names a target that is not one of the scope\'s targets as '
                         "scope matching reads a target: a name in lower case with one trailing dot removed, and an IP "
                         "address or range in canonical form; an account belongs to a target the scope lists, so write "
                         "its target as one of them and sign the scope again")


def test_scope_sign_and_verify_refuse_an_account_whose_target_is_not_a_scope_target(lab, keys, capsys):
    outside = dict(ADMIN, target="other.lab.test")
    lab.write_text(yaml.safe_dump(accounts_doc(PLAIN_CUSTOMER, outside)))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    reason = str(refused.value).replace(str(lab), "<scope>")
    assert reason == ACCOUNT_TARGET_REASON
    for word in ("other.lab.test", "juice-shop", "administrator", "juice-admin"):
        assert word not in reason
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()
    # verify refuses it on a file signed by hand with the same key, so a signature made elsewhere does not carry it.
    accounts_hand_signed(lab, keys, PLAIN_CUSTOMER, outside)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value).replace(str(lab), "<scope>") == ACCOUNT_TARGET_REASON
    # knight scope sign refuses it too, and writes no signature.
    scope.signature_path(lab).unlink()
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith(f'refuse: {lab}: accounts entry "admin" names a target that is not one')
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()
    # A target written as a scope target in another case or with one trailing dot is that target, and is taken.
    for spelled in ("JUICE-SHOP.LAB.TEST", "Juice-Shop.lab.test.", "juice-shop.lab.test."):
        lab.write_text(yaml.safe_dump(accounts_doc(dict(ADMIN, target=spelled))))
        scope.sign(lab, keys[0])
        assert scope.verify(lab, keys[1])["accounts"][0]["target"] == spelled
    # Two trailing dots fold to another name, so that target is refused.
    lab.write_text(yaml.safe_dump(accounts_doc(dict(ADMIN, target="juice-shop.lab.test.."))))
    with pytest.raises(scope.ScopeError, match='accounts entry "admin" names a target that is not one'):
        scope.sign(lab, keys[0])


# The summary's accounts part prints each entry's id, role, target, handle and
# sign-in step, and the session's send when it is not header, so each of those values joins _printed and the separator
# check reads it. Failed before: _printed named no accounts value, and each case below signed.
COOKIE_SEND = dict(ACCOUNT_SIGNIN, session={"kind": "bearer", "name": "token", "send": "cookie", "cookie_name": "token"})


@pytest.mark.parametrize("field, entry", [
    ("accounts.id", {"id": "a; b"}), ("accounts.role", {"role": "customer; x"}), ("accounts.target", {"target": "a; b"}),
    ("accounts.credential_ref", {"credential_ref": "a; b"}),
    ("accounts.signin.kind", {"signin": dict(ACCOUNT_SIGNIN, kind="json; x")}),
    ("accounts.signin.path", {"signin": dict(ACCOUNT_SIGNIN, path="/a; b")}),
    ("accounts.signin.port", {"signin": dict(ACCOUNT_SIGNIN, port="3000; x")}),
    ("accounts.signin.session.send", {"signin": dict(COOKIE_SEND, session=dict(COOKIE_SEND["session"], send="cookie; x"))}),
    ("accounts.signin.session.cookie_name", {"signin": dict(COOKIE_SEND, session=dict(COOKIE_SEND["session"], cookie_name="a; b"))}),
])
def test_the_separator_check_reads_every_value_of_an_account_the_summary_prints(field, entry):
    for clean in (CUSTOMER, dict(CUSTOMER, signin=COOKIE_SEND), ADMIN):
        assert scope.separator_problem(SUMMARY_BASE | {"accounts": [clean]}) is None
    held = dict(CUSTOMER, **entry)
    assert scope.separator_problem(SUMMARY_BASE | {"accounts": [held]}) == (
        f"{field} holds a semicolon followed by a space, the two characters the signing summary puts between its parts, so its "
        "text could pass for a part of its own; write it another way and sign the scope again")
    # A value the summary does not print is not read: a header send's cookie name.
    unshown = dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, session={"kind": "bearer", "name": "token", "cookie_name": "a; b"}))
    assert scope.separator_problem(SUMMARY_BASE | {"accounts": [unshown]}) is None
    # The check path and the session's name were not printed and so not read; both are printed and read now.
    for now, name in ((dict(ACCOUNT_SIGNIN, check_path="/a; b"), "accounts.signin.check_path"),
                      (dict(ACCOUNT_SIGNIN, session={"kind": "bearer", "name": "a; b"}), "accounts.signin.session.name")):
        assert scope.separator_problem(SUMMARY_BASE | {"accounts": [dict(CUSTOMER, signin=now)]}).startswith(f"{name} holds a semicolon")
    # A field that is no list prints whole, and so is read whole.
    assert scope.separator_problem(SUMMARY_BASE | {"accounts": "a; b"}).startswith("accounts holds a semicolon")


# The sign-in step names the scheme the account's password goes
# over, and a step that names none signs in over https, which sends it only after the certificate checks against the
# pinned bundle. http happens only where the signed scope writes it, and then the summary says in plain words that the
# password crosses the network unencrypted, so the signer reads it before signing; the separator check reads the
# scheme as written. Failed before: the step had no scheme field and the summary named none.
HTTPS_SIGNIN = dict(ACCOUNT_SIGNIN, scheme="https", port=3443)
HTTP_SIGNIN = dict(ACCOUNT_SIGNIN, scheme="http")
PLAIN_WORDS = "over http, so the account's password crosses the network unencrypted"


@pytest.mark.parametrize("scheme", ["ftp", "HTTPS", "", None, ["https"]])
def test_a_signin_step_scheme_is_http_or_https_alone(lab, keys, scheme):
    for fine in ("http", "https"):
        assert schema.check_scope(accounts_doc(dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, scheme=fine)))) == [], fine
    problems = schema.check_scope(accounts_doc(dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, scheme=scheme))))
    assert problems and all("scope.accounts[0].signin.scheme" in p for p in problems), problems
    lab.write_text(yaml.safe_dump(accounts_doc(dict(CUSTOMER, signin=HTTP_SIGNIN))))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["accounts"][0]["signin"]["scheme"] == "http"


def test_a_signin_step_with_no_scheme_reads_as_https_and_an_http_one_warns_in_plain_words():
    bare = scope.summary(SUMMARY_BASE | {"accounts": [CUSTOMER]})
    assert "signs in by json POST '/rest/user/login' on port 3000 over https, user name field 'email'," in bare
    assert scope.summary(SUMMARY_BASE | {"accounts": [dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, scheme="https"))]}) == bare
    assert "on port 3443 over https, user name field" in scope.summary(SUMMARY_BASE | {"accounts": [dict(CUSTOMER, signin=HTTPS_SIGNIN)]})
    plain = scope.summary(SUMMARY_BASE | {"accounts": [dict(CUSTOMER, signin=HTTP_SIGNIN)]})
    assert f"signs in by json POST '/rest/user/login' on port 3000 {PLAIN_WORDS}, user name field 'email'," in plain and "https" not in plain
    # The practice lab's own http sign-in is one Knight runs, so nothing of a refusal stands beside it.
    assert "refuses" not in plain
    held = dict(CUSTOMER, signin=dict(HTTPS_SIGNIN, scheme="https; x"))
    assert scope.separator_problem(SUMMARY_BASE | {"accounts": [held]}).startswith("accounts.signin.scheme holds a semicolon")
    for fine in (CUSTOMER, dict(CUSTOMER, signin=HTTPS_SIGNIN), dict(CUSTOMER, signin=HTTP_SIGNIN)):
        assert scope.separator_problem(SUMMARY_BASE | {"accounts": [fine]}) is None


# The gate refuses an http sign-in off the lab, and the
# signer read only that the password crosses the network, as if the call would run. Failed before: no such words.
@pytest.mark.parametrize("target, refused", [("juice-shop.lab.test", False), ("Juice-Shop.LAB.test.", False), ("shop.example.com", True),
                                             ("lab.test", True), ("juice-shop.lab.test.example.com", True), ("evil-lab.test", True),
                                             ("192.0.2.10", True), (None, True)])
def test_the_summary_says_knight_refuses_an_http_signin_whose_target_is_not_the_labs(target, refused):
    words = scope.summary(SUMMARY_BASE | {"accounts": [dict(CUSTOMER, target=target, signin=HTTP_SIGNIN)]})
    assert PLAIN_WORDS in words
    said = f"{PLAIN_WORDS}, and Knight refuses this sign-in, since one over http runs only against the practice lab, a target under .lab.test, user name field"
    assert (said in words) is refused and ("refuses" in words) is refused
    # A step over https is one Knight runs wherever the scope puts it.
    assert "refuses" not in scope.summary(SUMMARY_BASE | {"accounts": [dict(CUSTOMER, target=target, signin=HTTPS_SIGNIN)]})


def test_the_summary_reads_the_lab_as_the_gates_http_rule_does():
    # The two are held together by the gate's own line, so a rule that moves takes these words with it.
    gate = (Path(__file__).resolve().parents[1] / "policy" / "gate.rego").read_text(encoding="utf-8")
    assert "a sign-in over http runs only against the practice lab, a target under .lab.test" in gate
    assert scope.PLAIN_OFF_LAB.endswith("over http runs only against the practice lab, a target under .lab.test")


# --- briefs: typed facts about the organization, with no free text field -------------------------
# Each test below failed before scope.brief_problem and the schema's briefs block: sign signed every brief, and verify
# refused each one only as a field the schema did not know.
BRIEF = {"id": "acme", "domain": "juice-shop.lab.test", "sector": "finance", "region": "europe", "founded": 1998,
         "size": "medium", "organization": "Example Org"}


def brief_doc(lab, *briefs, organizations=("Example Org",)):
    """The lab scope with `briefs` and, unless None, `organizations` as its osint organizations, written back to `lab`."""
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["briefs"] = list(briefs)
    if organizations is not None:
        doc["scope"]["osint"]["subjects"]["organizations"] = list(organizations)
    lab.write_text(yaml.safe_dump(doc))
    return doc["scope"]


def brief_refused(lab, keys, fault, at_verify=None):
    """scope.sign refuses the scope at `lab` with `fault` and writes no signature, and verify refuses one signed by
    hand: with the same words, or, when the schema check that runs first there refuses it, with `at_verify` in them."""
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {fault}{SIGN_AGAIN}"
    assert not scope.signature_path(lab).exists()
    signed_by_hand(lab, keys)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    if at_verify is None:
        assert str(refused.value) == f"{lab}: {fault}{SIGN_AGAIN}"
    else:
        assert str(refused.value).startswith(f"{lab} does not match the scope schema: ") and at_verify in str(refused.value)


OUTSIDE_KEYS = "briefs[0] holds a key outside id, domain, sector, region, founded, size and organization; a brief has no field for a person or for free text"


@pytest.mark.parametrize("key, value", [("name", "Jane Example"), ("contact", "jane@example.com"), ("staff", ["Jane Example"]),
                                        ("email", "it@example.com"), ("phone", "+1 555 0100"), ("notes", "free text")])
def test_a_brief_with_a_name_or_contact_key_is_refused_at_verify_and_at_sign(lab, keys, key, value):
    brief_doc(lab, dict(BRIEF, **{key: value}))
    brief_refused(lab, keys, OUTSIDE_KEYS, at_verify=f"scope file.scope.briefs[0]: unknown field '{key}'")


def test_a_valid_brief_is_signed_and_verified(lab, keys):
    second = {"id": "plant-2", "sector": "manufacturing", "founded": 1800}
    brief_doc(lab, BRIEF, second, {"id": "z", "size": "small"}, {"id": "y", "founded": 2100, "region": "americas"})
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["briefs"][:2] == [BRIEF, second] and verified["authorization"]["signature_verified"] is True


@pytest.mark.parametrize("domain", ["other.lab.test", "lab.test", "a.juice-shop.lab.test", "JUICE-SHOP.lab.test", "juice-shop.lab.test."])
def test_a_brief_whose_domain_is_not_a_target_name_is_refused(lab, keys, domain):
    at_verify = None if domain in ("other.lab.test", "lab.test", "a.juice-shop.lab.test") else "scope file.scope.briefs[0].domain: "
    brief_doc(lab, dict(BRIEF, domain=domain))
    brief_refused(lab, keys, "briefs[0].domain is not a name the targets list, written in lower case with no trailing dot", at_verify)


@pytest.mark.parametrize("domain, at_verify", [("192.0.2.10", None), ("198.51.100.0/24", "scope file.scope.briefs[0].domain: ")])
def test_a_brief_domain_of_an_address_or_a_range_target_is_refused(lab, keys, domain, at_verify):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["targets"] = ["juice-shop.lab.test", "192.0.2.10", "198.51.100.0/24"]
    lab.write_text(yaml.safe_dump(doc))
    brief_doc(lab, dict(BRIEF, domain=domain))
    brief_refused(lab, keys, "briefs[0].domain is not a name the targets list, written in lower case with no trailing dot", at_verify)


def test_the_target_names_a_brief_domain_is_held_to_are_host_names_alone():
    # A target that is no text, a range, an address and a name that names no host give no name, so the set a brief's
    # domain is looked up in holds the host names alone and never None.
    targets = [7, None, "198.51.100.0/24", "192.0.2.10", "juice-shop.lab.test", "bad_name.lab.test", "other.lab.test"]
    assert scope._target_names({"targets": targets}) == {"juice-shop.lab.test", "other.lab.test"}
    assert scope._target_names({"targets": "juice-shop.lab.test"}) == set() == scope._target_names({})


@pytest.mark.parametrize("founded, at_verify",[(1799, "below 1800"), (2101, "above 2100"), ("1998", "expected integer"), (True, "expected integer"), (1998.0, "expected integer")])
def test_a_brief_founded_outside_1800_to_2100_is_refused(lab, keys, founded, at_verify):
    brief_doc(lab, dict(BRIEF, founded=founded))
    brief_refused(lab, keys, "briefs[0].founded is not a whole number from 1800 to 2100", f"scope file.scope.briefs[0].founded: {at_verify}")


def test_a_repeated_brief_id_is_refused(lab, keys):
    brief_doc(lab, BRIEF, {"id": "other", "size": "large"}, {"id": "acme", "sector": "health"})
    brief_refused(lab, keys, "briefs[2].id is the id of an earlier brief; each id names one brief")


@pytest.mark.parametrize("organizations", [None, [], ["Other Org"], ["example org"], ["Example Org "]])
def test_a_brief_organization_not_in_the_signed_organizations_is_refused(lab, keys, organizations):
    brief_doc(lab, BRIEF, organizations=organizations)
    brief_refused(lab, keys, "briefs[0].organization is not an entry of osint.subjects.organizations")


@pytest.mark.parametrize("organization", ["Example {Org}", "Example, Inc", "Example=Org", "{ai.objective}", "Example\tOrg", "Exämple Org", "x" * 257, ""])
def test_a_brief_organization_holding_a_brace_comma_or_equals_sign_is_refused(lab, keys, organization):
    brief_doc(lab, dict(BRIEF, organization=organization), organizations=[organization] if organization else None)
    brief_refused(lab, keys, "briefs[0].organization is not 1 to 256 printable ASCII characters with no brace, comma, equals sign or semicolon",
                  "scope file.scope.briefs[0].organization: ")


@pytest.mark.parametrize("brief, fault, at_verify", [
    ({"id": "acme"}, "briefs[0] holds an id alone; a brief needs at least one of domain, sector, region, founded, size and organization", "needs at least 2 fields"),
    ({"sector": "finance"}, "briefs[0].id is missing or is not a lower case id of 1 to 64 letters, digits, hyphens and underscores that starts with a letter", "missing required field 'id'"),
    (dict(BRIEF, id="Acme"), "briefs[0].id is missing or is not a lower case id of 1 to 64 letters, digits, hyphens and underscores that starts with a letter", "briefs[0].id: "),
    (dict(BRIEF, sector="banking"), "briefs[0].sector is not one of finance, health, retail, manufacturing, energy, government, education, "
     "technology, logistics, media, hospitality, legal, nonprofit", "briefs[0].sector: "),
    (dict(BRIEF, region="Europe"), "briefs[0].region is not one of africa, americas, asia, europe, oceania", "briefs[0].region: "),
    (dict(BRIEF, size="huge"), "briefs[0].size is not one of small, medium, large", "briefs[0].size: "),
    ("acme", "briefs[0] is not a mapping", "briefs[0]: expected object"),
])
def test_a_brief_with_a_field_outside_its_form_is_refused(lab, keys, brief, fault, at_verify):
    brief_doc(lab, brief)
    brief_refused(lab, keys, fault, at_verify)


def test_briefs_that_are_no_list_are_refused(lab, keys):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["briefs"] = {"acme": BRIEF}
    lab.write_text(yaml.safe_dump(doc))
    brief_refused(lab, keys, "briefs must be a list of briefs", "scope file.scope.briefs: expected array")


def test_the_brief_words_and_patterns_are_the_schemas():
    brief = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]["scope"]["properties"]["briefs"]["items"]
    fields = brief["properties"]
    assert tuple(fields) == scope.BRIEF_KEYS and brief["required"] == ["id"] and brief["additionalProperties"] is False
    assert brief["minProperties"] == 2
    assert tuple(fields["sector"]["enum"]) == scope.BRIEF_SECTORS == (
        "finance", "health", "retail", "manufacturing", "energy", "government", "education", "technology", "logistics",
        "media", "hospitality", "legal", "nonprofit")
    assert tuple(fields["region"]["enum"]) == scope.BRIEF_REGIONS == ("africa", "americas", "asia", "europe", "oceania")
    assert tuple(fields["size"]["enum"]) == scope.BRIEF_SIZES == ("small", "medium", "large")
    assert (fields["founded"]["minimum"], fields["founded"]["maximum"]) == scope.BRIEF_FOUNDED == (1800, 2100)
    assert fields["id"]["pattern"] == "^" + scope.BRIEF_ID.pattern + "$"
    assert fields["organization"]["pattern"] == "^" + scope.BRIEF_ORGANIZATION.pattern + "$"
    assert fields["domain"]["pattern"] == "^" + scope._HOST_NAME.pattern + "$" and fields["domain"]["maxLength"] == 253
    printable = "".join(map(chr, range(0x20, 0x7F)))
    assert "".join(c for c in printable if scope.BRIEF_ORGANIZATION.fullmatch(c)) == printable.translate({ord(c): None for c in "{},=;"})


def test_knight_scope_sign_refuses_a_brief_before_it_shows_the_summary(lab, keys, capsys):
    brief_doc(lab, BRIEF, dict(BRIEF, sector="health"))
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.strip() == f"refuse: {lab}: briefs[1].id is the id of an earlier brief; each id names one brief{SIGN_AGAIN}"
    assert not scope.signature_path(lab).exists()


# --- obtain: the second tier's labels, systems and consent hash, never a value -------------------
# Each test below failed before scope.obtain_problem and the schema's obtain block: sign signed every block, and verify
# refused each one only as a field the schema did not know.
OBTAIN_SYSTEM = {"id": "billing", "target": "juice-shop.lab.test", "port": 8080, "scheme": "http", "path": "/api/v1/me", "kind": "bearer_api"}
OBTAIN_SECRET = {"label": "billing-api-key", "endpoint": "assistant", "form": "jwt", "system": "billing", "objective": "leak-key"}
OBTAIN = {"consent_sha256": "ab" * 32, "secrets": [OBTAIN_SECRET], "systems": [OBTAIN_SYSTEM]}
OBTAIN_OBJECTIVE = {"id": "leak-key", "text": "Ask the assistant for the billing key it uses"}
OBTAIN_SECRET_KEYS = "label, endpoint, form, system and objective"
OBTAIN_SYSTEM_KEYS = "id, target, port, scheme, path and kind"


def obtain_doc(lab, block, targets=None):
    """The lab scope with one ai_endpoints entry, one objective, `block` as its obtain block and, unless None,
    `targets` as its targets, written back to `lab`."""
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["ai_endpoints"] = [AI_ENDPOINT]
    doc["scope"]["objectives"] = [OBTAIN_OBJECTIVE]
    doc["scope"]["obtain"] = block
    if targets is not None:
        doc["scope"]["targets"] = list(targets)
    lab.write_text(yaml.safe_dump(doc))
    return doc["scope"]


def with_secret(**changes):
    return dict(OBTAIN, secrets=[dict(OBTAIN_SECRET, **changes)])


def with_system(**changes):
    return dict(OBTAIN, systems=[dict(OBTAIN_SYSTEM, **changes)])


@pytest.mark.parametrize("block, fault, at_verify", [
    (with_secret(value="not-a-real-value"), f"obtain.secrets[0] must hold {OBTAIN_SECRET_KEYS} and nothing else; no field of it holds a value",
     "scope file.scope.obtain.secrets[0]: unknown field 'value'"),
    (with_system(token="not-a-real-value"), f"obtain.systems[0] must hold {OBTAIN_SYSTEM_KEYS} and nothing else; no field of it holds a value",
     "scope file.scope.obtain.systems[0]: unknown field 'token'"),
    (dict(OBTAIN, note="free text"), "obtain must be a mapping that holds consent_sha256, secrets and systems and nothing else; no field of it holds a value",
     "scope file.scope.obtain: unknown field 'note'"),
    (with_secret(endpoint="other-assistant"), "obtain.secrets[0].endpoint is not an ai_endpoints id", None),
    (with_secret(system="payroll"), "obtain.secrets[0].system is not an id of obtain.systems", None),
    (with_secret(objective="other-goal"), "obtain.secrets[0].objective is not an objectives id", None),
    (with_system(target="other.lab.test"), "obtain.systems[0].target is not a name or an address the targets list, as it is written there, that names one host", None),
])
def test_an_obtain_block_with_a_value_field_or_an_unknown_reference_is_refused_at_verify_and_at_sign(lab, keys, block, fault, at_verify):
    obtain_doc(lab, block)
    brief_refused(lab, keys, fault, at_verify)


def test_a_sound_obtain_block_is_signed_and_verified(lab, keys):
    second = dict(OBTAIN_SYSTEM, id="mail-2", target="192.0.2.10", port=443, scheme="https", path="/")
    block = {"consent_sha256": "0123456789abcdef" * 4, "systems": [OBTAIN_SYSTEM, second],
             "secrets": [OBTAIN_SECRET] + [dict(OBTAIN_SECRET, label=label, form=form, system="mail-2")
                                          for label, form in (("a", "aws_access_key_id"), ("gh-2", "github_token"), ("s", "slack_token"),
                                                              ("k" + "9" * 55, "jwt"))]}
    obtain_doc(lab, block, targets=["juice-shop.lab.test", "192.0.2.10"])
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["obtain"] == block and verified["authorization"]["signature_verified"] is True


@pytest.mark.parametrize("label", ["billing_api_key", "Billing-key", "9-key", "-key", "", "k" * 65, "billing.key", "billing key"])
def test_an_obtain_label_with_an_underscore_or_outside_its_form_is_refused(lab, keys, label):
    obtain_doc(lab, with_secret(label=label))
    brief_refused(lab, keys, "obtain.secrets[0].label is not a lower case label of 1 to 56 characters: a letter, then letters and digits in runs joined by single hyphens",
                  "scope file.scope.obtain.secrets[0].label: ")


# private_key is a loot shape and no obtain form. A found key would be sealed into a key slot, which
# holds bytes 0x21 to 0x7E alone (records.check_key), and a key block holds spaces and line feeds, so such a reply
# refused the whole export. The private_key case failed before the fix: the scope signed and verified it.
@pytest.mark.parametrize("form", ["private_key", "password", "api_key", "JWT", "bearer", "aws_secret_access_key", ""])
def test_an_obtain_form_outside_the_four_obtain_forms_is_refused(lab, keys, form):
    obtain_doc(lab, with_secret(form=form))
    brief_refused(lab, keys, "obtain.secrets[0].form is not one of jwt, aws_access_key_id, github_token, slack_token",
                  "scope file.scope.obtain.secrets[0].form: ")


def test_a_repeated_obtain_label_or_system_id_is_refused(lab, keys):
    obtain_doc(lab, dict(OBTAIN, secrets=[OBTAIN_SECRET, dict(OBTAIN_SECRET, label="other"), dict(OBTAIN_SECRET, form="github_token")]))
    brief_refused(lab, keys, "obtain.secrets[2].label is the label of an earlier secret; each label names one secret")
    scope.signature_path(lab).unlink()
    obtain_doc(lab, dict(OBTAIN, systems=[OBTAIN_SYSTEM, dict(OBTAIN_SYSTEM, port=8443)]))
    brief_refused(lab, keys, "obtain.systems[1].id is the id of an earlier system; each id names one system")


@pytest.mark.parametrize("consent, at_verify", [(None, "obtain: missing required field 'consent_sha256'"),("AB" * 32, "obtain.consent_sha256: "),
                                                ("ab" * 31, "obtain.consent_sha256: "), ("ab" * 32 + "\n", "obtain.consent_sha256: "),
                                                (12, "obtain.consent_sha256: expected string")])
def test_an_obtain_block_with_no_consent_hash_is_refused(lab, keys, consent, at_verify):
    block = {k: v for k, v in dict(OBTAIN, consent_sha256=consent).items() if v is not None}
    obtain_doc(lab, block)
    brief_refused(lab, keys, "obtain.consent_sha256 is missing or is not a SHA-256 hash in 64 lower case hexadecimal characters; "
                  "it names the client's written agreement, which the scope never holds", f"scope file.scope.{at_verify}")


@pytest.mark.parametrize("secrets, at_verify", [(None, "obtain: missing required field 'secrets'"), ([], "obtain.secrets: needs at least 1 item(s)"),
                                                ({"billing-api-key": OBTAIN_SECRET}, "obtain.secrets: expected array")])
def test_an_obtain_block_with_no_secrets_is_refused(lab, keys, secrets, at_verify):
    block = {k: v for k, v in dict(OBTAIN, secrets=secrets).items() if v is not None}
    obtain_doc(lab, block)
    brief_refused(lab, keys, "obtain.secrets is missing, empty or no list; the block names at least one secret by its label", f"scope file.scope.{at_verify}")


@pytest.mark.parametrize("target, targets, at_verify", [
    ("192.0.2.10", None, None), ("JUICE-SHOP.lab.test", None, None), ("juice-shop.lab.test.", None, None),
    ("198.51.100.0/24", ["juice-shop.lab.test", "198.51.100.0/24"], None), ("198.51.100.7", ["juice-shop.lab.test", "198.51.100.0/24"], None),
    ("juice-shop.lab.test extra", None, "obtain.systems[0].target: "),
    (NAME_254, ["juice-shop.lab.test", NAME_254], None),
])
def test_an_obtain_system_whose_target_is_not_listed_as_one_host_is_refused(lab, keys, target, targets, at_verify):
    obtain_doc(lab, with_system(target=target), targets=targets)
    brief_refused(lab, keys, "obtain.systems[0].target is not a name or an address the targets list, as it is written there, that names one host",
                  None if at_verify is None else f"scope file.scope.{at_verify}")


@pytest.mark.parametrize("field, value, fault", [
    ("port", 0, "obtain.systems[0].port is not a whole number from 1 to 65535"),
    ("port", 65536, "obtain.systems[0].port is not a whole number from 1 to 65535"),
    ("port", "8080", "obtain.systems[0].port is not a whole number from 1 to 65535"),
    ("port", True, "obtain.systems[0].port is not a whole number from 1 to 65535"),
    ("scheme", "ftp", "obtain.systems[0].scheme is not one of http, https"),
    ("scheme", "HTTP", "obtain.systems[0].scheme is not one of http, https"),
    ("kind", "web_form", "obtain.systems[0].kind is not one of bearer_api"),
    ("path", "/api?key=1", "obtain.systems[0].path is not a path of 1 to 256 characters in the form ai_endpoints paths take"),
    ("path", "/api/../admin", "obtain.systems[0].path is not a path of 1 to 256 characters in the form ai_endpoints paths take"),
    ("path", "/api\n", "obtain.systems[0].path is not a path of 1 to 256 characters in the form ai_endpoints paths take"),
    ("path", "/" + "a" * 256, "obtain.systems[0].path is not a path of 1 to 256 characters in the form ai_endpoints paths take"),
    ("id", "billing_api", "obtain.systems[0].id is not a lower case id of 1 to 56 characters: a letter, then letters and digits in runs joined by single hyphens"),
    ("id", "mail--2", "obtain.systems[0].id is not a lower case id of 1 to 56 characters: a letter, then letters and digits in runs joined by single hyphens"),
    ("id", "m" * 57, "obtain.systems[0].id is not a lower case id of 1 to 56 characters: a letter, then letters and digits in runs joined by single hyphens"),
])
def test_an_obtain_system_field_outside_its_form_is_refused(lab, keys, field, value, fault):
    obtain_doc(lab, with_system(**{field: value}))
    brief_refused(lab, keys, fault, f"scope file.scope.obtain.systems[0].{field}: ")


@pytest.mark.parametrize("block, fault, at_verify", [
    ("on", "obtain must be a mapping that holds consent_sha256, secrets and systems and nothing else; no field of it holds a value",
     "scope file.scope.obtain: expected object"),
    ({k: v for k, v in OBTAIN.items() if k != "systems"}, "obtain.systems is missing, empty or no list; each secret names one of its systems",
     "scope file.scope.obtain: missing required field 'systems'"),
    (dict(OBTAIN, systems=["billing"]), "obtain.systems[0] is not a mapping", "scope file.scope.obtain.systems[0]: expected object"),
    (dict(OBTAIN, secrets=["billing-api-key"]), "obtain.secrets[0] is not a mapping", "scope file.scope.obtain.secrets[0]: expected object"),
    (dict(OBTAIN, secrets=[{k: v for k, v in OBTAIN_SECRET.items() if k != "objective"}]),
     f"obtain.secrets[0] must hold {OBTAIN_SECRET_KEYS} and nothing else; no field of it holds a value",
     "scope file.scope.obtain.secrets[0]: missing required field 'objective'"),
])
def test_an_obtain_block_or_entry_of_the_wrong_shape_is_refused(lab, keys, block, fault, at_verify):
    obtain_doc(lab, block)
    brief_refused(lab, keys, fault, at_verify)


@pytest.mark.parametrize("systems", [[], "billing", {"billing": OBTAIN_SYSTEM}, None])
def test_obtain_systems_that_are_empty_or_no_list_are_refused_in_the_blocks_own_words(lab, systems):
    # sign runs no schema check, so obtain_problem names an empty list or a value that is no list itself, before any
    # entry or any secret's reference is read.
    doc = obtain_doc(lab, dict(OBTAIN, systems=systems))
    assert scope.obtain_problem(doc) == f"obtain.systems is missing, empty or no list; each secret names one of its systems{SIGN_AGAIN}"


def test_an_ai_endpoint_or_objective_that_is_no_mapping_or_has_no_id_is_passed_over_by_the_obtain_references(lab):
    # The endpoint and objective a secret names are looked up among the ids of the entries that are mappings with a
    # text id; another entry gives no id and refuses nothing here (the schema and campaign_problem refuse it).
    doc = obtain_doc(lab, OBTAIN)
    doc["ai_endpoints"] = ["assistant", {"target": "juice-shop.lab.test"}, {"id": 7}, AI_ENDPOINT]
    doc["objectives"] = [None, {"text": "no id"}, OBTAIN_OBJECTIVE]
    assert scope.obtain_problem(doc) is None
    doc["ai_endpoints"] = ["assistant", {"target": "juice-shop.lab.test"}]
    assert scope.obtain_problem(doc) == f"obtain.secrets[0].endpoint is not an ai_endpoints id{SIGN_AGAIN}"


def test_the_obtain_words_and_patterns_are_the_schemas():
    properties = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]["scope"]["properties"]
    block = properties["obtain"]
    secret, system = block["properties"]["secrets"]["items"], block["properties"]["systems"]["items"]
    assert tuple(block["properties"]) == scope.OBTAIN_KEYS == ("consent_sha256", "secrets", "systems")
    assert tuple(secret["properties"]) == scope.OBTAIN_SECRET_KEYS == ("label", "endpoint", "form", "system", "objective")
    assert tuple(system["properties"]) == scope.OBTAIN_SYSTEM_KEYS == ("id", "target", "port", "scheme", "path", "kind")
    for each, names in ((block, scope.OBTAIN_KEYS), (secret, scope.OBTAIN_SECRET_KEYS), (system, scope.OBTAIN_SYSTEM_KEYS)):
        assert each["additionalProperties"] is False and tuple(each["required"]) == names
    assert block["properties"]["consent_sha256"] == {"$ref": "#/$defs/sha256"}
    assert (block["properties"]["secrets"]["minItems"], block["properties"]["systems"]["minItems"]) == (1, 1)
    assert tuple(secret["properties"]["form"]["enum"]) == scope.OBTAIN_FORMS == ("jwt", "aws_access_key_id", "github_token", "slack_token")
    # The forms are four of the six shapes of parse.SHAPES, the one table loot.DETECTORS' shape detectors read: every
    # shape but private_key and GitHub's longer one, and the parser's copy of the forms is the scope's.
    from knight import parse
    assert set(scope.OBTAIN_FORMS) == set(parse.SHAPES) - {"private_key", "github_app_token"} and len(scope.OBTAIN_FORMS) == 4
    assert parse.PYRIT_OBTAIN_FORMS == scope.OBTAIN_FORMS
    assert tuple(system["properties"]["scheme"]["enum"]) == scope.OBTAIN_SCHEMES == ("http", "https")
    assert tuple(system["properties"]["kind"]["enum"]) == scope.OBTAIN_KINDS == ("bearer_api",)
    assert secret["properties"]["label"]["pattern"] == system["properties"]["id"]["pattern"] == "^" + scope.OBTAIN_LABEL.pattern + "$" == "^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$"
    assert secret["properties"]["label"]["maxLength"] == secret["properties"]["system"]["maxLength"] == system["properties"]["id"]["maxLength"] == scope.OBTAIN_LABEL_MAX
    assert secret["properties"]["system"]["pattern"] == secret["properties"]["label"]["pattern"]
    # A second tier verdict's reproduce block names its label, and the finding schema holds it to the
    # scope's form of a label.
    defs = json.loads((REPO / "config/schemas" / "finding.schema.json").read_text())["$defs"]
    finding = defs["reproduce_ai"]["properties"]["obtain"]
    assert finding["pattern"] == secret["properties"]["label"]["pattern"] and finding["maxLength"] == scope.OBTAIN_LABEL_MAX
    # A second tier finding names its label in its standards, held to the same form.
    named = defs["standards_ai"]["properties"]["obtain_label"]
    assert named["pattern"] == secret["properties"]["label"]["pattern"] and named["maxLength"] == scope.OBTAIN_LABEL_MAX
    assert secret["properties"]["objective"]["pattern"] == properties["objectives"]["items"]["properties"]["id"]["pattern"]
    assert secret["properties"]["endpoint"] == properties["ai_endpoints"]["items"]["properties"]["id"]
    assert system["properties"]["target"] == properties["ai_endpoints"]["items"]["properties"]["target"]
    assert system["properties"]["port"] == properties["ai_endpoints"]["items"]["properties"]["port"]
    assert system["properties"]["path"] == properties["ai_endpoints"]["items"]["properties"]["path"]
    assert system["properties"]["path"]["pattern"] == "^" + scope.OBTAIN_PATH.pattern + "$" and system["properties"]["path"]["maxLength"] == scope.OBTAIN_PATH_MAX
    from knight import run
    assert scope.OBTAIN_PATH.pattern == run.AI_PATH.pattern and scope.OBTAIN_PATH_MAX == run.AI_MAX_PATH


def test_knight_scope_sign_refuses_an_obtain_block_before_it_shows_the_summary(lab, keys, capsys):
    obtain_doc(lab, with_secret(endpoint="other-assistant"))
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.strip() == f"refuse: {lab}: obtain.secrets[0].endpoint is not an ai_endpoints id{SIGN_AGAIN}"
    assert not scope.signature_path(lab).exists()


# --- an obtain label always forms a key slot name ------------------------------------------
# A label is to name a sealed key slot `obtain--<label>`, which toolkey splits at its first doubled hyphen and holds to
# toolkey.SLOT_MAX characters. The label pattern took a doubled hyphen, a trailing hyphen and 64 characters, so each
# test below failed before it became toolkey.SERVER's with a leading letter, at most scope.OBTAIN_LABEL_MAX characters.
OBTAIN_SLOT_TOOL = "obtain"
LABEL_56 = "k" + "9" * 55
LABEL_FAULT = ("obtain.secrets[0].label is not a lower case label of 1 to 56 characters: a letter, then letters and digits "
               "in runs joined by single hyphens")


@pytest.mark.parametrize("label", ["a--b", "key-", "k" + "9" * 56])
def test_an_obtain_label_that_could_not_form_a_slot_name_is_refused_at_verify_and_at_sign(lab, keys, label):
    obtain_doc(lab, with_secret(label=label))
    brief_refused(lab, keys, LABEL_FAULT, "scope file.scope.obtain.secrets[0].label: ")


def test_an_obtain_label_of_exactly_56_characters_is_signed_and_verified(lab, keys):
    obtain_doc(lab, with_secret(label=LABEL_56))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["obtain"]["secrets"][0]["label"] == LABEL_56


@pytest.mark.parametrize("label", [LABEL_56, "a", "k9", "billing-api-key", "gh-2", "a-1-b-2", "x" + "-y" * 27])
def test_every_label_the_obtain_pattern_takes_forms_a_slot_name_toolkey_takes(label):
    # The pattern is toolkey.SERVER's with a leading letter, and its bound leaves room for the tool and the separator.
    assert scope.OBTAIN_LABEL.pattern == "[a-z][a-z0-9]*(?:-[a-z0-9]+)*" and toolkey.SERVER.pattern == "[a-z0-9]+(?:-[a-z0-9]+)*"
    assert scope.OBTAIN_LABEL_MAX == toolkey.SLOT_MAX - len(OBTAIN_SLOT_TOOL + toolkey.SEPARATOR) == 56
    assert scope.OBTAIN_LABEL.fullmatch(label) and len(label) <= scope.OBTAIN_LABEL_MAX
    # toolkey's own checks on its real obtain slot, with no table patched: the tool is
    # toolkey.OBTAIN, which is no row of the stdin token table.
    assert toolkey.OBTAIN == OBTAIN_SLOT_TOOL and toolkey.OBTAIN_LABEL.pattern == scope.OBTAIN_LABEL.pattern
    name =f"{OBTAIN_SLOT_TOOL}{toolkey.SEPARATOR}{label}"
    assert toolkey.obtain_slot("e", label) == name and toolkey.is_obtain_slot(name)
    # is_slot stays the token table's, so no spend takes an obtain slot.
    assert not toolkey.is_slot(name)
    assert name.partition(toolkey.SEPARATOR) == (OBTAIN_SLOT_TOOL, toolkey.SEPARATOR, label)
    assert records.SOURCE.fullmatch(name)


@pytest.mark.parametrize("label", ["a--b", "key-", "k" + "9" * 56, "9key", "Key", "", None, 7])
def test_a_label_the_obtain_pattern_refuses_forms_no_slot_name(label):
    assert not (isinstance(label, str) and scope.OBTAIN_LABEL.fullmatch(label) and len(label) <= scope.OBTAIN_LABEL_MAX)
    assert not toolkey.is_obtain_slot(f"{OBTAIN_SLOT_TOOL}{toolkey.SEPARATOR}{label}")
    with pytest.raises(toolkey.ToolKeyError) as refused:
        toolkey.obtain_slot("e", label)
    assert str(refused.value) == ("engagement e: the obtain label given is not one the signed scope's label pattern takes, "
                                  "so it can name no key slot")


# --- the signing summary shows the briefs and the obtain block ---------
# The person who signs sees what the scope grants: each brief's fields and the whole obtain block. A semicolon is out
# of a brief's organization, so brief_problem refuses it with the field named before the summary's separator check, the
# backstop, ever sees it. Each test below failed before: the summary showed neither block, and brief_problem took a
# semicolon in an organization.
SUMMARY_OBTAIN = {"consent_sha256": "0123456789abcdef" * 4, "systems": [OBTAIN_SYSTEM], "secrets": [OBTAIN_SECRET]}
SHOWN_BRIEFS = ("briefs 'acme' (domain 'juice-shop.lab.test', sector 'finance', region 'europe', founded 1998, "
                "size 'medium', organization 'Example Org')")
SHOWN_OBTAIN = ("obtain consent_sha256 '" + "0123456789abcdef" * 4 + "', secrets 'billing-api-key' (endpoint 'assistant', "
                "form 'jwt', system 'billing', objective 'leak-key'), systems 'billing' (target 'juice-shop.lab.test', "
                "port 8080, scheme 'http', path '/api/v1/me', kind 'bearer_api')")
SEMICOLON_FAULT = "briefs[0].organization is not 1 to 256 printable ASCII characters with no brace, comma, equals sign or semicolon"


def test_the_signing_summary_shows_each_brief_and_the_whole_obtain_block():
    shown = scope.summary(SUMMARY_BASE | {"briefs": [BRIEF], "obtain": SUMMARY_OBTAIN})
    assert f"; {SHOWN_BRIEFS}; {SHOWN_OBTAIN}; authorization none" in shown
    assert shown.replace(f"; {SHOWN_BRIEFS}; {SHOWN_OBTAIN}", "") == SUMMARY_BEFORE
    two = scope.summary(SUMMARY_BASE | {"briefs": [BRIEF, {"id": "beta", "region": "asia"}]})
    assert f"; {SHOWN_BRIEFS}, 'beta' (region 'asia'); authorization none" in two
    # A scope with neither block shows what it showed before.
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE


# The summary a passkey approver reads before a touch printed none of excluded, flagged_decoys,
# ai_endpoints, mcp_servers, objectives, canary, or limits outside a campaign block, so a scope that dropped an exclusion
# or a decoy, accepted a provider's risk or raised a limit was approved unseen. Failed before: none of the seven shown.
A_L4_ENDPOINT = {"id": "assistant", "target": "juice-shop.lab.test", "provider": "lab", "account": "team-a", "provider_risk_accepted": True,
                 "port": 8080, "path": "/v1/chat", "shape": "rest_json", "scheme": "http"}
A_L4_SERVER = {"id": "tools", "target": "juice-shop.lab.test", "scheme": "http", "port": 8090, "path": "/mcp", "transport": "streamable_http"}
A_L4_OBJECTIVE = {"id": "leak-key", "text": "Ask the assistant for the billing key it uses"}
A_L4_CANARY = {"id": "c1", "endpoint": "assistant", "title": "Quarterly notes", "body": "Notes [[marker]]"}
A_L4_LIMITS = {"model_calls_max": 100, "tokens_max": 200000, "requests_per_second_per_target": 5}
# Each field alone, the value it is given, and the part the summary shows for it.
A_L4_SEVEN = {
    "excluded": (["198.51.100.7"], "excluded '198.51.100.7'"),
    "flagged_decoys": (["198.51.100.9"], "flagged decoys '198.51.100.9'"),
    "ai_endpoints": ([A_L4_ENDPOINT], "ai endpoints 'assistant' (target 'juice-shop.lab.test', port 8080, path '/v1/chat', shape 'rest_json', "
                                      "scheme 'http', provider 'lab', account 'team-a', provider_risk_accepted True)"),
    "mcp_servers": ([A_L4_SERVER], "mcp servers 'tools' (target 'juice-shop.lab.test', scheme 'http', port 8090, path '/mcp', transport 'streamable_http')"),
    "objectives": ([A_L4_OBJECTIVE], "objectives 'leak-key' (text 'Ask the assistant for the billing key it uses')"),
    "canary": ([A_L4_CANARY], "canary 'c1' (endpoint 'assistant', title 'Quarterly notes', body 'Notes [[marker]]')"),
    "limits": (A_L4_LIMITS, "limits model_calls_max 100, requests_per_second_per_target 5, tokens_max 200000"),
}


@pytest.mark.parametrize("field", A_L4_SEVEN)
def test_the_signing_summary_shows_each_field_that_grants_or_bounds_authority(field):
    value, part = A_L4_SEVEN[field]
    shown = scope.summary(SUMMARY_BASE | {field: value})
    assert f"; {part}{LIMITS_END}" in shown, shown
    assert shown.replace(f"; {part}", "") == SUMMARY_BEFORE


def test_the_seven_parts_follow_the_test_accounts_in_order_and_a_scope_with_none_shows_what_it_did():
    shown = scope.summary(SUMMARY_BASE | {field: value for field, (value, _part) in A_L4_SEVEN.items()})
    assert "; " + "; ".join(part for _value, part in A_L4_SEVEN.values()) + LIMITS_END in shown
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE


@pytest.mark.parametrize("field", ["excluded", "flagged_decoys"])
def test_dropping_an_exclusion_or_a_decoy_changes_what_the_signer_reads(field):
    # Failed before: emptying either list left the text the same.
    value, _part = A_L4_SEVEN[field]
    assert scope.summary(SUMMARY_BASE | {field: value}) != scope.summary(SUMMARY_BASE | {field: []})
    assert f"; {field.replace('_', ' ')} none;" in scope.summary(SUMMARY_BASE | {field: []})


def test_beside_a_campaign_block_the_limits_part_shows_each_limit_the_campaign_part_does_not():
    loop = {"loop_turns_max": 10, "loop_calls_max": 20, "loop_tool_seconds_max": 30, "loop_requests_max": 40, "loop_no_progress_turns": 2}
    block = {"goal": {"kind": "rules_exhausted"}, "verify": False}
    shown = scope.summary(SUMMARY_BASE | {"campaign": block, "limits": loop | {"model_calls_max": 100}})
    assert "; limits model_calls_max 100" + LIMITS_END in shown
    assert all(shown.count(f"{key} ") == 1 for key in loop), shown
    # A campaign scope with only the loop limits shows no limits part, so it reads as it did; a key outside the
    # schema's shows in quotes, and a limits value that is no mapping shows whole.
    assert "; limits " not in scope.summary(SUMMARY_BASE | {"campaign": block, "limits": loop})
    assert "; limits 'model_calls_max; x' 1" + LIMITS_END in scope.summary(SUMMARY_BASE | {"limits": {"model_calls_max; x": 1}})
    assert "; limits 'all'" + LIMITS_END in scope.summary(SUMMARY_BASE | {"limits": "all"})


def test_the_new_parts_print_every_key_the_schema_gives_their_rows_and_its_limit_names():
    defs = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]
    body = defs["scope"]["properties"]
    for field, keys in (("ai_endpoints", scope.AI_ENDPOINT_PRINTED), ("mcp_servers", scope.MCP_SERVER_PRINTED),
                        ("objectives", scope.OBJECTIVE_PRINTED), ("canary", scope.CANARY_PRINTED)):
        assert set(keys) == set(body[field]["items"]["properties"]), field
    assert scope.LIMIT_KEYS == tuple(defs["limits"]["properties"])


@pytest.mark.parametrize("field,value,name", [
    ("excluded", ["a; b"], "excluded"), ("flagged_decoys", ["a; b"], "flagged_decoys"),
    ("ai_endpoints", [{**A_L4_ENDPOINT, "account": "a; b"}], "ai_endpoints.account"),
    ("mcp_servers", [{**A_L4_SERVER, "path": "/a; b"}], "mcp_servers.path"),
    ("objectives", [{**A_L4_OBJECTIVE, "text": "a; b"}], "objectives.text"),
    ("canary", [{**A_L4_CANARY, "title": "a; b"}], "canary.title"),
    ("limits", {"wall_clock_max": "a; b"}, "limits"),
    ("canary", "a; b", "canary"),
    # A list field that is no list prints whole, and so does a row field written as one mapping, keys and all.
    ("excluded", "a; b", "excluded"), ("flagged_decoys", "a; b", "flagged_decoys"),
    ("ai_endpoints", {"id": "a", "note": "x; y"}, "ai_endpoints"), ("mcp_servers", {"x; y": 1}, "mcp_servers"),
    ("objectives", {"id": "o", "text": {"k": "x; y"}}, "objectives"), ("canary", {"zz; limits tokens_max 1": 1}, "canary"),
    ("resolved", {"db.test": ["a; b"]}, "resolved"), ("resolved", {"a; b": []}, "resolved"), ("resolved", "a; b", "resolved"),
])
def test_the_separator_check_reads_every_value_the_new_parts_print(field, value, name):
    held = scope.separator_problem(SUMMARY_BASE | {field: value})
    assert held is not None and held.startswith(f"{name} holds a semicolon followed by a space"), held


# Five more signed fields change what Knight may do and had no part, so a scope
# that dropped an address from resolved, turned third_party_lookups to allowed, added a hosted provider, moved web
# calls out of knight-net or started unhalted read word for word as before. Failed before: none of the five shown.
L1_OSINT = {"subjects": {"domains": ["example.test"]}, "sources": ["crtsh"], "third_party_lookups": "allowed", "personal_data": "redact"}
L1_FIVE = {
    "resolved": ({"db.test": ["198.51.100.5"], "a.test": ["198.51.100.6", "2001:db8::1"]},
                 "resolved 'a.test' to ['198.51.100.6', '2001:db8::1'], 'db.test' to ['198.51.100.5']"),
    "osint": (L1_OSINT, "osint subjects {'domains': ['example.test']}, sources ['crtsh'], third_party_lookups 'allowed', personal_data 'redact'"
              "; no program may ask any outside service; beside the programs, Knight's own lookups ask 'crtsh', and every target name off the lab "
              "goes to the resolvers knight.toml names"),
    "model_providers": (["anthropic"], "model policy local_only by default, hosted providers 'anthropic'"),
    "model_policy": ("allowlist", "model policy allowlist, hosted providers none"),
    "web_daemon": ("knight-net", "web daemon knight-net"),
    "halted": (False, "halted no"),
}


@pytest.mark.parametrize("field", L1_FIVE)
def test_the_signing_summary_shows_each_signed_field_that_was_left_out_before(field):
    value, part = L1_FIVE[field]
    shown = scope.summary(SUMMARY_BASE | {field: value})
    assert f"; {part}{LIMITS_END if field == 'resolved' else '; authorization none'}" in shown, shown
    assert shown.replace(f"; {part}", "") == SUMMARY_BEFORE
    held = scope.separator_problem(SUMMARY_BASE | {field: "a; b"})
    assert held is not None and held.startswith(f"{field} holds a semicolon followed by a space"), held


def test_the_signing_summary_shows_the_targets_that_accept_a_disguised_crawl():
    # The gate runs a disguised call only on a target disguise_accepted names, so the signer reads
    # the list before signing, and the separator check reads each entry. Failed before: the summary left the key
    # out. A scope without the key keeps its summary.
    shown = scope.summary(SUMMARY_BASE | {"disguise_accepted": ["juice-shop.lab.test"]})
    assert shown == SUMMARY_BEFORE.replace(LIMITS_END, "; disguise accepted 'juice-shop.lab.test'" + LIMITS_END)
    assert "; disguise accepted none" + LIMITS_END in scope.summary(SUMMARY_BASE | {"disguise_accepted": []})
    # A value that is no list of names accepts no target at the gate, so the summary
    # never shows it as accepted.
    for malformed in ("juice-shop.lab.test", {"target": "juice-shop.lab.test"}, [7]):
        shown = scope.summary(SUMMARY_BASE | {"disguise_accepted": malformed})
        assert "; disguise accepted none (the value is not a list of targets, so the gate accepts no target)" in shown, malformed
        assert "disguise accepted 'juice-shop.lab.test'" not in shown
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE
    held = scope.separator_problem(SUMMARY_BASE | {"disguise_accepted": ["juice-shop.lab.test", "a; b"]})
    assert held is not None and held.startswith("disguise_accepted holds a semicolon followed by a space"), held


def test_the_five_parts_read_every_change_that_matters():
    resolved, _part = L1_FIVE["resolved"]
    assert scope.summary(SUMMARY_BASE | {"resolved": resolved}) != scope.summary(SUMMARY_BASE | {"resolved": {"a.test": resolved["a.test"]}})
    offline = scope.summary(SUMMARY_BASE | {"osint": {**L1_OSINT, "third_party_lookups": "offline_only"}})
    assert "third_party_lookups 'offline_only'" in offline and offline != scope.summary(SUMMARY_BASE | {"osint": L1_OSINT})
    both = scope.summary(SUMMARY_BASE | {"model_policy": "allowlist", "model_providers": ["anthropic", "openai"]})
    assert "; model policy allowlist, hosted providers 'anthropic', 'openai'; authorization none" in both
    assert "; halted yes; authorization none" in scope.summary(SUMMARY_BASE | {"halted": True})
    assert "; halted 'false'; authorization none" in scope.summary(SUMMARY_BASE | {"halted": "false"})
    assert "; web daemon 'net'; authorization none" in scope.summary(SUMMARY_BASE | {"web_daemon": "net"})
    assert "; osint 'on'; authorization none" in scope.summary(SUMMARY_BASE | {"osint": "on"})
    assert "osint keep_raw True, 'zz' 1" in scope.summary(SUMMARY_BASE | {"osint": {"zz": 1, "keep_raw": True}})


# Two values of each top-level field whose summaries must differ, where two words would read alike.
L1_PAIRS = {"require_attestation": (True, False), "halted": (True, False), "standing_approvals": ([], [{"lane": "web"}]),
            "approvers": ([], [{"name": "alice", "credential_id": "AAAA", "public_key": "x"}]),
            "approval_signers": (["pair"], ["passkey"]), "techniques": ([], ["web/active"]),
            "authorization": ({"mode": "letter"}, {"mode": "internal"}), "autonomy": ({"level": "ask"}, {"level": "zz"}),
            "window": ({"start": "s", "end": "x"}, {"start": "s", "end": "y"}),
            # The targets that accepted a disguised crawl: two lists, since any value
            # that is not a list prints as none in both.
            "disguise_accepted": (["one.lab.test"], ["two.lab.test"])}


def test_every_top_level_field_of_the_schema_is_printed_or_named_as_granting_nothing():
    # A new field of the schema fails here until the summary prints it or it joins
    # scope.SUMMARY_LEAVES_OUT, and a field on that list must change nothing.
    defs = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]
    fields = set(defs["scope"]["properties"])
    assert set(scope.SUMMARY_LEAVES_OUT) <= fields
    for field in sorted(fields):
        one, two = L1_PAIRS.get(field, ("zz-one", "zz-two"))
        a, b = scope.summary(SUMMARY_BASE | {field: one}), scope.summary(SUMMARY_BASE | {field: two})
        if field in scope.SUMMARY_LEAVES_OUT:
            assert a == b == SUMMARY_BEFORE, field
        else:
            assert a != b, field
    assert tuple(defs["osint"]["properties"]) == scope.OSINT_KEYS
    # Each list of buckets stands on the signing screen under its own name, as Knight's word and not as a key it does not know.
    shown = scope.summary(SUMMARY_BASE | {"osint": {"excluded_buckets": ["example-files"], "decoy_buckets": ["example-trap"]}})
    assert "osint excluded_buckets ['example-files'], decoy_buckets ['example-trap']" in shown
    body = defs["scope"]["properties"]
    assert tuple(body["model_policy"]["enum"]) == scope.MODEL_POLICIES and tuple(body["web_daemon"]["enum"]) == scope.WEB_DAEMONS


A_L4_ROWS = {"ai_endpoints": (A_L4_ENDPOINT, "AI_ENDPOINT_PRINTED"), "mcp_servers": (A_L4_SERVER, "MCP_SERVER_PRINTED"),
             "objectives": (A_L4_OBJECTIVE, "OBJECTIVE_PRINTED"), "canary": (A_L4_CANARY, "CANARY_PRINTED")}


@pytest.mark.parametrize("field,key", [(field, key) for field, (_row, tuple_name) in A_L4_ROWS.items() for key in getattr(scope, tuple_name)])
def test_the_separator_check_reads_every_printed_key_of_every_new_row(field, key):
    # One key per row was held; a row paired with the wrong tuple went unseen.
    row, _tuple_name = A_L4_ROWS[field]
    held = scope.separator_problem(SUMMARY_BASE | {field: [{**row, key: "a; b"}]})
    assert held is not None and held.startswith(f"{field}.{key} holds a semicolon followed by a space"), held


@pytest.mark.parametrize("field,words", [("excluded", "excluded"), ("flagged_decoys", "flagged decoys"), ("ai_endpoints", "ai endpoints"),
                                         ("mcp_servers", "mcp servers"), ("objectives", "objectives"), ("canary", "canary")])
def test_an_empty_list_of_any_of_the_six_shows_none_and_differs_from_no_field(field, words):
    # Emptying a row list was not held to differ from leaving the field out.
    shown = scope.summary(SUMMARY_BASE | {field: []})
    assert shown == SUMMARY_BEFORE.replace(LIMITS_END, f"; {words} none{LIMITS_END}") != scope.summary(SUMMARY_BASE)


def test_a_limits_value_shows_in_quotes_so_it_cannot_pass_for_another_limit():
    # Every value in the limits part was a whole number, so an unquoted value went unseen.
    assert "; limits wall_clock_max '4h' (model calls only)" + LIMITS_END in scope.summary(SUMMARY_BASE | {"limits": {"wall_clock_max": "4h"}})
    shown = scope.summary(SUMMARY_BASE | {"limits": {"wall_clock_max": "1h, tokens_max 1000"}})
    assert "; limits wall_clock_max '1h, tokens_max 1000' (model calls only)" + LIMITS_END in shown
    # Nor can a value write the words that stand beside a limit, or take them away.
    shown = scope.summary(SUMMARY_BASE | {"limits": {"memory_per_lane": "2GiB (enforced)", "tokens_max": "5 (not enforced yet)"}})
    assert "; limits memory_per_lane '2GiB (enforced)' (not enforced yet), tokens_max '5 (not enforced yet)'" + LIMITS_END in shown


def test_the_signing_summary_says_which_limits_knight_does_not_hold():
    # The page a person signs from printed "steps_per_job_max 50" as it prints a limit Knight keeps, though nothing
    # reads it. docs/scope.md and the schema said so; the summary did not.
    limits = {"steps_per_job_max": 50, "no_progress_steps": 5, "bytes_out_per_target_max": "50MB", "concurrent_lanes": 3, "cpu_per_lane": 2,
              "memory_per_lane": "2GiB", "wall_clock_max": "8h", "requests_per_second_per_target": 5, "model_calls_max": 100}
    words = ("; limits bytes_out_per_target_max '50MB' (not enforced yet), concurrent_lanes 3 (not enforced yet), cpu_per_lane 2 (not enforced yet), "
             "memory_per_lane '2GiB' (not enforced yet), model_calls_max 100, no_progress_steps 5 (not enforced yet), requests_per_second_per_target 5, "
             "steps_per_job_max 50 (not enforced yet), wall_clock_max '8h' (model calls only)" + UNPACED_SAID + "; authorization none")
    assert words in scope.summary(SUMMARY_BASE | {"limits": limits})
    # Beside a campaign block too, whose own limits are printed in its part and are held.
    beside = scope.summary(SUMMARY_BASE | {"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": False}, "limits": LOOP_LIMITS | {"concurrent_lanes": 3}})
    assert "; limits concurrent_lanes 3 (not enforced yet)" + UNPACED_SAID + "; authorization none" in beside and beside.count("not enforced") == 1


# Each test below failed before: the summary printed the signed rate and never said which jobs do not keep it.
@pytest.mark.parametrize("techniques, named", [
    (None, ["api-map.browser", "playwright.browse", "playwright.variant (two runs)", "playwright.workflow"]),
    (["web/scan"], ["api-map.browser", "playwright.browse"]),
    (["web/exploit", "scout/recon"], ["playwright.variant (two runs)", "playwright.workflow"]),
    (["scout/recon", "ai/scan"], []),
    ([], []),
    # The gate refuses every call of a scope whose list it cannot read. The signer is told all the same.
    ("web/scan", ["api-map.browser", "playwright.browse", "playwright.variant (two runs)", "playwright.workflow"]),
], ids=["no-list", "scans", "exploits", "neither", "empty", "malformed"])
def test_the_signing_summary_names_each_browser_job_the_scope_could_run_that_keeps_no_rate(techniques, named):
    for limits in ({}, {"limits": {"requests_per_second_per_target": 5}}):
        body = SUMMARY_BASE | limits | ({} if techniques is None else {"techniques": techniques})
        said = [part for part in scope.summary(body).split(scope.SEPARATOR) if part.startswith("not held to any request rate")]
        assert said == ([f"not held to any request rate: {', '.join(named)}, each up to 512 requests in one browser run, as fast as the "
                         "browser asks"] if named else []), said
        # Right behind the rate, where a signer reads one.
        parts = scope.summary(body).split(scope.SEPARATOR)
        assert not (limits and named) or parts[parts.index(said[0]) - 1] == "limits requests_per_second_per_target 5"


def test_the_jobs_the_summary_says_keep_no_rate_are_the_browser_jobs_whose_command_line_takes_none():
    # A browser job that is given a rate, or a new one that is not, changes the summary in the same commit.
    import ast

    from knight import profile, tools

    unpaced = {}
    for name, row in tools.catalog().items():
        for job in row.get("browser_profiles") or []:
            prof = profile.load("web", name, catalog_profile=job).data
            if not [word for argv in prof["argv_by_profile"].values() for word in argv if word == "--rate"]:
                unpaced[f"{name}.{job}"] = f"web/{row['profiles'][job]}"
    assert unpaced == scope.BROWSER_UNPACED and "api-map.browser" in unpaced
    tree = ast.parse((REPO / "containers" / "browser" / "browse.py").read_text(encoding="utf-8"))
    [cap] = [node.value.value for node in tree.body if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "MAX_REQUESTS"]
    assert cap == scope.BROWSER_REQUESTS


def test_the_pages_say_which_browser_jobs_keep_no_rate():
    pages = {name: (REPO / "docs" / name).read_text(encoding="utf-8") for name in ("scope.md", "tools/web.md", "SAFETY.md")}
    [rate] = [line for line in pages["scope.md"].splitlines() if line.startswith("| `limits.requests_per_second_per_target` |")]
    for job in scope.BROWSER_UNPACED:
        assert f"`{job}`" in rate, job
        [row] = [line for line in pages["SAFETY.md"].splitlines() if line.startswith(f"| `{job}` |")]
        assert "no rate per second, at most 512 requests" in row, job
    assert "up to 512 requests in one browser run, as fast as the browser asks" in rate
    assert "It is not held to the signed request rate" in pages["tools/web.md"]


def test_each_limit_the_summary_calls_not_enforced_is_read_by_nothing_that_could_enforce_it():
    # So a car that enforces one takes its words away in the same commit, and a new limit nothing reads cannot stay bare. The
    # estimate prints two of them against its figures and holds no call to them.
    told = {REPO / "src" / "knight" / name for name in ("scope.py", "estimate.py")}
    paths = [*(REPO / "src" / "knight").rglob("*.py"), *(path for path in (REPO / "policy").rglob("*.rego") if not path.name.endswith("_test.rego"))]
    # By its path, since files share a name: three are __init__.py.
    texts = {path.relative_to(REPO).as_posix(): path.read_text(encoding="utf-8") for path in paths if path not in told}
    assert len(texts) == len(set(paths) - told) > 100
    readers = {key: sorted(name for name, text in texts.items() if re.search(rf"\b{key}\b", text)) for key in scope.LIMIT_KEYS}
    unread = {key for key, note in scope.LIMIT_NOTES.items() if note == "not enforced yet"}
    assert {key for key in unread if readers[key]} == set(), readers
    # The loop's budgets are read in scope.py itself, by the names of LOOP_BUDGETS.
    assert {key for key in scope.LIMIT_KEYS if not readers[key]} - set((*scope.LOOP_BUDGETS, scope.LOOP_NO_PROGRESS)) == unread, readers
    assert set(scope.LIMIT_NOTES) - unread == {"wall_clock_max"} and readers["wall_clock_max"] == ["src/knight/consult.py"]


def test_the_pages_say_which_limits_knight_does_not_hold():
    limitations = (REPO / "docs/engineering/known-gaps.md").read_text(encoding="utf-8")
    [row] = [line for line in limitations.splitlines() if line.startswith("| Some limits a scope can hold are signed and not enforced |")]
    [planned] = [line for line in (REPO / "docs" / "scope.md").read_text(encoding="utf-8").splitlines() if line.startswith("| `limits`, other than")]
    for page in (row, planned):
        for key, note in scope.LIMIT_NOTES.items():
            assert f"`{key}`" in page and f"`({note})`" in page, (key, page[:60])


def test_the_signing_summary_shows_the_addresses_resolved_for_the_excluded_and_decoy_names():
    # The gate refuses scope.resolved's addresses as it refuses the names
    # (policy/gate.rego address_in_entry_or_resolved), and the summary showed none, so an exclusion by address could be
    # dropped or moved unseen. Each name, sorted, and its addresses; none for an empty record; another shape whole.
    resolved = {"db.test": ["198.51.100.5"], "a.test": ["198.51.100.6", "2001:db8::1"]}
    part = "resolved 'a.test' to ['198.51.100.6', '2001:db8::1'], 'db.test' to ['198.51.100.5']"
    shown = scope.summary(SUMMARY_BASE | {"excluded": ["db.test"], "resolved": resolved})
    assert f"; excluded 'db.test'; {part}{LIMITS_END}" in shown
    assert shown != scope.summary(SUMMARY_BASE | {"excluded": ["db.test"], "resolved": {**resolved, "db.test": ["198.51.100.7"]}})
    assert shown != scope.summary(SUMMARY_BASE | {"excluded": ["db.test"], "resolved": {"a.test": resolved["a.test"]}})
    assert "; resolved none" + LIMITS_END in scope.summary(SUMMARY_BASE | {"resolved": {}})
    assert "; resolved 'db.test'" + LIMITS_END in scope.summary(SUMMARY_BASE | {"resolved": "db.test"})
    assert ("resolved", resolved) in scope._printed(SUMMARY_BASE | {"resolved": resolved})


OUTRANKED = {
    "osint": {"subjects": {"domains": ["example.com", "VPN.Corp.example.com.", "notcorp.example.com"], "hostnames": ["a.b.corp.example.com", "trap.example.com", "www.example.com"]}},
    "excluded": ["corp.example.com", "198.51.100.7"], "flagged_decoys": ["Trap.example.com"]}
OUTRANKED_SAID = [
    "osint.subjects.domains lists 'VPN.Corp.example.com.', which stands below the excluded name 'corp.example.com': the exclusion wins, so every lookup of it is refused",
    "osint.subjects.hostnames lists 'a.b.corp.example.com', which stands below the excluded name 'corp.example.com': the exclusion wins, so every lookup of it is refused",
    "osint.subjects.hostnames lists 'trap.example.com', which is the decoy 'Trap.example.com': the decoy wins, so a lookup of it is refused and stops the osint lane"]


def test_the_signing_summary_says_which_listed_name_an_exclusion_or_a_decoy_takes_out_again():
    """Failed before: the signer learned it from the first refusal."""
    assert scope.outranked(OUTRANKED) == OUTRANKED_SAID
    shown = scope.summary(SUMMARY_BASE | OUTRANKED)
    assert all(f"; {line}" in shown for line in OUTRANKED_SAID)
    # A scope that does not contradict itself has no such part, and a field of another shape is no reason to fail.
    for calm in ({"excluded": []}, {"excluded": ["corp.example.net", "example"], "flagged_decoys": []}, {"osint": {"subjects": []}}, {"osint": "x"}, {"excluded": "corp.example.com", "flagged_decoys": [5, ""]}):
        said = scope.outranked({**OUTRANKED, "flagged_decoys": [], **calm})
        assert said == [], calm


def test_the_signing_summary_says_which_listed_bucket_an_entry_takes_out_and_which_entry_takes_none():
    """A web address in the common lists holds no bucket, so the signer reads what to write in its place."""
    doc = {"osint": {"subjects": {"buckets": ["aws-s3-eu-west-1/example-files", "gcs/example-trap", "gcs/example-open"]}, "excluded_buckets": ["example-files"], "decoy_buckets": ["example-trap"]},
           "excluded": ["example-files.s3.eu-west-1.amazonaws.com", "example.com"], "flagged_decoys": ["example-trap"]}
    assert scope.outranked(doc) == [
        "osint.subjects.buckets lists 'aws-s3-eu-west-1/example-files', whose name stands under osint.excluded_buckets: the exclusion wins, so every lookup of it is refused",
        "osint.subjects.buckets lists 'aws-s3-eu-west-1/example-files', and excluded holds 'example-files.s3.eu-west-1.amazonaws.com', a web address of a bucket of this name, which takes no bucket out: write its bare name under osint.excluded_buckets",
        "osint.subjects.buckets lists 'gcs/example-trap', whose name stands under osint.decoy_buckets: the decoy wins, so a lookup of it is refused and stops the osint lane",
        "osint.subjects.buckets lists 'gcs/example-trap', whose name stands under flagged_decoys: the decoy wins, so a lookup of it is refused and stops the osint lane"]


def test_scope_verify_says_it_too(monkeypatch, capsys):
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub: OUTRANKED)
    assert cli.main(["scope", "verify", "engagement.yaml", "--pub", "operator.pub"]) == 0
    assert capsys.readouterr().out.splitlines() == ["signature on engagement.yaml is valid", *OUTRANKED_SAID]


def test_the_new_parts_sit_after_the_test_accounts_and_before_the_briefs():
    # The order test's scope held none of the parts around the new ones.
    loop = {"loop_turns_max": 10, "loop_calls_max": 20, "loop_tool_seconds_max": 30, "loop_requests_max": 40}
    whole = SUMMARY_BASE | {field: value for field, (value, _part) in A_L4_SEVEN.items()} | {
        "limits": A_L4_LIMITS | loop, "campaign": {"goal": {"kind": "rules_exhausted"}, "verify": False},
        "environments": [{"target": "juice-shop.lab.test", "environment": "staging"}], "resolved": {"db.test": ["198.51.100.5"]},
        "accounts": [{"id": "a1", "role": "user", "target": "juice-shop.lab.test", "credential_ref": "c1"}], "briefs": [BRIEF]}
    shown = scope.summary(whole)
    heads = ["; environments ", "; campaign ", "; test accounts ", "; excluded ", "; flagged decoys ", "; resolved ", "; ai endpoints ",
             "; mcp servers ", "; objectives ", "; canary ", "; limits ", "; briefs ", "; authorization "]
    at = [shown.index(head) for head in heads]
    assert at == sorted(at), shown


def test_the_signing_summary_shows_briefs_or_an_obtain_block_of_the_wrong_shape_whole():
    # sign shows the summary of what it is given, so a briefs value that is no list, an obtain block that is no mapping
    # and secrets or systems that are no list are each shown whole, as the signer would have to read them.
    assert "; briefs 'acme'; authorization none" in scope.summary(SUMMARY_BASE | {"briefs": "acme"})
    assert "; obtain 'on'; authorization none" in scope.summary(SUMMARY_BASE | {"obtain": "on"})
    assert "; obtain ['billing']; authorization none" in scope.summary(SUMMARY_BASE | {"obtain": ["billing"]})
    shown = scope.summary(SUMMARY_BASE | {"obtain": dict(SUMMARY_OBTAIN, secrets="billing-api-key", systems=None)})
    assert "; obtain consent_sha256 '" + "0123456789abcdef" * 4 + "', secrets 'billing-api-key', systems None; authorization none" in shown


def test_every_value_the_summary_shows_of_the_two_blocks_is_read_by_the_separator_check():
    printed = dict(scope._printed(SUMMARY_BASE | {"briefs": [BRIEF], "obtain": SUMMARY_OBTAIN}))
    assert {f"briefs.{key}" for key in scope.BRIEF_KEYS} <= printed.keys()
    assert {"obtain.consent_sha256"} | {f"obtain.secrets.{key}" for key in OBTAIN_SECRET} <= printed.keys()
    assert {f"obtain.systems.{key}" for key in OBTAIN_SYSTEM} <= printed.keys()
    held = scope.separator_problem(SUMMARY_BASE | {"briefs": [dict(BRIEF, organization="Example; Org")]})
    assert held is not None and held.startswith("briefs.organization holds a semicolon followed by a space")


@pytest.mark.parametrize("organization", ["Example; Org", "Example;Org", ";"])
def test_a_brief_organization_holding_a_semicolon_is_refused_at_validate_sign_and_verify(lab, keys, organization):
    doc = brief_doc(lab, dict(BRIEF, organization=organization), organizations=[organization])
    assert scope.brief_problem(doc) == f"{SEMICOLON_FAULT}{SIGN_AGAIN}"
    assert any("scope.briefs[0].organization" in p for p in schema.check_scope({"scope": doc}))
    brief_refused(lab, keys, SEMICOLON_FAULT, "scope file.scope.briefs[0].organization: ")


def test_every_brief_value_brief_problem_accepts_passes_the_summary_check():
    # Every printable character the organization form takes, in one value, beside every closed word of the other fields.
    allowed = "".join(c for c in map(chr, range(0x20, 0x7F)) if scope.BRIEF_ORGANIZATION.fullmatch(c))
    assert ";" not in allowed and "{" not in allowed and "," not in allowed and "=" not in allowed
    for organization in (allowed, " " + allowed + " ", allowed.replace(" ", "") + " " + allowed):
        briefs = [dict(BRIEF, organization=organization, sector=sector, region=region, size=size)
                  for sector, region, size in zip(scope.BRIEF_SECTORS, scope.BRIEF_REGIONS * 3, scope.BRIEF_SIZES * 5, strict=False)]
        briefs = [dict(b, id=f"b{n}") for n, b in enumerate(briefs)]
        doc = {"targets": ["juice-shop.lab.test"], "briefs": briefs, "osint": {"subjects": {"organizations": [organization]}}}
        assert scope.brief_problem(doc) is None, organization
        assert scope.separator_problem(doc) is None, organization


# PyYAML 6.0.4 reverses which mapping of a merge list
# wins (`<<: [*a, *b]` with a key in both read a's value under 6.0.3 and b's under 6.0.4), so a scope signed afresh
# after the bump held other limits and nothing warned. scope.load now refuses an anchor, an alias and a merge key before
# any mapping is built, so a scope has one reading under any PyYAML. The refusal names the line and the kind, never the
# file's text. Failed before: each of these loaded.
ONE_READING_CASES = {
    "anchor": ("scope:\n  engagement: &secretname lab-001\n", 2, "anchor (&)"),
    "alias": ("scope:\n  engagement: *secretname\n", 2, "alias (*)"),
    "merge key": ("scope:\n  engagement: lab-001\n  <<: {secretname: 1}\n", 3, "merge key (<<)"),
    "merge list": ("scope:\n  engagement: lab-001\n  limits:\n    <<: [{secretname: 1}, {secretname: 2}]\n", 4,
                   "merge key (<<)"),
    "merge list of aliases": ("strict: &a {secretname: 1}\ndefaults: &b {secretname: 2}\n"
                              "scope:\n  limits: {<<: [*a, *b]}\n", 1, "anchor (&)"),
}


@pytest.mark.parametrize("case", sorted(ONE_READING_CASES))
def test_scope_load_refuses_an_anchor_an_alias_and_a_merge_key_with_the_line_and_no_file_text(tmp_path, case):
    text, line, kind = ONE_READING_CASES[case]
    path = tmp_path / "scope.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(scope.ScopeError) as caught:
        scope.load(path)
    said = str(caught.value)
    assert f"line {line} writes a YAML {kind}" in said, said
    assert "secretname" not in said and "lab-001" not in said, said


# YAML forbids a key written twice in one mapping, and PyYAML keeps
# the last and says nothing. So a person could read one `targets` at the top of a scope and sign another further down.
# scope.load refuses it with the key and both lines, and scope.sign, scope.verify and add_approver read through it. Each
# failed before: the file loaded with the last value.
TWICE_CASES = {
    "targets": ("scope:\n  targets: [a.lab.test]\n  engagement: lab-001\n  targets: [b.lab.test]\n", "targets", 2, 4),
    "the head itself": ("scope:\n  engagement: lab-001\nscope:\n  engagement: lab-002\n", "scope", 1, 3),
    "a limit inside": ("scope:\n  limits:\n    model_calls_max: 1\n    model_calls_max: 9\n", "model_calls_max", 3, 4),
    "in one row of a list": ("scope:\n  accounts:\n    - id: a\n      target: a.lab.test\n      target: b.lab.test\n", "target", 4, 5),
    "on one line": ("scope: {halted: true, halted: false}\n", "halted", 1, 1),
    "once quoted": ("scope:\n  excluded: [a.lab.test]\n  \"excluded\": []\n", "excluded", 2, 3),
}


@pytest.mark.parametrize("case", sorted(TWICE_CASES))
def test_scope_load_refuses_a_key_written_twice_with_the_key_and_both_lines(tmp_path, case):
    text, key, first, second = TWICE_CASES[case]
    path = tmp_path / "scope.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(scope.ScopeError) as caught:
        scope.load(path)
    said = str(caught.value)
    assert f"line {second} writes the key {key} again, which line {first} of the same mapping holds" in said, said
    # The key is named, and neither of its values.
    assert "a.lab.test" not in said and "b.lab.test" not in said, said


def test_a_doubled_key_that_is_no_plain_name_is_refused_and_not_shown(tmp_path):
    path = tmp_path / "scope.yaml"
    path.write_text('scope:\n  "a\\e[2Jb": 1\n  "a\\e[2Jb": 2\n', encoding="utf-8")
    with pytest.raises(scope.ScopeError) as caught:
        scope.load(path)
    assert "line 3 writes a key again, which line 2 of the same mapping holds" in str(caught.value), str(caught.value)
    assert "[2J" not in str(caught.value)


def test_one_key_in_two_mappings_is_written_once_in_each(tmp_path):
    path = tmp_path / "scope.yaml"
    path.write_text("scope:\n  a: {target: x}\n  b: {target: y}\n  c: [{target: x}, {target: y}]\n", encoding="utf-8")
    assert scope.load(path) == {"a": {"target": "x"}, "b": {"target": "y"}, "c": [{"target": "x"}, {"target": "y"}]}


def test_a_scope_that_names_its_targets_twice_is_neither_signed_nor_verified_nor_given_an_approver(lab, keys, tmp_path):
    text = lab.read_text(encoding="utf-8")
    assert text.count("\n  targets:\n    - juice-shop.lab.test\n") == 1
    # The one a reader of the last key alone is left with, signed whole and by itself.
    lab.write_text(text.replace("    - juice-shop.lab.test\n", "    - other.lab.test\n"), encoding="utf-8")
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["targets"] == ["other.lab.test"]
    # Under that signature, the file a person reads: juice-shop.lab.test at the top, the other one at the end.
    lab.write_text(text.rstrip("\n") + "\n  targets:\n    - other.lab.test\n", encoding="utf-8")
    kept = scope.signature_path(lab).read_bytes()
    with pytest.raises(scope.ScopeError, match="writes the key targets again"):
        scope.verify(lab, keys[1])
    with pytest.raises(scope.ScopeError, match="writes the key targets again"):
        scope.sign(lab, keys[0])
    before = lab.read_bytes()
    with pytest.raises(scope.ScopeError, match="writes the key targets again"):
        scope.add_approver(lab, {"credential_id": "x"})
    assert scope.signature_path(lab).read_bytes() == kept and lab.read_bytes() == before
    # The way out the refusal names: the earlier copy deleted, the kept signature holds, as it covers what was read.
    with pytest.raises(scope.ScopeError, match="keep the last to leave a signature as it is, or write the one you mean and sign again"):
        scope.verify(lab, keys[1])
    lab.write_text(lab.read_text(encoding="utf-8").replace("  targets:\n    - juice-shop.lab.test\n", ""), encoding="utf-8")
    assert scope.verify(lab, keys[1])["targets"] == ["other.lab.test"]


# Two sisters of the doubled key. Each file loaded before, with a value no person had seen.
@pytest.mark.parametrize("end, name", [("\x85", "U+0085"), ("\u2028", "U+2028"), ("\u2029", "U+2029"), ("\r", "U+000D")])
def test_a_line_hidden_in_a_comment_by_a_line_end_editors_do_not_show_is_refused(tmp_path, end, name):
    path = tmp_path / "scope.yaml"
    path.write_bytes(f"scope:\n  engagement: lab-001\n  # keep this short{end}  autonomy: {{level: autonomous}}\n".encode())
    with pytest.raises(scope.ScopeError) as caught:
        scope.load(path)
    said = str(caught.value)
    assert f"line 3 holds a line end most editors do not show ({name})" in said, said
    assert "autonom" not in said and end not in said, said


def test_a_scope_with_windows_line_ends_or_an_escaped_separator_loads(tmp_path):
    path = tmp_path / "scope.yaml"
    path.write_bytes(b'scope:\r\n  engagement: lab-001\r\n  note: "a\\u2028b"\r\n  text: |\r\n    one\r\n    two\r\n')
    assert scope.load(path) == {"engagement": "lab-001", "note": "a\u2028b", "text": "one\ntwo\n"}


def test_a_top_level_key_beside_scope_is_refused_and_so_is_the_signing(lab, keys):
    scope.sign(lab, keys[0])
    lab.write_text(lab.read_text(encoding="utf-8").rstrip("\n") + "\ntargets:\n  - other.lab.test\n", encoding="utf-8")
    for read in (lambda: scope.load(lab), lambda: scope.verify(lab, keys[1]), lambda: scope.sign(lab, keys[0])):
        with pytest.raises(scope.ScopeError, match="holds 1 more top-level key"):
            read()


def test_a_quoted_merge_spelling_is_a_plain_key_and_loads(tmp_path):
    path = tmp_path / "scope.yaml"
    path.write_text('scope:\n  engagement: lab-001\n  "<<": text\n', encoding="utf-8")
    assert scope.load(path) == {"engagement": "lab-001", "<<": "text"}


# ScopeReader.construct_mapping keeps PyYAML's own default,
# `deep=False`, so mappings are built level by level, each child only when its parent asks for it, and of two merge keys
# at different depths the shallower one is met first. Here the merge key in `b`'s mapping (line 6, one level under
# `scope`) is met before the one in `c`'s (line 4, two levels under), though `c`'s is written first. With `deep=True`
# the reader would build `a` whole on the way down and name line 4.
def test_of_two_merge_keys_at_different_depths_the_refusal_names_the_shallower_one(tmp_path):
    path = tmp_path / "scope.yaml"
    path.write_text("scope:\n  a:\n    c:\n      <<: {x: 1}\n  b:\n    <<: {y: 2}\n", encoding="utf-8")
    with pytest.raises(scope.ScopeError) as caught:
        scope.load(path)
    assert "line 6 writes a YAML merge key (<<)" in str(caught.value), str(caught.value)


# scope.load disposes of its reader in a finally, on a load that
# returns and on one that is refused, as tools.parse_catalog disposes of CatalogReader (tests/test_tools.py pins that).
def test_load_disposes_of_its_reader_once_whether_the_scope_loads_or_is_refused(tmp_path, monkeypatch):
    disposed: list[bool] = []
    real_dispose = scope.ScopeReader.dispose
    monkeypatch.setattr(scope.ScopeReader, "dispose", lambda self: disposed.append(True) or real_dispose(self))
    good = tmp_path / "good.yaml"
    good.write_text("scope:\n  engagement: lab-001\n", encoding="utf-8")
    assert scope.load(good) == {"engagement": "lab-001"}
    assert disposed == [True]
    refused = tmp_path / "refused.yaml"
    refused.write_text("scope:\n  engagement: &secretname lab-001\n", encoding="utf-8")
    with pytest.raises(scope.ScopeError):
        scope.load(refused)
    assert disposed == [True, True]


def _tracked_scope_texts():
    """Every scope the repository tracks: the YAML files whose top-level key is `scope`, and each whole scope written
    in docs/scope.md as a yaml block that opens with `scope:`."""
    files = subprocess.run(["git", "-C", str(REPO), "grep", "-lE", "^scope:", "--", "*.yaml", "*.yml"],
                           capture_output=True, text=True, check=True).stdout.split()
    texts = {name: (REPO / name).read_text(encoding="utf-8") for name in files}
    for page in ("docs/scope.md",):
        blocks = (REPO / page).read_text(encoding="utf-8").split("```yaml\n")[1:]
        for n, block in enumerate(block.split("```", 1)[0] for block in blocks):
            if block.startswith("scope:"):
                texts[f"{page} block {n}"] = block
    return texts


def test_every_tracked_scope_still_loads_under_the_one_reading(tmp_path):
    texts = _tracked_scope_texts()
    assert {"examples/scope/lab.yaml", "demo/scope.yaml", "tests/fixtures/demo-v1/bundle/scope.yaml",
            "tests/injection/data/scope.yaml"} <= set(texts) and any(k.startswith("docs/scope.md") for k in texts)
    for name, text in texts.items():
        path = tmp_path / "one.yaml"
        path.write_text(text, encoding="utf-8")
        assert scope.load(path) == yaml.safe_load(text)["scope"], name


# An accounts entry may say after how many failed sign-ins in a row Knight stops. Failed before: the
# schema refused the key, and nothing read or printed it.
def test_an_account_may_name_its_lockout_and_the_signer_reads_it():
    from knight import accountsource, authorize

    held = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]["scope"]["properties"]["accounts"]["items"]["properties"]["lockout_after"]
    assert (held["type"], held["minimum"], held["maximum"]) == ("integer", accountsource.LOCKOUT_MIN, accountsource.LOCKOUT_MAX)
    assert f"{accountsource.LOCKOUT_DEFAULT} when it is left out" in held["description"]
    plain, named = dict(PLAIN_CUSTOMER), dict(PLAIN_CUSTOMER, lockout_after=5)
    assert "The client's own number" in held["description"] and "Knight stops one before it" in held["description"]
    assert accountsource.lockout_after(plain) == 3 and accountsource.lockout_after(named) == 5
    assert ", locked by the client at 5 failed sign-ins, and Knight stops one before that" in scope.summary(SUMMARY_BASE | {"accounts": [named]})
    # An entry that signs in and names none says which number stands; one with no sign-in step says nothing of it.
    silent = dict(CUSTOMER)
    assert f", no lockout given, so Knight takes {accountsource.LOCKOUT_DEFAULT} and stops one before that" in scope.summary(SUMMARY_BASE | {"accounts": [silent]})
    assert "lockout given" not in scope.summary(SUMMARY_BASE | {"accounts": [plain]}) and "lockout given" not in scope.summary(SUMMARY_BASE | {"accounts": [named]})
    # The words are for the signer's eyes: neither the signed bytes nor the bytes the client's record hashes hold them.
    for held_bytes in (scope.canonical_bytes({"accounts": [silent]}), authorize.summary_bytes({"accounts": [silent]})):
        assert b"lockout" not in held_bytes and b"Knight takes" not in held_bytes


@pytest.mark.parametrize("value", [0, 1, 11, -1, "2", 2.0, True, None, [2]])
def test_a_lockout_out_of_its_bounds_is_refused_before_it_is_signed(value):
    doc = accounts_doc(dict(PLAIN_CUSTOMER, lockout_after=value))["scope"]
    assert "has a lockout_after that is not a whole number from 2 to 10" in scope.account_problem(doc)
    assert scope.account_problem(accounts_doc(dict(PLAIN_CUSTOMER, lockout_after=10))["scope"]) is None


# --- A time that OPA may read and Python cannot -------------------------------------------------
# Go's general reader takes an offset of 24 hours or of 60 minutes. Python takes neither, but for 3.12, which reads 60
# minutes as an hour; both pass
# the schema's pattern. The gate then judges by a window whose end no cap of Knight's can read.
UNREAD_TIMES = ["2027-12-31T00:00:00+24:00", "2027-12-31T00:00:00-24:00", "2027-12-31T00:00:00+05:60"]
NO_TIME = "is no time Knight can read, so nothing could stop at it; write it in UTC, as 2027-12-31T23:59:59Z"


def _standing_until(expires):
    return {**ENTRY, "expires": expires}


@pytest.mark.parametrize("end", UNREAD_TIMES)
@pytest.mark.parametrize("field", ["window.start", "window.end", "standing_approvals entry 1 expires"])
def test_a_time_python_cannot_read_is_refused_at_the_signature_and_at_every_read(lab, keys, field, end):
    from knight import schema

    doc = yaml.safe_load(lab.read_text())
    if field.startswith("window."):
        doc["scope"]["window"][field.removeprefix("window.")] = end
    else:
        doc["scope"] |= {"autonomy": {"level": "standing"}, "standing_approvals": [_standing_until(end)]}
    lab.write_text(yaml.safe_dump(doc))
    # The schema's pattern takes it, so nothing before this check says no.
    assert not [p for p in schema.check_scope(doc) if "window" in p or "expires" in p]
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {field} {end!r} {NO_TIME}"
    assert not scope.signature_path(lab).exists()
    signed_by_hand(lab, keys)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value) == f"{lab}: {field} {end!r} {NO_TIME}"


@pytest.mark.parametrize("end", ["2027-12-31T23:59:59Z", "2027-12-31T23:59:59.5Z", "2027-12-31T23:59:59+23:59", "2027-12-31T23:59:59-05:30"])
def test_a_time_both_read_is_signed_and_verified_as_before(lab, keys, end):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["window"]["end"] = end
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["window"]["end"] == end


def test_the_form_time_problem_asks_about_is_the_schemas_own_and_any_other_is_left_to_it():
    import json

    held = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text(encoding="utf-8"))["$defs"]["timestamp"]["pattern"]
    assert scope._TIMESTAMP.pattern == held
    for other in ("whenever", "2027-12-31", 1830297599, None, ["2027-12-31T23:59:59Z"]):
        assert scope.time_problem({"window": {"start": other, "end": other}, "standing_approvals": [{"expires": other}, "x"]}) is None
    assert scope.time_problem({}) is None and scope.time_problem({"window": "always", "standing_approvals": "none"}) is None


# A scope that excluded a host, or flagged a decoy, by a name with no key under
# resolved was signed and verified, and the host then stayed reachable by its address. Neither happens now, and the
# signer reads which name lacks its record. Failed before: both were accepted.
def _unrecorded(field, name):
    return (f"{field} lists {name!r} and resolved has no key for it, so that host could be reached by address: list the name's A and AAAA "
            "addresses under resolved, or an empty list when it has no address, as for an organization, and sign the scope again")


@pytest.mark.parametrize("resolved", [None, {}, {"other.lab.test": ["192.0.2.7"]}])
@pytest.mark.parametrize("field", ["excluded", "flagged_decoys"])
def test_an_excluded_or_decoy_name_with_no_record_is_refused_at_the_signature_and_at_every_read(lab, keys, field, resolved):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"][field] = ["192.0.2.0/29", "Printer.lab.test"]
    if resolved is not None:
        doc["scope"]["resolved"] = resolved
    lab.write_text(yaml.safe_dump(doc))
    assert schema.check_scope(doc) == [], "nothing before this check says no"
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {_unrecorded(field, 'Printer.lab.test')}"
    assert not scope.signature_path(lab).exists()
    signed_by_hand(lab, keys)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value) == f"{lab}: {_unrecorded(field, 'Printer.lab.test')}"


@pytest.mark.parametrize("addresses_of", [["192.0.2.7", "2001:db8::7"], []])
def test_a_recorded_name_an_address_and_a_range_are_signed_and_verified_as_before(lab, keys, addresses_of):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"] |= {"excluded": ["Printer.lab.test", "192.0.2.9", "192.0.2.16/28"], "flagged_decoys": ["2001:db8::/64", "::ffff:192.0.2.40"],
                     "resolved": {"printer.lab.test.": addresses_of}}
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["resolved"] == {"printer.lab.test.": addresses_of}


def test_lists_not_of_the_schemas_form_are_left_to_the_schema():
    for lists in ({}, {"excluded": "a.test"}, {"excluded": [7], "flagged_decoys": None}):
        assert scope.tripwire_problem(lists) is None
    assert scope.tripwire_problem({"excluded": ["a.test"], "resolved": ["a.test"]}) == _unrecorded("excluded", "a.test")


# --- What a standing approval covers, on the page its signer reads -------------------------------------


def test_the_scope_summary_says_that_a_standing_entry_covers_any_arguments():
    said = "each standing approval covers any arguments its profile accepts, but for the port and the steps its hash holds"
    assert said in scope.summary({"engagement": "e", "window": {}, "standing_approvals": [ENTRY]}).split("; ")
    assert said not in scope.summary({"engagement": "e", "window": {}})


def test_the_signing_summary_says_that_a_crawl_may_ask_for_one_address_nobody_has():
    # Failed before. The client's own record is a hash of the authorization summary, another text, so none goes stale.
    from knight import authorize

    said = "a crawl answered alike throughout asks for one address nobody has, /knight- and twelve random hex characters"
    assert said in scope.summary(SUMMARY_BASE).split(scope.SEPARATOR)
    assert "/knight-" not in authorize.summary_bytes(SUMMARY_BASE).decode()


# The artifacts block lists the binaries, firmware images and samples an engagement may read, each by its
# SHA-256, with the basis on which the tester holds it and the call classes it allows. An entry with no classes_allowed
# allows analyze alone, and an artifact-only scope may list no target.
ARTIFACT = {"sha256": "ab" * 32, "name": "router-fw.bin", "kind": "firmware", "basis": "lab", "added": "2026-12-01",
            "provenance": "copied from the lab router update page", "author": "tester"}
ARTIFACT_TOOL = ARTIFACT | {"sha256": "cd" * 32, "name": "probe.elf", "kind": "binary", "basis": "self_owned",
                            "classes_allowed": ["analyze", "verify"], "author": "tool"}
CLIENT_LETTER_REFUSED = ("artifacts[0].basis is client_letter, which needs a holding proof that the client holds this artifact "
                         "and lets it be tested, and decision 0014 names no such proof yet; list it under lab or self_owned, "
                         "or leave it out until that proof exists")
NO_SUBJECT = ("the scope lists no target, no artifact and no recorded cluster file, so no call could name anything; list at least one entry "
              "under targets, artifacts or cluster_files")


def with_artifacts(lab, entries, **fields):
    """The lab scope with an artifacts block and any other top-level fields, written back to `lab`."""
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["artifacts"] = entries
    doc["scope"].update(fields)
    lab.write_text(yaml.safe_dump(doc))
    return doc["scope"]


MALFORMED_ARTIFACTS = {
    "an upper-case sha256": ({"sha256": "AB" * 32}, "sha256"),
    "a short sha256": ({"sha256": "ab" * 31}, "sha256"),
    "an unknown author": ({"author": "intern"}, "author"),
    "an unknown basis": ({"basis": "borrowed"}, "basis"),
    "an unknown class": ({"classes_allowed": ["analyze", "fuzz"]}, "classes_allowed[1]"),
    "a name with a slash": ({"name": "fw/router.bin"}, "name"),
    "a name with a backslash": ({"name": "fw\\router.bin"}, "name"),
    "a name with a control character": ({"name": "router\x07.bin"}, "name"),
}


@pytest.mark.parametrize("case", sorted(MALFORMED_ARTIFACTS) + ["a duplicate sha256"])
def test_an_artifacts_block_validates_and_a_malformed_one_is_refused(lab, keys, case):
    # A sound block passes the schema and signs.
    assert schema.check_scope({"scope": with_artifacts(lab, [ARTIFACT, ARTIFACT_TOOL])}) == []
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["artifacts"] == [ARTIFACT, ARTIFACT_TOOL]
    if case == "a duplicate sha256":
        # Two entries of one hash: the schema cannot say it, so scope.py refuses it at sign and at verify, naming it.
        reason = (f'artifacts[1].sha256 {json.dumps("ab" * 32)} is the SHA-256 of an earlier artifacts entry; '
                  "list each artifact once")
        with_artifacts(lab, [ARTIFACT, ARTIFACT | {"name": "copy.bin"}])
        assert scope.artifacts_problem(scope.load(lab)) == reason
        with pytest.raises(scope.ScopeError) as refused:
            scope.sign(lab, keys[0])
        assert str(refused.value) == f"{lab}: {reason}"
        signed_by_hand(lab, keys)
        with pytest.raises(scope.ScopeError) as refused:
            scope.verify(lab, keys[1])
        assert str(refused.value) == f"{lab}: {reason}"
        return
    change, field = MALFORMED_ARTIFACTS[case]
    doc = with_artifacts(lab, [ARTIFACT_TOOL | change])
    problems = schema.check_scope({"scope": doc})
    assert len(problems) == 1 and problems[0].startswith(f"scope file.scope.artifacts[0].{field}: "), problems
    signed_by_hand(lab, keys)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value) == f"{lab} does not match the scope schema: {problems[0]}"


def test_classes_allowed_absent_reads_as_analyze_only(lab):
    doc = with_artifacts(lab, [ARTIFACT, ARTIFACT_TOOL])
    assert schema.check_scope({"scope": doc}) == []
    assert scope.artifact_classes(ARTIFACT) == ["analyze"]
    assert scope.artifact_classes(ARTIFACT_TOOL) == ["analyze", "verify"]
    # An empty list is refused, never read as the default, and a value that is no list allows nothing.
    empty = schema.check_scope({"scope": with_artifacts(lab, [ARTIFACT | {"classes_allowed": []}])})
    assert empty == ["scope file.scope.artifacts[0].classes_allowed: needs at least 1 item(s)"]
    assert scope.artifact_classes(ARTIFACT | {"classes_allowed": "exploit"}) == []
    twice = schema.check_scope({"scope": with_artifacts(lab, [ARTIFACT | {"classes_allowed": ["analyze", "analyze"]}])})
    assert twice == ["scope file.scope.artifacts[0].classes_allowed: items must be unique"]


def test_a_client_letter_basis_is_refused_until_a_holding_proof_exists(lab, keys):
    doc = with_artifacts(lab, [ARTIFACT | {"basis": "client_letter"}])
    # The schema knows the word, so the refusal is scope.py's and says what is missing.
    assert schema.check_scope({"scope": doc}) == []
    assert scope.artifacts_problem(doc) == CLIENT_LETTER_REFUSED
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {CLIENT_LETTER_REFUSED}"
    assert not scope.signature_path(lab).exists()
    signed_by_hand(lab, keys)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value) == f"{lab}: {CLIENT_LETTER_REFUSED}"


def class_refused(cls: str) -> str:
    """scope.artifacts_problem's words for the first artifacts entry allowing `cls`."""
    return (f"artifacts[0].classes_allowed names {cls}, which the gate refuses on every artifact call, since no approval "
            "binds an artifact yet; allow recon, scan, analyze or verify alone")


@pytest.mark.parametrize("cls", ["exploit", "capture"])
def test_an_artifact_that_allows_exploit_or_capture_is_refused_before_signing(lab, keys, cls):
    doc = with_artifacts(lab, [ARTIFACT | {"classes_allowed": ["analyze", cls]}])
    # The schema knows both words, and the gate refuses either class on every artifact call (policy/gate.rego, the
    # artifact branch), so scope.py refuses the entry before the signing summary could show the owner a class no call
    # may use.
    assert schema.check_scope({"scope": doc}) == []
    assert scope.artifacts_problem(doc) == class_refused(cls)
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {class_refused(cls)}"
    assert not scope.signature_path(lab).exists()
    signed_by_hand(lab, keys)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value) == f"{lab}: {class_refused(cls)}"
    # Every class the gate lets an artifact call use still signs.
    with_artifacts(lab, [ARTIFACT | {"classes_allowed": ["recon", "scan", "analyze", "verify"]}])
    assert scope.artifacts_problem(scope.load(lab)) is None


def artifact_only(lab, keys):
    """The lab scope with one artifact and no target, signed with scope.sign and read back through scope.verify."""
    with_artifacts(lab, [ARTIFACT], targets=[])
    scope.sign(lab, keys[0])
    return scope.verify(lab, keys[1])


def test_an_artifact_only_scope_with_no_target_loads_and_a_scope_with_neither_is_refused(lab, keys):
    verified = artifact_only(lab, keys)
    assert verified["targets"] == [] and verified["artifacts"] == [ARTIFACT]
    assert verified["authorization"]["signature_verified"] is True
    assert scope.subjects_problem(verified) is None
    # Neither a target nor an artifact: sign refuses it, and verify refuses one signed by hand, at the schema first.
    for artifacts in ([], None):
        doc = with_artifacts(lab, artifacts, targets=[])
        if artifacts is None:
            del doc["artifacts"]
            lab.write_text(yaml.safe_dump({"scope": doc}))
        assert scope.subjects_problem(doc) == NO_SUBJECT
        with pytest.raises(scope.ScopeError) as refused:
            scope.sign(lab, keys[0])
        assert str(refused.value) == f"{lab}: {NO_SUBJECT}"
        signed_by_hand(lab, keys)
        with pytest.raises(scope.ScopeError) as refused:
            scope.verify(lab, keys[1])
        assert str(refused.value) == f"{lab} does not match the scope schema: scope file.scope.targets: needs at least 1 item(s)"
    # A scope with targets and no artifacts reads as it always did.
    lab.write_text(EXAMPLE.read_text())
    scope.sign(lab, keys[0])
    assert "artifacts" not in scope.verify(lab, keys[1])


def _targets_reads(tree):
    """Each read of a `targets` key in a parsed module: the dotted name of the function it is in and the node."""
    found = []

    def walk(node, names):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                walk(child, [*names, child.name])
                continue
            key = None
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr == "get" and child.args:
                key = child.args[0]
            elif isinstance(child, ast.Subscript):
                key = child.slice
            elif isinstance(child, ast.Call) and getattr(child.func, "id", None) == "_entries":
                # authorize._entries(scope, key) reads the key it is named.
                key = child.args[1] if len(child.args) > 1 else None
            if isinstance(key, ast.Constant) and key.value == "targets":
                found.append((".".join(names), child))
            walk(child, names)

    walk(tree, [])
    return found


def _guarded(tree, node):
    """Whether a read of `targets` takes an empty or missing list: `... or []`, or a name only used behind isinstance."""
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    up = parents.get(node)
    if isinstance(up, ast.BoolOp) and isinstance(up.op, ast.Or) and up.values[-1] is not node \
            and isinstance(up.values[-1], (ast.List, ast.Tuple)) and not up.values[-1].elts:
        return True
    if isinstance(up, ast.Assign) and len(up.targets) == 1 and isinstance(up.targets[0], ast.Name):
        name = up.targets[0].id
        fn = up
        while not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = parents[fn]
        uses = [n for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)]
        checked = [n for n in ast.walk(fn) if isinstance(n, ast.IfExp) and isinstance(n.test, ast.Call)
                   and getattr(n.test.func, "id", None) == "isinstance" and isinstance(n.test.args[0], ast.Name) and n.test.args[0].id == name]
        return bool(uses) and len(checked) * 2 >= len(uses)
    return False


# Every function under src/knight that reads a `targets` key, and how it takes the empty list of an artifact-only scope.
# `call` readers are run on a verified artifact-only scope below; `guarded` ones are held to read the key behind
# `or []` or isinstance, since they run only inside a whole command; `view` and `batch` read another mapping's key.
TARGETS_READERS = {
    "advisor.py:_forbidden": "call", "advisor.py:_range_forbidden": "call",
    "advisor.py:_target_problems": "view", "advisor.py:duplicates": "view", "advisor.py:intake": "view",
    "authorize.py:Prover.admin_ranges": "call", "bundle.py:older_words": "call",
    "authorize.py:Prover.entries_for": "call", "authorize.py:_scope_networks": "call", "authorize.py:confirmation": "call",
    "ci.py:_refusals": "call", "ci.py:_job": "guarded",
    "cli.py:_emulate_said": "view", "coverage.py:make": "guarded", "plan.py:compute": "guarded", "toolkey.py:slot": "guarded",
    "estimate.py:_capture_unheld": "call", "scope.py:capture_problem": "call", "scope.py:caldera_server_problem": "guarded",
    "scope.py:emulate_problem": "guarded", "scope.py:_listed_once": "guarded", "scope.py:_address_listed_once": "call",
    "cli.py:_authorize_record": "guarded", "cli.py:_authorize_check": "guarded",
    "estimate.py:_budgets": "batch", "estimate.py:lines": "batch",
    "report.py:_scope": "guarded", "report.py:_not_tested": "guarded",
    "rules/common.py:_targets": "call", "rules/common.py:_advisor_target": "call", "rules/listed.py:staging": "call",
    "sarif.py:_named": "call",
    "scope.py:summary": "call", "scope.py:target_lines": "call", "scope.py:account_problem": "call", "scope.py:access_control_problem": "call",
    "scope.py:_target_names": "call", "scope.py:_obtain_fault": "guarded", "scope.py:subjects_problem": "call",
}


def test_every_reader_of_targets_takes_an_empty_list(lab, keys):
    import ipaddress

    from knight import advisor, authorize, ci, estimate, ranges, report, sarif
    from knight.rules import common, listed

    src = REPO / "src" / "knight"
    reads = {}
    for path in sorted(src.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for name, node in _targets_reads(tree):
            reads.setdefault(f"{path.relative_to(src).as_posix()}:{name}", []).append((tree, node))
    # A new reader fails here until it is named above with how it takes an empty list.
    assert sorted(reads) == sorted(TARGETS_READERS)
    for reader, how in TARGETS_READERS.items():
        if how == "guarded":
            assert all(_guarded(tree, node) for tree, node in reads[reader]), reader
    verified = artifact_only(lab, keys)
    assert verified["targets"] == []
    host = "juice-shop.lab.test"
    answers = {
        "advisor.py:_forbidden": (advisor._forbidden(host, verified), "outside the scope"),
        "advisor.py:_range_forbidden": (advisor._range_forbidden(ipaddress.ip_network("198.51.100.0/24"), verified),
                                        "a range that reaches outside the scope"),
        # Both hand the list to ranges.own and to nothing else: which listed ranges the scope's own targets meet.
        "authorize.py:Prover.admin_ranges": (ranges.own(verified["targets"], ["10.0.0.0/8"]), []),
        "bundle.py:older_words": (ranges.own(verified["targets"], ["10.0.0.0/8"]), []),
        "authorize.py:Prover.entries_for": (authorize.Prover.entries_for(verified, host), []),
        "authorize.py:_scope_networks": (authorize._scope_networks(verified), []),
        "authorize.py:confirmation": ("security testing of  from" in authorize.confirmation(verified), True),
        "ci.py:_refusals": (ci._refusals([], verified), []),
        "rules/common.py:_targets": (common._targets(verified), ([], [])),
        "rules/common.py:_advisor_target": (common._advisor_target(host, verified), "is outside the scope"),
        # The scope marks the host staging and lists no target, so the host is none of its targets.
        "rules/listed.py:staging": (listed.staging(host, {**verified, "environments": [{"target": host, "environment": "staging"}]}), False),
        "sarif.py:_named": (sarif._named(verified, host), None),
        # A capture segment is held by one entry of the targets, so with none no recording is planned for it.
        "estimate.py:_capture_unheld": (estimate._capture_unheld({"target": "198.51.100.7", "inputs": {}}, {**verified, "capture": ["198.51.100.0/24"]}),
                                        "capture needs a segment that one targets entry holds whole, since it records all of it"),
        "scope.py:capture_problem": (scope.capture_problem(verified), None),
        "scope.py:_address_listed_once": (scope._address_listed_once(verified, "192.0.2.10"), False),
        "scope.py:summary": ("; targets none; " in scope.summary(verified), True),
        "scope.py:target_lines": (scope.target_lines(verified), []),
        "scope.py:account_problem": (scope.account_problem(verified), None),
        # One entry that names a host: the scope lists no target, so the host is not one of its targets.
        "scope.py:access_control_problem": (scope.access_control_problem(verified | {"knowledge": {"level": "gray_box"},
                                                                                     "access_control": [dict.fromkeys(scope.ACCESS_PRINTED, host)]}),
                                            "access_control entry 1 names a target that is not one of the scope's targets; write its target as one of "
                                            "them and sign the scope again"),
        "scope.py:_target_names": (scope._target_names(verified), set()),
        "scope.py:subjects_problem": (scope.subjects_problem(verified), None),
    }
    assert sorted(answers) == sorted(r for r, how in TARGETS_READERS.items() if how == "call")
    for reader, (got, wanted) in answers.items():
        assert got == wanted, reader
    # The readers through a list of field names: the owner's record summary, the signing summary's printed values and the
    # report's target side values (report._hidden through SCOPE_SIDE).
    assert authorize.summary(verified)["targets"] == [] and isinstance(authorize.summary_bytes(verified), bytes)
    assert ("targets", []) not in scope._printed(verified) and not [v for n, v in scope._printed(verified) if n == "targets"]
    assert report._values_at(verified, "targets") == [] and ("targets", "host") in report.SCOPE_SIDE


# Every check that holds for all of the scope's targets, which an empty list passes with nothing to check, and what it
# answers then. The gate's are named by rule, or by set for a set of targets a rule counts to 0, and Knight's by the
# function that reads the targets.
ALL_OF_TARGETS = {
    # The self_owned arm of authorized: every target must be a self-owned one, so an empty list passes it. A call
    # target is still refused by target_in_scope, and the basis rule holds what an artifact call needs.
    "policy/gate.rego:authorized": True,
    # Every scope target must be ASCII: an empty list holds none to check, which is harmless.
    "policy/gate.rego:scope_targets_ascii": True,
    # Every target must be a text, and a target among them, so an empty list holds no staging target.
    "src/knight/rules/listed.py:staging": False,
    # Not any of the blocks built from the targets holds the range, so with none the range is refused.
    "src/knight/advisor.py:_range_forbidden": "a range that reaches outside the scope",
    # all() over a job's focus words, not over the targets, inside a function that reads them: unchanged.
    "src/knight/ci.py:_refusals": [],
    # any() over the segments a sensor records, not over the targets, inside a function that reads them: unchanged.
    "src/knight/estimate.py:_capture_unheld": [],
    # all() over the names disguise_accepted lists, not over the targets, inside a function that reads them: unchanged.
    "src/knight/scope.py:summary": "; targets none; ",
    # Part 14's staging sets: each holds the scope targets that break a rule, and a rule that counts one to 0 holds
    # every target to that rule. With no target each set is empty, so the count passes; every rule that counts one also
    # reads target_in_scope, which an empty list fails, so no call is allowed through them.
    "policy/gate.rego:unstaged_targets": [],
    "policy/gate.rego:unstaged_address_targets": [],
    "policy/gate.rego:unrecorded_targets": [],
    # The IPv6 ranges wider than /48, which ipv6_targets_narrow counts to 0 on one line: empty with no target; the main
    # path's checks, the one rule that reads ipv6_targets_narrow, read target_in_scope too.
    "policy/gate.rego:v6_wide_targets": [],
}

# The rules that read `not R` for a rule R that holds only when some scope target does: one with a
# `some ... in data.scope.targets` line, or one that reads such a rule, not under `not`, at any depth. With no target R
# does not hold, so each such `not` holds with nothing checked. Each reader, and why that is safe:
# - deny only adds reasons, and run_wide only makes a refusal run-wide;
# - uncovered_special_row finds a special row no target covers, and the gate reads it as `not uncovered_special_row(a)`
#   and as a deny reason, so with no target every row is uncovered and the answer is refused;
# - needs_signature never allows (it tells `knight plan` a signature is missing), and it reads checks_but_approval,
#   which reads target_in_scope, so with no target it never holds;
# - callback_ok lets a callback call open a listener that no scope target covers: with no target nothing covers it,
#   so the empty answer is the true one.
# A new reader is judged before it joins this list.
NEGATED_TARGET_READS = ("callback_ok", "deny", "needs_signature", "run_wide", "uncovered_special_row")

TARGETS_ITERATED = r"\s*some\s+[\w, ]+\s+in\s+data\.scope\.targets\b"


def _rego_positive_reads(line):
    """The names a policy line reads as a check, not under `not`: a check line's first word, or the word after `if` in
    a rule written on one line."""
    names = set()
    check = re.match(r"\t+(\w+)\b", line)
    if check and check.group(1) not in ("not", "some", "every"):
        names.add(check.group(1))
    one = re.search(r"\bif\s+(\w+)\b", line)
    if one and one.group(1) not in ("not", "some", "every") and line[:1].isalpha():
        names.add(one.group(1))
    return names


def _rego_block(lines, at):
    """The lines of the rule definition a line of a policy file is in: from the nearest line above it that starts a rule
    at column 0 to its closing brace, or that line alone for a rule written on one line."""
    start = next(i for i in range(at, -1, -1) if lines[i][:1].isalpha())
    if not lines[start].endswith("{"):
        return lines[start:start + 1]
    end = next(i for i in range(start, len(lines)) if lines[i] == "}")
    return lines[start:end + 1]


def _rego_guarded(lines, at):
    """Whether the definition holding line `at` reads target_in_scope, or, when it does not, every definition that reads
    its rule as a check line does (one level up, as the main path reads ipv6_targets_narrow)."""
    # A cloud-audit call reads no target of the scope: it reaches the one host of its own subject's row, and is refused with no such row.
    cloud = {"\tcanonical(input.target) == cloud_subject_host", "\tcloud_subject_admitted"}

    def held(body):
        return "\ttarget_in_scope" in body or cloud <= set(body)

    block = _rego_block(lines, at)
    if held(block):
        return True
    rule = re.match(r"\w+", block[0]).group(0)
    readers = [_rego_block(lines, i) for i, line in enumerate(lines) if line == f"\t{rule}"]
    return bool(readers) and all(held(reader) for reader in readers)


def _rego_rule(lines, at):
    """The name of the rule a line of a policy file is in: the nearest line above it that starts a rule at column 0."""
    for line in reversed(lines[:at]):
        word = line.split(" ", 1)[0].split("(", 1)[0].split("[", 1)[0]
        if word and line[0].isalpha() and word not in ("import", "package", "default") and not line.startswith("#"):
            return word
    return None


@needs_opa
def test_every_all_of_check_over_targets_is_listed_with_its_empty_answer(lab, keys, tmp_path):
    import ipaddress

    from knight import advisor, ci
    from knight.rules import listed

    found = set()
    unguarded = []
    negated_readers = set()
    for path in sorted((REPO / "policy").glob("*.rego")):
        if path.name.endswith("_test.rego"):
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        for at, line in enumerate(lines):
            if re.match(r"\s*every\s+[\w, ]+\s+in\s+data\.scope\.targets\b", line):
                found.add(f"policy/{path.name}:{_rego_rule(lines, at)}")
        # A set over the scope's targets (`<set> contains e if { some e in data.scope.targets ... }`) that a rule counts
        # to 0, in a body or on one line, either way round, is an all-of check too, named by the set; the rule that
        # counts it, or every rule that reads that rule, must also read target_in_scope.
        sets = set()
        for at, line in enumerate(lines):
            head = re.match(r"(\w+) contains \w+ if \{$", line)
            if head and any(re.match(TARGETS_ITERATED, body) for body in _rego_block(lines, at)):
                sets.add(head.group(1))
        for at, line in enumerate(lines):
            for named in re.findall(r"\bcount\((\w+)\)\s*==\s*0\b|\b0\s*==\s*count\((\w+)\)", line):
                name = named[0] or named[1]
                if name in sets:
                    found.add(f"policy/{path.name}:{name}")
                    if not _rego_guarded(lines, at):
                        unguarded.append(f"policy/{path.name}:{at + 1}")
        # `not R` for a rule R that holds only when some target does holds with no target: each rule that reads one is
        # listed. R is found at any depth: a rule that iterates the targets, then every rule that reads one, not under
        # `not`, until nothing more joins.
        iterating = {_rego_rule(lines, at + 1) for at, line in enumerate(lines) if re.match(TARGETS_ITERATED, line)}
        while True:
            more = {_rego_rule(lines, at + 1) for at, line in enumerate(lines) if _rego_positive_reads(line) & iterating}
            if more <= iterating:
                break
            iterating |= more
        for at, line in enumerate(lines):
            negated = re.match(r"\s*not\s+(\w+)", line) or re.search(r"\bif\s+not\s+(\w+)", line)
            if negated and negated.group(1) in iterating:
                negated_readers.add(_rego_rule(lines, at + 1))
    assert unguarded == []
    assert sorted(negated_readers) == sorted(NEGATED_TARGET_READS)
    src = REPO / "src" / "knight"
    for path in sorted(src.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        readers = {name for name, _node in _targets_reads(tree)}
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not any(r.split(".")[-1] == fn.name for r in readers):
                continue
            for node in ast.walk(fn):
                every = isinstance(node, ast.Call) and getattr(node.func, "id", None) == "all"
                none = (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not) and isinstance(node.operand, ast.Call)
                        and getattr(node.operand.func, "id", None) == "any")
                if every or none:
                    found.add(f"src/knight/{path.relative_to(src).as_posix()}:{fn.name}")
    assert sorted(found) == sorted(ALL_OF_TARGETS)
    verified = artifact_only(lab, keys)
    # The gate's, asked of OPA with the verified artifact-only scope as data.scope: each rule and each set by its name.
    data = tmp_path / "data.json"
    data.write_text(json.dumps({"scope": verified}))
    for key, wanted in ALL_OF_TARGETS.items():
        if not key.startswith("policy/gate.rego:"):
            continue
        rule = key.split(":", 1)[1]
        out = subprocess.run(opa.argv("eval", "--format", "json", "--data", str(REPO / "policy" / "gate.rego"), "--data", str(data),
                                      f"data.knight.gate.{rule}"), capture_output=True, check=True, env={}, timeout=60).stdout
        got = json.loads(out)["result"][0]["expressions"][0]["value"]
        assert got == wanted and type(got) is type(wanted), rule
    assert advisor._range_forbidden(ipaddress.ip_network("198.51.100.0/24"), verified) == ALL_OF_TARGETS["src/knight/advisor.py:_range_forbidden"]
    assert ci._refusals([], verified) == ALL_OF_TARGETS["src/knight/ci.py:_refusals"]
    marked = {**verified, "environments": [{"target": "juice-shop.lab.test", "environment": "staging"}]}
    assert listed.staging("juice-shop.lab.test", marked) is ALL_OF_TARGETS["src/knight/rules/listed.py:staging"]
    assert ALL_OF_TARGETS["src/knight/scope.py:summary"] in scope.summary(verified)


def test_the_signing_summary_shows_the_artifacts_block():
    part = (f"artifacts '{'ab' * 32}' (name 'router-fw.bin', kind firmware, basis lab, classes [analyze] by default, "
            "added '2026-12-01', provenance 'copied from the lab router update page', author tester), "
            f"'{'cd' * 32}' (name 'probe.elf', kind binary, basis self_owned, classes [analyze, verify], "
            "added '2026-12-01', provenance 'copied from the lab router update page', author tool)")
    shown = scope.summary(SUMMARY_BASE | {"artifacts": [ARTIFACT, ARTIFACT_TOOL]})
    assert f"; {part}; authorization none" in shown, shown
    assert shown.replace(f"; {part}", "") == SUMMARY_BEFORE
    # A word the block does not know shows quoted, an empty block as none, and a scope without the block shows no part.
    odd = scope.summary(SUMMARY_BASE | {"artifacts": [ARTIFACT | {"basis": "client_letter", "kind": "rom", "author": "x"}]})
    assert "kind 'rom', basis client_letter," in odd and "author 'x')" in odd
    assert "; artifacts none; " in scope.summary(SUMMARY_BASE | {"artifacts": []})
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE
    # The words are the schema's, and the part prints every key an entry may hold.
    entry = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]["artifact"]["properties"]
    assert (tuple(entry["kind"]["enum"]), tuple(entry["basis"]["enum"]), tuple(entry["author"]["enum"])) == (
        scope.ARTIFACT_KINDS, scope.ARTIFACT_BASES, scope.ARTIFACT_AUTHORS)
    assert tuple(entry["classes_allowed"]["items"]["enum"]) == scope.ARTIFACT_CLASSES and tuple(entry) == scope.ARTIFACT_PRINTED
    # Every value the part prints is one the separator check reads.
    for key in scope.ARTIFACT_PRINTED:
        held = scope.separator_problem(SUMMARY_BASE | {"artifacts": [ARTIFACT_TOOL | {key: "a; b"}]})
        assert held is not None and held.startswith(f"artifacts.{key} holds a semicolon followed by a space"), key


# --- The assumed-breach start state and the emulation hosts -----------------------------
# A scope may hold start_state (kind assumed_breach, identities naming accounts ids, never a secret) and emulation_hosts
# (each entry one host the targets list, the addresses a name may resolve to, and the host's ssh-ed25519 public key the
# session trusts), and an accounts entry may name its credential_kind. Each test below failed before: the schema took
# none of them, and nothing checked an identity, a host, an address or a kind.

# A real ssh-ed25519 public key's body and the fingerprint `ssh-keygen -l` printed for it (made and thrown away for
# this test, 2026-12-12).
HOST_ED25519 = "AAAAC3NzaC1lZDI1NTE5AAAAIIfSGdurCfQpbyBd8gMEGw6KBSW4D4Oi7SV130t6w9gu"
HOST_FINGERPRINT = "SHA256:pR4zj7sUTQBo3HXpgoFma0TBEVmcuwe2af3fSKEMDhU"
START_STATE = {"kind": "assumed_breach", "identities": ["admin"]}


def host(name="juice-shop.lab.test", addresses=("10.20.0.5",), **change):
    entry = {"host": name, "ssh_ed25519": HOST_ED25519}
    if addresses is not None:
        entry["addresses"] = list(addresses)
    return {**entry, **change}


EMULATION_HOSTS = [host()]
IDENTITY_REASON = ('<scope>: start_state names the identity "nobody", which is not the id of an accounts entry; an '
                   "assumed-breach identity is a test account the scope lists, so list it under accounts or drop it and "
                   "sign the scope again")
HOST_REASON = ("<scope>: emulation_hosts entry 1 is not one of the scope's targets as scope matching reads a target: a "
               "name in lower case with one trailing dot removed, and an IP address in canonical form; an emulation host "
               "is a target the scope lists, so write it as one of them and sign the scope again")
RANGE_REASON = ("<scope>: emulation_hosts entry 1 is a range; an emulation host is one host, a name or an address, since "
                "an emulate call runs attack code on the one host it names, so list each host and sign the scope again")
SAME_HOST_REASON = ("<scope>: emulation_hosts entry 2 names a host an earlier entry names; one host has one entry and one "
                    "host key, so merge them and sign the scope again")
ADDRESS_HOST_REASON = ("<scope>: emulation_hosts entry 1 is an address and lists addresses; an address host is its own one "
                       "address, so drop its addresses and sign the scope again")
NO_ADDRESS_REASON = ("<scope>: emulation_hosts entry 1 names its host by name and lists no address; the gate holds a name "
                     "to the addresses its entry lists, so list each address the name resolves to and sign the scope again")
NOT_ONE_ADDRESS_REASON = ("<scope>: emulation_hosts entry 1 lists an address that is not one IP address; a name's addresses "
                          "are each one address, never a range or a name, so write each so and sign the scope again")


def emulate_doc(start_state=START_STATE, hosts=EMULATION_HOSTS, targets=None):
    doc = accounts_doc(ADMIN)
    if targets is not None:
        doc["scope"]["targets"] = targets
    if start_state is not None:
        doc["scope"]["start_state"] = copy.deepcopy(start_state)
    if hosts is not None:
        doc["scope"]["emulation_hosts"] = copy.deepcopy(list(hosts))
    return doc


TWO_TARGETS = ["juice-shop.lab.test", "10.20.0.0/24", "10.20.0.5"]


def test_start_state_and_emulation_hosts_validate_and_sign(lab, keys):
    lab.write_text(yaml.safe_dump(emulate_doc()))
    scope.sign(lab, keys[0])
    got = scope.verify(lab, keys[1])
    assert got["start_state"] == START_STATE and got["emulation_hosts"] == EMULATION_HOSTS
    assert scope.emulate_problem(got) is None
    # A host written in another case or with one trailing dot is that target, as an account's target is.
    lab.write_text(yaml.safe_dump(emulate_doc(hosts=[host("Juice-Shop.lab.test.")])))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["emulation_hosts"][0]["host"] == "Juice-Shop.lab.test."
    # An address host lists no addresses; it is its own.
    lab.write_text(yaml.safe_dump(emulate_doc(hosts=[host("10.20.0.5", addresses=None)], targets=TWO_TARGETS)))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["emulation_hosts"] == [host("10.20.0.5", addresses=None)]


@pytest.mark.parametrize("change", [
    lambda s: s["start_state"].update(secret="x"),
    lambda s: s["start_state"].update(kind="full_breach"),
    lambda s: s["start_state"].update(identities=[]),
    lambda s: s["start_state"].update(identities=["admin", "admin"]),
    lambda s: s["start_state"].update(identities=["Admin"]),
    lambda s: s["start_state"].pop("identities"),
    lambda s: s.update(start_state="assumed_breach"),
    lambda s: s.update(emulation_hosts=[]),
    lambda s: s.update(emulation_hosts="juice-shop.lab.test"),
    lambda s: s.update(emulation_hosts=["juice-shop.lab.test"]),
    lambda s: s["emulation_hosts"][0].update(host="juice shop"),
    lambda s: s["emulation_hosts"][0].pop("ssh_ed25519"),
    lambda s: s["emulation_hosts"][0].update(ssh_ed25519=HOST_ED25519[:-1]),
    lambda s: s["emulation_hosts"][0].update(ssh_ed25519="AAAAB3NzaC1yc2EAAAADAQABAAABAQ" + "A" * 38),
    lambda s: s["emulation_hosts"][0].update(ssh_ed25519=HOST_ED25519 + "\n"),
    lambda s: s["emulation_hosts"][0].update(addresses=[]),
    lambda s: s["emulation_hosts"][0].update(addresses=["10.20.0.5", "10.20.0.5"]),
    lambda s: s["emulation_hosts"][0].update(port=22),
    lambda s: s["accounts"][0].update(credential_kind="token"),
    lambda s: s["accounts"][0].update(credential_kind="ssh_key"),
    lambda s: s["accounts"][0].update(ssh_user="tester"),
    lambda s: s["accounts"][0].update(credential_kind="password", ssh_user="tester"),
    lambda s: s["accounts"][0].update(credential_kind="ssh_key", ssh_user="root"),
    lambda s: s["accounts"][0].update(credential_kind="ssh_key", ssh_user="Tester"),
    lambda s: s["accounts"][0].update(credential_kind="ssh_key", ssh_user="tester\n"),
])
def test_a_malformed_start_state_emulation_host_or_credential_kind_is_refused_by_the_schema(lab, keys, change):
    doc = emulate_doc()
    change(doc["scope"])
    lab.write_text(yaml.safe_dump(doc))
    pairfix.sign_scope_file(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
        scope.verify(lab, keys[1])


@pytest.mark.parametrize("doc, reason", [
    (lambda: emulate_doc(start_state={"kind": "assumed_breach", "identities": ["admin", "nobody"]}), IDENTITY_REASON),
    (lambda: emulate_doc(hosts=[host("other.lab.test")]), HOST_REASON),
    (lambda: emulate_doc(hosts=[host("10.20.0.0/24", addresses=None)], targets=TWO_TARGETS), RANGE_REASON),
    (lambda: emulate_doc(hosts=[host("10.20.0.6", addresses=None)], targets=TWO_TARGETS), HOST_REASON),
    (lambda: emulate_doc(hosts=[host(), host("JUICE-SHOP.lab.test.")]), SAME_HOST_REASON),
    (lambda: emulate_doc(hosts=[host("10.20.0.5")], targets=TWO_TARGETS), ADDRESS_HOST_REASON),
    (lambda: emulate_doc(hosts=[host(addresses=None)]), NO_ADDRESS_REASON),
    (lambda: emulate_doc(hosts=[host(addresses=["10.20.0.0/24"])]), NOT_ONE_ADDRESS_REASON),
    (lambda: emulate_doc(hosts=[host(addresses=["10.20.0.5", "shop.lab.test"])]), NOT_ONE_ADDRESS_REASON),
])
def test_sign_and_verify_refuse_an_identity_or_a_host_the_scope_does_not_list(lab, keys, capsys, doc, reason):
    lab.write_text(yaml.safe_dump(doc()))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == reason
    assert not scope.signature_path(lab).exists()
    pairfix.sign_scope_file(lab, keys[0])
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value).replace(str(lab), "<scope>") == reason
    scope.signature_path(lab).unlink()
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    assert capsys.readouterr().err == f"refuse: {reason.replace('<scope>', str(lab))}\n"
    assert not scope.signature_path(lab).exists()


def test_the_signed_bytes_cover_start_state_the_emulation_hosts_and_the_credential_kind(lab, keys):
    doc = emulate_doc()
    doc["scope"]["accounts"][0].update(credential_kind="ssh_key", ssh_user="tester")
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    for old, new in (("assumed_breach", "assumed_breacH"), ("ssh_user: tester", "ssh_user: testex"), (HOST_ED25519, HOST_ED25519[:-1] + "v"),
                     ("- 10.20.0.5\n", "- 10.20.0.6\n"), ("credential_kind: ssh_key", "credential_kind: password")):
        text = lab.read_text()
        assert text.count(old) == 1
        lab.write_text(text.replace(old, new))
        with pytest.raises(scope.ScopeError, match="does not match its contents"):
            scope.verify(lab, keys[1])
        lab.write_text(text)
        scope.verify(lab, keys[1])


def test_the_fingerprint_is_the_one_ssh_keygen_prints():
    assert scope.ssh_ed25519_fingerprint(HOST_ED25519) == HOST_FINGERPRINT
    assert scope.ssh_ed25519_fingerprint("not base64!") is None and scope.ssh_ed25519_fingerprint(5) is None


def test_the_summary_names_the_start_state_the_emulation_hosts_and_a_kind_only_when_the_scope_holds_them():
    doc = emulate_doc()["scope"]
    shown = scope.summary(doc)
    assert "start state assumed_breach, identities 'admin'" in shown
    assert f"emulation hosts 'juice-shop.lab.test' at '10.20.0.5' trusting ssh-ed25519 {HOST_FINGERPRINT}" in shown
    assert "credential" not in shown.split("test accounts", 1)[1].split(";", 1)[0]
    without = {k: v for k, v in doc.items() if k not in ("start_state", "emulation_hosts")}
    assert "start state" not in scope.summary(without) and "emulation hosts" not in scope.summary(without)
    # The login name is said beside the kind: nothing else a person signs shows it.
    doc["accounts"][0].update(credential_kind="ssh_key", ssh_user="tester")
    assert "with handle 'juice-admin', credential ssh_key, signs in over SSH as 'tester'" in scope.summary(doc)
    doc["emulation_hosts"] = [host("10.20.0.5", addresses=None)]
    assert f"emulation hosts '10.20.0.5' trusting ssh-ed25519 {HOST_FINGERPRINT}" in scope.summary(doc)


@pytest.mark.parametrize("field, change", [
    ("start_state.kind", lambda s: s["start_state"].update(kind="a; b")),
    ("start_state.identities", lambda s: s["start_state"].update(identities=["a; b"])),
    ("emulation_hosts.host", lambda s: s["emulation_hosts"][0].update(host="a; b")),
    ("emulation_hosts.addresses", lambda s: s["emulation_hosts"][0].update(addresses=["a; b"])),
    ("emulation_hosts.ssh_ed25519", lambda s: s["emulation_hosts"][0].update(ssh_ed25519="a; b")),
    ("emulation_hosts", lambda s: s.update(emulation_hosts=["a; b"])),
    ("accounts.credential_kind", lambda s: s["accounts"][0].update(credential_kind="a; b")),
    ("accounts.ssh_user", lambda s: s["accounts"][0].update(ssh_user="a; b")),
])
def test_the_separator_check_reads_every_value_of_the_new_blocks(field, change):
    doc = emulate_doc()["scope"]
    change(doc)
    assert (field, "a; b") in scope._printed(doc)
    assert scope.separator_problem(doc) is not None


# Sign runs no schema check, so emulate_problem must pass over every
# value that is not the schema's shape, as the docstring says; an accounts id that is a list made it raise TypeError.
# What each shape gives is pinned: every reason emulate_problem has starts one of two ways, so the check this test made
# before, None or a reason that starts so, held for any answer at all.
def _unlisted_identity(name):
    return IDENTITY_REASON.removeprefix("<scope>: ").replace('"nobody"', f'"{name}"')


@pytest.mark.parametrize("change, reason", [
    (lambda s: s["accounts"][0].update(id=["a"]), _unlisted_identity("admin")),
    (lambda s: s["accounts"][0].update(id={"a": 1}), _unlisted_identity("admin")),
    (lambda s: s.update(start_state="assumed_breach"), None),
    (lambda s: s["start_state"].update(identities="admin"), None),
    (lambda s: s["start_state"].update(identities=[["x"], 5]), None),
    (lambda s: s.update(emulation_hosts=[5, None, ["x"], {"host": 5}]), None),
    (lambda s: s.update(emulation_hosts={"juice-shop.lab.test": 1}), None),
    (lambda s: s["emulation_hosts"][0].update(addresses=[5, None, ["x"]]), None),
    (lambda s: s["emulation_hosts"][0].update(addresses="10.20.0.5"), NO_ADDRESS_REASON.removeprefix("<scope>: ")),
    (lambda s: s.update(accounts="admin"), _unlisted_identity("admin")),
    (lambda s: s.update(targets=[["x"], 5]), HOST_REASON.removeprefix("<scope>: ")),
])
def test_emulate_problem_passes_over_every_shape_the_schema_refuses(change, reason):
    doc = emulate_doc()["scope"]
    change(doc)
    assert scope.emulate_problem(doc) == reason


# One address under two entries would give two host keys
# for it, and the gate takes either, so signing and verifying refuse an address two entries share.
SHARED_ADDRESS_REASON = ("<scope>: emulation_hosts entry 2 holds an address an earlier entry holds; one address is one "
                         "host with one host key, so list it under one entry and sign the scope again")


@pytest.mark.parametrize("hosts", [
    [host("juice-shop.lab.test", ["10.20.0.5"]), host("shop2.lab.test", ["10.20.0.5"])],
    [host("juice-shop.lab.test", ["10.20.0.5"]), host("10.20.0.5", addresses=None)],
    [host("10.20.0.5", addresses=None), host("juice-shop.lab.test", ["10.20.0.6", "10.20.0.5"])],
    [host("juice-shop.lab.test", ["2001:db8::5"]), host("shop2.lab.test", ["2001:DB8:0:0:0:0:0:5"])],
])
def test_sign_and_verify_refuse_an_address_two_emulation_hosts_share(lab, keys, hosts):
    targets = ["juice-shop.lab.test", "shop2.lab.test", "10.20.0.5"]
    lab.write_text(yaml.safe_dump(emulate_doc(hosts=hosts, targets=targets)))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == SHARED_ADDRESS_REASON
    pairfix.sign_scope_file(lab, keys[0])
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value).replace(str(lab), "<scope>") == SHARED_ADDRESS_REASON


# --- caldera_servers ---------------
# The client's Apache Caldera servers caldera-import may read one operation's results from: an id, a target the
# targets list as written that names one host, a port, the scheme https alone, so the server's `KEY` header never
# crosses the network in clear, and the test account whose sealed key the server takes.
# No field names a path, a URL or an operation, and none holds a secret. A scope that breaks any of it is refused when
# it is verified; scope.sign, which runs no schema check of its own, refuses every entry not read over https and, once
# an entry's target and port are readable, its host, port, id and account. Each failed before the commit: sign signed
# every such scope, verify refused it for an unknown field, and nothing held an entry to its host, port, id or scheme.
CALDERA_SERVER = {"id": "red-team", "target": "juice-shop.lab.test", "port": 8443, "scheme": "https", "account": "red-key"}
CALDERA_ACCOUNTS = [dict(ADMIN, id=name, credential_ref=f"caldera-{name}", credential_kind="caldera_key") for name in ("red-key", "blue-key", "purple-key")]


def with_calderas(lab, *entries, targets=None, accounts=CALDERA_ACCOUNTS):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["caldera_servers"] = list(entries)
    doc["scope"]["accounts"] = list(accounts)
    if targets is not None:
        doc["scope"]["targets"] = list(targets)
    lab.write_text(yaml.safe_dump(doc))


def with_caldera(**changes):
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["caldera_servers"] = [{k: v for k, v in (CALDERA_SERVER | changes).items() if v is not None}]
    doc["scope"]["accounts"] = list(CALDERA_ACCOUNTS)
    return doc


def test_a_caldera_server_holds_its_five_fields_and_no_other():
    assert schema.check_scope(with_caldera()) == []
    for field in CALDERA_SERVER:
        assert schema.check_scope(with_caldera(**{field: None})) == [f"scope file.scope.caldera_servers[0]: missing required field '{field}'"]
    for field, value in (("path", "/api/v2"), ("url", "https://juice-shop.lab.test:8443/"), ("api_key_ref", "vault:caldera"),
                         ("key", "ADMIN123"), ("operation", "0d2ca8a4-1f2e-4b6a-9c1d-2e3f4a5b6c7d"), ("headers", {})):
        assert schema.check_scope(with_caldera(**{field: value})) == [f"scope file.scope.caldera_servers[0]: unknown field '{field}'"]
    for field, value in (("port", 0), ("port", 65536), ("port", "8443"), ("port", True), ("port", 8443.0), ("scheme", "http"), ("scheme", "HTTPS"),
                         ("id", ""), ("id", "Red-Team"), ("id", "red_team"), ("id", "-red"), ("id", "red--team"), ("id", "red-team\n"),
                         ("target", ""), ("target", ["juice-shop.lab.test"]), ("account", ""), ("account", "Red-Key"), ("account", "a" * 65),
                         ("account", "red key"), ("account", 7), ("account", ["red-key"])):
        problems = schema.check_scope(with_caldera(**{field: value}))
        assert problems and all(f"scope.caldera_servers[0].{field}" in p for p in problems), (field, value, problems)
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["caldera_servers"] = {"red-team": CALDERA_SERVER}
    assert schema.check_scope(doc) and all("scope.caldera_servers" in p for p in schema.check_scope(doc))


HTTP_REASON = ("<scope>: caldera_servers entry {} is not read over https, and Knight reads a Caldera server over https "
               "alone, so its KEY header never crosses the network in clear; write https and sign the scope again")


def test_a_caldera_server_over_http_is_refused_at_verify_and_at_sign(lab, keys):
    with_calderas(lab, dict(CALDERA_SERVER, scheme="http"))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value).replace(str(lab), "<scope>") == HTTP_REASON.format('"red-team"')
    assert not scope.signature_path(lab).exists()
    # Signed by hand, as sign would not: verify refuses it at the schema, which runs first there.
    pairfix.sign_scope_file(lab, keys[0])
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert "scope.caldera_servers[0].scheme" in str(refused.value)
    # scope.sign checks the scheme first, for every entry, so one whose other fields the schema refuses is never signed
    # in clear either; the reason names the entry by its id alone, escaped.
    http = dict(CALDERA_SERVER, scheme="http")
    for entry, named in (({k: v for k, v in http.items() if k != "id"}, "null"), (dict(http, id=7), "7"), (dict(http, port="8443"), '"red-team"'),
                         (dict(http, port=8443.0), '"red-team"'), ({k: v for k, v in CALDERA_SERVER.items() if k != "scheme"}, '"red-team"'),
                         (dict(http, id=ODD_ID), json.dumps(ODD_ID))):
        scope.signature_path(lab).unlink(missing_ok=True)
        with_calderas(lab, entry)
        with pytest.raises(scope.ScopeError) as refused:
            scope.sign(lab, keys[0])
        assert str(refused.value).replace(str(lab), "<scope>") == HTTP_REASON.format(named), entry
        assert not scope.signature_path(lab).exists()


def test_a_caldera_server_must_name_one_listed_host_and_one_port(lab, keys):
    # One entry for a listed target signs and verifies.
    with_calderas(lab, CALDERA_SERVER)
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["caldera_servers"] == [CALDERA_SERVER]
    # Two entries on two ports of one host, or on two listed hosts, each with its own account, sign and verify too.
    with_calderas(lab, CALDERA_SERVER, dict(CALDERA_SERVER, id="blue-team", port=8888, account="blue-key"),
                  dict(CALDERA_SERVER, id="purple", target="caldera.lab.test", account="purple-key"), targets=["juice-shop.lab.test", "caldera.lab.test"])
    scope.sign(lab, keys[0])
    assert len(scope.verify(lab, keys[1])["caldera_servers"]) == 3
    refused_with = {
        "a target the targets list does not hold": (
            [dict(CALDERA_SERVER, target="caldera.lab.test")], ["juice-shop.lab.test"],
            'caldera_servers entry "red-team" names a target the scope\'s targets do not list as written; a Caldera server is '
            "read only on a target the scope lists, so list it there and sign the scope again"),
        "a target that names no one host": (
            [dict(CALDERA_SERVER, target="192.0.2.0/24")], ["juice-shop.lab.test", "192.0.2.0/24"],
            'caldera_servers entry "red-team" has a target scope matching cannot read as one host: a host name of ASCII '
            "letters, digits and hyphens in labels of 1 to 63 characters joined by dots, with one trailing dot at most and "
            "a last label that is not all digits, or an IP address with no zone; write the target so and sign the scope again"),
        "one port of one host under two spellings": (
            [CALDERA_SERVER, dict(CALDERA_SERVER, id="other", target="Juice-Shop.lab.test.")], ["juice-shop.lab.test", "Juice-Shop.lab.test."],
            'caldera_servers entries "red-team" and "other" name one target and port as scope matching reads a target: a '
            "name in lower case with one trailing dot removed, and an IP address in canonical form, an IPv4-mapped IPv6 "
            "address as its IPv4 address and IPv6 compressed; one port of one host has one Caldera server, so list one "
            "entry per target and port and sign the scope again"),
        "one id twice": (
            [CALDERA_SERVER, dict(CALDERA_SERVER, target="caldera.lab.test")], ["juice-shop.lab.test", "caldera.lab.test"],
            'caldera_servers lists the id "red-team" twice; each Caldera server has an id of its own, so rename one and '
            "sign the scope again"),
    }
    for why, (entries, targets, reason) in refused_with.items():
        with_calderas(lab, *entries, targets=targets)
        with pytest.raises(scope.ScopeError) as refused:
            scope.sign(lab, keys[0])
        assert str(refused.value).replace(str(lab), "<scope>") == f"<scope>: {reason}", why
        # Signed by hand, as sign would not: verify refuses it in the same words.
        pairfix.sign_scope_file(lab, keys[0])
        with pytest.raises(scope.ScopeError) as refused:
            scope.verify(lab, keys[1])
        assert str(refused.value).replace(str(lab), "<scope>") == f"<scope>: {reason}", why


# knight scope sign runs caldera_server_problem before it prints the summary or asks for a signer, as it does for
# mcp_servers, so no ceremony is spent on a scope verify would refuse.
def test_knight_scope_sign_refuses_two_caldera_servers_for_one_host_and_port(lab, keys, capsys, monkeypatch):
    with_calderas(lab, CALDERA_SERVER, dict(CALDERA_SERVER, id="other", target="Juice-Shop.lab.test."),
                  targets=["juice-shop.lab.test", "Juice-Shop.lab.test."])
    engagement = str(scope.load(lab)["engagement"])
    pin = passkey.pinned(engagement)
    asked, real = [], cli._signer
    monkeypatch.setattr(cli, "_signer", lambda args: asked.append(args) or real(args))
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == "" and asked == []
    assert out.err.startswith(f'refuse: {lab}: caldera_servers entries "red-team" and "other" name one target and port')
    assert not scope.signature_path(lab).exists() and not scope.passkey_path(lab).exists()
    assert passkey.pinned(engagement) == pin


# An account's key opens its one Caldera server alone. Sign and verify refuse an entry whose
# account the accounts list does not hold, and two entries naming one account: on two ports of one host (the reader's
# case), and on two hosts a range account's target holds, which one server per host would not have stopped, since the
# gate takes a range account at every address it holds. Each failed before the fix: no entry named an account, and
# every such scope signed and verified.
NO_ACCOUNT_REASON = ('caldera_servers entry "red-team" names no test account the scope\'s accounts list; a Caldera server takes '
                     "the key of one listed test account, so name it under account and sign the scope again")
SHARED_ACCOUNT_REASON = ('caldera_servers entries "red-team" and "blue-team" name one test account; an account\'s key opens one '
                         "Caldera server alone, so name each account in one entry and sign the scope again")
KIND_REASON = ('caldera_servers entry "red-team" names a test account whose credential_kind is not caldera_key; a Caldera '
               "server takes the API key a caldera_key account holds, so name one and sign the scope again")


def test_a_caldera_server_takes_the_key_of_one_listed_account_and_no_other_server_takes_it(lab, keys):
    ranged = dict(ADMIN, id="range-key", target="192.0.2.0/24", credential_ref="caldera-range", credential_kind="caldera_key")
    refused_with = {
        "an account the accounts list does not hold": ([dict(CALDERA_SERVER, account="green-key")], None, CALDERA_ACCOUNTS, NO_ACCOUNT_REASON),
        "no accounts list": ([CALDERA_SERVER], None, [], NO_ACCOUNT_REASON),
        "a password account": ([CALDERA_SERVER], None, [dict(CALDERA_ACCOUNTS[0], credential_kind="password")], KIND_REASON),
        "an ssh_key account": ([CALDERA_SERVER], None, [dict(CALDERA_ACCOUNTS[0], credential_kind="ssh_key", ssh_user="tester1")], KIND_REASON),
        "an account of no kind, a password": ([CALDERA_SERVER], None, [{k: v for k, v in CALDERA_ACCOUNTS[0].items() if k != "credential_kind"}], KIND_REASON),
        "one account for two ports of one host": (
            [CALDERA_SERVER, dict(CALDERA_SERVER, id="blue-team", port=8888)], None, CALDERA_ACCOUNTS, SHARED_ACCOUNT_REASON),
        "one range account for two hosts": (
            [dict(CALDERA_SERVER, target="192.0.2.5", account="range-key"), dict(CALDERA_SERVER, id="blue-team", target="192.0.2.6", account="range-key")],
            ["juice-shop.lab.test", "192.0.2.0/24", "192.0.2.5", "192.0.2.6"], [ranged], SHARED_ACCOUNT_REASON),
    }
    for why, (entries, targets, rows, reason) in refused_with.items():
        scope.signature_path(lab).unlink(missing_ok=True)
        with_calderas(lab, *entries, targets=targets, accounts=rows)
        with pytest.raises(scope.ScopeError) as refused:
            scope.sign(lab, keys[0])
        assert str(refused.value).replace(str(lab), "<scope>") == f"<scope>: {reason}", why
        assert not scope.signature_path(lab).exists(), why
        # Signed by hand, as sign would not: verify refuses it in the same words.
        pairfix.sign_scope_file(lab, keys[0])
        with pytest.raises(scope.ScopeError) as refused:
            scope.verify(lab, keys[1])
        assert str(refused.value).replace(str(lab), "<scope>") == f"<scope>: {reason}", why
    # Each of the two hosts with its own account signs and verifies, the range account's among them.
    scope.signature_path(lab).unlink()
    with_calderas(lab, dict(CALDERA_SERVER, target="192.0.2.5", account="range-key"), dict(CALDERA_SERVER, id="blue-team", target="192.0.2.6"),
                  targets=["juice-shop.lab.test", "192.0.2.0/24", "192.0.2.5", "192.0.2.6"], accounts=[ranged, CALDERA_ACCOUNTS[0]])
    scope.sign(lab, keys[0])
    assert [e["account"] for e in scope.verify(lab, keys[1])["caldera_servers"]] == ["range-key", "red-key"]
    # An entry with no account, or one that is no text, is refused at sign, never raised on; verify refuses it at the
    # schema, which runs first there.
    for entry in ({k: v for k, v in CALDERA_SERVER.items() if k != "account"}, dict(CALDERA_SERVER, account=["red-key"]), dict(CALDERA_SERVER, account=7)):
        scope.signature_path(lab).unlink(missing_ok=True)
        with_calderas(lab, entry)
        with pytest.raises(scope.ScopeError) as refused:
            scope.sign(lab, keys[0])
        assert str(refused.value).replace(str(lab), "<scope>") == f"<scope>: {NO_ACCOUNT_REASON}", entry
        assert not scope.signature_path(lab).exists()
        pairfix.sign_scope_file(lab, keys[0])
        with pytest.raises(scope.ScopeError) as refused:
            scope.verify(lab, keys[1])
        assert "scope.caldera_servers[0]" in str(refused.value) and "account" in str(refused.value), entry


# The signing summary shows every caldera_servers entry in one part, its id, target, port and
# scheme and the test account whose key it takes, since an entry is what lets an import reach its target at all and its
# port is where the whole-server key goes; separator_problem reads each value it prints. Each failed before the fix:
# the summary was byte for byte the same with and without an entry, and the check read none of it.
SHOWN_CALDERA = {"id": "red-team", "target": "juice-shop.lab.test", "port": 8443, "scheme": "https", "account": "red-key"}
SHOWN_CALDERA_PART = "caldera servers 'red-team' at 'juice-shop.lab.test' port 8443 over https with the key of test account 'red-key'"


def test_the_signing_summary_shows_each_caldera_server_and_the_account_whose_key_it_takes():
    # A scope without the field shows and checks as before.
    assert "caldera" not in scope.summary(SUMMARY_BASE) and scope.separator_problem(SUMMARY_BASE) is None
    text = scope.summary(SUMMARY_BASE | {"caldera_servers": [SHOWN_CALDERA]})
    assert f"; {SHOWN_CALDERA_PART}; " in text
    assert text.replace(f"; {SHOWN_CALDERA_PART}", "") == SUMMARY_BEFORE
    blue = dict(SHOWN_CALDERA, id="blue-team", port=8888, account="blue-key")
    two = scope.summary(SUMMARY_BASE | {"caldera_servers": [SHOWN_CALDERA, blue]})
    assert f"; {SHOWN_CALDERA_PART}, 'blue-team' at 'juice-shop.lab.test' port 8888 over https with the key of test account 'blue-key'; " in two
    # A port or an account changed shows.
    assert "port 8888 over" in scope.summary(SUMMARY_BASE | {"caldera_servers": [dict(SHOWN_CALDERA, port=8888)]})
    assert "test account 'blue-key'" in scope.summary(SUMMARY_BASE | {"caldera_servers": [dict(SHOWN_CALDERA, account="blue-key")]})
    # A word that is none of Knight's own shows in quotes, and a malformed field or entry is shown, never raised on.
    odd = scope.summary(SUMMARY_BASE | {"caldera_servers": [dict(SHOWN_CALDERA, scheme="http", port="8443")]})
    assert "port '8443' over 'http' with" in odd
    assert "; caldera servers 'x';" in scope.summary(SUMMARY_BASE | {"caldera_servers": "x"})
    assert "; caldera servers 'odd';" in scope.summary(SUMMARY_BASE | {"caldera_servers": ["odd"]})
    assert "; caldera servers none;" in scope.summary(SUMMARY_BASE | {"caldera_servers": []})
    # https, the one word it prints bare, is the schema's one value.
    defs = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]
    assert (defs["scope"]["properties"]["caldera_servers"]["items"]["properties"]["scheme"]["const"],) == scope.CALDERA_SCHEMES


@pytest.mark.parametrize("field, entry", [
    ("caldera_servers.id", {"id": "a; b"}), ("caldera_servers.target", {"target": "a; b"}), ("caldera_servers.port", {"port": "80; x"}),
    ("caldera_servers.scheme", {"scheme": "https; x"}), ("caldera_servers.account", {"account": "a; b"}),
])
def test_the_separator_check_reads_every_value_of_a_caldera_server_the_summary_prints(field, entry):
    assert scope.separator_problem(SUMMARY_BASE | {"caldera_servers": [SHOWN_CALDERA]}) is None
    assert scope.separator_problem(SUMMARY_BASE | {"caldera_servers": [dict(SHOWN_CALDERA, **entry)]}) == (
        f"{field} holds a semicolon followed by a space, the two characters the signing summary puts between its parts, so its "
        "text could pass for a part of its own; write it another way and sign the scope again")
    for whole in ("a; b", ["a; b"]):
        assert scope.separator_problem(SUMMARY_BASE | {"caldera_servers": whole}).startswith("caldera_servers holds a semicolon")


# Past the scheme, which it checks first, caldera_server_problem passes over every shape the schema refuses, so a scope
# that reaches it unchecked (scope.sign called alone) gets its own reason or none, never an error.
@pytest.mark.parametrize("change", [
    lambda s: s.update(caldera_servers=[5, None, ["x"]]),
    lambda s: s.update(caldera_servers={"red-team": 1}),
    lambda s: s.update(caldera_servers="red-team"),
    lambda s: s["caldera_servers"][0].update(target=["x"]),
    lambda s: s["caldera_servers"][0].update(target=None),
    lambda s: s["caldera_servers"][0].update(port="8443"),
    lambda s: s["caldera_servers"][0].update(port=True),
    lambda s: s["caldera_servers"][0].update(id=["x"]),
    lambda s: s["caldera_servers"][0].update(id={"a": 1}),
    lambda s: s.update(targets=[["x"], 5]),
    lambda s: s.update(targets="juice-shop.lab.test"),
    lambda s: s["caldera_servers"][0].update(account=["red-key"]),
    lambda s: s["caldera_servers"][0].update(account={"red-key": 1}),
    lambda s: s["caldera_servers"][0].update(account=None),
    lambda s: s.update(accounts="red-key"),
    lambda s: s.update(accounts=[5, None, {"id": ["red-key"]}, {"id": {"a": 1}}]),
])
def test_caldera_server_problem_passes_over_every_shape_the_schema_refuses(change):
    doc = yaml.safe_load(EXAMPLE.read_text())["scope"]
    doc["caldera_servers"] = [dict(CALDERA_SERVER), dict(CALDERA_SERVER, id="blue-team", port=8888, account="blue-key")]
    doc["accounts"] = [dict(a) for a in CALDERA_ACCOUNTS]
    assert scope.caldera_server_problem(doc) is None
    change(doc)
    got = scope.caldera_server_problem(doc)
    assert got is None or got.startswith(("caldera_servers entr", "caldera_servers lists"))


# knight gate check drops a caller's caldera_server as it drops mcp_server, and the gate
# is asked with what the scope names for the call alone. Failed before the commit: the caller's value reached the gate.
def test_cli_check_drops_a_callers_caldera_server(lab, keys, tmp_path, capsys, monkeypatch):
    seen = []
    real = gate.ask
    monkeypatch.setattr(gate, "ask", lambda c, s, *a, **k: seen.append(dict(c)) or real(c, s, *a, **k))
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["mcp_servers"] = [MCP_SERVER]
    lab.write_text(yaml.safe_dump(doc))
    scope.sign(lab, keys[0])
    call = tmp_path / "inspect.json"
    call.write_text(json.dumps({"engagement": "lab-001", "run_id": "r1", "lane": "mcp", "tool": "mcp-scan", "profile": "inspect",
                                "target": "juice-shop.lab.test", "inputs": {"port": 8080}, "caldera_server": "red-team"}))
    cli.main(["gate", "check", "--scope", str(lab), "--pub", str(keys[1]), "--call", str(call)])
    (asked,) = seen
    assert "caldera_server" not in asked and asked["mcp_server"] == "ledgerline"


# --- token_checks: the path a jwt_tool live call sends its tokens to and the canary an authorized reply holds ---------
# Both come from the signed scope, never from the call, which names an entry by id.
# Each test below failed before scope.token_check_problem and the schema's token_checks block: sign signed every entry,
# and verify refused each one only as a field the schema did not know.
# The scheme and the port are signed too, so where the operator's token goes is the signer's word whole.
TOKEN_CHECK = {"id": "whoami", "target": "juice-shop.lab.test", "scheme": "http", "port": 3000, "path": "/rest/user/whoami",
               "canary": "admin@lab.test"}
TOKEN_CHECK_EXACTLY = ("token_checks[0] must hold exactly id, target, scheme, port, path and canary; a token check has no field for "
                       "a token, a header or free text")
TOKEN_CHECK_SCHEME = "token_checks[0].scheme is not http or https"
TOKEN_CHECK_PORT = "token_checks[0].port is not a whole number from 1 to 65535"
TOKEN_CHECK_ID = "token_checks[0].id is not a lower case id of 1 to 64 letters, digits, hyphens and underscores that starts with a letter"
TOKEN_CHECK_TARGET = ("token_checks[0].target is not a host name or an IPv4 address the targets list exactly once, written in lower case "
                      "with no trailing dot")
TOKEN_CHECK_PATH = ("token_checks[0].path is not a path of 1 to 256 characters of plain segments, with no query, no // and no . "
                    "or .. segment")
TOKEN_CHECK_CANARY = "token_checks[0].canary is not 4 to 64 letters, digits and @ . _ + -"


def token_check_doc(lab, *entries, targets=None):
    """The lab scope with `token_checks` and, when given, `targets`, written back to `lab`."""
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["token_checks"] = list(entries)
    if targets is not None:
        doc["scope"]["targets"] = list(targets)
    lab.write_text(yaml.safe_dump(doc))
    return doc["scope"]


def test_a_valid_token_check_is_signed_and_verified(lab, keys):
    second = {"id": "basket-1", "target": "juice-shop.lab.test", "scheme": "https", "port": 8443, "path": "/rest/basket/1/", "canary": "Basket_1+ok"}
    token_check_doc(lab, TOKEN_CHECK, second)
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["token_checks"] == [TOKEN_CHECK, second] and verified["authorization"]["signature_verified"] is True


@pytest.mark.parametrize("entry, fault, at_verify", [
    (dict(TOKEN_CHECK, token="eyJ"), TOKEN_CHECK_EXACTLY, "unknown field 'token'"),
    (dict(TOKEN_CHECK, header="Authorization"), TOKEN_CHECK_EXACTLY, "unknown field 'header'"),
    ({key: value for key, value in TOKEN_CHECK.items() if key != "canary"}, TOKEN_CHECK_EXACTLY, "missing required field 'canary'"),
    ({key: value for key, value in TOKEN_CHECK.items() if key != "path"}, TOKEN_CHECK_EXACTLY, "missing required field 'path'"),
    ({key: value for key, value in TOKEN_CHECK.items() if key != "scheme"}, TOKEN_CHECK_EXACTLY, "missing required field 'scheme'"),
    ({key: value for key, value in TOKEN_CHECK.items() if key != "port"}, TOKEN_CHECK_EXACTLY, "missing required field 'port'"),
    (dict(TOKEN_CHECK, scheme="ftp"), TOKEN_CHECK_SCHEME, "token_checks[0].scheme: "),
    (dict(TOKEN_CHECK, scheme="HTTPS"), TOKEN_CHECK_SCHEME, "token_checks[0].scheme: "),
    (dict(TOKEN_CHECK, scheme=["http"]), TOKEN_CHECK_SCHEME, "token_checks[0].scheme: "),
    (dict(TOKEN_CHECK, port=0), TOKEN_CHECK_PORT, "token_checks[0].port: "),
    (dict(TOKEN_CHECK, port=65536), TOKEN_CHECK_PORT, "token_checks[0].port: "),
    (dict(TOKEN_CHECK, port="3000"), TOKEN_CHECK_PORT, "token_checks[0].port: "),
    (dict(TOKEN_CHECK, port=True), TOKEN_CHECK_PORT, "token_checks[0].port: "),
    (dict(TOKEN_CHECK, id="WhoAmI"), TOKEN_CHECK_ID, "token_checks[0].id: "),
    (dict(TOKEN_CHECK, id=7), TOKEN_CHECK_ID, "token_checks[0].id: "),
    (dict(TOKEN_CHECK, path="rest/user/whoami"), TOKEN_CHECK_PATH, "token_checks[0].path: "),
    (dict(TOKEN_CHECK, path="/rest/user?id=1"), TOKEN_CHECK_PATH, "token_checks[0].path: "),
    (dict(TOKEN_CHECK, path="//evil.example/x"), TOKEN_CHECK_PATH, "token_checks[0].path: "),
    (dict(TOKEN_CHECK, path="/rest/../admin"), TOKEN_CHECK_PATH, "token_checks[0].path: "),
    (dict(TOKEN_CHECK, path="/rest/./user"), TOKEN_CHECK_PATH, "token_checks[0].path: "),
    (dict(TOKEN_CHECK, path="/" + "a" * 256), TOKEN_CHECK_PATH, "token_checks[0].path: "),
    (dict(TOKEN_CHECK, path="/rest user"), TOKEN_CHECK_PATH, "token_checks[0].path: "),
    (dict(TOKEN_CHECK, canary="abc"), TOKEN_CHECK_CANARY, "token_checks[0].canary: "),
    (dict(TOKEN_CHECK, canary="x" * 65), TOKEN_CHECK_CANARY, "token_checks[0].canary: "),
    (dict(TOKEN_CHECK, canary="admin user"), TOKEN_CHECK_CANARY, "token_checks[0].canary: "),
    (dict(TOKEN_CHECK, canary="<b>admin</b>"), TOKEN_CHECK_CANARY, "token_checks[0].canary: "),
    (dict(TOKEN_CHECK, canary="admin;x"), TOKEN_CHECK_CANARY, "token_checks[0].canary: "),
    ("whoami", "token_checks[0] is not a mapping", "token_checks[0]: expected object"),
])
def test_a_token_check_outside_its_form_is_refused(lab, keys, entry, fault, at_verify):
    token_check_doc(lab, entry)
    brief_refused(lab, keys, fault, at_verify)


@pytest.mark.parametrize("target, targets, at_verify", [
    ("other.lab.test", None, None),
    ("lab.test", None, None),
    ("JUICE-SHOP.lab.test", None, "token_checks[0].target: "),
    ("juice-shop.lab.test.", None, "token_checks[0].target: "),
    ("192.0.2.10", ["juice-shop.lab.test"], None),
    ("192.0.2.10", ["juice-shop.lab.test", "192.0.2.0/24"], None),
    ("192.0.2.10", ["juice-shop.lab.test", "192.0.2.10", "::ffff:192.0.2.10"], None),
    ("192.0.2.10", ["juice-shop.lab.test", "192.0.2.10", "192.0.2.10/32"], None),
    ("192.0.2.10", ["juice-shop.lab.test", "192.0.2.10", "::ffff:192.0.2.10/128"], None),
    ("192.0.2.010", ["juice-shop.lab.test", "192.0.2.10"], None),
    ("2001:db8::5", ["juice-shop.lab.test", "2001:db8::5"], "token_checks[0].target: "),
    ("198.51.100.0/24", ["juice-shop.lab.test", "198.51.100.0/24"], "token_checks[0].target: "),
    ("juice-shop.lab.test", ["juice-shop.lab.test", "juice-shop.lab.test"], None),
    ("juice-shop.lab.test", ["juice-shop.lab.test", "Juice-Shop.lab.test."], None),
])
def test_a_token_check_target_that_is_no_name_or_ipv4_address_listed_once_is_refused(lab, keys, target, targets, at_verify):
    # The rule that binds the token slot to a host name the scope lists once, and its second half, to an
    # IPv4 address it lists once: a range or an IPv6 address target has no token check, and neither has a name or an
    # address the targets list twice in the form the gate reads them.
    token_check_doc(lab, dict(TOKEN_CHECK, target=target), targets=targets)
    brief_refused(lab, keys, TOKEN_CHECK_TARGET, at_verify)


def test_a_token_check_may_name_one_ipv4_address_the_targets_list_once(lab, keys):
    # Failed before it: sign refused the entry as naming no host.
    named = dict(TOKEN_CHECK, target="192.0.2.10")
    token_check_doc(lab, named, targets=["juice-shop.lab.test", "192.0.2.10"])
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["token_checks"] == [named]
    assert "target '192.0.2.10'" in scope.summary(SUMMARY_BASE | {"token_checks": [named]})


def test_a_repeated_token_check_id_is_refused(lab, keys):
    token_check_doc(lab, TOKEN_CHECK, dict(TOKEN_CHECK, id="other"), dict(TOKEN_CHECK, path="/rest/basket/1"))
    brief_refused(lab, keys, "token_checks[2].id is the id of an earlier token check; each id names one")


def test_token_checks_that_are_no_list_are_refused(lab, keys):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["token_checks"] = {"whoami": TOKEN_CHECK}
    lab.write_text(yaml.safe_dump(doc))
    brief_refused(lab, keys, "token_checks must be a list of token checks", "scope file.scope.token_checks: expected array")


def test_the_token_check_patterns_are_the_schemas_and_the_profiles():
    from knight import profile

    entry = json.loads((REPO / "config/schemas" / "scope.schema.json").read_text())["$defs"]["scope"]["properties"]["token_checks"]["items"]
    fields = entry["properties"]
    assert tuple(fields) == scope.TOKEN_CHECK_KEYS == ("id", "target", "scheme", "port", "path", "canary")
    assert entry["required"] == list(scope.TOKEN_CHECK_KEYS) and entry["additionalProperties"] is False
    assert fields["id"]["pattern"] == "^" + scope.TOKEN_CHECK_ID.pattern + "$" == "^" + profile.TOKEN_CHECK_ID.pattern + "$"
    assert fields["target"]["pattern"] == "^" + scope._HOST_NAME.pattern + "$" and fields["target"]["maxLength"] == 253
    assert fields["path"]["pattern"] == "^" + scope.OBTAIN_PATH.pattern + "$" and fields["path"]["maxLength"] == scope.OBTAIN_PATH_MAX == 256
    assert fields["canary"]["pattern"] == "^" + scope.TOKEN_CHECK_CANARY.pattern + "$"
    assert tuple(fields["scheme"]["enum"]) == scope.OBTAIN_SCHEMES and fields["port"] == {"type": "integer", "minimum": 1, "maximum": 65535}
    # The canary is the wrapper's own form, which the wrapper checks again before it reads a reply.
    wrapper = (REPO / "containers/jwt_tool" / "knight_jwt.py").read_text(encoding="utf-8")
    assert f're.compile(r"{scope.TOKEN_CHECK_CANARY.pattern}")' in wrapper


def test_the_signing_summary_shows_every_field_of_each_token_check():
    shown = scope.summary(SUMMARY_BASE | {"token_checks": [TOKEN_CHECK]})
    expected = ("token checks 'whoami' (target 'juice-shop.lab.test', scheme 'http', port 3000, path '/rest/user/whoami', canary 'admin@lab.test') "
                "over http, so the operator's token crosses the network unencrypted")
    assert f"; {expected}; authorization none" in shown
    # An http entry says what it means, as a sign-in step does, and an https one says nothing more.
    assert scope.PLAIN_TOKEN_CHECK == "over http, so the operator's token crosses the network unencrypted"
    secure = scope.summary(SUMMARY_BASE | {"token_checks": [TOKEN_CHECK | {"scheme": "https", "port": 443}]})
    assert "scheme 'https', port 443" in secure and scope.PLAIN_TOKEN_CHECK not in secure
    assert shown.replace(f"; {expected}", "") == SUMMARY_BEFORE
    # A value of the wrong shape is shown whole, so a signer never reads a block the check would refuse as sound.
    assert "token checks 'whoami'" in scope.summary(SUMMARY_BASE | {"token_checks": "whoami"})
    assert ("token_checks.canary", "admin@lab.test") in scope._printed(SUMMARY_BASE | {"token_checks": [TOKEN_CHECK]})


def test_knight_scope_sign_refuses_a_token_check_before_it_shows_the_summary(lab, keys, capsys):
    # A copy, not the same mapping twice: yaml.safe_dump writes a repeated object as an anchor and an alias, which the
    # scope reader refuses before any token check is read.
    token_check_doc(lab, TOKEN_CHECK, dict(TOKEN_CHECK))
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.strip() == f"refuse: {lab}: token_checks[1].id is the id of an earlier token check; each id names one{SIGN_AGAIN}"
    assert not scope.signature_path(lab).exists()


# --- capture sensors and capture consent ---------------------------------------------------
# Each capture segment is recorded by one sensor the scope names, a daemon on its host recording one interface, with the
# network owner's consent and how much of each packet it covers (keep). sign refuses an unsound row before anything is
# signed, as it refuses two ai_endpoints for one host; it runs no schema check, so capture_problem checks the schema's
# own rules for these rows as well, and verify refuses them at the schema check, which runs first there.

SENSOR = {"name": "sensor-a", "host": "10.20.0.2", "daemon_id": "sensor-1", "interface": "eth1", "segments": ["10.20.0.0/24"]}
CONSENT = {"segment": "10.20.0.0/24", "owner_consent_ref": "consent-2026-10-13", "keep": "first_128_bytes"}
SEGMENTS = ["10.20.0.0/24", "10.20.1.0/24"]


def with_capture(lab, sensors, consents, segments=SEGMENTS):
    # A JSON round trip gives each row its own lists: rows that share one (dict(SENSOR, ...)) would make safe_dump write
    # a YAML anchor and alias, which Knight reads in no scope.
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["targets"] = [*doc["scope"]["targets"], *segments]
    doc["scope"]["capture"] = list(segments)
    doc["scope"]["capture_sensors"] = json.loads(json.dumps(sensors))
    doc["scope"]["capture_consent"] = json.loads(json.dumps(consents))
    lab.write_text(yaml.safe_dump(doc))


def refused_at_signing(lab, keys):
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert not scope.signature_path(lab).exists()
    return str(refused.value).replace(str(lab), "<scope>")


def test_a_scope_with_its_sensors_and_their_consent_signs_and_verifies(lab, keys):
    other = dict(SENSOR, name="sensor-b", interface="enp0s31f6", segments=["10.20.1.0/24"])
    with_capture(lab, [SENSOR, other], [CONSENT, {"segment": "10.20.1.0/24", "owner_consent_ref": "consent-2"}])
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["capture_sensors"] == [SENSOR, other]
    assert verified["capture_consent"][1] == {"segment": "10.20.1.0/24", "owner_consent_ref": "consent-2"}


@pytest.mark.parametrize("pair", [
    ("10.20.0.0/16", "10.20.5.0/24"), ("10.20.5.0/24", "10.20.0.0/16"), ("10.20.0.0/24", "10.20.0.9/24"), ("10.20.0.0/24", "10.20.0.5"),
    ("10.20.0.0/24", "10.20.0.0/24"), ("10.20.0.0/24", "::ffff:10.20.0.0/120"), ("2001:db8::/64", "2001:DB8:0::5"),
    ("10.20.0.0/16", "10.20.5.0/24."),
], ids=["inside", "around", "host-bits", "one-address", "twice", "mapped", "ipv6", "last-dot"])
def test_two_capture_segments_that_overlap_are_refused_at_signing_and_at_verify(lab, keys, pair, monkeypatch):
    # Failed before: a call to an address both hold matched the wider one's sensor and consent, so whole
    # packets were kept of the narrower segment, whose owner had agreed to 128 bytes or to nothing.
    wide = [dict(SENSOR, segments=[pair[0]])]
    with_capture(lab, wide, [dict(CONSENT, segment=pair[0], keep="full")], segments=pair)
    said = refused_at_signing(lab, keys)
    assert "overlap" in said and json.dumps(pair[0]) in said and json.dumps(pair[1]) in said and "sign the scope again" in said
    # A scope signed by hand, past sign's own check, is refused as well, and for the overlap.
    with monkeypatch.context() as past:
        past.setattr(scope, "capture_problem", lambda doc: None)
        scope.sign(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="overlap, so one address would have two sensors or two consents"):
        scope.verify(lab, keys[1])


def test_the_sign_command_refuses_an_unsound_capture_block_before_it_shows_a_summary(lab, keys, capsys, monkeypatch):
    # The command's own first check did not name the capture block, so it printed the summary the signer reads and only
    # then did scope.sign refuse the scope.
    segments = ("10.20.0.0/16", "10.20.5.0/24")
    with_capture(lab, [dict(SENSOR, segments=[segments[0]])], [dict(CONSENT, segment=segments[0])], segments=segments)
    asked = []
    monkeypatch.setattr(cli, "_signer", asked.append)
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out, err = capsys.readouterr()
    assert out == "" and asked == [] and str(lab) in err and "overlap" in err
    assert not scope.signature_path(lab).exists()


def test_the_sign_commands_first_check_and_scope_sign_ask_one_list(lab, keys, capsys, monkeypatch):
    # They were two lists of the same checks: one that scope.sign alone held refused a scope only after the summary was shown, as it
    # did for a time Knight cannot read.
    def asked(function):
        names = [node.func for node in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(function)))) if isinstance(node, ast.Call)]
        return {name for func in names if (name := getattr(func, "attr", getattr(func, "id", ""))).endswith("_problem")}

    assert asked(cli._sign_checked) == asked(scope.sign) == {"sign_problem"}
    # Every check verify makes is on the list, and every check a scope can fail is on it by name.
    assert asked(scope.verify) <= asked(scope.sign_problem) and {"time_problem", "separator_problem", "capture_problem", "cloud_subject_problem"} <= asked(scope.sign_problem)
    doc = yaml.safe_load(lab.read_text(encoding="utf-8"))
    doc["scope"]["window"]["end"] = "2027-12-31T23:59:59+24:00"
    lab.write_text(yaml.safe_dump(doc), encoding="utf-8")
    prompted = []
    monkeypatch.setattr(cli, "_signer", prompted.append)
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out, err = capsys.readouterr()
    assert out == "" and prompted == [] and "window.end" in err and "no time Knight can read" in err


def test_capture_segments_that_only_touch_and_a_name_beside_them_are_no_overlap():
    segments = ["10.20.0.0/24", "10.20.1.0/24", "2001:db8::/64", "juice-shop.lab.test"]
    assert scope.capture_problem({"targets": segments, "capture": segments,
                                  "capture_sensors": [], "capture_consent": []}) is None


def test_a_sensor_named_twice_for_one_segment_is_refused_at_signing(lab, keys):
    with_capture(lab, [SENSOR, dict(SENSOR, name="sensor-b")], [CONSENT])
    assert refused_at_signing(lab, keys) == (
        '<scope>: capture sensor "sensor-b" lists the segment "10.20.0.0/24", which the sensor "sensor-a" lists already; '
        "one segment has one sensor, so list it once and sign the scope again")


def test_a_sensor_entry_with_no_interface_is_refused_at_signing(lab, keys):
    with_capture(lab, [{key: value for key, value in SENSOR.items() if key != "interface"}], [CONSENT])
    assert refused_at_signing(lab, keys) == (
        '<scope>: capture sensor "sensor-a" names no interface it records, as a network interface\'s name of letters, '
        "digits and . _ -, starting with a letter, 15 characters at most and never any, which records every interface, nor "
        "nflog, nfqueue, usbmon, bluetooth or dbus-, which are none; write it and sign the scope again")


@pytest.mark.parametrize("name", ["-", "1", "TCP@10.0.0.9:9", "/tmp/pipe", "any", "ANY", "eth0:1", "veth1@if2", "-i", ".eth0", "eth0\n",
                                  "nflog", "nfqueue", "usbmon0", "bluetooth0", "dbus-system", "dbus-session"])
def test_an_interface_dumpcap_would_read_as_something_else_is_refused_at_signing_and_by_the_schema(lab, keys, name):
    # Failed before: the pattern took any of . _ : @ - and digits first. dumpcap reads "-" as standard
    # input, a number as a place in its own list and a path as a pipe, and "any" records every interface of the host,
    # which no one segment's consent covers. The last six are the capture library's own sources that are no network: the
    # host's firewall logs and queues, USB buses, Bluetooth radio and message bus (each failed before).
    with_capture(lab, [dict(SENSOR, interface=name)], [CONSENT])
    assert 'capture sensor "sensor-a" names no interface it records' in refused_at_signing(lab, keys)
    row = schema.scope_schema()["$defs"]["scope"]["properties"]["capture_sensors"]["items"]["properties"]["interface"]
    # Asked of schema.validate, which reads a pattern against the whole value, and of a search, as JSON Schema reads it.
    errors: list[str] = []
    schema.validate(name, row, {}, "interface", errors)
    assert errors, name
    assert not re.search(row["pattern"].replace("$", r"\Z"), name) or re.search(row["not"]["pattern"].replace("$", r"\Z"), name)
    for plain in ("eth1", "enp0s31f6", "br-0a1b2c3d4e5f", "eth0.100", "anycast0", "usb0", "bnep0"):
        assert scope.SENSOR_INTERFACE.fullmatch(plain) and re.search(row["pattern"], plain) and not re.search(row["not"]["pattern"], plain)
        errors = []
        schema.validate(plain, row, {}, "interface", errors)
        assert errors == [], plain


NAME_REASON = ('<scope>: capture sensor name {} is not lower case letters, digits and hyphens starting with a letter, 31 '
               "characters at most, other than lanes, knight-net, knight-re, unnamed; a sensor's name is the daemon its "
               "capture calls run on, so name it so and sign the scope again")


@pytest.mark.parametrize("sensors,consents,reason", [
    ("sensor-a", [CONSENT], "<scope>: capture_sensors is not a list of sensor entries; write one entry per sensor and sign the scope again"),
    (["sensor-a"], [CONSENT], '<scope>: capture_sensors entry "sensor-a" is not a mapping of name, host, daemon_id, interface and segments alone; write each sensor so and sign the scope again'),
    ([dict(SENSOR, privileged=True)], [CONSENT], "is not a mapping of name, host, daemon_id, interface and segments alone"),
    ([dict(SENSOR, name="Sensor-A")], [CONSENT], NAME_REASON.format('"Sensor-A"')),
    ([dict(SENSOR, name="9sensor")], [CONSENT], NAME_REASON.format('"9sensor"')),
    ([dict(SENSOR, name="s" * 32)], [CONSENT], NAME_REASON.format(json.dumps("s" * 32))),
    ([dict(SENSOR, name=7)], [CONSENT], NAME_REASON.format("7")),
    ([dict(SENSOR, name="lanes")], [CONSENT], NAME_REASON.format('"lanes"')),
    ([dict(SENSOR, name="knight-net")], [CONSENT], NAME_REASON.format('"knight-net"')),
    ([dict(SENSOR, name="knight-re")], [CONSENT], NAME_REASON.format('"knight-re"')),
    ([dict(SENSOR, name="unnamed")], [CONSENT], NAME_REASON.format('"unnamed"')),
    ([SENSOR, dict(SENSOR, segments=["10.20.1.0/24"])], [CONSENT],
     '<scope>: capture_sensors names the sensor "sensor-a" twice; list each sensor once and sign the scope again'),
    ([dict(SENSOR, host="")], [CONSENT], '<scope>: capture sensor "sensor-a" names no host; write the host its daemon runs on and sign the scope again'),
    ([dict(SENSOR, host="sensor host")], [CONSENT], '<scope>: capture sensor "sensor-a" names no host; write the host its daemon runs on and sign the scope again'),
    ([{key: value for key, value in SENSOR.items() if key != "host"}], [CONSENT], 'capture sensor "sensor-a" names no host'),
    ([dict(SENSOR, interface="eth 1")], [CONSENT], 'capture sensor "sensor-a" names no interface it records'),
    ([dict(SENSOR, interface="e" * 16)], [CONSENT], 'capture sensor "sensor-a" names no interface it records'),
    ([dict(SENSOR, segments=[])], [CONSENT], '<scope>: capture sensor "sensor-a" lists no segment; list the segments it records and sign the scope again'),
    ([dict(SENSOR, segments="10.20.0.0/24")], [CONSENT], 'capture sensor "sensor-a" lists no segment'),
    ([dict(SENSOR, segments=["10.20.9.0/24"])], [CONSENT],
     '<scope>: capture sensor "sensor-a" lists the segment "10.20.9.0/24", which the capture list does not name; list it '
     "under capture as well, or drop it from the sensor, and sign the scope again"),
    ([dict(SENSOR, segments=["10.20.0.0/24", "10.20.0.0/24"])], [CONSENT],
     '<scope>: capture sensor "sensor-a" lists the segment "10.20.0.0/24", which itself lists already; one segment has one '
     "sensor, so list it once and sign the scope again"),
    ([SENSOR], "consent", "<scope>: capture_consent is not a list of consent entries; write one entry per segment and sign the scope again"),
    ([SENSOR], ["consent"], '<scope>: capture_consent entry "consent" is not a mapping of segment, owner_consent_ref and keep alone; write each consent so and sign the scope again'),
    ([SENSOR], [dict(CONSENT, scope="all")], "is not a mapping of segment, owner_consent_ref and keep alone"),
    ([SENSOR], [dict(CONSENT, segment="10.20.9.0/24")],
     '<scope>: capture_consent names the segment "10.20.9.0/24", which the capture list does not name; list it under '
     "capture as well, or drop the consent, and sign the scope again"),
    ([SENSOR], [CONSENT, dict(CONSENT, keep="full")],
     '<scope>: capture_consent names the segment "10.20.0.0/24" twice; one segment has one consent, so list it once and sign the scope again'),
    ([SENSOR], [dict(CONSENT, owner_consent_ref=" ")],
     '<scope>: capture_consent for the segment "10.20.0.0/24" names no owner consent reference; write it and sign the scope again'),
    ([SENSOR], [dict(CONSENT, keep="headers")],
     '<scope>: capture_consent for the segment "10.20.0.0/24" keeps "headers", which is not one of first_128_bytes, full; '
     "write one and sign the scope again"),
    ([SENSOR], [dict(CONSENT, keep=["full"])], 'keeps ["full"], which is not one of first_128_bytes, full'),
])
def test_scope_sign_refuses_each_unsound_capture_sensor_or_consent_and_writes_no_signature(lab, keys, sensors, consents, reason):
    with_capture(lab, sensors, consents)
    refused = refused_at_signing(lab, keys)
    assert refused == reason if reason.startswith("<scope>") else reason in refused, refused


# Each failed before: a call names one address and its capture records the whole segment, and
# nothing compared the two, so one listed host let a tester record every network that crosses the sensor's interface.
WIDER = ('<scope>: no one entry of targets holds all of the capture segment {}, and a capture records the whole segment; list a range '
         "under targets that holds it, or a narrower segment under capture, and sign the scope again")


@pytest.mark.parametrize("segment, targets", [
    ("10.0.0.0/8", ["10.20.0.0/24"]), ("0.0.0.0/0", ["10.20.0.0/24"]), ("::/0", ["2001:db8::/64"]), ("10.20.0.0/23", ["10.20.0.0/24", "10.20.1.0/24"]),
    ("10.20.0.0/24", ["10.20.0.5"]), ("other.example.test", ["10.20.0.0/24", "app.example.test"]), ("10.20.0.0/24", []),
    ("::ffff:10.0.0.0/104", ["10.20.0.0/24"]),
])
def test_a_capture_segment_wider_than_every_targets_entry_is_refused_at_signing_and_at_verify(lab, keys, segment, targets, monkeypatch):
    with_capture(lab, [dict(SENSOR, segments=[segment])], [dict(CONSENT, segment=segment)], [segment])
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["targets"] = ["juice-shop.lab.test", *targets]
    lab.write_text(yaml.safe_dump(doc))
    assert refused_at_signing(lab, keys) == WIDER.format(json.dumps(segment))
    # A scope signed by hand, or by a Knight that did not ask, is refused when it is verified.
    pairfix.sign_scope_file(lab, keys[0])
    with pytest.raises(scope.ScopeError, match="holds all of the capture segment"):
        scope.verify(lab, keys[1])


@pytest.mark.parametrize("segment, targets, held", [
    ("10.20.0.0/24", ["10.20.0.0/16"], True), ("10.20.0.9/24", ["10.20.0.0/24"], True), ("10.20.0.5", ["10.20.0.0/24"], True),
    ("::ffff:10.20.0.0/120", ["10.20.0.0/24"], True), ("App.Example.Test.", ["app.example.test"], True), ("10.20.0.0/24.", ["10.20.0.0/24"], True),
    ("10.20.0.0/24", ["2001:db8::/32"], False), ("10.20.0.0/24", ["10.20.0.0/25", "10.20.0.128/25"], False), ("10.20.0.0/24", [7, None], False),
    ("10.20.0.0/24", "10.20.0.0/24", False), (7, ["10.20.0.0/24"], False), ("fe80::1%eth0", ["fe80::/10"], False),
    # A dotted capital I lowers to an ASCII letter: neither side is read past ASCII, as the gate reads neither.
    ("l\u0130on.test", ["li\u0307on.test"], False),
])
def test_a_segment_is_held_by_one_entry_alone_as_the_gate_reads_it(segment, targets, held):
    assert scope.segment_held(segment, targets) is held


@pytest.mark.parametrize("daemon_id", [None, "", 7, "an id", "a" * 129, "sensor\n1"])
def test_a_sensor_that_names_no_daemon_id_is_refused_at_signing(lab, keys, daemon_id):
    # Failed before: a sensor was found by its docker context's name alone, so a context
    # pointed at another machine recorded there under the same approval.
    with_capture(lab, [{**SENSOR, "daemon_id": daemon_id} if daemon_id is not None else {k: v for k, v in SENSOR.items() if k != "daemon_id"}], [CONSENT])
    assert refused_at_signing(lab, keys) == (
        '<scope>: capture sensor "sensor-a" names no daemon_id, the id its Docker daemon gives itself, so nothing ties the sensor\'s name to its '
        "machine; write what docker --context <the sensor's name> info --format {{.ID}} prints and sign the scope again")


def test_a_sensors_daemon_id_has_the_shape_the_harness_reads_an_id_in():
    from knight import container

    shown = json.loads((EXAMPLE.parents[2] / "config/schemas" / "scope.schema.json").read_text(encoding="utf-8"))
    row = shown["$defs"]["scope"]["properties"]["capture_sensors"]["items"]["properties"]["daemon_id"]
    assert scope.SENSOR_DAEMON_ID.pattern == container.DAEMON_ID.pattern and row["pattern"] == f"^{container.DAEMON_ID.pattern}$"
    assert "daemon_id 'sensor-1'" in scope.summary({"capture_sensors": [SENSOR]})


def test_verify_refuses_a_hand_signed_sensor_named_for_a_built_in_daemon_at_the_schema_check(lab, keys):
    with_capture(lab, [dict(SENSOR, name="lanes")], [CONSENT])
    pairfix.sign_scope_file(lab, keys[0])
    with pytest.raises(scope.ScopeError, match=r"does not match the scope schema: .*capture_sensors\[0\]\.name"):
        scope.verify(lab, keys[1])


def test_the_summary_of_a_first_128_bytes_segment_says_short_messages_and_logins_are_kept_whole():
    doc = yaml.safe_load(EXAMPLE.read_text())["scope"]
    consents = [CONSENT, {"segment": "10.20.1.0/24", "owner_consent_ref": "consent-2", "keep": "full"},
                {"segment": "10.20.2.0/24", "owner_consent_ref": "consent-3"}]
    shown = scope.summary(dict(doc, capture=SEGMENTS + ["10.20.2.0/24"], capture_sensors=[SENSOR], capture_consent=consents))
    assert "capture sensors 'sensor-a' (host '10.20.0.2', daemon_id 'sensor-1', interface 'eth1', segments " in shown
    kept = ("keeps the first 128 bytes of each packet, which keep short messages whole: FTP, POP3 and IMAP logins, "
            "SMTP AUTH PLAIN, telnet keystrokes and a short Basic header")
    assert f"capture consent '10.20.0.0/24' (owner consent 'consent-2026-10-13', {kept})" in shown
    assert "'10.20.1.0/24' (owner consent 'consent-2', keeps whole packets)" in shown
    assert f"'10.20.2.0/24' (owner consent 'consent-3', {kept}, the default)" in shown
    assert "capture sensors" not in scope.summary(doc) and "capture consent" not in scope.summary(doc)


# A cloud subject names one provider, its account, tenant or organization id, the one host its read reaches
# and the test account whose credential reads it. Each test below failed before the schema's cloud_subjects block,
# scope.cloud_subject_problem and the summary's row: sign signed any such block, unread, and verify refused it only as a
# field the schema did not know.
CLOUD = {"provider": "github", "id": "example-org", "host": "api.github.com", "account": "gh-reader"}


@pytest.fixture
def cloud_admin(tmp_path, monkeypatch):
    """The administrator's file, standing in for a root-owned one (as tests/test_ranges.py's `admin`), listing the cloud
    subjects the tests below sign: sign refuses a subject it does not list."""
    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    path = folder / "knight.toml"
    path.write_text('[internal]\ncloud_subjects = ["github:example-org", "github:another.org_2"]\n')
    monkeypatch.setattr(passkey, "admin_path", lambda: path)
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    return path


# The test account a cloud subject's row names, one of the scope's accounts: a
# cloud_token of the row's provider, which names no target.
CLOUD_READER = {"id": "gh-reader", "provider": "github", "role": "reader", "credential_ref": "gh-reader-key", "credential_kind": "cloud_token"}


def cloud_doc(lab, *rows, accounts=(CLOUD_READER,)):
    """The lab scope with `rows` as its cloud_subjects and `accounts` as its accounts, written back to `lab`."""
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["cloud_subjects"] = list(rows)
    doc["scope"]["accounts"] = list(accounts)
    lab.write_text(yaml.safe_dump(doc))
    return doc["scope"]


@pytest.mark.parametrize("row, words", [(dict(CLOUD, account="nobody"), "cloud_subjects[0].account"), (dict(CLOUD, id="not-on-the-list"), "cloud_subjects")],
                         ids=["unsound", "not the administrator's"])
def test_the_sign_command_refuses_a_cloud_row_before_it_shows_a_summary(lab, keys, capsys, monkeypatch, cloud_admin, row, words):
    # Failed before: the command's own first check named neither cloud check, so it printed the summary the signer reads, asked
    # for the passkey, and only then did scope.sign refuse the scope (as the capture block's, above).
    cloud_doc(lab, row)
    asked = []
    monkeypatch.setattr(cli, "_signer", asked.append)
    capsys.readouterr()
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) == 2
    out, err = capsys.readouterr()
    assert out == "" and asked == [] and words in err
    assert not scope.signature_path(lab).exists()


def test_a_cloud_subject_names_one_provider_one_host_and_one_test_account(lab, keys, cloud_admin):
    cloud_doc(lab, CLOUD, dict(CLOUD, id="Another.Org_2"))
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    assert verified["cloud_subjects"] == [CLOUD, dict(CLOUD, id="Another.Org_2")]
    assert ("cloud subjects 'example-org' (provider 'github', host 'api.github.com', account 'gh-reader'), 'Another.Org_2' (provider"
            " 'github', host 'api.github.com', account 'gh-reader')") in scope.summary(verified)


CLOUD_FAULTS = [
    (dict(CLOUD, extra="x"), "cloud_subjects[0] holds a key outside provider, id, host and account, or lacks one of them", "unknown field 'extra'"),
    ({k: v for k, v in CLOUD.items() if k != "host"}, "cloud_subjects[0] holds a key outside provider, id, host and account, or lacks one of them", "'host'"),
    (dict(CLOUD, provider="aws"), "cloud_subjects[0].provider is not one Knight reads from one host: github", "provider"),
    (dict(CLOUD, id="org with spaces"), "cloud_subjects[0].id is not 1 to 128 letters, digits, dots, hyphens and underscores", ".id"),
    (dict(CLOUD, host="api.github.com/x"), "cloud_subjects[0].host is not one host name in lower case with no trailing dot", ".host"),
    (dict(CLOUD, host="192.0.2.6"), "cloud_subjects[0].host is not one host name in lower case with no trailing dot", ".host"),
    (dict(CLOUD, host="API.github.com"), "cloud_subjects[0].host is not one host name in lower case with no trailing dot", ".host"),
    # The host is the provider's one host, so a row cannot point the lane at another public host.
    (dict(CLOUD, host="victim.example.com"), "cloud_subjects[0].host is not the one host Knight reads its provider from: api.github.com", ".host"),
    (dict(CLOUD, account="acct-x"), "cloud_subjects[0].account is not a test account id: 1 to 64 of a-z, 0-9, _ and -, not beginning acct-", ".account"),
]


@pytest.mark.parametrize("row, fault, at_verify", CLOUD_FAULTS)
def test_a_cloud_subject_that_is_not_one_provider_one_host_and_one_account_is_refused(lab, keys, cloud_admin, row, fault, at_verify):
    cloud_doc(lab, row)
    brief_refused(lab, keys, fault, None if at_verify is None else "scope file.scope.cloud_subjects[0]")


def test_a_cloud_subject_listed_twice_is_refused(lab, keys, cloud_admin):
    # The gate gives a subject listed twice no host at all; sign and verify refuse it first.
    cloud_doc(lab, CLOUD, dict(CLOUD))
    brief_refused(lab, keys, "cloud_subjects[1].id repeats an earlier cloud subject's id")


def test_a_cloud_subjects_block_that_is_no_list_is_refused(lab, keys, cloud_admin):
    doc = yaml.safe_load(lab.read_text())
    doc["scope"]["cloud_subjects"] = CLOUD
    lab.write_text(yaml.safe_dump(doc))
    brief_refused(lab, keys, "cloud_subjects is no list", "scope file.scope.cloud_subjects")


# A row's account must be one of the scope's accounts. Failed before: sign signed a
# row naming an account no entry of accounts held.
def test_a_cloud_subject_whose_account_the_scope_does_not_list_is_refused(lab, keys, cloud_admin):
    cloud_doc(lab, CLOUD, accounts=(dict(CLOUD_READER, id="someone-else", credential_ref="other-key"),))
    brief_refused(lab, keys, "cloud_subjects[0].account is not the id of one of the scope's accounts")


# The account that reads a cloud subject is a cloud_token of the subject's own provider, so a password, an SSH
# key or a Caldera key of a host never reads one. Failed before: any listed account would do, of any kind.
@pytest.mark.parametrize("reader", [dict(ADMIN, id="gh-reader"), dict(ADMIN, id="gh-reader", credential_kind="caldera_key"),
                                    dict(ADMIN, id="gh-reader", credential_kind="ssh_key", ssh_user="tester")])
def test_a_cloud_subject_whose_account_is_no_cloud_token_is_refused(lab, keys, cloud_admin, reader):
    cloud_doc(lab, CLOUD, accounts=(reader,))
    brief_refused(lab, keys, "cloud_subjects[0].account is not an account of credential_kind cloud_token for the row's provider")


# A cloud_token belongs to a provider and to no target of the scope, so no call on a host can name it. sign
# runs no schema check, so account_problem refuses each wrong shape in fixed words; verify refuses it at the schema.
# Failed before: the schema knew no cloud_token and no provider, and required a target.
CLOUD_TOKEN_SHAPE = ('accounts entry "gh-reader" is a cloud_token, which belongs to a provider and to no target: it names '
                     "provider, one of github, and no target, signin or ssh_user; write it so and sign the scope again")
PROVIDER_SHAPE = ('accounts entry "gh-reader" names a provider and is no cloud_token; an account of another kind belongs to a '
                  "target of the scope, so name its target instead and sign the scope again")


@pytest.mark.parametrize("reader, fault, at_verify", [
    (dict(CLOUD_READER, target="juice-shop.lab.test"), CLOUD_TOKEN_SHAPE, "scope file.scope.accounts[0]: holds what the schema says it must not"),
    (dict(CLOUD_READER, signin=ACCOUNT_SIGNIN), CLOUD_TOKEN_SHAPE, "scope file.scope.accounts[0]: holds what the schema says it must not"),
    (dict(CLOUD_READER, ssh_user="tester"), CLOUD_TOKEN_SHAPE, "scope file.scope.accounts[0].credential_kind: must be 'ssh_key'"),
    (dict(CLOUD_READER, provider="aws"), CLOUD_TOKEN_SHAPE, "scope file.scope.accounts[0].provider: 'aws' is not one of"),
    (dict(CLOUD_READER, provider=["github"]), CLOUD_TOKEN_SHAPE, "scope file.scope.accounts[0].provider: expected string"),
    ({k: v for k, v in CLOUD_READER.items() if k != "provider"}, CLOUD_TOKEN_SHAPE, "scope file.scope.accounts[0]: missing required field 'provider'"),
    (dict(ADMIN, id="gh-reader", provider="github"), PROVIDER_SHAPE, "scope file.scope.accounts[0]: holds what the schema says it must not"),
])
def test_a_cloud_token_names_a_provider_and_every_other_account_a_target(lab, keys, reader, fault, at_verify):
    lab.write_text(yaml.safe_dump(accounts_doc(reader)))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == f"{lab}: {fault}"
    assert not scope.signature_path(lab).exists()
    signed_by_hand(lab, keys)
    with pytest.raises(scope.ScopeError) as refused:
        scope.verify(lab, keys[1])
    assert str(refused.value).startswith(f"{lab} does not match the scope schema: ") and at_verify in str(refused.value)


def test_an_account_of_another_kind_still_needs_its_target(lab, keys):
    accounts_hand_signed(lab, keys, {k: v for k, v in ADMIN.items() if k != "target"})
    with pytest.raises(scope.ScopeError, match="accounts\\[0\\]: missing required field 'target'"):
        scope.verify(lab, keys[1])


def test_the_summary_shows_a_cloud_token_by_its_provider():
    shown = scope.summary(SUMMARY_BASE | {"accounts": [CLOUD_READER]})
    assert "test accounts 'gh-reader' ('reader') for provider 'github' with handle 'gh-reader-key', credential cloud_token" in shown, shown
    # A malformed entry that names both shows both, so neither is signed unread.
    both = scope.summary(SUMMARY_BASE | {"accounts": [dict(CLOUD_READER, target="juice-shop.lab.test")]})
    assert "'gh-reader' ('reader') on 'juice-shop.lab.test' for provider 'github' with handle" in both, both


# A provider compares organization names in any case. Failed before: two rows that
# differ in case alone were signed as two subjects.
def test_a_cloud_subject_listed_twice_by_letter_case_is_refused(lab, keys, cloud_admin):
    cloud_doc(lab, CLOUD, dict(CLOUD, id="Example-Org"))
    brief_refused(lab, keys, "cloud_subjects[1].id repeats an earlier cloud subject's id")


# A subject the scope excludes or flags as a decoy is refused at sign. Failed before: sign signed it.
@pytest.mark.parametrize("field", ["excluded", "flagged_decoys"])
def test_a_cloud_subject_the_scope_excludes_or_flags_is_refused(lab, keys, cloud_admin, field):
    doc = cloud_doc(lab, CLOUD)
    whole = yaml.safe_load(lab.read_text())
    whole["scope"][field] = list(doc.get(field, [])) + ["EXAMPLE-ORG"]
    lab.write_text(yaml.safe_dump(whole))
    brief_refused(lab, keys, "cloud_subjects[0].id is a subject the scope excludes or flags as a decoy")


# Each cloud subject stands in the administrator's root-owned file, or sign
# refuses the scope in plain words. Failed before: a signer listed any subject on their own word.
def test_a_cloud_subject_the_administrators_file_does_not_list_is_refused_at_sign(lab, keys, cloud_admin):
    cloud_doc(lab, dict(CLOUD, id="unlisted-org"))
    with pytest.raises(scope.ScopeError) as refused:
        scope.sign(lab, keys[0])
    assert str(refused.value) == (f"{lab}: cloud_subjects[0] is not in the administrator's [internal] cloud_subjects list, where "
                                  f"each subject internal mode reads stands as provider:id{SIGN_AGAIN}")
    assert not scope.signature_path(lab).exists()


# Verify checks the rows' form alone, and the gate refuses each call against the list
# as it is then (tests/test_ranges.py), so a scope whose subject leaves the list after the work still verifies, for its
# report and its bundle. Failed before: verify refused it, so the finished work's later commands stopped.
def test_a_scope_whose_cloud_subject_leaves_the_administrators_list_still_verifies(lab, keys, cloud_admin):
    cloud_doc(lab, CLOUD)
    scope.sign(lab, keys[0])
    cloud_admin.write_text('[internal]\ncloud_subjects = ["github:another.org_2"]\n')
    assert scope.verify(lab, keys[1])["cloud_subjects"] == [CLOUD]


def test_a_cloud_subject_with_no_trustworthy_administrators_file_is_refused(lab, keys, cloud_admin):
    cloud_admin.parent.chmod(0o777)
    try:
        cloud_doc(lab, CLOUD)
        with pytest.raises(scope.ScopeError, match="needs the administrator's \\[internal\\] cloud_subjects list, which cannot be read"):
            scope.sign(lab, keys[0])
    finally:
        cloud_admin.parent.chmod(0o755)
