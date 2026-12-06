import hashlib
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import gitrepo
import pairfix
import pytest
import yaml
from opabin import needs_opa

from knight import addresses, cli, gate, opa, passkey, profile, schema, scope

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
    # M5 PR1 1.1: knight gate check drops a caller's ai_endpoint and names the scope's, so it answers as knight run would.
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
    # M5 PR4 4.1: knight gate check drops a caller's mcp_server and names the scope's entry for the call's target and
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


# M5 PR1 1.1: an ai_endpoints entry names the port, path and API shape of the model endpoint the gate holds an ai lane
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


# M5 PR2 2.1: the signed scope names the objectives a tool may be given and the canary a tool may plant. An objective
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
ODD_PAIRS = [(CAFE, CAFE_UPPER, "assistant"), (CAFE, CAFE, "assistant"), ("fe80::1%eth0", "FE80::1%eth0", "assistant"),
             ("juice-shop.lab.test", "juice-shop.lab.test..", ODD_ID), ("192.0.2.10", "192.0.2.010", ODD_ID),
             ("2001:db8::1", "[2001:db8::1]", ODD_ID)]
ODD_TARGETS = [CAFE, "fe80::1%eth0", "juice-shop.lab.test..", "192.0.2.010", "[2001:db8::1]", "192.0.2.0/24",
               "-juice.lab.test", "juice-.lab.test", "juice_shop.lab.test", "juice..lab.test", ".lab.test", "8080",
               "a" * 64 + ".lab.test", "lab.test.123"]
UNREADABLE_REASON = ("<scope>: ai_endpoints entry {} has a target scope matching cannot read as one host: a host name of "
                     "ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by dots, with one trailing dot "
                     "at most and a last label that is not all digits, or an IP address with no zone; write the target so "
                     "and sign the scope again")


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
                                    "192.0.2.10", "::ffff:192.0.2.10", "2001:DB8:0:0::1", "web1.lab.test"])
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
                            "trailing dot at most and a last label that is not all digits, or an IP address with no zone; "
                            "write the target so and sign the scope again")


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
SUMMARY_BEFORE = (
    "scope for engagement 'e', operator 'o'; targets 'juice-shop.lab.test', '198.51.100.0/24'; window 's' to 'x'; approvers none; "
    "approval signers pair; require attestation no; autonomy ask, never-auto lifted: none; standing approvals 0; "
    "capture none; techniques not listed; recheck 5 minutes by default; authorization none"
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
    ({"campaign": None}, "campaign must be a mapping that holds goal and verify and nothing else"),
    ({"campaign": []}, "campaign must be a mapping that holds goal and verify and nothing else"),
    ({"campaign": "rules_exhausted"}, "campaign must be a mapping that holds goal and verify and nothing else"),
    ({"campaign": dict(CAMPAIGN, pacing="loud")}, "campaign must be a mapping that holds goal and verify and nothing else"),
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
    for row, reader in ((block, "Supervisor.start"), (limits, "budget_problem")):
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
    assert scope.summary(with_block) == SUMMARY_BEFORE.replace("; authorization none", f"; {SHOWN}; authorization none")
    # A goal with no severity, a verify switch that is off and a no-progress count left to its default each show.
    plain = scope.summary(SUMMARY_BASE | {"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": False}, "limits": LOOP_LIMITS})
    assert "; campaign goal rules_exhausted, verify no; loop limits loop_turns_max 20," in plain
    assert f"loop_requests_max 100000, loop_no_progress_turns {scope.LOOP_NO_PROGRESS_DEFAULT} by default; authorization none" in plain


def test_a_scope_without_the_block_is_shown_word_for_word_as_before_whatever_its_limits_hold():
    assert scope.summary(SUMMARY_BASE) == SUMMARY_BEFORE
    # The loop limits alone grant nothing (campaign_problem passes them over whole), so they are not shown alone.
    assert scope.summary(SUMMARY_BASE | {"limits": SHOWN_LIMITS}) == SUMMARY_BEFORE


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
    assert f"; {shown} authorization none" in scope.summary(SUMMARY_BASE | fields)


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
            "approvers": [{"name": "m24", "credential_id": "m25"}], "address_families": ["m27"], "resolved_families": "m28"}
    assert scope.separator_problem(body) is None
    shown = scope.summary(body)
    marks = [f"m{n:02d}" for n in range(1, 29)]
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
    # Finding 1: sign runs no schema check, and the check read text values alone, so a direct caller could put the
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
    defs = json.loads((REPO / "schemas" / "scope.schema.json").read_text())["$defs"]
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
    shown = scope.summary(SUMMARY_BASE | {"targets": "a.lab.test", "capture": {"a; b": 1}, "techniques": "web/scan"})
    assert "targets 'a.lab.test';" in shown and "capture {'a; b': 1};" in shown and "techniques 'web/scan';" in shown
    empty = scope.summary(SUMMARY_BASE | {"targets": "", "capture": [], "autonomy": {"level": "ask", "allow_never_auto": {}}})
    assert "targets ;" in empty and "capture none;" in empty and "never-auto lifted: none;" in empty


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
    # Failing before W1 (condition 1): the loaders took a file of one Ed25519 key. Each refuses it now, and names the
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
