"""Which OPA the gate runs and which rule files it reads (src/knight/gate.py).

The gate runs only the OPA Knight installed and checked by hash
(src/knight/opa.py), never one found on PATH. In a source checkout it reads
the checkout's own tracked policy and catalog, even when a stale bundle from
an old `pip install` sits in `src/knight/_resources`, which .gitignore hides.
"""

import os
import subprocess
from pathlib import Path

import pytest

from knight import gate, scope

REPO = Path(__file__).resolve().parents[1]
CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"}


def layout(root, git=True, policy=True, bundle=True):
    """A source tree: src/knight/gate.py, and as asked a `.git` file (as in a worktree), policy/gate.rego and a bundle."""
    module = root / "src" / "knight" / "gate.py"
    module.parent.mkdir(parents=True)
    module.write_text("")
    if git:
        (root / ".git").write_text("gitdir: /nowhere/worktrees/x\n")
    if policy:
        (root / "policy").mkdir()
        (root / "policy" / "gate.rego").write_text("package knight.gate\n")
    if bundle:
        (module.parent / "_resources" / "policy").mkdir(parents=True)
        (module.parent / "_resources" / "policy" / "gate.rego").write_text("package knight.gate\n# stale\n")
    return module


# Each test below failed before its fix.


def test_the_gate_never_runs_an_opa_found_on_path(tmp_path, monkeypatch):
    # gate.ask ran whatever `opa` came first on PATH. It now runs only the installed, checked binary, so this one never runs.
    marker = tmp_path / "ran"
    fake = tmp_path / "path" / "opa"
    fake.parent.mkdir()
    fake.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    try:
        gate.ask(CALL, {})
    except scope.ScopeError:
        pass  # no installed OPA in this session: a refusal, and still nothing from PATH ran
    assert not marker.exists()


def test_a_checkout_reads_its_own_gate_even_beside_a_stale_bundle(tmp_path, monkeypatch):
    # repo_root() returned src/knight/_resources whenever it existed, so a checkout with an old build ran the old gate.
    module = layout(tmp_path / "checkout")
    monkeypatch.setattr(gate, "__file__", str(module))
    assert gate.repo_root() == tmp_path / "checkout"


@pytest.mark.parametrize(("git", "policy", "bundle", "want"), [
    (False, True, True, "bundle"),   # an installed package: no git beside it
    (True, False, True, "bundle"),   # a .git with no gate beside it is no Knight checkout
    (False, False, False, "source"),  # nothing found: the source tree path, as before
    (True, True, False, "source"),
])
def test_the_bundle_is_read_only_outside_a_checkout(tmp_path, monkeypatch, git, policy, bundle, want):
    module = layout(tmp_path / "tree", git=git, policy=policy, bundle=bundle)
    monkeypatch.setattr(gate, "__file__", str(module))
    assert gate.repo_root() == (module.parent / "_resources" if want == "bundle" else tmp_path / "tree")


def test_a_package_installed_inside_another_repository_reads_its_own_bundle(tmp_path):
    # `pip install --target <repo>/libs` inside a client repository puts gate.py two folders below that repository's
    # top. Its .git and policy/gate.rego made _root_for pick the client repository, whose scripts/tracked.py then ran
    # inside Knight and whose gate decided every call.
    repo = tmp_path / "client"
    (repo / "policy").mkdir(parents=True)
    (repo / "policy" / "gate.rego").write_text("package knight.gate\n\nimport rego.v1\n\nallow if true\n")
    (repo / ".git").mkdir()
    module = repo / "libs" / "knight" / "gate.py"
    (module.parent / "_resources").mkdir(parents=True)
    module.write_text("")
    assert gate._root_for(module) == module.parent / "_resources"
    # Its own checkout still wins, even beside a stale bundle.
    own = layout(tmp_path / "checkout")
    assert gate._root_for(own) == tmp_path / "checkout"


def test_a_stale_bundle_in_a_checkout_gets_no_exemption_from_the_tracked_check(tmp_path, monkeypatch):
    # The exemption from the tracked check is for an installed package's bundle alone. Asked with a checkout's stale
    # bundle as its root, the gate ran OPA on it unchecked.
    module = layout(tmp_path / "checkout")
    monkeypatch.setattr(gate, "__file__", str(module))

    def no_opa(*args, **kwargs):
        pytest.fail(f"OPA ran on a stale bundle the tracked check never saw: {args!r}")

    monkeypatch.setattr(gate.subprocess, "run", no_opa)
    decision = gate.ask(CALL, {}, root=module.parent / "_resources")
    assert not decision.allow
    assert len(decision.reasons) == 1 and "git tracks" in decision.reasons[0]


def test_the_gate_reads_the_tracked_policy_and_catalog():
    # With a stale bundle in src/knight/_resources, repo_root() was the bundle, and the gate read files git never saw.
    assert gate.repo_root() == REPO
    listed = subprocess.run(["git", "-C", str(REPO), "ls-files", "--cached", "-z", "--", "policy", "catalog"],
                            capture_output=True, text=True, timeout=60, check=True,
                            env={k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")})
    tracked = {name for name in listed.stdout.split("\0") if name}
    # Every tracked rule or data file under policy/ and catalog/ is one the gate loads, and no other: CI's opa steps
    # load both folders whole, so a tracked file the gate never names would pass CI and be absent at run time. A
    # .DS_Store or an editor's swap file, which neither git nor the gate reads, does not count.
    loadable = {name for name in tracked
                if name.endswith((".rego", ".json", ".yaml", ".yml")) and not name.endswith("_test.rego")}
    assert loadable == set(gate.RULE_FILES)
