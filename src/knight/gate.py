"""Asking the policy gate about one call.

The gate is the OPA policy in `policy/`. This module hands it the verified
scope and the call, and returns its answer. It never decides anything itself.
OPA itself is the binary Knight installed and checked by hash (opa.py),
never one found on PATH.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import ipaddress
import json
import subprocess
import tempfile
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from knight import opa

# The only files the gate loads, relative to its root. Loading a whole folder would let one planted rule file in the
# gate's package change every decision, so each file is named here and must be one git tracks.
RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")


@dataclass(frozen=True)
class Decision:
    allow: bool
    reasons: list[str]
    # The gate's own verdict that this call reached a flagged decoy, so its lane stops.
    stop_lane: bool = False
    # What let an allowed call through: signed, standing, autonomous, or none for free class work.
    approval_basis: str = "none"
    # The gate's own verdict that the refusal is one every call in the run shares (scope, halt, window,
    # owner's proof), so no target caused it and it does not count toward the injection pause.
    run_wide: bool = False
    # The gate's own verdict that a valid signed approval alone would let this call through: every other check passed.
    needs_signature: bool = False


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _root_for(module: Path) -> Path:
    """Where the gate, catalog, profiles, guard and lab live for the module at `module`.

    A source checkout wins when `module` is that checkout's own src/knight/gate.py and its top holds `.git` (a file in
    a worktree, so it is only checked to exist) and policy/gate.rego. A bundle an old build left in
    src/knight/_resources, which .gitignore hides, would otherwise hand the checkout a stale gate. Outside a checkout
    an installed package reads its bundle, built by setup.py, even when some other repository sits two folders above
    it, as one does after `pip install --target <repo>/libs`: that repository's gate and scripts/tracked.py are not
    Knight's.
    """
    source = module.resolve().parents[2]
    own = (source / "src" / "knight" / "gate.py").resolve() == module.resolve()
    if own and (source / ".git").exists() and (source / "policy" / "gate.rego").exists():
        return source
    bundled = module.resolve().parent / "_resources"
    if bundled.is_dir():
        return bundled
    return source


def repo_root() -> Path:
    """Where the gate, catalog, profiles, guard and lab live: the source checkout, or an installed package's bundle."""
    return _root_for(Path(__file__))


def _installed_bundle(root: Path) -> bool:
    """Whether `root` is this installed package's own bundle, the one root the tracked check cannot run on.

    Only a bundle that repo_root() itself picks counts, so a stale one inside a checkout is checked like any other.
    """
    bundled = Path(__file__).resolve().parent / "_resources"
    return root.resolve() == bundled and not bundled.is_symlink() and repo_root() == bundled


class _SourceOnlyLoader(importlib.machinery.SourceFileLoader):
    """Compiles the file from its source bytes on every load, so no `__pycache__` file is ever read or written."""

    def get_code(self, fullname: str) -> types.CodeType:
        return self.source_to_code(self.get_data(self.path), self.path)


def _untracked(root: Path) -> str | None:
    """Why the gate may not load its rule files from `root`, or None when git tracks every one of them."""
    return _tracked(root)[1]


def _tracked(root: Path) -> tuple[frozenset[str], str | None]:
    """The files git tracks in `root` and None, or no files and why the gate may not load its rule files from there.

    `src/knight` cannot import `scripts/` as a package, so this loads `<root>/scripts/tracked.py` from its file path.
    The checkout that holds the rules checks itself with its own copy, compiled from that file's source bytes: a
    planted `scripts/__pycache__` file whose header matches the source is never run, so the check reads no file
    beyond the copy's source, which sits in the same checkout as `policy/gate.rego`.
    """
    named = ", ".join(RULE_FILES)
    path = root / "scripts" / "tracked.py"
    try:
        spec = importlib.util.spec_from_file_location(
            "knight_gate_tracked", path, loader=_SourceOnlyLoader("knight_gate_tracked", str(path)))
        if spec is None or spec.loader is None:
            return frozenset(), (f"gate error: cannot load scripts/tracked.py in {root} to check {named} "
                                 "against the files git tracks")
        tracked = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tracked)
        names = set(tracked.files(root))
    except Exception as exc:  # TrackedError, a missing scripts/tracked.py or any other failure: never load untracked files
        return frozenset(), f"gate error: cannot check {named} against the files git tracks in {root}: {exc}"
    real_root = root.resolve()
    for rel in RULE_FILES:
        if rel not in names:
            return frozenset(), f"gate error: {rel} is not a file git tracks in {root}; the gate loads only tracked rule files"
        # git lists index names, and the tracked check looks only at a file's own name, so a symlinked policy/ or
        # catalog/ folder would pass it with content from outside the repository. The file must live where it is named.
        if (root / rel).resolve() != real_root / rel:
            return frozenset(), (f"gate error: {rel} in {root} is reached through a symbolic link; "
                                 "the gate loads only rule files that live where git tracks them")
    return frozenset(names), None


def colon_refusal(root: Path) -> str | None:
    """Why OPA cannot be pointed at `root`, or None when it can.

    OPA reads `-d a:b` as a data prefix `a` and a path `b`, so for a root whose path holds ":" it would load a file
    relative to its working directory in place of the one the tracked check passed. On macOS a "/" typed in a Finder
    folder name is stored as ":".
    """
    if ":" in str(root):
        return (f'gate error: the gate root {root} holds ":", which OPA reads as a data prefix, so it would load '
                "another file than the one checked; move it to a path without one")
    return None


def ask(call: dict[str, Any], verified_scope: dict[str, Any], root: Path | None = None) -> Decision:
    """Run the gate for one call. Any failure to get an answer is a refusal.

    With no checked OPA installed this raises opa.OpaError, a ScopeError. cli.main reports it as a refusal and runs
    nothing; the run loops do not catch it.
    """
    root = root or repo_root()
    refusal = colon_refusal(root)
    if refusal is not None:
        return Decision(False, [refusal])
    # An installed package's bundle, built by setup.py, has no git, so only the named-file loading guards it there.
    # Every other root, a temporary one a test passes included, must pass the tracked check or the call is refused.
    if not _installed_bundle(root):
        refusal = _untracked(root)
        if refusal is not None:
            return Decision(False, [refusal])
    with tempfile.TemporaryDirectory() as tmp:
        data_file = Path(tmp) / "scope.json"
        input_file = Path(tmp) / "input.json"
        data_file.write_text(json.dumps({"scope": verified_scope}), encoding="utf-8")
        input_file.write_text(json.dumps(call), encoding="utf-8")
        loads = [arg for rel in RULE_FILES for arg in ("-d", str(root / rel))]
        proc = subprocess.run(
            opa.argv(
                "eval", "--format", "json",
                *loads,
                "-d", str(data_file),
                "-i", str(input_file),
                "data.knight.gate",
            ),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            # A policy can read OPA's environment through opa.runtime(), so OPA gets none of Knight's.
            env={},
            # OPA runs in the private folder that holds the scope and the call, so no path it reads can resolve
            # against Knight's own working directory.
            cwd=tmp,
        )
    if proc.returncode != 0:
        return Decision(False, [f"gate error: {proc.stderr.strip() or 'no output'}"])
    try:
        value = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    except (ValueError, KeyError, IndexError):
        return Decision(False, ["gate returned no decision"])
    basis = value.get("approval_basis")
    return Decision(
        value.get("allow") is True,
        sorted(value.get("deny", [])),
        value.get("stop_lane") is True,
        basis if basis in ("signed", "standing", "autonomous") else "none",
        value.get("run_wide") is True,
        value.get("needs_signature") is True,
    )
