"""Asking the policy gate about one call.

The gate is the OPA policy in `policy/`. This module hands it the verified
scope and the call, and returns its answer. It never decides anything itself.
"""

from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from knight.scope import ScopeError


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


def repo_root() -> Path:
    """Where the gate, catalog, profiles, guard and lab live: bundled in an installed package, or the source tree."""
    bundled = Path(__file__).resolve().parent / "_resources"
    if bundled.is_dir():
        return bundled
    return Path(__file__).resolve().parents[2]


def ask(call: dict[str, Any], verified_scope: dict[str, Any], root: Path | None = None) -> Decision:
    """Run the gate for one call. Any failure to get an answer is a refusal."""
    opa = shutil.which("opa")
    if opa is None:
        raise ScopeError("Open Policy Agent (`opa`) is not on PATH")
    root = root or repo_root()
    with tempfile.TemporaryDirectory() as tmp:
        data_file = Path(tmp) / "scope.json"
        input_file = Path(tmp) / "input.json"
        data_file.write_text(json.dumps({"scope": verified_scope}), encoding="utf-8")
        input_file.write_text(json.dumps(call), encoding="utf-8")
        proc = subprocess.run(
            [
                opa, "eval", "--format", "json",
                "-d", str(root / "policy" / "gate.rego"),
                "-d", str(root / "catalog"),
                "-d", str(data_file),
                "-i", str(input_file),
                "data.knight.gate",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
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
