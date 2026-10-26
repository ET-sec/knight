"""scripts/check_repo.py holds the quality gates CI runs to the settings pyproject.toml names (06-build-review).

Ruff with no rules named runs its defaults, which on this tree gave hundreds
of findings nobody had chosen, so CI could only ignore it. The rules ruff
checks are named in `[tool.ruff.lint] select`, and the check fails when that
list is missing or empty.
"""

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


def load():
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location("check_repo_quality_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def gates(monkeypatch, root: Path) -> list[str]:
    mod = load()
    monkeypatch.setattr(mod, "ROOT", root)
    errors: list[str] = []
    mod.check_quality_gates(errors)
    return errors


# Each test below failed before its fix: pyproject.toml named no ruff rules, and no check read it.


@pytest.mark.parametrize("table", ["", "[tool.ruff]\ntarget-version = \"py311\"\n", "[tool.ruff.lint]\nselect = []\n"])
def test_the_ruff_rules_are_named_in_pyproject(monkeypatch, tmp_path, table):
    assert gates(monkeypatch, REPO) == []
    (tmp_path / "pyproject.toml").write_text(f"[project]\nname = \"x\"\n{table}")
    errors = gates(monkeypatch, tmp_path)
    assert len(errors) == 1 and "[tool.ruff.lint] select" in errors[0]
