"""scripts/check_repo.py holds the quality gates CI runs to the settings pyproject.toml names (06-build-review).

Ruff with no rules named runs its defaults, which on this tree gave hundreds
of findings nobody had chosen, so CI could only ignore it. The rules ruff
checks are named in `[tool.ruff.lint] select`, and the check fails when that
list is missing or empty.

mypy holds the security modules to strict typing. Each module in
`SECURITY_MODULES` that git tracks must be in `[tool.mypy] files`, with
`strict = true` and `follow_imports = "silent"`, so a module joins the gate
the day it lands and the gate cannot be loosened quietly.
"""

import importlib.util
import sys
import tomllib
from pathlib import Path

import pytest

import gitrepo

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


RUFF = "[tool.ruff.lint]\nselect = [\"E4\", \"F\"]\n"
MYPY = "[tool.mypy]\nfiles = [\"src/knight/records.py\"]\nstrict = true\nfollow_imports = \"silent\"\n"


def tree(root: Path, tables: str, modules: tuple[str, ...] = ("src/knight/records.py",)) -> Path:
    """A git tree with a pyproject.toml holding `tables`, and each module in `modules` staged."""
    gitrepo.init(root)
    (root / "pyproject.toml").write_text(f"[project]\nname = \"x\"\n{tables}")
    for name in modules:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("x = 1\n")
    gitrepo.stage(root, "pyproject.toml", *modules)
    return root


# Each test below failed before its fix: pyproject.toml named no ruff rules, and no check read it.


@pytest.mark.parametrize("table", ["", "[tool.ruff]\ntarget-version = \"py311\"\n", "[tool.ruff.lint]\nselect = []\n"])
def test_the_ruff_rules_are_named_in_pyproject(monkeypatch, tmp_path, table):
    assert gates(monkeypatch, REPO) == []
    errors = gates(monkeypatch, tree(tmp_path, table + MYPY))
    assert len(errors) == 1 and "[tool.ruff.lint] select" in errors[0]


# Each test below failed before its fix: pyproject.toml had no [tool.mypy] table, and no check read one.


def test_every_security_module_that_exists_is_in_the_mypy_gate(monkeypatch):
    mod = load()
    doc = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    files = doc["tool"]["mypy"]["files"]
    assert "src/knight/records.py" in files and "src/knight/addresses.py" in files
    for path in mod.SECURITY_MODULES:
        if (REPO / path).exists():
            assert path in files, path
    assert gates(monkeypatch, REPO) == []


def test_a_security_module_left_out_of_the_mypy_gate_is_an_error(monkeypatch, tmp_path):
    root = tree(tmp_path, RUFF + MYPY, ("src/knight/records.py", "src/knight/evidence.py"))
    assert gates(monkeypatch, root) == [
        "pyproject.toml: [tool.mypy] files leaves out src/knight/evidence.py, a security module; "
        "add it so mypy holds it to strict typing (docs/research/06-build-review.md)"
    ]
    # A module only on disk is not part of the repository yet, so it waits until it is tracked.
    (root / "src" / "knight" / "keystore.py").write_text("x = 1\n")
    assert len(gates(monkeypatch, root)) == 1
    # A security module that is a folder counts once a tracked file sits in it.
    (root / "src" / "knight" / "parsers").mkdir()
    (root / "src" / "knight" / "parsers" / "nmap.py").write_text("x = 1\n")
    gitrepo.stage(root, "src/knight/parsers/nmap.py")
    assert [e for e in gates(monkeypatch, root) if "src/knight/parsers," in e]


@pytest.mark.parametrize("mypy, wanted", [
    ("", "[tool.mypy] is missing"),
    (MYPY.replace("strict = true", "strict = false"), "[tool.mypy] strict must be true"),
    (MYPY.replace("strict = true\n", ""), "[tool.mypy] strict must be true"),
    (MYPY.replace("\"silent\"", "\"normal\""), "[tool.mypy] follow_imports must be \"silent\""),
    (MYPY.replace("files = [\"src/knight/records.py\"]", "files = \"src/knight/records.py\""), "[tool.mypy] files must list"),
], ids=["no-table", "strict-false", "strict-unset", "follow-imports-normal", "files-not-a-list"])
def test_the_mypy_gate_stays_strict(monkeypatch, tmp_path, mypy, wanted):
    errors = gates(monkeypatch, tree(tmp_path, RUFF + mypy))
    assert len(errors) == 1 and wanted in errors[0], errors
