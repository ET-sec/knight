"""The parity fixtures are rewritten only on purpose, only off CI, and in the layout they already have (tests/parity.py)."""

import ast
import importlib.util
import json
from pathlib import Path

import pytest

import parity
from test_report import MAIN_RENDERS

# The committed fixtures, read before any test points parity at a temporary folder.
COMMITTED = parity.FIXTURES


@pytest.fixture
def fixtures(tmp_path, monkeypatch):
    monkeypatch.setattr(parity, "FIXTURES", tmp_path)
    monkeypatch.delenv(parity.WRITE, raising=False)
    monkeypatch.delenv("CI", raising=False)
    return tmp_path


def test_the_writer_reproduces_every_committed_fixture_byte_for_byte(fixtures, monkeypatch):
    # Regenerating a fixture must show, in its diff, only what the change changed: same indent, key order and ending.
    monkeypatch.setenv(parity.WRITE, "1")
    committed = sorted(COMMITTED.glob("*.json"))
    assert [p.name for p in committed] == ["osint.json", "run.json"]
    for path in committed:
        text = path.read_text(encoding="utf-8")
        parity.write(path.stem, json.loads(text))
        assert (fixtures / path.name).read_text(encoding="utf-8") == text


def test_check_writes_in_place_of_comparing_only_when_asked(fixtures, monkeypatch):
    # Without the variable a missing or different fixture fails the test; with it, check writes and the next run compares.
    with pytest.raises(FileNotFoundError):
        parity.check("x", {"a": [1, 2]})
    monkeypatch.setenv(parity.WRITE, "1")
    parity.check("x", {"a": (1, 2)})
    assert (fixtures / "x.json").read_text(encoding="utf-8") == '{\n "a": [\n  1,\n  2\n ]\n}\n'
    monkeypatch.delenv(parity.WRITE)
    parity.check("x", {"a": [1, 2]})
    with pytest.raises(AssertionError):
        parity.check("x", {"a": [2, 1]})


def test_the_writer_refuses_to_run_under_ci(fixtures, monkeypatch):
    # CI checks the fixtures; a run that rewrote them first would pass whatever the code did.
    monkeypatch.setenv(parity.WRITE, "1")
    monkeypatch.setenv("CI", "true")
    with pytest.raises(AssertionError, match="refused while CI is set"):
        parity.check("x", {"a": 1})
    assert not (fixtures / "x.json").exists()


def test_the_writer_never_runs_without_the_variable(fixtures):
    # A test that called write by mistake would otherwise rewrite a fixture on every run and always pass.
    with pytest.raises(AssertionError, match="runs only with KNIGHT_PARITY_WRITE=1"):
        parity.write("x", {"a": 1})
    assert not (fixtures / "x.json").exists()


# --- scripts/regolden.py names every golden the chain moves --------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
# The files of the writers' folders that no writer writes: the four knight.report/1 renders the `golden` helper only
# compares, and the inputs the golden tests read.
READ_ONLY = {f"tests/fixtures/report/{name}" for name in (*MAIN_RENDERS, "hostile-alert.json", "notes-lab.yaml", "notes-lab-bare.yaml", "notes-m5-lab.yaml", "notes-m3b-lab.yaml", "notes-m6-lab.yaml", "notes-m7-lab.yaml",
                                                         "reason-sites.json", "verification-95cd4598.yaml")}
# Main 99da4d804's knight.report/8 render of the demo chain on the relay's chain hashes, which no writer writes.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-8-{tier}.md" for tier in ("full", "sanitized")}
# The knight.report/9 render of it on the same hashes, which no writer writes either.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-9-{tier}.md" for tier in ("full", "sanitized")}
# The knight.report/10 render of it from before version 11's renderer, on the same hashes, which no writer writes either.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-10-{tier}.md" for tier in ("full", "sanitized")}
# The knight.report/11 render of it from before version 12's renderer, which no writer writes either.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-11-{tier}.md" for tier in ("full", "sanitized")}
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-12-{tier}.md" for tier in ("full", "sanitized")}
# The knight.report/13 render of it from before version 14's renderer, which no writer writes either.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-13-{tier}.md" for tier in ("full", "sanitized")}
# The knight.report/15 render of it from before version 16's renderer, which no writer writes either.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-15-{tier}.md" for tier in ("full", "sanitized")}
# The knight.report/16 render of it from before version 17's renderer, which no writer writes either.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-16-{tier}.md" for tier in ("full", "sanitized")}
# The knight.report/17 render of it from before version 18's renderer, which no writer writes either.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-17-{tier}.md" for tier in ("full", "sanitized")}
# The knight.report/18 render of it from before version 19's renderer, which no writer writes either.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-18-{tier}.md" for tier in ("full", "sanitized")}
# The knight.report/19 render of it from before version 20's renderer, which no writer writes either.
READ_ONLY |= {f"tests/fixtures/demo/golden-demo-19-{tier}.md" for tier in ("full", "sanitized")}
# The demo's notes as the pairs of versions 8, 9 and 10 above were made with them.
READ_ONLY |= {"tests/fixtures/demo/notes-before-11.yaml"}
# Tests that call a writer with the write switch's helper pointed at a temporary folder, so they write no committed file.
TEMPORARY_ONLY = {
    "tests/test_report.py::test_the_knight_report_1_fixtures_are_never_rewritten",
    "tests/test_report.py::test_the_golden_m5_lab_pair_is_not_written_while_ci_is_set",
}


def _takes_the_switch(tree: ast.Module) -> bool:
    """Whether a test module imports tests/parity.py, or the `golden` helper of tests/test_report.py."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(alias.name == "parity" for alias in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and (node.module == "parity" or (node.module == "test_report" and any(a.name == "golden" for a in node.names))):
            return True
    return False


def _writes(fn: ast.FunctionDef, helpers: set[str]) -> bool:
    """Whether `fn` calls a writer: `golden` with a name other than a knight.report/1 render, parity.check or parity.write,
    an M5 replay's save, or a helper of its module that does."""
    for call in (node for node in ast.walk(fn) if isinstance(node, ast.Call)):
        func = call.func
        if isinstance(func, ast.Name) and func.id == "golden":
            first = call.args[0] if call.args else None
            if not (isinstance(first, ast.Constant) and first.value in MAIN_RENDERS):
                return True
        if isinstance(func, ast.Name) and func.id in helpers:
            return True
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and (func.value.id, func.attr) in {("parity", "check"), ("parity", "write"), ("replay", "save")}:
            return True
    return False


def test_the_regolden_script_names_every_file_a_parity_write_can_move():
    spec = importlib.util.spec_from_file_location("regolden", ROOT / "scripts" / "regolden.py")
    assert spec and spec.loader
    regolden = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(regolden)
    # Every file of a folder the writers write into is a golden the script names, or one of READ_ONLY: a new golden there
    # fails here until the script names it.
    for folder in ("report", "runner", "demo"):
        held = {f"tests/fixtures/{folder}/{path.name}" for path in (ROOT / "tests" / "fixtures" / folder).iterdir()}
        assert held - READ_ONLY == {path for path in regolden.WRITTEN if path.startswith(f"tests/fixtures/{folder}/")}, folder
    assert READ_ONLY <= {f"tests/fixtures/{folder}/{path.name}" for folder in ("report", "demo") for path in (ROOT / "tests" / "fixtures" / folder).iterdir()}
    # Every test that calls a writer, in a module that takes the switch, is one the script runs under it: a new writer
    # of a golden fails here too. tests/test_parity.py's own tests point the writer at a temporary folder.
    found = set()
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if path.name == "test_parity.py" or not _takes_the_switch(tree):
            continue
        defs = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
        helpers = {fn.name for fn in defs if not fn.name.startswith("test_") and _writes(fn, set())}
        found |= {f"tests/{path.name}::{fn.name}" for fn in defs if fn.name.startswith("test_") and _writes(fn, helpers)}
    runs = {node for node in (*regolden.WRITTEN.values(), *regolden.ALSO_WRITE) if "::" in node}
    assert found - TEMPORARY_ONLY == runs
    assert TEMPORARY_ONLY <= found
