"""A rule set names its modules, each module's SHA-256 and its import closure, and web-1 is frozen against a table.

`hashing.module_hashes` reads each module a set declares through its module spec's origin, inside this checkout's
knight package only, with CRLF read as LF. `hashing.closure` walks the imports of those modules with the abstract syntax
tree (AST), at module level and inside functions, so a rule that reaches a knight module the set does not declare
fails here. No test edits a source file: an edited module is a copy under tmp_path that the reader is pointed at.
"""

import dataclasses
from pathlib import Path

import pytest

from knight import rules
from knight.rules import hashing

SRC = Path(__file__).resolve().parents[1] / "src" / "knight"
WEB_1 = ("knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses")


def point_at(monkeypatch, name: str, path: Path) -> None:
    """Make the module reader read `path` for module `name`, and the real file for every other module."""
    real = hashing.origin
    monkeypatch.setattr(hashing, "origin", lambda module: path if module == name else real(module))


def copy_of(tmp_path: Path, rel: str, text: str | None = None, newline: str = "\n") -> Path:
    source = (SRC / rel).read_text(encoding="utf-8")
    path = tmp_path / Path(rel).name
    path.write_bytes((source if text is None else text).replace("\n", newline).encode("utf-8"))
    return path


def test_the_import_closure_of_web_1_equals_its_declared_modules():
    web_1 = rules.get("web-1")
    assert web_1.modules == WEB_1
    # From the set's own module the walk reaches every module it declares, and no other.
    assert hashing.closure(web_1.modules[:1]) == set(WEB_1)
    assert hashing.closure(web_1.modules) == set(WEB_1)
    # knight.addresses reads the standard library alone, so the walk stops there.
    assert hashing.imports("knight.addresses") == set()
    assert hashing.imports("knight.rules.web_1") == {"knight.naming", "knight.rules.common"}


def test_an_import_inside_a_function_joins_the_closure(tmp_path, monkeypatch):
    text = (SRC / "naming.py").read_text(encoding="utf-8") + "\n\ndef _late():\n    from knight import graph\n\n    return graph\n"
    point_at(monkeypatch, "knight.naming", copy_of(tmp_path, "naming.py", text))
    assert "knight.graph" in hashing.imports("knight.naming")
    assert "knight.graph" in hashing.closure(WEB_1[:1])


@pytest.mark.parametrize("line", ["import importlib\nimportlib.import_module('knight.graph')\n", "__import__('knight.graph')\n"])
def test_an_import_named_only_at_run_time_is_refused(tmp_path, monkeypatch, line):
    text = (SRC / "naming.py").read_text(encoding="utf-8") + "\n" + line
    point_at(monkeypatch, "knight.naming", copy_of(tmp_path, "naming.py", text))
    with pytest.raises(hashing.ModuleSourceError, match=r"^rule module knight\.naming imports a module named only at run time"):
        hashing.closure(WEB_1)


def test_web_1_modules_match_the_frozen_table(tmp_path, monkeypatch):
    web_1 = rules.get("web-1")
    assert set(web_1.frozen) == set(WEB_1)
    # First, so a module edited in this checkout fails with the line that names it.
    assert hashing.frozen_problems(web_1) == []
    assert hashing.module_hashes(web_1) == web_1.frozen
    text = (SRC / "rules" / "web_1.py").read_text(encoding="utf-8").replace("MAX_CRAWLS = 16", "MAX_CRAWLS = 17")
    point_at(monkeypatch, "knight.rules.web_1", copy_of(tmp_path, "rules/web_1.py", text))
    (problem,) = hashing.frozen_problems(web_1)
    assert problem.startswith("knight.rules.web_1 is frozen at " + web_1.frozen["knight.rules.web_1"][:12] + " and this checkout holds ")
    assert problem.endswith("; web-1 is frozen, so a change belongs in a new rule set")


def test_a_comment_only_edit_to_a_module_changes_its_hash(tmp_path, monkeypatch):
    before = hashing.module_hash("knight.rules.web_1")
    text = (SRC / "rules" / "web_1.py").read_text(encoding="utf-8") + "# a comment and nothing else\n"
    point_at(monkeypatch, "knight.rules.web_1", copy_of(tmp_path, "rules/web_1.py", text))
    assert hashing.module_hash("knight.rules.web_1") != before


def test_crlf_and_lf_give_the_same_hash(tmp_path, monkeypatch):
    before = hashing.module_hash("knight.rules.common")
    crlf = copy_of(tmp_path, "rules/common.py", newline="\r\n")
    assert b"\r\n" in crlf.read_bytes()
    point_at(monkeypatch, "knight.rules.common", crlf)
    assert hashing.module_hash("knight.rules.common") == before


def test_editing_a_copy_of_one_module_changes_only_that_modules_entry(tmp_path, monkeypatch):
    web_1 = rules.get("web-1")
    before = hashing.module_hashes(web_1)
    text = (SRC / "naming.py").read_text(encoding="utf-8").replace('WEB_DEFAULTS = {"scheme": "http", "port": 80}', 'WEB_DEFAULTS = {"scheme": "http", "port": 8080}')
    point_at(monkeypatch, "knight.naming", copy_of(tmp_path, "naming.py", text))
    after = hashing.module_hashes(web_1)
    assert list(after) == sorted(WEB_1)
    assert {name for name in WEB_1 if after[name] != before[name]} == {"knight.naming"}
    monkeypatch.undo()
    assert hashing.module_hashes(web_1) == before


def test_rules_sha256_hashes_the_sorted_name_and_hash_pairs(tmp_path, monkeypatch):
    web_1 = rules.get("web-1")
    pairs = sorted(hashing.module_hashes(web_1).items())
    assert hashing.rules_sha256(web_1) == rules.common._hash([list(p) for p in pairs])
    # The order the set declares its modules in is not part of the hash.
    assert hashing.rules_sha256(dataclasses.replace(web_1, modules=tuple(reversed(web_1.modules)))) == hashing.rules_sha256(web_1)
    point_at(monkeypatch, "knight.addresses", copy_of(tmp_path, "addresses.py", (SRC / "addresses.py").read_text(encoding="utf-8") + "\n"))
    assert hashing.rules_sha256(web_1) != rules.common._hash([list(p) for p in pairs])


@pytest.mark.parametrize(
    ("name", "why"),
    [
        ("knight.rules.no_such_module", "is not a module this checkout holds"),
        ("sys", "is not a file of this checkout's knight package"),
        ("json", "is not a file of this checkout's knight package"),
    ],
)
def test_a_module_with_no_source_fails_closed_and_names_it(name, why):
    stand_in = dataclasses.replace(rules.get("web-1"), id="stand-in-1", modules=("knight.rules.web_1", name))
    with pytest.raises(hashing.ModuleSourceError, match=rf"^rule module {name} {why}") as raised:
        hashing.module_hashes(stand_in)
    assert isinstance(raised.value, rules.RuleSetError)
    with pytest.raises(hashing.ModuleSourceError, match=rf"^rule module {name} {why}"):
        hashing.closure((name,))


def test_a_module_whose_file_cannot_be_read_fails_closed_and_names_it(tmp_path, monkeypatch):
    point_at(monkeypatch, "knight.naming", tmp_path / "gone.py")
    with pytest.raises(hashing.ModuleSourceError, match=r"^rule module knight\.naming cannot be read: "):
        hashing.module_hashes(rules.get("web-1"))


def test_a_module_that_is_not_python_fails_closed_and_names_it(tmp_path, monkeypatch):
    path = tmp_path / "naming.py"
    path.write_text("def (:\n", encoding="utf-8")
    point_at(monkeypatch, "knight.naming", path)
    with pytest.raises(hashing.ModuleSourceError, match=r"^rule module knight\.naming cannot be parsed: "):
        hashing.closure(WEB_1)
