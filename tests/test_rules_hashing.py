"""A rule set names its modules, each module's SHA-256 and its import closure, and web-1 is frozen against a table.

`hashing.module_hashes` reads each module a set declares through its module spec's origin, inside this checkout's
knight package only, with CRLF read as LF. `hashing.closure` walks the imports of those modules with the abstract syntax
tree (AST), at module level and inside functions, so a rule that reaches a knight module the set does not declare
fails here. No test edits a source file: an edited module is a copy under tmp_path that the reader is pointed at.
"""

import dataclasses
import functools
import importlib
import re
import sys
from pathlib import Path

import pytest

from knight import rules
from knight.rules import hashing, web_1

SRC = Path(__file__).resolve().parents[1] / "src" / "knight"
WEB_1 = ("knight.rules.web_1_set", "knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses")


def point_at(monkeypatch, name: str, path: Path) -> None:
    """Make the module reader read `path` for module `name`, and the real file for every other module."""
    real = hashing.origin
    monkeypatch.setattr(hashing, "origin", lambda module: path if module == name else real(module))


def own_entry(monkeypatch, rule_set: rules.RuleSet) -> rules.RuleSet:
    """Write the set's entry, every field but its frozen table, as SET in its own module, the first it declares, where
    register reads it; the entry goes when the test ends."""
    entry = {f.name: getattr(rule_set, f.name) for f in dataclasses.fields(rule_set)
             if f.name != "frozen" and not (f.name in ("account", "unasked") and getattr(rule_set, f.name) is None)}
    monkeypatch.setattr(sys.modules[rule_set.modules[0]], "SET", entry, raising=False)
    return rule_set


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
    # The planted import names a leaf outside web-1 whose own closure is static: knight.failure reads the standard
    # library alone, so the walk adds it and stops there.
    assert "knight.failure" not in WEB_1 and hashing.closure(("knight.failure",)) == {"knight.failure"}
    text = (SRC / "naming.py").read_text(encoding="utf-8") + "\n\ndef _late():\n    from knight import failure\n\n    return failure\n"
    point_at(monkeypatch, "knight.naming", copy_of(tmp_path, "naming.py", text))
    assert "knight.failure" in hashing.imports("knight.naming")
    assert hashing.closure(WEB_1[:1]) == {*WEB_1, "knight.failure"}


RUN_TIME = r"^rule module knight\.naming imports a module named only at run time"


def outside(module: str) -> str:
    return rf"^rule module knight\.naming imports {re.escape(module)} \(line \d+\), which is neither a knight module nor a standard library module a rule may import"


@pytest.mark.parametrize(
    ("line", "refusal"),
    [
        ("import importlib\nimportlib.import_module('knight.graph')\n", RUN_TIME),
        ("__import__('knight.graph')\n", RUN_TIME),
        ("from importlib import import_module as load\nload('knight.graph')\n", RUN_TIME),
        ("import pkgutil\npkgutil.resolve_name('knight.graph')\n", outside("pkgutil")),
        ("import sys\nsys.modules['knight.graph']\n", RUN_TIME),
        ("import importlib\ngetattr(importlib, 'import_module')('knight.graph')\n", outside("importlib")),
    ],
)
def test_an_import_named_only_at_run_time_is_refused(tmp_path, monkeypatch, line, refusal):
    text = (SRC / "naming.py").read_text(encoding="utf-8") + "\n" + line
    point_at(monkeypatch, "knight.naming", copy_of(tmp_path, "naming.py", text))
    with pytest.raises(hashing.ModuleSourceError, match=refusal):
        hashing.closure(WEB_1)


@pytest.mark.parametrize("name", ["__import__", "import_module", "exec", "eval", "compile", "globals", "vars", "__builtins__"])
def test_a_name_that_can_import_at_run_time_is_refused_even_uncalled(tmp_path, monkeypatch, name):
    text = (SRC / "naming.py").read_text(encoding="utf-8") + f"\n_kept = {name}\n"
    point_at(monkeypatch, "knight.naming", copy_of(tmp_path, "naming.py", text))
    with pytest.raises(hashing.ModuleSourceError, match=rf"{RUN_TIME} or names {re.escape(name)}, which can \(line \d+\)"):
        hashing.imports("knight.naming")


def test_a_rule_module_imports_only_knight_and_the_standard_library_modules_web_1_reads(tmp_path, monkeypatch):
    # Every rule module web-1 and a capped set declare stays inside the list, so the list is no wider than needed.
    for name in (*WEB_1, "knight.rules.caps"):
        hashing.imports(name)
    for line, module in (("import os\n", "os"), ("from os import path\n", "os.path"), ("import collections\n", "collections")):
        text = (SRC / "naming.py").read_text(encoding="utf-8") + "\n" + line
        point_at(monkeypatch, "knight.naming", copy_of(tmp_path, "naming.py", text))
        with pytest.raises(hashing.ModuleSourceError, match=outside(module)):
            hashing.imports("knight.naming")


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
    with monkeypatch.context() as m:
        point_at(m, "knight.naming", copy_of(tmp_path, "naming.py", text))
        after = hashing.module_hashes(web_1)
        assert list(after) == sorted(WEB_1)
        assert {name for name in WEB_1 if after[name] != before[name]} == {"knight.naming"}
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


ENTRY = "knight.rules.web_1_set"


def undeclared_jobs(target, done, nodes, failed):
    """A job rule from this test file, which no rule set declares."""
    return [], []


def code_of(rule_set: rules.RuleSet) -> dict[str, object]:
    return {field: getattr(rule_set, field) for field in ("jobs", "score", "advisor_filter", "weights", "cap_key", "rank", "account", "unasked") if getattr(rule_set, field) is not None}


def test_every_registered_set_runs_only_code_it_hashes():
    for rule_set in rules.RULE_SETS.values():
        # The job rule, the score, the weights schema and any cap key come from modules the set declares, and the
        # declared modules import no knight module beyond themselves.
        assert {field: fn.__module__ for field, fn in code_of(rule_set).items() if fn.__module__ not in rule_set.modules} == {}, rule_set.id
        assert hashing.closure(rule_set.modules) == set(rule_set.modules), rule_set.id
        assert rule_set.failure_cap is None or "knight.rules.caps" in rule_set.modules, rule_set.id
    # web-1's entry, every field but its frozen table, is the first module it declares, so the entry is hashed too.
    # The one field added after it was frozen, rank, it leaves out, and register holds web-1 to that field's default.
    web = rules.get("web-1")
    assert web.modules[0] == ENTRY and web.weights.__module__ == ENTRY
    entry = importlib.import_module(ENTRY).SET
    # The fields added after it was frozen it leaves out, and register holds web-1 to each one's default.
    assert {field: getattr(web, field) for field in entry} == entry and set(entry) == {f.name for f in dataclasses.fields(web)} - {"frozen", "rank", "account", "unasked"}
    assert web.rank is web.account is web.unasked is None


@pytest.mark.parametrize("field", ["jobs", "score", "advisor_filter", "weights"])
def test_register_refuses_code_from_a_module_the_set_does_not_declare(monkeypatch, field):
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    with pytest.raises(rules.RuleSetError, match=rf"^rule set 'stand-in-1' runs {__name__}\.undeclared_jobs as its {field}, from a module it does not declare, so no plan could hash it$"):
        rules.register(dataclasses.replace(rules.get("web-1"), id="stand-in-1", **{field: undeclared_jobs}))
    assert "stand-in-1" not in rules.RULE_SETS


def undeclared_key(job):
    """A cap key from this test file, which no rule set declares."""
    return (job["lane"], job["tool"])


def test_register_refuses_a_cap_key_from_a_module_the_set_does_not_declare(monkeypatch):
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    web = rules.get("web-1")
    capped = dataclasses.replace(web, id="stand-in-1", modules=(*web.modules, "knight.rules.caps"), failure_cap=2, cap_key=undeclared_key)
    with pytest.raises(rules.RuleSetError, match=rf"^rule set 'stand-in-1' runs {__name__}\.undeclared_key as its cap_key, from a module it does not declare, so no plan could hash it$"):
        rules.register(capped)
    assert "stand-in-1" not in rules.RULE_SETS


def closing_over(rule):
    """A job rule made at run time: its code is in this file, the rule it calls is not."""

    def jobs(target, done, nodes, failed):
        return rule(target, done, nodes, failed)

    return jobs


def spoofed_jobs(target, done, nodes, failed):
    """A job rule from this test file that names a module web-1 declares as its own."""
    return [], []


def renamed_jobs(target, done, nodes, failed):
    """A job rule from this test file that names web-1's own job rule as itself."""
    return [], []


spoofed_jobs.__module__ = "knight.rules.web_1"
renamed_jobs.__module__, renamed_jobs.__qualname__ = "knight.rules.web_1", "_rule_jobs"
spoofed_partial = functools.partial(web_1._rule_jobs)
spoofed_partial.__module__ = "knight.rules.web_1"  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (closing_over(web_1._web_jobs), f"{__name__}.closing_over.<locals>.jobs"),
        (lambda target, done, nodes, failed: ([], []), f"{__name__}.<lambda>"),
        (spoofed_jobs, "knight.rules.web_1.spoofed_jobs"),
        (renamed_jobs, "knight.rules.web_1._rule_jobs"),
        (spoofed_partial, "knight.rules.web_1.partial"),
    ],
)
def test_register_refuses_a_closure_or_a_renamed_function_as_code(monkeypatch, code, name):
    # Only a name its module holds, bound to this very object, is code the module's hash covers: a closure or a lambda
    # carries state no hash reads, and a function can claim any module and name.
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    web = rules.get("web-1")
    stand_in = dataclasses.replace(web, id="stand-in-1", modules=(*web.modules, __name__), jobs=code)
    with pytest.raises(rules.RuleSetError, match=rf"^rule set 'stand-in-1' runs {re.escape(name)} as its jobs, which is not the object its module holds under that name, so no plan could hash it$"):
        rules.register(stand_in)
    assert "stand-in-1" not in rules.RULE_SETS


@pytest.mark.parametrize(
    "change",
    [
        {"id": "stand-in-1"},
        {"id": "stand-in-1", "jobs": web_1._web_jobs},
        {"id": "stand-in-1", "modules": (*WEB_1[1:], WEB_1[0])},
    ],
    ids=["another-id", "another-job-rule", "no-entry"],
)
def test_register_refuses_a_set_that_differs_from_its_own_modules_entry(monkeypatch, change):
    # web-1's fields under another id, or with another of web-1's job rules, would plan with web-1's rules_sha256.
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    stand_in = dataclasses.replace(rules.get("web-1"), **change)
    own = stand_in.modules[0]
    with pytest.raises(rules.RuleSetError, match=rf"^rule set 'stand-in-1' differs from the entry SET in its own module {re.escape(own)}, so the plan's rules_sha256 would not cover it$"):
        rules.register(stand_in)
    assert "stand-in-1" not in rules.RULE_SETS
    # The same set with its entry in its own module registers.
    web = rules.get("web-1")
    rules.register(own_entry(monkeypatch, dataclasses.replace(web, id="stand-in-1", modules=(__name__, *web.modules))))
    assert "stand-in-1" in rules.RULE_SETS


def test_register_refuses_a_set_that_declares_caps_and_sets_no_cap(monkeypatch):
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    web = rules.get("web-1")
    with pytest.raises(rules.RuleSetError, match=r"^rule set 'stand-in-1' declares knight\.rules\.caps and sets no failure cap; a set that caps names its cap and key in its entry$"):
        rules.register(dataclasses.replace(web, id="stand-in-1", modules=(*web.modules, "knight.rules.caps")))
    assert "stand-in-1" not in rules.RULE_SETS


def test_an_edit_to_web_1s_registry_entry_moves_rules_sha256(tmp_path, monkeypatch):
    web = rules.get("web-1")
    assert ENTRY in web.modules
    before = hashing.rules_sha256(web)
    text = (SRC / "rules" / "web_1_set.py").read_text(encoding="utf-8")
    assert text.count('"failure_cap": None') == 1
    point_at(monkeypatch, ENTRY, copy_of(tmp_path, "rules/web_1_set.py", text.replace('"failure_cap": None', '"failure_cap": 2')))
    assert hashing.rules_sha256(web) != before


def test_an_edit_to_web_1s_weights_schema_moves_rules_sha256(tmp_path, monkeypatch):
    web = rules.get("web-1")
    home = web.weights.__module__
    assert home in web.modules
    before = hashing.rules_sha256(web)
    rel = home.removeprefix("knight.").replace(".", "/") + ".py"
    text = (SRC / rel).read_text(encoding="utf-8")
    bound = '_whole(planner["unreached_hops"], "unreached_hops", 100)'
    assert text.count(bound) == 1
    point_at(monkeypatch, home, copy_of(tmp_path, rel, text.replace(bound, bound.replace("100", "1000"))))
    assert hashing.rules_sha256(web) != before


def test_a_capped_set_declares_caps_and_an_edit_to_caps_moves_rules_sha256(tmp_path, monkeypatch):
    web = rules.get("web-1")
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    bare = dataclasses.replace(web, id="stand-in-1", failure_cap=2, cap_key=lambda job: (job["lane"], job["tool"]))
    with pytest.raises(rules.RuleSetError, match=r"^rule set 'stand-in-1' caps failures and does not declare knight\.rules\.caps, the code that applies the cap$"):
        rules.register(bare)
    assert "stand-in-1" not in rules.RULE_SETS
    # A capped set made of knight modules alone, so every module hashes; it is never registered.
    capped = dataclasses.replace(bare, modules=(*web.modules, "knight.rules.caps"))
    assert "knight.rules.caps" in hashing.module_hashes(capped) and "knight.rules.caps" in hashing.closure(capped.modules)
    before = hashing.rules_sha256(capped)
    text = (SRC / "rules" / "caps.py").read_text(encoding="utf-8")
    assert text.count('COUNTED = ("tool_exit", "parser", "secrets_capped")') == 1
    point_at(monkeypatch, "knight.rules.caps", copy_of(tmp_path, "rules/caps.py", text.replace('COUNTED = ("tool_exit", "parser", "secrets_capped")', 'COUNTED = ("tool_exit",)')))
    assert hashing.rules_sha256(capped) != before
