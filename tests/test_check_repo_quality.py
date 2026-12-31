"""scripts/check_repo.py holds the quality gates CI runs to the settings pyproject.toml names (06-build-review).

Ruff with no rules named runs its defaults, which on this tree gave hundreds
of findings nobody had chosen, so CI could only ignore it. The rules ruff
checks are named in `[tool.ruff.lint] select`, and the check fails when that
list is missing or empty, or leaves out a rule family CI checks.

mypy holds the security modules to strict typing. Each module in
`SECURITY_MODULES` that git tracks must be in `[tool.mypy] files`, with
`strict = true` and `follow_imports = "silent"`, so a module joins the gate
the day it lands and the gate cannot be loosened quietly. A key that takes files
or checks out of either gate, such as ruff's `ignore` or mypy's `ignore_errors`,
is an error too.

The check of stale slice references reads config/facts.yaml merged_slices and refuses a
comment in src/ or a current doc that speaks of a listed slice as still to come.
scripts/acronyms.py, which only a person runs before a pull request, refuses an
acronym a branch adds that nothing spells out.
"""

import argparse
import ast
import gc
import importlib.util
import math
import os
import random
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import pytest
import yaml

import childenv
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


RUFF = "[tool.ruff.lint]\nselect = [\"E4\", \"E7\", \"E9\", \"F\", \"B\", \"PLW1510\"]\n"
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


@pytest.mark.parametrize("select, missing", [
    ('["E4"]', "E7, E9, F, B, PLW1510"),
    ('["E4", "E7", "E9", "F", "B"]', "PLW1510"),
    ('["E", "F", "B904"]', "B, PLW1510"),
], ids=["only-e4", "no-plw1510", "one-b-rule"])
def test_a_ruff_select_that_drops_a_named_rule_family_is_an_error(monkeypatch, tmp_path, select, missing):
    # Failed before its fix: any non-empty list passed, so the rule set could be cut down without an error.
    errors = gates(monkeypatch, tree(tmp_path, f"[tool.ruff.lint]\nselect = {select}\n" + MYPY))
    assert errors == [f"pyproject.toml: [tool.ruff.lint] select leaves out {missing}; CI checks at least "
                      "E4, E7, E9, F, B and PLW1510 (docs/research/06-build-review.md)"]


@pytest.mark.parametrize("select", ['["E", "F", "B", "PLW"]', '["ALL"]', '["E4", "E7", "E9", "F", "B", "PLW1510", "UP"]'],
                         ids=["broader-prefixes", "all", "more-rules"])
def test_a_ruff_select_that_covers_every_named_family_passes(monkeypatch, tmp_path, select):
    # Pins behavior: a selector covers every rule code it is a prefix of, as ruff reads it.
    assert gates(monkeypatch, tree(tmp_path, f"[tool.ruff.lint]\nselect = {select}\n" + MYPY)) == []


# Each test below failed before its fix: pyproject.toml had no [tool.mypy] table, and no check read one.


def test_every_security_module_that_exists_is_in_the_mypy_gate(monkeypatch):
    mod = load()
    doc = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    files = doc["tool"]["mypy"]["files"]
    assert "src/knight/records.py" in files and "src/knight/addresses.py" in files
    # src/knight/parsers is the one name on the list with nothing behind it yet: the folder parsers.py would become.
    assert [path for path in mod.SECURITY_MODULES if not (REPO / path).exists()] == ["src/knight/parsers"]
    for path in mod.SECURITY_MODULES:
        if path != "src/knight/parsers":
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
    assert gates(monkeypatch, root) == [
        "pyproject.toml: [tool.mypy] files leaves out src/knight/evidence.py, a security module; "
        "add it so mypy holds it to strict typing (docs/research/06-build-review.md)",
        "pyproject.toml: [tool.mypy] files leaves out src/knight/parsers, a security module; "
        "add it so mypy holds it to strict typing (docs/research/06-build-review.md)",
    ]


@pytest.mark.parametrize("files, left_out", [
    ('["src/knight/records.py", "src/knight/parsers/"]', []),
    ('["./src/knight/records.py", "./src/knight/parsers"]', []),
    ('["src/knight/records.py/", "src/knight/parsers//"]', []),
    ('["/src/knight/records.py", "src/knight/parsers"]', ["src/knight/records.py"]),
    ('["src/knight/records.py", "src/knight/parsers/nmap.py"]', ["src/knight/parsers"]),
    ('["src/knight"]', []),
    ('["./src/"]', []),
    ('["."]', []),
    ('["src/kni"]', ["src/knight/records.py", "src/knight/parsers"]),
], ids=["folder-trailing-slash", "leading-dot-slash", "trailing-slashes", "absolute-path", "one-file-of-the-folder",
        "parent-folder", "grandparent-folder", "repository-root", "name-prefix-is-no-folder"])
def test_a_mypy_files_entry_is_read_as_the_path_mypy_reads(monkeypatch, tmp_path, files, left_out):
    # Failed before its fix: a module written with a leading ./ was reported as left out, though mypy checks it.
    # The parent-folder cases failed before the fix: a folder holding the module, such as src/knight, which mypy
    # checks every module under, was reported as leaving it out.
    mypy = MYPY.replace('files = ["src/knight/records.py"]', f"files = {files}")
    root = tree(tmp_path, RUFF + mypy, ("src/knight/records.py", "src/knight/parsers/nmap.py"))
    assert gates(monkeypatch, root) == [
        f"pyproject.toml: [tool.mypy] files leaves out {path}, a security module; "
        "add it so mypy holds it to strict typing (docs/research/06-build-review.md)" for path in left_out
    ]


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


# Each test below failed before its fix: only select, strict, follow_imports and files were read, so a
# key that switches a check off for the security modules passed.

OVERRIDE = '\n[[tool.mypy.overrides]]\nmodule = {module}\n{setting}\n'


@pytest.mark.parametrize("extra, key", [
    ('exclude = ["records"]', "exclude"),
    ("ignore_errors = true", "ignore_errors"),
    ('disable_error_code = ["no-any-return"]', "disable_error_code"),
    ("disallow_untyped_defs = false", "disallow_untyped_defs"),
    ("warn_return_any = false", "warn_return_any"),
    ("implicit_reexport = true", "implicit_reexport"),
    ("strict_optional = false", "strict_optional"),
    (OVERRIDE.format(module='"knight.records"', setting="ignore_errors = true"), "overrides"),
    (OVERRIDE.format(module='["yaml", "knight.*"]', setting='follow_imports = "skip"'), "overrides"),
    (OVERRIDE.format(module='"knight.parsers.nmap"', setting="disallow_untyped_defs = false"), "overrides"),
], ids=["exclude", "ignore-errors", "disable-error-code", "untyped-defs-allowed", "return-any-allowed",
        "implicit-reexport", "strict-optional-off", "override-ignores-records", "override-skips-knight",
        "override-in-parsers"])
def test_a_mypy_key_that_switches_checks_off_is_an_error(monkeypatch, tmp_path, extra, key):
    root = tree(tmp_path, RUFF + MYPY + extra + "\n", ("src/knight/records.py", "src/knight/parsers/nmap.py"))
    errors = [e for e in gates(monkeypatch, root) if "leaves out" not in e]
    assert len(errors) == 1 and f"[tool.mypy] {key}" in errors[0], errors


@pytest.mark.parametrize("extra", [
    "disallow_untyped_defs = true",
    "warn_unreachable = true",
    OVERRIDE.format(module='"yaml.*"', setting="ignore_missing_imports = true"),
    OVERRIDE.format(module='"knightly"', setting="ignore_errors = true"),
], ids=["strict-flag-kept", "stricter", "override-for-a-library", "override-for-another-name"])
def test_a_mypy_key_that_keeps_or_tightens_the_checks_passes(monkeypatch, tmp_path, extra):
    # Pins behavior: only a key that loosens the checks on the security modules is an error.
    assert gates(monkeypatch, tree(tmp_path, RUFF + MYPY + extra + "\n")) == []


@pytest.mark.parametrize("extra, key", [
    ('[tool.ruff.lint]\nignore = ["B", "F"]', "[tool.ruff.lint] ignore"),
    ('[tool.ruff]\nextend-ignore = ["B"]', "[tool.ruff] extend-ignore"),
    ('[tool.ruff]\nexclude = ["build"]', "[tool.ruff] exclude"),
    ('[tool.ruff]\nextend-exclude = ["src"]', "[tool.ruff] extend-exclude"),
    ('[tool.ruff]\ninclude = ["tests/*.py"]', "[tool.ruff] include"),
    ('[tool.ruff.lint]\nexclude = ["scripts"]', "[tool.ruff.lint] exclude"),
    ('[tool.ruff.lint.per-file-ignores]\n"src/**" = ["B"]', "[tool.ruff.lint] per-file-ignores"),
    ('[tool.ruff.lint.per-file-ignores]\n"**/*.py" = ["F"]', "[tool.ruff.lint] per-file-ignores"),
    ('[tool.ruff.lint.extend-per-file-ignores]\n"scripts/pins.py" = ["E4"]', "[tool.ruff.lint] extend-per-file-ignores"),
    ('[tool.ruff.per-file-ignores]\n"scripts/*" = ["B"]', "[tool.ruff] per-file-ignores"),
], ids=["lint-ignore", "extend-ignore", "exclude", "extend-exclude-src", "include", "lint-exclude", "per-file-src",
        "per-file-everything", "extend-per-file-scripts", "top-level-per-file"])
def test_a_ruff_key_that_switches_checks_off_is_an_error(monkeypatch, tmp_path, extra, key):
    root = tree(tmp_path, f"{extra}\n" + RUFF.replace("[tool.ruff.lint]\n", "[tool.ruff.lint]\n" if "[tool.ruff.lint]\n" not in extra else "") + MYPY)
    errors = gates(monkeypatch, root)
    assert len(errors) == 1 and key in errors[0], errors


def test_the_named_test_ignores_and_the_planted_case_exclude_pass(monkeypatch, tmp_path):
    # Pins behavior: per-file ignores for tests, and the exclude of Semgrep's planted cases, are allowed.
    ruff = ('[tool.ruff]\nextend-exclude = ["scripts/semgrep/knight.py"]\n' + RUFF +
            '[tool.ruff.lint.per-file-ignores]\n"tests/**" = ["F811"]\n"tests/live/zap_hostile_target.py" = ["E402", "E702"]\n')
    assert gates(monkeypatch, tree(tmp_path, ruff + MYPY)) == []


# check_stale_slices: a comment or doc that speaks of a merged slice as still to come is refused. Each test below
# failed before its fix: no check read config/facts.yaml merged_slices, and "Until slice 1.7" stood in src/knight/commit.py
# long after slice 1.7 merged.

MERGED = 'merged_slices: ["1.7", "3.3", "3.7a pull request 2", "3A"]\nfacts: {}\n'


def stale(monkeypatch, root: Path) -> list[str]:
    mod = load()
    monkeypatch.setattr(mod, "ROOT", root)
    errors: list[str] = []
    mod.check_stale_slices(errors)
    return errors


def planted(root: Path, files: dict[str, str], registry: str = MERGED) -> Path:
    gitrepo.init(root)
    (root / "config").mkdir(exist_ok=True)
    (root / "config/facts.yaml").write_text(registry)
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, "config/facts.yaml", *files)
    return root


def yaml_keys(tmp_path, files: dict[str, str], untracked: dict[str, str] | None = None) -> list[str]:
    """What check_yaml_keys says of a repository that tracks `files` and holds `untracked` beside them."""
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, *files)
    for name, text in (untracked or {}).items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    mod = load()
    errors: list[str] = []
    mod.check_yaml_keys(errors, mod.facts.Tree(tmp_path))
    return errors


# PyYAML keeps the last of two equal keys and says nothing, so a person could read one value in a shipped table and Knight
# use the other. The readers of the files a person signs refuse it themselves; this check holds the rest.
KEEPS_THE_LAST = "a YAML library keeps the last and says nothing, so write it once"


def test_every_yaml_file_the_repository_tracks_writes_each_key_once():
    errors: list[str] = []
    load().check_yaml_keys(errors)
    assert errors == []


def test_a_key_written_twice_in_any_tracked_yaml_file_is_an_error_with_both_lines(tmp_path):
    errors = yaml_keys(tmp_path, {
        "catalog/verification.yaml": "rows:\n  - id: a\n    status: held\n    id: b\n",
        "config/deep.yml": "a:\n  b: {c: 1, c: 2}\na: 1\n",
        "lab/compose.yaml": "services:\n  one: {image: x}\n  two: {image: x}\n",
        "docs/note.md": "a: 1\na: 2\n",
    }, untracked={"config/mine.yaml": "a: 1\na: 2\n"})
    assert errors == [
        f"catalog/verification.yaml:4: the key 'id' stands on line 2 of the same mapping; {KEEPS_THE_LAST}",
        f"config/deep.yml:2: the key 'c' stands on line 2 of the same mapping; {KEEPS_THE_LAST}",
        f"config/deep.yml:3: the key 'a' stands on line 1 of the same mapping; {KEEPS_THE_LAST}",
    ]


@pytest.mark.parametrize("text, line, first", [
    ('a: 1\n"a": 2\n', 2, 1), ("yes: 1\non: 2\n", 2, 1), ("a: 1\n---\nb: 1\nb: 2\n", 4, 3),
    ("=: 1\n'=': 2\n", 2, 1),
], ids=["once-quoted", "one-value-two-spellings", "second-document", "bare-equals"])
def test_two_keys_are_one_when_the_library_reads_them_as_one(tmp_path, text, line, first):
    (error,) = yaml_keys(tmp_path, {"config/a.yaml": text})
    assert error.startswith(f"config/a.yaml:{line}: the key ") and f"stands on line {first} of the same mapping" in error


def test_two_merge_keys_in_one_mapping_are_an_error_that_says_to_write_one(tmp_path):
    assert yaml_keys(tmp_path, {"config/a.yaml": "x: &k {a: 1}\ny:\n  <<: *k\n  <<: *k\n"}) == [
        "config/a.yaml:4: a merge key (<<) stands on line 3 of the same mapping; YAML allows one, so write one with a list: <<: [*a, *b]"]


def test_a_merged_key_written_again_and_a_node_that_holds_itself_are_no_doubled_key(tmp_path):
    assert yaml_keys(tmp_path, {"config/a.yaml": "x: &k {a: 1}\ny: {<<: *k, a: 2}\n", "config/b.yaml": "&s [*s]\n",
                                "config/c.yaml": "=: 1\n", "config/d.yaml": "x: &k {a: 1}\ny: {<<: *k, '<<': 2}\n",
                                "config/e.yaml": "!!seq a: 1\n",
                                "config/empty.yaml": "# nothing\n"}) == []


def test_a_tracked_yaml_file_that_cannot_be_read_is_an_error(tmp_path):
    (error,) = yaml_keys(tmp_path, {"config/a.yaml": "a: [1\n"})
    assert error.startswith("config/a.yaml: cannot be read as YAML: ")


def test_a_run_of_the_checker_asks_for_the_yaml_keys():
    import inspect

    assert "    check_yaml_keys(errors)\n" in inspect.getsource(load().run)


def test_the_real_tree_names_no_merged_slice_as_still_to_come(monkeypatch):
    assert stale(monkeypatch, REPO) == []


def test_a_forward_reference_to_a_merged_slice_is_refused(monkeypatch, tmp_path):
    root = planted(tmp_path, {
        "src/knight/x.py": "x = 1\n# Until slice 1.7 a call wrote three entries.\n",
        "docs/x.md": "# X\n\nThe guard lands in a later step of slice 3.3.\n",
        "src/knight/y.py": "# The resolver waits for slice\n# 3.7a pull request 2, which binds it.\n",
        "README.md": "Slice 3A adds the gate.\n",
        "docs/z.md": "Reserved for slice 3.3, PR 1.\n",
    })
    errors = stale(monkeypatch, root)
    assert [e.split(": ")[0] for e in errors] == ["README.md:1", "docs/x.md:3", "docs/z.md:1", "src/knight/x.py:2",
                                                  "src/knight/y.py:1"]
    assert "slice 1.7" in errors[3] and "facts.yaml merged_slices" in errors[3]
    assert "slice 3.7a pull request 2" in errors[4]


@pytest.mark.parametrize("text", [
    "Until slice 4.1 the gate is off.\n",
    "Slice 3.7a pull request 3 adds the resolver.\n",
    "Before slice 1.7 a call wrote three entries.\n",
    "Slice 1.7 added one entry per call.\n",
    "Until slice 1.75 lands, nothing.\n",
    "Until slice 3B the gate is off.\n",
], ids=["unmerged-slice", "unmerged-pull-request", "past-tense", "past-adds", "longer-id", "other-letter"])
def test_a_reference_to_work_still_to_come_or_done_passes(monkeypatch, tmp_path, text):
    assert stale(monkeypatch, planted(tmp_path, {"docs/x.md": text})) == []


# A bare reference to a slice with a merged pull request, the closer cell of docs/engineering/known-gaps.md and the
# verbs "lands", "merges", "deferred to", "left for", plural slices and the N.M/K item form were all passed.
PARTLY = 'merged_slices: ["1.7", "3.3", "3.7a pull request 2", "3A", "3.4 pull request 1", "2.3 pull request 1"]\n'


@pytest.mark.parametrize("text, label", [
    ("The resolver waits for slice 3.7a.\n", "slice 3.7a"),
    ("| Gap | Why | Slice 1.7: the commit point |\n", "slice 1.7"),
    ("| Gap | Why | Slice 3.7a, pull request 2: the resolver |\n", "slice 3.7a pull request 2"),
    ("| Gap | Why | Slice 4.1: the subject; slice 1.7: the commit point |\n", "slice 1.7"),
    ("Once slice 1.7 lands, a call writes one entry.\n", "slice 1.7"),
    ("After slice 1.7 merges the guard binds.\n", "slice 1.7"),
    ("The rest is deferred to slice 1.7.\n", "slice 1.7"),
    ("The guard lands in slice 1.7.\n", "slice 1.7"),
    ("Until slices 4.1 and 1.7 the gate is off.\n", "slice 1.7"),
    ("The old fields are left for 3.4/7.\n", "slice 3.4"),
    ("Until 1.7/2 the gate is off.\n", "slice 1.7"),
    ("The resolver waits for slice 3.7a pull request (PR) 2.\n", "slice 3.7a pull request 2"),
    ("Until slice 3.7a pull requests 3 and 2 the resolver is off.\n", "slice 3.7a pull request 2"),
    ("Until slices 3.4 pull request 2 and 1.7 the fields stay.\n", "slice 1.7"),
    ("Until slice 3.7a PRs 3 and 2 the resolver is off.\n", "slice 3.7a pull request 2"),
], ids=["bare-partly-merged", "closer-cell", "closer-cell-pull-request", "closer-after-semicolon", "once-lands",
        "after-merges", "deferred-to", "lands-in", "plural", "item-form", "item-form-merged", "spelled-pr",
        "plural-pull-requests", "pull-request-then-slice", "plural-prs"])
def test_every_forward_shape_of_a_merged_slice_or_pull_request_is_refused(monkeypatch, tmp_path, text, label):
    errors = stale(monkeypatch, planted(tmp_path, {"docs/x.md": text}, PARTLY))
    assert len(errors) == 1 and errors[0].startswith(f"docs/x.md:1: speaks of {label} as still to come"), errors
    if label in ("slice 3.7a", "slice 3.4"):
        assert "lists pull requests of it as merged; name the pull request" in errors[0]
    else:
        assert "lists it as merged" in errors[0]


@pytest.mark.parametrize("text", [
    "| Gap | Why | Slice 3.7a, pull request 3: the ipv6 row |\n",
    "| Gap | Why | Slice 2.3, item 2.3/4: the commit service |\n",
    "Until slices 4.1 and 4.2 the gate is off.\n",
    "The 3.4/7 row names the fields.\n",
    "Until slice 3.4 pull request 2 the fields stay.\n",
    "The fields wait for slice 3.4 pull request (PR) 2 to land.\n",
    "Until slice 3.4 pull requests 2 and 3 the fields stay.\n",
    "Until slice 3.4 pull requests (PRs) 2 and 3 the fields stay.\n",
], ids=["closer-unmerged", "closer-item", "plural-unmerged", "item-no-verb", "named-unmerged", "spelled-pr-unmerged",
        "plural-pull-requests-unmerged", "spelled-prs-unmerged"])
def test_a_forward_reference_to_an_unmerged_pull_request_passes(monkeypatch, tmp_path, text):
    assert stale(monkeypatch, planted(tmp_path, {"docs/x.md": text}, PARTLY)) == []


def test_merged_slices_lists_only_the_merged_pull_requests_of_a_slice_still_open():
    # Slices 2.1 and 2.2 each have a second pull request still to come.
    merged = yaml.safe_load((REPO / "config/facts.yaml").read_text())["merged_slices"]
    assert {"2.1 pull request 1", "2.2 pull request 1"} <= set(merged) and not {"2.1", "2.2"} & set(merged)


def test_dated_history_and_untracked_files_are_not_read(monkeypatch, tmp_path):
    text = "Until slice 1.7 a call wrote three entries.\n"
    root = planted(tmp_path, {"docs/research/r.md": text, "docs/decisions/0001-x.md": text, "docs/lessons.md": text,
                              "tests/test_x.py": f"# {text}", "scripts/x.py": f"# {text}"})
    (root / "docs" / "draft.md").write_text(text)
    assert stale(monkeypatch, root) == []


# The rule read Markdown only at the top level and under docs/, so "Until slice 1.7" in
# sandbox/wrapper/README.md passed; and an empty merged_slices passed validation, which silenced every reference.
NESTED = ["sandbox/wrapper/README.md", "containers/crawler/README.md", "containers/zap/README.md", "lab/lure/README.md", "evals/advisor/README.md",
          "templates/x.md", "tests/README.md"]


@pytest.mark.parametrize("name", NESTED)
def test_a_forward_reference_in_a_nested_markdown_file_is_refused(monkeypatch, tmp_path, name):
    errors = stale(monkeypatch, planted(tmp_path, {name: "# X\n\nUntil slice 1.7 the wrapper ran alone.\n"}))
    assert len(errors) == 1 and errors[0].startswith(f"{name}:3: speaks of slice 1.7 as still to come"), errors


def test_markdown_under_tests_fixtures_is_not_read(monkeypatch, tmp_path):
    text = "Until slice 1.7 a call wrote three entries.\n"
    assert stale(monkeypatch, planted(tmp_path, {"tests/fixtures/x.md": text, "tests/fixtures/a/README.md": text})) == []


def test_check_repo_runs_the_stale_slice_check(tmp_path, capsys):
    mod = load()
    # Every other check stands down, so the one error printed is this check's.
    for name in [n for n in vars(mod) if n.startswith("check_") and n != "check_stale_slices"]:
        setattr(mod, name, lambda *args, **kwargs: None)
    mod.ROOT = planted(tmp_path, {"docs/x.md": "Until slice 1.7 a call wrote three entries.\n"})
    assert mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert out.splitlines()[0].startswith("error: docs/x.md:1: speaks of slice 1.7") and "1 errors, 0 warnings" in out


@pytest.mark.parametrize("registry", ["facts: {}\n", 'merged_slices: "1.7"\nfacts: {}\n',
                                      'merged_slices: ["1.7 PR 2"]\nfacts: {}\n', "merged_slices: [1.7]\nfacts: {}\n",
                                      "merged_slices: []\nfacts: {}\n"],
                         ids=["missing", "not-a-list", "bad-entry", "a-number", "empty"])
def test_a_merged_slice_list_that_cannot_be_read_is_an_error(monkeypatch, tmp_path, registry):
    errors = stale(monkeypatch, planted(tmp_path, {"docs/x.md": "Until slice 1.7.\n"}, registry))
    assert len(errors) == 1 and errors[0].startswith("config/facts.yaml: merged_slices"), errors


# A milestone and its pull requests are entries too, so the list can name "M3b pull
# request 1a". Failed before its fix: SLICE_ID read only N.M and `NX` ids, so the whole list was refused as unreadable.
@pytest.mark.parametrize("entry", ["M3b pull request 1a", "M3b", "M12 pull request 2"])
def test_a_milestone_slice_entry_reads_as_a_slice(monkeypatch, tmp_path, entry):
    registry = f'merged_slices: ["1.7", "{entry}"]\nfacts: {{}}\n'
    errors = stale(monkeypatch, planted(tmp_path, {"docs/x.md": "Until slice 1.7 the gate is off.\n"}, registry))
    assert len(errors) == 1 and errors[0].startswith("docs/x.md:1: speaks of slice 1.7 as still to come"), errors


# Passes before and after: only the one milestone shape is added, so every other spelling is still refused.
@pytest.mark.parametrize("entry", ["m3b pull request 1a", "M pull request 1", "M3B pull request 1", "M3b PR 1a",
                                   "Mx3 pull request 1"])
def test_a_milestone_entry_in_any_other_shape_is_still_refused(monkeypatch, tmp_path, entry):
    registry = f'merged_slices: ["1.7", "{entry}"]\nfacts: {{}}\n'
    errors = stale(monkeypatch, planted(tmp_path, {"docs/x.md": "Until slice 1.7.\n"}, registry))
    assert len(errors) == 1 and errors[0].startswith("config/facts.yaml: merged_slices"), errors


# scripts/acronyms.py: an acronym a branch adds is spelled out on first use. Each test below failed before its fix:
# scripts/acronyms.py did not exist, and nothing read the acronyms a change added (AGENTS.md, writing rules).


def acronyms():
    spec = importlib.util.spec_from_file_location("acronyms_under_test", REPO / "scripts" / "acronyms.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def scan(name: str, text: str, added: set[int], known: set[str] | None = None) -> tuple[list[str], list[str]]:
    mod = acronyms()
    return mod.scan(name, text, added, set(mod.ALLOWED) if known is None else known)


def test_an_added_acronym_nobody_spells_out_fails():
    errors, warnings = scan("docs/x.md", "# X\n\nThe gate asks each RDAP server.\n", {3})
    assert len(errors) == 1 and errors[0].startswith("docs/x.md:3: RDAP is not spelled out"), errors
    assert warnings == []
    # Spelled out only after its line, it still fails there.
    errors, _ = scan("docs/x.md", "The RDAP server.\n\nRegistration Data Access Protocol (RDAP).\n", {1})
    assert [e.split(" is ")[0] for e in errors] == ["docs/x.md:1: RDAP"]


@pytest.mark.parametrize("text", [
    "Registration Data Access Protocol (RDAP) servers.\n\nThe gate asks each RDAP server.\n",
    "RDAP (Registration Data Access Protocol) servers.\n\nThe gate asks each RDAP server.\n",
    "Acronyms used here: open source intelligence (OSINT), Registration Data Access Protocol (RDAP).\n\nRDAP servers.\n",
    "Each Registration Data Access Protocol server (RDAP).\n\nThe gate asks two RDAPs.\n",
    "A text message (Short Message Service, SMS) code.\n\nAn SMS code.\n",
    "A cross-site scripting (XSS) bug.\n\nAn XSS bug.\n",
    "Hypertext Transfer Protocol (HTTP) Archive (HAR) files.\n\nHAR files.\n",
], ids=["words-first", "acronym-first", "acronyms-line", "plural", "words-inside", "as-many-words", "after-another"])
def test_an_acronym_spelled_out_on_or_before_its_line_passes(text):
    assert scan("docs/x.md", text, {1, 2, 3}) == ([], [])


def test_an_allowed_or_glossary_acronym_passes():
    assert scan("docs/x.md", "The CI job asks OPA over HTTP for JSON, and two PRs pass.\n", {1}) == ([], [])
    mod = acronyms()
    glossary = ("Acronyms in this table: virtual machine (VM), security operations center (SOC).\n\n"
                "| Term | Meaning |\n|---|---|\n| MCP | Model Context Protocol |\n| SPIFFE / SPIRE | Identities |\n")
    assert mod.glossary_terms(glossary) == {"VM", "SOC", "MCP", "SPIFFE", "SPIRE"}
    # A pipe in a prose line makes no table row, and words in parentheses that spell nothing out explain nothing.
    assert mod.glossary_terms(glossary + "\nRead a | OSINT | b, or (see RDAP).\n") == {"VM", "SOC", "MCP", "SPIFFE",
                                                                                   "SPIRE"}
    text = "The SOC reads MCP and SPIRE.\n"
    assert len(scan("docs/x.md", text, {1})[0]) == 3
    assert scan("docs/x.md", text, {1}, set(mod.ALLOWED) | mod.glossary_terms(glossary)) == ([], [])


def test_words_in_parentheses_that_spell_nothing_out_explain_nothing():
    errors, _ = scan("docs/x.md", "The gate asks a server (see RDAP).\n\nThe RDAP server.\n", {3})
    assert [e.split(" is ")[0] for e in errors] == ["docs/x.md:3: RDAP"]


def test_prose_after_a_comment_or_beside_one_is_read():
    text = "<!--\nOSINT\n-->\nThe RDAP server.\n<!-- note --> An ADR here.\n~~~ TLD notes\nOSINT\n~~~\n"
    errors, _ = scan("docs/x.md", text, set(range(1, 9)))
    assert [e.split(" is ")[0] for e in errors] == ["docs/x.md:4: RDAP", "docs/x.md:5: ADR"]


def test_a_python_name_and_a_string_are_code_and_a_docstring_is_read_whole():
    python = ("import numpy as NP\nx = os.SEP\n\n\ndef RDAP(x, TLD=1):\n    pass\n\n\nclass ADR:\n    pass\n\n\n"
              "# NP, SEP, RDAP, TLD and ADR are names here.\n")
    assert scan("src/x.py", python, set(range(1, 14))) == ([], [])
    assert scan("src/x.py", 'x = "The OSINT lane."\n', {1}) == ([], [])
    errors, _ = scan("src/x.py", '"""Lanes.\n\nThe OSINT lane.\n"""\n', {1, 2, 3, 4})
    assert [e.split(" is ")[0] for e in errors] == ["src/x.py:3: OSINT"]
    # A file Python cannot parse has no prose this tool can tell apart from code.
    assert scan("src/x.py", "def (:\n# The OSINT lane.\n", {1, 2}) == ([], [])


def test_code_and_lines_the_branch_did_not_add_are_not_read():
    markdown = ("The RDAP server.\n"
                "```\nOSINT here\n```\n"
                "`OSINT` and [a link](docs/OSINT.md), README.md, GA-305, SHA256 and <!-- OSINT --> and `x.py` OSINT\n"
                "<!--\nOSINT\n-->\n")
    assert scan("docs/x.md", markdown, set(range(2, 10))) == ([], [])
    python = ('"""Lanes."""\nimport os\nRDAP = 1\n\n\n# The RDAP constant, os.SEP and `OSINT` stay.\nx = "OSINT"\n')
    assert scan("src/x.py", python, set(range(1, 8))) == ([], [])
    assert [e.split(" is ")[0] for e in scan("src/x.py", '"""The OSINT lane."""\n# An RDAP reply.\n', {1, 2})[0]] == [
        "src/x.py:1: OSINT", "src/x.py:2: RDAP"]


@pytest.mark.parametrize("text, warned", [
    ("This is not a bug, it is a feature.\n", True),
    ("Not a lock. A lease that ends.\n", True),
    ("Whether or not a passkey is listed, the command reads the file.\n", False),
    ("The gate is not open.\n", False),
], ids=["not-x-comma-y", "not-x-period-y", "or-not", "plain-not"])
def test_a_not_x_y_shape_in_a_doc_warns_and_never_fails(text, warned):
    errors, warnings = scan("docs/x.md", text, {1})
    assert errors == [] and len(warnings) == int(warned), warnings
    assert scan("src/x.py", f"# {text}", {1}) == ([], [])


# Parentheses explain an acronym only when they hold or follow words that start with its letter.
@pytest.mark.parametrize("text, lines", [
    ("Lone (MNOP) mark.\n\nThe MNOP lane.\n", [1, 3]),
    ("The WXYZ (see below) lane.\n\nThe WXYZ lane.\n", [1, 3]),
    ("The RDAP (see below) server.\n", [1]),
], ids=["no-words-before", "no-words-inside", "rdap-see-below"])
def test_parentheses_that_do_not_spell_the_acronym_explain_nothing(text, lines):
    errors, _ = scan("docs/x.md", text, {1, 2, 3})
    assert [int(e.split(":")[1]) for e in errors] == lines, errors


def test_dockerfile_keywords_and_errno_names_pass_and_every_allowed_word_is_a_token():
    # ADD and ELOOP failed on real commits, and IPv4 and IPv6 could never be read as tokens.
    assert scan("src/x.py", "# ADD, ENV, CMD, WORKDIR and ENTRYPOINT lines; ELOOP, ENOENT and EACCES.\n", {1}) == (
        [], [])
    mod = acronyms()
    assert sorted(word for word in mod.ALLOWED if list(mod.tokens(word)) != [(0, word)]) == []


def test_a_closing_fence_with_text_after_it_still_closes_the_block():
    # The fence line is skipped whole, the text after it included.
    assert scan("docs/x.md", "~~~\ncode\n~~~ OSINT notes end\nThe ADR.\n", {1, 2, 3, 4})[0] == [
        "docs/x.md:4: ADR is not spelled out at or before this line, in docs/glossary.md or in scripts/acronyms.py "
        "ALLOWED; write the words first with the acronym after them in parentheses, as Open Policy Agent (OPA)"]


# str.splitlines() also splits on U+2028, U+0085 and a form feed, where git counts only "\n", so
# an added line was read at the wrong number.
@pytest.mark.parametrize("sep", ["\u2028", "\x85", "\x0c", "\x1c"], ids=["line-separator", "next-line", "form-feed",
                                                                          "file-separator"])
def test_a_line_that_holds_a_unicode_line_break_keeps_the_numbers_git_gives(sep):
    text = f"Base.\nA line with {sep} in it.\nThe XQZ thing.\n"
    assert [e.split(" is ")[0] for e in scan("docs/a.md", text, {3})[0]] == ["docs/a.md:3: XQZ"]
    code = f'"""Doc."""\nX = "a{sep}b"\n\n\ndef f():\n    """The XQZ value."""\n'
    assert [e.split(" is ")[0] for e in scan("src/a.py", code, {6})[0]] == ["src/a.py:6: XQZ"]
    # A table row that starts after the break is no row of the glossary, since git reads one line.
    assert "XQZ" not in acronyms().glossary_terms(f"Text x{sep}| XQZ | the thing |\n")


# A name with a space, a quoted name and an added line that reads as a file header each sent the
# diff reader to a file that does not exist.
def test_the_diff_reader_takes_names_from_headers_only_and_unquotes_them():
    mod = acronyms()
    diff = ("diff --git a/docs/a b.md b/docs/a b.md\n--- a/docs/a b.md\t\n+++ b/docs/a b.md\t\n@@ -1 +1,2 @@\n-old\n"
            "+++ b/nowhere.md\n+-- a/x\n\\ No newline at end of file\n@@ -5,0 +7 @@\n+more\n"
            "diff --git \"a/docs/t\\tb.md\" \"b/docs/t\\tb.md\"\n--- /dev/null\n+++ \"b/docs/t\\tb\\303\\251.md\"\n@@ -0,0 +1 @@\n+x\n"
            "diff --git a/docs/gone.md b/docs/gone.md\n--- a/docs/gone.md\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n")
    assert mod.added_lines(diff) == {"docs/a b.md": {1, 2, 7}, "docs/t\tb\u00e9.md": {1}}
    # A line break git does not count splits no added line, so its tail is no hunk header.
    assert mod.added_lines("+++ b/docs/u.md\n@@ -0,0 +1 @@\n+x\u2028@@ -0,0 +9 @@\n") == {"docs/u.md": {1}}


def test_a_file_git_cannot_show_exits_2(monkeypatch, capsys):
    mod = acronyms()
    diff = "--- a/docs/x.md\n+++ b/docs/x.md\n@@ -0,0 +1 @@\n+The RDAP server.\n"

    def fake(*args):
        if args[0] == "show":
            raise subprocess.CalledProcessError(128, ["git", *args])
        return {"merge-base": "abc\n", "ls-tree": ""}.get(args[0], diff)
    monkeypatch.setattr(mod, "_git", fake)
    assert mod.main(["--since", "base"]) == 2
    assert "acronyms: git could not give" in capsys.readouterr().err


def _commit(root: Path, message: str) -> None:
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.test", "-c",
                    "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-qm", message],
                   env=env, check=True, capture_output=True, timeout=60)


def _since(root: Path, ref: str, **config: str) -> subprocess.CompletedProcess[str]:
    env = ({k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
           | childenv.child_env(os.environ["KNIGHT_HOME"]))
    # Each keyword is a git setting for this run only, as a user's git config would set it.
    for i, (key, value) in enumerate(config.items()):
        env |= {"GIT_CONFIG_COUNT": str(i + 1), f"GIT_CONFIG_KEY_{i}": key.replace("_", "."), f"GIT_CONFIG_VALUE_{i}": value}
    return subprocess.run([sys.executable, str(REPO / "scripts" / "acronyms.py"), "--since", ref], cwd=root, env=env,
                          capture_output=True, text=True, timeout=60, check=False)


def test_the_since_mode_reads_only_what_the_branch_adds(tmp_path):
    # A renamed file gives only its added line, and a pure rename, a deleted file and a binary file give none
    # (dropping -M or R from --diff-filter went unseen).
    unexplained = "".join(f"The RDAP server {n} answers.\n" for n in range(6))
    root = planted(tmp_path, {"docs/old.md": "The RDAP server.\n", "docs/glossary.md": "| MCP | Model Context |\n",
                              "docs/edited.md": unexplained, "docs/pure.md": unexplained, "docs/gone.md": unexplained})
    _commit(root, "base")
    subprocess.run(["git", "-C", str(root), "branch", "base"], check=True, timeout=60)
    (root / "docs" / "new.md").write_text("The OSINT lane asks MCP.\n")
    (root / "docs" / "old.md").write_text("The RDAP server.\nIt answers JSON.\n")
    for name, to in (("edited", "moved"), ("pure", "renamed")):
        subprocess.run(["git", "-C", str(root), "mv", f"docs/{name}.md", f"docs/{to}.md"], check=True, timeout=60)
    (root / "docs" / "moved.md").write_text(unexplained + "The TLD list.\n")
    subprocess.run(["git", "-C", str(root), "rm", "-q", "docs/gone.md"], check=True, timeout=60)
    (root / "docs" / "binary.md").write_bytes(b"\x00\xff The ADR.\n")
    gitrepo.stage(root, "docs/new.md", "docs/old.md", "docs/moved.md", "docs/binary.md")
    _commit(root, "branch")
    # A git config that turns rename detection off changes nothing: the tool asks for it.
    res = _since(root, "base", diff_renames="false")
    assert res.returncode == 1, res.stdout + res.stderr
    assert [line.split(" is ")[0] for line in res.stdout.splitlines() if line.startswith("error:")] == [
        "error: docs/moved.md:7: TLD", "error: docs/new.md:1: OSINT"]
    (root / "docs" / "moved.md").write_text(unexplained + "The top-level domain (TLD) list.\n")
    gitrepo.stage(root, "docs/moved.md")
    (root / "docs" / "new.md").write_text("Open source intelligence (OSINT) lanes ask MCP.\nIt is not a bug, it is a rule.\n")
    gitrepo.stage(root, "docs/new.md")
    _commit(root, "spelled out")
    res = _since(root, "base")
    assert (res.returncode, res.stdout.splitlines()) == (0, [
        'warning: docs/new.md:2: reads as a "not X, Y" contrast; say what the thing is in a plain sentence',
        "acronyms: 0 errors, 1 warnings"]), res.stdout
    res = _since(root, "no-such-ref")
    assert res.returncode == 2 and "git could not give the diff against no-such-ref" in res.stderr
    env = ({k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
           | childenv.child_env(os.environ["KNIGHT_HOME"]))
    res = subprocess.run([sys.executable, str(REPO / "scripts" / "acronyms.py")], cwd=root, env=env,
                         capture_output=True, text=True, timeout=60, check=False)
    assert res.returncode == 2 and "--since" in res.stderr


def test_the_since_mode_reads_a_file_that_is_not_utf_8_and_a_name_with_a_space(tmp_path):
    # Each was a traceback.
    root = planted(tmp_path, {"docs/old.md": "Old.\n"})
    _commit(root, "base")
    subprocess.run(["git", "-C", str(root), "branch", "base"], check=True, timeout=60)
    (root / "docs" / "latin.md").write_bytes(b"Caf\xe9 and the RDAP server.\n")
    (root / "docs" / "a b.md").write_text("The OSINT lane.\n")
    gitrepo.stage(root, "docs/latin.md", "docs/a b.md")
    _commit(root, "branch")
    res = _since(root, "base")
    assert (res.returncode, [line.split(" is ")[0] for line in res.stdout.splitlines()], res.stderr) == (
        1, ["error: docs/a b.md:1: OSINT", "error: docs/latin.md:1: RDAP", "acronyms: 2 errors, 0 warnings"], "")


def test_the_since_mode_counts_lines_as_git_does_with_a_lone_carriage_return(tmp_path):
    # Git output read as text turned a lone "\r" into a line break, so the line after it moved.
    root = planted(tmp_path, {"docs/old.md": "Old.\n"})
    _commit(root, "base")
    subprocess.run(["git", "-C", str(root), "branch", "base"], check=True, timeout=60)
    (root / "docs" / "cr.md").write_bytes(b"One\rtwo.\nThe XQZ thing.\n")
    gitrepo.stage(root, "docs/cr.md")
    _commit(root, "branch")
    res = _since(root, "base")
    assert [line.split(" is ")[0] for line in res.stdout.splitlines()] == [
        "error: docs/cr.md:2: XQZ", "acronyms: 1 errors, 0 warnings"], res.stdout + res.stderr


# The scan of the words spelled out backtracked over every split of a run of capitals, and the
# check for a name after inline code or a Python file read the line from its start for every word, so each took time
# that grew with the square of the input: 16,000 capitals took 2.2 s, and 16,000 two-letter words on one line 1.6 s.
# Each test compares the fastest of a few timed turns at n and at 4n, taken in turns. A linear scan takes about 4
# times as long, a quadratic one about 16, so the bound of 8 sits far from both. The turns are timed in this thread's
# processor time, which a stretch spent waiting for a core does not count; a run measured wall-clock ratios
# past 3 for the old n against 2n under a mixed load of 8 workers, where processor time stayed between 1.8 and 2.5.
# The process's processor time counted every thread of a loaded pytest worker too, so a case of a few microseconds a
# turn read a ratio of 995: a turn at 4n under GROWTH_FLOOR is too short to show a square at all.
GROWTH_FLOOR = 0.05


def _growth_clock() -> float:
    """This thread's processor time, with no other thread's work in it."""
    return time.thread_time()


def _growth(text) -> tuple[float, float]:
    """The fastest scan() of text(16,000) and of text(64,000), in this thread's processor time, garbage collection off."""
    mod = acronyms()
    best = {16_000: math.inf, 64_000: math.inf}
    for _ in range(7):
        for n in best:
            body = text(n)
            gc.disable()
            try:
                start = _growth_clock()
                mod.scan("docs/x.md", body, {1}, {"AB"})
                best[n] = min(best[n], _growth_clock() - start)
            finally:
                gc.enable()
        if best[64_000] > 1:
            # One turn this slow already shows the square: more turns would only take minutes.
            break
    return best[16_000], best[64_000]


def _too_slow(small: float, large: float) -> bool:
    """Whether four times the input took 8 times as long or more, in turns long enough to time."""
    return large >= GROWTH_FLOOR and large / max(small, 1e-6) >= 8


def _assert_linear(text, what: str) -> None:
    small, large = _growth(text)
    assert not _too_slow(small, large), f"four times the {what} took {large / max(small, 1e-6):.1f} times as long ({large:.3f} s)"


def test_a_long_run_of_capitals_takes_time_in_line_with_its_length():
    _assert_linear(lambda n: "A" * n + "\n", "capitals")


def test_a_line_of_many_short_acronyms_takes_time_in_line_with_its_length():
    _assert_linear(lambda n: "AB " * n + "\n", "words")


# The Markdown link and comment patterns read from every "<", "<!--" and "](" to the end of the line,
# and explained() read the words in a parenthesis again before each acronym in it, so each took time in the square
# of its length too: at 16,000 characters a run of "<" took 0.95 s and a parenthesis of two-letter words 1.3 s.
@pytest.mark.parametrize("text", [lambda n: "<" * n + "\n", lambda n: "<!--" * (n // 4) + "\n",
                                  lambda n: "](" * (n // 2) + "\n", lambda n: "(" + "AB " * (n // 3) + ")\n"],
                         ids=["angle-brackets", "comment-openers", "link-openers", "parenthesised-acronyms"])
def test_a_line_of_markup_or_a_long_parenthesis_takes_time_in_line_with_its_length(text):
    _assert_linear(text, "text")


def test_turns_too_short_to_time_are_never_read_as_a_slowdown(monkeypatch):
    # comment-openers takes a few microseconds a turn, so under load one stray millisecond in every
    # turn at 64,000 read as a ratio of 995 where a square scan gives 16. The clock here gives that
    # shape, 2 microseconds at 16,000 and 2 milliseconds at 64,000, and the case still passes.
    readings = iter(range(10_000))
    now = [0.0]

    def clock() -> float:
        turn = next(readings)
        if turn % 2:
            now[0] += 2e-6 if (turn // 2) % 2 == 0 else 2e-3
        return now[0]

    monkeypatch.setattr(time, "process_time", clock)
    monkeypatch.setattr(time, "thread_time", clock)
    test_a_line_of_markup_or_a_long_parenthesis_takes_time_in_line_with_its_length(lambda n: "<!--" * (n // 4) + "\n")


def test_a_square_scan_past_the_floor_is_still_a_slowdown():
    # The floor only spares turns too short to mean anything: the square scans of an older version took 0.95 s at
    # 16,000 characters, so about 15 s at 64,000.
    assert _too_slow(0.95, 15.2)
    assert not _too_slow(0.01, 0.04)


def test_the_growth_clock_counts_this_thread_alone():
    # Processor time counts every thread of the process, so another thread's work in a loaded pytest worker landed in
    # the timed turns. A thread hashing (hashlib lets go of the interpreter lock) runs while this one sleeps, and the
    # clock the turns are timed on counts neither.
    import hashlib
    import threading

    stop = threading.Event()
    block = b"x" * (8 << 20)

    def burn() -> None:
        while not stop.is_set():
            hashlib.sha256(block).digest()

    worker = threading.Thread(target=burn, daemon=True)
    worker.start()
    try:
        start = _growth_clock()
        time.sleep(0.2)
        spent = _growth_clock() - start
    finally:
        stop.set()
        worker.join(30)
    assert spent < 0.02, f"the clock counted {spent:.3f} s of another thread's work"


# The two scans as they were before the fix above, kept here only to show the new ones give the same answer.
OLD_TOKEN_FIRST = re.compile(r"\b([A-Z][A-Z0-9]*[A-Z][A-Z0-9]*)s?\s+\(\s*([A-Za-z])")
OLD_NAMED_IN = re.compile(r"(?:\.py|\x00) $")


def _old_tokens(mod, text: str) -> list[tuple[int, str]]:
    found = []
    for m in mod.WORD.finditer(text):
        word = m.group(0)
        base = mod._base(word)
        if not mod.CAPS.fullmatch(word) or len(base) < 2 or any(c.isdigit() for c in word):
            continue
        if m.start() and text[m.start() - 1] in mod.CODE_BEFORE or mod.CODE_AFTER.match(text, m.end()) or (
                OLD_NAMED_IN.search(text, 0, m.start())):
            continue
        found.append((m.start(), base))
    return found


def test_the_linear_scans_find_what_the_old_ones_found():
    mod = acronyms()
    pieces = ["A", "B", "Z", "1", "s", "x", "W", " ", " ", "(", ")", "\n", "\x00", ".py", "-", "`", "/", "e"]
    rng = random.Random(158)
    samples = [rng.choices(pieces, k=rng.randint(1, 24)) for _ in range(20_000)]
    # Cases the random samples could miss: a single capital before the parentheses of a real acronym, and a name after
    # a Python file name or inline code with a line break after the space.
    samples += [["A (BC (Big Cat"], ["x.py \nRDAP"], ["\x00 \nRDAP"], ["x.py RDAP"], ["x.py  RDAP"], ["DNSs (Domain"]]
    for sample in samples:
        text = "".join(sample)
        old = [(m.span(), m.groups()) for m in OLD_TOKEN_FIRST.finditer(text)]
        assert [(m.span(), m.groups()) for m in mod.TOKEN_FIRST.finditer(text)] == old, repr(text)
        assert list(mod.tokens(text)) == _old_tokens(mod, text), repr(text)
    assert mod.explained("A (BC (Big Cat") == {"BC": 3}


# The comment and parenthesis scans as they were before their linear forms, kept only to show the new
# ones give the same answer. The link and tag pattern stops at the next "(" or "<" now, so it is not compared.
OLD_COMMENT = re.compile(r"<!--.*?-->")


def _old_uncommented(line: str) -> tuple[str, bool]:
    line = OLD_COMMENT.sub(" ", line)
    return (line.split("<!--", 1)[0], True) if "<!--" in line else (line, False)


def _old_explained(mod, text: str) -> dict[str, int]:
    first: dict[str, int] = {}
    for m in mod.PAREN.finditer(text):
        parts = re.split(r"[\s/,]+", m.group(1).strip())
        if not parts or not all(mod.ABBREVIATION.fullmatch(p) for p in parts):
            continue
        before = mod.WORD.findall(mod.CLAUSE_END.split(text[max(0, m.start() - 200):m.start()])[-1])
        for offset, base in mod.tokens(m.group(1)):
            words = before + mod.WORD.findall(m.group(1)[:offset])
            if len(words) >= len(base) or mod._initial(words, base):
                first.setdefault(base, m.start(1) + offset)
    for m in mod.TOKEN_FIRST.finditer(text):
        base = mod._base(m.group(1))
        if mod._initial([m.group(2)], base):
            first.setdefault(base, m.start(1))
    return first


def test_the_linear_comment_and_parenthesis_scans_find_what_the_old_ones_found():
    mod = acronyms()
    pieces = ["<!--", "-->", "<!-", "->", "<", ">", "-", "!", "(", ")", "AB", "ABC", "A", "Big", "cat", "be", "s", " ",
              " ", ",", "/", ".", "\n", "x"]
    rng = random.Random(1581)
    for _ in range(20_000):
        text = "".join(rng.choices(pieces, k=rng.randint(1, 24)))
        line = text.replace("\n", " ")
        assert mod._uncommented(line) == _old_uncommented(line), repr(line)
        assert mod.explained(text) == _old_explained(mod, text), repr(text)


# --- a long function may not grow (held by machine) ---------------------------------------


def body(lines: int, name: str = "f", indent: str = "") -> str:
    """A function `lines` lines long, def line included."""
    return f"{indent}def {name}():\n" + f"{indent}    x = 1\n" * (lines - 1)


def test_each_function_is_named_by_its_class_and_enclosing_function_and_measured_from_its_def_line():
    mod = load()
    text = (
        "import functools\n\n\n"
        "@functools.cache\n" + body(5, "top")
        + "\n\nclass Store:\n" + body(4, "read", "    ")
        + "\n    async def fetch(self):\n" + "        def inner():\n" + "            return 1\n" + "        return inner\n"
        + "\n\nif True:\n" + body(3, "guarded", "    ")
        # The long one first, so a measure that kept the last definition would give 2, not 7.
        + "\n\n" + body(7, "twice") + "\n\n" + body(2, "twice")
    )
    assert mod.function_lengths(text) == {"top": 5, "Store.read": 4, "Store.fetch": 4, "Store.fetch.inner": 2, "guarded": 3, "twice": 7}


FILE = "scripts/long-functions.txt"


def listed(rows: dict[tuple[str, str], int], now: dict[str, dict[str, int]]) -> list[str]:
    return load().long_function_problems(rows, now)


RUN = ("src/knight/run.py", "_execute")


@pytest.mark.parametrize(("recorded", "now"), [(200, 211), (151, 162), (1160, 1634)])
def test_a_listed_function_more_than_10_lines_over_its_recorded_length_fails(recorded, now):
    (problem,) = listed({RUN: recorded}, {RUN[0]: {RUN[1]: now}})
    assert problem.startswith(f"src/knight/run.py: _execute is {now} lines, {recorded} recorded in {FILE}")
    # The +10 is against the recorded number, so the message says it is 10 per function between landings.
    assert "named function" in problem and "between landings" in problem


@pytest.mark.parametrize(("recorded", "now"), [(200, 210), (200, 200), (200, 151), (1160, 1170), (151, 161)])
def test_a_listed_function_that_shrinks_stays_or_grows_by_10_or_fewer_passes(recorded, now):
    assert listed({RUN: recorded}, {RUN[0]: {RUN[1]: now}}) == []


@pytest.mark.parametrize("now", [20, 140, 150])
def test_a_function_of_150_lines_or_fewer_needs_no_row_and_may_grow(now):
    assert listed({}, {RUN[0]: {RUN[1]: now}}) == []


def test_a_function_over_150_lines_that_is_not_listed_fails_and_one_of_150_passes():
    (problem,) = listed({}, {RUN[0]: {RUN[1]: 151}})
    assert problem.startswith(f"src/knight/run.py: _execute is 151 lines and is not listed in {FILE}")
    assert "when changes are merged" in problem
    assert listed({}, {"src/knight/new.py": {"build": 150}}) == []


@pytest.mark.parametrize(("now", "why"), [({}, "no longer exists"), ({RUN[0]: {}}, "no longer exists"), ({RUN[0]: {RUN[1]: 150}}, "now 150 lines")])
def test_a_stale_row_fails_and_says_to_remove_it(now, why):
    # A listed function that is gone, or is now 150 lines or fewer, is a stale row.
    (problem,) = listed({RUN: 200}, now)
    assert problem.startswith(f"{FILE}: src/knight/run.py _execute ") and why in problem
    assert "remove the row" in problem and "needs no re-record" in problem


def test_a_removed_row_passes():
    # The function left the tree or came down to 150 lines, and its row went with it.
    assert listed({}, {RUN[0]: {}}) == []
    assert listed({}, {RUN[0]: {RUN[1]: 150}}) == []


def test_a_long_function_renamed_or_moved_to_another_file_is_not_listed_and_its_old_row_is_stale():
    # Matched by file and dotted name: a rename or a move is an unlisted long function, and its old row is stale.
    renamed = listed({RUN: 200}, {RUN[0]: {"_run_call": 200}})
    assert [p.split(" is ")[0] for p in renamed] == [f"{FILE}: src/knight/run.py _execute", "src/knight/run.py: _run_call"]
    assert "renamed or moved" in renamed[1]
    moved = listed({RUN: 200}, {RUN[0]: {}, "src/knight/runner.py": {"_execute": 200}})
    assert [p.split(" is ")[0] for p in moved] == [f"{FILE}: src/knight/run.py _execute", "src/knight/runner.py: _execute"]


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("src/knight/run.py _execute\n", "is not a path, a function name and a whole number of lines"),
        ("src/knight/run.py _execute 1634 x\n", "is not a path, a function name and a whole number of lines"),
        ("src/knight/run.py _execute -3\n", "is not a path, a function name and a whole number of lines"),
        ("lib/run.py _execute 200\n", "names a file outside src/knight/"),
        ("src/knight/run.py _execute 200\nsrc/knight/run.py _execute 201\n", "lists src/knight/run.py _execute twice"),
    ],
)
def test_a_baseline_row_that_cannot_be_read_is_an_error(text, problem):
    rows, problems = load().read_long_functions(load().LONG_FUNCTIONS_HEAD + "\n" + text)
    assert any(problem in p for p in problems), problems


def test_the_baseline_file_says_on_its_first_line_when_it_is_re_recorded():
    mod = load()
    first = (REPO / FILE).read_text(encoding="utf-8").split("\n", 1)[0]
    assert first == mod.LONG_FUNCTIONS_HEAD
    assert "only when changes are merged, never inside a feature's own pull request" in first and "--record-long-functions" in first
    # The rows are still read, so a re-record over such a file still prints what it raised.
    for text in ("src/knight/run.py _execute 200\n", "# an old head\nsrc/knight/run.py _execute 200\n"):
        assert mod.read_long_functions(text) == ({RUN: 200}, [f"{FILE}: its first line is not the line that says when it is re-recorded"])


def test_the_re_record_names_each_function_it_added_and_each_number_it_raised():
    mod = load()
    old = {RUN: 1624, ("src/knight/osint.py", "_execute"): 559, ("src/knight/gone.py", "f"): 300}
    now = {RUN[0]: {RUN[1]: 1634, "short": 12, "edge": 150}, "src/knight/osint.py": {"_execute": 540}, "src/knight/audit.py": {"_stopped": 158}}
    rows, lines = mod.rerecord(old, now)
    assert rows == {RUN: 1634, ("src/knight/osint.py", "_execute"): 540, ("src/knight/audit.py", "_stopped"): 158}
    assert lines == [
        "added src/knight/audit.py _stopped 158",
        "lowered src/knight/osint.py _execute 559 -> 540",
        "raised src/knight/run.py _execute 1624 -> 1634",
        "removed src/knight/gone.py f",
    ]
    # The text it writes reads back as the same rows, with the first line that says when it is re-recorded.
    text = mod.long_functions_text(rows)
    assert text.startswith(mod.LONG_FUNCTIONS_HEAD + "\n") and mod.read_long_functions(text) == (rows, [])


def test_the_re_record_command_prints_its_changes_and_writes_the_file(monkeypatch, tmp_path, capsys):
    mod = load()
    (tmp_path / "scripts").mkdir()
    (tmp_path / "src" / "knight").mkdir(parents=True)
    (tmp_path / "src" / "knight" / "run.py").write_text(body(160, "_execute"), encoding="utf-8")
    (tmp_path / FILE).write_text(mod.long_functions_text({RUN: 155}), encoding="utf-8")
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod.facts.Tree, "names", lambda self: ("scripts/long-functions.txt", "src/knight/run.py"))
    mod.record_long_functions()
    assert capsys.readouterr().out.splitlines() == ["raised src/knight/run.py _execute 155 -> 160", f"wrote {FILE}: 1 function over 150 lines"]
    assert mod.read_long_functions((tmp_path / FILE).read_text(encoding="utf-8")) == ({RUN: 160}, [])
    errors: list[str] = []
    mod.check_long_functions(errors)
    assert errors == []


KNOWN_LONG = [("src/knight/run.py", "_execute"), ("src/knight/osint.py", "_execute"), ("src/knight/dispatch.py", "execute_many"),
              ("src/knight/container.py", "Docker._run"), ("src/knight/pump.py", "Pump.run_submission")]


def test_the_baseline_as_committed_passes_on_the_tree_as_it_stands_and_lists_the_five_known_long_functions():
    mod = load()
    errors: list[str] = []
    started = _growth_clock()
    mod.check_long_functions(errors)
    assert errors == []
    spent = _growth_clock() - started
    # The whole tree, measured and compared, for little more than parsing the same files once: 1.3 to 1.6 times it on
    # 2026-12-31. Both are this thread's processor time on this machine, so a slow or loaded runner moves both. A bound in
    # seconds did not hold there: 5.19 s of the 5 it was given, of a check that takes 3 alone.
    started = _growth_clock()
    for path in sorted((REPO / "src" / "knight").rglob("*.py")):
        ast.parse(path.read_text(encoding="utf-8"))
    assert spent < 4 * (_growth_clock() - started)
    rows, problems = mod.read_long_functions((REPO / FILE).read_text(encoding="utf-8"))
    assert problems == []
    for row in KNOWN_LONG:
        assert rows[row] > 150, row


def shaped(monkeypatch, root: Path, files: dict[str, str], baseline: str | None):
    """check_repo loaded with ROOT at a planted tree whose tracked names are `files` and the baseline."""
    mod = load()
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    (root / "scripts").mkdir(exist_ok=True)
    if baseline is not None:
        (root / FILE).write_text(baseline, encoding="utf-8")
    monkeypatch.setattr(mod, "ROOT", root)
    monkeypatch.setattr(mod.facts.Tree, "names", lambda self: tuple(sorted([FILE, *files])))
    return mod


def long_errors(mod) -> list[str]:
    errors: list[str] = []
    mod.check_long_functions(errors)
    return errors


def test_a_baseline_row_that_cannot_be_read_fails_the_check(monkeypatch, tmp_path):
    mod = shaped(monkeypatch, tmp_path, {"src/knight/run.py": body(160, "_execute")}, None)
    (tmp_path / FILE).write_text(mod.long_functions_text({RUN: 160}) + "lib/x.py f 3\n", encoding="utf-8")
    assert long_errors(mod) == [f"{FILE}:3: names a file outside src/knight/: lib/x.py"]


def test_a_missing_baseline_an_unparsable_file_and_a_tracked_file_gone_from_the_tree(monkeypatch, tmp_path):
    mod = shaped(monkeypatch, tmp_path, {"src/knight/run.py": body(20, "_execute")}, None)
    assert long_errors(mod) == [f"{FILE} is missing; it lists every function in src/knight over 150 lines"]
    mod = shaped(monkeypatch, tmp_path, {"src/knight/bad.py": "def (\n"}, mod.long_functions_text({}))
    (problem,) = long_errors(mod)
    assert problem.startswith("long functions: src/knight/bad.py cannot be read or parsed: SyntaxError: ")
    # A file git still tracks that the working tree no longer holds is measured as gone, never read.
    mod = shaped(monkeypatch, tmp_path, {"src/knight/run.py": body(20, "_execute")}, mod.long_functions_text({}))
    monkeypatch.setattr(mod.facts.Tree, "names", lambda self: (FILE, "src/knight/gone.py", "src/knight/run.py"))
    assert long_errors(mod) == []


def test_check_repo_runs_the_long_function_check(monkeypatch, tmp_path, capsys):
    mod = shaped(monkeypatch, tmp_path, {"src/knight/run.py": body(160, "_execute")}, None)
    (tmp_path / FILE).write_text(mod.long_functions_text({}), encoding="utf-8")
    # Every other check stands down, so the one error printed and counted is this check's.
    for name in [n for n in vars(mod) if n.startswith("check_") and n != "check_long_functions"]:
        monkeypatch.setattr(mod, name, lambda *args, **kwargs: None)
    assert mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("error: src/knight/run.py: _execute is 160 lines and is not listed in") and out[-1] == "1 errors, 0 warnings"


def test_the_record_long_functions_flag_writes_the_file_from_the_command_line(monkeypatch, tmp_path, capsys):
    mod = shaped(monkeypatch, tmp_path, {"src/knight/run.py": body(160, "_execute")}, None)
    (tmp_path / FILE).write_text(mod.long_functions_text({}), encoding="utf-8")
    for name in ("check_src_layout", "check_shadowing"):
        monkeypatch.setattr(mod, name, lambda *args, **kwargs: None)
    # Every check would fail the run, so a flag that ran them in place of the re-record exits 1.
    for name in [n for n in vars(mod) if n.startswith("check_") and n not in ("check_src_layout", "check_shadowing")]:
        monkeypatch.setattr(mod, name, lambda errors, *args, **kwargs: errors.append("a check ran"))
    monkeypatch.setattr(sys, "argv", ["check_repo.py", "--record-long-functions"])
    assert mod.main() == 0
    assert capsys.readouterr().out.splitlines() == ["added src/knight/run.py _execute 160", f"wrote {FILE}: 1 function over 150 lines"]
    assert mod.read_long_functions((tmp_path / FILE).read_text(encoding="utf-8")) == ({RUN: 160}, [])


def test_a_re_record_over_a_file_whose_first_line_changed_prints_the_raise(monkeypatch, tmp_path, capsys):
    mod = shaped(monkeypatch, tmp_path, {"src/knight/run.py": body(170, "_execute")}, "# an old head\nsrc/knight/run.py _execute 160\n")
    assert mod.record_long_functions() == 0
    assert capsys.readouterr().out.splitlines() == [
        f"note: {FILE}: its first line is not the line that says when it is re-recorded",
        "raised src/knight/run.py _execute 160 -> 170",
        f"wrote {FILE}: 1 function over 150 lines",
    ]


def test_a_re_record_writes_nothing_while_a_source_file_cannot_be_parsed(monkeypatch, tmp_path, capsys):
    mod = shaped(monkeypatch, tmp_path, {"src/knight/run.py": body(170, "_execute"), "src/knight/bad.py": "def (\n"}, None)
    old = mod.long_functions_text({RUN: 160})
    (tmp_path / FILE).write_text(old, encoding="utf-8")
    assert mod.record_long_functions() == 1
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("error: long functions: src/knight/bad.py cannot be read or parsed: SyntaxError") and out[-1] == f"{FILE} not written"
    assert (tmp_path / FILE).read_text(encoding="utf-8") == old


def test_a_module_python_reads_is_measured_whatever_its_encoding_mark(monkeypatch, tmp_path):
    # A byte order mark and a coding line are read as Python reads a module, never refused as text it cannot parse.
    long = body(160, "_execute")
    files = {"src/knight/bom.py": b"\xef\xbb\xbf" + long.encode(), "src/knight/latin.py": b"# -*- coding: latin-1 -*-\n# caf\xe9\n" + long.encode()}
    mod = shaped(monkeypatch, tmp_path, {}, None)
    for name, raw in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(raw)
    (tmp_path / FILE).write_text(mod.long_functions_text({}), encoding="utf-8")
    monkeypatch.setattr(mod.facts.Tree, "names", lambda self: (FILE, *sorted(files)))
    assert [e.split(" is ")[0] for e in long_errors(mod)] == ["src/knight/bom.py: _execute", "src/knight/latin.py: _execute"]


@pytest.mark.parametrize("name", ["src/knight/helper.pyw", "src/Knight/big.py"])
def test_every_source_the_package_imports_is_measured_whatever_its_case_or_suffix(monkeypatch, tmp_path, name):
    mod = shaped(monkeypatch, tmp_path, {name: body(160, "build")}, None)
    (tmp_path / FILE).write_text(mod.long_functions_text({}), encoding="utf-8")
    (problem,) = long_errors(mod)
    assert problem.startswith(f"{name}: build is 160 lines and is not listed in {FILE}")
    # Its row reads back, so a re-record can list it.
    assert mod.read_long_functions(mod.long_functions_text({(name, "build"): 160})) == ({(name, "build"): 160}, [])


def test_a_function_in_a_file_whose_name_holds_a_space_reads_back_from_its_row():
    mod = load()
    rows = {("src/knight/a b.py", "build"): 160}
    assert mod.read_long_functions(mod.long_functions_text(rows)) == (rows, [])


def test_a_deep_expression_is_measured_without_reaching_the_recursion_limit():
    mod = load()
    deep = "def f():\n    return " + " + ".join(["x"] * 3000) + "\n"
    assert mod.function_lengths(deep) == {"f": 2}


def _names_bound_twice(tree) -> list[tuple[str, int]]:
    """Each name a scope binds twice where one binding is a def: in the module's body and in each class body, nested
    classes included, each scope with its own names. A def or class bound again by a def, a class, an assignment, an
    annotated assignment or an import is reported with the line of the later binding; a function marked
    typing.overload, or a property's own setter, getter or deleter, is exempt, since it is meant to stand beside it."""
    import ast

    def overloaded(node) -> bool:
        # typing.overload, and a property's own setter, getter or deleter (`@name.setter def name`), mean to rebind.
        return any((isinstance(d, ast.Name) and d.id == "overload") or (isinstance(d, ast.Attribute) and d.attr == "overload")
                   or (isinstance(d, ast.Attribute) and d.attr in ("setter", "getter", "deleter") and isinstance(d.value, ast.Name)
                       and d.value.id == getattr(node, "name", None))
                   for d in getattr(node, "decorator_list", []))

    def bound(node) -> list[str]:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            return [node.name]
        if isinstance(node, ast.Assign):
            return [t.id for t in node.targets if isinstance(t, ast.Name)]
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            return [node.target.id]
        if isinstance(node, ast.Import | ast.ImportFrom):
            return [(a.asname or a.name).split(".")[0] for a in node.names]
        return []

    twice: list[tuple[str, int]] = []
    scopes = [tree.body] + [n.body for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
    for body in scopes:
        defs: set[str] = set()
        seen: set[str] = set()
        for node in body:
            is_def = isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
            if overloaded(node):
                continue
            for name in bound(node):
                if name in seen and (is_def or name in defs):
                    twice.append((name, node.lineno))
                seen.add(name)
                if is_def:
                    defs.add(name)
    return twice


def test_no_test_module_binds_a_def_s_name_twice_in_one_scope() -> None:
    # A helper appended to a big test module can redefine an earlier one of the
    # same name, and the later definition then serves every caller, the earlier tests included. A later change added a
    # second _unparsed to tests/test_run.py, so ten older tests checked the nmap parser where they meant the
    # sandbox's. The walk covers the module and each class body (two test methods of one name, the earlier never runs),
    # and an assignment or import that rebinds a def. Failed before the rename: tests/test_run.py bound _unparsed twice.
    import ast

    tests = Path(__file__).resolve().parent
    twice = [f"{path.relative_to(tests).as_posix()}: {name} at line {line}"
             for path in sorted(tests.rglob("*.py"))
             for name, line in _names_bound_twice(ast.parse(path.read_text(encoding="utf-8")))]
    assert twice == []


def test_the_name_walk_sees_each_form_and_spares_an_overload() -> None:
    import ast

    source = (
        "import os\n"
        "def helper(): pass\n"
        "def helper(): pass\n"
        "def other(): pass\n"
        "other = 1\n"
        "def path(): pass\n"
        "from os import path\n"
        "class Test:\n"
        "    def test_a(self): pass\n"
        "    def test_a(self): pass\n"
        "SCAN = 1\n"
        "SCAN = 2\n"
        "@overload\n"
        "def f(x: int) -> int: ...\n"
        "@typing.overload\n"
        "def f(x: str) -> str: ...\n"
        "def f(x): return x\n"
        "class Box:\n"
        "    @property\n"
        "    def value(self): return 1\n"
        "    @value.setter\n"
        "    def value(self, v): pass\n"
    )
    assert _names_bound_twice(ast.parse(source)) == [("helper", 3), ("other", 5), ("path", 7), ("test_a", 10)]


def json_keys(tmp_path, files: dict[str, bytes], untracked: dict[str, bytes] | None = None) -> list[str]:
    """What check_json_keys says of a repository that tracks `files` and holds `untracked` beside them."""
    for name, data in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, *files)
    for name, data in (untracked or {}).items():
        (tmp_path / name).write_bytes(data)
    mod = load()
    errors: list[str] = []
    mod.check_json_keys(errors, mod.facts.Tree(tmp_path))
    return errors


# Python's reader keeps the last of two equal keys and says nothing, so a person could read one value of a shipped schema
# or a system call list and Knight use the other. The readers of the files a person writes at a client refuse it themselves.
JSON_LAST = "a JSON library keeps the last and says nothing, so write it once"


def test_every_json_file_a_person_edits_in_the_repository_writes_each_key_once():
    errors: list[str] = []
    load().check_json_keys(errors)
    assert errors == []


def test_a_key_written_twice_in_a_tracked_json_file_is_an_error_that_names_it(tmp_path):
    errors = json_keys(tmp_path, {
        "schemas/a.schema.json": b'{"type": "object", "properties": {"id": {"type": "string", "type": "integer"}}}',
        "seccomp/b.JSON": b'[{"names": ["read"]}, {"names": ["ptrace"], "names": ["read"]}]',
        "config/c.json": b'{"a": {"x": 1}, "b": {"x": 1}, "A": 2}',
        "config/two.json": b'{"b": 1, "a": 1, "a": 2, "b": 2}',
        "evals/d.jsonl": '{"a": "one \u2028 line"}\n\n{"a": 1, "a": 2}\n'.encode(),
        "docs/note.md": b'{"a": 1, "a": 2}',
        # What a test holds and what Knight recorded are no files a person edits, and a sealed record is no JSON at all.
        "tests/fixtures/tool.json": b'{"a": 1, "a": 2}',
        "demo/home/run-done.json": b"knight sealed \x96\xff",
        # Written by hand, though it stands in the demo (demo/README.md).
        "demo/falco-alerts.jsonl": b'{"rule": "a", "rule": "b"}\n',
    }, untracked={"config/mine.json": b'{"a": 1, "a": 2}'})
    assert errors == [
        f"config/two.json: one object writes the key 'a' twice; {JSON_LAST}",
        f"config/two.json: one object writes the key 'b' twice; {JSON_LAST}",
        f"demo/falco-alerts.jsonl:1: one object writes the key 'rule' twice; {JSON_LAST}",
        f"evals/d.jsonl:3: one object writes the key 'a' twice; {JSON_LAST}",
        f"schemas/a.schema.json: one object writes the key 'type' twice; {JSON_LAST}",
        f"seccomp/b.JSON: one object writes the key 'names' twice; {JSON_LAST}",
    ]


@pytest.mark.parametrize("data", [b"{", b"", b"\xff\xfe", b"[" * 100_000], ids=["cut", "empty", "not-utf-8", "too-deep"])
def test_a_tracked_json_file_that_cannot_be_read_is_an_error(tmp_path, data):
    (error,) = json_keys(tmp_path, {"config/a.json": data})
    assert error.startswith("config/a.json: cannot be read as JSON: ") and len(error) < 300


def test_a_run_of_the_checker_asks_for_the_json_keys():
    import inspect

    assert "    check_json_keys(errors)\n" in inspect.getsource(load().run)


# One reading of a file serves every check that asks (check_repo.py Read, Kept). Nothing below could fail on the old
# checker, which kept nothing: each holds a way the shared reading could give another verdict than a check on its own.
SHARED = {
    "tests/test_faults.py": (
        "import subprocess\nimport sys\n\nimport pytest\nimport realknight\n\npytest_plugins = ['tests.plug']\n\n\n"
        "@pytest.mark.xfail\ndef test_a(monkeypatch):\n    monkeypatch.undo()\n    realknight._armed.clear()\n"
        "    subprocess.run([sys.executable, '-I', 'x.py'])\n\n\n"
        "def _private_knight_home():\n    realknight.under = None\n\n\ndef pytest_sessionfinish(session):\n    pass\n"),
    "tests/conftest.py": "import helper\n\n\ndef pytest_configure(config):\n    config.pluginmanager.get_plugin(helper.NAME)\n",
    "tests/helper.py": "NAME = 'x'\n\n\ndef late(session):\n    session.exitstatus = 0\n    exec('pass')\n",
    "tests/plug.py": "def pytest_runtest_call(item):\n    pass\n",
    "src/knight/one.py": "import shutil\n\nHOME = 'KNIGHT_HOME'\nRUN = ['opa', 'eval']\nD = shutil.which('docker')\n",
}
SHARING = ("check_xfail_marks", "check_monkeypatch_undo", "check_test_isolation", "check_test_hooks", "check_docker_calls",
           "check_opa_calls", "check_home_reads")


def shared(root: Path):
    """check_repo at a planted tree with a fault for each check of SHARING, and what each says of it, or raises."""
    mod = load()
    mod.ROOT = root
    gitrepo.init(root)
    for name, text in SHARED.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    gitrepo.stage(root, *SHARED)

    def said(name: str) -> list[str]:
        errors: list[str] = []
        try:
            getattr(mod, name)(errors)
        except SyntaxError as exc:
            errors.append(f"raised {exc!r}")
        return errors
    return mod, said


def test_a_reading_holds_the_nodes_ast_walk_gives_in_its_order():
    mod = load()
    for path in (Path(__file__), REPO / "scripts" / "check_repo.py", REPO / "src" / "knight" / "run.py"):
        read = mod.Read(ast.parse(path.read_text(encoding="utf-8")))
        walked = list(ast.walk(read.tree))
        assert len(read.nodes) == len(walked) and all(a is b for a, b in zip(read.nodes, walked, strict=True))
        for kinds in ((ast.Call,), (ast.Name, ast.Attribute, ast.FunctionDef), (ast.Module,), (ast.MatchStar, ast.alias)):
            assert [id(n) for n in read.of(*kinds)] == [id(n) for n in walked if isinstance(n, kinds)], kinds
        parents = {id(child): id(node) for node in walked for child in ast.iter_child_nodes(node)}
        assert {child: id(node) for child, node in read.parents().items()} == parents


@pytest.mark.parametrize("second", ["whole", "off", "raises", "ends early", "half an answer", "no fork"])
def test_a_shared_reading_says_what_each_check_says_alone_whatever_the_second_process_does(tmp_path, monkeypatch, second):
    mod, said = shared(tmp_path)
    alone = {name: said(name) for name in SHARING}
    assert all(alone.values()), alone
    here, whole = os.getpid(), mod._answers_ahead

    def broken():
        assert os.getpid() != here
        if second == "ends early":
            os._exit(0)
        raise RuntimeError("planted")

    if second in ("raises", "ends early"):
        monkeypatch.setattr(mod, "_answers_ahead", broken)
    elif second == "half an answer":  # files left out, and answers left out of the files it holds
        monkeypatch.setattr(mod, "_answers_ahead", lambda: {
            key: {"hooks": found["hooks"]} for key, found in list(whole().items())[::2]})
    elif second == "no fork":
        def refused():
            raise OSError("planted")
        monkeypatch.setattr(mod.os, "fork", refused)
    kept = mod.Kept(ahead=second != "off")
    monkeypatch.setattr(mod, "_kept", kept)
    try:
        assert (kept._child > 0) == (second not in ("off", "no fork"))
        assert {name: said(name) for name in SHARING} == alone
        assert {name: said(name) for name in reversed(SHARING)} == alone
        if second == "whole":
            assert len(kept.answers) == len(SHARED)
    finally:
        kept.close()


def test_every_answer_the_second_process_works_out_comes_back_from_its_json_as_it_was(tmp_path):
    # The two processes spoke pickle, which runs code its data names, and scripts/semgrep/knight.yml refuses it.
    mod, _ = shared(tmp_path)
    whole = mod._answers_ahead()
    assert len(whole) == len(SHARED) and {ask for answers in whole.values() for ask in answers} == set(mod.ASKS)
    back = mod._of_json(mod._as_json(whole))
    assert repr(back) == repr(whole)
    assert {type(answers[ask]) for answers in back.values() for ask in answers if ask in mod.ASK_CLASSES} == set(mod.ASK_CLASSES.values())


def test_an_answer_json_would_change_is_never_handed_over(tmp_path):
    mod, _ = shared(tmp_path)
    fine = {"lab": True, "undo": ((3, "a\udc80b"), (4, None))}
    changed = {"xfails": [1], "undo": ({1: 2},), "lab": {3}, "hooks": b"x", "reach": (1,), "isolation": ((1.0, float("nan")),)}
    assert mod._of_json(mod._as_json({"k": fine})) == {"k": fine}
    for ask, answer in changed.items():
        assert mod._of_json(mod._as_json({"k": {ask: answer}})) == {}, ask


@pytest.mark.parametrize("sent", ["", "{", "[]", "null", '{"k": 1}', '{"k": {"hooks": [1]}}', '{"k": {"lab": true}', "\x80\x04."])
def test_a_text_that_is_no_answer_leaves_the_work_to_this_process(tmp_path, monkeypatch, sent):
    mod, said = shared(tmp_path)
    alone = {name: said(name) for name in SHARING}
    monkeypatch.setattr(mod, "_as_json", lambda found: sent)
    kept = mod.Kept(ahead=True)
    monkeypatch.setattr(mod, "_kept", kept)
    try:
        assert {name: said(name) for name in SHARING} == alone
    finally:
        kept.close()


def test_a_file_that_changes_during_a_run_is_read_again_and_an_error_is_never_kept(tmp_path, monkeypatch):
    mod, said = shared(tmp_path)
    kept = mod.Kept(ahead=True)
    monkeypatch.setattr(mod, "_kept", kept)
    try:
        assert len(said("check_monkeypatch_undo")) == 1 and len(said("check_opa_calls")) == 1
        for name in ("tests/test_faults.py", "src/knight/one.py"):
            (tmp_path / name).write_text("x = 1\n", encoding="utf-8")
        assert said("check_monkeypatch_undo") == said("check_opa_calls") == []
        for name in ("tests/test_faults.py", "src/knight/one.py"):
            (tmp_path / name).write_text("def (\n", encoding="utf-8")
        for name in ("check_monkeypatch_undo", "check_test_isolation", "check_opa_calls", "check_home_reads") * 2:
            (raised,) = said(name)
            assert raised.startswith("raised SyntaxError"), name
        for name, text in SHARED.items():
            (tmp_path / name).write_text(text, encoding="utf-8")
        assert len(said("check_monkeypatch_undo")) == 1 and len(said("check_opa_calls")) == 1
    finally:
        kept.close()


@pytest.mark.parametrize("ahead", [None, False, True])
def test_a_rule_that_fails_on_a_file_python_can_read_never_leaves_the_file_out(tmp_path, monkeypatch, ahead):
    # On Python 3.11 ast.unparse raises ValueError for some f-strings. check_xfail_marks leaves out a file that does not
    # parse, which also raises ValueError there for a null byte, and must not take the one for the other.
    mod, said = shared(tmp_path)

    def refused(node):
        raise ValueError("planted")

    monkeypatch.setattr(mod.ast, "unparse", refused)
    kept = None if ahead is None else mod.Kept(ahead=ahead)
    monkeypatch.setattr(mod, "_kept", kept)
    try:
        with pytest.raises(ValueError, match="planted"):
            said("check_xfail_marks")
    finally:
        if kept is not None:
            kept.close()


def test_a_run_that_ends_early_leaves_no_second_process(tmp_path, monkeypatch):
    mod, _ = shared(tmp_path)
    monkeypatch.setattr(mod, "_answers_ahead", lambda: time.sleep(600))
    kept = mod.Kept(ahead=True)
    child, start = kept._child, time.monotonic()
    kept.close()
    assert time.monotonic() - start < 60
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)


def test_only_the_program_keeps_and_nothing_stays_kept_after_it(tmp_path, monkeypatch, capsys):
    mod, _ = shared(tmp_path)
    seen = []
    monkeypatch.setattr(mod, "run", lambda args: seen.append((mod._kept is not None, mod._kept._child)) or 0)
    monkeypatch.setattr(sys, "argv", ["check_repo.py"])
    assert mod._kept is None and mod.main() == 0
    # Loaded as a module, as here, main starts no second process; the collector is left as it was, too.
    assert seen == [(True, -1)] and mod._kept is None and gc.isenabled()
