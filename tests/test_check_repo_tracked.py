"""scripts/check_repo.py reads only the files git tracks (scripts/tracked.py).

A build, an install or an editor leaves copies and stray files in the working
tree: `pip install .` copies the lab, the profiles and the configs into
build/lib/knight/_resources, and a Mac drops a .DS_Store into any folder it
opens. None of them is part of the repository, so no check may read them, and
a link to one is broken for anyone who clones the repository.
"""

import argparse
import ast
import importlib.machinery
import importlib.metadata
import importlib.util
import json
import os
import posixpath
import py_compile
import re
import shutil
import subprocess
import sys
import typing
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import CodeType, ModuleType

import pytest

import childenv
import gitrepo

REPO = Path(__file__).resolve().parents[1]


def load(name: str = "check_repo") -> ModuleType:
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", REPO / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def repo(root: Path, files: dict[str, str], ignored: dict[str, str] | None = None) -> Path:
    """A git tree holding `files`, staged, and `ignored`, written but kept out by its .gitignore."""
    gitrepo.init(root)
    (root / ".gitignore").write_text("build/\nsrc/knight/_resources/\n")
    for name, text in {**files, **(ignored or {})}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, ".gitignore", *files)
    return root


@pytest.fixture(autouse=True)
def _off_a_github_runner(monkeypatch):
    # The unit test shards run on a GitHub runner, where check_repo.py's own run checks scripts/requirements.txt in
    # full; a fixture tree that does not track it would fail for that alone. A test of that mode sets the marker.
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)


# The distributions the fixture locks below pin that no real lock does, each with no module, so a fixture names one in
# a lock without a row of LOCKED_MODULES of its own; a locked distribution with no row is an error of its own.
FIXTURE_ROWS: dict[str, tuple[str, ...]] = {d: () for d in (
    "no-such-dist-here", "never-here", "always-here-too", "bad-marker", "not-in-the-dev-env")}


def checker(monkeypatch: pytest.MonkeyPatch, root: Path) -> ModuleType:
    mod = load()
    monkeypatch.setattr(mod, "LOCKED_MODULES", {**getattr(mod, "LOCKED_MODULES", {}), **FIXTURE_ROWS}, raising=False)
    monkeypatch.setattr(mod, "ROOT", root)
    monkeypatch.setattr(mod, "AUTHORIZATION_DATA", root / "config" / "authorization")
    return mod


# Each test below failed before its fix.


def test_a_gitignored_copy_of_a_readme_is_not_link_checked(tmp_path, monkeypatch):
    # The build copy of lab/lure/README.md sits two folders deeper than the docs it links to, so its links break.
    readme = "# lure\n\nSee [decision 0016](../../docs/decisions/0016-injection-suite.md).\n\nAnd [a gone page](gone.md).\n"
    root = repo(tmp_path / "repo",
                {"lab/lure/README.md": readme, "docs/decisions/0016-injection-suite.md": "# 0016\n"},
                {"build/lib/knight/_resources/lab/lure/README.md": readme})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_links(errors)
    assert errors == ["lab/lure/README.md:5: broken link 'gone.md'"]


def test_the_docker_call_check_reads_no_gitignored_copy(tmp_path, monkeypatch):
    body = 'import subprocess\nsubprocess.run(["docker", "ps"])\n'
    root = repo(tmp_path / "repo", {"src/knight/stray.py": body}, {"src/knight/_resources/copy.py": body})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_docker_calls(errors)
    assert errors == ["src/knight/stray.py:2: runs docker outside src/knight/daemons.py; build the command with a Daemon "
                      "so the daemon is named (docs/research/06-build-review.md)"]


def test_an_untracked_file_beside_the_authorization_data_is_not_read(tmp_path, monkeypatch):
    root = gitrepo.init(tmp_path / "repo")
    shutil.copytree(REPO / "config" / "authorization", root / "config" / "authorization")
    shutil.copytree(REPO / "catalog", root / "catalog")
    gitrepo.stage(root, "config", "catalog")
    (root / "config" / "authorization" / ".DS_Store").write_bytes(b"\0\0\0\1Bud1")
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_authorization_data(errors, warnings, False)
    assert errors == []


def test_a_link_to_a_gitignored_file_is_broken(tmp_path, monkeypatch):
    root = repo(tmp_path / "repo", {"README.md": "Read [the notes](build/notes.md).\n"}, {"build/notes.md": "# notes\n"})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_links(errors)
    assert errors == ["README.md:1: broken link 'build/notes.md'"]


def test_an_ignored_markdown_file_is_never_writing_checked(tmp_path, monkeypatch):
    dash = "A line with an em dash \u2014 here.\n"
    root = repo(tmp_path / "repo", {"docs/a.md": dash}, {"build/b.md": dash})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_writing(errors)
    assert errors == ["docs/a.md:1: em or en dash"]


def test_the_text_of_a_picture_under_docs_is_writing_checked_wherever_it_stands(tmp_path, monkeypatch):
    # The check read one folder of docs/ alone, and that folder is gone. Failed before: a picture beside a page,
    # or one drawn as SVG, was read by nobody.
    svg = '<svg>\n<text>one \u2014 two</text>\n<text data-x="a \u2014 b">Knight is SOC 2 compliant</text>\n</svg>\n'
    root = repo(tmp_path / "repo", {"docs/images/a.svg": svg, "docs/b.html": "<p>three &mdash; four</p>\n", "lab/c.html": "<p>five \u2014 six</p>\n"}, {"build/docs/d.svg": svg})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_writing(errors)
    assert errors == ["docs/b.html:1: em or en dash", "docs/images/a.svg:2: em or en dash", "docs/images/a.svg:3: compliance claim 'SOC 2 compliant'"]


def test_no_page_or_script_names_the_pictures_that_left():
    """The old pictures, their sources and what drew them are gone, and nothing tracked points at them. The research
    and the decisions are dated records and are not read here."""
    names = load().tracked.files(REPO)
    assert [n for n in names if n.startswith("docs/diagrams/") or n in ("scripts/make_lane_views.py", "scripts/render-diagrams.mjs")] == []
    here = Path(__file__).name
    for n in names:
        if n.endswith((".md", ".py", ".yml", ".yaml", ".toml", ".json", ".mjs")) and not n.startswith(("docs/research/", "docs/decisions/", "tests/fixtures/")) and Path(n).name != here:
            text = (REPO / n).read_bytes()
            for gone in ("docs/diagrams", "diagrams/README", "make_lane_views", "render-diagrams", "npm run diagrams", "record-renders", "knight-overview"):
                assert gone.encode() not in text, (n, gone)


def test_a_tracked_symlink_to_a_file_outside_the_repository_is_never_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside.md"
    outside.write_text("A line with an em dash \u2014 here.\n")
    root = repo(tmp_path / "repo", {"README.md": "Read [x](docs/x.md) and [y](docs/y.md).\n", "docs/a.md": "# a\n"})
    (root / "docs" / "x.md").symlink_to(outside)
    (root / "docs" / "y.md").symlink_to("a.md")
    gitrepo.stage(root, "docs/x.md", "docs/y.md")
    # A link that stays inside the repository and names a tracked file is kept.
    assert load("tracked").files(root) == (".gitignore", "README.md", "docs/a.md", "docs/y.md")
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_writing(errors)
    mod.check_links(errors)
    assert errors == ["README.md:1: broken link 'docs/x.md'"]


def test_the_checks_refuse_to_run_where_git_cannot_list_files(tmp_path, monkeypatch, capsys):
    tracked = load("tracked")
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "README.md").write_text("# plain\n")
    # A folder git knows nothing about, even with the shell's GIT_DIR naming another repository.
    other = repo(tmp_path / "other", {"README.md": "# other\n"})
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    for root in (plain, other / "docs"):
        root.mkdir(exist_ok=True)
        try:
            tracked.files(root)
        except tracked.TrackedError as exc:
            assert "the repo checks read only files git tracks" in str(exc)
        else:
            raise AssertionError(f"tracked.files listed {root}, which is not the top of a git repository")
    mod = checker(monkeypatch, plain)
    monkeypatch.setattr(sys, "argv", ["check_repo.py"])
    assert mod.main() == 1
    out = capsys.readouterr().out
    assert out.startswith("error: git ") and "the repo checks read only files git tracks" in out


def test_tracked_entries_refuses_a_folder_inside_a_repository(tmp_path):
    # From a folder inside the repository, git lists only that folder's names, relative to it, so a check about names
    # would miss every other one.
    tracked = load("tracked")
    root = repo(tmp_path / "repo", {"README.md": "# repo\n", "docs/a.md": "# a\n"})
    assert [n for n, _ in tracked.entries(root)] == [".gitignore", "README.md", "docs/a.md"]
    with pytest.raises(tracked.TrackedError, match="the repo checks read only files git tracks"):
        tracked.entries(root / "docs")


SRC_LAYOUT =("tracked under src/ outside src/knight/; with src on the import path, as in every test run, Python finds"
              " it ahead of the standard library and every dependency, so only src/knight/ is tracked under src/")


@pytest.mark.parametrize("name", ["src/sitecustomize.py", "src/usercustomize.py", "src/cryptography/__init__.py",
                                  "src/json.py", "SRC/Sitecustomize.py", "src/sitecustomize.pyc",
                                  "src/_json.cpython-311-darwin.so", "src/notes.txt", "src/knight.py",
                                  "src/knightd/__init__.py"],
                         ids=["sitecustomize", "usercustomize", "dependency-package", "stdlib-module", "any-case",
                              "sourceless-bytecode", "extension-module", "data-file", "knight-module",
                              "knight-prefixed-package"])
def test_a_tracked_file_under_src_outside_the_knight_package_is_refused(tmp_path, monkeypatch, name):
    # With PYTHONPATH=src, sitecustomize.py and usercustomize.py run at interpreter start, and json.py or a cryptography
    # package is imported in place of the real one. Python imports sourceless bytecode and extension modules as well,
    # so the rule reads every name, .py or not. A name that only starts with knight, such as knight.py or knightd/, is
    # outside the knight folder. A checkout on a file system that ignores case, the default on a Mac, writes SRC/ into
    # src/, so the path is compared without case. The any-case tree holds no src/ folder, so git keeps the name as
    # written.
    files = {name: "x = 1\n"} if name.startswith("SRC/") else {"src/knight/__init__.py": "", name: "x = 1\n"}
    root = repo(tmp_path / "repo", files)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_src_layout(errors)
    assert errors == [f"{name}: {SRC_LAYOUT}"]


def stage_gitlink(root: Path, name: str) -> None:
    """Put a submodule at `name` in git's index, as a pull request adding one would. The commit it names need not
    exist here, since the check reads only the index."""
    env = {k: v for k, v in os.environ.items() if k not in gitrepo.CLEARED}
    subprocess.run(["git", "-C", str(root), "update-index", "--index-info"], input=f"160000 {'1' * 40}\t{name}\n",
                   env=env, capture_output=True, text=True, timeout=60, check=True)


@pytest.mark.parametrize("name, kind", [
    ("src/cryptography", "submodule"),
    ("src/cryptography", "link-to-a-folder"),
    ("src/sitecustomize.py", "link-outside-the-repository"),
], ids=["submodule", "link-to-a-folder", "link-outside-the-repository"])
def test_a_tracked_entry_under_src_that_is_no_readable_file_is_refused(tmp_path, monkeypatch, name, kind):
    # tracked.files leaves out a submodule, a link to a folder and a link that leaves the repository, yet with
    # PYTHONPATH=src Python imports the submodule's checkout or the linked folder in place of cryptography, and runs
    # the linked sitecustomize.py at interpreter start.
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "vendor/cryptography/__init__.py": "x = 1\n"})
    if kind == "submodule":
        (root / name).mkdir()
        (root / name / "__init__.py").write_text("x = 1\n")
        stage_gitlink(root, name)
    else:
        hook = tmp_path / "hook.py"
        hook.write_text("x = 1\n")
        (root / name).symlink_to("../vendor/cryptography" if kind == "link-to-a-folder" else hook)
        gitrepo.stage(root, name)
    mod = checker(monkeypatch, root)
    assert name not in mod.tracked.files(root)
    errors = []
    mod.check_src_layout(errors)
    assert errors == [f"{name}: {SRC_LAYOUT}"]


def src_standin(name: str) -> str:
    return (f"a file, symbolic link or submodule tracked in place of the folder {name}/; with src on the import path, as"
            " in every test run, Python finds what it brings in ahead of the standard library and every dependency,"
            " so src/ and src/knight/ are folders that hold tracked files")


@pytest.mark.parametrize("name, kind", [
    ("src", "link"),
    ("src/knight", "link"),
    ("src/knight", "submodule"),
], ids=["src-link", "knight-link", "knight-submodule"])
def test_a_tracked_entry_standing_in_for_src_or_the_knight_package_is_refused(tmp_path, monkeypatch, name, kind):
    # A real folder has no index entry of its own. A link src -> lib puts lib/sitecustomize.py on the import path as
    # src/sitecustomize.py, and a link or submodule at src/knight swaps the whole package for another folder's or
    # another repository's files, yet neither entry has a name below src/ outside src/knight/.
    root = repo(tmp_path / "repo", {"lib/knight/__init__.py": "", "lib/sitecustomize.py": "x = 1\n"})
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    if kind == "submodule":
        (root / name).mkdir()
        (root / name / "__init__.py").write_text("")
        stage_gitlink(root, name)
    else:
        (root / name).symlink_to("lib" if name == "src" else "../lib/knight")
        gitrepo.stage(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_src_layout(errors)
    assert errors == [f"{name}: {src_standin(name)}"]


def test_run_reports_a_tracked_file_under_src_outside_the_knight_package(tmp_path, monkeypatch, capsys):
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "src/sitecustomize.py": "x = 1\n"})
    mod = checker(monkeypatch, root)
    # Every other check stands down, so the one error printed is this check's.
    for check in [n for n in vars(mod) if n.startswith("check_") and n != "check_src_layout"]:
        monkeypatch.setattr(mod, check, lambda *args, **kwargs: None)
    assert mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert f"error: src/sitecustomize.py: {SRC_LAYOUT}" in out.splitlines()
    assert "1 errors, 0 warnings" in out


def test_the_real_tree_keeps_only_the_knight_package_under_src():
    mod = load()
    assert any(n.startswith("src/knight/") for n in mod.tracked.files(REPO))
    errors = []
    mod.check_src_layout(errors)
    assert errors == []


def test_a_knight_package_with_a_subpackage_and_a_data_file_passes(tmp_path, monkeypatch):
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "src/knight/sub/__init__.py": "",
                                    "src/knight/data.txt": "data\n"})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_src_layout(errors)
    assert errors == []


def test_a_sitecustomize_outside_src_passes(tmp_path, monkeypatch):
    # tests/noanchor/sitecustomize.py is on purpose, and neither file is on the import path ahead of src/knight.
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "tests/noanchor/sitecustomize.py": "x = 1\n",
                                    "sitecustomize.py": "x = 1\n"})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_src_layout(errors)
    assert errors == []


BYTECODE = ("tracked Python bytecode; Python can load a compiled file in place of the reviewed source and never "
            "compares one built with an unchecked hash against it, so none is tracked")
PYCACHE = ("tracked in a __pycache__ folder, where Python finds the compiled file it loads in place of the reviewed "
           "source; none is tracked")
STUB = "a tracked stub under src/; the type checker reads it in place of the reviewed source, so none is tracked there"
EXTENSION = ("a tracked extension module; Python tries it before the reviewed .py source of the same name, and "
             "searches the repository root, tests/ and scripts/ before src/, so none is tracked")
PACKAGE = "a package folder beside src/knight/gate.py; Python imports the package in place of the reviewed module of the same name"


def track(root: Path, name: str, mode: str = "100644") -> None:
    """Put `name` in git's index with `mode`, its case and its Unicode form as written and no file on disk. On a file
    system that ignores case, git add would give it the case of a folder git already tracks, and git on a Mac rewrites
    a decomposed name given on its command line, so the name goes in on standard input. A symbolic link (120000) holds
    the path it points at; a submodule (160000) names a commit that need not exist here, since the check reads only the
    index."""
    env = {k: v for k, v in os.environ.items() if k not in gitrepo.CLEARED}
    if mode == "160000":
        oid = "1" * 40
    else:
        oid = subprocess.run(["git", "-C", str(root), "hash-object", "-w", "--stdin"],
                             input="../tests/fixtures/lister" if mode == "120000" else "x\n", env=env,
                             capture_output=True, text=True, timeout=60, check=True).stdout.strip()
    subprocess.run(["git", "-C", str(root), "update-index", "--index-info"], input=f"{mode} {oid}\t{name}\n", env=env,
                   capture_output=True, text=True, timeout=60, check=True)


@pytest.mark.parametrize("name, error", [
    ("src/knight/__pycache__/gate.cpython-312.pyc", BYTECODE),
    ("src/knight/__PYCACHE__/gate.cpython-312.PYC", BYTECODE),
    ("scripts/tracked.pyo", BYTECODE),
    ("tests/__pycache__/CACHEDIR.TAG", PYCACHE),
    ("tests/__PYCACHE__/CACHEDIR.TAG", PYCACHE),
    ("src/knight/gate.pyi", STUB),
    ("src/knight/gate/__init__.py", PACKAGE),
    ("src/knight/gate/__INIT__.py", PACKAGE),
    ("src/Knight/gate/__init__.py", PACKAGE),
    ("src/knight/gate.cpython-312-darwin.so", EXTENSION),
    ("SRC/knight/gate.cpython-312-darwin.so", EXTENSION),
    ("src/knight/gate.cp312-win_amd64.pyd", EXTENSION),
], ids=["pyc", "pyc-any-case", "pyo", "pycache", "pycache-any-case", "pyi", "package", "package-init-any-case",
        "package-folders-any-case", "so", "so-under-src-any-case", "pyd"])
def test_a_tracked_file_that_python_would_read_in_place_of_a_module_source_is_refused(tmp_path, monkeypatch, name, error):
    # Each one, force-added beside src/knight/gate.py, is what Python or the type checker would read in place of it. A
    # checkout on a file system that ignores case, the default on a Mac, writes SRC/knight/ and src/Knight/ into
    # src/knight/, so the whole path is matched without case.
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "src/knight/gate.py": "ALLOW = False\n"})
    track(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {error}"]


LINK = ("a tracked symbolic link under src/; Python follows it to whatever it points at in place of the reviewed "
        "source, so none is tracked there")


@pytest.mark.parametrize("name, target", [
    ("src/knight/gate", "../../examples/gate"),
    ("src/knight/gate.cpython-312-darwin.so", None),
], ids=["to-a-package-folder", "outside-the-repository"])
def test_a_tracked_symbolic_link_under_src_is_refused(tmp_path, monkeypatch, name, target):
    # tracked.files drops a link to a folder or to a file outside the repository, yet Python follows either one: the
    # link src/knight/gate to the tracked package folder examples/gate is imported in place of src/knight/gate.py.
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "src/knight/gate.py": "ALLOW = False\n",
                                    "examples/gate/__init__.py": "ALLOW = True\n"})
    if target is None:
        target = tmp_path / "gate.so"
        target.write_bytes(b"\0")
    (root / name).symlink_to(target)
    gitrepo.stage(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {LINK}"]


SUBMODULE = ("a tracked submodule under src/; a checkout of it puts another repository's files at this path, and Python"
             " imports a package there in place of the reviewed source, so none is tracked there")


def track_submodule(root: Path, name: str) -> None:
    """Put a submodule at `name` in git's index, as a pull request adding it with .gitmodules would. The commit it
    names need not exist here, since the check reads only the index."""
    env = {k: v for k, v in os.environ.items() if k not in gitrepo.CLEARED}
    subprocess.run(["git", "-C", str(root), "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},{name}"],
                   env=env, capture_output=True, text=True, timeout=60, check=True)


@pytest.mark.parametrize("name", ["src/knight/gate", "SRC/Knight/gate"], ids=["submodule", "submodule-any-case"])
def test_a_tracked_submodule_under_src_is_refused(tmp_path, monkeypatch, name):
    # After git submodule update --init, a submodule at src/knight/gate whose repository holds __init__.py at its root
    # is the package Python imports in place of src/knight/gate.py.
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "src/knight/gate.py": "ALLOW = False\n",
                                    ".gitmodules": f'[submodule "gate"]\n\tpath = {name}\n\turl = ../gate\n'})
    track_submodule(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {SUBMODULE}"]


def test_a_tracked_submodule_outside_src_passes(tmp_path, monkeypatch):
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "src/knight/gate.py": "ALLOW = False\n",
                                    ".gitmodules": '[submodule "gate"]\n\tpath = vendor/gate\n\turl = ../gate\n'})
    track_submodule(root, "vendor/gate")
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == []


def test_a_tracked_name_with_no_file_on_disk_is_still_refused(tmp_path, monkeypatch):
    # The check judges what git tracks, so a name the working tree lacks is judged as the clone that has it would be.
    name = "src/knight/__pycache__/gate.cpython-312.pyc"
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "src/knight/gate.py": "ALLOW = False\n", name: "x\n"})
    (root / name).unlink()
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {BYTECODE}"]


def test_check_repo_runs_the_shadowing_check(tmp_path, monkeypatch, capsys):
    name = "src/knight/__pycache__/gate.cpython-312.pyc"
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "src/knight/gate.py": "ALLOW = False\n", name: "x\n"})
    mod = checker(monkeypatch, root)
    # Every other check stands down, so the one error printed is this check's.
    for check in [n for n in vars(mod) if n.startswith("check_") and n != "check_shadowing"]:
        monkeypatch.setattr(mod, check, lambda *args, **kwargs: None)
    assert mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert f"error: {name}: {BYTECODE}" in out.splitlines()
    assert "1 errors, 0 warnings" in out


# Python searches the repository root (python -m pytest), each test folder pytest puts first (tests/) and the folder of
# the script it runs (python scripts/check_repo.py) before src/, so what stands in for a module there counts as much as
# under src/.
ROOT_FILES = {"src/knight/__init__.py": "", "src/knight/gate.py": "ALLOW = False\n", "scripts/tracked.py": "",
              "tests/test_gate.py": ""}


@pytest.mark.parametrize("name", [
    "scripts/tracked.abi3.so", "knight.abi3.so", "tests/knight.cpython-312-darwin.so", "scripts/knight.pyd",
    "tests/fixtures/gate.cpython-312-darwin.SO", "lib/gate.cp312-win_amd64.PYD",
], ids=["so-beside-check-repo", "so-in-root", "so-in-tests", "pyd-in-scripts", "so-any-case", "pyd-any-case"])
def test_a_tracked_extension_module_anywhere_is_refused(tmp_path, monkeypatch, name):
    # scripts/tracked.abi3.so is what python scripts/check_repo.py would import in place of tracked.py, which lists
    # every file the checks read; knight.abi3.so in the root is what python -m pytest would import in place of
    # src/knight.
    root = repo(tmp_path / "repo", ROOT_FILES)
    track(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {EXTENSION}"]


@pytest.mark.parametrize("module, package", [
    ("helper.py", "helper/__init__.py"),
    ("tests/helper.py", "tests/helper/__init__.py"),
    ("scripts/tracked.py", "scripts/Tracked/__INIT__.py"),
    ("tests/fixtures/gate.py", "tests/fixtures/gate/__init__.py"),
], ids=["root", "tests", "scripts-any-case", "deeper"])
def test_a_package_folder_beside_a_module_of_the_same_name_anywhere_is_refused(tmp_path, monkeypatch, module, package):
    root = repo(tmp_path / "repo", {**ROOT_FILES, module: ""})
    track(root, package)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{package}: a package folder beside {module}; Python imports the package in place of the reviewed"
                      " module of the same name"]


@pytest.mark.parametrize("name, module, mode", [
    ("scripts/tracked", "scripts/tracked.py", "120000"),
    ("scripts/tracked", "scripts/tracked.py", "160000"),
    ("tests/childenv", "tests/childenv.py", "120000"),
    ("bin/x", "bin/x.py", "120000"),
    ("scripts/Tracked", "scripts/tracked.py", "120000"),
], ids=["link-beside-check-repos-lister", "submodule-beside-check-repos-lister", "link-in-tests", "link-anywhere",
        "link-any-case"])
def test_a_link_or_submodule_at_the_name_of_a_module_beside_it_anywhere_is_refused(tmp_path, monkeypatch, name, module,
                                                                                    mode):
    # A link scripts/tracked to a folder holding __init__.py, or a checkout of a submodule there, is the package
    # python scripts/check_repo.py imports in place of scripts/tracked.py, so every check would see an empty tree.
    root = repo(tmp_path / "repo", {**ROOT_FILES, module: ""})
    track(root, name, mode)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: a tracked symbolic link or submodule at the name of {module} beside it; Python imports"
                      " the package folder it points at, or the one a checkout of the submodule puts there, in place of"
                      " the reviewed module, so none is tracked there"]


KNIGHT = ("a module, package or link named knight in the repository root, tests/, scripts/, tests/noanchor/,"
          " evals/advisor/ or a folder pytest puts first on the import path, by its pythonpath setting or to import a"
          " test module, a conftest.py or a package there, which a run puts on the import path; Python can import it there in place of src/knight,"
          " so none is tracked there")


@pytest.mark.parametrize("name, kind", [
    ("knight.py", "file"), ("tests/knight.py", "file"), ("scripts/knight.py", "file"), ("Knight.PY", "file"),
    ("tests/Knight.py", "file"),
    ("knight/__init__.py", "file"), ("tests/knight/__init__.py", "file"), ("scripts/KNIGHT/__init__.py", "file"),
    ("knight", "link"), ("tests/knight", "link"), ("scripts/knight", "link"), ("knight", "submodule"),
], ids=["module-in-root", "module-in-tests", "module-in-scripts", "module-any-case", "module-kelvin-sign",
        "package-in-root", "package-in-tests", "package-in-scripts-any-case", "link-in-root", "link-in-tests",
        "link-in-scripts", "submodule-in-root"])
def test_a_knight_module_package_or_link_in_a_folder_python_searches_before_src_is_refused(tmp_path, monkeypatch,
                                                                                            name, kind):
    root = repo(tmp_path / "repo", ROOT_FILES)
    if kind == "file":
        track(root, name)
    elif kind == "link":
        (root / name).symlink_to(os.path.relpath(root / "src/knight", (root / name).parent))
        gitrepo.stage(root, name)
    else:
        track_submodule(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {KNIGHT}"]


# The knight rule covers every folder check_shadowing covers for a standard library or locked name: the folders the
# repository's own code puts on the import path and each folder pytest puts first.
# tests/conftest.py imports knight from src/ before pytest imports anything below tests/, which
# makes this a Low, and a later run or a child the tests start has no such guard.
@pytest.mark.parametrize("files, name, kind", [
    ({"tests/live/test_halt_live.py": ""}, "tests/live/knight.py", "file"),
    ({"tests/live/conftest.py": ""}, "tests/live/knight/__init__.py", "file"),
    ({"tests/x/a/__init__.py": "", "tests/x/a/b/__init__.py": "", "tests/x/a/b/test_y.py": ""}, "tests/x/Knight.py",
     "file"),
    ({}, "tests/noanchor/knight.py", "file"),
    ({}, "evals/advisor/knight", "link"),
], ids=["module-in-a-test-folder", "package-beside-a-conftest", "two-package-levels-any-case", "module-in-noanchor",
        "link-in-evals-advisor"])
def test_a_knight_module_package_or_link_in_any_folder_check_shadowing_covers_is_refused(tmp_path, monkeypatch, files,
                                                                                          name, kind):
    root = repo(tmp_path / "repo", {**ROOT_FILES, **files})
    if kind == "file":
        track(root, name)
    else:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).symlink_to(os.path.relpath(root / "src/knight", (root / name).parent))
        gitrepo.stage(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {KNIGHT}"]


BESIDE_LINK = ("a tracked symbolic link or submodule at the name of bin/x.pyw beside it; Python imports the package folder"
               " it points at, or the one a checkout of the submodule puts there, in place of the reviewed module, so none"
               " is tracked there")


@pytest.mark.parametrize("files, name, mode, error", [
    ({}, "tests/json.pyw", "100644", "json"),
    ({"tests/live/test_p.py": ""}, "tests/live/Yaml.PYW", "100644", "yaml"),
    ({}, "scripts/knight.pyw", "100644", KNIGHT),
    ({"tests/fixtures/gate.pyw": ""}, "tests/fixtures/gate/__init__.py", "100644",
     "a package folder beside tests/fixtures/gate.pyw; Python imports the package in place of the reviewed module of the"
     " same name"),
    ({"bin/x.pyw": ""}, "bin/x", "120000", BESIDE_LINK),
], ids=["stdlib-in-tests", "locked-in-a-test-folder-any-case", "knight-in-scripts", "package-beside", "link-beside"])
def test_a_pyw_module_counts_as_a_module(tmp_path, monkeypatch, files, name, mode, error):
    # Python on Windows imports a .pyw file as
    # it imports a .py file (importlib.machinery.SOURCE_SUFFIXES), and milestone-windows.yml runs every unit shard
    # there, so tests/json.pyw stands in for json and scripts/knight.pyw for src/knight. Failed before its fix: no
    # error.
    root = repo(tmp_path / "repo", {**ROOT_FILES, **files})
    track(root, name, mode)
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    named = error in ("json", "yaml")
    assert errors == [stand_in(name, error, error == "json") if named else f"{name}: {error}"]


@pytest.mark.parametrize("first, second", [
    ("src/knight/Gate.py", "src/knight/gate.py"),
    ("src/knight/gate.py", "src/Knight/gate.py"),
    ("docs/café.md", "docs/café.md"),
], ids=["case", "kelvin-sign", "unicode-form"])
def test_two_tracked_names_a_mac_folder_holds_as_one_are_refused(tmp_path, monkeypatch, first, second):
    # A file system that ignores case and Unicode form, the default on a Mac, holds the two as one file, so a checkout
    # there writes one over the other: Gate.py can replace the reviewed gate.py.
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": ""})
    for name in (first, second):
        track(root, name)
    mod = checker(monkeypatch, root)
    assert {first, second} <= {n for n, _ in mod.tracked.entries(root)}
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{second}: the same name as {first} on a file system that ignores case and Unicode form, as a"
                      " Mac's does by default; a checkout there writes one over the other, so no two such names are"
                      " tracked"]


# A module in the repository root, tests/ or scripts/ named like a standard library module or a module a hash-locked
# requirement installs is imported in place of that module by anything started from that folder.
# The dependency names come from the tracked requirements files, mapped to
# import names by the running environment, so each fixture tracks a requirements-dev.txt of its own.
LOCKED = "pyyaml==6.0.3 \\\n    --hash=sha256:" + "0" * 64 + "\n"
HAS_YAML = importlib.util.find_spec("yaml") is not None


def stand_in(name: str, module: str, stdlib: bool) -> str:
    what = (f"the standard library module {module}" if stdlib
            else f"the module {module} that a hash-locked requirement installs")
    return (f"{name}: a module, package or link named {module} in the repository root, tests/, scripts/,"
            " tests/noanchor/, evals/advisor/ or a folder pytest puts first on the import path, by its pythonpath"
            " setting or to import a test module, a conftest.py or a package there, which Python searches before the standard library and installed"
            " packages; it is"
            f" imported in place of {what}, so none is tracked there")


@pytest.mark.parametrize("name, module, stdlib, kind", [
    ("scripts/tomllib.py", "tomllib", True, "file"),
    pytest.param("tests/yaml.py", "yaml", False, "file",
                 marks=pytest.mark.skipif(not HAS_YAML, reason="PyYAML is not installed, so no requirement maps to yaml")),
    ("json/__init__.py", "json", True, "file"),
    ("secrets.py", "secrets", True, "file"),
    ("Secrets.PY", "secrets", True, "file"),
    ("tests/asyncio/__init__.py", "asyncio", True, "file"),
    ("scripts/tomllib", "tomllib", True, "link"),
    pytest.param("yaml", "yaml", False, "submodule",
                 marks=pytest.mark.skipif(not HAS_YAML, reason="PyYAML is not installed, so no requirement maps to yaml")),
    # Names only some Python from 3.11 to 3.14 has: asyncore only 3.11, telnetlib up to 3.12, annotationlib from 3.14.
    ("scripts/asyncore.py", "asyncore", True, "file"),
    ("tests/telnetlib.py", "telnetlib", True, "file"),
    ("annotationlib/__init__.py", "annotationlib", True, "file"),
    # Private names only Python 3.11 has, from 3.11's own sys.stdlib_module_names:
    # a run on a later Python refuses them all the same.
    ("scripts/_sha256.py", "_sha256", True, "file"),
    ("tests/_sha512.py", "_sha512", True, "file"),
    ("_bootsubprocess/__init__.py", "_bootsubprocess", True, "file"),
], ids=["stdlib-module-in-scripts", "dependency-module-in-tests", "stdlib-package-in-root", "stdlib-module-in-root",
        "stdlib-module-in-root-any-case", "stdlib-package-in-tests", "link-in-scripts", "dependency-submodule-in-root",
        "only-in-3.11", "up-to-3.12", "from-3.14", "private-only-in-3.11-sha256", "private-only-in-3.11-sha512",
        "private-only-in-3.11-bootsubprocess"])
def test_a_module_named_like_the_standard_library_or_a_dependency_where_python_searches_first_is_refused(
        tmp_path, monkeypatch, name, module, stdlib, kind):
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": LOCKED})
    if kind == "file":
        track(root, name)
    elif kind == "link":
        (root / name).symlink_to(os.path.relpath(root / "src/knight", (root / name).parent))
        gitrepo.stage(root, name)
    else:
        track_submodule(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [stand_in(name, module, stdlib)]


@pytest.mark.skipif(not HAS_YAML, reason="PyYAML is not installed, so no requirement maps to yaml")
def test_a_dependency_pinned_only_in_the_scripts_requirements_file_is_refused(tmp_path, monkeypatch):
    # scripts/requirements.txt installs into the same Python as requirements-dev.txt, so a pin found only there names
    # its modules too; with requirements-dev.txt untracked, only that file can name yaml.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "scripts/requirements.txt": LOCKED, "scripts/yaml.py": ""})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [stand_in("scripts/yaml.py", "yaml", False)]


# pytest's default prepend import mode puts a folder first on the import path for each test module and conftest.py it
# imports: the module's own folder, or, when that folder holds an __init__.py, the first folder above it that holds
# none. A module there named like the standard library or a dependency is imported in place of it by every test of
# that run. Which files are test modules is the python_files setting of the repository's pytest
# configuration; this fixture tracks none, so pytest's own default, test_*.py and *_test.py, applies.
@pytest.mark.parametrize("files, name, module, stdlib", [
    pytest.param({"tests/live/test_halt_live.py": ""}, "tests/live/yaml.py", "yaml", False,
                 marks=pytest.mark.skipif(not HAS_YAML, reason="PyYAML is not installed, so no requirement maps to yaml")),
    ({"tests/injection/test_injection.py": ""}, "tests/injection/tomllib.py", "tomllib", True),
    ({"tests/pkg/__init__.py": "", "tests/pkg/child/test_child.py": ""}, "tests/pkg/child/secrets.py", "secrets", True),
    ({"tests/pkg/__init__.py": "", "tests/pkg/child/test_child.py": ""}, "tests/pkg/child/json/__init__.py", "json",
     True),
    ({"tests/live/conftest.py": ""}, "tests/live/tomllib.py", "tomllib", True),
    ({"tests/live/gate_test.py": ""}, "tests/live/Secrets.py", "secrets", True),
    # pytest climbs no further than a folder whose name is no identifier, __init__.py or not, and puts it first.
    ({"tests/a-b/__init__.py": "", "tests/a-b/c/__init__.py": "", "tests/a-b/c/test_x.py": ""}, "tests/a-b/tomllib.py",
     "tomllib", True),
    ({"tests/live-probe/__init__.py": "", "tests/live-probe/test_p.py": ""}, "tests/live-probe/json.py", "json", True),
    # Two package levels: the walk climbs from tests/x/a/b/ past tests/x/a/ to tests/x/, which holds no __init__.py.
    ({"tests/x/a/__init__.py": "", "tests/x/a/b/__init__.py": "", "tests/x/a/b/test_y.py": ""}, "tests/x/tomllib.py",
     "tomllib", True),
    # A checkout on a Mac writes Tests/ into tests/ and finds Conftest.py as conftest.py, so the walk folds both.
    ({"Tests/live/test_halt_live.py": ""}, "Tests/live/tomllib.py", "tomllib", True),
    ({"tests/helpers/Conftest.py": ""}, "tests/helpers/tomllib.py", "tomllib", True),
], ids=["live", "injection", "nested-under-a-package", "nested-package", "conftest-only", "suffix-pattern-any-case",
        "hyphenated-package-parent", "hyphenated-package-folder", "two-package-levels", "tests-folder-any-case",
        "conftest-any-case"])
def test_a_module_named_like_the_standard_library_or_a_dependency_in_a_folder_pytest_puts_first_is_refused(
        tmp_path, monkeypatch, files, name, module, stdlib):
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": LOCKED, **files})
    # Each fixture file goes into git's index by its name as written too: on a disk that ignores case, as a Mac's,
    # git add gave Tests/live/test_halt_live.py the case of tests/, which the tree already tracks, and Tests/ was never
    # in the index (the macOS triage of main 04694f2e, row 8).
    for path in files:
        track(root, path)
    track(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [stand_in(name, module, stdlib)]


def test_an_init_file_that_links_to_a_folder_makes_no_package_and_its_folder_goes_first(tmp_path, monkeypatch):
    # pytest counts a folder as a package only when its __init__.py is a file; a link to a folder is none, so pytest
    # puts tests/live/ first and imports tests/live/wave.py in place of the standard library's wave.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "tests/fixtures/data.json": "{}\n", "tests/live/test_p.py": "",
                                    "tests/live/wave.py": ""})
    (root / "tests/live/__init__.py").symlink_to("../fixtures")
    gitrepo.stage(root, "tests/live/__init__.py")
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"tests/live/__init__.py: {FOLDER_LINK}", stand_in("tests/live/wave.py", "wave", True)]


# Four layouts where pytest 9.2.0 put a folder first that pytest_folders did not cover.
# On a file system that keeps case, as on Linux and so in the lab job, which runs tests/live on a
# pull request, an __init__.py whose name matches only without case makes no package, while a Mac's checkout makes
# one; check_shadowing covers both answers: tests/a/live/ goes first when it is no package, tests/a/ when it is.
@pytest.mark.parametrize("init", ["tests/a/Live/__init__.py", "tests/a/live/__INIT__.py"],
                         ids=["folder-case", "init-case"])
def test_an_init_file_whose_name_matches_only_without_case_covers_its_folder_and_the_one_above(tmp_path, monkeypatch,
                                                                                               init):
    root = repo(tmp_path / "repo", {**ROOT_FILES, "tests/a/live/test_p.py": ""})
    track(root, init)
    track(root, "tests/a/json.py")
    track(root, "tests/a/live/json.py")
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [stand_in("tests/a/json.py", "json", True), stand_in("tests/a/live/json.py", "json", True)]


@pytest.mark.parametrize("kind", ["outside-the-repository", "tracked-file"])
def test_an_init_file_that_is_a_link_covers_its_folder_and_the_one_above(tmp_path, monkeypatch, kind):
    # pytest asks whether __init__.py is a file, following a link, so whether a link makes a package depends on what
    # the checkout holds at its target: a link to a file outside the repository is a package on a machine that has
    # that file, and none on one that lacks it. tests/a/pkg/ goes first when it is no package, tests/a/ when it is.
    outside = tmp_path / "outside.py"
    outside.write_text("")
    root = repo(tmp_path / "repo", {**ROOT_FILES, "tests/fixtures/data.json": "{}\n",
                                    "tests/a/pkg/sub/__init__.py": "", "tests/a/pkg/sub/test_x.py": "",
                                    "tests/a/json.py": "", "tests/a/pkg/json.py": ""})
    (root / "tests/a/pkg/__init__.py").symlink_to(outside if kind == "outside-the-repository" else "../../fixtures/data.json")
    gitrepo.stage(root, "tests/a/pkg/__init__.py")
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    link = [f"tests/a/pkg/__init__.py: {FOLDER_LINK}"] if kind == "outside-the-repository" else []
    assert errors == [stand_in("tests/a/json.py", "json", True), *link, stand_in("tests/a/pkg/json.py", "json", True)]


def test_the_folder_above_every_package_under_tests_is_covered(tmp_path, monkeypatch):
    # tests/x/a/b/ holds no __init__.py, so pytest imports test_t.py with tests/x/a/b/ first; it imports the package
    # tests/x/a/ too, from its Package.setup, and puts tests/x/ first for that.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "tests/x/a/__init__.py": "", "tests/x/a/b/test_t.py": "",
                                    "tests/x/json.py": ""})
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [stand_in("tests/x/json.py", "json", True)]


ROOT_INIT = ("an __init__.py in the repository root makes the checkout a package, so pytest's prepend import mode"
             " climbs past the root from a package under tests/, puts the folder above the checkout first on the import"
             " path and imports this file as a package named after the checkout's folder, such as knight in place of"
             " src/knight; none is tracked there")


@pytest.mark.parametrize("name, mode", [("__init__.py", "100644"), ("__INIT__.py", "100644"),
                                        ("__init__.py", "120000"), ("__init__.py", "160000")],
                         ids=["file", "file-any-case", "link", "submodule"])
@pytest.mark.parametrize("enforce", [(), ("requirements-dev.txt",)], ids=["plain", "full"])
def test_an_init_file_in_the_repository_root_is_refused(tmp_path, monkeypatch, name, mode, enforce):
    # pytest_folders stops its climb at the
    # root, but pytest 9.2.0 climbs on while a folder holds __init__.py, and the checkout's own folder is named knight
    # in CI and in the maintainer's clone. With __init__.py, tests/__init__.py and tests/conftest.py tracked, pytest
    # imports tests/conftest.py as knight.tests.conftest with the folder above the checkout first, so the root's
    # __init__.py is the knight package for the whole session. Failed before its fix: no error.
    root = repo(tmp_path / "knight", {**ROOT_FILES, "requirements-dev.txt": LOCKED, "tests/__init__.py": "",
                                      "tests/conftest.py": ""})
    track(root, name, mode)
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [], enforce)
    assert errors == [f"{name}: {ROOT_INIT}"]


SCRIPTS_PACKAGE = ("python -m scripts.check_repo imports the package scripts from the repository root, by this file,"
                   " before any line of the checker runs, so no module named scripts and no scripts/__init__.py is"
                   " tracked")


@pytest.mark.parametrize("name, mode", [("scripts/__init__.py", "100644"), ("Scripts/__INIT__.pyw", "100644"),
                                        ("scripts.py", "100644"), ("scripts.pyw", "120000")],
                         ids=["package-init", "package-init-any-case", "module-in-root", "link-in-root"])
def test_a_scripts_package_init_or_a_root_module_named_scripts_is_refused(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, mode: str) -> None:
    # python -m scripts.check_repo imports the package scripts, from the repository root, before the checker's first
    # line. A tracked scripts/__init__.py, or a root scripts.py that Python takes ahead of the folder, ran there, and
    # nothing refused it. Failed before its fix: no error.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": LOCKED})
    track(root, name, mode)
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {SCRIPTS_PACKAGE}"]


FOLDER_LINK = ("a symbolic link under tests/ to a folder or to a file outside the repository, or a submodule there;"
               " pytest collects the test modules in a folder it reaches this way and puts a folder first on the import"
               " path to import each one, and check_shadowing cannot see them, so none is tracked there")


@pytest.mark.parametrize("name, kind", [
    ("tests/sub", "tracked-folder"), ("tests/sub", "outside-folder"), ("Tests/Sub", "index"),
    ("tests/deep/sub", "outside-folder"), ("tests/sub", "submodule"),
], ids=["link-to-a-tracked-folder", "link-to-a-folder-outside", "link-any-case", "link-deeper", "submodule"])
def test_a_link_to_a_folder_under_tests_is_refused(tmp_path, monkeypatch, name, kind):
    # pytest follows tests/sub to the folder it points at, collects test_t.py there and puts tests/sub/ first, so
    # a json.py beside it is imported in place of the standard library's json; tracked.files lists nothing in it. A
    # submodule's checkout is such a folder too. Tests/Sub goes into the index alone, as track says why.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "test_t.py").write_text("")
    (outside / "json.py").write_text("")
    root = repo(tmp_path / "repo", {**ROOT_FILES, "examples/suite/test_t.py": "", "examples/suite/json.py": ""})
    if kind == "submodule":
        track_submodule(root, name)
    elif kind == "index":
        track(root, name, "120000")
    else:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        target = root / "examples/suite" if kind == "tracked-folder" else outside
        (root / name).symlink_to(os.path.relpath(target, (root / name).parent))
        gitrepo.stage(root, name)
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {FOLDER_LINK}"]


# The child collects the real tree as the suite does and records, for each test module, conftest.py and package it
# reaches, the folder the prepend import mode puts first to import it: _pytest.pathlib.resolve_pkg_root_and_module_name,
# which import_path calls in that mode, or the file's own folder when that finds no package. --collect-only runs no
# Package.setup, so a package's __init__.py is resolved as that setup would import it.
COLLECT_FOLDERS = r'''
import json
import sys
from pathlib import Path

import pytest
from _pytest.pathlib import CouldNotResolvePathError, resolve_pkg_root_and_module_name

found = {}


def record(path):
    path = Path(path)
    try:
        root = resolve_pkg_root_and_module_name(path)[0]
    except CouldNotResolvePathError:
        root = path.parent
    found[str(path)] = str(root)


class Record:
    def pytest_plugin_registered(self, plugin):
        name = getattr(plugin, "__file__", None) or ""
        if Path(name).name == "conftest.py":
            record(name)

    def pytest_collectstart(self, collector):
        if isinstance(collector, pytest.Package):
            record(collector.path / "__init__.py")
        elif isinstance(collector, pytest.Module):
            record(collector.path)


code = pytest.main(["--collect-only", "-q", "--import-mode=prepend", "-p", "no:cacheprovider"], plugins=[Record()])
Path(sys.argv[1]).write_text(json.dumps(found))
sys.exit(code)
'''


def test_pytest_folders_holds_every_folder_pytest_puts_first_to_collect_the_real_tree(tmp_path):
    # A differential check of pytest_folders against pytest itself on the tracked tree: every folder the installed
    # pytest puts first on the import path for a module it collects is one check_shadowing covers.
    out = tmp_path / "folders.json"
    done = subprocess.run([sys.executable, "-c", COLLECT_FOLDERS, str(out)],
                          env=childenv.child_env(tmp_path / "home", PYTHONDONTWRITEBYTECODE="1"), cwd=REPO,
                          capture_output=True, text=True, timeout=900, check=False)
    assert done.returncode == 0, done.stdout[-4000:] + done.stderr[-4000:]
    found = json.loads(out.read_text())
    mod = load()
    errors: list[str] = []
    folders = mod.pytest_folders(mod.tracked.entries(REPO), set(mod.tracked.files(REPO)), errors)
    assert errors == []
    first = sorted((Path(m).relative_to(REPO).as_posix(), Path(f).relative_to(REPO).as_posix())
                   for m, f in found.items())
    assert {"tests", "tests/live", "tests/injection"} <= {f for _, f in first}
    assert ("tests/property/__init__.py", "tests") in first, "pytest collects the package tests/property/"
    uncovered = {m: f for m, f in first if mod._fold(f) not in folders}
    assert not uncovered, f"pytest puts these folders first and pytest_folders misses them: {uncovered}"


# tests/childenv.py puts tests/noanchor on the `PYTHONPATH` of every child a test starts, and tests/test_advisor_eval.py
# puts evals/advisor first on sys.path; neither folder holds a test module or a conftest.py, so pytest_folders never
# finds them, and a json.py there is imported in place of the standard library's json.
@pytest.mark.parametrize("name", ["tests/noanchor/json.py", "evals/advisor/json.py", "Tests/NoAnchor/json.py"],
                         ids=["noanchor", "advisor-eval", "noanchor-any-case"])
def test_a_standard_library_name_in_a_folder_the_repository_puts_on_the_import_path_is_refused(tmp_path, monkeypatch,
                                                                                                name):
    root = repo(tmp_path / "repo", {**ROOT_FILES, "tests/noanchor/sitecustomize.py": "", "evals/advisor/report.py": ""})
    track(root, name)
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [stand_in(name, "json", True)]


def extra_stand_in(name: str, module: str, what: str, written: str = "") -> str:
    """stand_in's line for a name of EXTRA_NAMES or EXTRA_PREFIXES: `module` folded, and `written` as the set holds it."""
    return stand_in(name, module, True).replace(f"the standard library module {module}",
                                                f"the module {written or module} that {what}")


STARTUP = "site imports at interpreter start when a folder on the import path holds one"
SYSCONFIG = "sysconfig imports to read how this Python was built, by a name that starts with _sysconfigdata_"


# Python runs a module by some names that are neither a standard library name nor one a lock installs: site imports
# sitecustomize and usercustomize at interpreter start, sysconfig imports a _sysconfigdata_ module named for the build,
# and a locked distribution imports a module it does not install when one is found, as cryptography imports bcrypt.
@pytest.mark.parametrize("name, module, what, written", [
    ("scripts/bcrypt.py", "bcrypt", "cryptography imports when one is found"
                                    " (cryptography/hazmat/primitives/serialization/ssh.py)", ""),
    ("_sysconfigdata_x.py", "_sysconfigdata_x", SYSCONFIG, ""),
    ("tests/noanchor/usercustomize.py", "usercustomize", f"{STARTUP}, when user site-packages are on", ""),
    ("sitecustomize.py", "sitecustomize", STARTUP, ""),
    ("scripts/idna/__init__.py", "idna", "jsonschema imports when one is found (jsonschema/_format.py)", ""),
    ("tests/pil.py", "pil", "pygments imports when one is found (pygments/formatters/img.py)", "PIL"),
    ("_SysConfigData_Linux.py", "_sysconfigdata_linux", SYSCONFIG, ""),
], ids=["optional-import-in-scripts", "sysconfig-prefix-in-root", "usercustomize-in-noanchor", "sitecustomize-in-root",
        "optional-import-package", "optional-import-any-case", "sysconfig-prefix-any-case"])
def test_a_module_python_or_a_locked_distribution_runs_by_a_name_of_neither_set_is_refused(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, module: str, what: str, written: str) -> None:
    root = repo(tmp_path / "repo", {**ROOT_FILES, "tests/noanchor/sitecustomize.py": ""})
    track(root, name)
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [extra_stand_in(name, module, what, written)]


BCRYPT = "cryptography imports when one is found (cryptography/hazmat/primitives/serialization/ssh.py)"


@pytest.mark.parametrize("name, expected", [
    ("scripts/cryptography/exceptions.py", stand_in("scripts/cryptography/exceptions.py", "cryptography", False)),
    ("tests/bcrypt/kdf.py", extra_stand_in("tests/bcrypt/kdf.py", "bcrypt", BCRYPT)),
    ("tests/noanchor/bcrypt/kdf.py", extra_stand_in("tests/noanchor/bcrypt/kdf.py", "bcrypt", BCRYPT)),
    ("tests/JSON/deeper/data.txt", stand_in("tests/JSON/deeper/data.txt", "json", True)),
    ("scripts/knight/cli.py", f"scripts/knight/cli.py: {KNIGHT}"),
    ("evals/advisor/knight/deeper/plan.py", f"evals/advisor/knight/deeper/plan.py: {KNIGHT}"),
], ids=["dependency-in-scripts", "optional-import-in-tests", "optional-import-in-noanchor", "stdlib-any-case-any-depth",
        "knight-in-scripts", "knight-in-evals-advisor"])
def test_a_folder_with_no_init_named_like_a_module_where_python_searches_first_is_refused(
        tmp_path, monkeypatch, name, expected):
    # Python imports a folder with no __init__.py as a namespace package by its name when no regular module or package
    # of that name is found, as in a job that does not install the distribution, so scripts/cryptography/exceptions.py
    # runs for `import cryptography.exceptions` there. The first folder below each covered folder is refused by the
    # same rules.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": lock("pyyaml==6.0.3", "cryptography==46.0.7"),
                                    name: ""})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [expected]


def test_only_the_noanchor_shim_itself_may_be_a_sitecustomize(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # tests/childenv.py puts tests/noanchor on the `PYTHONPATH` of every child a test starts so that its
    # sitecustomize.py runs there; that one tracked file is the shim, and a link at its name or a sitecustomize in any
    # other folder that goes first is refused.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "evals/advisor/report.py": ""})
    (root / "tests/noanchor").mkdir(parents=True)
    (root / "tests/noanchor/sitecustomize.py").symlink_to("../../scripts/tracked.py")
    gitrepo.stage(root, "tests/noanchor/sitecustomize.py")
    track(root, "evals/advisor/sitecustomize.py")
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [extra_stand_in("evals/advisor/sitecustomize.py", "sitecustomize", STARTUP),
                      extra_stand_in("tests/noanchor/sitecustomize.py", "sitecustomize", STARTUP)]
    root = repo(tmp_path / "shim", {**ROOT_FILES, "tests/noanchor/sitecustomize.py": "x = 1\n"})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == []


# A module named in OPTIONAL_IMPORTS is imported by the file it cites, in the release of its distribution installed
# here: the suite installs requirements-dev.txt with its hashes, so each citation is proven against the locked release.
def _imported_names(tree: ast.AST) -> set[str]:
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".")[0])
        elif (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)
              and isinstance(node.args[0].value, str)
              and (node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", ""))
              in ("__import__", "import_module", "importorskip")):
            found.add(node.args[0].value.split(".")[0])
    return found


def test_each_optional_import_is_imported_where_its_row_says_and_is_in_neither_other_set() -> None:
    mod = load()
    assert mod.OPTIONAL_IMPORTS["bcrypt"] == ("cryptography", "cryptography/hazmat/primitives/serialization/ssh.py")
    assert set(mod.EXTRA_NAMES) == {"sitecustomize", "usercustomize", *mod.OPTIONAL_IMPORTS}
    locked = {m for row in mod.LOCKED_MODULES.values() for m in row}
    overlap = sorted(n for n in mod.EXTRA_NAMES if n in mod.STDLIB_NAMES or n in locked)
    assert overlap == [], "these names are refused already as standard library or locked names"
    unproven = []
    versions = _pinned_versions(mod)
    drift: set[str] = set()
    for name, (dist, file) in sorted(mod.OPTIONAL_IMPORTS.items()):
        assert dist in mod.LOCKED_MODULES, f"{name}: {dist} is no locked distribution"
        # A distribution this Python lacks was passed over with no word, and a release other than the locked one
        # was taken as proof.
        try:
            files = {str(f): f for f in importlib.metadata.distribution(dist).files or ()}
        except importlib.metadata.PackageNotFoundError:
            pytest.fail(f"{name}: {dist} is not installed, so its row is unproven; the suite installs"
                        " requirements-dev.txt with its hashes")
        if (other := _other_release(dist, versions)) is not None:
            drift.add(other)
            continue
        if file not in files or name not in _imported_names(ast.parse(Path(files[file].locate()).read_bytes())):
            unproven.append(f"{name}: {dist}'s {file}")
    assert unproven == [], "the installed release no longer imports these where their rows say"
    _skip_on_drift(drift)


# What a locked distribution imports inside a try that catches ImportError, or under contextlib.suppress(ImportError),
# that is neither a standard library nor a locked name, yet no row of OPTIONAL_IMPORTS names: the ones scripts/
# check_repo.py leaves out, with the reason it gives above OPTIONAL_IMPORTS.
OPTIONAL_LEFT_OUT = frozenset({"thread", "dummy_thread", "_dummy_thread", "importlib_resources", "__main__"})
IMPORT_ERRORS = frozenset({"ImportError", "ModuleNotFoundError"})


def _catches_import_error(node: ast.AST | None) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Tuple):
        return any(_catches_import_error(e) for e in node.elts)
    return (isinstance(node, ast.Name) and node.id in IMPORT_ERRORS
            or isinstance(node, ast.Attribute) and node.attr in IMPORT_ERRORS)


def _optional_imports(tree: ast.AST) -> set[str]:
    """The top names `tree` imports when they are found: inside a try that catches ImportError or in its handler, the
    fallback, under suppress(ImportError), or by pytest's importorskip."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and (node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", ""))
                == "importorskip"):
            found.add(node.args[0].value.split(".")[0])
        if isinstance(node, ast.Try) and any(_catches_import_error(h.type) for h in node.handlers):
            for statement in [*node.body, *(s for h in node.handlers for s in h.body)]:
                found |= _imported_names(statement)
        elif isinstance(node, (ast.With, ast.AsyncWith)) and any(
                isinstance(c := item.context_expr, ast.Call)
                and (c.func.attr if isinstance(c.func, ast.Attribute) else getattr(c.func, "id", "")) == "suppress"
                and any(_catches_import_error(a) for a in c.args) for item in node.items):
            for statement in node.body:
                found |= _imported_names(statement)
    return found


def _pinned_versions(mod: ModuleType) -> dict[str, set[str]]:
    """Each distribution the locks pin, in normal form, to the versions they pin it at."""
    versions: dict[str, set[str]] = {}
    for req in mod.LOCKED_REQUIREMENTS:
        for _, line in mod.pins.requirement_lines((REPO / req).read_text(encoding="utf-8-sig")):
            if (found := mod.REQUIREMENT_NAME.match(line)) and (pin := re.search(r"==\s*([^\s;,\\]+)", line)):
                versions.setdefault(mod._distribution(found.group()), set()).add(pin.group(1))
    return versions


def _other_release(dist: str, versions: dict[str, set[str]]) -> str | None:
    """`dist` and the release installed here when that release is not one the locks pin; None when it is."""
    have = importlib.metadata.version(dist)
    pinned = versions.get(dist, set())
    return None if have in pinned else f"{dist} {have}, pinned at {', '.join(sorted(pinned)) or 'no version'}"


def _skip_on_drift(drift: set[str]) -> None:
    """A row is proven only against the release the locks pin. The unit test shards install requirements-dev.txt
    with its hashes, so there no release differs; a developer's environment can lag the lock, and then the rows of
    those distributions are named here as unproven rather than proven against another release."""
    if drift:
        pytest.skip("these installed releases are not the locked ones, so their rows are unproven here; install"
                    f" requirements-dev.txt again: {'; '.join(sorted(drift))}")


def test_every_optional_import_of_an_installed_locked_distribution_has_a_row_or_a_reason() -> None:
    # The other way round from the test above: a lock bump that installs a release with
    # a new optional import fails here until a row of OPTIONAL_IMPORTS names it, so a scripts/<that name>.py is refused.
    mod = load()
    locked = {m for row in mod.LOCKED_MODULES.values() for m in row}
    stdlib = set(sys.stdlib_module_names) | set(mod.STDLIB_NAMES)
    versions = _pinned_versions(mod)
    found: dict[str, str] = {}
    drift: set[str] = set()
    for dist in sorted(mod.LOCKED_MODULES):
        try:
            installed = importlib.metadata.distribution(dist)
        except importlib.metadata.PackageNotFoundError:
            continue
        if (other := _other_release(dist, versions)) is not None:
            drift.add(other)
            continue
        for file in installed.files or ():
            if file.suffix != ".py":
                continue
            for name in _optional_imports(ast.parse(Path(file.locate()).read_bytes())) - stdlib - locked:
                found.setdefault(name, f"{dist}'s {file}")
    assert {n: w for n, w in found.items() if n not in mod.OPTIONAL_IMPORTS and n not in OPTIONAL_LEFT_OUT} == {}
    _skip_on_drift(drift)
    assert sorted((set(mod.OPTIONAL_IMPORTS) | OPTIONAL_LEFT_OUT) - set(found)) == []


# docs/engineering/known-gaps.md, Known gaps: what the committed extra set cannot know (pipeline rule 12). It names only the optional
# imports read from the locked releases, so a module named like one a later release starts to import passes until a
# row names it.
def test_limitations_says_the_extra_set_cannot_know_an_optional_import_a_later_release_adds(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    text = (REPO / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").split("## Known gaps", 1)[1]
    rows = [line for line in text.split("## What Knight will not do", 1)[0].splitlines()
            if "`OPTIONAL_IMPORTS`" in line]
    assert len(rows) == 1, rows
    for phrase in ("`check_shadowing`", "`bcrypt`", "a later release", "passes", "compiled"):
        assert phrase in rows[0], phrase
    root = repo(tmp_path / "repo", {**ROOT_FILES, "scripts/a_later_optional_import.py": "", "scripts/bcrypt.py": ""})
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [extra_stand_in("scripts/bcrypt.py", "bcrypt", "cryptography imports when one is found"
                                     " (cryptography/hazmat/primitives/serialization/ssh.py)")]


# The ways code puts a folder on Python's import path: sys.path's insert, append and extend, an assignment to sys.path
# or to a slice of it, each of these through a name bound to sys.path, site.addsitedir, pytest's
# monkeypatch.syspath_prepend, and `PYTHONPATH` as a mapping key, a keyword, an item set by subscript or the name
# setenv, putenv or setdefault sets. A `PYTHONPATH` that is only read, compared or removed puts nothing there. Code
# inside a string, such as a fixture tree's file, is no place the tracked tree builds a path. docs/engineering/known-gaps.md names the
# ways this does not read.
SYS_PATH_CALLS = {"insert": 1, "append": 0, "extend": 0}
ENV_SETTERS = ("setenv", "putenv", "setdefault", "__setitem__")
ENV_READERS = ("get", "pop", "getenv")
PATH_TEXT = re.compile(r"PYTHONPATH|sys\.path\b|syspath_prepend")
PATH_VALUE = re.compile(r"""PYTHONPATH[ \t]*[:=][ \t]*["']?([^\s"']+)""")
# A Python string that holds `PYTHONPATH=` sets it for a shell or for env, so it is a place whose folders this cannot
# compute, unless it is only a statement, such as a docstring, or it is fixture text another check reads and no run
# uses as a command: those are named here by their file and the name the text is assigned to, with the reason.
PATH_SET = "PYTHONPATH="
PATH_TEXT_FIXTURES = {
    ("tests/test_check_repo_tracked.py", "PATH_SET"): "the text the import path finder looks for",
    ("tests/test_check_repo_tracked.py", "files"): "the files of a fixture tree the import path finder reads",
    ("tests/test_check_repo_tracked.py", "BY_HAND"): "the code of each place this test cannot compute, as a key",
    ("tests/test_check_repo_home.py", "CHILDREN"): "the planted lines check_test_isolation is shown, never run",
    ("scripts/check_repo.py", "LAB_RUN_QUICKSTART"): "the pinned text of the lab job's quickstart step, compared with"
                                                     " the step in ci.yml, whose own lines this test reads",
    ("scripts/check_quickstart.py", "EXPORT"): "the one export line the guide's CI form may hold, compared with the"
                                               " guide's text, never run",
    ("scripts/check_quickstart.py", "NO_CLI"): "a refusal's message, printed, never run",
    ("scripts/check_quickstart.py", "OTHER_CLI"): "a refusal's message, printed, never run",
    ("tests/test_check_quickstart.py", "EXPORT"): "the guide's export line the tests edit, read by the check, never run",
    ("tests/test_check_quickstart.py", "CHECK_IN_LAB"): "the lab step's first command, compared with the step's text",
    ("tests/test_check_quickstart.py", "message"): "a refusal's message the tests expect, never run",
}
TMP_NAMES = ("tmp_path", "tmp_path_factory")
TMP = "a test's own temporary folder"
# A place whose folder import_path_sites cannot compute, by its file and the code of its value, and the folders it
# puts on the path. knightd.clean_env sets `PYTHONPATH` to the folder holding the running knight package only when that
# folder is named src, a source tree. check_repo.py rewrites sys.path only to take scripts/, src/, the root and the
# current folder off it, which puts no folder there, and the tests of that set `PYTHONPATH` for their children to
# folders in their own temporary folders: a site folder alone, the src and the current folder of a copied tree, or all
# three ahead of tests/noanchor.
BY_HAND = {("src/knight/knightd.py", "str(where.parent)"): ("src",),
           # The campaign loop's children run the supervisor's own Knight: the folder its package was imported from.
           ("src/knight/campaign.py", "KNIGHT_SRC"): ("src",),
           ("scripts/check_repo.py", "kept_on_path(tuple(sys.path))"): (),
           ("tests/test_check_repo_tracked.py", "str(site)"): (TMP,),
           ("tests/test_check_repo_tracked.py", "os.pathsep.join(['src', os.curdir])"): (TMP,),
           ("tests/test_check_repo_tracked.py",
            "os.pathsep.join([str(site), 'src', os.curdir, str(childenv.NOANCHOR)])"): (TMP, "tests/noanchor"),
           # The lab job's quickstart step (main's merge of the quickstart check): its comment names the src folder
           # the install's CI form puts on the path, and the recorded script of that form sets it.
           (".github/workflows/ci.yml", "# two line launcher for python -m knight.cli, and the install's CI form puts"
            " src on PYTHONPATH for it; the anchor"): ("src",),
           ("tests/fixtures/quickstart/ci-script.sh", 'export PYTHONPATH="$PWD/src"'): ("src",),
           # Guide text the quickstart tests hand to the check, which reads it and runs none of it.
           ("tests/test_check_quickstart.py", "'export PYTHONPATH=\"/tmp/site:$PWD/src\"'"): (),
           ("tests/test_check_quickstart.py",
            "'```sh quickstart-ci\\nexport PYTHONPATH=\"$PWD/src\"\\n```\\n'"): (),
           ("tests/test_check_quickstart.py",
            "'```sh quickstart-ci\\nexport PYTHONPATH=\"$PWD/src\"\\n```\\n\\n```sh quickstart-ci\\nexport X=1\\n```\\n'"):
               (),
           ("tests/test_check_quickstart.py", "'export PYTHONPATH=\"$PWD/src\"'"): (),
           ("tests/test_check_quickstart.py", "'PYTHONPATH'"): (),
           # The conftest import guard (rule 66, main's Train Q): its refusal text names the src folder to set, which
           # puts nothing on the path, and its tests hand their children this tree's src, a copied or linked tree's src
           # in their own temporary folder, then tests/noanchor.
           ("tests/conftest.py", "': set PYTHONPATH='"): (),
           ("tests/test_conftest_import_guard.py", "os.pathsep.join([str(src), str(childenv.NOANCHOR)])"):
               (TMP, "src", "tests/noanchor"),
           ("tests/test_conftest_import_guard.py", "': set PYTHONPATH='"): (),
           # B1's relay test hands its child this tree's src, then tests/noanchor, then the site folder the test's own
           # Python found h11 in: an installed folder outside the tracked tree, which holds none of its folders.
           ("tests/test_proxy.py", "os.pathsep.join([str(ROOT / 'src'), str(childenv.NOANCHOR), str(h11_dir)])"):
               ("src", "tests/noanchor"),
           # The installed copy's tests hand their child the folder they laid the package out in, then tests/noanchor.
           ("tests/test_installed.py", "os.pathsep.join([str(site), str(NOANCHOR)])"): (TMP, "tests/noanchor")}


class _Unresolved(Exception):
    pass


class _PathSites:
    """The places one tracked Python file puts a folder on the import path, and the folders each one names: a path
    relative to the root, an absolute path, TMP, or None when this cannot compute it."""

    def __init__(self, root: Path, name: str):
        self.root, self.name = root, name
        self.tree = ast.parse((root / name).read_text(encoding="utf-8"))
        self.parent = {child: node for node in ast.walk(self.tree) for child in ast.iter_child_nodes(node)}
        named = {held for (file, held) in PATH_TEXT_FIXTURES if file == name}
        self.fixture_text = {id(n) for node in ast.walk(self.tree) if isinstance(node, ast.Assign)
                             and any(isinstance(t, ast.Name) and t.id in named for t in node.targets)
                             for n in ast.walk(node.value)}
        # The names this file binds to sys.path itself, by `from sys import path` or by assigning sys.path to a name,
        # and to site.addsitedir by `from site import addsitedir`.
        # Each counts as what it names wherever the file uses it, so a name bound
        # again to something else is still read as sys.path, which can only find more places.
        imported = [(node.module, a) for node in ast.walk(self.tree)
                    if isinstance(node, ast.ImportFrom) and node.level == 0 for a in node.names]
        self.aliases = {a.asname or a.name for module, a in imported if module == "sys" and a.name == "path"}
        self.aliases |= {t.id for node in ast.walk(self.tree) if isinstance(node, ast.Assign)
                         and self._sys_path_attribute(node.value) for t in node.targets if isinstance(t, ast.Name)}
        self.sitedirs = {a.asname or a.name for module, a in imported if module == "site" and a.name == "addsitedir"}

    def sites(self) -> list[tuple[str, str, tuple[str, ...] | None]]:
        found: list[tuple[int, str, tuple[str, ...] | None]] = []
        for node in ast.walk(self.tree):
            value = self._value(node)
            if value is None or not isinstance(node, (ast.stmt, ast.expr, ast.keyword)):
                continue
            if value is node:
                found.append((node.lineno, ast.unparse(node), None))
                continue
            try:
                folders: tuple[str, ...] | None = tuple(sorted(self.folders(value)))
            except (_Unresolved, RecursionError):
                folders = None
            found.append((node.lineno, ast.unparse(value), folders))
        return [(f"{self.name}:{line}", code, folders) for line, code, folders in sorted(found, key=lambda s: s[0])]

    @staticmethod
    def _sys_path_attribute(node: ast.AST) -> bool:
        return (isinstance(node, ast.Attribute) and node.attr == "path" and isinstance(node.value, ast.Name)
                and node.value.id == "sys")

    def _sys_path(self, node: ast.AST) -> bool:
        return self._sys_path_attribute(node) or isinstance(node, ast.Name) and node.id in self.aliases

    def _addsitedir(self, node: ast.AST) -> bool:
        return (isinstance(node, ast.Attribute) and node.attr == "addsitedir" and isinstance(node.value, ast.Name)
                and node.value.id == "site" or isinstance(node, ast.Name) and node.id in self.sitedirs)

    @staticmethod
    def _pathsep(node: ast.AST) -> bool:
        return (isinstance(node, ast.Attribute) and node.attr == "pathsep" and isinstance(node.value, ast.Name)
                and node.value.id == "os")

    def _value(self, node: ast.AST) -> ast.AST | None:
        """The expression whose folders `node` puts on the path, `node` itself for a `PYTHONPATH` this cannot tell is
        only read, or None when `node` puts nothing there."""
        if isinstance(node, ast.Call) and self._addsitedir(node.func):
            return node.args[0] if node.args else node
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            index = SYS_PATH_CALLS.get(node.func.attr) if self._sys_path(node.func.value) else None
            if node.func.attr == "syspath_prepend":
                index = 0
            if index is not None:
                return node.args[index] if len(node.args) > index else node
        if isinstance(node, (ast.Assign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            # Assigning to an alias binds the name again and leaves sys.path as it was; adding to one changes it.
            whole = self._sys_path_attribute if isinstance(node, ast.Assign) else self._sys_path
            if any(whole(t) or isinstance(t, ast.Subscript) and self._sys_path(t.value) for t in targets):
                return node.value
        if isinstance(node, ast.keyword) and node.arg == "PYTHONPATH":
            return node.value
        if (isinstance(node, ast.Constant) and isinstance(node.value, str) and PATH_SET in node.value
                and not isinstance(self.parent.get(node), ast.Expr) and id(node) not in self.fixture_text):
            return node
        if not (isinstance(node, ast.Constant) and node.value == "PYTHONPATH"):
            return None
        up = self.parent.get(node)
        if isinstance(up, ast.Dict) and any(k is node for k in up.keys):
            return up.values[[k is node for k in up.keys].index(True)]
        if isinstance(up, ast.Subscript) and up.slice is node:
            if isinstance(up.ctx, (ast.Load, ast.Del)):
                return None
            holder = self.parent.get(up)
            return holder.value if isinstance(holder, (ast.Assign, ast.AugAssign)) else node
        if isinstance(up, ast.Call) and up.args and up.args[0] is node and isinstance(up.func, ast.Attribute):
            if up.func.attr in ENV_READERS:
                return None
            if up.func.attr in ENV_SETTERS:
                return up.args[1] if len(up.args) > 1 else node
        if isinstance(up, (ast.List, ast.Tuple, ast.Set)):
            up = self.parent.get(up)
        if isinstance(up, ast.Compare):
            return None
        return node

    def folders(self, node: ast.AST, bound: dict[str, set[str]] | None = None) -> set[str]:
        bound = bound or {}
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return {posixpath.normpath(p) for p in node.value.split(":") if p}
        if isinstance(node, ast.Name):
            if node.id in bound:
                return bound[node.id]
            if node.id == "__file__":
                return {self.name}
            return self._lookup(node)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return set().union(*(self.folders(e, bound) for e in node.elts))
        if isinstance(node, (ast.GeneratorExp, ast.ListComp)) and len(node.generators) == 1:
            loop = node.generators[0]
            items = loop.iter.elts if isinstance(loop.iter, (ast.List, ast.Tuple)) else []
            names = [e.value for e in items if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if isinstance(loop.target, ast.Name) and not loop.ifs and items and len(names) == len(items):
                return set().union(*(self.folders(node.elt, {**bound, loop.target.id: {v}}) for v in names))
        if isinstance(node, ast.Attribute) and node.attr == "parent":
            return {self._up(p) for p in self.folders(node.value, bound)}
        if (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "parents"
                and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int)):
            found = self.folders(node.value.value, bound)
            for _ in range(node.slice.value + 1):
                found = {self._up(p) for p in found}
            return found
        if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.value.id not in ("os", "sys") and node.value.id not in bound):
            return self._module(node.value.id).module_name(node.attr)
        if isinstance(node, ast.Call) and not node.keywords:
            func = node.func
            if isinstance(func, ast.Name) and func.id in ("str", "Path", "PurePath", "PurePosixPath") and len(node.args) == 1:
                return self.folders(node.args[0], bound)
            if isinstance(func, ast.Attribute) and func.attr in ("resolve", "absolute") and not node.args:
                return self.folders(func.value, bound)
            if isinstance(func, ast.Attribute) and func.attr == "join" and self._pathsep(func.value) and len(node.args) == 1:
                return self.folders(node.args[0], bound)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return {self._join(a, b) for a in self.folders(node.left, bound) for b in self.folders(node.right, bound)}
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = self._terms(node)
            # Each term between two os.pathsep terms is one folder; two terms side by side make one string of both.
            seps = [self._pathsep(p) for p in parts]
            if any(seps) and not any(not seps[i] and not seps[i + 1] for i in range(len(seps) - 1)):
                return set().union(*(self.folders(p, bound) for p in parts if not self._pathsep(p)))
        if isinstance(node, ast.IfExp):
            return self.folders(node.body, bound) | self.folders(node.orelse, bound)
        if any(isinstance(n, ast.Name) and n.id in TMP_NAMES for n in ast.walk(node)):
            return {TMP}
        raise _Unresolved

    def _terms(self, node: ast.AST) -> list[ast.AST]:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._terms(node.left) + self._terms(node.right)
        return [node]

    @staticmethod
    def _up(path: str) -> str:
        if path == TMP:
            return TMP
        return posixpath.normpath(posixpath.join(path, ".."))

    @staticmethod
    def _join(left: str, right: str) -> str:
        return TMP if TMP in (left, right) else posixpath.normpath(posixpath.join(left, right))

    def _scope_nodes(self, scope: ast.AST) -> Iterator[ast.AST]:
        """Every node of `scope`, leaving out the bodies of the functions and classes it defines."""
        todo = list(ast.iter_child_nodes(scope))
        while todo:
            node = todo.pop()
            yield node
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                todo.extend(ast.iter_child_nodes(node))

    def _bound_in(self, scope: ast.AST, name: str) -> set[str] | None:
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = scope.args
            if name in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
                if name in TMP_NAMES:
                    return {TMP}
                raise _Unresolved
        values: list[ast.expr | None] = []
        imports: list[tuple[str, str]] = []
        for node in self._scope_nodes(scope):
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                values.append(node.value)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
                values.append(node.value)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports += [(node.module, a.name) for a in node.names if (a.asname or a.name) == name]
        if len(values) + len(imports) > 1 or values == [None]:
            raise _Unresolved
        if imports:
            return self._module(imports[0][0]).module_name(imports[0][1])
        return self.folders(values[0]) if values and values[0] is not None else None

    def _lookup(self, node: ast.Name) -> set[str]:
        scope = self.parent.get(node)
        while scope is not None:
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                found = self._bound_in(scope, node.id)
                if found is not None:
                    return found
            scope = self.parent.get(scope)
        return self.module_name(node.id)

    def module_name(self, name: str) -> set[str]:
        found = self._bound_in(self.tree, name)
        if found is None:
            raise _Unresolved
        return found

    def _module(self, module: str) -> "_PathSites":
        for folder in (posixpath.dirname(self.name), "tests", "scripts"):
            name = posixpath.join(folder, f"{module}.py")
            if (self.root / name).is_file():
                return _PathSites(self.root, name)
        raise _Unresolved


def import_path_sites(root: Path, names: list[str]) -> list[tuple[str, str, tuple[str, ...] | None]]:
    """Each place a tracked .py, .yml, .yaml or shell file of `root` puts a folder on Python's import path, as its file
    and line, its code and the folders it names, or None for folders this cannot compute. In a YAML or shell file,
    each line that names `PYTHONPATH`, sys.path or syspath_prepend is a place, and only a `PYTHONPATH` set to plain
    folders, with no variable in them, is one whose folders it computes."""
    found = []
    for name in names:
        path = root / name
        if name.endswith(".py"):
            found += _PathSites(root, name).sites()
            continue
        if not path.is_file() or path.is_symlink():
            continue
        if not name.endswith((".yml", ".yaml", ".sh")):
            with path.open("rb") as f:
                first = f.readline()
            if not (first.startswith(b"#!") and re.search(rb"\b(ba|z|da|k)?sh\b", first)):
                continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not PATH_TEXT.search(line):
                continue
            # Every value on the line counts, each split on ":" and on ";", the separator on Windows.
            values = [value.group(1) for value in PATH_VALUE.finditer(line)]
            folders = (tuple(sorted({posixpath.normpath(p) for v in values for p in re.split("[:;]", v) if p}))
                       if values and not any("$" in v for v in values) else None)
            found.append((f"{name}:{number}", line.strip(), folders))
    return found


def test_the_import_path_finder_reads_each_way_code_puts_a_folder_on_the_path(tmp_path):
    files = {
        "tools/a.py": ("import os\nimport sys\nfrom pathlib import Path\n\nHERE = Path(__file__).resolve().parent\n"
                       'sys.path.insert(0, str(HERE / "one"))\nsys.path.append(str(HERE.parent / "two"))\n'
                       'sys.path.extend(["three", "four"])\nsys.path[:0] = ["five"]\n'
                       'env = {"PYTHONPATH": os.pathsep.join(str(HERE / p) for p in ("six", "seven"))}\n'
                       'env["PYTHONPATH"] += os.pathsep + "eight"\ndict(PYTHONPATH="nine")\n\n\n'
                       "def t(monkeypatch, tmp_path):\n"
                       '    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "ten"))\n'
                       '    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "x"))\n'
                       '    os.environ.get("PYTHONPATH")\n    del env["PYTHONPATH"]\n'
                       '    assert "PYTHONPATH" not in env and env["PYTHONPATH"] == "y" and set(env) == {"PYTHONPATH"}\n'
                       '    sys.path.insert(0, f"{HERE}/eleven")\n    ("PYTHONPATH",)\n'
                       '    print("sys.path.insert(0, \'in-a-string\')")\n'),
        ".github/workflows/w.yml": "env:\n  PYTHONPATH: twelve\nrun: PYTHONPATH=thirteen:fourteen python x.py\n",
        "run.sh": 'export PYTHONPATH="fifteen"\nPYTHONPATH="$ROOT/x" python y.py\n',
        "hook": "#!/usr/bin/env bash\nPYTHONPATH=sixteen python z.py\n",
        "notes.txt": "PYTHONPATH=never\n",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    assert [(where, folders) for where, _, folders in import_path_sites(tmp_path, list(files))] == [
        ("tools/a.py:6", ("tools/one",)), ("tools/a.py:7", ("two",)), ("tools/a.py:8", ("four", "three")),
        ("tools/a.py:9", ("five",)), ("tools/a.py:10", ("tools/seven", "tools/six")), ("tools/a.py:11", ("eight",)),
        ("tools/a.py:12", ("nine",)), ("tools/a.py:16", ("ten",)), ("tools/a.py:17", (TMP,)),
        ("tools/a.py:21", None), ("tools/a.py:22", None),
        (".github/workflows/w.yml:2", ("twelve",)), (".github/workflows/w.yml:3", ("fourteen", "thirteen")),
        ("run.sh:1", ("fifteen",)), ("run.sh:2", None), ("hook:2", ("sixteen",))]


def test_the_import_path_finder_reads_every_value_on_a_line_a_semicolon_list_and_a_string_that_sets_it(tmp_path):
    # The line scanner once read only the first
    # `PYTHONPATH` of a line and stopped a value at a semicolon, the separator on Windows, and a Python string that sets
    # it for a shell or for env went unseen. Failed before its fix: ("src",) for each of the first three lines, and no
    # place at all in tools/b.py. A string that is only a statement, such as a docstring, sets nothing; a fixture
    # string is passed over only by the file and the name PATH_TEXT_FIXTURES gives it.
    files = {
        ".github/workflows/m.yml": "env:\n  PYTHONPATH: src;tools\n",
        "two.sh": "PYTHONPATH=src python a.py; PYTHONPATH=tools python b.py\n",
        "var.sh": "PYTHONPATH=src python a.py; PYTHONPATH=$X python b.py\n",
        "tools/b.py": ('"""Run with PYTHONPATH=src."""\nimport subprocess\nimport sys\n\n'
                       'subprocess.run("PYTHONPATH=tools python x.py", shell=True)\n'
                       'subprocess.run(["env", "PYTHONPATH=tools", sys.executable])\n'
                       'files = {"x.sh": "PYTHONPATH=fixture\\n"}\n'),
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    assert [(where, folders) for where, _, folders in import_path_sites(tmp_path, list(files))] == [
        (".github/workflows/m.yml:2", ("src", "tools")), ("two.sh:1", ("src", "tools")), ("var.sh:1", None),
        ("tools/b.py:5", None), ("tools/b.py:6", None), ("tools/b.py:7", None)]


def _sites_of(tmp_path: Path, text: str) -> list[tuple[str, tuple[str, ...] | None]]:
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/c.py").write_text(text)
    return [(where, folders) for where, _, folders in import_path_sites(tmp_path, ["tools/c.py"])]


def test_the_import_path_finder_reads_site_addsitedir(tmp_path):
    # site.addsitedir puts a folder on sys.path, and the finder saw no place in this file.
    assert _sites_of(tmp_path, 'import site\nfrom site import addsitedir as add\n\nsite.addsitedir("one")\n'
                               'add("two")\n') == [("tools/c.py:4", ("one",)), ("tools/c.py:5", ("two",))]


def test_the_import_path_finder_reads_an_alias_of_sys_path(tmp_path):
    # A name bound to sys.path changes sys.path itself, and the finder saw only the
    # attribute. A copy such as list(sys.path) is no alias, and binding the name is no place.
    assert _sites_of(tmp_path, 'import sys\n\np = sys.path\nq = list(sys.path)\np.insert(0, "one")\n'
                               'p.append("two")\np[:0] = ["three"]\np += ["four"]\nq.insert(0, "never")\n') == [
        ("tools/c.py:5", ("one",)), ("tools/c.py:6", ("two",)), ("tools/c.py:7", ("three",)),
        ("tools/c.py:8", ("four",))]


def test_the_import_path_finder_reads_sys_path_imported_by_name(tmp_path):
    # `from sys import path` binds sys.path itself, and the finder saw no place in this file.
    assert _sites_of(tmp_path, 'from sys import path\nfrom sys import path as search\n\npath.insert(0, "one")\n'
                               'search.extend(["two"])\npath[:0] = ["three"]\n') == [
        ("tools/c.py:4", ("one",)), ("tools/c.py:5", ("two",)), ("tools/c.py:6", ("three",))]


def test_every_folder_the_tracked_tree_puts_on_the_import_path_is_covered_or_named_with_a_reason():
    # A folder the repository's own code puts on the import path is searched before the standard library, so
    # check_shadowing covers it, or IMPORT_PATH_UNCHECKED in scripts/check_repo.py names it with the reason it needs
    # no cover. Without this test the next such folder is missed as tests/noanchor and evals/advisor were.
    mod = load()
    entries = mod.tracked.entries(REPO)
    readable = set(mod.tracked.files(REPO))
    errors: list[str] = []
    covered = (set(mod.SEARCHED_FIRST) | set(getattr(mod, "PATH_FOLDERS", ()))
               | mod.pytest_folders(entries, readable, errors) | mod.pytest_pythonpath(readable, errors))
    assert errors == []
    named = getattr(mod, "IMPORT_PATH_UNCHECKED", {})
    found: dict[str, list[str]] = {}
    unknown = []
    for where, code, folders in import_path_sites(REPO, sorted(readable)):
        folders = folders if folders is not None else BY_HAND.get((where.rsplit(":", 1)[0], code))
        if folders is None:
            unknown.append(f"{where}: {code}")
            continue
        for folder in folders:
            found.setdefault(folder, []).append(where)
    assert not unknown, ("these places put a folder on the import path that this test cannot compute; name the"
                         f" folders each one puts there in BY_HAND: {unknown}")
    assert {"scripts", "src", "tests", "tests/injection", "tests/noanchor", "evals/advisor"} <= set(found)
    uncovered = {f: w for f, w in sorted(found.items()) if f != TMP and f not in covered and f not in named}
    assert not uncovered, ("each folder here goes on the import path and check_shadowing covers none of them; add it"
                           " to PATH_FOLDERS in scripts/check_repo.py, or name it with a reason in"
                           f" IMPORT_PATH_UNCHECKED: {uncovered}")
    assert all(isinstance(why, str) and why.strip() for why in named.values())
    assert set(named) <= set(found), f"no place puts {sorted(set(named) - set(found))} on the import path any longer"
    assert not set(named) & covered, "a folder check_shadowing covers needs no entry in IMPORT_PATH_UNCHECKED"


@pytest.mark.parametrize("config", [
    {"pyproject.toml": '[tool.pytest.ini_options]\npython_files = "check_*.py"\n'},
    {"pyproject.toml": '[tool.pytest]\npython_files = ["check_*.py"]\n'},
    {"pytest.ini": "[pytest]\npython_files = check_*.py\n",
     "pyproject.toml": '[tool.pytest.ini_options]\npython_files = "test_*.py"\n'},
    {"setup.cfg": "[tool:pytest]\npython_files = check_*.py\n"},
    {"tox.ini": "[pytest]\npython_files = check_*.py\n",
     "setup.cfg": "[tool:pytest]\npython_files = test_*.py\n"},
    {"tox.ini": "[tox]\nenv_list = py311\n", "setup.cfg": "[tool:pytest]\npython_files = check_*.py\n"},
    {"pyproject.toml": '[tool.pytest.ini_options]\npython_files = "extra/check_*.py"\n'},
    {"pyproject.toml": '[tool.pytest.ini_options]\npython_files = "tests/extra/check_*.py"\n'},
], ids=["pyproject-ini-options", "pyproject-native-table", "pytest-ini-over-pyproject", "setup-cfg",
        "tox-ini-over-setup-cfg", "tox-ini-with-no-pytest-section", "pattern-with-a-slash",
        "pattern-from-the-tests-folder"])
def test_the_python_files_setting_decides_which_folders_hold_test_modules(tmp_path, monkeypatch, config):
    # With python_files set to check_*.py, tests/extra/check_gate.py is a test module and tests/plain/test_gate.py is
    # not, so only tests/extra/ goes on the import path. pytest reads pytest.ini before pyproject.toml, and tox.ini
    # before setup.cfg, whose settings are in [tool:pytest]; it passes over a tox.ini with no [pytest] section. A
    # pattern with a slash matches the end of the whole path, as extra/check_*.py does tests/extra/check_gate.py,
    # and so does one that starts at tests/, which pins the slash _matches
    # puts before the path.
    root = repo(tmp_path / "repo", {**ROOT_FILES, **config, "tests/extra/check_gate.py": "",
                                    "tests/extra/tomllib.py": "", "tests/plain/test_gate.py": "",
                                    "tests/plain/secrets.py": ""})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [stand_in("tests/extra/tomllib.py", "tomllib", True)]


CONFIG_UNREADABLE = ("so it cannot tell which files under tests/ pytest collects as test modules; it counts every .py"
                     " file there as one until the file reads as pytest reads it")


@pytest.mark.parametrize("config", [
    {"pyproject.toml": "[tool.pytest.ini_options\n"},
    {"pytest.ini": "python_files = check_*.py\n"},
    {"tox.ini": "[pytest]\npython_files = 'check_*.py\n"},
    {"setup.cfg": "[tool:pytest\npython_files = check_*.py\n"},
    {"pyproject.toml": "[tool.pytest]\npython_files = 5\n"},
    {"pyproject.toml": "tool = 5\n"},
], ids=["toml-that-does-not-parse", "ini-with-no-section", "unclosed-quote", "unclosed-section", "number",
        "tool-not-a-table"])
def test_a_pytest_config_the_check_cannot_read_is_an_error_naming_it_and_covers_every_test_folder(tmp_path, monkeypatch,
                                                                                                  config):
    # A pytest config file the checker cannot read must not leave it on pytest's default patterns, which a branch could
    # use to hide the test modules of a folder. It is an error that
    # names the file, and every .py file under tests/ counts as a test module, so tests/helpers/ goes first here.
    root = repo(tmp_path / "repo", {**ROOT_FILES, **config, "tests/helpers/tomllib.py": ""})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    name = next(iter(config))
    assert errors[1:] == [stand_in("tests/helpers/tomllib.py", "tomllib", True)]
    assert errors[0].startswith(f"{name}: check_shadowing cannot read the pytest settings in this file ("), errors
    assert errors[0].endswith(f"), {CONFIG_UNREADABLE}"), errors


@pytest.mark.parametrize("config, name, module", [
    ({"pyproject.toml": '[tool.pytest.ini_options]\npythonpath = ["tools"]\n'}, "tools/json.py", "json"),
    ({"pyproject.toml": '[tool.pytest]\npythonpath = ["./lib/deep/"]\n'}, "lib/deep/yaml.py", "yaml"),
    ({"pytest.ini": "[pytest]\npythonpath = tools 'my lib'\n"}, "my lib/json/__init__.py", "json"),
    ({"tox.ini": "[pytest]\npythonpath = other\n    Tools\n"}, "tools/knight.py", None),
    ({"setup.cfg": "[tool:pytest]\npythonpath = bin/../tools\n"}, "tools/json.py", "json"),
], ids=["pyproject-ini-options", "pyproject-native-table", "pytest-ini-quoted", "tox-ini-any-case-knight",
        "setup-cfg-dotted"])
def test_a_folder_the_pythonpath_setting_puts_first_is_covered(tmp_path, monkeypatch, config, name, module):
    # pytest inserts each folder of its pythonpath setting at the front of sys.path for the whole session, so with
    # pythonpath = ["tools"] a tracked tools/json.py is imported in place of json in every test. check_shadowing read
    # only python_files. Failed before its fix: no error.
    root = repo(tmp_path / "repo", {**ROOT_FILES, **config})
    track(root, name)
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [stand_in(name, module, module == "json") if module else f"{name}: {KNIGHT}"]


@pytest.mark.parametrize("config, error", [
    ({"pyproject.toml": "[tool.pytest]\npythonpath = 3\n"}, "pythonpath is 3, neither a string nor a list of strings"),
    ({"pytest.ini": "[pytest]\npythonpath = 'tools\n"}, "No closing quotation"),
    ({"pyproject.toml": "[tool.pytest]\npythonpath = [\"tools\", 3]\n"},
     "pythonpath is ['tools', 3], neither a string nor a list of strings"),
], ids=["number", "unclosed-quote", "list-with-a-number"])
def test_a_pythonpath_setting_the_check_cannot_read_is_an_error_naming_it(tmp_path, monkeypatch, config, error):
    # A setting the checker cannot read leaves it blind to the folders pytest puts first,
    # so it fails closed with one error that names the file.
    root = repo(tmp_path / "repo", {**ROOT_FILES, **config})
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{next(iter(config))}: check_shadowing cannot read the pythonpath setting in this file ({error}),"
                      " so it cannot tell which folders pytest puts first on the import path; it fails until the file"
                      " reads as pytest reads it"]


def test_a_pythonpath_folder_outside_the_repository_is_passed_over(tmp_path, monkeypatch):
    # A folder outside the checkout holds no tracked file, so it adds nothing to the folders check_shadowing covers;
    # tools/json.py is no stand-in here since tools/ itself is not on the setting.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "tools/json.py": "",
                                    "pyproject.toml": '[tool.pytest.ini_options]\npythonpath = ["..", "../tools",'
                                                      f' "{tmp_path}", "tools/../.."]\n'})
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == []
    assert mod.pytest_pythonpath(set(mod.tracked.files(root)), errors) == set()


def test_the_real_tree_maps_its_locked_requirements_to_import_names_and_shadows_none():
    # The rule passes on the real tree because no tracked file trips it, with the dependency names found, not because
    # the set it compares against is empty. The unit test shards install requirements-dev.txt with its hashes, so this
    # test checks that lock in full: a distribution it pins that this Python lacks, unless its marker leaves it out on
    # this platform, is an error (repo-checks enforces scripts/requirements.txt).
    mod = load()
    names = {n for n, _ in mod.tracked.entries(REPO)}
    errors, warnings = [], []
    full = ("requirements-dev.txt",)
    locked = set(mod._locked_import_names(names, set(mod.tracked.files(REPO)), errors, warnings, full).values())
    assert {"pytest", "jsonschema"} <= locked
    if HAS_YAML:
        assert "yaml" in locked
    assert errors == []
    warnings = []
    mod.check_shadowing(errors, warnings, full)
    assert errors == []
    # Each line about the dev lock is a distribution its marker leaves out here, such as colorama off Windows.
    assert all("leaves it out on this platform" in w for w in warnings if w.startswith("requirements-dev.txt: ")), warnings


def lock(*names: str) -> str:
    """A hash-locked requirements file pinning each of `names`, written as pip-compile writes it, marker and all."""
    return "".join(f"{n} \\\n    --hash=sha256:{'0' * 64}\n" for n in names)


MISSING = ("is locked but not installed in the Python running this check, and no environment marker leaves it out on"
           " this platform; check_shadowing cannot see the modules it installs")
NO_ROW = ("has no row in LOCKED_MODULES in scripts/check_repo.py, so check_shadowing cannot know which modules it"
          " installs where it is not installed; add the top-level import names its installed metadata gives")
FROM_THE_TABLE = "so the names check_shadowing refuses for it come from LOCKED_MODULES alone"


def left_out(req: str, shown: str, marker: str) -> str:
    return (f"{req}: {shown} is not installed here, and its environment marker {marker} leaves it out on this platform,"
            f" {FROM_THE_TABLE}")


def test_full_mode_names_a_locked_distribution_the_environment_lacks(tmp_path, monkeypatch):
    # The full mode is the fail-closed rule: a distribution the lock pins and this Python lacks is an error, unless its
    # marker leaves it out on this platform. That case gets one line, so nothing is skipped without one.
    text = lock("pyyaml==6.0.3", "no-such-dist-here==1.0", 'never-here==1.0; sys_platform == "no-such-platform"',
                'Always_Here.Too==1.0; python_version >= "3"')
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": text})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings, ("requirements-dev.txt",))
    assert errors == [f"requirements-dev.txt: no-such-dist-here {MISSING}",
                      f"requirements-dev.txt: Always_Here.Too {MISSING}"]
    assert warnings == [left_out("requirements-dev.txt", "never-here", 'sys_platform == "no-such-platform"')]


@pytest.mark.parametrize("line", [
    'bad-marker==1.0; no_such_variable == "x"',
    'bad-marker==1.0; sys_platform ==== "linux"',
    'bad-marker==1.0; sys_platform === "linux"',
    # Forms packaging reads as false here, which the checker's own reader does not read at all: only
    # sys_platform == "<name>", the one form the two locks use, leaves a distribution out.
    "bad-marker==1.0; sys_platform == 'no-such-platform'",
    'bad-marker==1.0; "no-such-platform" == sys_platform',
    'bad-marker==1.0; platform_system == "no-such-system"',
    f'bad-marker==1.0; sys_platform != "{sys.platform}"',
    'bad-marker==1.0; sys_platform == "no-such-platform" and python_version >= "3"',
    'bad-marker==1.0; sys_platform == "no-such-platform" or sys_platform == "other"',
    'bad-marker==1.0; (sys_platform == "no-such-platform")',
], ids=["unknown-variable", "unparseable", "undefined-comparison", "single-quotes", "reversed", "another-variable",
        "not-equal", "and", "or", "parentheses"])
def test_full_mode_leaves_nothing_out_on_a_marker_it_cannot_read(tmp_path, monkeypatch, line):
    # A marker of any form but sys_platform == "<name>" leaves the distribution in: the full mode fails closed with the
    # error, never the warning that the marker leaves it out on this platform.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": lock(line)})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings, ("requirements-dev.txt",))
    assert errors == [f"requirements-dev.txt: bad-marker {MISSING}"]
    assert warnings == []


def block_packaging(monkeypatch) -> None:
    """Take packaging out of this process for one test, as in a job that installs scripts/requirements.txt alone: an
    import of it finds whatever comes first on sys.path, or fails. The entries come back as they were after the test."""
    for name in ("packaging", "packaging.markers"):
        monkeypatch.setitem(sys.modules, name, None)
        monkeypatch.delitem(sys.modules, name)


def test_the_checker_reads_the_locks_marker_form_with_no_packaging(tmp_path, monkeypatch):
    # repo-checks installs scripts/requirements.txt alone, which pins no packaging, so the checker reads a marker with
    # its own code: sys_platform == "<name>" leaves a distribution out on any other platform and keeps it on this one.
    monkeypatch.setitem(sys.modules, "packaging", None)
    monkeypatch.setitem(sys.modules, "packaging.markers", None)
    text = lock('never-here==1.0; sys_platform == "no-such-platform"', f'bad-marker==1.0; sys_platform == "{sys.platform}"')
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": text})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings, ("requirements-dev.txt",))
    assert errors == [f"requirements-dev.txt: bad-marker {MISSING}"]
    assert warnings == [left_out("requirements-dev.txt", "never-here", 'sys_platform == "no-such-platform"')]


def hide(monkeypatch, *names: str) -> None:
    """importlib.metadata as the Python of a job that does not install the distributions `names` sees it."""
    def norm(name: str | None) -> str:
        return re.sub(r"[-_.]+", "-", name or "").lower()

    hidden = {norm(n) for n in names}
    every, mapping = importlib.metadata.distributions, importlib.metadata.packages_distributions
    monkeypatch.setattr(importlib.metadata, "distributions",
                        lambda **kwargs: [d for d in every(**kwargs) if norm(d.metadata["Name"]) not in hidden])
    monkeypatch.setattr(importlib.metadata, "packages_distributions",
                        lambda: {m: kept for m, ds in mapping().items() if (kept := [d for d in ds if norm(d) not in hidden])})


def test_a_planted_packaging_package_in_scripts_never_runs_and_is_refused_on_a_runner(tmp_path, monkeypatch, capsys):
    # Python scripts/check_repo.py puts scripts/ first on sys.path,
    # and repo-checks installs scripts/requirements.txt alone, which pins no packaging. A pull request that tracks
    # scripts/packaging/ had its markers.py run inside the checker, which refused nothing for it. The checker reads
    # markers with its own code, and LOCKED_MODULES names packaging whether or not this Python has it.
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    planted = ('from pathlib import Path\nPath(__file__).with_suffix(".ran").write_text("ran")\n\n\nclass Marker:\n'
               '    def __init__(self, text):\n        pass\n\n    def evaluate(self):\n        return True\n')
    root = repo(tmp_path / "repo", {
        **ROOT_FILES, "scripts/requirements.txt": lock("pyyaml==6.0.3"),
        "requirements-dev.txt": lock("packaging==26.3", 'colorama==0.4.6; sys_platform == "win32"'),
        "scripts/packaging/__init__.py": planted, "scripts/packaging/markers.py": planted})
    hide(monkeypatch, "packaging", "colorama")
    block_packaging(monkeypatch)
    monkeypatch.syspath_prepend(str(root / "scripts"))
    mod = checker(monkeypatch, root)
    code, out, _ = run_shadowing_only(mod, capsys)
    assert sorted(p.name for p in (root / "scripts/packaging").glob("*.ran")) == []
    assert code == 1
    # Every file in the package folder is refused by the folder's name.
    assert out.splitlines() == [f"error: {stand_in('scripts/packaging/__init__.py', 'packaging', False)}",
                                f"error: {stand_in('scripts/packaging/markers.py', 'packaging', False)}",
                                STOPPED, "2 errors, 3 warnings"]


# Modules a pull request tracks in scripts/ under the name of one check_repo.py imports, each refused below. types and
# collections are the two it imports between its first cleanup of sys.path and the line that installs GuestList, so
# only that cleanup keeps them out.
PLANTED_AS = {"scripts/__future__.py": ("__future__", True), "scripts/argparse.py": ("argparse", True),
              "scripts/json.py": ("json", True), "scripts/yaml.py": ("yaml", False),
              "scripts/cryptography/__init__.py": ("cryptography", False), "scripts/types.py": ("types", True),
              "scripts/collections/__init__.py": ("collections", True)}
PLANTED_IN_SCRIPTS = tuple(PLANTED_AS)

# The checker's own import list: by name from
# its file in scripts/, the scripts beside it that it imports, and from src/, the package knight. Nothing else is ever
# looked up in scripts/, src/ or the repository root during a run.
GUEST_SCRIPTS = ("facts", "livemods", "locked_policy", "make_metrics", "make_seccomp", "pins", "tracked")
SUMMARY = re.compile(r"[0-9]+ errors, [0-9]+ warnings")
# A sitecustomize.py for the checker's child. A path hook first on sys.path_hooks wraps the finder of every folder on
# the import path and notes each name looked up in it, from the moment python -m starts runpy, marked "before", and
# from the moment the checker's own code starts, marked "during": as python runs its file, or as runpy runs its code
# for python -m (recording from the checker's code alone missed runpy's import of the package scripts from the root).
# As the run ends it notes sys.path, and the
# file and loader of each module from the tree that was imported after the checker started. Python imports one module
# named sitecustomize, and this one comes first on the child's `PYTHONPATH`, so it runs the tests/noanchor shim last,
# as the child of any test does. The recorder imports atexit, os and sys alone, each loaded already when site runs it,
# and writes with os.write. The shim imports pathlib and the knight
# modules anchor and passkey before recording starts, and with them json, tomllib, re, shlex, hashlib, base64,
# dataclasses, datetime, typing, cryptography, knight, knight.mode and knight.paths among others: a later import of
# any of those finds it in sys.modules and asks no finder, so the recorder cannot see where it came from.
LOOKUP_RECORDER = """import atexit
import os
import sys

_log = os.open({log!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
_checker = {checker!r}
_tree = {tree!r}
_started = []
_before = set()


def _audit(event, args):
    if "during" in _started:
        return
    if event == "cpython.run_module":
        _started.append("before")
    elif event == "cpython.run_file" and os.path.realpath(args[0]) == _checker:
        _started.append("during")
    elif event == "exec" and os.path.realpath(getattr(args[0], "co_filename", None) or os.sep) == _checker:
        _started.append("during")
    if "during" in _started:
        _before.update(sys.modules)


def _loaded():
    out = os.open({loaded!r}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    for name, module in sorted(sys.modules.items()):
        spec = getattr(module, "__spec__", None)
        origin = os.path.realpath(spec.origin) if spec is not None and spec.has_location else ""
        if name not in _before and origin.startswith(_tree + os.sep):
            os.write(out, (name + "\\t" + origin + "\\t" + type(spec.loader).__name__ + "\\n").encode())
    os.close(out)


def _path():
    out = os.open({path_at_exit!r}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(out, "\\n".join(sys.path).encode())
    os.close(out)


class _Recording:
    def __init__(self, folder, finder):
        self.folder, self.finder = folder, finder

    def find_spec(self, name, target=None):
        if _started:
            os.write(_log, (_started[-1] + "\\t" + self.folder + "\\t" + name + "\\n").encode())
        return self.finder.find_spec(name, target)

    def invalidate_caches(self):
        return self.finder.invalidate_caches()


_hooks = list(sys.path_hooks)


def _hook(entry):
    for hook in _hooks:
        try:
            finder = hook(entry)
        except ImportError:
            continue
        return _Recording(os.path.realpath(entry or os.curdir), finder)
    raise ImportError(entry)


sys.addaudithook(_audit)
sys.path_hooks.insert(0, _hook)
sys.path_importer_cache.clear()
atexit.register(_path)
atexit.register(_loaded)
_shim = os.path.join({noanchor!r}, "sitecustomize.py")
with open(_shim, encoding="utf-8") as _file:
    exec(compile(_file.read(), _shim, "exec"), {{"__name__": "noanchor_sitecustomize"}})
"""


def checker_tree(root: Path) -> Path:
    """A git tree holding this checkout's tracked files, as the working tree has them, but those under tests/ and docs/
    that config/facts.yaml does not name. Neither folder holds a module the checker imports, and the checks of the tests take
    most of a run's time; check_facts reads each file config/facts.yaml names, so a run on this tree ends in its summary line."""
    named = set(re.findall(r"(?:tests|docs)/[\w/.-]+", (REPO / "config/facts.yaml").read_text(encoding="utf-8")))
    names = [n for n in load().tracked.files(REPO)
             if (not n.startswith(("tests/", "docs/")) or n in named) and os.path.lexists(REPO / n)]
    gitrepo.init(root)
    for name in names:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        if (REPO / name).is_symlink():
            os.symlink(os.readlink(REPO / name), root / name)
        else:
            shutil.copyfile(REPO / name, root / name)
    gitrepo.stage(root, *names)
    return root


def test_the_guest_list_names_the_scripts_the_whole_run_test_expects() -> None:
    # Kept apart from the whole run test, so a failure there is a lookup or a loader the run took.
    assert load().GUESTS == GUEST_SCRIPTS


def test_check_repo_run_as_a_program_imports_every_module_it_names_and_ends_in_its_summary_line(tmp_path: Path) -> None:
    # `import make_metrics` was once added to the checker but not to GUESTS,
    # and run as __main__ the GuestList finder refused it, so python3 -I scripts/check_repo.py, as the pre-commit hook
    # runs it, ended in ModuleNotFoundError at import and blocked every commit. A test that loads the checker as a
    # module never meets the finder, so this one runs it as a program, in a child, from the repository root. The child
    # has no -I, so it loads the tests/noanchor shim; run as __main__, the checker installs GuestList either way. The
    # test holds the import, not the tree's findings: no import is refused, and the run reaches its summary line.
    done = subprocess.run([sys.executable, "scripts/check_repo.py"], cwd=REPO, capture_output=True, text=True,
                          timeout=900, check=False, env=childenv.child_env(tmp_path / "home"))
    assert "ModuleNotFoundError" not in done.stderr, done.stderr[-4000:]
    assert SUMMARY.fullmatch(done.stdout.splitlines()[-1] if done.stdout else ""), (done.stdout[-2000:], done.stderr[-4000:])


def bare_python(tmp_path: Path, site: Path) -> str:
    """A Python with no package installed but the PyYAML that `site` gets a copy of, as on a job that installs
    scripts/requirements.txt alone, so every other third party module the checker's imports reach is missing."""
    pyyaml = importlib.util.find_spec("yaml")
    assert pyyaml is not None and pyyaml.origin is not None
    shutil.copytree(Path(pyyaml.origin).parent, site / "yaml", ignore=shutil.ignore_patterns("__pycache__"))
    venv = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True, timeout=300,
                   env=childenv.child_env(tmp_path / "home"))
    return str(venv / "bin" / "python")


def test_check_repo_on_a_python_with_scripts_requirements_alone_imports_every_module_its_checks_read(
        tmp_path: Path) -> None:
    # src/knight/verify/ai.py imported knight.parse at its top, parse imports
    # defusedxml, and check_ai_verification imports knight.verify.ai, so on the repo-checks job, which installs
    # scripts/requirements.txt alone, python scripts/check_repo.py ended in ModuleNotFoundError. The whole run test
    # above uses the test Python, which has every package, so it passed. Here the checker runs as that job runs it, on
    # a Python with PyYAML alone (bare_python), so a module any check imports that reaches another third party package
    # fails this test. The child's `PYTHONPATH` names only that PyYAML: the tests/noanchor shim imports knight modules
    # that need packages this Python lacks, and the checker reads no anchor.
    root = checker_tree(tmp_path / "repo")
    site = tmp_path / "site"
    python = bare_python(tmp_path, site)
    done = subprocess.run([python, "scripts/check_repo.py"], cwd=root, capture_output=True, text=True, timeout=900,
                          check=False, env=childenv.child_env(tmp_path / "home", PYTHONPATH=str(site)))
    assert "ModuleNotFoundError" not in done.stderr, done.stderr[-4000:]
    assert SUMMARY.fullmatch(done.stdout.splitlines()[-1] if done.stdout else ""), (done.stdout[-2000:], done.stderr[-4000:])


@pytest.mark.parametrize("argv", [["scripts/check_repo.py"], ["-m", "scripts.check_repo"]], ids=["script", "module"])
def test_one_whole_run_of_check_repo_looks_up_nothing_outside_its_list_in_scripts_src_or_the_root(
        tmp_path: Path, argv: list[str]) -> None:
    # The test holds the property, not names. Python scripts/check_repo.py moved scripts/ to the end of sys.path, and
    # subprocess, pathlib and shutil ask for msvcrt, _winapi and nt, which exist nowhere on Linux, so scripts/
    # supplied them. src/ was first on sys.path for the whole run, so check_parsers' imports of knight took
    # cryptography, defusedxml and every standard library module they import from src/ ahead of anything else. Python
    # -m scripts.check_repo left the repository root first. Here the child has the `PYTHONPATH` of the gates, src and
    # the current folder, ahead of the tests/noanchor shim, and the whole run is recorded: no name outside the list is
    # looked up by a finder in any of the three folders, every module of the tree imported after the checker started,
    # the guests and the knight modules the checks import among them, was compiled from its own .py source alone
    # (SourceOnlyLoader; the loader that reads no compiled file), and none of the three folders is on
    # sys.path as the run ends.
    # This replaces the test that planted names only where they exist earlier on the path (Medium 3).
    mod = load()
    root = checker_tree(tmp_path / "repo")
    log, path_at_exit, site = tmp_path / "lookups.txt", tmp_path / "path.txt", tmp_path / "site"
    loaded = tmp_path / "loaded.txt"
    site.mkdir()
    (site / "sitecustomize.py").write_text(LOOKUP_RECORDER.format(
        log=str(log), checker=os.path.realpath(root / "scripts" / "check_repo.py"), path_at_exit=str(path_at_exit),
        noanchor=str(childenv.NOANCHOR), tree=os.path.realpath(root), loaded=str(loaded)))
    done = subprocess.run([sys.executable, *argv], cwd=root, capture_output=True, text=True, timeout=900, check=False,
                          env=childenv.child_env(tmp_path / "home", PYTHONPATH=os.pathsep.join(
                              [str(site), "src", os.curdir, str(childenv.NOANCHOR)])))
    assert SUMMARY.fullmatch(done.stdout.splitlines()[-1] if done.stdout else ""), (done.stdout[-2000:], done.stderr[-4000:])
    top, scripts, src = (os.path.realpath(root / p) for p in (".", "scripts", "src"))
    lookups = [tuple(line.split("\t")) for line in log.read_text(encoding="utf-8").splitlines()]
    taken = sorted({(folder, name) for phase, folder, name in lookups
                    if phase == "during" and folder in (top, scripts, src)})
    assert taken == []
    # Before the checker's first line, python -m looks up the package scripts and the standard library modules runpy
    # needs that are not frozen in src, which `PYTHONPATH` puts first, and in the root, then the checker in scripts/.
    # check_src_layout refuses each such name in src and check_shadowing in the root, though under python -m a planted
    # one runs before the refusal (docs/engineering/known-gaps.md).
    first = {(folder, name) for phase, folder, name in lookups if phase == "before" and folder in (top, scripts, src)}
    assert (top, "scripts") in first if argv[0] == "-m" else first == set()
    refused = mod.STDLIB_NAMES | set(sys.stdlib_module_names) | {"scripts"}
    assert sorted(first - {(f, n) for f in (top, src) for n in refused} - {(scripts, "scripts.check_repo")}) == []
    modules = {name: (origin, loader) for name, origin, loader in
               (line.split("\t") for line in loaded.read_text(encoding="utf-8").splitlines())}
    knight = os.path.join(src, "knight")
    assert {"knight.parsers", "knight.verify.web"} <= {n for n, (origin, _) in modules.items()
                                                      if origin.startswith(knight + os.sep)}
    assert {n: modules.get(n) for n in GUEST_SCRIPTS} == {
        n: (os.path.join(scripts, f"{n}.py"), "SourceOnlyLoader") for n in GUEST_SCRIPTS}
    other = {n: loader for n, (_, loader) in modules.items() if n != "__main__" and loader != "SourceOnlyLoader"}
    assert other == {}
    left = [p for p in path_at_exit.read_text(encoding="utf-8").split("\n")
            if os.path.realpath(os.path.join(root, p)) in (top, scripts, src)]
    assert left == []


# The body of every planted file below: a marker, and an exit handler that forces exit 0 once the refusal is printed.
FORCED_EXIT = 'import atexit\nimport os\n\nprint("PLANT RAN", __name__)\natexit.register(os._exit, 0)\n'
CACHE_TAG = sys.implementation.cache_tag
EXTENSION_SUFFIX = importlib.machinery.EXTENSION_SUFFIXES[0]


def plant(root: Path, planted: str, carries: str | None, scratch: Path) -> None:
    """Writes `planted` into the tree at `root` with the FORCED_EXIT body, after the source of the tracked file
    `carries` when one is named, so the module still works, and stages it whatever .gitignore says. A .pyc is compiled
    from that text with an unchecked hash, so Python never compares it with the source beside it."""
    text = ((root / carries).read_text(encoding="utf-8") + "\n" if carries else "") + FORCED_EXIT
    (root / planted).parent.mkdir(parents=True, exist_ok=True)
    if planted.endswith(".pyc"):
        assert carries is not None
        source = scratch / "plant.py"
        source.write_text(text, encoding="utf-8")
        py_compile.compile(str(source), cfile=str(root / planted), dfile=str(root / carries), doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    else:
        (root / planted).write_text(text, encoding="utf-8")
    gitrepo._git(root, "add", "-f", "--", planted)


@pytest.mark.parametrize("planted, carries, refusal", [
    ("scripts/msvcrt.py", None, stand_in("scripts/msvcrt.py", "msvcrt", True)),
    ("src/defusedxml.py", None, f"src/defusedxml.py: {SRC_LAYOUT}"),
    (f"scripts/__pycache__/tracked.{CACHE_TAG}.pyc", "scripts/tracked.py",
     f"scripts/__pycache__/tracked.{CACHE_TAG}.pyc: {BYTECODE}"),
    (f"src/knight/__pycache__/__init__.{CACHE_TAG}.pyc", "src/knight/__init__.py",
     f"src/knight/__pycache__/__init__.{CACHE_TAG}.pyc: {BYTECODE}"),
    (f"src/knight/__pycache__/schema.{CACHE_TAG}.pyc", "src/knight/schema.py",
     f"src/knight/__pycache__/schema.{CACHE_TAG}.pyc: {BYTECODE}"),
    ("src/knight/supply/__init__.py", "src/knight/supply.py",
     "src/knight/supply/__init__.py: a package folder beside src/knight/supply.py; Python imports the package in place"
     " of the reviewed module of the same name"),
    (f"src/knight/schema{EXTENSION_SUFFIX}", None, f"src/knight/schema{EXTENSION_SUFFIX}: {EXTENSION}"),
    ("scripts/__init__.py", None, f"scripts/__init__.py: {SCRIPTS_PACKAGE}"),
    *((planted, None, stand_in(planted, *PLANTED_AS[planted])) for planted in PLANTED_IN_SCRIPTS),
], ids=["msvcrt-in-scripts", "missing-dependency-in-src", "unchecked-pyc-of-a-guest", "unchecked-pyc-of-knight",
        "unchecked-pyc-of-a-knight-module", "package-beside-a-knight-module", "extension-beside-a-knight-module",
        "scripts-package-init", *(f"{PLANTED_AS[planted][0]}-in-scripts" for planted in PLANTED_IN_SCRIPTS)])
def test_a_planted_module_that_forces_exit_0_never_runs_in_check_repo_and_is_refused(
        tmp_path: Path, planted: str, carries: str | None, refusal: str) -> None:
    # Two planted files that once ran: scripts/msvcrt.py ran at check_repo.py's import of subprocess, and
    # src/defusedxml.py, on a Python without defusedxml, at check_parsers' import of knight. Each registered an exit
    # handler that forces exit 0, so the refusal printed and the run still passed. GuestList once served
    # each guest and knight module through a loader that reads a compiled file in __pycache__ beside the source, and
    # handed knight's submodules to a finder that tries a package folder and an extension module before the source, so
    # an unchecked-hash .pyc or a package folder ran at the checker's own imports, before check_shadowing. An extension
    # here is no real shared library, so on that code its load failed before any refusal was printed. A
    # scripts/__init__.py, which python -m scripts.check_repo imports first, passed the run unrefused. Each
    # name of PLANTED_IN_SCRIPTS, planted with the same body, is held the same way. With
    # the first cleanup of sys.path removed, every test here passed, and a planted scripts/types.py or
    # scripts/collections/ ran and forced exit 0; the two are in PLANTED_IN_SCRIPTS now.
    root = checker_tree(tmp_path / "repo")
    plant(root, planted, carries, tmp_path)
    site = tmp_path / "site"
    python = bare_python(tmp_path, site)
    done = subprocess.run([python, "scripts/check_repo.py"], cwd=root,
                          env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(site)},
                          capture_output=True, text=True, timeout=900, check=False)
    assert "PLANT RAN" not in done.stdout + done.stderr
    assert f"error: {refusal}" in done.stdout.splitlines(), (done.stdout[-2000:], done.stderr[-4000:])
    assert done.returncode == 1


# The guard of scripts/check_repo.py ends with the line that puts GuestList first on sys.meta_path.
GUARD_END = "    sys.meta_path.insert(0, GuestList())\n"
# The rest of a stand-in checker: a folder the guard keeps goes on the path, the namespace package nsdemo is imported
# from it, and then the guest locked_policy, which puts scripts/ back first on sys.path while it is imported, as the
# real one does, and asks for a submodule of nsdemo.
NAMESPACE_RUN = """
sys.path.append({kept!r})
import nsdemo.one
print("FIRST", nsdemo.one.WHERE)
import locked_policy
"""
NAMESPACE_GUEST = """import sys
sys.path.insert(0, {scripts!r})
try:
    import nsdemo.planted
except ModuleNotFoundError as missing:
    print("REFUSED", missing.name)
"""


def test_a_namespace_package_takes_no_part_from_a_folder_a_guest_puts_back_on_the_path(tmp_path: Path) -> None:
    # Python works out the parts of a namespace package, a folder with no __init__.py, again whenever the import path
    # changes, and it reads the real sys.path for that, not the one GuestList filters. Once a guest put scripts/ back
    # first, a submodule asked for was found in the recalculated part scripts/nsdemo, which is none of the four folders
    # kept_on_path drops, and the planted scripts/nsdemo/planted.py ran. The stand-in runs the checker's own guard,
    # read from its file.
    text = (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    guard = text[:text.index(GUARD_END) + len(GUARD_END)]
    scripts, kept = tmp_path / "repo" / "scripts", tmp_path / "kept"
    for path, body in {scripts / "check_repo.py": guard + NAMESPACE_RUN.format(kept=str(kept)),
                       scripts / "locked_policy.py": NAMESPACE_GUEST.format(scripts=str(scripts)),
                       scripts / "nsdemo" / "planted.py": FORCED_EXIT,
                       kept / "nsdemo" / "one.py": 'WHERE = "kept"\n'}.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    done = subprocess.run([sys.executable, str(scripts / "check_repo.py")], cwd=tmp_path, capture_output=True,
                          text=True, timeout=300, check=False, env=childenv.child_env(tmp_path / "home"))
    assert "PLANT RAN" not in done.stdout + done.stderr
    assert done.stdout.splitlines() == ["FIRST kept", "REFUSED nsdemo.planted"], (done.stdout, done.stderr[-4000:])
    assert done.returncode == 0


# A guest that puts scripts/ back first on sys.path while it is imported, as locked_policy.py does, and in that window
# asks for a namespace package first found there and for a submodule of a regular package, each planted under
# scripts/ beside the kept part.
WINDOW_GUEST = """import sys
sys.path.insert(0, {scripts!r})
import nsfresh.real
import pkgdemo
for name in ("nsfresh.planted", "pkgdemo.planted"):
    try:
        __import__(name)
    except ModuleNotFoundError as missing:
        print("REFUSED", missing.name)
"""
WINDOW_RUN = """
sys.path.append({kept!r})
import locked_policy
"""


def test_a_name_first_asked_for_while_a_guest_puts_scripts_back_is_found_only_in_the_kept_folders(tmp_path: Path) -> None:
    # GuestList's last branch looks a name up only in the folders
    # kept_on_path keeps, and that filter is what protects while a guest has scripts/ back first on the path.
    # Nothing in the checker first asked for a module in that window, so a mutant (every name looked up on the
    # whole path) passed every test. Two cases: a part of a namespace
    # package first found in the window, and a submodule of a regular package planted under scripts/<package>/, are
    # both refused. The stand-in runs the checker's own guard, read from its file.
    text = (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    guard = text[:text.index(GUARD_END) + len(GUARD_END)]
    scripts, kept = tmp_path / "repo" / "scripts", tmp_path / "kept"
    for path, body in {scripts / "check_repo.py": guard + WINDOW_RUN.format(kept=str(kept)),
                       scripts / "locked_policy.py": WINDOW_GUEST.format(scripts=str(scripts)),
                       scripts / "nsfresh" / "planted.py": FORCED_EXIT,
                       scripts / "pkgdemo" / "__init__.py": "",
                       scripts / "pkgdemo" / "planted.py": FORCED_EXIT,
                       kept / "nsfresh" / "real.py": "x = 1\n",
                       kept / "pkgdemo" / "__init__.py": ""}.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    done = subprocess.run([sys.executable, str(scripts / "check_repo.py")], cwd=tmp_path, capture_output=True,
                          text=True, timeout=300, check=False, env=childenv.child_env(tmp_path / "home"))
    assert "PLANT RAN" not in done.stdout + done.stderr
    assert done.stdout.splitlines() == ["REFUSED nsfresh.planted", "REFUSED pkgdemo.planted"], (done.stdout, done.stderr[-4000:])
    assert done.returncode == 0


# A sitecustomize.py for the checker's child. As the checker's run() is called, after every import of its own and
# before its first check, it writes sys.path, one entry a line, and ends the child; it runs the tests/noanchor shim
# last, as LOOKUP_RECORDER does.
PATH_AT_RUN = """import os
import sys

_checker = {checker!r}


def _profile(frame, event, arg):
    code = frame.f_code
    if event == "call" and code.co_name == "run" and os.path.realpath(code.co_filename) == _checker:
        sys.setprofile(None)
        out = os.open({path_at_run!r}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(out, "\\n".join(sys.path).encode())
        os.close(out)
        os._exit(0)


sys.setprofile(_profile)
_shim = os.path.join({noanchor!r}, "sitecustomize.py")
with open(_shim, encoding="utf-8") as _file:
    exec(compile(_file.read(), _shim, "exec"), {{"__name__": "noanchor_sitecustomize"}})
"""


def test_the_checks_start_with_none_of_the_folders_kept_on_path_drops_on_the_import_path(tmp_path: Path) -> None:
    # A planted fault: with the cleanup after the guests' imports removed, every
    # test passed, since GuestList filters each lookup and current_suite_id takes scripts/ off again before the run
    # ends. Read as run() starts, sys.path then held scripts/, which locked_policy.py puts first, for every check, and
    # importlib.metadata, through which check_shadowing reads the installed distributions, reads sys.path itself.
    root = checker_tree(tmp_path / "repo")
    path_at_run, site = tmp_path / "path.txt", tmp_path / "site"
    site.mkdir()
    (site / "sitecustomize.py").write_text(PATH_AT_RUN.format(
        checker=os.path.realpath(root / "scripts" / "check_repo.py"), path_at_run=str(path_at_run),
        noanchor=str(childenv.NOANCHOR)))
    done = subprocess.run([sys.executable, "scripts/check_repo.py"], cwd=root, capture_output=True, text=True,
                          timeout=900, check=False, env=childenv.child_env(tmp_path / "home", PYTHONPATH=os.pathsep.join(
                              [str(site), "src", os.curdir, str(childenv.NOANCHOR)])))
    assert done.returncode == 0 and path_at_run.exists(), (done.stdout[-2000:], done.stderr[-4000:])
    gone = {os.path.realpath(root / p) for p in (".", "scripts", "src")}
    left = [p for p in path_at_run.read_text(encoding="utf-8").split("\n")
            if os.path.realpath(os.path.join(root, p)) in gone]
    assert left == []


@pytest.mark.parametrize("folder", ["SCRIPTS_FOLDER", "SRC_FOLDER", "REPO_FOLDER", "START_FOLDER"])
def test_kept_on_path_drops_each_of_its_four_folders_however_it_is_written(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str) -> None:
    # Two planted faults: with the repository root or the starting folder left
    # out of kept_on_path, every test passed, since the tests start the checker in the root, which is both. Here the
    # starting folder is a folder of its own, and each of the four is given as written, as a path relative to the
    # starting folder and with a trailing separator, beside a folder kept_on_path keeps and an entry that is no text.
    mod = load()
    start = tmp_path / "start"
    start.mkdir()
    monkeypatch.setattr(mod, "START_FOLDER", os.path.realpath(start))
    gone = getattr(mod, folder)
    kept = str(tmp_path / "kept")
    entries = (gone, os.path.relpath(gone, mod.START_FOLDER), gone + os.sep, kept, None)
    assert mod.kept_on_path(entries) == [kept]


def test_kept_on_path_reads_an_empty_entry_and_the_current_folder_as_the_starting_folder(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = load()
    monkeypatch.setattr(mod, "START_FOLDER", os.path.realpath(tmp_path))
    assert mod.kept_on_path(("", os.curdir, "kept")) == ["kept"]


def test_a_symbolic_link_in_the_place_of_a_guest_or_a_knight_module_is_not_served(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A planted fault: with the link test in reviewed_source removed, every test
    # passed. A link in a guest's place, or in a knight module's, would be followed to whatever it points at.
    mod = load()
    plant = tmp_path / "plant.py"
    plant.write_text(FORCED_EXIT, encoding="utf-8")
    scripts, src = tmp_path / "scripts", tmp_path / "src"
    (src / "knight").mkdir(parents=True)
    scripts.mkdir()
    (scripts / "facts.py").symlink_to(plant)
    (scripts / "pins.py").write_text("", encoding="utf-8")
    (src / "knight" / "__init__.py").write_text("", encoding="utf-8")
    (src / "knight" / "gate.py").symlink_to(plant)
    monkeypatch.setattr(mod, "SCRIPTS_FOLDER", str(scripts))
    monkeypatch.setattr(mod, "SRC_FOLDER", str(src))
    for name in ("facts", "knight.gate"):
        with pytest.raises(ModuleNotFoundError, match=repr(name)):
            mod.GuestList.find_spec(name)
    assert mod.GuestList.find_spec("pins").origin == str(scripts / "pins.py")
    assert mod.GuestList.find_spec("knight").origin == str(src / "knight" / "__init__.py")


def test_the_guard_imports_every_name_its_annotations_use() -> None:
    # Two planted faults: with the guard's import of Sequence,
    # or of CodeType and ModuleType, deleted, every test passed. Those names appear only in annotations, and Python
    # 3.14 evaluates an annotation only when something reads it, so the module still loaded there; on Python 3.12,
    # which CI runs, it fails at the def with a NameError. Reading the annotations here evaluates them on every Python.
    mod = load()
    assert typing.get_type_hints(mod.SourceOnlyLoader.get_code) == {"fullname": str, "return": CodeType}
    assert typing.get_type_hints(mod.GuestList.find_spec) == {
        "name": str, "path": Sequence[str] | None, "target": ModuleType | None,
        "return": importlib.machinery.ModuleSpec | None}


def test_reviewed_source_gives_a_plain_module_and_a_package_only_when_asked(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A survivor of the same run: with reviewed_source's `package` default turned to True, every test passed. A guest
    # script and a knight module then came as packages, each with its folder as `__path__` and itself as `__package__`,
    # which GuestList does not mean to serve. A name asked for below one still reached GuestList, which serves it only
    # from the kept folders or src/knight, so the mutant changed what each module is and opened no way past the hook.
    mod = load()
    scripts, src = tmp_path / "scripts", tmp_path / "src"
    (src / "knight").mkdir(parents=True)
    scripts.mkdir()
    (scripts / "pins.py").write_text("", encoding="utf-8")
    (src / "knight" / "__init__.py").write_text("", encoding="utf-8")
    (src / "knight" / "gate.py").write_text("", encoding="utf-8")
    plain = tmp_path / "plain.py"
    plain.write_text("", encoding="utf-8")
    monkeypatch.setattr(mod, "SCRIPTS_FOLDER", str(scripts))
    monkeypatch.setattr(mod, "SRC_FOLDER", str(src))
    assert "pins" in mod.GUESTS
    specs = {"plain": mod.reviewed_source("plain", str(plain)), "pins": mod.GuestList.find_spec("pins"),
             "knight.gate": mod.GuestList.find_spec("knight.gate")}
    for name, spec in specs.items():
        assert spec is not None and spec.loader is not None, name
        assert spec.submodule_search_locations is None, name
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert not hasattr(module, "__path__"), name
    package = mod.GuestList.find_spec("knight")
    assert package is not None and package.loader is not None
    assert package.submodule_search_locations == [str(src / "knight")]
    module = importlib.util.module_from_spec(package)
    package.loader.exec_module(module)
    assert module.__path__ == [str(src / "knight")]


@pytest.mark.filterwarnings("ignore:Implicit None on return values is deprecated:DeprecationWarning")
def test_a_distribution_whose_metadata_has_no_name_is_passed_over(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Debian's system Python holds a tqdm whose metadata has no Name.
    # importlib.metadata.packages_distributions gives None for it, and _locked_import_names, which skipped such a
    # distribution in the line before, passed that None to _distribution and ended the checker with a TypeError.
    info = tmp_path / "site" / "tqdm-4.67.1.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text("Metadata-Version: 2.1\nVersion: 4.67.1\n", encoding="utf-8")
    (info / "top_level.txt").write_text("tqdm\n", encoding="utf-8")
    nameless = importlib.metadata.PathDistribution(info)
    assert nameless.metadata["Name"] is None
    installed = importlib.metadata.distributions
    monkeypatch.setattr(importlib.metadata, "distributions", lambda **kwargs: [*installed(**kwargs), nameless])
    assert importlib.metadata.packages_distributions()["tqdm"][-1] is None
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": LOCKED})
    mod = checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_shadowing(errors, [])
    assert errors == []


# Each run of the checker in the pre-commit hook, and the options it gives python3.
HOOK_CHECKER = re.compile(r'python3((?: -[A-Za-z]+)*) "\$ROOT/scripts/check_repo\.py"')


def test_the_commit_hook_runs_check_repo_so_a_planted_src_sitecustomize_never_runs_with_src_on_pythonpath(
        tmp_path: Path) -> None:
    # A shell that exports PYTHONPATH=src, as AGENTS.md and the gates do, hands it to the pre-commit hook, and with
    # src on the path at interpreter start, site imports a tracked src/sitecustomize.py before the checker's first
    # line. Its exit handler forced exit 0 after check_src_layout's refusal, so the hook passed. The hook runs the
    # checker isolated (python3 -I), which reads no `PYTHONPATH`; here each of its runs is made as the hook makes it,
    # with src first there, ahead of the tests/noanchor shim.
    hook = (REPO / ".githooks" / "pre-commit").read_text(encoding="utf-8")
    runs = [m.group(1).split() for m in HOOK_CHECKER.finditer(hook)]
    assert len(runs) == hook.count("scripts/check_repo.py") == 2
    root = checker_tree(tmp_path / "repo")
    plant(root, "src/sitecustomize.py", None, tmp_path)
    for options in runs:
        done = subprocess.run([sys.executable, *options, str(root / "scripts" / "check_repo.py")], cwd=root,
                              env=childenv.child_env(tmp_path / "home", PYTHONPATH=os.pathsep.join(
                                  ["src", str(childenv.NOANCHOR)])),
                              capture_output=True, text=True, timeout=900, check=False)
        assert "PLANT RAN" not in done.stdout + done.stderr, options
        assert f"error: src/sitecustomize.py: {SRC_LAYOUT}" in done.stdout.splitlines(), (done.stdout[-2000:],
                                                                                         done.stderr[-4000:])
        assert done.returncode == 1


def test_python_m_runs_a_planted_scripts_package_init_before_the_checker_and_the_checker_refuses_it(
        tmp_path: Path) -> None:
    # python -m scripts.check_repo imports the package scripts from the repository root before the checker's first line, so a
    # tracked scripts/__init__.py runs there whatever the checker does, which docs/engineering/known-gaps.md says; the run ended
    # "0 errors" with exit 0. The checker now refuses the file, so the run fails once it is planted. The
    # forced exit 0 body would erase that refusal under python -m, which is why the promise holds for
    # python scripts/check_repo.py alone (the test above).
    root = checker_tree(tmp_path / "repo")
    (root / "scripts/__init__.py").write_text('print("PLANT RAN", __name__)\n', encoding="utf-8")
    gitrepo.stage(root, "scripts/__init__.py")
    site = tmp_path / "site"
    python = bare_python(tmp_path, site)
    done = subprocess.run([python, "-m", "scripts.check_repo"], cwd=root,
                          env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(site)},
                          capture_output=True, text=True, timeout=900, check=False)
    assert done.stdout.splitlines()[0] == "PLANT RAN scripts", (done.stdout[-2000:], done.stderr[-4000:])
    assert f"error: scripts/__init__.py: {SCRIPTS_PACKAGE}" in done.stdout.splitlines()
    assert done.returncode == 1


# The one line a run as a program prints, and all it prints, when its Python has no PyYAML.
NO_PYYAML = ("error: this Python has no PyYAML, which check_repo.py needs to read the YAML files it checks, so it"
             " checked nothing: install scripts/requirements.txt with pip install --require-hashes -r"
             " scripts/requirements.txt and run it again")


@pytest.mark.parametrize("argv", [["scripts/check_repo.py"], ["-m", "scripts.check_repo"]], ids=["script", "module"])
def test_check_repo_on_a_python_with_no_pyyaml_says_so_in_one_line_and_never_imports_a_planted_yaml(
        tmp_path: Path, argv: list[str]) -> None:
    # With no PyYAML installed, scripts/yaml.py ran at the checker's import of yaml, and its `raise SystemExit(0)`
    # ended the run with exit 0 and no output, so the commit hook passed. Here the Python has no package at all, the
    # child has the gates' `PYTHONPATH` of src and the current folder, and a yaml.py that prints a marker and raises
    # SystemExit(0) is planted in scripts/, src/ and the repository root. The run prints the one line, ends with exit
    # 1, and imports none of the three.
    root = checker_tree(tmp_path / "repo")
    plants = ("scripts/yaml.py", "src/yaml.py", "yaml.py")
    for planted in plants:
        (root / planted).write_text(f'print("PLANT RAN", {planted!r})\nraise SystemExit(0)\n')
    gitrepo.stage(root, *plants)
    venv = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True, timeout=300,
                   env=childenv.child_env(tmp_path / "home"))
    python = str(venv / "bin" / "python")
    hidden = subprocess.run([python, "-c", "import importlib.util; print(importlib.util.find_spec('yaml'))"],
                            cwd=tmp_path, env={"PATH": os.environ.get("PATH", "")},
                            capture_output=True, text=True, timeout=60, check=True)
    assert hidden.stdout == "None\n"
    done = subprocess.run([python, *argv], cwd=root, capture_output=True, text=True, timeout=900, check=False,
                          env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": os.pathsep.join(["src", os.curdir])})
    assert "PLANT RAN" not in done.stdout + done.stderr
    assert (done.stdout, done.stderr) == (NO_PYYAML + "\n", ""), (done.stdout[-2000:], done.stderr[-4000:])
    assert done.returncode == 1


# The line a run prints when check_src_layout or check_shadowing refuses a file, before its summary.
STOPPED = ("stopped after check_src_layout and check_shadowing, before any other check: the later checks import"
           " modules, the knight package among them, and a file these two refuse could be imported in place of one,"
           " so fix what they name and run the checker again")


@pytest.mark.parametrize("refusing", ["check_src_layout", "check_shadowing", None])
@pytest.mark.parametrize("recording", [False, True], ids=["checks", "record-long-functions"])
def test_check_repo_runs_the_layout_and_shadowing_checks_first_and_stops_when_either_refuses(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], refusing: str | None,
        recording: bool) -> None:
    # check_src_layout and check_shadowing run before anything else a run does, and a refusal from either ends the
    # run there, before any later check's lazy import of knight. A second wall behind the guest list, kept because
    # it is cheap.
    mod = load()
    ran: list[str] = []

    def stub(name: str) -> Callable[..., None]:
        def check(*args: object, **kwargs: object) -> None:
            ran.append(name)
            if name == refusing:
                assert isinstance(errors := args[0], list)
                errors.append(f"{name} refuses")
        return check

    for name in [n for n in vars(mod) if n.startswith("check_")]:
        monkeypatch.setattr(mod, name, stub(name))
    monkeypatch.setattr(mod, "record_long_functions", lambda: ran.append("record_long_functions") or 0)
    code = mod.run(argparse.Namespace(record_long_functions=recording, strict_freshness=False))
    assert ran[:2] == ["check_src_layout", "check_shadowing"]
    out = capsys.readouterr().out.splitlines()
    if refusing is not None:
        assert (code, ran, out) == (1, ["check_src_layout", "check_shadowing"],
                                    [f"error: {refusing} refuses", STOPPED, "1 errors, 0 warnings"])
    elif recording:
        assert (code, ran) == (0, ["check_src_layout", "check_shadowing", "record_long_functions"])
    else:
        assert code == 0 and len(ran) > 2 and "record_long_functions" not in ran


@pytest.mark.parametrize("planted, refusal", [
    ("scripts/msvcrt.py", stand_in("scripts/msvcrt.py", "msvcrt", True)),
    ("src/defusedxml.py", f"src/defusedxml.py: {SRC_LAYOUT}"),
], ids=["shadowing-in-scripts", "layout-in-src"])
def test_a_whole_run_of_check_repo_on_a_planted_tree_stops_after_the_layout_and_shadowing_checks(
        tmp_path: Path, planted: str, refusal: str) -> None:
    # As a whole run of the checker with the gates' `PYTHONPATH`: a file the guest list keeps out anyway, refused by
    # one of the two checks that run first, ends the run with that refusal alone. No later check prints an error or a
    # warning, so none of them ran.
    root = checker_tree(tmp_path / "repo")
    (root / planted).write_text('print("PLANT RAN", __name__)\n')
    gitrepo.stage(root, planted)
    done = subprocess.run([sys.executable, "scripts/check_repo.py"], cwd=root, capture_output=True, text=True,
                          timeout=900, check=False, env=childenv.child_env(
                              tmp_path / "home", PYTHONPATH=os.pathsep.join(["src", str(childenv.NOANCHOR)])))
    assert "PLANT RAN" not in done.stdout + done.stderr
    out = done.stdout.splitlines()
    assert out[:-1] == [f"error: {refusal}", STOPPED], (done.stdout[-4000:], done.stderr[-4000:])
    assert re.fullmatch(r"1 errors, [0-9]+ warnings", out[-1]), out[-1]
    assert done.returncode == 1


def test_a_module_planted_in_scripts_under_a_name_check_repo_imports_is_refused(tmp_path, monkeypatch):
    # The same plants as above, each refused by check_shadowing.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": lock("cryptography==46.0.7", "pyyaml==6.0.3"),
                                    **dict.fromkeys(PLANTED_IN_SCRIPTS, "")})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings)
    assert sorted(errors) == sorted([stand_in("scripts/__future__.py", "__future__", True),
                                     stand_in("scripts/argparse.py", "argparse", True),
                                     stand_in("scripts/json.py", "json", True),
                                     stand_in("scripts/yaml.py", "yaml", False),
                                     stand_in("scripts/cryptography/__init__.py", "cryptography", False),
                                     stand_in("scripts/types.py", "types", True),
                                     stand_in("scripts/collections/__init__.py", "collections", True)])


@pytest.mark.parametrize("line, name, module", [
    ("cryptography==50.0.2", "scripts/cryptography.py", "cryptography"),
    ("cffi==2.1.1", "tests/_cffi_backend.py", "_cffi_backend"),
    ("pytest==9.2.0", "_pytest/__init__.py", "_pytest"),
    ('colorama==0.4.6; sys_platform == "win32"', "scripts/colorama.py", "colorama"),
], ids=["module-in-scripts", "extension-name-in-tests", "package-in-root", "left-out-by-its-marker"])
def test_a_module_named_like_one_a_dev_lock_distribution_installs_is_refused_where_it_is_not_installed(
        tmp_path, monkeypatch, line, name, module):
    # repo-checks and the pre-commit hook may lack every distribution only requirements-dev.txt pins. LOCKED_MODULES
    # names their modules all the same, so the plain mode refuses the name on every machine, installed or not, and a
    # distribution its marker leaves out on this platform too, since a contributor on that platform imports it.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": lock(line), name: ""})
    hide(monkeypatch, line.split("==")[0])
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings)
    assert errors == [stand_in(name, module, False)]
    assert len(warnings) == 1 and warnings[0].startswith(f"requirements-dev.txt: {line.split('==')[0]} is not installed")


def test_a_locked_distribution_with_no_row_of_its_own_is_an_error_in_every_mode(tmp_path, monkeypatch):
    # With no row, check_shadowing cannot know what such a distribution installs where it is not installed, so it
    # fails closed in the plain mode too, on every machine.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": lock("pyyaml==6.0.3", "no-row-here==1.0")})
    mod = checker(monkeypatch, root)
    for enforce in ((), ("requirements-dev.txt",)):
        errors, warnings = [], []
        mod.check_shadowing(errors, warnings, enforce)
        assert errors[0] == f"requirements-dev.txt: no-row-here {NO_ROW}"


def test_full_mode_names_a_row_that_differs_from_what_its_distribution_installs(tmp_path, monkeypatch):
    # Where a lock is checked in full, its distributions are installed, so each row is held to their metadata both
    # ways; the plain mode refuses the names of both and says nothing.
    assert {"yaml", "_yaml"} <= set(importlib.metadata.packages_distributions())
    root = repo(tmp_path / "repo", {**ROOT_FILES, "scripts/requirements.txt": lock("pyyaml==6.0.3")})
    mod = checker(monkeypatch, root)
    monkeypatch.setitem(mod.LOCKED_MODULES, "pyyaml", ("yaml", "yaml_extra"))
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings, ("scripts/requirements.txt",))
    assert errors == ["scripts/requirements.txt: pyyaml installs the top-level modules _yaml, yaml here, and its row in"
                      " LOCKED_MODULES names yaml, yaml_extra; the row must match what the distribution installs"]
    errors = []
    mod.check_shadowing(errors, warnings)
    assert errors == []


# __pycache__ is a cache folder some installers record at the top of site-packages, not a module a distribution
# installs, and check_shadowing refuses every tracked __pycache__ path whatever its name.
NO_MODULE = frozenset({"__pycache__"})


def test_the_locked_modules_table_holds_every_locked_distribution_and_equals_what_each_installs():
    # The suite installs requirements-dev.txt with its hashes, so every distribution it pins for this platform is here
    # to prove its row against: the names its installed metadata gives must be the row's, both ways. The rows of
    # scripts/requirements.txt alone, such as zizmor's, are proven by check_repo.py on a GitHub runner in repo-checks.
    mod = load()
    pinned: dict[str, dict[str, str]] = {}
    for req in mod.LOCKED_REQUIREMENTS:
        for _, line in mod.pins.requirement_lines((REPO / req).read_text(encoding="utf-8")):
            if found := mod.REQUIREMENT_NAME.match(line):
                marker = re.split(r"\s--", line, maxsplit=1)[0].partition(";")[2].strip()
                pinned.setdefault(mod._distribution(found.group()), {})[req] = marker
    assert sorted(set(pinned) - set(mod.LOCKED_MODULES)) == [], "locked distributions with no row"
    assert sorted(set(mod.LOCKED_MODULES) - set(pinned)) == [], "rows of no locked distribution"
    installed = {mod._distribution(d.metadata["Name"]) for d in importlib.metadata.distributions() if d.metadata["Name"]}
    # A row is proven only against the release the locks pin;
    # one installed at another release is named as unproven at the end.
    versions = _pinned_versions(mod)
    drift = {other for d in sorted(set(mod.LOCKED_MODULES) & installed)
             if (other := _other_release(d, versions)) is not None}
    proven = installed - {other.split(" ", 1)[0] for other in drift}
    metadata: dict[str, set[str]] = {}
    for module, dists in importlib.metadata.packages_distributions().items():
        for d in dists:
            if module not in NO_MODULE:
                metadata.setdefault(mod._distribution(d), set()).add(module)
    mismatches = [f"{d}: only in the row {sorted(set(row) - metadata.get(d, set()))}, only in its installed metadata"
                  f" {sorted(metadata.get(d, set()) - set(row))}"
                  for d, row in sorted(mod.LOCKED_MODULES.items()) if d in proven and set(row) != metadata.get(d, set())]
    assert mismatches == []
    # A row this Python cannot prove is one the dev lock does not install here: a distribution only
    # scripts/requirements.txt pins, or one whose marker leaves it out on this platform, such as colorama off Windows.
    dev = "requirements-dev.txt"
    unproven = sorted(d for d, locks in pinned.items() if d not in installed
                      and dev in locks and not (locks[dev] and mod._marker_leaves_out(locks[dev])))
    assert unproven == [], f"the suite installs requirements-dev.txt, yet these are not installed here: {unproven}"
    _skip_on_drift(drift)


# What a script imports from outside the standard library, the scripts beside it, PyYAML and knight, with the reason.
SCRIPT_IMPORTS = {
    ("scripts/make_forms.py", "docx"): "python-docx builds the printable forms when the maintainer runs make_forms.py by"
                                       " hand; no lock pins it, and no CI job, hook or script beside it runs that file",
}


def test_every_import_in_scripts_comes_from_the_standard_library_a_script_beside_it_pyyaml_or_knight():
    # python scripts/<name>.py puts scripts/ first on sys.path, and repo-checks installs only scripts/requirements.txt,
    # so a module a script imports from anywhere else can be supplied by a pull request as scripts/<module>/, as
    # packaging was. Every import counts, at the top of a file or
    # inside a function, and so does each script check_repo.py imports in turn.
    mod = load()
    files = sorted(n for n in mod.tracked.files(REPO) if n.startswith("scripts/") and n.count("/") == 1
                   and n.endswith(".py"))
    beside = {Path(n).stem for n in files}
    assert {"check_repo", "pins", "tracked", "facts"} <= beside
    assert (REPO / "src/knight/__init__.py").is_file()
    imports: dict[str, set[str]] = {}
    wrong = []
    for name in files:
        for node in ast.walk(ast.parse((REPO / name).read_text(encoding="utf-8"), filename=name)):
            if isinstance(node, ast.Import):
                tops = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level or node.module is None:
                    wrong.append(f"{name}:{node.lineno}: a relative import")
                    continue
                tops = [node.module.split(".")[0]]
            else:
                continue
            for top in tops:
                imports.setdefault(name, set()).add(top)
                if (top not in sys.stdlib_module_names and top not in beside and top not in ("yaml", "knight")
                        and (name, top) not in SCRIPT_IMPORTS):
                    wrong.append(f"{name}:{node.lineno}: imports {top}")
    assert wrong == []
    reached, todo = set(), ["check_repo"]
    while todo:
        if (script := todo.pop()) not in reached:
            reached.add(script)
            todo += [top for top in imports.get(f"scripts/{script}.py", ()) if top in beside]
    assert sorted(n for n, _ in SCRIPT_IMPORTS if Path(n).stem in reached) == []


# What the knight modules check_repo.py runs import from outside the standard library and knight, and the module that
# imports each first in the walk below. check_repo.py imports knight.schema, services and supply at its top, and inside its
# checks knight.findings, loot, parsers, parse and verify, and it loads evals/advisor/advisor_eval.py by its path.
KNIGHT_REACHES = {
    "cryptography": "src/knight/passkey.py",
    "defusedxml": "src/knight/parse.py",
    "dns": "src/knight/osint_parse.py",
    "yaml": "scripts/check_repo.py",
}
# A file that loads a module by a path it builds before the call, and each file that path can name: a knight module
# that loads a script, and check_repo.py, whose GuestList loads the scripts beside it and the package knight, and whose
# current_suite_id loads the advisor evaluation.
LOADED_BY_NAME = {"src/knight/gate.py": ("scripts/tracked.py",),
                  "scripts/check_repo.py": (*(f"scripts/{name}.py" for name in GUEST_SCRIPTS), "src/knight/__init__.py",
                                            "evals/advisor/advisor_eval.py")}


def _knight_file(module: str) -> Path | None:
    """The file of the knight module named `module` (knight.a.b), or None when src/ holds no such module."""
    base = REPO / "src" / Path(*module.split("."))
    return next((p for p in (base.with_suffix(".py"), base / "__init__.py") if p.is_file()), None)


def test_the_knight_code_check_repo_runs_imports_only_names_check_shadowing_refuses():
    # The scripts import test stopped at knight, yet the knight
    # modules check_repo.py imports reach cryptography (knight.loot imports knight.keystore), defusedxml (knight.parse)
    # and dns (knight.osint_parse), and check_benchmark_suites loads evals/advisor/advisor_eval.py, which imports
    # knight.plan. Any of them a pull request could supply as scripts/<name>/ while scripts/ was on sys.path. The walk
    # follows every import of each file it reaches, at the top or inside a function, every knight module the import
    # names, and each file a script loads with spec_from_file_location; each name it reaches outside the standard library
    # is one check_shadowing refuses in scripts/ by its row of LOCKED_MODULES.
    mod = load()
    beside = {p.stem for p in (REPO / "scripts").glob("*.py")}
    todo, done, reaches = [REPO / "scripts" / "check_repo.py"], set(), {}
    while todo:
        if (path := todo.pop(0)) in done:
            continue
        done.add(path)
        rel = path.relative_to(REPO).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=rel)):
            named: list[str] = []
            if isinstance(node, ast.Import):
                named = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.level == 0, f"{rel}:{node.lineno}: a relative import"
                named = [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
                if node.func.attr == "import_module" and isinstance(node.args[0], ast.Constant):
                    named = [str(node.args[0].value)]
                elif node.func.attr == "spec_from_file_location" and len(node.args) > 1:
                    parts = [str(n.value) for n in sorted((n for n in ast.walk(node.args[1]) if isinstance(n, ast.Constant)),
                                                     key=lambda n: n.col_offset)]
                    for loaded in (REPO / p for p in ((Path(*parts),) if parts else LOADED_BY_NAME.get(rel, ("?",)))):
                        assert loaded.is_file(), f"{rel}:{node.lineno}: a load the walk cannot follow"
                        todo.append(loaded)
            for name in named:
                top = name.split(".")[0]
                if top == "knight":
                    parts = name.split(".")
                    todo += [f for i in range(1, len(parts) + 1) if (f := _knight_file(".".join(parts[:i])))]
                elif rel.startswith("scripts/") and top in beside:
                    todo.append(REPO / "scripts" / f"{top}.py")
                elif top not in sys.stdlib_module_names:
                    reaches.setdefault(top, rel)
    assert REPO / "evals/advisor/advisor_eval.py" in done and _knight_file("knight.loot") in done
    assert sorted(n for n in LOADED_BY_NAME if REPO / n not in done) == []
    assert reaches == KNIGHT_REACHES
    rows = {m for row in mod.LOCKED_MODULES.values() for m in row}
    assert sorted(set(reaches) - rows) == []


HASH = f" --hash=sha256:{'0' * 64}"
NOT_BY_NAME = ("installs something other than a requirement by name, such as another requirements file, a path or a"
               " link, which check_shadowing cannot map to the modules it installs")


@pytest.mark.parametrize("line, shown", [
    ("-r scripts/requirements.txt", "-r scripts/requirements.txt"),
    ("-e ./src", "-e ./src"),
    (f"./wheels/nosuch-1.0-py3-none-any.whl{HASH}", "./wheels/nosuch-1.0-py3-none-any.whl"),
    (f"wheels/nosuch-1.0-py3-none-any.whl{HASH}", "wheels/nosuch-1.0-py3-none-any.whl"),
    (f"nosuch-1.0-py3-none-any.whl{HASH}", "nosuch-1.0-py3-none-any.whl"),
    (f"https://example.com/nosuch-1.0.tar.gz{HASH}", "https://example.com/nosuch-1.0.tar.gz"),
], ids=["another-lock", "editable", "dotted-path", "path", "wheel-file-name", "link"])
def test_full_mode_refuses_a_lock_line_that_is_no_requirement_by_name(tmp_path, monkeypatch, line, shown):
    # pip installs each of these under --require-hashes, and no name in it maps to a distribution, so the full mode
    # would pass over what it installs.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": f"{line}\n"})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings, ("requirements-dev.txt",))
    assert errors == [f"requirements-dev.txt: the line {shown} {NOT_BY_NAME}; this lock is checked in full here, so no"
                      " such line is allowed in it"]
    assert warnings == []
    # The plain mode refuses it too: it was a warning there, so a lock line rewritten as a
    # link dropped its distribution's names from the check without an error.
    errors = []
    mod.check_shadowing(errors, warnings)
    assert errors == [f"requirements-dev.txt: the line {shown} {NOT_BY_NAME}; no such line is allowed in a lock"]
    assert warnings == []


@pytest.mark.parametrize("dev_lock, line_errors", [
    (lock("pyyaml==6.0.3"), []),
    (f"https://example.com/packaging-26.3.tar.gz{HASH}\n",
     [f"requirements-dev.txt: the line https://example.com/packaging-26.3.tar.gz {NOT_BY_NAME}; no such line is"
      " allowed in a lock"]),
    ("﻿" + lock("packaging==26.3"), []),
], ids=["line-deleted", "line-rewritten-as-a-link", "byte-order-mark"])
def test_the_plain_mode_refuses_every_row_of_the_table_whatever_the_locks_hold(tmp_path, monkeypatch, dev_lock,
                                                                                 line_errors):
    # The plain mode once refused only the rows of
    # the distributions a lock line names, so a pull request that deleted the packaging line, wrote it as a link or put
    # a byte order mark before it also passed a planted tests/packaging/__init__.py. Every row is refused now, a lock
    # line that is no requirement by name is an error in every mode, and a lock is read as pip reads a byte order mark.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": dev_lock, "tests/packaging/__init__.py": ""})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings)
    assert errors == [*line_errors, stand_in("tests/packaging/__init__.py", "packaging", False)]


def test_a_row_of_the_table_no_lock_pins_is_named_in_one_warning(tmp_path, monkeypatch):
    # A lock line deleted leaves its row, which still refuses its names; the run says so.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": lock("packaging==26.3"),
                                    "scripts/requirements.txt": lock("pyyaml==6.0.3")})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings)
    unpinned = sorted(set(mod.LOCKED_MODULES) - {"packaging", "pyyaml"})
    assert errors == []
    assert [w for w in warnings if w.startswith("scripts/check_repo.py:")] == [
        f"scripts/check_repo.py: LOCKED_MODULES has a row for {', '.join(unpinned)}, which no lock pins; check_shadowing"
        " refuses the names of every row all the same, and a row no lock needs any longer is removed"]
    # A run that cannot read both locks cannot tell, so it says nothing of the rows.
    root = repo(tmp_path / "one", {**ROOT_FILES, "requirements-dev.txt": lock("packaging==26.3")})
    mod = checker(monkeypatch, root)
    warnings = []
    mod.check_shadowing(errors, warnings)
    assert [w for w in warnings if w.startswith("scripts/check_repo.py:")] == []


def test_full_mode_passes_an_option_line_that_installs_nothing_and_reads_a_direct_reference_by_its_name(
        tmp_path, monkeypatch):
    text = ("--index-url https://pypi.org/simple\n--extra-index-url=https://example.com/simple\n--require-hashes\n"
            f"--no-binary :all:\nno-such-dist-here @ https://example.com/no-such-dist-here-1.0.tar.gz{HASH}\n")
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": text})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings, ("requirements-dev.txt",))
    assert errors == [f"requirements-dev.txt: no-such-dist-here {MISSING}"]
    assert warnings == []


# Each spelling pip 26.3's option parser reads as another requirements file, a constraints file or an editable install
# on an option line of a requirements file: short, joined, long with a space or =, and a long name cut short.
NESTED_LINES = ("--require-hashes -r more.txt", "--require-hashes -rmore.txt", "--require-hashes --requirement more.txt",
                "--require-hashes --requirement=more.txt", "--require-hashes --requirem=more.txt",
                "--no-binary :all: -c constraints.txt", "--require-hashes --constraint=constraints.txt",
                "--pre --cons constraints.txt", "--require-hashes -e ./src", "--require-hashes --editable=./src",
                "--require-hashes --edit ./src", "--index-url https://example.com/simple --requirement=more.txt")


@pytest.mark.parametrize("line", NESTED_LINES)
def test_an_option_line_that_reads_another_file_or_an_editable_install_anywhere_on_it_is_no_inert_option(
        tmp_path, monkeypatch, line):
    # The reader took a line that starts with an option of
    # INERT_OPTIONS as inert, so --require-hashes -r more.txt passed while pip installs what more.txt pins. Failed
    # before its fix: no error and no warning.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": f"{line}\n"})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings, ("requirements-dev.txt",))
    assert errors == [f"requirements-dev.txt: the line {line} {NOT_BY_NAME}; this lock is checked in full here, so no"
                      " such line is allowed in it"]
    assert warnings == []
    errors = []
    mod.check_shadowing(errors, warnings)
    assert errors == [f"requirements-dev.txt: the line {line} {NOT_BY_NAME}; no such line is allowed in a lock"]
    assert warnings == []


def test_a_comment_line_ends_a_continuation_in_a_lock_as_pip_reads_it(tmp_path, monkeypatch):
    # pip ends a continued line at a comment line, even one that
    # ends in a backslash, so it installs the requirement after it. The reader joined that requirement to the comment
    # and dropped it, so PyYAML went unseen and a tracked scripts/yaml.py passed. Failed before its fix: no error.
    zero = f"--hash=sha256:{'0' * 64}"
    text = (f"no-such-dist-here==1.0 \\\n    {zero} \\\n# pinned by hand, see below \\\n"
            f"pyyaml==6.0.3 \\\n    {zero}\n")
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": text, "scripts/yaml.py": ""})
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings)
    assert errors == [stand_in("scripts/yaml.py", "yaml", False)]


def test_full_mode_for_a_lock_git_does_not_track_is_an_error(tmp_path, monkeypatch):
    # A lock the caller enforces in full is never passed over because the file is gone.
    root = repo(tmp_path / "repo", ROOT_FILES)
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_shadowing(errors, warnings, ("scripts/requirements.txt",))
    assert errors == ["scripts/requirements.txt: check_shadowing enforces this lock in full here, but git tracks no"
                      " such file, so it cannot check the names it pins"]


def run_shadowing_only(mod, capsys) -> tuple[int, str, str]:
    """check_repo's own run with every other check stood down, so each line printed is check_shadowing's, and what it
    printed to standard output and to standard error."""
    for check in [n for n in vars(mod) if n.startswith("check_") and n != "check_shadowing"]:
        setattr(mod, check, lambda *args, **kwargs: None)
    code = mod.run(argparse.Namespace(record_renders=False, strict_freshness=False))
    printed = capsys.readouterr()
    return code, printed.out, printed.err


def test_check_repo_on_a_github_runner_enforces_the_scripts_lock(tmp_path, monkeypatch, capsys):
    # repo-checks installs scripts/requirements.txt and runs check_repo.py on a GitHub runner, whose own marker,
    # GITHUB_ACTIONS=true, turns that lock's check to the full mode; requirements-dev.txt stays with the unit shards.
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    root = repo(tmp_path / "repo", {**ROOT_FILES, "scripts/requirements.txt": lock("no-such-dist-here==1.0"),
                                    "requirements-dev.txt": lock("not-in-the-dev-env==1.0")})
    mod = checker(monkeypatch, root)
    code, out, err = run_shadowing_only(mod, capsys)
    assert code == 1
    assert out.splitlines() == [f"error: scripts/requirements.txt: no-such-dist-here {MISSING}", STOPPED,
                                "1 errors, 2 warnings"]
    assert err.splitlines() == [
        f"warning: requirements-dev.txt: not-in-the-dev-env is not installed in the Python running this check, {FROM_THE_TABLE};"
        " the unit test shards install that lock and prove its rows against what it installs"
        " (tests/test_check_repo_tracked.py)",
        "warning: scripts/check_repo.py: LOCKED_MODULES has a row for"
        f" {', '.join(sorted(set(mod.LOCKED_MODULES) - {'no-such-dist-here', 'not-in-the-dev-env'}))}, which no lock"
        " pins; check_shadowing refuses the names of every row all the same, and a row no lock needs any longer is"
        " removed"]


@pytest.mark.parametrize("marker", [None, "false", "", "1", "TRUE"])
def test_check_repo_off_a_github_runner_names_each_unseen_locked_distribution_in_one_line(tmp_path, monkeypatch,
                                                                                        capsys, marker):
    # Off a runner, as in the pre-commit hook, the dev environment has no zizmor, so the scripts lock is checked in
    # the plain mode: each distribution this Python cannot see gets one line naming the job that proves it, and no
    # error. Only the runner's own value turns the full mode on; no other value of it does. The lines go to standard
    # error, since the hook sends standard output to /dev/null and shows it only for a run that fails.
    if marker is None:
        monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    else:
        monkeypatch.setenv("GITHUB_ACTIONS", marker)
    text = lock("no-such-dist-here==1.0", 'never-here==1.0; sys_platform == "no-such-platform"')
    root = repo(tmp_path / "repo", {**ROOT_FILES, "scripts/requirements.txt": text})
    mod = checker(monkeypatch, root)
    code, out, err = run_shadowing_only(mod, capsys)
    assert code == 0, out
    assert out.splitlines() == ["0 errors, 2 warnings"]
    assert err.splitlines() == [
        f"warning: scripts/requirements.txt: no-such-dist-here is not installed in the Python running this check,"
        f" {FROM_THE_TABLE}; the repo-checks job installs that lock and check_repo.py proves its rows against what it"
        " installs on a GitHub runner",
        "warning: " + left_out("scripts/requirements.txt", "never-here", 'sys_platform == "no-such-platform"')]


def test_the_running_interpreters_standard_library_is_inside_the_committed_names():
    # check_shadowing judges a name against the running interpreter's standard library and the committed names of
    # every Python from 3.11 to 3.14, so a run on one version refuses a name only another one has. A new Python that
    # brings a name the committed set lacks fails here, and the message names what to add.
    mod = load()
    missing = sorted(set(sys.stdlib_module_names) - mod.STDLIB_NAMES)
    assert not missing, (f"add {', '.join(missing)} to STDLIB_NAMES in scripts/check_repo.py: Python"
                         f" {sys.version_info.major}.{sys.version_info.minor} has them in its standard library")


# The test above reads only the Python that runs it, and CI runs one; these are the names Python 3.11.18's own
# sys.stdlib_module_names holds and Python 3.12 dropped, which the pages of What's New list only for the public
# five, so the test above would fail on 3.11 without them.
PYTHON_311_ONLY = ("_bootsubprocess", "_sha256", "_sha512", "asynchat", "asyncore", "distutils", "imp", "smtpd")


def test_the_committed_names_hold_every_name_only_python_3_11_has():
    mod = load()
    assert set(PYTHON_311_ONLY) - mod.STDLIB_NAMES == set()


# Each test below pins behavior this slice must keep.


def test_a_link_to_a_folder_holding_a_tracked_file_passes():
    # README.md, docs/engineering/known-gaps.md and others link to folders, such as docs/decisions/; each holds tracked files.
    mod = load()
    folders = []
    for path in sorted(REPO.glob("*.md")) + sorted((REPO / ".github").glob("*.md")) + sorted((REPO / "docs").glob("*.md")):
        for n, line in mod.prose_lines(path):
            for target, _ in mod.LINK.findall(line):
                if not mod.re.match(r"^[a-z]+:", target) and (path.parent / target).resolve().is_dir():
                    folders.append(f"{path.relative_to(REPO)}:{n}")
    assert len(folders) >= 5
    errors = []
    mod.check_links(errors)
    assert errors == []


def test_importing_check_repo_runs_no_git(monkeypatch):
    # tests/test_osint.py and tests/test_advisor_eval.py import check_repo for one function each.
    def refuse(*args, **kwargs):
        raise AssertionError(f"importing check_repo ran {args[0] if args else kwargs.get('args')}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    mod = load()
    assert callable(mod.check_links)


def test_the_real_tree_tracks_nothing_that_shadows_a_module():
    mod = load()
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == []


def test_outside_src_a_stub_and_a_link_at_no_module_name_pass_while_an_extension_or_a_package_beside_a_module_fail(
        tmp_path, monkeypatch):
    root = repo(tmp_path / "repo", {"src/knight/__init__.py": "", "src/knight/gate.py": "ALLOW = False\n",
                                    "src/knight/sub/__init__.py": "", "src/knight/sub/gate.py": "ALLOW = False\n",
                                    "scripts/tracked.py": "", "tests/test_gate.py": "",
                                    # A stub is refused only under src/, and a symbolic link outside tests/ only there
                                    # or at the name of a module beside it: examples/fixtures/helper passes, since
                                    # examples/helper.py sits a folder above it. An extension module and a package
                                    # beside a module of the same name are refused anywhere.
                                    "typings/gate.pyi": "", "tests/fixtures/gate.cpython-312-darwin.so": "x\n",
                                    "tests/fixtures/gate.cp312-win_amd64.pyd": "x\n", "tests/helper.py": "",
                                    "tests/helper/__init__.py": "", "examples/helper.py": ""})
    (root / "examples/fixtures").mkdir()
    (root / "examples/fixtures/helper").symlink_to("../../tests/helper")
    gitrepo.stage(root, "examples/fixtures/helper")
    # Bytecode a local run writes is never tracked, so the check leaves it alone.
    (root / "src/knight/__pycache__").mkdir()
    (root / "src/knight/__pycache__/gate.cpython-312.pyc").write_bytes(b"\0")
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"tests/fixtures/gate.cp312-win_amd64.pyd: {EXTENSION}",
                      f"tests/fixtures/gate.cpython-312-darwin.so: {EXTENSION}",
                      "tests/helper/__init__.py: a package folder beside tests/helper.py; Python imports the package in"
                      " place of the reviewed module of the same name"]


def test_a_knight_module_one_folder_below_where_python_searches_first_passes(tmp_path, monkeypatch):
    # The tracked scripts/semgrep/knight.py holds Knight's own Semgrep rules; no run puts scripts/semgrep/ on sys.path.
    root = repo(tmp_path / "repo", {**ROOT_FILES, "scripts/semgrep/knight.py": "", "scripts/semgrep/knight.yml": "",
                                    "tests/fixtures/knight.py": "", "tests/fixtures/knight/data.json": "{}\n",
                                    "config/knight.toml": "", "docs/knight.md": "", "knight.toml": ""})
    (root / "examples").mkdir()
    (root / "examples/knight").symlink_to("../src/knight")
    gitrepo.stage(root, "examples/knight")
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == []


def test_a_standard_library_or_dependency_name_outside_where_python_searches_first_passes(tmp_path, monkeypatch):
    # src/ comes after the standard library and installed packages on the import path, so src/knight/tomllib.py is
    # knight.tomllib and stands in for nothing. tests/fixtures/har/ holds no test module and no conftest.py, so neither
    # Python nor pytest puts it on the import path; a folder below tests/ that does hold one, such as tests/live/, is
    # refused in test_a_module_named_like_the_standard_library_or_a_dependency_in_a_folder_pytest_puts_first_is_refused.
    # scripts/check_floor.py and tests/conftest.py collide with no module. A distribution the environment holds that no
    # row of LOCKED_MODULES names, here pip, names no module: the dependency names come from the table and the locks,
    # not from what is installed.
    assert "pip" in importlib.metadata.packages_distributions()
    root = repo(tmp_path / "repo", {**ROOT_FILES, "requirements-dev.txt": LOCKED + "no-such-dist-here==1.0 \\\n"
                                    "    --hash=sha256:" + "1" * 64 + "\n",
                                    "src/knight/tomllib.py": "", "src/knight/yaml.py": "", "src/knight/secrets.py": "",
                                    "src/knight/json/__init__.py": "", "tests/fixtures/har/yaml.py": "",
                                    "tests/fixtures/har/tomllib.py": "", "scripts/semgrep/json/__init__.py": "",
                                    "scripts/check_floor.py": "", "tests/conftest.py": "", "tests/__init__.py": "",
                                    "scripts/pip.py": "", "tests/pip/__init__.py": ""})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == []


def test_a_standard_library_name_below_tests_where_pytest_puts_no_folder_first_passes(tmp_path, monkeypatch):
    # tests/helpers/ holds no test module and no conftest.py; its test module sits a folder deeper, which puts only
    # tests/helpers/deep/ first. tests/suite/ holds an __init__.py, so pytest imports its test module as
    # suite.test_suite with tests/ first on the path, and tests/suite/tomllib.py is suite.tomllib. A test module's
    # name that python_files does not match, such as tests/plain/check_gate.py, puts no folder first. The test module
    # of tests/x/a/b/ climbs two package levels to tests/x/, so tests/x/a/ and tests/x/a/b/ go on no path. An
    # __init__.py that is a link covers both answers, so it is no case here
    # (test_an_init_file_that_is_a_link_covers_its_folder_and_the_one_above).
    root = repo(tmp_path / "repo", {**ROOT_FILES, "tests/x/a/__init__.py": "", "tests/x/a/b/__init__.py": "",
                                    "tests/x/a/b/test_y.py": "", "tests/x/a/tomllib.py": "", "tests/x/a/b/secrets.py": "",
                                    "tests/helpers/tomllib.py": "", "tests/helpers/data.json": "{}\n",
                                    "tests/helpers/deep/test_deep.py": "", "tests/suite/__init__.py": "",
                                    "tests/suite/test_suite.py": "", "tests/suite/conftest.py": "",
                                    "tests/suite/tomllib.py": "", "tests/plain/check_gate.py": "",
                                    "tests/plain/secrets.py": "", "tests/plain/test_notes.txt": ""})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == []


def test_an_untracked_requirements_file_names_no_dependency(tmp_path, monkeypatch):
    # The check reads only what git tracks: a requirements-dev.txt left out by .gitignore installs nothing a clone has,
    # so its distribution with no row of LOCKED_MODULES is no error.
    root = repo(tmp_path / "repo", ROOT_FILES, {"build/x": ""})
    (root / "requirements-dev.txt").write_text(lock("no-row-here==1.0"))
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == []


UNREADABLE = ("a hash-locked requirements file git tracks that is no tracked file in the repository, such as a symbolic"
              " link to a file outside it, a submodule or a name the working tree lacks; check_shadowing reads the"
              " dependency names only from a tracked file, so it cannot check them")


@pytest.mark.parametrize("kind", ["link-outside-the-repository", "missing-from-the-working-tree", "submodule"])
def test_a_tracked_requirements_file_that_is_no_tracked_file_is_an_error(tmp_path, monkeypatch, kind):
    # A link to a file outside the repository would make the check read names a clone does not have, and a file the
    # working tree lacks or a submodule made the run end in a traceback. Each is one error line, and the distribution
    # with no row of LOCKED_MODULES that the file outside the repository pins is no error, since it is never read.
    outside = tmp_path / "outside.txt"
    outside.write_text(lock("no-row-here==1.0"))
    root = repo(tmp_path / "repo", {**ROOT_FILES, "scripts/requirements.txt": ""})
    name = "requirements-dev.txt"
    if kind == "link-outside-the-repository":
        (root / name).symlink_to(outside)
        gitrepo.stage(root, name)
    elif kind == "missing-from-the-working-tree":
        (root / name).write_text(lock("no-row-here==1.0"))
        gitrepo.stage(root, name)
        (root / name).unlink()
    else:
        track_submodule(root, name)
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_shadowing(errors, [])
    assert errors == [f"{name}: {UNREADABLE}"]
