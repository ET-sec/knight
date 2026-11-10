"""scripts/check_repo.py reads only the files git tracks (scripts/tracked.py).

A build, an install or an editor leaves copies and stray files in the working
tree: `pip install .` copies the lab, the profiles and the configs into
build/lib/knight/_resources, and a Mac drops a .DS_Store into any folder it
opens. None of them is part of the repository, so no check may read them, and
a link to one is broken for anyone who clones the repository.
"""

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import childenv
import gitrepo

REPO = Path(__file__).resolve().parents[1]


def load(name="check_repo"):
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", REPO / "scripts" / f"{name}.py")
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


def checker(monkeypatch, root: Path):
    mod = load()
    monkeypatch.setattr(mod, "ROOT", root)
    monkeypatch.setattr(mod, "DIAGRAMS", root / "docs" / "diagrams")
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


def test_a_lane_view_git_does_not_track_is_missing_even_when_it_matches_the_generator(tmp_path, monkeypatch):
    root = gitrepo.init(tmp_path / "repo")
    (root / "scripts").mkdir()
    shutil.copy(REPO / "scripts" / "make_lane_views.py", root / "scripts" / "make_lane_views.py")
    (root / "docs" / "diagrams" / "src").mkdir(parents=True)
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    subprocess.run([sys.executable, str(root / "scripts" / "make_lane_views.py")], check=True, timeout=60, env=env)
    views = sorted(p.name for p in (root / "docs" / "diagrams" / "src").glob("*.html"))
    assert "10-lane-scout.html" in views
    # Every view on disk matches the generator; one of them was never added.
    gitrepo.stage(root, "scripts", *(f"docs/diagrams/src/{v}" for v in views if v != "10-lane-scout.html"))
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_lane_views(errors)
    assert errors == ["diagrams: src/10-lane-scout.html is not tracked; run scripts/make_lane_views.py and git add it"]
    # A tracked view that drifts from the generator is still reported as different.
    with (root / "docs" / "diagrams" / "src" / "11-lane-web.html").open("a") as f:
        f.write("<!-- edited by hand -->\n")
    errors = []
    mod.check_lane_views(errors)
    assert errors == ["diagrams: src/10-lane-scout.html is not tracked; run scripts/make_lane_views.py and git add it",
                      "diagrams: src/11-lane-web.html differs from scripts/make_lane_views.py output; run it"]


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


# Each test below pins behavior this slice must keep.


def test_a_link_to_a_folder_holding_a_tracked_file_passes():
    # README.md, LIMITATIONS.md and others link to folders, such as docs/decisions/; each holds tracked files.
    mod = load()
    folders = []
    for path in sorted(REPO.glob("*.md")) + sorted((REPO / "docs").glob("*.md")):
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
