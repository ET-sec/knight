"""A session whose knight package is not this tree's own src stops before any test runs (tests/conftest.py
_knight_from_this_tree).

Pipeline-rules rule 66: with the shared virtual environment, the editable install's .pth puts the main checkout's src on
sys.path, so a targeted run from a worktree that did not set `PYTHONPATH` to that worktree's src imported the other
checkout's knight and tested it, saying nothing. Train O's first rule 59 run failed 11 tests that way. Before the
guard, the refused case below ran its test and passed against the stand-in tree.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import warnings
from pathlib import Path

import childenv

import knight

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "tests" / "test_conftest_import_guard.py"
# Passes against any tree's knight, as most tests do: what the guard is for.
ANY_TREE = f"{HERE}::test_knight_imports"
THIS_TREE = f"{HERE}::test_this_session_imported_knight_from_this_tree"
# pytest's closing count line ("1 passed in 0.2s", "2 failed, 1 error"): a refused session prints none.
SUMMARY = re.compile(r"^\S.*\b\d+ (passed|failed|errors?|skipped)\b", re.MULTILINE)


def test_knight_imports():
    assert knight.__name__ == "knight"


def test_this_session_imported_knight_from_this_tree():
    assert (ROOT / "src") in Path(knight.__file__).resolve().parents


def test_the_guard_ran_in_this_process(knight_import_guard):
    # The guard runs when this process imports tests/conftest.py, so in an xdist worker it is the worker's own. A whole
    # suite run with KNIGHT_SHOW_IMPORT_GUARD=1 puts this line in its warnings summary, naming the worker.
    got, want, pid, held = knight_import_guard
    assert pid == os.getpid() and held and want == (ROOT / "src").resolve() and want in got.parents
    if os.environ.get("KNIGHT_SHOW_IMPORT_GUARD") == "1":
        where = os.environ.get("PYTEST_XDIST_WORKER", "the main process")
        warnings.warn(f"import guard in {where} pid {pid}: knight from {got}, held to {want}", stacklevel=1)


def _pytest(tmp_path: Path, src: Path, test: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:randomly", f"--basetemp={tmp_path / 'bt'}", test],
        check=False,
        cwd=cwd,
        env=childenv.child_env(tmp_path / "home", TMPDIR=str(tmp_path), KNIGHT_TEST_OPA="",
                               PYTHONPATH=os.pathsep.join([str(src), str(childenv.NOANCHOR)])),
        capture_output=True,
        text=True,
        timeout=300,
    )


def _refused(done: subprocess.CompletedProcess[str], other: Path) -> None:
    out = done.stdout + done.stderr
    assert done.returncode == 4, out[-2000:]
    got = (other / "knight" / "__init__.py").resolve()
    want = (ROOT / "src").resolve()
    assert f"knight imported from {got}, not from this tree's {want}: set PYTHONPATH={want}" in out, out[-2000:]
    assert not SUMMARY.search(done.stdout), done.stdout[-2000:]


def test_a_session_that_imported_another_trees_knight_stops_and_names_both(tmp_path):
    # The other tree is a whole working knight, as another checkout's is, so without the guard the session imports it
    # and runs, and its test passes against the wrong tree. The child starts in the other tree and names this tree's
    # test by its full path, so a guard that went by the folder pytest started in would let it through.
    other = tmp_path / "other" / "src"
    shutil.copytree(ROOT / "src" / "knight", other / "knight", ignore=shutil.ignore_patterns("__pycache__"))
    _refused(_pytest(tmp_path, other, ANY_TREE, cwd=other.parent), other)


def test_a_stale_tree_without_a_module_this_conftest_imports_is_named_not_an_import_error(tmp_path):
    # An older checkout may lack a module tests/conftest.py imports; the guard runs before that import, so the session
    # still names both trees.
    other = tmp_path / "stale" / "src"
    shutil.copytree(ROOT / "src" / "knight", other / "knight", ignore=shutil.ignore_patterns("__pycache__", "doh.py"))
    _refused(_pytest(tmp_path, other, ANY_TREE), other)


def test_a_session_that_imported_this_trees_knight_runs(tmp_path):
    done = _pytest(tmp_path, ROOT / "src", THIS_TREE)
    assert done.returncode == 0, (done.stdout + done.stderr)[-2000:]
    assert "1 passed" in done.stdout, done.stdout[-2000:]


def test_this_trees_src_reached_through_a_symlink_runs(tmp_path):
    link = tmp_path / "link"
    link.symlink_to(ROOT, target_is_directory=True)
    done = _pytest(tmp_path, link / "src", THIS_TREE)
    assert done.returncode == 0, (done.stdout + done.stderr)[-2000:]
    assert "1 passed" in done.stdout, done.stdout[-2000:]


def test_a_tree_whose_src_is_a_symlink_runs_its_own_knight(tmp_path):
    # The tree's src names this tree's src through a symlink, and its tests folder holds a copy of the conftest beside
    # links to the helpers it imports; knight from that src is the tree's own.
    tree = tmp_path / "tree"
    (tree / "tests").mkdir(parents=True)
    (tree / "src").symlink_to(ROOT / "src", target_is_directory=True)
    for entry in (ROOT / "tests").iterdir():
        if entry.name not in ("conftest.py", "__pycache__") and not entry.name.startswith("test_"):
            (tree / "tests" / entry.name).symlink_to(entry, target_is_directory=entry.is_dir())
    shutil.copy2(ROOT / "tests" / "conftest.py", tree / "tests" / "conftest.py")
    (tree / "tests" / "test_one.py").write_text("def test_one():\n    pass\n")
    done = _pytest(tmp_path, tree / "src", "tests/test_one.py", cwd=tree)
    assert done.returncode == 0, (done.stdout + done.stderr)[-2000:]
    assert "1 passed" in done.stdout, done.stdout[-2000:]


def test_a_copy_of_the_conftest_outside_any_tree_runs_the_knight_its_pythonpath_names(tmp_path):
    # tests/test_shardcount.py copies tests/conftest.py into a scratch folder with no src of its own and puts this
    # tree's src on `PYTHONPATH`; the guard holds only a tree with a knight of its own.
    root = tmp_path / "scratch" / "tests"
    root.mkdir(parents=True)
    shutil.copy2(ROOT / "tests" / "conftest.py", root / "conftest.py")
    (root / "test_one.py").write_text("def test_one():\n    pass\n")
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:randomly", f"--rootdir={root}",
         f"--basetemp={tmp_path / 'bt'}", "test_one.py"],
        check=False,
        cwd=root,
        env=childenv.child_env(tmp_path / "home", TMPDIR=str(tmp_path), KNIGHT_TEST_OPA="",
                               PYTHONPATH=os.pathsep.join([str(ROOT / "src"), str(childenv.NOANCHOR), str(ROOT / "tests")])),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, (done.stdout + done.stderr)[-2000:]
    assert "1 passed" in done.stdout, done.stdout[-2000:]


def test_knight_show_import_guard_changes_nothing_but_the_warning(tmp_path):
    # CI never sets KNIGHT_SHOW_IMPORT_GUARD; set to 1 it adds the one warning line and changes no outcome.
    guard_test = f"{HERE}::test_the_guard_ran_in_this_process"
    runs = {}
    for shown in ("", "1"):
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:randomly",
             f"--basetemp={tmp_path / ('bt' + shown)}", guard_test],
            check=False,
            cwd=ROOT,
            env=childenv.child_env(tmp_path / "home", TMPDIR=str(tmp_path), KNIGHT_TEST_OPA="", KNIGHT_SHOW_IMPORT_GUARD=shown),
            capture_output=True,
            text=True,
            timeout=300,
        )
        runs[shown] = done
        assert done.returncode == 0, (done.stdout + done.stderr)[-2000:]
    assert "1 passed in" in runs[""].stdout and "warning" not in runs[""].stdout, runs[""].stdout[-2000:]
    assert "1 passed, 1 warning in" in runs["1"].stdout, runs["1"].stdout[-2000:]
    assert "import guard in the main process pid " in runs["1"].stdout, runs["1"].stdout[-2000:]
    assert f"held to {(ROOT / 'src').resolve()}" in runs["1"].stdout, runs["1"].stdout[-2000:]
