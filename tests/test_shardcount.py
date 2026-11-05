"""tests/shardcount.py: each unit test shard counts the tests it ran and times each module, for CI alone.

The policy job fails when the shards between them ran fewer tests than the floor (GA-314), so the count has to be
the one pytest itself reports: passed, skipped, failed, xfailed and xpassed, each test once, whether pytest-xdist
spreads the tests over workers or not. Under xdist only the controller sees every worker's reports, so only it
writes. Each test here runs pytest in a child process over a small tree whose conftest.py is a copy of the real
tests/conftest.py, so the wiring is the one CI runs.
"""

import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import shardcount

REPO = Path(__file__).resolve().parents[1]

MIXED = """\
import pytest


def test_passes():
    pass


@pytest.mark.skip(reason="a marker")
def test_skipped_by_a_marker():
    pass


def test_skipped_in_its_body():
    pytest.skip("in the body")


def test_fails():
    assert False


@pytest.mark.xfail(reason="known")
def test_xfails():
    assert False


@pytest.mark.xfail(reason="known")
def test_xpasses():
    pass


@pytest.fixture
def skipping():
    pytest.skip("in a fixture")


def test_skipped_by_its_fixture(skipping):
    pass


@pytest.fixture
def broken():
    raise RuntimeError("setup fails")


def test_errors_in_its_setup(broken):
    pass


@pytest.mark.parametrize("n", range(5))
def test_many(n):
    pass
"""

SLOW = """\
import time


def test_slow_once():
    time.sleep(0.2)


def test_slow_twice():
    time.sleep(0.2)
"""

SKIPPED_MODULE = """\
import pytest

pytest.skip("the whole module", allow_module_level=True)


def test_never():
    pass
"""

# What pytest's own summary says of the tree: 5 + 1 + 2 passed, 3 skipped in tests and 1 module, 1 failed, 1 xfailed,
# 1 xpassed and 1 error. The count is all of them but the error: a test whose setup errors never ran, and the error
# fails the shard anyway.
SUMMARY = {"passed": 8, "skipped": 4, "failed": 1, "xfailed": 1, "xpassed": 1, "error": 1}
COUNT = sum(SUMMARY.values()) - SUMMARY["error"]


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    shutil.copy2(REPO / "tests" / "conftest.py", root / "conftest.py")
    (root / "test_mixed.py").write_text(MIXED)
    (root / "test_slow.py").write_text(SLOW)
    (root / "test_skipped_module.py").write_text(SKIPPED_MODULE)
    return root


def _pytest(root: Path, *args: str, switch: bool, github_output: bool = True) -> tuple[subprocess.CompletedProcess, str]:
    """pytest over `root` in a child with Knight and the test helpers importable, and what it wrote to GITHUB_OUTPUT."""
    output = root.parent / "github-output"
    output.write_text("")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": os.pathsep.join(str(REPO / p) for p in ("src", "tests/noanchor", "tests")),
        "KNIGHT_HOME": str(root.parent / "home"),
        "KNIGHT_TEST_OPA": "",
    }
    if github_output:
        env["GITHUB_OUTPUT"] = str(output)
    if switch:
        env[shardcount.SWITCH] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--rootdir={root}",
         f"--basetemp={root.parent / 'basetemp'}", *args, "test_mixed.py", "test_slow.py", "test_skipped_module.py"],
        cwd=root, env=env, capture_output=True, text=True, timeout=300, check=False)
    return proc, output.read_text()


def _summary(stdout: str) -> dict[str, int]:
    last = stdout.strip().splitlines()[-1]
    return {word: int(n) for n, word in re.findall(r"(\d+) (passed|skipped|failed|xfailed|xpassed|errors?)", last)}


@pytest.mark.parametrize("workers", [["-n", "2"], ["-n", "0"], []], ids=["xdist-2", "xdist-0", "no-xdist"])
def test_the_count_is_every_test_pytest_reports_once(tree, workers):
    proc, written = _pytest(tree, *workers, switch=True)
    assert proc.returncode == 1, proc.stdout + proc.stderr  # test_fails fails
    assert _summary(proc.stdout) == SUMMARY, proc.stdout
    # One line from the controller alone: a worker writing its own share would add a line of its own.
    assert written == f"collected={COUNT}\n"
    assert f"{shardcount.PREFIX} collected {COUNT}" in proc.stdout.splitlines()


def test_each_module_is_timed_in_one_block_ci_logs_keep(tree):
    proc, _ = _pytest(tree, "-n", "2", switch=True)
    lines = [line for line in proc.stdout.splitlines() if line.startswith(shardcount.PREFIX + " ")]
    assert lines[0] == f"{shardcount.PREFIX} collected {COUNT}"
    seconds = {}
    for line in lines[1:]:
        prefix, what, value, module = line.split(" ")
        assert (prefix, what) == (shardcount.PREFIX, "seconds"), line
        seconds[module] = float(value)
    assert sorted(seconds) == ["test_mixed.py", "test_slow.py"]
    # Every phase of every test in the module adds up, both sleeps included.
    assert seconds["test_slow.py"] >= 0.4


def test_without_the_switch_nothing_is_counted_or_written(tree):
    proc, written = _pytest(tree, "-n", "2", switch=False)
    assert _summary(proc.stdout) == SUMMARY, proc.stdout
    assert written == ""
    assert shardcount.PREFIX not in proc.stdout


def test_without_github_output_the_count_is_still_printed(tree):
    # With no GITHUB_OUTPUT the policy job reads an empty count and fails, so the shard writes nowhere else.
    proc, written = _pytest(tree, "-n", "2", switch=True, github_output=False)
    assert written == ""
    assert f"{shardcount.PREFIX} collected {COUNT}" in proc.stdout.splitlines()


def test_the_shards_turn_the_count_on():
    spec = importlib.util.spec_from_file_location("check_repo_for_shardcount", REPO / "scripts" / "check_repo.py")
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    assert check_repo.SHARD_ENV[shardcount.SWITCH] == "1"
