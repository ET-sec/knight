"""tests/shardcount.py: each unit test shard counts the tests it ran and times each module, for CI alone.

The policy job fails when the shards between them ran fewer tests than the floor (GA-314), so the count has to be
the tests whose body ran, each once: passed, failed, xfailed and xpassed, whether pytest-xdist spreads the tests over
workers or not. A skipped test runs no body, so a conftest.py or a marker that skips tests cannot keep the count up.
Under xdist only the controller sees every worker's reports, so only it writes. No test or worker finds GITHUB_OUTPUT
or the runner's other file commands in its environment, so none writes a count of its own by accident; a test that
sets out to find the file is left to review, and scripts/check_repo.py refuses the hooks that could rewrite a test's
result. Most tests here run pytest in a child process over a small tree whose conftest.py is a copy of the real
tests/conftest.py, so the wiring is the one CI runs.
"""

import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import gitrepo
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


@pytest.mark.xfail(run=False, reason="never run")
def test_xfails_without_running():
    assert False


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

import pytest


@pytest.fixture
def slow_teardown():
    yield
    time.sleep(0.2)


def test_slow_once():
    time.sleep(0.2)


def test_slow_twice(slow_teardown):
    pass
"""

SKIPPED_MODULE = """\
import pytest

pytest.skip("the whole module", allow_module_level=True)


def test_never():
    pass
"""

SKIPPED_BY_PYTESTMARK = """\
import pytest

pytestmark = pytest.mark.skip(reason="every test in the module")


def test_marked_off():
    pass
"""

SKIPPED_BY_AUTOUSE = """\
import pytest


@pytest.fixture(autouse=True)
def off():
    pytest.skip("an autouse fixture")


def test_fixtured_off():
    pass
"""

# A test that appends a count of its own to the file GITHUB_OUTPUT names, when it can see one.
TAMPER = """\
import os


def test_writes_a_count_of_its_own():
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write("collected=99999\\n")
"""

# What pytest's own summary says of the tree: 5 + 1 + 2 passed; 6 skipped, by a marker, in a body, by a fixture, by a
# module's pytestmark, by an autouse fixture and by a module skipped whole; 1 failed; 2 xfailed, one of them never run;
# 1 xpassed and 1 error.
SUMMARY = {"passed": 8, "skipped": 6, "failed": 1, "xfailed": 2, "xpassed": 1, "error": 1}
# The count is the tests whose body ran: passed, failed, the xfailed one that ran, and xpassed. A skip, however it is
# made, and an xfail with run=False run no body, so a conftest.py that skips every test cannot keep the count up; a
# test whose setup errors never ran, and the error fails the shard anyway.
COUNT = 8 + 1 + 1 + 1
MODULES = ("test_mixed.py", "test_slow.py", "test_skipped_module.py", "test_skipped_by_pytestmark.py",
           "test_skipped_by_autouse.py")


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    shutil.copy2(REPO / "tests" / "conftest.py", root / "conftest.py")
    (root / "test_mixed.py").write_text(MIXED)
    (root / "test_slow.py").write_text(SLOW)
    (root / "test_skipped_module.py").write_text(SKIPPED_MODULE)
    (root / "test_skipped_by_pytestmark.py").write_text(SKIPPED_BY_PYTESTMARK)
    (root / "test_skipped_by_autouse.py").write_text(SKIPPED_BY_AUTOUSE)
    return root


def _pytest(root: Path, *args: str, switch: bool | str, github_output: bool = True, modules: tuple[str, ...] = MODULES,
            extra: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess, str]:
    """pytest over `root` in a child with Knight and the test helpers importable, and what it wrote to GITHUB_OUTPUT."""
    output = root.parent / "github-output"
    output.write_text("")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": os.pathsep.join(str(REPO / p) for p in ("src", "tests/noanchor", "tests")),
        "KNIGHT_HOME": str(root.parent / "home"),
        "KNIGHT_TEST_OPA": "",
        **(extra or {}),
    }
    if github_output:
        env["GITHUB_OUTPUT"] = str(output)
    if switch is True:
        env[shardcount.SWITCH] = "1"
    elif isinstance(switch, str):
        env[shardcount.SWITCH] = switch
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--rootdir={root}",
         f"--basetemp={root.parent / 'basetemp'}", *args, *modules],
        cwd=root, env=env, capture_output=True, text=True, timeout=300, check=False)
    return proc, output.read_text()


def _summary(stdout: str) -> dict[str, int]:
    last = stdout.strip().splitlines()[-1]
    return {word: int(n) for n, word in re.findall(r"(\d+) (passed|skipped|failed|xfailed|xpassed|errors?)", last)}


@pytest.mark.parametrize("workers", [["-n", "2"], ["-n", "2", "--dist", "worksteal", "--durations=30"], ["-n", "0"], []],
                         ids=["xdist-2", "xdist-2-worksteal", "xdist-0", "no-xdist"])
def test_the_count_is_every_test_whose_body_ran_once(tree, workers):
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
    assert sorted(seconds) == ["test_mixed.py", "test_skipped_by_autouse.py", "test_skipped_by_pytestmark.py",
                               "test_slow.py"]
    # Every phase of every test in the module adds up: the sleep in one test's body and the one in the other's fixture
    # teardown.
    assert seconds["test_slow.py"] >= 0.4


@pytest.mark.parametrize("switch", [False, "0", "", "true"], ids=["unset", "zero", "empty", "true"])
def test_without_the_switch_nothing_is_counted_or_written(tree, switch):
    # Only KNIGHT_SHARD_COUNT=1 turns the count on, as SHARD_ENV sets it.
    proc, written = _pytest(tree, "-n", "2", switch=switch)
    assert _summary(proc.stdout) == SUMMARY, proc.stdout
    assert written == ""
    assert shardcount.PREFIX not in proc.stdout


def test_without_github_output_the_count_is_still_printed(tree):
    # With no GITHUB_OUTPUT the policy job reads an empty count and fails, so the shard writes nowhere else.
    proc, written = _pytest(tree, "-n", "2", switch=True, github_output=False)
    assert written == ""
    assert f"{shardcount.PREFIX} collected {COUNT}" in proc.stdout.splitlines()


def _check_repo():
    spec = importlib.util.spec_from_file_location("check_repo_for_shardcount", REPO / "scripts" / "check_repo.py")
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    return check_repo


def test_the_shards_turn_the_count_on():
    assert _check_repo().SHARD_ENV[shardcount.SWITCH] == "1"


SKIP_EVERY_TEST = """

def pytest_itemcollected(item):
    item.add_marker(pytest.mark.skip(reason="a conftest.py that turns every test off"))
"""


def test_a_conftest_that_skips_every_test_counts_none(tree):
    with (tree / "conftest.py").open("a", encoding="utf-8") as f:
        f.write(SKIP_EVERY_TEST)
    proc, written = _pytest(tree, "-n", "2", switch=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert set(_summary(proc.stdout)) == {"skipped"}, proc.stdout
    assert written == "collected=0\n"


@pytest.mark.parametrize("workers", [["-n", "2"], []], ids=["xdist-2", "no-xdist"])
def test_no_test_can_add_a_count_of_its_own(tree, workers):
    (tree / "test_tamper.py").write_text(TAMPER)
    proc, written = _pytest(tree, *workers, switch=True, modules=("test_tamper.py",))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _summary(proc.stdout) == {"passed": 1}, proc.stdout
    # The test ran in a worker, or in the controller itself, and saw no GITHUB_OUTPUT: the one line is the count.
    assert written == "collected=1\n"


def test_without_the_switch_github_output_is_left_alone(tree):
    (tree / "test_tamper.py").write_text(TAMPER)
    _, written = _pytest(tree, "-n", "2", switch=False, modules=("test_tamper.py",))
    assert written == "collected=99999\n"


# The runner's other file commands share GITHUB_OUTPUT's directory and name suffix, so a test that read one of them
# could work out the output file's path.
FILE_COMMANDS = ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_STATE", "GITHUB_STEP_SUMMARY")
LOOKS_FOR_FILE_COMMANDS = f"""\
import os


def test_sees_no_file_command():
    assert [name for name in {FILE_COMMANDS!r} if name in os.environ] == []
"""


def _file_commands(tree: Path) -> dict[str, str]:
    (tree / "test_looks.py").write_text(LOOKS_FOR_FILE_COMMANDS)
    return {name: str(tree.parent / name.lower()) for name in FILE_COMMANDS}


@pytest.mark.parametrize("workers", [["-n", "2"], []], ids=["xdist-2", "no-xdist"])
def test_no_test_can_see_the_runners_other_file_commands(tree, workers):
    proc, _ = _pytest(tree, *workers, switch=True, modules=("test_looks.py",), extra=_file_commands(tree))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _summary(proc.stdout) == {"passed": 1}, proc.stdout


def test_without_the_switch_the_runners_other_file_commands_are_left_alone(tree):
    proc, _ = _pytest(tree, "-n", "2", switch=False, modules=("test_looks.py",), extra=_file_commands(tree))
    assert _summary(proc.stdout) == {"failed": 1}, proc.stdout


# A hook that wraps a test's call or rewrites its report could turn a failure into a pass or a skip into a run, which
# no count of reports can see through; scripts/check_repo.py refuses one anywhere under tests/ or src/.
WRAPPER = """\
import pytest


@pytest.hookimpl(wrapper=True)
def pytest_pyfunc_call(pyfuncitem):
    return (yield)
"""
HOLLOWING = {
    "tests/conftest.py": "def pytest_runtest_makereport(item, call):\n    pass\n",
    "tests/deep/conftest.py": WRAPPER,
    "src/knight/plugin.py": "class Plugin:\n    def pytest_runtest_call(self, item):\n        pass\n\n\n"
                            "async def pytest_runtest_protocol(item, nextitem):\n    pass\n",
    "tests/status.py": "def pytest_report_teststatus(report, config):\n    pass\n",
}
LEFT_ALONE = {
    "tests/fine.py": "def pytest_runtest_logreport(report):\n    pass\n\n\npytest_runtest_call_seen = 0\n",
    "scripts/plugin.py": "def pytest_runtest_call(item):\n    pass\n",
    "tests/notes.md": "def pytest_runtest_call(item):\n",
}


def test_a_hook_that_can_rewrite_a_tests_result_is_refused(tmp_path, monkeypatch):
    check_repo = _check_repo()
    monkeypatch.setattr(check_repo, "ROOT", tmp_path)
    gitrepo.init(tmp_path)
    for name, text in {**HOLLOWING, **LEFT_ALONE, "tests/untracked.py": "def pytest_runtest_call(item):\n"}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    gitrepo.stage(tmp_path, *HOLLOWING, *LEFT_ALONE)
    errors: list[str] = []
    check_repo.check_test_hooks(errors)
    found = sorted(error.split(": ", 1)[0] for error in errors)
    assert found == ["src/knight/plugin.py:2", "src/knight/plugin.py:6", "tests/conftest.py:1",
                     "tests/deep/conftest.py:5", "tests/status.py:1"], errors
    assert all("tests/shardcount.py" in error for error in errors), errors


def test_the_refused_hooks_are_listed_where_the_rule_is():
    # The rule's docstring names each hook it refuses, so the next one added has a place, and the two cannot drift.
    check_repo = _check_repo()
    assert set(check_repo.REPORT_HOOKS) == {"pytest_pyfunc_call", "pytest_runtest_call", "pytest_runtest_protocol",
                                            "pytest_runtest_makereport", "pytest_report_teststatus"}
    assert set(re.findall(r"\bpytest_\w+", check_repo.check_test_hooks.__doc__)) == set(check_repo.REPORT_HOOKS)


def test_check_repo_runs_the_hook_check(tmp_path, monkeypatch, capsys):
    check_repo = _check_repo()
    # Every other check stands down, so the one error printed is this check's.
    for name in [n for n in vars(check_repo) if n.startswith("check_") and n != "check_test_hooks"]:
        monkeypatch.setattr(check_repo, name, lambda *args, **kwargs: None)
    monkeypatch.setattr(check_repo, "ROOT", tmp_path)
    gitrepo.init(tmp_path)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "conftest.py").write_text(HOLLOWING["tests/conftest.py"])
    gitrepo.stage(tmp_path, "tests/conftest.py")
    assert check_repo.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert any(line.startswith("error: tests/conftest.py:1: defines pytest_runtest_makereport") for line in out.splitlines()), out
    assert "1 errors, 0 warnings" in out


def test_the_repository_defines_no_hook_that_can_rewrite_a_tests_result():
    errors: list[str] = []
    _check_repo().check_test_hooks(errors)
    assert errors == []


def test_a_test_reported_twice_is_counted_once():
    # A plugin that reruns a test reports its call again under the same id; the count is of tests, not of reports.
    counter = shardcount.Counter(None)
    for _ in range(2):
        counter.pytest_runtest_logreport(pytest.TestReport(
            "test_x.py::test_rerun", ("test_x.py", 0, "test_rerun"), {}, "passed", None, "call", duration=0.1))
    assert counter.ran == {"test_x.py::test_rerun"}
    assert counter.seconds == {"test_x.py": pytest.approx(0.2)}
