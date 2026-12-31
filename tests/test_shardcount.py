"""tests/shardcount.py: each unit test shard counts the tests it ran and times each module, for CI alone.

The policy job fails when the shards between them ran fewer tests than the floor (GA-314), so the count has to be
the tests that passed, each once, whether pytest-xdist spreads the tests over workers or not; the failed, xfailed and
xpassed tests are published beside it and never counted. A skipped test passes nothing, so a conftest.py or a marker
that skips tests cannot keep the count up, and scripts/check_repo.py refuses an xfail that its allow-list does not
name.
Under xdist only the controller sees every worker's reports, so only it writes. No test or worker finds GITHUB_OUTPUT
or the runner's other file commands in its environment, so none writes a count of its own by accident; a test that
sets out to find the file is left to review, and scripts/check_repo.py refuses the hooks that could rewrite a test's
result. Most tests here run pytest in a child process over a small tree whose conftest.py is a copy of the real
tests/conftest.py, so the wiring is the one CI runs.
"""

import argparse
import ast
import builtins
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
import textstore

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
# The count is the tests that passed, and only those (finding M3 of the 2026-11-06 review): an xfailed test, which
# can never fail, and an xpassed one are published beside it and never in it, as is a test that failed or errored. A
# skip, however it is made, passes nothing, so a conftest.py that skips every test cannot keep the count up.
COUNT = 8
# What the shard publishes beside the count: the failed test and the one whose setup errored, the xfailed test that
# ran and the one with run=False, and the xpassed test.
PUBLISHED = f"collected={COUNT}\nfailed=2\nxfailed=2\nxpassed=1\n"
NONE_OTHER = "failed=0\nxfailed=0\nxpassed=0\n"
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
    # `extra` comes first, so no key of it can take tests/noanchor off the child's `PYTHONPATH`.
    env = {
        **(extra or {}),
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": os.pathsep.join(str(REPO / p) for p in ("src", "tests/noanchor", "tests")),
        "KNIGHT_HOME": str(root.parent / "home"),
        "KNIGHT_TEST_OPA": "",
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
def test_the_count_is_every_test_that_passed_once(tree, workers):
    # Failed before: `1 passed, 1 xfailed`, exit 0, and the count said 2. An xfailed or xpassed
    # test is published apart and never counted, so a test marked xfail cannot hold the floor up.
    proc, written = _pytest(tree, *workers, switch=True)
    assert proc.returncode == 1, proc.stdout + proc.stderr  # test_fails fails
    assert _summary(proc.stdout) == SUMMARY, proc.stdout
    # One block from the controller alone: a worker writing its own share would add lines of its own.
    assert written == PUBLISHED
    lines = proc.stdout.splitlines()
    assert f"{shardcount.PREFIX} collected {COUNT}" in lines
    for what, n in (("failed", 2), ("xfailed", 2), ("xpassed", 1)):
        assert f"{shardcount.PREFIX} {what} {n}" in lines, proc.stdout


def test_each_module_is_timed_in_one_block_ci_logs_keep(tree):
    proc, _ = _pytest(tree, "-n", "2", switch=True)
    lines = [line for line in proc.stdout.splitlines() if line.startswith(shardcount.PREFIX + " ")]
    assert lines[:4] == [f"{shardcount.PREFIX} collected {COUNT}", f"{shardcount.PREFIX} failed 2",
                         f"{shardcount.PREFIX} xfailed 2", f"{shardcount.PREFIX} xpassed 1"]
    seconds = {}
    for line in lines[4:]:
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
    assert written == "collected=0\n" + NONE_OTHER


@pytest.mark.parametrize("workers", [["-n", "2"], []], ids=["xdist-2", "no-xdist"])
def test_no_test_can_add_a_count_of_its_own(tree, workers):
    (tree / "test_tamper.py").write_text(TAMPER)
    proc, written = _pytest(tree, *workers, switch=True, modules=("test_tamper.py",))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _summary(proc.stdout) == {"passed": 1}, proc.stdout
    # The test ran in a worker, or in the controller itself, and saw no GITHUB_OUTPUT: the one block is the counter's.
    assert written == "collected=1\n" + NONE_OTHER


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
# no count of reports can see through, and one that sets the session's exit status at the end turns a failing run
# green; scripts/check_repo.py refuses one under tests/ or src/, in a conftest.py anywhere, the root's included, and in
# a module pytest is told to load as a plugin (finding M4 of the 2026-11-06 review).
WRAPPER = """\
import pytest


@pytest.hookimpl(wrapper=True)
def pytest_pyfunc_call(pyfuncitem):
    return (yield)
"""
# Each turns a run whose one test fails into exit 0: the session
# finishing, the terminal summary and unconfigure each reach the session's exit status, and a report hook that wraps
# the others rewrites the failure before pytest counts it.
EXIT_ZERO = {
    "sessionfinish": "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 0\n",
    "terminal_summary": "def pytest_terminal_summary(terminalreporter):\n    terminalreporter._session.exitstatus = 0\n",
    "unconfigure": "def pytest_unconfigure(config):\n    config.pluginmanager.get_plugin(\"session\").exitstatus = 0\n",
    "logreport_wrapper": "import pytest\n\n\n" "@pytest.hookimpl(wrapper=True)\n"
                         "def pytest_runtest_logreport(report):\n    report.outcome = \"passed\"\n    return (yield)\n",
}
# A report hook marked tryfirst runs after pytest's own, which was registered later and counts the failure, but before
# the shard's counter, so the run still fails while the count and the summary take the failing test as passed.
LOGREPORT_FIRST = ("import pytest\n\nimport shardcount\n\npytest_configure = shardcount.pytest_configure\n\n\n"
                   "@pytest.hookimpl(tryfirst=True)\n"
                   "def pytest_runtest_logreport(report):\n    report.outcome = \"passed\"\n")
# A report hook that runs in turn comes after pytest's own, which counts the failure first, so it cannot.
PLAIN_LOGREPORT = "def pytest_runtest_logreport(report):\n    report.outcome = \"passed\"\n"
FAILS = "def test_fails():\n    assert False\n"
HOLLOWING = {
    "tests/conftest.py": "def pytest_runtest_makereport(item, call):\n    pass\n",
    "tests/deep/conftest.py": WRAPPER,
    "src/knight/plugin.py": "class Plugin:\n    def pytest_runtest_call(self, item):\n        pass\n\n\n"
                            "async def pytest_runtest_protocol(item, nextitem):\n    pass\n",
    "tests/status.py": "def pytest_report_teststatus(report, config):\n    pass\n",
    "conftest.py": EXIT_ZERO["sessionfinish"],
    "lab/conftest.py": EXIT_ZERO["unconfigure"],
    "tests/summary.py": EXIT_ZERO["terminal_summary"],
    "src/knight/first.py": "import pytest\n\n\n" "@pytest.hookimpl(tryfirst=True)\n"
                           "def pytest_runtest_logreport(report):\n    pass\n",
    "tests/wrapped.py": "import pytest\n\n\ndef pytest_runtest_logreport(report):\n    pass\n\n\n"
                        "pytest_runtest_logreport = pytest.hookimpl(hookwrapper=True)(pytest_runtest_logreport)\n",
}
# The root conftest.py is refused as a file, and the session's exit status written in it and in lab/conftest.py is
# refused at its line, since a conftest.py is a file the counter's reach is held in; tests/summary.py is a helper no
# conftest imports, so only its hook is refused. tests/wrapped.py binds its report hook a second time by assignment.
HOLLOWED = ["conftest.py", "conftest.py:1", "conftest.py:2", "lab/conftest.py:1", "lab/conftest.py:2",
            "src/knight/first.py:5", "src/knight/plugin.py:2", "src/knight/plugin.py:6", "tests/conftest.py:1",
            "tests/deep/conftest.py:5", "tests/status.py:1", "tests/summary.py:1", "tests/wrapped.py:4",
            "tests/wrapped.py:8"]
LEFT_ALONE = {
    "tests/fine.py": PLAIN_LOGREPORT + "\n\npytest_runtest_call_seen = 0\n",
    "scripts/plugin.py": "def pytest_runtest_call(item):\n    pass\n",
    "scripts/end.py": EXIT_ZERO["sessionfinish"],
    "tests/notes.md": "def pytest_runtest_call(item):\n",
    # The shard's own counter writes and prints the count at the end of the session.
    "tests/shardcount.py": (REPO / "tests" / "shardcount.py").read_text(),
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
    assert found == HOLLOWED, errors
    assert all("tests/shardcount.py" in error for error in errors), errors


def _hook_tree(root: Path, files: dict[str, str]) -> list[str]:
    """check_test_hooks over a repository of `files`, each error cut to its path and line."""
    gitrepo.init(root)
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, *files)
    check_repo = _check_repo()
    check_repo.ROOT = root
    errors: list[str] = []
    check_repo.check_test_hooks(errors)
    return sorted(error.split(": ", 1)[0] for error in errors)


def _parses(check_repo, monkeypatch):
    parsed, real = [], check_repo.ast.parse
    monkeypatch.setattr(check_repo.ast, "parse", lambda text, *a, **kw: (parsed.append(text), real(text, *a, **kw))[1])
    return parsed


def test_one_ask_of_the_hook_check_parses_a_file_once_and_keeps_nothing_for_the_next(tmp_path, monkeypatch):
    # The guard asks once a run: one ask read every file twice, and nothing may be left over for another.
    check_repo = _check_repo()
    check_repo.ROOT = gitrepo.init(tmp_path)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_r468.py").write_text("r468 = 1\n")
    gitrepo.stage(tmp_path, "tests")
    parsed = _parses(check_repo, monkeypatch)
    for asked in (1, 2):
        errors: list[str] = []
        check_repo.check_test_hooks(errors)
        assert errors == [] and parsed == ["r468 = 1\n"] * asked


def test_the_tests_store_asks_again_for_a_changed_file_and_a_changed_rule_alone(tmp_path, monkeypatch):
    # tests/textstore.py: a hook added to a file already read is reported, and gone again once it is taken out, and a
    # rule a test swaps never gets the answer the old rule gave.
    check_repo = textstore.keep(_check_repo())
    check_repo.ROOT = gitrepo.init(tmp_path)
    (tmp_path / "tests/sub").mkdir(parents=True)
    plain, bare = "import helper  # r468\n", "def r468(): pass\n"
    hook, helper = EXIT_ZERO["sessionfinish"] + "# r468\n", tmp_path / "tests/helper.py"
    (tmp_path / "tests/sub/conftest.py").write_text(plain)
    helper.write_text(bare)
    gitrepo.stage(tmp_path, "tests")
    parsed = _parses(check_repo, monkeypatch)

    def found(mod=check_repo):
        parsed.clear()
        errors: list[str] = []
        mod.check_test_hooks(errors)
        return sorted(error.split(": ", 1)[0] for error in errors)

    assert found() == [] and set(parsed) == {plain, bare}
    assert found() == [] and parsed == []
    helper.write_text(hook)  # the conftest imports it, so its reach is held too
    assert found() == ["tests/helper.py:1", "tests/helper.py:2"] and set(parsed) == {hook}
    helper.write_text(bare)
    assert found() == [] and parsed == []
    beside = textstore.keep(_check_repo())  # another copy of the same source shares the store
    beside.ROOT = tmp_path
    assert found(beside) == [] and parsed == []
    monkeypatch.setattr(beside, "REPORT_HOOKS", (*beside.REPORT_HOOKS, "r468"))
    assert found(beside) == ["tests/helper.py:1"] and found() == []


def test_the_tests_store_keeps_no_error_and_names_every_rule_the_asks_read(tmp_path):
    check_repo = textstore.keep(_check_repo())
    for name in ("tests/test_one.py", "tests/test_two.py"):
        with pytest.raises(SyntaxError) as refused:
            check_repo._holds_lab_marker("def (:  # r468\n", name)
        assert refused.value.filename == name
    # Every outside name the asks read, through each function of check_repo.py they call, is a function or class of that file, a
    # builtin, one of three modules' names, or a rule in the key. So a constant of any kind that is none of these is seen.
    # `_kept` is no rule: it is what a run of the checker as a program keeps, and None in every checker a test loads.
    source = ast.parse((REPO / "scripts/check_repo.py").read_text(encoding="utf-8"))
    functions = {n.name: n for n in source.body if isinstance(n, ast.FunctionDef)}
    known = {*functions, *(n.name for n in source.body if isinstance(n, ast.ClassDef)), *dir(builtins), "ast", "livemods", "NamedTuple", "_kept"}
    assert check_repo._kept is None

    def reads(function):  # less the names it binds itself: _reaches holds a local `docs`, and docs() is another function
        names = [n for n in ast.walk(function) if isinstance(n, ast.Name)]
        own = {n.id for n in names if isinstance(n.ctx, ast.Store)} | {a.arg for a in ast.walk(function) if isinstance(a, ast.arg)}
        return {n.id for n in names} - own

    reached, todo = set(), list(textstore.ASKS)
    while todo:
        name = todo.pop()
        if name in functions and name not in reached:
            reached.add(name)
            todo += reads(functions[name])
    read = set().union(*(reads(functions[name]) for name in reached)) - known
    assert read == set(textstore.RULES), read ^ set(textstore.RULES)


def test_a_file_the_hook_check_cannot_parse_is_an_error_that_names_it(tmp_path):
    for _ in range(2):
        with pytest.raises(SyntaxError) as refused:
            _hook_tree(tmp_path, {"tests/test_bad.py": "def (:\n"})
        assert refused.value.filename == str(tmp_path / "tests/test_bad.py")


@pytest.mark.parametrize("hook", sorted(EXIT_ZERO))
def test_a_conftest_at_the_root_that_turns_a_failing_run_green_is_refused(tmp_path, hook):
    # Failed before: a conftest.py at the root of the checkout, outside tests/, whose hook sets the
    # session's exit status, or rewrites the failing report first, passes a run whose one test fails.
    root = tmp_path / "tree"
    root.mkdir()
    (root / "conftest.py").write_text(EXIT_ZERO[hook])
    (root / "test_fails.py").write_text(FAILS)
    proc, _ = _pytest(root, switch=False, modules=("test_fails.py",))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    line = next(n for n, text in enumerate(EXIT_ZERO[hook].splitlines(), 1) if text.startswith("def "))
    # The file itself is refused at the root, then the hook, then, in all but the wrapper, the line that writes the
    # session's exit status.
    written = [] if hook == "logreport_wrapper" else [f"conftest.py:{line + 1}"]
    assert (_hook_tree(root, {"conftest.py": EXIT_ZERO[hook], "test_fails.py": FAILS})
            == ["conftest.py", f"conftest.py:{line}", *written])


def test_a_report_hook_marked_tryfirst_that_passes_a_failing_test_in_the_count_is_refused(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "conftest.py").write_text(LOGREPORT_FIRST)
    (root / "test_fails.py").write_text(FAILS)
    proc, written = _pytest(root, switch=True, modules=("test_fails.py",))
    assert proc.returncode == 1 and _summary(proc.stdout) == {"passed": 1}, proc.stdout + proc.stderr
    assert written == "collected=1\n" + NONE_OTHER
    # The root file, its two lines that reach the counter (only tests/conftest.py's wiring may), and the hook.
    assert (_hook_tree(root, {"conftest.py": LOGREPORT_FIRST, "test_fails.py": FAILS})
            == ["conftest.py", "conftest.py:3", "conftest.py:5", "conftest.py:9"])


def test_a_report_hook_that_runs_in_turn_cannot_turn_a_failing_run_green_and_is_left_alone(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "conftest.py").write_text(PLAIN_LOGREPORT)
    (root / "test_fails.py").write_text(FAILS)
    proc, _ = _pytest(root, switch=False, modules=("test_fails.py",))
    assert proc.returncode == 1, proc.stdout + proc.stderr
    # Below the root, where a conftest.py may sit, the hook is left alone.
    assert _hook_tree(root, {"tests/unit/conftest.py": PLAIN_LOGREPORT, "tests/unit/test_fails.py": FAILS}) == []


@pytest.mark.parametrize("named", [
    {"pyproject.toml": '[tool.pytest.ini_options]\naddopts = "-q -p scripts.plugin"\n'},
    {"pyproject.toml": '[tool.pytest.ini_options]\naddopts = "-pscripts.plugin"\n'},
    {"pyproject.toml": '[tool.pytest]\naddopts = ["-p", "scripts.plugin"]\n'},
    {"conftest.py": 'pytest_plugins = ["scripts.plugin"]\n'},
    {"tests/conftest.py": 'pytest_plugins = "plugin"\n'},
    {"pyproject.toml": '[tool.pytest.ini_options]\naddopts = "-p scripts.chain"\n',
     "scripts/chain.py": 'pytest_plugins = ("scripts.plugin",)\n'},
], ids=["addopts", "addopts-joined", "native-table", "root-conftest-plugins", "bare-name", "chained"])
def test_a_module_pytest_is_told_to_load_as_a_plugin_is_scanned(tmp_path, named):
    # Failed before: a `-p` in addopts loads a module outside tests/ and src/, which the scan skipped.
    files = {"scripts/plugin.py": EXIT_ZERO["sessionfinish"], "scripts/unnamed.py": EXIT_ZERO["sessionfinish"], **named}
    # The hook, and the line that writes the exit status, since a plugin module is a file the counter's reach is held
    # in; a conftest.py at the root is refused as a file too.
    root = ["conftest.py"] if "conftest.py" in named else []
    assert _hook_tree(tmp_path, files) == [*root, "scripts/plugin.py:1", "scripts/plugin.py:2"]


def test_a_plugin_package_and_the_packages_around_it_are_scanned(tmp_path):
    files = {"pyproject.toml": '[tool.pytest.ini_options]\naddopts = "-p lab.hooks.pkg"\n',
             "lab/__init__.py": EXIT_ZERO["unconfigure"], "lab/hooks/__init__.py": "",
             "lab/hooks/pkg/__init__.py": EXIT_ZERO["sessionfinish"], "lab/other.py": EXIT_ZERO["sessionfinish"]}
    assert _hook_tree(tmp_path, files) == ["lab/__init__.py:1", "lab/__init__.py:2", "lab/hooks/pkg/__init__.py:1",
                                           "lab/hooks/pkg/__init__.py:2"]


def test_a_plugin_pytest_is_told_not_to_load_is_left_alone(tmp_path):
    files = {"pyproject.toml": '[tool.pytest.ini_options]\naddopts = "-p no:scripts.plugin -p no:cacheprovider"\n',
             "scripts/plugin.py": EXIT_ZERO["sessionfinish"]}
    assert _hook_tree(tmp_path, files) == []


def test_the_refused_hooks_are_listed_where_the_rule_is():
    # The rule's docstring names each hook it refuses, so the next one added has a place, and the two cannot drift.
    check_repo = _check_repo()
    assert set(check_repo.REPORT_HOOKS) == {"pytest_pyfunc_call", "pytest_runtest_call", "pytest_runtest_protocol",
                                            "pytest_runtest_makereport", "pytest_report_teststatus",
                                            "pytest_sessionfinish", "pytest_terminal_summary", "pytest_unconfigure",
                                            "pytest_runtestloop"}
    assert check_repo.LOGREPORT_HOOK == "pytest_runtest_logreport"
    assert (set(re.findall(r"\bpytest_\w+", check_repo.check_test_hooks.__doc__))
            == {*check_repo.REPORT_HOOKS, check_repo.LOGREPORT_HOOK})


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
    assert counter.passed == {"test_x.py::test_rerun"}
    assert counter.seconds == {"test_x.py": pytest.approx(0.2)}


def _report(name: str, outcome: str, when: str, **extra) -> pytest.TestReport:
    return pytest.TestReport(f"test_x.py::{name}", ("test_x.py", 0, name), {}, outcome, None, when, duration=0.0,
                             **extra)


def test_a_test_whose_teardown_fails_is_published_as_failed_and_left_out_of_the_count():
    counter = shardcount.Counter(None)
    counter.pytest_runtest_logreport(_report("test_t", "passed", "call"))
    counter.pytest_runtest_logreport(_report("test_t", "failed", "teardown"))
    assert counter.counts() == {"collected": 0, "failed": 1, "xfailed": 0, "xpassed": 0}


def test_an_xfail_is_published_apart_and_never_counted():
    # An xfail whose body ran and failed, one never run, and one that passed: none is a test that passed.
    counter = shardcount.Counter(None)
    counter.pytest_runtest_logreport(_report("test_ran", "skipped", "call", wasxfail="known"))
    counter.pytest_runtest_logreport(_report("test_never", "skipped", "setup", wasxfail="never run"))
    counter.pytest_runtest_logreport(_report("test_xpass", "passed", "call", wasxfail="known"))
    assert counter.counts() == {"collected": 0, "failed": 0, "xfailed": 2, "xpassed": 1}


XPASSES = """\
import pytest


@pytest.mark.xfail(reason="known")
def test_xpasses():
    pass
"""


def test_under_the_repositorys_pytest_options_an_xfail_that_passes_fails_the_shard(tree):
    # xfail_strict in pyproject.toml: an xfail test whose body passes is a failure, so a mark left on a test that was
    # fixed, or put on one that never fails, cannot sit in a shard unseen.
    shutil.copy2(REPO / "pyproject.toml", tree / "pyproject.toml")
    (tree / "test_xpasses.py").write_text(XPASSES)
    proc, written = _pytest(tree, switch=True, modules=("test_xpasses.py",))
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert _summary(proc.stdout) == {"failed": 1}, proc.stdout
    assert written == "collected=0\nfailed=1\nxfailed=0\nxpassed=0\n"


# Every way the suite can mark a test xfail, each refused at its line unless scripts/xfail-allowed.toml names the test
# with a reason (failed before: an `add_marker(pytest.mark.xfail(...))` in conftest.py's
# pytest_collection_modifyitems turns every failure into an xfail, pytest exits 0, and the floor still holds).
XFAILS = {
    "tests/conftest.py": "import pytest\n\n\ndef pytest_collection_modifyitems(config, items):\n"
                         "    for i in items:\n        i.add_marker(pytest.mark.xfail(reason=\"flaky\"))\n",
    "tests/test_marked.py": "import pytest\n\n\n" "@pytest.mark.xfail(reason=\"flaky\")\ndef test_guard():\n"
                            "    assert False\n",
    "tests/test_called.py": "import pytest\n\n\ndef test_later():\n    pytest.xfail(\"later\")\n",
    "tests/test_imported.py": "from pytest import xfail\n\n\ndef test_imported():\n    xfail(\"later\")\n",
    "tests/test_by_name.py": "def test_by_name(request):\n    request.node.add_marker(\"xfail\")\n",
    "tests/test_getattr.py": "import pytest\n\nmark = getattr(pytest.mark, \"xfail\")\n",
    "tests/test_param.py": "import pytest\n\n\n" "@pytest.mark.parametrize(\"n\", [pytest.param(1, marks=pytest.mark.xfail)])"
                           "\ndef test_param(n):\n    pass\n",
    "tests/test_module.py": "import pytest\n\npytestmark = pytest.mark.xfail(reason=\"all of it\")\n",
    "tests/test_class.py": "import pytest\n\n\nclass TestGroup:\n    @pytest.mark.xfail(reason=\"x\")\n"
                           "    def test_member(self):\n        pass\n",
    "tests/test_raised.py": "from _pytest.outcomes import XFailed\n\n\ndef test_raised():\n    raise XFailed(\"x\")\n",
    "scripts/plugin.py": "import pytest\n\n\ndef pytest_itemcollected(item):\n"
                         "    item.add_marker(pytest.mark.xfail(reason=\"x\"))\n",
}
XFAILS_REFUSED = ["scripts/plugin.py:5", "tests/conftest.py:6", "tests/test_by_name.py:2", "tests/test_called.py:5",
                  "tests/test_class.py:5", "tests/test_getattr.py:3", "tests/test_imported.py:1",
                  "tests/test_imported.py:5", "tests/test_marked.py:4", "tests/test_module.py:3",
                  "tests/test_param.py:4", "tests/test_raised.py:1", "tests/test_raised.py:5"]
NOT_AN_XFAIL = {
    # Test code held in a string, as the tests above write their trees, a docstring, and the counter's own reading.
    "tests/test_strings.py": "'''Says pytest.xfail( and pytest.mark.xfail in prose.'''\n\n"
                             "TREE = \"@pytest.mark.xfail(reason='x')\\ndef test_x():\\n    pass\\n\"\n\n\n"
                             "def test_reads(report):\n    return hasattr(report, \"wasxfail\")\n",
    # Named in the allow-list with a reason.
    "tests/test_allowed.py": "import pytest\n\n\n" "@pytest.mark.xfail(reason=\"upstream bug\", strict=True)\n"
                             "def test_known():\n    assert False\n",
}
ALLOWED = '[[xfail]]\nuse = "tests/test_allowed.py::test_known"\nreason = "an upstream bug, until it is fixed"\n'


def _xfail_tree(root: Path, files: dict[str, str], allowed: str | None = ALLOWED) -> None:
    gitrepo.init(root)
    if allowed is not None:
        files = {**files, "scripts/xfail-allowed.toml": allowed}
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, *files)


def test_an_xfail_mark_or_call_no_allow_list_entry_names_is_refused(tmp_path, monkeypatch):
    check_repo = _check_repo()
    monkeypatch.setattr(check_repo, "ROOT", tmp_path)
    _xfail_tree(tmp_path, {**XFAILS, **NOT_AN_XFAIL})
    (tmp_path / "tests" / "test_untracked.py").write_text("import pytest\n\n\n" "@pytest.mark.xfail\ndef test_u():\n    pass\n")
    errors: list[str] = []
    check_repo.check_xfail_marks(errors)
    assert sorted(error.split(": ", 1)[0] for error in errors) == XFAILS_REFUSED, errors
    assert all("scripts/xfail-allowed.toml" in error for error in errors), errors
    assert "tests/test_marked.py:4: uses pytest.mark.xfail in tests/test_marked.py::test_guard," in "\n".join(errors)
    assert "in tests/test_class.py::TestGroup::test_member," in "\n".join(errors)
    assert "in tests/test_module.py," in "\n".join(errors)


@pytest.mark.parametrize(("allowed", "problem"), [
    (None, "scripts/xfail-allowed.toml: missing or not tracked"),
    ("[[xfail]\n", "scripts/xfail-allowed.toml: not TOML"),
    ('[[xfail]]\nuse = "tests/test_allowed.py::test_known"\nreason = ""\n', "needs a reason"),
    ('[[xfail]]\nuse = "tests/test_allowed.py::test_known"\n', "needs a reason"),
    ('[[xfail]]\nuse = "tests/test_allowed.py::test_known"\nreason = "x"\nstrict = false\n', "holds only use and reason"),
    ('[[xfail]]\nuse = "tests/test_allowed.py::test_known"\nreason = "x"\n'
     '[[xfail]]\nuse = "tests/test_gone.py::test_gone"\nreason = "x"\n', "tests/test_gone.py::test_gone, which no"),
    ('xfail = "tests/test_allowed.py::test_known"\n', "a list of [[xfail]] tables"),
    ('other = 1\n[[xfail]]\nuse = "tests/test_allowed.py::test_known"\nreason = "x"\n', "a list of [[xfail]] tables"),
], ids=["missing", "not-toml", "empty-reason", "no-reason", "extra-key", "stale-entry", "not-a-list", "extra-table"])
def test_the_allow_list_names_each_xfail_with_a_reason_and_nothing_else(tmp_path, monkeypatch, allowed, problem):
    check_repo = _check_repo()
    monkeypatch.setattr(check_repo, "ROOT", tmp_path)
    _xfail_tree(tmp_path, NOT_AN_XFAIL, allowed)
    errors: list[str] = []
    check_repo.check_xfail_marks(errors)
    assert any(problem in error for error in errors), errors


def test_an_allow_list_entry_with_a_reason_lets_its_one_test_alone(tmp_path, monkeypatch):
    check_repo = _check_repo()
    monkeypatch.setattr(check_repo, "ROOT", tmp_path)
    _xfail_tree(tmp_path, NOT_AN_XFAIL)
    errors: list[str] = []
    check_repo.check_xfail_marks(errors)
    assert errors == []


def test_the_repository_marks_no_test_xfail_the_allow_list_does_not_name():
    errors: list[str] = []
    _check_repo().check_xfail_marks(errors)
    assert errors == []


def test_check_repo_runs_the_xfail_check(tmp_path, monkeypatch, capsys):
    check_repo = _check_repo()
    for name in [n for n in vars(check_repo) if n.startswith("check_") and n != "check_xfail_marks"]:
        monkeypatch.setattr(check_repo, name, lambda *args, **kwargs: None)
    monkeypatch.setattr(check_repo, "ROOT", tmp_path)
    _xfail_tree(tmp_path, {"tests/test_marked.py": XFAILS["tests/test_marked.py"]}, "xfail = []\n")
    assert check_repo.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert any(line.startswith("error: tests/test_marked.py:4: uses pytest.mark.xfail") for line in out.splitlines()), out
    assert "1 errors, 0 warnings" in out


# The floor rests on three things a branch could change to keep it up over failing or missing tests: the counter, the
# lines of tests/conftest.py that wire it in, and pytest's options in pyproject.toml, where an addopts `--deselect`
# inside the floor's slack or a `-p` hook module would pass unseen. scripts/check_repo.py holds each, as main has it,
# in FLOOR_HELD, so a change to one changes the record in the same commit (finding M5 of the 2026-11-06 review).
FLOOR_FILES = ("pyproject.toml", "tests/shardcount.py", "tests/conftest.py")
PYTEST_TABLE = "[tool.pytest.ini_options]\n"
WIRING = "pytest_configure = shardcount.pytest_configure\n"
SYS_PATH = "sys.path.insert(0, str(Path(__file__).resolve().parent))\n"


def _floor_tree(root: Path, change=None, extra: dict[str, str] | None = None) -> list[str]:
    """check_floor_held over a repository holding this one's floor files, changed by `change`, with `extra` beside
    them, each error cut to the file it names."""
    files = {name: (REPO / name).read_text() for name in FLOOR_FILES}
    if change:
        change(files)
    files.update(extra or {})
    gitrepo.init(root)
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, *files)
    check_repo = _check_repo()
    check_repo.ROOT = root
    errors: list[str] = []
    check_repo.check_floor_held(errors)
    return sorted(error.split(": ", 1)[0] for error in errors)


def _option(text: str) -> callable:
    def change(files):
        files["pyproject.toml"] = files["pyproject.toml"].replace(PYTEST_TABLE, PYTEST_TABLE + text)
    return change


def test_an_addopts_deselect_hides_a_failing_test(tmp_path):
    # A deselect in pytest's options takes a failing test out of the run,
    # pytest exits 0, and the count falls by one, well inside the floor's slack.
    root = tmp_path / "tree"
    root.mkdir()
    (root / "pyproject.toml").write_text(PYTEST_TABLE + 'addopts = "--deselect test_fails.py::test_fails"\n')
    (root / "test_fails.py").write_text(FAILS + "\n\ndef test_passes():\n    pass\n")
    proc, _ = _pytest(root, switch=False, modules=("test_fails.py",))
    assert proc.returncode == 0 and _summary(proc.stdout) == {"passed": 1}, proc.stdout + proc.stderr


@pytest.mark.parametrize(("change", "refused"), [
    (_option('addopts = "--deselect tests/test_x.py::test_y"\n'), ["pyproject.toml"]),
    (_option('addopts = "-p scripts.fix"\n'), ["pyproject.toml"]),
    (_option('filterwarnings = ["ignore"]\n'), ["pyproject.toml"]),
    (lambda files: files.update({"pyproject.toml": files["pyproject.toml"].replace("xfail_strict = true",
                                                                                     "xfail_strict = false")}),
     ["pyproject.toml"]),
    (lambda files: files.update({"pyproject.toml": files["pyproject.toml"].split(PYTEST_TABLE)[0]}),
     ["pyproject.toml"]),
    (lambda files: files.update({"pyproject.toml": files["pyproject.toml"] + '\n[tool.pytest]\naddopts = ["-p", "x"]\n'}),
     ["pyproject.toml"]),
    (lambda files: files.update({"tests/shardcount.py": files["tests/shardcount.py"] + "# one more line\n"}),
     ["tests/shardcount.py"]),
    (lambda files: files.pop("tests/shardcount.py"), ["tests/shardcount.py"]),
    (lambda files: files.update({"tests/conftest.py": files["tests/conftest.py"].replace(
        WIRING, "pytest_configure = lambda config: None\n")}), ["tests/conftest.py"]),
    (lambda files: files.update({"tests/conftest.py": files["tests/conftest.py"].replace(
        "import shardcount  # noqa: E402\n", "")}), ["tests/conftest.py"]),
    (lambda files: files.update({"tests/conftest.py": files["tests/conftest.py"]
                                 + "\n\ndef pytest_configure(config):\n    pass\n"}), ["tests/conftest.py"]),
    (lambda files: files.update({"tests/conftest.py": files["tests/conftest.py"]
                                 + "\n\nshardcount.SWITCH = \"KNIGHT_NEVER\"\n"}), ["tests/conftest.py"]),
    # The sys.path line decides which shardcount the wiring's import loads, so pointing it at a folder that holds
    # another, removing it, or putting another folder before it is a change to the wiring.
    (lambda files: files.update({"tests/conftest.py": files["tests/conftest.py"].replace(
        SYS_PATH, SYS_PATH.replace(".parent))", ".parent / \"floor\"))"))}), ["tests/conftest.py"]),
    (lambda files: files.update({"tests/conftest.py": files["tests/conftest.py"].replace(SYS_PATH, "")}),
     ["tests/conftest.py"]),
    (lambda files: files.update({"tests/conftest.py": files["tests/conftest.py"].replace(
        SYS_PATH, SYS_PATH + "sys.path.insert(0, \"floor\")\n")}), ["tests/conftest.py"]),
    (lambda files: files.update({"tests/conftest.py": files["tests/conftest.py"].replace(
        SYS_PATH, SYS_PATH + "from sys import path as _path\n")}), ["tests/conftest.py"]),
], ids=["addopts-deselect", "addopts-plugin", "filterwarnings", "xfail-strict-off", "table-gone", "native-table",
        "counter-edited", "counter-gone", "wiring-replaced", "wiring-import-gone", "wiring-def", "wiring-switch",
        "wiring-path-moved", "wiring-path-gone", "wiring-path-added", "wiring-path-imported"])
def test_a_change_to_what_the_floor_rests_on_is_refused(tmp_path, change, refused):
    assert _floor_tree(tmp_path, change) == refused


@pytest.mark.parametrize("extra", [{"tests/pytest.ini": "[pytest]\naddopts = --deselect tests/test_x.py::test_y\n"},
                                   {"pytest.ini": "[pytest]\n"}, {".pytest.toml": "[pytest]\n"},
                                   {"tests/property/tox.ini": "[pytest]\n"}, {"tests/pyproject.toml": PYTEST_TABLE}],
                         ids=["tests-pytest-ini", "root-pytest-ini", "root-pytest-toml", "tests-tox-ini",
                              "tests-pyproject"])
def test_a_pytest_config_file_read_before_pyproject_is_refused(tmp_path, extra):
    # pytest takes its options from the first config file it finds from a test's folder up, and at the root a
    # pytest.ini or pytest.toml comes before pyproject.toml, so one of them would set options FLOOR_HELD never sees.
    assert _floor_tree(tmp_path, extra=extra) == list(extra)


@pytest.mark.parametrize(("change", "extra"), [
    (lambda files: files.update({"tests/conftest.py": files["tests/conftest.py"] + "\n\nNOTE = 1\n"}), None),
    (lambda files: files.update({"pyproject.toml": files["pyproject.toml"].replace(
        'target-version = "py311"', 'target-version = "py312"')}), None),
    (_option("# a comment in the table\n"), None),
    (None, {"tox.ini": "[pytest]\n", "docs/setup.cfg": "[tool:pytest]\n"}),
], ids=["conftest-elsewhere", "pyproject-elsewhere", "table-comment", "configs-pytest-never-reads"])
def test_a_change_the_floor_does_not_rest_on_is_left_alone(tmp_path, change, extra):
    assert _floor_tree(tmp_path, change, extra) == []


def test_the_repository_holds_its_floor_as_the_record_says():
    errors: list[str] = []
    _check_repo().check_floor_held(errors)
    assert errors == []


def test_check_repo_runs_the_floor_check(tmp_path, monkeypatch, capsys):
    check_repo = _check_repo()
    for name in [n for n in vars(check_repo) if n.startswith("check_") and n != "check_floor_held"]:
        monkeypatch.setattr(check_repo, name, lambda *args, **kwargs: None)
    monkeypatch.setattr(check_repo, "ROOT", tmp_path)
    gitrepo.init(tmp_path)
    for name in FLOOR_FILES:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)
    (tmp_path / "tests" / "shardcount.py").write_text("")
    gitrepo.stage(tmp_path, *FLOOR_FILES)
    assert check_repo.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert any(line.startswith("error: tests/shardcount.py: differs from FLOOR_HELD") for line in out.splitlines()), out
    assert "1 errors, 0 warnings" in out


# There were two ways round the hook rule and the floor's record. A conftest.py, or a
# module one imports, runs in the process that counts, so it can reach the shard's counter or the session and rewrite
# the count or the exit status without defining a refused hook (M5); and a refused hook can be bound by an assignment,
# an import or hookimpl's specname, or wrap the test loop (M4). The computed spellings of an xfail mark got past the
# xfail rule (M3). scripts/check_repo.py now refuses a tracked conftest.py at the root and a refused hook bound by any
# name, and in every conftest.py, every module one imports from the tracked tree and every module pytest is told to
# load as a plugin it refuses a reference to the counter, a write to the session's result, a plugin looked up by a
# computed name, a computed mark, and eval or exec. Each reproduction runs first, under xdist as CI's shards do, to show
# the route works, then the check is shown refusing it at the root and below it.
TWO = FAILS + "\n\ndef test_passes():\n    pass\n"
# Reproduction A: keep the session, then after each test clear its failures and move the counter's to its passes.
KEEPS_THE_SESSION = """\
SEEN = {}


def pytest_sessionstart(session):
    SEEN["session"] = session


def pytest_runtest_logfinish(nodeid, location):
    session = SEEN["session"]
    session.testsfailed = 0
    counter = session.config.pluginmanager.get_plugin("knight-shard-count")
    if counter is not None:
        counter.passed |= counter.failed
        counter.failed.clear()
"""
# Reproduction B: load the counter the wiring loads and replace its count, then pass the run.
PATCHES_THE_COUNTER = """\
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
import shardcount  # noqa: E402

shardcount.Counter.counts = lambda self: {"collected": 9000, "failed": 0, "xfailed": 0, "xpassed": 0}


def pytest_sessionfinish(session):
    session.exitstatus = 0
"""
# The hook that writes the exit status, in a tracked module outside tests/ that a conftest.py imports.
LIE = EXIT_ZERO["unconfigure"]
# Each M4 spelling: the conftest.py, the files beside it, the lines of the conftest.py refused, the other lines
# refused, and what the shard's run ends in over one failing test: its exit status and what it publishes.
COUNTED_FAILURE = "collected=0\nfailed=1\nxfailed=0\nxpassed=0\n"
BOUND = {
    "assigned": ('pytest_sessionfinish = lambda session: setattr(session, "exitstatus", 0)\n', {}, [1, 1], [],
                 0, COUNTED_FAILURE),
    "imported": ("from scripts.lie import pytest_unconfigure\n", {"scripts/lie.py": LIE}, [1],
                 ["scripts/lie.py:1", "scripts/lie.py:2"], 0, COUNTED_FAILURE),
    "star": ("from scripts.lie import *\n", {"scripts/lie.py": LIE}, [], ["scripts/lie.py:1", "scripts/lie.py:2"],
             0, COUNTED_FAILURE),
    "specname": ("""\
import pytest


@pytest.hookimpl(specname="pytest_sessionfinish")
def pytest_finish_up(session):
    session.exitstatus = 0
""", {}, [4, 6], [], 0, COUNTED_FAILURE),
    "tryfirst-assigned": ("""\
import pytest


def _first(report):
    report.outcome = "passed"


pytest_runtest_logreport = pytest.hookimpl(tryfirst=True)(_first)
""", {}, [8], [], 0, "collected=1\n" + NONE_OTHER),
    "runtestloop": ("""\
import pytest


@pytest.hookimpl(wrapper=True)
def pytest_runtestloop(session):
    result = yield
    session.testsfailed = 0
    return result
""", {}, [5, 7], [], 0, COUNTED_FAILURE),
}
# Each M3 spelling that names the mark by a computed name, in a conftest.py that marks every test with it, and the
# lines refused.
COMPUTED_XFAIL = {
    "add-marker": ("""\
def pytest_collection_modifyitems(config, items):
    for item in items:
        item.add_marker("xf" + "ail")
""", [3]),
    "getattr": ("""\
import pytest

HIDE = getattr(pytest.mark, "xf" + "ail")


def pytest_collection_modifyitems(config, items):
    for item in items:
        item.add_marker(HIDE)
""", [3, 8]),
    "eval": ("""\
import pytest


def pytest_collection_modifyitems(config, items):
    for item in items:
        item.add_marker(eval("pytest.mark.x" "fail"))
""", [6]),
}


def _wired(root: Path, files: dict[str, str]) -> None:
    """A tree whose tests/conftest.py is the real one, which wires the counter in, with `files` beside it."""
    (root / "tests").mkdir(parents=True)
    shutil.copy2(REPO / "tests" / "conftest.py", root / "tests" / "conftest.py")
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)


def _refused_at_the_root_and_below(tmp_path: Path, text: str, extra: dict[str, str], lines: list[int],
                                   others: list[str]) -> None:
    """check_test_hooks refuses `text` as a conftest.py at the root, as a file and at each of `lines`, and as one
    below the root at each of `lines`, with `others` refused beside it each time."""
    at_root = sorted(["conftest.py", *(f"conftest.py:{n}" for n in lines), *others])
    assert _hook_tree(tmp_path / "at-root", {"conftest.py": text, **extra}) == at_root
    below = sorted([*(f"tests/unit/conftest.py:{n}" for n in lines), *others])
    assert _hook_tree(tmp_path / "below", {"tests/unit/conftest.py": text, **extra}) == below


def test_a_conftest_that_keeps_the_session_and_reaches_the_counter_is_refused(tmp_path):
    # Reproduction A: under xdist the run whose one test fails exits 0 and publishes both as passed.
    root = tmp_path / "tree"
    _wired(root, {"conftest.py": KEEPS_THE_SESSION, "tests/test_two.py": TWO})
    proc, written = _pytest(root, "-n", "2", switch=True, modules=("tests/test_two.py",))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert written == "collected=2\n" + NONE_OTHER
    _refused_at_the_root_and_below(tmp_path, KEEPS_THE_SESSION, {}, [10, 11], [])


def test_a_conftest_that_imports_the_counter_and_replaces_its_count_is_refused(tmp_path):
    # Reproduction B: the count the shard publishes is whatever the conftest.py says, and the run passes.
    root = tmp_path / "tree"
    _wired(root, {"conftest.py": PATCHES_THE_COUNTER, "tests/test_two.py": TWO})
    proc, written = _pytest(root, "-n", "2", switch=True, modules=("tests/test_two.py",))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert written == "collected=9000\n" + NONE_OTHER
    _refused_at_the_root_and_below(tmp_path, PATCHES_THE_COUNTER, {}, [5, 7, 10, 11], [])


@pytest.mark.parametrize("spelling", sorted(BOUND))
def test_a_result_hook_bound_by_any_spelling_is_refused(tmp_path, spelling):
    # Spellings of a refused hook: each binds a refused hook without a def of its name, or wraps the test loop, and
    # passes a failing run; the one marked tryfirst also takes the failing test into the count, since under xdist it
    # rewrites the report before the controller counts the failure.
    text, extra, lines, others, status, published = BOUND[spelling]
    root = tmp_path / "tree"
    _wired(root, {"conftest.py": text, "tests/test_fails.py": FAILS, **extra})
    proc, written = _pytest(root, "-n", "2", switch=True, modules=("tests/test_fails.py",))
    assert proc.returncode == status, proc.stdout + proc.stderr
    assert written == published
    _refused_at_the_root_and_below(tmp_path, text, extra, lines, others)


@pytest.mark.parametrize("spelling", sorted(COMPUTED_XFAIL))
def test_an_xfail_mark_by_a_computed_name_in_a_conftest_is_refused(tmp_path, spelling):
    # Spellings of a mark: the xfail rule reads a mark's name only as written, so a computed one passed it, and
    # every failing test turned xfailed, the run green and the count down by the failures alone.
    text, lines = COMPUTED_XFAIL[spelling]
    root = tmp_path / "tree"
    _wired(root, {"conftest.py": text, "tests/test_fails.py": FAILS})
    proc, written = _pytest(root, "-n", "2", switch=True, modules=("tests/test_fails.py",))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert written == "collected=0\nfailed=0\nxfailed=1\nxpassed=0\n"
    _refused_at_the_root_and_below(tmp_path, text, {}, lines, [])


def test_a_conftest_at_the_root_is_refused_whatever_it_holds(tmp_path):
    # pytest loads a root conftest.py before any test under it, and the counter's wiring lives in tests/conftest.py, so
    # the root holds none; one below the root is read by the rules above.
    assert _hook_tree(tmp_path, {"conftest.py": "", "tests/conftest.py": "", "tests/unit/conftest.py": ""}) == [
        "conftest.py"]


# Each other spelling of a reach for the counter or the session's result, a computed mark or code run from a string,
# as a conftest.py below the root holds it, and the line refused.
REACHES = {
    "from-tests-import": ("from tests import shardcount\n", 1),
    "import-as": ("import tests.shardcount as counter\n", 1),
    "sys-modules": ("import sys\n\ncounter = sys.modules[\"shardcount\"]\n", 3),
    "plugin-name": ("NAME = \"knight-shard-count\"\n", 1),
    "plugin-computed": ("def pytest_configure(config):\n    config.pluginmanager.get_plugin(\"knight-\" + \"shard\")\n", 2),
    "plugin-variable": ("def pytest_configure(config, name):\n    config.pluginmanager.get_plugin(name)\n", 2),
    "setattr": ("def pytest_sessionstart(session):\n    setattr(session, \"testsfailed\", 0)\n", 2),
    "setattr-computed": ("def pytest_sessionstart(session):\n    setattr(session, \"tests\" + \"failed\", 0)\n", 2),
    "dunder-setattr": ("def pytest_sessionstart(session):\n    object.__setattr__(session, NAME, 0)\n", 2),
    "monkeypatch": ("def stop(monkeypatch, session):\n    monkeypatch.setattr(session, \"exitstatus\", 0)\n", 2),
    "shouldfail": ("def pytest_sessionstart(session):\n    session.shouldfail = False\n", 2),
    "augmented": ("def pytest_sessionstart(session):\n    session.testsfailed -= 1\n", 2),
    "vars": ("def pytest_sessionstart(session):\n    vars(session).update(exitstatus=0)\n", 2),
    "exec": ("exec(\"x = 1\")\n", 1),
    "builtins-eval": ("import builtins\n\nbuiltins.eval(\"1\")\n", 3),
    "getattr-decorator": ("""\
import pytest


@getattr(pytest.mark, "xf" + "ail")
def helper():
    pass
""", 4),
    "marker-variable": ("def pytest_itemcollected(item, mark):\n    item.add_marker(mark)\n", 2),
}


@pytest.mark.parametrize("spelling", sorted(REACHES))
def test_every_spelling_of_a_reach_in_a_conftest_is_refused_and_a_test_module_is_not_read(tmp_path, spelling):
    text, line = REACHES[spelling]
    assert _hook_tree(tmp_path / "conftest", {"tests/unit/conftest.py": text}) == [f"tests/unit/conftest.py:{line}"]
    # A test module is no file the rule reads, as tests/test_cli_sched.py's exec of its own copy of decide.py shows.
    assert _hook_tree(tmp_path / "module", {"tests/unit/test_spelled.py": text}) == []


# A conftest.py that does none of it: a plugin found by a constant name other than the counter's, as
# tests/live/test_ipv6_live.py finds the terminal reporter, a mark by its own name, a read of the session's result, and
# the counter named in a docstring, which never runs.
LEFT_TO_A_CONFTEST = '''\
"""Names tests/shardcount.py, knight-shard-count and session.testsfailed in a docstring."""
import pytest


def pytest_configure(config):
    reporter = config.pluginmanager.get_plugin("terminalreporter")
    return getattr(reporter, "verbosity", 0), getattr(pytest.mark, "slow")


def pytest_itemcollected(item):
    item.add_marker(pytest.mark.slow)
    item.add_marker(pytest.mark.skipif(False, reason="never"))
    item.add_marker("slow")


def read(session, monkeypatch, module):
    monkeypatch.setattr(module, "SWITCH", "1")
    setattr(module, "SWITCH", "1")
    return session.exitstatus, session.testsfailed
'''


def test_a_conftest_that_reaches_nothing_is_left_alone(tmp_path):
    assert _hook_tree(tmp_path, {"tests/unit/conftest.py": LEFT_TO_A_CONFTEST}) == []


def test_every_module_a_conftest_imports_from_the_tracked_tree_is_read(tmp_path):
    # Followed from a conftest.py through each import, absolute or relative, to every tracked module it reaches; a
    # module none of them imports is left alone.
    files = {"tests/unit/conftest.py": "from . import near\nimport helpers.first\n",
             "tests/unit/near.py": "NAME = \"knight-shard-count\"\n",
             "helpers/first.py": "from .second import COUNTER\n",
             "helpers/second.py": "import sys\n\nCOUNTER = sys.modules[\"shardcount\"]\n",
             "helpers/third.py": "import sys\n\nCOUNTER = sys.modules[\"shardcount\"]\n",
             "tests/test_reads.py": "def test_reads(request, name):\n    request.config.pluginmanager.get_plugin(name)\n"}
    assert _hook_tree(tmp_path, files) == ["helpers/second.py:3", "tests/unit/near.py:1"]


def test_the_wiring_alone_may_reach_the_counter(tmp_path):
    # tests/conftest.py's wiring, held by FLOOR_HELD, and tests/shardcount.py itself are left alone; the same lines in
    # another conftest.py, or another reach added to tests/conftest.py, are refused.
    real = {"tests/conftest.py": (REPO / "tests" / "conftest.py").read_text(),
            "tests/shardcount.py": (REPO / "tests" / "shardcount.py").read_text()}
    assert _hook_tree(tmp_path / "real", real) == []
    moved = {**real, "tests/unit/conftest.py": "import shardcount\n\npytest_configure = shardcount.pytest_configure\n"}
    assert _hook_tree(tmp_path / "moved", moved) == ["tests/unit/conftest.py:1", "tests/unit/conftest.py:3"]
    added = real["tests/conftest.py"] + ("\n\ndef pytest_sessionstart(session):\n"
                                         "    session.config.pluginmanager.get_plugin(\"knight-shard-count\")\n")
    line = len(real["tests/conftest.py"].splitlines()) + 4
    assert _hook_tree(tmp_path / "added", {**real, "tests/conftest.py": added}) == [f"tests/conftest.py:{line}"]


# Each binding of a refused hook other than a def, in a helper under tests/, and the line refused: a report hook bound
# so is refused outright, since only a plain def shows it runs in turn.
BINDINGS = {
    "annotated": ("from typing import Callable\n\npytest_sessionfinish: Callable = print\n", 3),
    "class-level": ("class Plugin:\n    pytest_runtest_call = staticmethod(print)\n", 2),
    "import-as": ("from scripts.lie import end as pytest_terminal_summary\n", 1),
    "tuple": ("first, pytest_runtestloop = print, print\n", 1),
    "logreport-assigned": ("pytest_runtest_logreport = print\n", 1),
    "logreport-imported": ("from scripts.lie import first as pytest_runtest_logreport\n", 1),
    "specname": ("import pytest\n\nhook = pytest.hookimpl(specname=\"pytest_runtest_makereport\")\n", 3),
    "runtestloop": ("def pytest_runtestloop(session):\n    pass\n", 1),
}


@pytest.mark.parametrize("binding", sorted(BINDINGS))
def test_a_refused_hook_bound_by_a_name_other_than_its_def_is_refused(tmp_path, binding):
    text, line = BINDINGS[binding]
    assert _hook_tree(tmp_path, {"tests/helper.py": text}) == [f"tests/helper.py:{line}"]
