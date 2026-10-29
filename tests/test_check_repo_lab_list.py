"""scripts/check_repo.py checks on the live tests' own setup: every module with a KNIGHT_LAB_TESTS marker is in the
CI lab job's list and the list names no other, and the injection suite's scope has its window checked like the
example scopes."""

import importlib.util
import shlex
import shutil
import sys
from pathlib import Path

import gitrepo
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import tracked  # noqa: E402

CI = ".github/workflows/ci.yml"
INJECTION_SCOPE = "tests/injection/data/scope.yaml"


def _module(root):
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOT = root
    return mod


def _copy(tmp_path, names):
    for name in names:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)


def _tests():
    return [n for n in tracked.files(REPO) if n.startswith("tests/") and n.rsplit("/", 1)[-1].startswith("test_") and n.endswith(".py")]


@pytest.fixture
def lab_list(tmp_path):
    """A tree with the real ci.yml and test modules; `run(edit)` rewrites the lab step's run line and checks."""
    mod = _module(tmp_path)
    _copy(tmp_path, [CI, *_tests()])
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")

    def run(edit=None):
        if edit:
            path = tmp_path / CI
            text = path.read_text()
            line = next(x for x in text.splitlines() if "python -m pytest -q -rs tests/test_lab.py" in x)
            path.write_text(text.replace(line, edit(line)))
        errors: list[str] = []
        mod.check_lab_list(errors)
        return errors

    run.root = tmp_path
    return run


def test_the_real_lab_list_passes():
    errors: list[str] = []
    _module(REPO).check_lab_list(errors)
    assert errors == []


def test_a_live_module_left_off_the_lab_list_is_reported(lab_list):
    errors = lab_list(lambda line: line.replace(" tests/test_zap.py", ""))
    assert len(errors) == 1 and "tests/test_zap.py" in errors[0] and "KNIGHT_LAB_TESTS" in errors[0]


def test_a_listed_module_that_is_gone_is_reported(lab_list):
    errors = lab_list(lambda line: line + " tests/test_gone.py")
    assert len(errors) == 1 and "tests/test_gone.py" in errors[0]


def test_a_lab_marker_under_another_name_is_still_found(lab_list):
    (lab_list.root / "tests/test_new_lab.py").write_text(
        "import os\n\nimport pytest\n\n"
        'lab = pytest.mark.skipif(os.environ.get("KNIGHT_LAB_TESTS") != "1", reason="set KNIGHT_LAB_TESTS=1")\n\n\n'
        "@lab\ndef test_x():\n    pass\n")
    gitrepo.stage(lab_list.root, "tests/test_new_lab.py")
    errors = lab_list()
    assert len(errors) == 1 and "tests/test_new_lab.py" in errors[0]
    assert lab_list(lambda line: line + " tests/test_new_lab.py") == []


def test_a_ci_file_git_does_not_track_is_reported(tmp_path):
    # The file is on disk but not staged, so the check must not read it.
    mod = _module(tmp_path)
    _copy(tmp_path, [CI, *_tests()])
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, "tests")
    errors: list[str] = []
    mod.check_lab_list(errors)
    assert errors == [f"{CI}: missing or not tracked; its lab job runs the live tests"]


def _edit_lab_steps(root, edit):
    path = root / CI
    doc = yaml.safe_load(path.read_text())
    edit(doc["jobs"]["lab"]["steps"])
    path.write_text(yaml.safe_dump(doc))


def _live_step(steps):
    return next(s for s in steps if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")


def test_a_lab_job_with_no_live_test_step_is_reported(lab_list):
    # A live module would then skip the lab with no error, so the check must not pass on an empty list.
    _edit_lab_steps(lab_list.root, lambda steps: _live_step(steps)["env"].pop("KNIGHT_LAB_TESTS"))
    assert lab_list() == [f'{CI}: the lab job needs exactly one step with KNIGHT_LAB_TESTS: "1" in its env, found 0']


def test_a_lab_job_with_two_live_test_steps_is_reported(lab_list):
    def twice(steps):
        step = _live_step(steps)
        steps.insert(steps.index(step) + 1, dict(step, name="A second live step"))

    _edit_lab_steps(lab_list.root, twice)
    assert lab_list() == [f'{CI}: the lab job needs exactly one step with KNIGHT_LAB_TESTS: "1" in its env, found 2']


def test_the_lab_job_runs_the_capture_around_the_live_tests():
    # Slice 1.8: the capture witness is a tcpdump the lab job starts on the runner host before the live tests and
    # stops after them, whatever their result. A capture deleted, or moved after the tests, would leave the witness
    # tests with nothing to read, so the order and the flags the witness reader relies on are pinned here.
    steps = yaml.safe_load((REPO / CI).read_text())["jobs"]["lab"]["steps"]
    starts = [i for i, s in enumerate(steps) if str(s.get("name", "")).startswith("Start the capture witness")]
    stops = [i for i, s in enumerate(steps) if str(s.get("name", "")).startswith("Stop the capture witness")]
    assert len(starts) == 1 and len(stops) == 1, "the lab job needs one capture start step and one capture stop step"
    live = steps.index(_live_step(steps))
    assert starts[0] < live < stops[0], "the capture must start before the live tests and stop after them"
    assert steps[stops[0]].get("if") == "always()", "the stop step must run whatever the live tests did"
    start = str(steps[starts[0]]["run"])
    for flag in ("-i any", "-s 128", "--nano", "-w"):
        assert f" {flag} " in start, f"the capture start step does not run tcpdump with {flag}"
    assert "tests/live/test_witness_live.py" in shlex.split(str(steps[live]["run"]))


@pytest.mark.parametrize("strict", [True, False], ids=["strict", "warning"])
def test_the_injection_scope_window_is_checked_like_the_example_scope(tmp_path, strict):
    # The injection suite asks the gate on the real clock, so once its window ends every policy job fails with no
    # warning first, unless the repo check reads this scope as it reads the example scopes.
    mod = _module(tmp_path)
    _copy(tmp_path, ["schemas/scope.schema.json", INJECTION_SCOPE, *tracked.matching(REPO, "examples/scope/*.yaml")])
    doc = yaml.safe_load((tmp_path / INJECTION_SCOPE).read_text())
    doc["scope"]["window"] = {"start": "2025-01-01T00:00:00Z", "end": "2025-12-31T23:59:59Z"}
    (tmp_path / INJECTION_SCOPE).write_text(yaml.safe_dump(doc))
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")
    errors: list[str] = []
    warnings: list[str] = []
    mod.check_scopes(errors, warnings, strict)
    ended = [m for m in (errors if strict else warnings) if m.startswith(INJECTION_SCOPE) and "window ended" in m]
    assert len(ended) == 1
    assert not any(m.startswith(INJECTION_SCOPE) for m in (warnings if strict else errors))


def test_an_injection_scope_git_does_not_track_is_reported(tmp_path):
    # The file is on disk but not staged, so its window would go unchecked unless the check says so.
    mod = _module(tmp_path)
    _copy(tmp_path, ["schemas/scope.schema.json", INJECTION_SCOPE, *tracked.matching(REPO, "examples/scope/*.yaml")])
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, "schemas", "examples")
    errors: list[str] = []
    mod.check_scopes(errors, [], True)
    message = f"{INJECTION_SCOPE}: missing or not tracked; the injection suite reads it and its window is checked here"
    assert errors.count(message) == 1
    assert not any(m.startswith(INJECTION_SCOPE) and m != message for m in errors)
