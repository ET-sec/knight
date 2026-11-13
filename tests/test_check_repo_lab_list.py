"""scripts/check_repo.py checks on the live tests' own setup: every module with a KNIGHT_LAB_TESTS marker is on
exactly one lab job's list and no list names a module that is not live, the live step prints each module's seconds,
and a step shared between lab jobs cannot drift; and the injection suite's scope has its window checked like the
example scopes."""

import copy
import importlib.util
import re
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
LAB_MINUTES = "scripts/lab-minutes.toml"
INJECTION_SCOPE = "tests/injection/data/scope.yaml"
LAB_JOB = re.compile(r"^lab(-\d+)?$")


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


def _live_step(steps):
    return next(s for s in steps if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")


def _lab_jobs(doc):
    return {n: j for n, j in (doc.get("jobs") or {}).items() if isinstance(n, str) and LAB_JOB.match(n)}


def _lab_modules(doc, job="lab"):
    return [w for w in shlex.split(str(_live_step(doc["jobs"][job]["steps"])["run"])) if w.endswith(".py")]


def _set_live_modules(job, modules):
    _live_step(job["steps"])["run"] = "python -m pytest -q -rs " + " ".join(modules) + " --durations=15"


def _add_lab_job(doc, name, modules, break_step=None):
    """Add a second lab job `name` copied from `lab`, its live step running `modules`, with its own capture
    artifact name; `break_step(job)` may then change one of its steps to test the drift guard."""
    job = copy.deepcopy(doc["jobs"]["lab"])
    _set_live_modules(job, modules)
    for s in job["steps"]:
        if "upload-artifact" in str(s.get("uses", "")):
            s.setdefault("with", {})["name"] = f"capture-witness-{name}"
    if break_step is not None:
        break_step(job)
    doc["jobs"][name] = job


@pytest.fixture
def lab_list(tmp_path):
    """A tree with the real ci.yml and test modules. `edit(doc)` rewrites the loaded ci.yml before the check;
    `run(line_edit)` is the shorthand that rewrites the single lab job's live step run line."""
    mod = _module(tmp_path)
    _copy(tmp_path, [CI, *_tests()])
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")

    def run(line_edit=None):
        if line_edit is not None:
            path = tmp_path / CI
            doc = yaml.safe_load(path.read_text())
            step = _live_step(doc["jobs"]["lab"]["steps"])
            step["run"] = line_edit(str(step["run"]))
            path.write_text(yaml.safe_dump(doc, sort_keys=False))
        errors: list[str] = []
        mod.check_lab_list(errors)
        return errors

    def edit(fn):
        path = tmp_path / CI
        doc = yaml.safe_load(path.read_text())
        fn(doc)
        path.write_text(yaml.safe_dump(doc, sort_keys=False))
        errors: list[str] = []
        mod.check_lab_list(errors)
        return errors

    run.root = tmp_path
    run.edit = edit
    return run


def test_the_real_lab_list_passes():
    errors: list[str] = []
    _module(REPO).check_lab_list(errors)
    assert errors == []


def test_a_live_module_left_off_its_lab_list_is_reported(lab_list):
    # A module dropped from lab's list (and on no other lab job) would never run in CI.
    errors = lab_list(lambda run: run.replace(" tests/test_guard.py", ""))
    assert len(errors) == 1 and "tests/test_guard.py" in errors[0] and "KNIGHT_LAB_TESTS" in errors[0]


def test_a_listed_module_that_is_gone_is_reported(lab_list):
    errors = lab_list(lambda run: run + " tests/test_gone.py")
    assert len(errors) == 1 and "tests/test_gone.py" in errors[0]


def test_a_lab_marker_under_another_name_is_still_found(lab_list):
    (lab_list.root / "tests/test_new_lab.py").write_text(
        "import os\n\nimport pytest\n\n"
        'lab = pytest.mark.skipif(os.environ.get("KNIGHT_LAB_TESTS") != "1", reason="set KNIGHT_LAB_TESTS=1")\n\n\n'
        "@lab\ndef test_x():\n    pass\n")
    gitrepo.stage(lab_list.root, "tests/test_new_lab.py")
    errors = lab_list()
    assert len(errors) == 1 and "tests/test_new_lab.py" in errors[0]
    assert lab_list(lambda run: run + " tests/test_new_lab.py") == []


def test_a_live_module_on_no_lab_job_is_reported(lab_list):
    # A module dropped from whichever lab job holds it, and on no other, would never run in CI. The real tree
    # partitions the live modules across lab and lab-2 already.
    victim = "tests/test_graph.py"

    def drop_victim(doc):
        for job in doc["jobs"]:
            if LAB_JOB.match(job):
                mods = _lab_modules(doc, job)
                if victim in mods:
                    _set_live_modules(doc["jobs"][job], [m for m in mods if m != victim])

    errors = lab_list.edit(drop_victim)
    assert len(errors) == 1 and errors[0].startswith(f"{victim}:") and "no lab job" in errors[0]


def test_a_live_module_listed_on_two_lab_jobs_is_reported(lab_list):
    # A module on lab is also put on lab-2, so it is on two jobs and would run twice.
    victim = "tests/test_guard.py"  # on lab in the real tree

    def duplicate(doc):
        _set_live_modules(doc["jobs"]["lab-2"], _lab_modules(doc, "lab-2") + [victim])

    errors = lab_list.edit(duplicate)
    assert len(errors) == 1 and errors[0].startswith(f"{victim}:")
    assert "lab" in errors[0] and "lab-2" in errors[0]


def test_lab_3_is_read_like_lab_2(lab_list):
    # A third lab job lab-3 is read like lab-2: a module moved to lab-3 alone counts as covered, not missing.
    victim = "tests/test_guard.py"  # on lab in the real tree

    def three_jobs(doc):
        _set_live_modules(doc["jobs"]["lab"], [m for m in _lab_modules(doc, "lab") if m != victim])
        _add_lab_job(doc, "lab-3", [victim])

    assert lab_list.edit(three_jobs) == []


def test_a_shared_step_that_differs_between_lab_jobs_is_reported(lab_list):
    # The modules are partitioned cleanly, then a step shared by name between lab and lab-2 is changed in lab-2,
    # which would let a capture flag reach one job and miss the other.
    def drift(doc):
        mods = _lab_modules(doc)
        half = len(mods) // 2
        _set_live_modules(doc["jobs"]["lab"], mods[:half])

        def change_capture(job):
            start = next(s for s in job["steps"] if str(s.get("name", "")).startswith("Start the capture witness"))
            start["run"] = str(start["run"]).replace("-s 128", "-s 65535")

        _add_lab_job(doc, "lab-2", mods[half:], break_step=change_capture)

    errors = lab_list.edit(drift)
    assert any("differs" in e and "lab-2" in e for e in errors), errors


def test_the_live_step_prints_each_modules_seconds(lab_list):
    # Without KNIGHT_SHARD_COUNT the live step prints no per-module seconds, so no minute budget can be read.
    def drop_count(doc):
        (_live_step(doc["jobs"]["lab"]["steps"])["env"] or {}).pop("KNIGHT_SHARD_COUNT", None)

    errors = lab_list.edit(drop_count)
    assert len(errors) == 1 and "KNIGHT_SHARD_COUNT" in errors[0] and "lab" in errors[0]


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
    path.write_text(yaml.safe_dump(doc, sort_keys=False))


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


def test_each_lab_job_runs_the_capture_around_the_live_tests():
    # Slice 1.8: the capture witness is a tcpdump each lab job starts on the runner host before its live tests and
    # stops after them, whatever their result. A capture deleted, or moved after the tests, would leave the witness
    # tests with nothing to read, so the order and the flags the witness reader relies on are pinned here, for every
    # lab job (lab and any lab-N), so a new lab job cannot run the live tests without the witness around them.
    doc = yaml.safe_load((REPO / CI).read_text())
    jobs = _lab_jobs(doc)
    assert "lab" in jobs
    for name, job in jobs.items():
        steps = job["steps"]
        starts = [i for i, s in enumerate(steps) if str(s.get("name", "")).startswith("Start the capture witness")]
        stops = [i for i, s in enumerate(steps) if str(s.get("name", "")).startswith("Stop the capture witness")]
        assert len(starts) == 1 and len(stops) == 1, f"the {name} job needs one capture start step and one capture stop step"
        live = steps.index(_live_step(steps))
        assert starts[0] < live < stops[0], f"the {name} job's capture must start before the live tests and stop after them"
        assert steps[stops[0]].get("if") == "always()", f"the {name} job's stop step must run whatever the live tests did"
        start = str(steps[starts[0]]["run"])
        for flag in ("-i any", "-s 128", "--nano", "-w"):
            assert f" {flag} " in start, f"the {name} job's capture start step does not run tcpdump with {flag}"
        assert any(s.get("name") == "Take the lab down" for s in steps), f"the {name} job needs a lab down step"


def test_a_lab_n_jobs_capture_and_down_steps_use_labs_exact_names(lab_list):
    # The capture rule accepts any step whose name starts with "Start the capture witness", and the drift rule
    # compares only steps of the same name, so a lab-2 step renamed "Start the capture witness (lab-2)" slips past
    # both. A lab-N must hold lab's capture start, capture stop and lab down steps under lab's exact names.
    def rename_capture_start(job):
        start = next(s for s in job["steps"] if str(s.get("name", "")).startswith("Start the capture witness"))
        start["name"] = "Start the capture witness (lab-2)"

    def two_jobs(doc):
        mods = _lab_modules(doc)
        half = len(mods) // 2
        _set_live_modules(doc["jobs"]["lab"], mods[:half])
        _add_lab_job(doc, "lab-2", mods[half:], break_step=rename_capture_start)

    errors = lab_list.edit(two_jobs)
    assert any("lab-2" in e and "Start the capture witness" in e for e in errors), errors


def test_a_job_with_the_lab_tests_switch_must_be_named_lab_or_lab_n(lab_list):
    # A job named "live" whose step sets KNIGHT_LAB_TESTS: "1" runs the live tests outside the lab/lab-N name
    # pattern, so no witness rule and no list rule reaches it. Such a job must be named lab or lab-<n>, else an error.
    def add_live_job(doc):
        _add_lab_job(doc, "live", ["tests/test_zap.py"])

    errors = lab_list.edit(add_live_job)
    assert any("live" in e and "KNIGHT_LAB_TESTS" in e for e in errors), errors


def test_a_lab_n_jobs_ground_and_pre_install_steps_equal_labs(lab_list):
    # A lab-N keeps lab's pinned runner and its token, and holds lab's named steps before the
    # first install (the root owned runner marker among them). Three ways to weaken the ground, each an error.
    def partitioned(break_step):
        def edit(doc):
            mods = _lab_modules(doc)
            half = len(mods) // 2
            _set_live_modules(doc["jobs"]["lab"], mods[:half])
            _add_lab_job(doc, "lab-2", mods[half:], break_step=break_step)
        return edit

    def diff_runner(job):
        job["runs-on"] = "ubuntu-latest"

    errors = lab_list.edit(partitioned(diff_runner))
    assert any("lab-2" in e and "runs-on" in e for e in errors), errors

    def add_permissions(job):
        job["permissions"] = {"contents": "write"}

    errors = lab_list.edit(partitioned(add_permissions))
    assert any("lab-2" in e and "permissions" in e for e in errors), errors

    def drop_marker(job):
        job["steps"] = [s for s in job["steps"] if not str(s.get("name", "")).startswith("Write the CI runner marker")]

    errors = lab_list.edit(partitioned(drop_marker))
    assert any("lab-2" in e and "runner marker" in e.lower() for e in errors), errors


def test_lab_2_is_a_copy_of_lab_apart_from_its_live_step():
    # lab-2 exists and is lab's ground, install, pool and capture steps unchanged, with only its own live step and its
    # own capture artifact name different, and without lab's gVisor runtime tests (which stay in lab only).
    doc = yaml.safe_load((REPO / CI).read_text())
    jobs = doc["jobs"]
    assert "lab-2" in jobs, "ci.yml has no lab-2 job"
    lab, lab2 = jobs["lab"], jobs["lab-2"]
    assert lab2.get("runs-on") == lab.get("runs-on")
    assert lab2.get("timeout-minutes") == lab.get("timeout-minutes")
    assert lab2.get("permissions") == lab.get("permissions")

    def shared(job):
        out = {}
        for s in job["steps"]:
            nm = s.get("name")
            if nm and (s.get("env") or {}).get("KNIGHT_LAB_TESTS") != "1" and "upload-artifact" not in str(s.get("uses", "")):
                out[nm] = s
        return out

    lab_shared, lab2_shared = shared(lab), shared(lab2)
    for nm, s in lab2_shared.items():
        if nm in lab_shared:
            assert s == lab_shared[nm], f"lab-2 step {nm!r} differs from lab's"
    for prefix in ("Start the capture witness", "Stop the capture witness", "Take the lab down"):
        labname = next(s["name"] for s in lab["steps"] if str(s.get("name", "")).startswith(prefix))
        assert any(s.get("name") == labname for s in lab2["steps"]), f"lab-2 missing lab's step {labname!r}"
    live = _live_step(lab2["steps"])
    assert "tests/test_audit.py" in str(live["run"]) and (live.get("env") or {}).get("KNIGHT_SHARD_COUNT") == "1"
    arts = [s for s in lab2["steps"] if "upload-artifact" in str(s.get("uses", ""))]
    assert arts and arts[0]["with"]["name"] == "capture-witness-lab-2"
    assert not any(s.get("name") == "gVisor runtime tests" for s in lab2["steps"])


@pytest.fixture
def lab_minutes(tmp_path):
    """A tree with the real ci.yml and lab-minutes.toml. A bare call returns (errors, warnings); `check.toml(fn)`
    rewrites the toml text before the check, and `check.ci(fn)` rewrites the loaded ci.yml."""
    mod = _module(tmp_path)
    _copy(tmp_path, [CI, LAB_MINUTES, *_tests()])
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")

    def check():
        errors: list[str] = []
        warnings: list[str] = []
        mod.check_lab_minutes(errors, warnings)
        return errors, warnings

    def toml_edit(fn):
        path = tmp_path / LAB_MINUTES
        path.write_text(fn(path.read_text()))
        return check()

    def ci_edit(fn):
        path = tmp_path / CI
        doc = yaml.safe_load(path.read_text())
        fn(doc)
        path.write_text(yaml.safe_dump(doc, sort_keys=False))
        return check()

    check.toml = toml_edit
    check.ci = ci_edit
    return check


def test_the_real_lab_minutes_pass(lab_minutes):
    assert lab_minutes() == ([], [])


def test_a_lab_job_over_the_stop_line_is_an_error(lab_minutes):
    # One module's seconds are raised so lab's recorded total passes the 2400 s stop line.
    errors, _ = lab_minutes.toml(lambda t: t.replace('"tests/test_m3_exit.py" = 203.442', '"tests/test_m3_exit.py" = 1500.0'))
    assert any("stop line" in e and "lab" in e for e in errors), errors


def test_over_the_warning_line_is_a_warning_not_an_error(lab_minutes):
    # Raised so lab's total is between 2160 and 2400: a warning, never an error.
    errors, warnings = lab_minutes.toml(lambda t: t.replace('"tests/test_m3_exit.py" = 203.442', '"tests/test_m3_exit.py" = 1200.0'))
    assert any("warning line" in w for w in warnings), (errors, warnings)
    assert not any("stop line" in e for e in errors), errors


def test_a_row_missing_for_a_listed_module_is_an_error(lab_minutes):
    errors, _ = lab_minutes.toml(lambda t: t.replace('"tests/test_graph.py" = 16.984\n', ""))
    assert any("no row for" in e and "tests/test_graph.py" in e for e in errors), errors


def test_a_row_for_an_unlisted_module_is_an_error(lab_minutes):
    errors, _ = lab_minutes.toml(lambda t: t.replace("[lab.modules]\n", '[lab.modules]\n"tests/test_not_on_the_list.py" = 1.0\n'))
    assert any("tests/test_not_on_the_list.py" in e and "does not run" in e for e in errors), errors


def test_a_lab_timeout_above_45_is_an_error(lab_minutes):
    errors, _ = lab_minutes.ci(lambda d: d["jobs"]["lab"].update({"timeout-minutes": 50}))
    assert any("timeout-minutes" in e and "over 45" in e for e in errors), errors


def test_a_lab_job_off_ubuntu_24_04_is_an_error(lab_minutes):
    errors, _ = lab_minutes.ci(lambda d: d["jobs"]["lab-2"].update({"runs-on": "ubuntu-latest"}))
    assert any("ubuntu-24.04" in e and "lab-2" in e for e in errors), errors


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
