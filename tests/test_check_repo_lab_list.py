"""scripts/check_repo.py checks on the live tests' own setup: every module with a KNIGHT_LAB_TESTS marker is on
exactly one lab job's list and no list names a module that is not live, the live step prints each module's seconds,
and a step shared between lab jobs cannot drift; and the injection suite's scope has its window checked like the
example scopes."""

import copy
import hashlib
import importlib.util
import itertools
import json
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import gitrepo
import pytest
import textstore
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
    return textstore.keep(mod)


def _copy(tmp_path, names):
    for name in names:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)


def _tests():
    return [n for n in tracked.files(REPO) if n.startswith("tests/") and n.rsplit("/", 1)[-1].startswith("test_") and n.endswith(".py")]


def _names_the_switch(name):
    return b"KNIGHT_LAB_TESTS" in (REPO / name).read_bytes()


def _copy_modules(root):
    """The real ci.yml and a file for every test module under `root`: with its text where that names the live switch, and
    empty where it does not. check_lab_list reads the text for a lab marker alone, which holds the switch's name, so an
    empty file and a module with no marker are the same to it; and one `git add` hashes 4 MB in place of 22."""
    _copy(root, [CI, *(n for n in _tests() if _names_the_switch(n))])
    for name in _tests():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).touch()


def _live_step(steps):
    return next(s for s in steps if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")


def _lab_jobs(doc):
    return {n: j for n, j in (doc.get("jobs") or {}).items() if isinstance(n, str) and LAB_JOB.match(n)}


def _lab_modules(doc, job="lab"):
    return [w for w in shlex.split(str(_live_step(doc["jobs"][job]["steps"])["run"])) if w.endswith(".py")]


def _set_live_modules(job, modules):
    """The job's live step runs `modules`, in the one form check_lab_list takes."""
    _live_step(job["steps"])["run"] = _live_run(modules, 15)


def _live_run(modules, durations):
    """The live step's run over `modules` in the hang dump form, the one form check_lab_list takes,
    built from constants."""
    # A step that runs a module which signs in to the lab's seeded accounts or the M6 exit test, which runs in lab-6, or its identity half, which runs in lab-2, carries
    # --tb=short (check_repo.py SHORT_TRACEBACK_MODULES).
    signs_in = {"tests/live/test_accounts_live.py", "tests/live/test_swap_live.py", "tests/live/test_websocket_live.py",
                "tests/live/test_m6_exit.py",
                              IDENTITY_EXIT, "tests/live/test_workflow_live.py", "tests/live/test_seed_live.py"}
    short = "--tb=short " if signs_in & set(modules) else ""
    return DUMP_OPEN + short + " ".join(modules) + f" --durations={durations}" + DUMP_CLOSE


def _put_form(doc):
    """Every lab job of `doc` in the one form, built from constants, never from what ci.yml
    holds: the hang dump live step with its unbuffered env, LAB_RUN_8_NEW and the listing step right before the lab
    goes down."""
    mod = _module(REPO)
    for job in _lab_jobs(doc).values():
        step = _live_step(job["steps"])
        run = str(step["run"])
        durations = int(re.search(r"--durations=(\d+)", run).group(1))
        step["run"] = _live_run([w for w in shlex.split(run) if w.endswith(".py")], durations)
        step["env"] = {**{k: v for k, v in step["env"].items() if k != "PYTHONUNBUFFERED"}, "PYTHONUNBUFFERED": "1"}
        _start_step(job)["run"] = mod.LAB_RUN_8_NEW
        job["steps"] = [s for s in job["steps"] if s != mod.LAB_LISTING_STEP]
        at = next(i for i, s in enumerate(job["steps"]) if s.get("name") == "Take the lab down")
        job["steps"].insert(at, dict(mod.LAB_LISTING_STEP))


def _add_lab_job(doc, name, modules, break_step=None):
    """Add a lab job `name` as a valid copy of `lab`: its live step runs `modules`, its capture artifact is renamed,
    and it omits lab's lab-only steps (the gVisor runtime tests and the quickstart step), so it holds lab's exact shape.
    `break_step(job)` may then change one step to test a guard."""
    job = copy.deepcopy(doc["jobs"]["lab"])
    _set_live_modules(job, modules)
    for s in job["steps"]:
        if "upload-artifact" in str(s.get("uses", "")):
            s.setdefault("with", {})["name"] = f"capture-witness-{name}"
    lab_only = {
        "gVisor runtime tests",
        "The quickstart guide's commands, with its CI forms, from a fresh Knight home through the first lab scan",
    }
    job["steps"] = [s for s in job["steps"] if s.get("name") not in lab_only]
    if break_step is not None:
        break_step(job)
    doc["jobs"][name] = job


@pytest.fixture(scope="module")
def tests_template(tmp_path_factory):
    """The tree `lab_list` and `lab_minutes` copy, built once per worker: the real ci.yml and the test modules as
    `_copy_modules` lays them, staged in a git repository. Its one `git add` runs here, under the 600 s a hang guard
    gives, and not under each test, as tests/test_audit_workflows.py `root_template` does for the whole tree."""
    root = tmp_path_factory.mktemp("tests-template") / "root"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(gitrepo, "GIT_SECONDS", 600)
        _copy_modules(gitrepo.init(root))
        gitrepo.stage(root, ".")
    return root


@pytest.fixture(scope="module")
def formed_ci():
    """The text of the real ci.yml with its lab jobs put in the one form (`_put_form`), worked out once per worker."""
    doc = yaml.safe_load((REPO / CI).read_text())
    _put_form(doc)
    return yaml.safe_dump(doc, sort_keys=False)


@pytest.fixture
def lab_list(tmp_path, tests_template, formed_ci):
    """A tree with the real ci.yml, its lab jobs put in the one form check_lab_list takes (whatever ci.yml holds), and
    the test modules. `edit(doc)` rewrites the loaded ci.yml before the check;
    `run(line_edit)` is the shorthand that rewrites the single lab job's live step run line. The tree is a copy of
    `tests_template`, its git index with it, so a test that changes and stages its own files changes no other test's."""
    mod = _module(tmp_path)
    shutil.copytree(tests_template, tmp_path, dirs_exist_ok=True)
    (tmp_path / CI).write_text(formed_ci)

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


def test_each_tree_is_a_whole_copy_that_changes_no_other(lab_list, tests_template):
    # The two fixtures copy one tree, so what a test writes in its copy must never reach the next one's.
    assert set(tracked.files(lab_list.root)) == {CI, *_tests()} == set(tracked.files(tests_template))
    (lab_list.root / "tests/test_guard.py").write_text("")
    (lab_list.root / "tests/test_new.py").write_text("")
    gitrepo.stage(lab_list.root, "tests/test_guard.py", "tests/test_new.py")
    assert (tests_template / "tests/test_guard.py").read_bytes() == (REPO / "tests/test_guard.py").read_bytes()
    assert (tests_template / CI).read_bytes() == (REPO / CI).read_bytes()
    assert "tests/test_new.py" not in tracked.files(tests_template)
    # The change is seen in this tree: the emptied module holds no marker any more, and lab's list still names it.
    assert [e for e in lab_list() if "tests/test_guard.py" in e and "not a tracked test module" in e]


def test_the_template_holds_the_text_of_the_modules_that_name_the_switch_alone(tests_template):
    with_text = {n for n in _tests() if (tests_template / n).stat().st_size}
    assert with_text == {n for n in _tests() if _names_the_switch(n)}
    assert all((tests_template / n).read_bytes() == (REPO / n).read_bytes() for n in with_text)
    # Every module the lab jobs list is among them, and most modules are not.
    ci = yaml.safe_load((REPO / CI).read_text())
    assert {m for job in _lab_jobs(ci) for m in _lab_modules(ci, job)} <= with_text
    assert len(with_text) < len(_tests()) / 2


def test_the_real_lab_list_passes():
    errors: list[str] = []
    _module(REPO).check_lab_list(errors)
    assert errors == []


def test_a_live_module_left_off_its_lab_list_is_reported(lab_list):
    # A module dropped from lab's list (and on no other lab job) would never run in CI.
    errors = lab_list(lambda run: run.replace(" tests/test_graph.py", ""))
    assert len(errors) == 1 and "tests/test_graph.py" in errors[0] and "KNIGHT_LAB_TESTS" in errors[0]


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
    # Listed before the module that installs for itself, which runs last in its job.
    assert lab_list(lambda run: run.replace(f" {INSTALLS}", f" tests/test_new_lab.py {INSTALLS}")) == []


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
    victim = "tests/test_graph.py"  # on lab in the real tree

    def duplicate(doc):
        _set_live_modules(doc["jobs"]["lab-2"], _lab_modules(doc, "lab-2") + [victim])

    errors = lab_list.edit(duplicate)
    assert len(errors) == 1 and errors[0].startswith(f"{victim}:")
    assert "(lab and lab-2)" in errors[0]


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
    # KNIGHT_SHARD_COUNT is part of the pinned live-step env (LAB_LIVE_ENV), so dropping it makes lab's live step differ.
    assert any("pinned lab step" in e for e in errors), errors


def test_a_ci_file_git_does_not_track_is_reported(tmp_path):
    # The file is on disk but not staged, so the check must not read it.
    mod = _module(tmp_path)
    _copy_modules(tmp_path)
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
    # Breaking lab's live step also makes lab-2 differ from it, so assert the found-0 error is among those reported.
    assert any('needs exactly one step with KNIGHT_LAB_TESTS: "1" in its env, found 0' in e for e in lab_list())


def test_a_lab_job_with_two_live_test_steps_is_reported(lab_list):
    def twice(steps):
        step = _live_step(steps)
        steps.insert(steps.index(step) + 1, dict(step, name="A second live step"))

    _edit_lab_steps(lab_list.root, twice)
    assert any('needs exactly one step with KNIGHT_LAB_TESTS: "1" in its env, found 2' in e for e in lab_list())


def test_each_lab_job_runs_the_capture_around_the_live_tests():
    # The capture witness is a tcpdump each lab job starts on the runner host before its live tests and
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


# The probes that once gave 0 errors against the old name-and-word rules, each now a test that
# the one-allowed-shape rules refuse it. Probe 1: a listed module need not run. Probe 2: the switch is seen in one
# spelling. Probe 3: a lab job can be switched off. Probe 4: the step order and the unnamed steps are not checked.


# Probe 1: the live step run is exactly pytest over tracked modules, so no option, operator or comment rides along.
@pytest.mark.parametrize("mutate", [
    lambda r: r + " -k not_a_test",
    lambda r: r + " --collect-only",
    lambda r: r + " || true",
    lambda r: "echo " + r,
    lambda r: r.replace(" tests/test_graph.py", " --deselect tests/test_graph.py"),
    lambda r: r.replace(" tests/test_graph.py", " --ignore tests/test_graph.py"),
    lambda r: r.replace(" tests/test_graph.py", " # tests/test_graph.py"),
], ids=["dash_k", "collect_only", "or_true", "echo", "deselect", "ignore", "comment"])
def test_a_live_step_run_that_is_not_exactly_pytest_is_refused(lab_list, mutate):
    errors = lab_list(mutate)
    assert any("exact form" in e for e in errors), errors


# One traceback option may ride along, --tb=short, in one place, and nothing else.
@pytest.mark.parametrize("mutate", [
    lambda r: r.replace("-q -rs ", "-q -rs --tb=long "),
    lambda r: r.replace("-q -rs ", "-q -rs --tb=no "),
    lambda r: r.replace("-q -rs ", "-q -rs --tb=short --showlocals "),
    lambda r: r.replace(" --durations=", " --tb=short --durations="),
    lambda r: r.replace("-q -rs ", "-q -rs --tb=short -k not_a_test "),
], ids=["long", "no", "showlocals", "after_modules", "with_dash_k"])
def test_a_live_step_run_with_any_traceback_option_but_short_before_its_modules_is_refused(lab_list, mutate):
    errors = lab_list(mutate)
    assert any("exact form" in e for e in errors), errors


def test_the_shipped_lab_account_test_runs_with_short_tracebacks_and_a_step_without_them_is_refused(lab_list):
    doc = yaml.safe_load((REPO / CI).read_text())
    steps = [(n, _live_step(j["steps"])) for n, j in _lab_jobs(doc).items()]
    holding = [(n, str(s["run"])) for n, s in steps if "tests/live/test_accounts_live.py" in str(s["run"]).split()]
    # The live step's form is main's hang dump form (check_repo.py LIVE_RUN_DUMP), with --tb=short after -v.
    assert len(holding) == 1 and " -m pytest -q -rs -v --tb=short tests/" in holding[0][1], holding
    # The lab account test first ran in the lab job, which then had the room under the advisory line; it moved to
    # lab-3, where the move of the API scan left lab
    # past the line with it and lab-3 under it; then it moved to lab-2, with the swap test beside it, when the staging
    # live test took lab-3 past the line. Failed before: lab-3 ran it.
    assert holding[0][0] == "lab-2", holding
    assert lab_list() == []
    # --tb=short alone is allowed on a step that runs no such module: the lab job's, since the account test left it.
    def short_elsewhere(d):
        step = _live_step(d["jobs"]["lab"]["steps"])
        assert "-q -rs -v tests/" in str(step["run"])
        step["run"] = str(step["run"]).replace("-q -rs -v tests/", "-q -rs -v --tb=short tests/")

    assert lab_list.edit(short_elsewhere) == []
    job = holding[0][0]

    def drop(d):
        step = _live_step(d["jobs"][job]["steps"])
        step["run"] = str(step["run"]).replace(" --tb=short", "")

    errors = lab_list.edit(drop)
    # One error per module of SHORT_TRACEBACK_MODULES the step runs: the account test, and the swap test and the identity half of M6's exit test beside it.
    assert errors == [f"{CI}: the {job} job's live step runs {module} without --tb=short; pytest's long"
                      " traceback prints each frame's arguments, which hold the lab's seeded accounts there"
                      for module in ("tests/live/test_accounts_live.py", "tests/live/test_swap_live.py", IDENTITY_EXIT)], errors
    # The WebSocket test, whose frames hold a seeded account too, runs in lab-3, where it stood beside the account and
    # swap tests before those two moved to lab-2. It stays there, and lab-3's live step has --tb=short. Failed before:
    # lab-3's step had no --tb=short.
    (running,) = [(n, str(s["run"])) for n, s in steps if "tests/live/test_websocket_live.py" in str(s["run"]).split()]
    assert running[0] == "lab-3" and " -m pytest -q -rs -v --tb=short tests/" in running[1], running
    websocket = running[0]

    def drop_websocket(d):
        # Each edit keeps the one before it, so lab-2's step gets its --tb=short back and lab-3's loses it.
        for name, short in ((job, True), (websocket, False)):
            step = _live_step(d["jobs"][name]["steps"])
            run = str(step["run"]).replace(" --tb=short", "")
            step["run"] = run.replace("-q -rs -v tests/", "-q -rs -v --tb=short tests/") if short else run

    assert lab_list.edit(drop_websocket) == [
        f"{CI}: the lab-3 job's live step runs tests/live/test_websocket_live.py without --tb=short; pytest's long"
        " traceback prints each frame's arguments, which hold the lab's seeded accounts there"]


# The M6 exit test's identity half: its frames hold a token the lab's provider issued.
IDENTITY_EXIT = "tests/live/test_m6_identity_exit.py"


def test_the_identity_half_of_the_m6_exit_test_runs_in_lab_2_with_short_tracebacks(lab_list):
    # Its projected 330 s go to lab-2, which has room for them; the M6 exit test itself runs in lab-6. toolkey.add takes the provider's
    # token as an argument, so the step prints short tracebacks as the account test's does. Failed before: no job ran
    # it and no rule named it.
    assert IDENTITY_EXIT in _module(REPO).SHORT_TRACEBACK_MODULES
    doc = yaml.safe_load((REPO / CI).read_text())
    holding = [(n, str(_live_step(doc["jobs"][n]["steps"])["run"])) for n in _lab_jobs(doc) if IDENTITY_EXIT in _lab_modules(doc, n)]
    assert [n for n, _run in holding] == ["lab-2"] and [n for n in _lab_jobs(doc) if "tests/live/test_m6_exit.py" in _lab_modules(doc, n)] == ["lab-6"], holding
    assert " -m pytest -q -rs -v --tb=short tests/" in holding[0][1], holding

    def drop(d):
        step = _live_step(d["jobs"]["lab-6"]["steps"])
        step["run"] = str(step["run"]).replace(" --tb=short", "")

    assert lab_list.edit(drop) == [f"{CI}: the lab-6 job's live step runs tests/live/test_m6_exit.py without --tb=short; pytest's long"
                                   " traceback prints each frame's arguments, which hold the lab's seeded accounts there"]
    # Short tracebacks tell less of a red, so a job prints them only while it runs a module that needs them. Failed before: lab-4
    # kept the words when this module went to lab-5.
    needs = set(_module(REPO).SHORT_TRACEBACK_MODULES)
    for name in _lab_jobs(doc):
        assert ("--tb=short" in str(_live_step(doc["jobs"][name]["steps"])["run"])) == bool(needs & set(_lab_modules(doc, name))), name


def test_the_seed_profiles_live_test_runs_in_lab_5_with_short_tracebacks_and_a_step_without_them_is_refused(lab_list):
    # Its frames hold the lab's seeded accounts, as the account test's do.
    module = "tests/live/test_seed_live.py"
    doc = yaml.safe_load((REPO / CI).read_text())
    running = [(n, str(_live_step(j["steps"])["run"])) for n, j in _lab_jobs(doc).items()
               if module in str(_live_step(j["steps"])["run"]).split()]
    assert [n for n, _ in running] == ["lab-5"] and " --tb=short tests/" in running[0][1], running

    def drop(d):
        step = _live_step(d["jobs"]["lab-5"]["steps"])
        step["run"] = str(step["run"]).replace(" --tb=short", "")

    said = lab_list.edit(drop)
    assert (f"{CI}: the lab-5 job's live step runs {module} without --tb=short; pytest's long traceback prints each frame's"
            " arguments, which hold the lab's seeded accounts there") in said, said


def test_the_run_loops_live_tests_have_a_module_of_their_own():
    # A lab job runs a listed module whole, so with tests/test_run.py on its list lab-4 ran that module's offline tests
    # again, one after another: about 850 to 960 s of its 2520 (runs 51338108382, 51338097250 and 51270335093).
    doc = yaml.safe_load((REPO / CI).read_text())
    holding = [n for n in _lab_jobs(doc) if "tests/live/test_run_live.py" in _lab_modules(doc, n)]
    assert holding == ["lab-4"], holding
    assert not [n for n in _lab_jobs(doc) if "tests/test_run.py" in _lab_modules(doc, n)]


def test_the_three_modules_that_left_lab_run_in_lab_4_and_the_loop_in_lab_7():
    # On run 51794078655 lab's live step used 2483 of its 2520 seconds, and lab-4's 1179. These three
    # moved; what the pages tie to lab stays there. Failed before: they ran in lab. The campaign loop's run came later, to lab-7.
    doc = yaml.safe_load((REPO / CI).read_text())
    for module, job in (("m5_agents", "lab-4"), ("crash_points", "lab-4"), ("zap_api", "lab-4"), ("loop_all_1", "lab-7")):
        holding = [n for n in _lab_jobs(doc) if f"tests/live/test_{module}_live.py" in _lab_modules(doc, n)]
        assert holding == [job], (module, holding)
    kept = {"tests/live/test_ipv6_live.py", "tests/live/test_joust_live.py"}
    assert kept <= set(_lab_modules(doc, "lab"))


def test_the_five_modules_of_the_eighth_job_run_there_alone():
    # They came from lab, lab-5, lab-4, lab-3 and lab-6, since the live step's clock stopped two of the seven jobs twice in
    # run 53044221926. Failed before: ci.yml held no lab-8.
    doc = yaml.safe_load((REPO / CI).read_text())
    five = ["tests/injection/test_m2_exit.py", *(f"tests/live/test_{m}_live.py" for m in ("witness", "zap_policies", "zap_policies_waits", "nuclei"))]
    assert _lab_modules(doc, "lab-8") == five
    assert not [(n, m) for n in _lab_jobs(doc) if n != "lab-8" for m in five if m in _lab_modules(doc, n)]


def test_the_three_modules_of_the_sixth_job_run_there_alone():
    # ZAP's callback scan from lab-4 and the guard's live counts from lab-2, with the static map's own. The staging smuggle
    # and cache tests, which came from lab-5, went on to lab-7, and their run over https to lab-5. Failed before: ci.yml held no lab-6, and then no lab-7.
    doc = yaml.safe_load((REPO / CI).read_text())
    three = {f"tests/live/test_{m}_live.py" for m in ("zap_oast", "api_map", "guard_counts")}
    assert three <= set(_lab_modules(doc, "lab-6"))
    assert not [(n, m) for n in _lab_jobs(doc) if n != "lab-6" for m in three & set(_lab_modules(doc, n))]
    for module, job in (("smuggle_cache", "lab-7"), ("smuggle_cache_https", "lab-5")):
        assert [n for n in _lab_jobs(doc) if f"tests/live/test_{module}_live.py" in _lab_modules(doc, n)] == [job], module
    # The M3 exit test went to lab-7 for a while, when lab-6 was full, and came back once lab-8 took nuclei's list.
    assert [n for n in _lab_jobs(doc) if "tests/test_m3_exit.py" in _lab_modules(doc, n)] == ["lab-6"]


# The one live module that runs knight tools install for itself (tests/test_livelab.py INSTALLS_ITSELF).
INSTALLS = "tests/live/test_tools_install_live.py"


def test_the_module_that_installs_for_itself_runs_last_in_its_job_and_a_module_after_it_is_refused(lab_list):
    # The lab job's order: that module's install builds every debut image again (images.ready
    # with installing set), which may move a tag to another image id, while every other live module in the process
    # carries the ids the session's first install recorded (tests/livelab.py installed_tools). The two modules after it
    # in the lab job were refused image_id_moved in three trains' whole jobs and passed alone. Failed before: the lab
    # job ran it twelfth of fourteen, and check_repo took any order.
    assert _module(REPO).INSTALLS_ITSELF == INSTALLS
    doc = yaml.safe_load((REPO / CI).read_text())
    holding = [(n, _lab_modules(doc, n)) for n in _lab_jobs(doc) if INSTALLS in _lab_modules(doc, n)]
    assert len(holding) == 1 and holding[0][1][-1] == INSTALLS, holding
    assert lab_list() == []
    job, mods = holding[0]
    before = [m for m in mods if m != INSTALLS]

    def one_after(d):
        _set_live_modules(d["jobs"][job], [*before[:-1], INSTALLS, before[-1]])

    errors = lab_list.edit(one_after)
    assert errors == [f"{CI}: the {job} job's live step runs {before[-1]} after {INSTALLS}, whose own knight tools install may move"
                      " the debut images' tags to other image ids; a module after it carries the ids the session's first install"
                      " recorded and is refused image_id_moved, so it runs last in its job"], errors


def test_a_live_step_that_names_a_module_not_tracked_is_refused(lab_list):
    errors = lab_list(lambda r: r.replace(" tests/test_graph.py", " tests/test_not_a_real_module.py"))
    assert any("not a tracked test module under tests/" in e for e in errors), errors


# Probe 1 continued: an if or continue-on-error on the live step would skip it; the live step's keys are name/env/run.
@pytest.mark.parametrize("key,val", [("if", "false"), ("continue-on-error", True)], ids=["if", "continue_on_error"])
def test_an_extra_key_on_the_live_step_is_refused(lab_list, key, val):
    def add(doc):
        _live_step(doc["jobs"]["lab-2"]["steps"])[key] = val

    errors = lab_list.edit(add)
    assert any("pinned lab step" in e for e in errors), errors


# Probe 2: the switch is found by its name; anywhere but a lab job's one live step env, in any spelling, is refused.
@pytest.mark.parametrize("mutate", [
    lambda d: d.setdefault("env", {}).update({"KNIGHT_LAB_TESTS": "1"}),
    lambda d: d["jobs"].update({"smoke": {"runs-on": "ubuntu-24.04", "steps": [{"run": "KNIGHT_LAB_TESTS=1 python -m pytest"}]}}),
    lambda d: d["jobs"].update({"smoke": {"runs-on": "ubuntu-24.04", "env": {"KNIGHT_LAB_TESTS": 1}, "steps": [{"run": "true"}]}}),
    lambda d: _live_step(d["jobs"]["lab"]["steps"]).__setitem__("run", _live_step(d["jobs"]["lab"]["steps"])["run"] + "  # KNIGHT_LAB_TESTS again"),
], ids=["workflow_env", "inline_run", "unquoted_job_env", "comment_in_run"])
def test_the_switch_outside_a_lab_jobs_live_step_env_is_refused(lab_list, mutate):
    errors = lab_list.edit(mutate)
    assert any("KNIGHT_LAB_TESTS appears" in e for e in errors), errors


def test_the_switch_in_another_github_file_is_refused(lab_list):
    (lab_list.root / ".github/workflows/extra.yml").write_text(
        'on: push\njobs:\n  x:\n    runs-on: ubuntu-24.04\n    env:\n      KNIGHT_LAB_TESTS: "1"\n    steps:\n      - run: "true"\n')
    gitrepo.stage(lab_list.root, ".github/workflows/extra.yml")
    errors = lab_list()
    assert any("extra.yml" in e and "KNIGHT_LAB_TESTS appears here" in e for e in errors), errors


# Probe 3: a lab job's keys are runs-on, timeout-minutes and steps only, so it cannot be skipped or made optional.
@pytest.mark.parametrize("key,val", [
    ("if", "false"),
    ("if", "github.event_name != 'pull_request'"),
    ("continue-on-error", True),
    ("needs", ["policy"]),
    ("env", {"FOO": "bar"}),
    ("strategy", {"matrix": {"x": [1, 2]}}),
    ("services", {"db": {"image": "postgres"}}),
    ("container", "ubuntu:24.04"),
], ids=["if_false", "if_event", "continue_on_error", "needs", "env", "matrix", "services", "container"])
def test_a_lab_job_key_beyond_the_three_is_refused(lab_list, key, val):
    errors = lab_list.edit(lambda d: d["jobs"]["lab-2"].update({key: val}))
    assert any("lab-2" in e and "beyond runs-on, timeout-minutes and steps" in e for e in errors), errors


# Probe 4: a lab-N holds lab's whole step list in order, so a moved, extra, missing or changed step is refused.
def test_a_lab_n_step_moved_out_of_order_is_refused(lab_list):
    # The runner marker is moved to after the live tests, so the ground is no longer before the install.
    def move_marker(doc):
        steps = doc["jobs"]["lab-2"]["steps"]
        marker = next(s for s in steps if str(s.get("name", "")).startswith("Write the CI runner marker"))
        steps.remove(marker)
        live_i = next(i for i, s in enumerate(steps) if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")
        steps.insert(live_i + 1, marker)

    errors = lab_list.edit(move_marker)
    assert any("lab-2" in e and "differs" in e for e in errors), errors


def test_an_extra_unnamed_step_in_a_lab_n_is_refused(lab_list):
    # An unnamed step that stops tcpdump before the live tests would leave them unwitnessed.
    def add_step(doc):
        steps = doc["jobs"]["lab-2"]["steps"]
        live_i = next(i for i, s in enumerate(steps) if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")
        steps.insert(live_i, {"run": "sudo pkill tcpdump"})

    errors = lab_list.edit(add_step)
    assert any("lab-2" in e and "steps" in e for e in errors), errors


def test_a_renamed_unnamed_region_step_in_a_lab_n_is_refused(lab_list):
    # The address range step is renamed and so differs from lab's step at its place.
    def rename(doc):
        s = next(st for st in doc["jobs"]["lab-2"]["steps"] if str(st.get("name", "")).startswith("Give Docker an address range"))
        s["name"] = "Give Docker some other range"

    errors = lab_list.edit(rename)
    assert any("lab-2" in e and "differs" in e for e in errors), errors


def _capture_upload(job):
    (step,) = [s for s in job["steps"] if "upload-artifact" in str(s.get("uses", ""))]
    return step


def _keep_days(days):
    """An edit that gives every lab job's capture upload `days` to be kept, or none at all."""
    def edit(doc):
        for job in _lab_jobs(doc).values():
            with_ = _capture_upload(job)["with"]
            with_.pop("retention-days", None)
            if days is not None:
                with_["retention-days"] = days
    return edit


@pytest.mark.parametrize("days", [None, 14], ids=["no_days_named", "14_days"])
def test_a_capture_upload_with_or_without_its_14_days_passes(lab_list, days):
    assert lab_list.edit(_keep_days(days)) == []


@pytest.mark.parametrize("days", [13, 90, 0, "14", 14.0, True, "${{ 14 }}"], ids=repr)
def test_a_capture_upload_kept_for_anything_but_14_days_is_refused(lab_list, days):
    errors = lab_list.edit(_keep_days(days))
    assert any("differs from the pinned lab step" in e for e in errors), errors


def test_only_the_capture_upload_may_name_its_days(lab_list):
    def edit(doc):
        checkout = next(s for s in doc["jobs"]["lab"]["steps"] if "actions/checkout" in str(s.get("uses", "")))
        checkout["with"]["retention-days"] = 14

    errors = lab_list.edit(edit)
    assert any("differs from the pinned lab step" in e for e in errors), errors


def test_a_lab_n_with_the_capture_upload_dropped_is_refused(lab_list):
    def drop_upload(doc):
        steps = doc["jobs"]["lab-2"]["steps"]
        doc["jobs"]["lab-2"]["steps"] = [s for s in steps if "upload-artifact" not in str(s.get("uses", ""))]

    errors = lab_list.edit(drop_upload)
    assert any("lab-2" in e and "steps" in e for e in errors), errors


# The same edit made to both lab and lab-2 kept them equal, so the older rules passed it.
# lab is now held to the pinned LAB_STEPS constant, not only to lab-N, so the edit is refused in both jobs.
def _lab_names(doc):
    """Every lab job in the doc (lab, lab-2, lab-3, ...), so a helper that puts "all lab jobs" on a shape covers each;
    a lab job is lab or lab-<n> (LAB_JOB in scripts/check_repo.py)."""
    return [n for n in doc["jobs"] if n == "lab" or (n.startswith("lab-") and n[len("lab-"):].isdigit())]


def _both(doc, fn):
    for name in _lab_names(doc):
        fn(doc["jobs"][name])


def _live_index(steps):
    return next(i for i, s in enumerate(steps) if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")


def test_removing_the_capture_from_both_lab_jobs_is_refused(lab_list):
    def drop(job):
        job["steps"] = [s for s in job["steps"] if not str(s.get("name", "")).startswith(("Start the capture witness", "Stop the capture witness"))]

    errors = lab_list.edit(lambda d: _both(d, drop))
    assert sum("pinned lab step" in e or "steps, not" in e for e in errors) >= 2, errors


def test_weakening_the_stop_step_in_both_lab_jobs_is_refused(lab_list):
    def weaken(job):
        next(s for s in job["steps"] if str(s.get("name", "")).startswith("Stop the capture witness"))["run"] = "echo stopped"

    errors = lab_list.edit(lambda d: _both(d, weaken))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


def test_continue_on_error_on_the_stop_in_both_lab_jobs_is_refused(lab_list):
    def coe(job):
        next(s for s in job["steps"] if str(s.get("name", "")).startswith("Stop the capture witness"))["continue-on-error"] = True

    errors = lab_list.edit(lambda d: _both(d, coe))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


def test_a_collect_only_env_step_in_both_lab_jobs_is_refused(lab_list):
    def add_step(job):
        job["steps"].insert(_live_index(job["steps"]), {"run": 'echo "PYTEST_ADDOPTS=--collect-only" >> "$GITHUB_ENV"'})

    errors = lab_list.edit(lambda d: _both(d, add_step))
    assert sum("steps, not" in e or "pinned lab step" in e for e in errors) >= 2, errors


def test_stripping_both_lab_jobs_to_checkout_and_live_is_refused(lab_list):
    def strip(job):
        job["steps"] = [s for s in job["steps"] if "checkout" in str(s.get("uses", "")) or (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1"]

    errors = lab_list.edit(lambda d: _both(d, strip))
    assert sum("steps, not" in e for e in errors) >= 2, errors


def test_an_extra_env_key_on_the_live_step_of_both_jobs_is_refused(lab_list):
    # HIGH 2: PYTEST_ADDOPTS=--collect-only in the live step's env would collect, not run; the env is pinned by value.
    def add_env(doc):
        for name in ("lab", "lab-2"):
            _live_step(doc["jobs"][name]["steps"])["env"]["PYTEST_ADDOPTS"] = "--collect-only"

    errors = lab_list.edit(add_env)
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


def test_a_lab_only_named_step_moved_before_the_live_step_is_refused(lab_list):
    # M3: a step named "gVisor runtime tests" is no longer exempt by name; it is held at its place in the constant.
    def move(doc):
        for name in ("lab", "lab-2"):
            steps = doc["jobs"][name]["steps"]
            steps.insert(_live_index(steps), {"name": "gVisor runtime tests", "run": "sudo pkill tcpdump"})

    errors = lab_list.edit(move)
    assert any("steps, not" in e or "pinned lab step" in e for e in errors), errors


def test_a_self_hosted_runner_in_both_lab_jobs_is_refused(lab_list):
    # M4: the runner label is held by value, so self-hosted is refused even when both jobs agree.
    errors = lab_list.edit(lambda d: _both(d, lambda j: j.update({"runs-on": "self-hosted"})))
    assert sum("not the pinned 'ubuntu-24.04'" in e for e in errors) >= 2, errors


# The two sets of lab jobs the rule accepts: lab to lab-8, and the same with lab-9. A new lab job widens the rule by a
# set first, as the guard judges with main's copy (docs/maintenance.md, The workflow guard), and the pull request that
# adds the job drops the set without it.
LAB_JOB_NAME_SETS = (frozenset({"lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8"}),
                     frozenset({"lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8", "lab-9"}))


def _names_refused(*names):
    return [f"{CI}: the lab jobs are {tuple(sorted(names))!r}, not one of the pinned sets ('lab', 'lab-2', 'lab-3',"
            " 'lab-4', 'lab-5', 'lab-6', 'lab-7', 'lab-8') or ('lab', 'lab-2', 'lab-3', 'lab-4', 'lab-5', 'lab-6', 'lab-7', 'lab-8', 'lab-9') (LAB_JOB_NAME_SETS in"
            " scripts/check_repo.py); a lab-<n> is named there in a pull"
            " request that merges before the ci.yml change that adds it, since the workflow guard judges with main's"
            " copy"]


def _move_to(name):
    """Add lab job `name` and move lab-2's last live module onto it, so each live module stays on one lab job's list."""
    def edit(doc):
        modules = _lab_modules(doc, "lab-2")
        _set_live_modules(doc["jobs"]["lab-2"], modules[:-1])
        _add_lab_job(doc, name, modules[-1:])
    return edit


def _fold_into(doc, name, into):
    """Remove lab job `name`, its live modules appended to lab job `into`'s list, so none is left on no list. The
    module that installs for itself stays last."""
    mods = _lab_modules(doc, into) + _lab_modules(doc, name)
    _set_live_modules(doc["jobs"][into], [m for m in mods if m != INSTALLS] + [m for m in mods if m == INSTALLS])
    del doc["jobs"][name]


def test_the_lab_job_name_sets_are_lab_to_lab_8_and_to_lab_9():
    assert _module(REPO).LAB_JOB_NAME_SETS == LAB_JOB_NAME_SETS


def test_each_set_of_lab_jobs_holds_every_name_of_the_one_before_it_and_one_more():
    # A set that left a name out would let a pull request drop that job by naming the other set.
    sets = _module(REPO).LAB_JOB_NAME_SETS
    assert sets[0] == {"lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8"}
    assert [(before <= after, sorted(after - before)) for before, after in itertools.pairwise(sets)] == [(True, ["lab-9"])]


def test_the_real_lab_jobs_are_one_of_the_sets():
    doc = yaml.safe_load((REPO / CI).read_text())
    assert frozenset(_lab_jobs(doc)) in LAB_JOB_NAME_SETS


def test_the_lab_jobs_pass_in_any_order(lab_list):
    # A set, not a sequence: lab-8 written first and lab last passes as the sorted order does.
    def reorder(doc):
        lab = {n: doc["jobs"].pop(n) for n in ("lab-8", "lab-7", "lab-6", "lab-5", "lab-4", "lab-3", "lab-2", "lab")}
        doc["jobs"].update(lab)
    assert lab_list.edit(reorder) == []


def test_lab_to_lab_7_alone_are_refused(lab_list):
    # The set before lab-8, which the rule accepted only until lab-8 landed. Failed before: it was one of the sets.
    errors = lab_list.edit(lambda doc: _fold_into(doc, "lab-8", "lab-7"))
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7"), errors


def test_lab_8_without_lab_7_is_refused(lab_list):
    errors = lab_list.edit(lambda doc: _fold_into(doc, "lab-7", "lab-8"))
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-8"), errors


def test_lab_to_lab_6_alone_are_refused(lab_list):
    # The set before lab-7, which the rule accepted only while lab-7 landed.
    errors = lab_list.edit(lambda doc: [_fold_into(doc, name, "lab-6") for name in ("lab-8", "lab-7")])
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6"), errors


def test_lab_7_without_lab_6_is_refused(lab_list):
    errors = lab_list.edit(lambda doc: _fold_into(doc, "lab-6", "lab-7"))
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-7", "lab-8"), errors


def test_lab_to_lab_5_alone_are_refused(lab_list):
    # The set before lab-6, which the rule accepted only while lab-6 landed.
    errors = lab_list.edit(lambda doc: [_fold_into(doc, name, "lab-5") for name in ("lab-8", "lab-7", "lab-6")])
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-4", "lab-5"), errors


def test_lab_6_without_lab_5_is_refused(lab_list):
    # lab-6 is named only beside lab-5: lab-5 folded into lab-6 is a set the rule does not name.
    errors = lab_list.edit(lambda doc: _fold_into(doc, "lab-5", "lab-6"))
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-4", "lab-6", "lab-7", "lab-8"), errors


def test_lab_to_lab_4_alone_are_refused(lab_list):
    # The set before lab-5, which the rule accepted only while lab-5 landed.
    errors = lab_list.edit(lambda doc: [_fold_into(doc, name, "lab-4") for name in ("lab-8", "lab-7", "lab-6", "lab-5")])
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-4"), errors


def test_lab_5_without_lab_4_is_refused(lab_list):
    # lab-5 is named only beside lab-4: lab-4 folded into lab-5 is a set the rule does not name.
    errors = lab_list.edit(lambda doc: _fold_into(doc, "lab-4", "lab-5"))
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-5", "lab-6", "lab-7", "lab-8"), errors


def test_lab_to_lab_3_alone_are_refused(lab_list):
    # The set before lab-4, which the rule accepted only while lab-4 landed.
    errors = lab_list.edit(lambda doc: [_fold_into(doc, name, "lab-3") for name in ("lab-8", "lab-7", "lab-6", "lab-5", "lab-4")])
    assert errors == _names_refused("lab", "lab-2", "lab-3"), errors


def test_lab_and_lab_2_alone_are_refused(lab_list):
    # The set before lab-3, which the rule accepted only while lab-3 landed.
    errors = lab_list.edit(lambda doc: [_fold_into(doc, name, "lab-2") for name in ("lab-8", "lab-7", "lab-6", "lab-5", "lab-4", "lab-3")])
    assert errors == _names_refused("lab", "lab-2"), errors


def test_lab_9_beside_the_eight_is_accepted_and_without_lab_8_it_is_not(lab_list):
    # Named ahead of the job, so the pull request that adds it is not refused by main's copy.
    assert lab_list.edit(_move_to("lab-9")) == []
    # Each edit keeps the one before it, so lab-9 is there already.
    errors = lab_list.edit(lambda doc: _fold_into(doc, "lab-8", "lab-7"))
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-9"), errors


@pytest.mark.parametrize("name", ["lab-10", "lab-30", "lab-07"])
def test_a_lab_n_off_the_pinned_sets_is_refused(lab_list, name):
    # M5: a lab-<n> no set names (lab-10 beside lab-8 with no lab-9 among them) is refused, so it cannot take a module off lab's
    # list without being named.
    errors = lab_list.edit(_move_to(name))
    assert errors == _names_refused("lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8", name), errors


def test_lab_4_without_lab_3_is_refused(lab_list):
    errors = lab_list.edit(lambda doc: _fold_into(doc, "lab-3", "lab-4"))
    assert errors == _names_refused("lab", "lab-2", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8"), errors


def test_lab_3_without_lab_2_is_refused(lab_list):
    errors = lab_list.edit(lambda doc: _fold_into(doc, "lab-2", "lab-3"))
    assert errors == _names_refused("lab", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8"), errors


def test_lab_alone_is_refused(lab_list):
    errors = lab_list.edit(lambda doc: [_fold_into(doc, name, "lab") for name in ("lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8")])
    assert errors == _names_refused("lab"), errors


def test_no_lab_job_at_all_is_refused(lab_list):
    # With every lab job gone the switch goes with their live steps, and the check still names the empty set.
    def drop_all(doc):
        for name in list(_lab_jobs(doc)):
            del doc["jobs"][name]
    errors = lab_list.edit(drop_all)
    assert errors == _names_refused(), errors


def test_a_trailing_backslash_in_a_live_step_run_is_an_error_not_a_traceback(lab_list):
    # A run that breaks shlex gives an error line, not a traceback.
    errors = lab_list(lambda run: run + " \\")
    assert any("could not be read" in e or "exact form" in e for e in errors), errors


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
def lab_minutes(tmp_path, tests_template):
    """A tree with the real ci.yml and lab-minutes.toml. A bare call returns (errors, warnings); `check.toml(fn)`
    rewrites the toml text before the check, and `check.ci(fn)` rewrites the loaded ci.yml."""
    mod = _module(tmp_path)
    shutil.copytree(tests_template, tmp_path, dirs_exist_ok=True)
    _copy(tmp_path, [LAB_MINUTES])
    gitrepo.stage(tmp_path, LAB_MINUTES)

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
    errors, warnings = lab_minutes()
    # No job stands over the warning line. Four did until lab-8 came.
    assert errors == [] and warnings == [], (errors, warnings)


def _lab_at(total):
    """An edit of the table that raises one module's seconds until lab's recorded total is `total`, whatever each row holds."""
    def edit(text):
        lab = tomllib.loads(text)["lab"]
        module = "tests/test_lab.py"
        more = total - lab["setup_seconds"] - lab["install_seconds"] - sum(lab["modules"].values())
        assert more > 0, "lab stands over that total already"
        return re.sub(rf'(?m)^"{re.escape(module)}" = [0-9.]+$', f'"{module}" = {lab["modules"][module] + more}', text, count=1)
    return edit


def test_a_lab_job_over_the_stop_line_is_an_error(lab_minutes):
    # One module's seconds are raised until lab's recorded total passes the 2400 s stop line.
    errors, _ = lab_minutes.toml(_lab_at(3300))
    assert any("the lab job's recorded minutes total" in e and "stop line" in e for e in errors), errors


def test_over_the_warning_line_is_a_warning_not_an_error(lab_minutes):
    # 2190 s is inside the 2160 to 2400 band and so close to its foot that a check which left setup_seconds or install_seconds out
    # of the total would fall below it: both are load-bearing in the check.
    errors, warnings = lab_minutes.toml(_lab_at(2190))
    assert any("the lab job's recorded minutes total" in w and "warning line" in w for w in warnings), (errors, warnings)
    assert not any("stop line" in e for e in errors), errors


def test_a_row_missing_for_a_listed_module_is_an_error(lab_minutes):
    errors, _ = lab_minutes.toml(lambda t: re.sub(r'(?m)^"tests/test_graph\.py" = [0-9.]+\n', "", t))
    assert any("no row for" in e and "tests/test_graph.py" in e for e in errors), errors


def test_a_row_for_an_unlisted_module_is_an_error(lab_minutes):
    errors, _ = lab_minutes.toml(lambda t: t.replace("[lab.modules]\n", '[lab.modules]\n"tests/test_not_on_the_list.py" = 1.0\n'))
    assert any("tests/test_not_on_the_list.py" in e and "does not run" in e for e in errors), errors


def test_a_lab_timeout_above_45_is_an_error(lab_minutes):
    # 46 is just over the 45 minute budget, so the boundary (not merely > 50) is pinned.
    errors, _ = lab_minutes.ci(lambda d: d["jobs"]["lab"].update({"timeout-minutes": 46}))
    assert any("the lab job's timeout-minutes" in e for e in errors), errors


def test_a_missing_lab_timeout_is_an_error(lab_minutes):
    # No timeout-minutes means GitHub's 360 minute default, far past the 45 minute budget, so it must be present.
    errors, _ = lab_minutes.ci(lambda d: d["jobs"]["lab"].pop("timeout-minutes", None))
    assert any("the lab job's timeout-minutes" in e for e in errors), errors


def test_a_lab_job_off_ubuntu_24_04_is_an_error(lab_minutes):
    errors, _ = lab_minutes.ci(lambda d: d["jobs"]["lab-2"].update({"runs-on": "ubuntu-latest"}))
    assert any("ubuntu-24.04" in e and "lab-2" in e for e in errors), errors


def test_a_lab_job_with_no_minutes_table_is_an_error(lab_minutes):
    # Dropping lab-2's whole [lab-2] table from the toml leaves it unbudgeted.
    errors, _ = lab_minutes.toml(lambda t: t.split("[lab-2]")[0])
    assert any("no [lab-2] table" in e for e in errors), errors


def test_a_minutes_table_for_a_missing_lab_job_is_an_error(lab_minutes):
    # A stale [lab-9] table for a lab job ci.yml does not hold is reported, so a deleted job's budget cannot linger. It
    # named lab-6, lab-7 and then lab-8, until those jobs were added.
    extra = '\n[lab-9]\nsetup_seconds = 31\ninstall_seconds = 253\n\n[lab-9.modules]\n"tests/test_zap.py" = 1.0\n'
    errors, _ = lab_minutes.toml(lambda t: t + extra)
    assert any("[lab-9]" in e and "does not hold" in e for e in errors), errors


def test_run_wires_in_check_lab_minutes():
    # The budget check must be called by the top-level runner, not only reachable in isolation: deleting the call
    # would otherwise keep the suite green. co_names holds the global names run() references.
    assert "check_lab_minutes" in _module(REPO).run.__code__.co_names


@pytest.mark.parametrize("strict", [True, False], ids=["strict", "warning"])
def test_the_injection_scope_window_is_checked_like_the_example_scope(tmp_path, strict):
    # The injection suite asks the gate on the real clock, so once its window ends every policy job fails with no
    # warning first, unless the repo check reads this scope as it reads the example scopes.
    mod = _module(tmp_path)
    _copy(tmp_path, ["config/schemas/scope.schema.json", INJECTION_SCOPE, *tracked.matching(REPO, "examples/scope/*.yaml")])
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


def test_the_reverse_engineering_labs_scope_is_checked_like_the_example_scope(tmp_path):
    # It stands in a folder of its own, since one folder holds one scope, and the check read the first folder alone.
    mod = _module(tmp_path)
    path = "examples/scope-re/lab-re.yaml"
    _copy(tmp_path, ["config/schemas/scope.schema.json", INJECTION_SCOPE, path, *tracked.matching(REPO, "examples/scope/*.yaml")])
    doc = yaml.safe_load((tmp_path / path).read_text())
    doc["scope"]["window"] = {"start": "2025-01-01T00:00:00Z", "end": "2025-12-31T23:59:59Z"}
    (tmp_path / path).write_text(yaml.safe_dump(doc))
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")
    errors: list[str] = []
    mod.check_scopes(errors, [], True)
    assert len([m for m in errors if m.startswith(path) and "window ended" in m]) == 1


def test_an_injection_scope_git_does_not_track_is_reported(tmp_path):
    # The file is on disk but not staged, so its window would go unchecked unless the check says so.
    mod = _module(tmp_path)
    _copy(tmp_path, ["config/schemas/scope.schema.json", INJECTION_SCOPE, *tracked.matching(REPO, "examples/scope/*.yaml")])
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, "config/schemas", "examples")
    errors: list[str] = []
    mod.check_scopes(errors, [], True)
    message = f"{INJECTION_SCOPE}: missing or not tracked; the injection suite reads it and its window is checked here"
    assert errors.count(message) == 1
    assert not any(m.startswith(INJECTION_SCOPE) and m != message for m in errors)


# --- A16: the bumpable bits are nulled only when well formed, and LAB_LIVE_ENV is the one source of the live env ---


def _gvisor_step(job):
    return next(s for s in job["steps"] if "RELEASE" in (s.get("env") or {}))


def _opa_step(job):
    return next(s for s in job["steps"] if "setup-opa" in str(s.get("uses", "")))


def _py_step(job):
    return next(s for s in job["steps"] if "setup-python" in str(s.get("uses", "")))


def test_a_path_traversal_release_in_both_lab_jobs_is_refused(lab_list):
    # curl folds dot segments, so RELEASE=../../../../evil/.../x with a matching SHA256,
    # set in BOTH jobs, would install another archive and still compare equal while _lab_normalize nulled RELEASE whatever
    # its value. It is now nulled only when it is release-, eight digits, a dot, digits, so this value keeps its value and
    # the step differs from the pinned LAB_STEPS.
    def tamper(job):
        _gvisor_step(job)["env"]["RELEASE"] = "../../../../evil/fork/releases/download/x"

    errors = lab_list.edit(lambda d: _both(d, tamper))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


def test_a_malformed_sha256_in_both_lab_jobs_is_refused(lab_list):
    # SHA256 is nulled only when it is exactly 64 lower case hex; an upper case or short digest keeps its value, so a
    # checksum that does not match the real archive cannot ride along by being nulled.
    def tamper(job):
        _gvisor_step(job)["env"]["SHA256"] = "DEADBEEF"

    errors = lab_list.edit(lambda d: _both(d, tamper))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


def test_a_nonnumeric_opa_version_in_both_lab_jobs_is_refused(lab_list):
    # setup-opa version is nulled only when it is three numbers with dots; "latest" would float the pin, so it keeps its
    # value and the step differs.
    def tamper(job):
        _opa_step(job)["with"]["version"] = "latest"

    errors = lab_list.edit(lambda d: _both(d, tamper))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


def test_a_nonnumeric_python_version_in_both_lab_jobs_is_refused(lab_list):
    # setup-python python-version is nulled only when it is two or three numbers with dots; a floating spec keeps its
    # value and the step differs.
    def tamper(job):
        _py_step(job)["with"]["python-version"] = "3.x"

    errors = lab_list.edit(lambda d: _both(d, tamper))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


def test_a_well_formed_bump_of_all_four_keys_still_passes(lab_list):
    # Dependabot's own bumps stay well formed, so bumping the OPA version, the python version, the gVisor release and its
    # checksum together, in both jobs, still normalizes to the pin and passes: the tightening does not break Dependabot.
    def bump(job):
        _opa_step(job)["with"]["version"] = "1.23.0"
        _py_step(job)["with"]["python-version"] = "3.13"
        g = _gvisor_step(job)
        g["env"]["RELEASE"] = "release-20270101.0"
        g["env"]["SHA256"] = "a" * 64

    errors = lab_list.edit(lambda d: _both(d, bump))
    assert errors == [], errors


def test_lab_live_env_is_the_single_source_for_the_live_step():
    # LAB_LIVE_ENV is the one copy: LAB_STEPS' live step takes its env from it, so the two cannot drift apart.
    mod = _module(REPO)
    live = next(s for s in mod.LAB_STEPS if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")
    assert live["env"] is mod.LAB_LIVE_ENV


def test_a_full_width_digit_release_in_both_lab_jobs_is_refused(lab_list):
    #  \d matches any Unicode digit, so a `RELEASE` whose eight digits are full width would be
    # nulled as if well formed. "well formed" is ASCII digits only, so a full-width-digit RELEASE keeps its value and
    # the step differs from the pinned LAB_STEPS.
    fullwidth = "release-" + "".join(chr(0xFF10 + d) for d in (2, 0, 2, 6, 1, 0, 2, 6)) + ".0"

    def tamper(job):
        _gvisor_step(job)["env"]["RELEASE"] = fullwidth

    errors = lab_list.edit(lambda d: _both(d, tamper))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


# --- the docker-restart widen (flakes.md row 28, part a): the gVisor and address-range steps are the old pair or the
# new pair, never mixed in a job, and the same pair in every lab job ---

GVISOR_STEP = "Install gVisor runsc on systrap (release and checksum pinned)"
ADDRESS_STEP = "Give Docker an address range picked for this run"


def _named_step(job, name):
    return next(s for s in job["steps"] if s.get("name") == name)


def _set_restart_pair(mod, job, gvisor, address):
    """Set the job's gVisor step to the old or new body (`gvisor` is "old" or "new"), and the address step likewise."""
    _named_step(job, GVISOR_STEP)["run"] = mod.LAB_RUN_6 if gvisor == "old" else mod.LAB_RUN_6_NEW
    _named_step(job, ADDRESS_STEP)["run"] = mod.LAB_RUN_7 if address == "old" else mod.LAB_RUN_7_NEW


def test_the_old_restart_pair_in_both_lab_jobs_still_passes(lab_list):
    # ci.yml as it is holds the old pair in lab and lab-2; the widen keeps it accepted.
    mod = _module(REPO)
    errors = lab_list.edit(lambda d: _both(d, lambda j: _set_restart_pair(mod, j, "old", "old")))
    assert errors == [], errors


def test_the_new_restart_pair_in_both_lab_jobs_passes(lab_list):
    mod = _module(REPO)
    errors = lab_list.edit(lambda d: _both(d, lambda j: _set_restart_pair(mod, j, "new", "new")))
    assert errors == [], errors


@pytest.mark.parametrize("job", ["lab", "lab-2"])
@pytest.mark.parametrize(("gvisor", "address"), [("new", "old"), ("old", "new")])
def test_a_job_mixing_the_old_and_new_restart_steps_is_refused(lab_list, job, gvisor, address):
    # A gVisor step with no restart beside an address step that restarts once with no checks, or two restarts beside
    # the checked one, is neither pinned form, so it is refused although each step alone is one of the accepted bodies.
    mod = _module(REPO)
    errors = lab_list.edit(lambda d: _set_restart_pair(mod, d["jobs"][job], gvisor, address))
    assert any(f"the {job} job" in e and "both keep the old docker restart or both take the new one" in e for e in errors), errors


@pytest.mark.parametrize(("lab", "lab2"), [("new", "old"), ("old", "new")])
def test_lab_jobs_on_different_restart_pairs_are_refused(lab_list, lab, lab2):
    mod = _module(REPO)

    def split(doc):
        _set_restart_pair(mod, doc["jobs"]["lab"], lab, lab)
        _set_restart_pair(mod, doc["jobs"]["lab-2"], lab2, lab2)

    errors = lab_list.edit(split)
    assert any("every lab job uses the same docker-restart form" in e for e in errors), errors


HOSTED_IF = 'if [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]; then\n'
PRIVILEGED = {"sudo", "curl", "jq", "systemctl", "journalctl", "tee", "mv", "tar", "install", "rm"}


def _branches(body):
    """The new body's hosted branch and its other-runner branch, split at its one top-level `else`."""
    assert body.count(HOSTED_IF) == 1 and body.count("\nelse\n") == 1 and body.endswith("\nfi\n"), body
    hosted, other = body.split(HOSTED_IF)[1].split("\nelse\n")
    return hosted, other[: -len("fi\n")]


def test_a_new_address_step_without_the_hosted_only_guard_is_refused(lab_list):
    # The new address body is accepted only whole: its runner test made always true provisions and restarts Docker on
    # any runner, and is a run equal to neither body.
    mod = _module(REPO)

    def unguard(job):
        _set_restart_pair(mod, job, "new", "new")
        _named_step(job, ADDRESS_STEP)["run"] = mod.LAB_RUN_7_NEW.replace(HOSTED_IF, "if true; then\n")

    errors = lab_list.edit(lambda d: _both(d, unguard))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


GVISOR_TAMPERS = {
    "always provisions": lambda body: body.replace(HOSTED_IF, "if true; then\n"),
    "restart put back": lambda body: body.replace("  rm -f gvisor.tar.bz2\n", "  sudo systemctl restart docker || true\n  rm -f gvisor.tar.bz2\n"),
    "runsc check dropped": lambda body: "".join(line for line in body.splitlines(keepends=True) if "command -v runsc" not in line),
    "runsc check made soft": lambda body: body.replace("this runner\"; exit 1; }", "this runner\"; }"),
    "trailing space": lambda body: body + " ",
}


@pytest.mark.parametrize("tamper", sorted(GVISOR_TAMPERS))
def test_a_new_gvisor_step_changed_by_one_line_is_refused(lab_list, tamper):
    # The gVisor twin of the address test above: the new gVisor body is accepted only whole, so any other run under
    # its name is refused by the step compare.
    mod = _module(REPO)
    body = GVISOR_TAMPERS[tamper](mod.LAB_RUN_6_NEW)
    assert body not in (mod.LAB_RUN_6, mod.LAB_RUN_6_NEW), tamper

    def edit(job):
        _set_restart_pair(mod, job, "new", "new")
        _named_step(job, GVISOR_STEP)["run"] = body

    errors = lab_list.edit(lambda d: _both(d, edit))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


@pytest.mark.parametrize("which", ["LAB_RUN_6_NEW", "LAB_RUN_7_NEW"])
def test_each_new_restart_step_branches_on_the_runner_before_anything_else(which):
    # The runner test is the first line after set -euo pipefail, so nothing privileged runs before it; the branch for
    # any other runner calls nothing privileged and restarts nothing.
    body = getattr(_module(REPO), which)
    lines = [line for line in body.splitlines(keepends=True) if line.strip()]
    assert lines[0] == "set -euo pipefail\n", lines[:2]
    assert lines[1] == HOSTED_IF, lines[:2]
    hosted, other = _branches(body)
    assert "sudo" in hosted
    for line in other.splitlines():
        if not line.lstrip().startswith("#"):
            assert not PRIVILEGED & set(re.findall(r"[\w/.-]+", line)), line


@pytest.mark.parametrize("step", [GVISOR_STEP, ADDRESS_STEP])
def test_a_privileged_line_moved_above_the_runner_branch_is_refused(lab_list, step):
    mod = _module(REPO)
    body = mod.LAB_RUN_6_NEW if step == GVISOR_STEP else mod.LAB_RUN_7_NEW
    first = next(line for line in body.splitlines(keepends=True) if line.lstrip().startswith("sudo "))
    moved = body.replace(first, "", 1).replace(HOSTED_IF, first.lstrip() + HOSTED_IF, 1)
    assert moved.splitlines()[1].startswith("sudo "), moved

    def edit(job):
        _set_restart_pair(mod, job, "new", "new")
        _named_step(job, step)["run"] = moved

    errors = lab_list.edit(lambda d: _both(d, edit))
    assert sum("pinned lab step" in e for e in errors) >= 2, errors


def test_the_new_restart_pair_holds_its_guard_and_checks():
    mod = _module(REPO)
    new7 = mod.LAB_RUN_7_NEW
    for text in ("RUNNER_ENVIRONMENT", "github-hosted", "ActiveEnterTimestamp", "ExecMainPID", "NRestarts", "reset-failed", "runsc", "DefaultAddressPools"):
        assert text in new7, text
    assert new7.count("systemctl restart docker") == 2
    assert "systemctl restart docker" not in mod.LAB_RUN_6_NEW
    assert "systemctl restart docker" in mod.LAB_RUN_6
    assert "should be 1" not in new7 and "public log" not in new7


def test_the_route_check_program_is_not_indented():
    # bash does not care, but Python 3.12 (CI's) refuses an indented top-level `python -c` program, and taken() would
    # then call every range free. Python 3.14 dedents it, so a local run of the step cannot show this.
    mod = _module(REPO)
    start, end = "python -c '\n", "\n' \"$1\"\n"
    old, new = mod.LAB_RUN_7, mod.LAB_RUN_7_NEW
    program = new[new.index(start) + len(start):new.index(end)]
    assert program == old[old.index(start) + len(start):old.index(end)]
    assert program.startswith("import ipaddress, sys\n")


@pytest.mark.parametrize("which", ["LAB_RUN_6_NEW", "LAB_RUN_7_NEW"])
def test_each_new_restart_body_is_valid_bash(which):
    bash = shutil.which("bash") or "/bin/bash"
    done = subprocess.run([bash, "-n"], input=getattr(_module(REPO), which), capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


# --- the new bodies run under bash with stand-ins for sudo, systemctl, journalctl, docker, ip, curl and sleep. PATH is
# the stand-in folder alone, so nothing real is installed, edited or restarted ---

RUNSC_RUNTIMES = '{"runc":{"path":"runc"},"runsc":{"path":"/usr/bin/runsc"}}'
NO_RUNSC_RUNTIMES = '{"runc":{"path":"runc","status":{"f":"{\\"x\\":[\\"runsc\\"]}"}}}'

STANDINS = {
    "sudo": (
        'echo "sudo $*" >> "$LOG"\n'
        'case "$1" in\n'
        '  systemctl|journalctl) exec "$@";;\n'
        '  jq) printf "%s\\n" "$4" > "$PICKED"; echo "{}";;\n'
        '  tee) cat > /dev/null;;\n'
        '  mv|tar|/usr/bin/runsc) ;;\n'
        # The disk step's one removal, its five folders and no other: any other rm is refused, in every step's body.
        '  rm) [ "$*" = "rm -rf /usr/local/lib/android /usr/share/dotnet /usr/local/.ghcup /usr/share/swift /opt/hostedtoolcache/CodeQL" ] '
        '|| { echo "stand-in sudo refuses $*" >&2; exit 97; };;\n'
        '  *) echo "stand-in sudo refuses $1" >&2; exit 97;;\n'
        'esac\n'
    ),
    "systemctl": (
        'echo "systemctl $*" >> "$LOG"\n'
        'case "$1" in\n'
        '  restart) n=$(( $(cat "$COUNT") + 1 )); echo "$n" > "$COUNT"\n'
        '    if [ "$n" -le "${RESTART_FAILS:-0}" ]; then echo "Job for docker.service failed"; exit 1; fi;;\n'
        '  reset-failed) exit "${RESET_RC:-0}";;\n'
        '  show) echo "ActiveEnterTimestamp=start $(cat "$COUNT")"; echo "ExecMainPID=$(( 100 + $(cat "$COUNT") ))";;\n'
        '  status) echo "status text"; exit 3;;\n'
        'esac\n'
    ),
    "journalctl": 'echo "journalctl $*" >> "$LOG"\necho "journal text"\n',
    "docker": (
        'echo "docker $*" >> "$LOG"\n'
        'case "$*" in\n'
        '  *Runtimes*) printf "%s\\n" "$RUNTIMES";;\n'
        '  *DefaultAddressPools*) printf "%s\\n" "${POOLS//@/$(cat "$PICKED")}";;\n'
        '  info) exit "${INFO_RC:-0}";;\n'
        'esac\n'
    ),
    "ip": (
        'echo "ip $*" >> "$LOG"\n'
        'if [ "${ROUTES:-}" = taken ]; then echo "172.16.0.0/12 dev wide scope link"; exit 0; fi\n'
        'echo "default via 10.1.0.1 dev eth0 proto dhcp src 10.1.0.4 metric 100"\n'
        'echo "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown"\n'
    ),
    "curl": 'echo "curl $*" >> "$LOG"\n',
    "sha256sum": 'echo "sha256sum $*" >> "$LOG"\ncat > /dev/null\n',
    "rm": 'echo "rm $*" >> "$LOG"\n',
    "df": 'echo "df $*" >> "$LOG"\n',
    "sleep": 'echo "sleep $*" >> "$LOG"\n',
}


@pytest.fixture
def body_run(tmp_path):
    """`body_run(body, runner, runsc=True, **env)` runs a new body under bash with the stand-ins and returns
    (exit code, stdout, the stand-ins' calls in order, what was written to GITHUB_ENV, the range the jq edit picked).
    `runner` None leaves RUNNER_ENVIRONMENT unset. `POOLS` is what docker prints for its address pools, with @ standing
    for the range the step picked."""
    bin_dir, runsc_dir = tmp_path / "bin", tmp_path / "runsc-bin"
    bin_dir.mkdir()
    runsc_dir.mkdir()
    for name, text in STANDINS.items():
        (bin_dir / name).write_text("#!/bin/bash\n" + text)
        (bin_dir / name).chmod(0o755)
    (runsc_dir / "runsc").write_text('#!/bin/bash\necho "runsc $*" >> "$LOG"\n')
    (runsc_dir / "runsc").chmod(0o755)
    for name in ("cat", "grep", "seq", "tr"):
        (bin_dir / name).symlink_to(shutil.which(name))
    (bin_dir / "python").symlink_to(sys.executable)
    bash = shutil.which("bash") or "/bin/bash"
    work = tmp_path / "work"
    work.mkdir()

    def run(body, runner, runsc=True, **extra):
        log, count, github_env, picked = (tmp_path / n for n in ("log", "count", "github_env", "picked"))
        for path in (log, github_env, picked):
            path.write_text("")
        count.write_text("0")
        env = {
            "PATH": f"{bin_dir}:{runsc_dir}" if runsc else str(bin_dir),
            "LOG": str(log), "COUNT": str(count), "GITHUB_ENV": str(github_env), "PICKED": str(picked),
            "RUNTIMES": RUNSC_RUNTIMES, "POOLS": "@ ",
            "RELEASE": "release-20260101.0", "SHA256": "0" * 64,
        }
        if runner is not None:
            env["RUNNER_ENVIRONMENT"] = runner
        env.update(extra)
        done = subprocess.run([bash, "-c", body], env=env, cwd=work, capture_output=True, text=True, check=False)
        assert "stand-in sudo refuses" not in done.stderr, done.stderr
        return done.returncode, done.stdout, log.read_text().splitlines(), github_env.read_text(), picked.read_text().strip()

    return run


def _privileged_calls(calls):
    return [c for c in calls if c.split()[0] in ("sudo", "systemctl", "journalctl", "curl", "rm", "ip")]


def _restarts(calls):
    return sum(1 for c in calls if c == "systemctl restart docker")


def test_the_new_address_step_restarts_docker_once_and_exports_the_picked_range(body_run):
    code, out, calls, github_env, picked = body_run(_module(REPO).LAB_RUN_7_NEW, "github-hosted")
    assert code == 0, (out, calls)
    assert picked.startswith("172.") and picked.endswith(".0/20"), picked
    assert _restarts(calls) == 1
    assert github_env == f"KNIGHT_WITNESS_RANGE={picked}\n"
    before = calls.index("systemctl show docker.service -p ActiveEnterTimestamp -p ExecMainPID")
    after = calls.index("systemctl show docker.service -p ActiveEnterTimestamp -p ExecMainPID -p NRestarts")
    assert before < calls.index("systemctl restart docker") < after, calls
    # The range is printed before the restart, so a failing restart still names it.
    assert out.index(f"Docker address pool for this run: {picked}") < out.index("ActiveEnterTimestamp=start 0"), out
    assert "ActiveEnterTimestamp=start 1" in out
    assert not any(c.startswith(("journalctl", "systemctl status", "systemctl reset-failed", "sleep")) for c in calls), calls


def test_the_new_address_step_tries_the_restart_a_second_time_loudly(body_run):
    code, out, calls, github_env, picked = body_run(_module(REPO).LAB_RUN_7_NEW, "github-hosted", RESTART_FAILS="1")
    assert code == 0, (out, calls)
    assert _restarts(calls) == 2
    assert "docker restart needed a second try" in out
    assert "status text" in out and "journal text" in out
    assert calls.index("systemctl reset-failed docker.service") < calls.index("sleep 5") < len(calls) - 1 - calls[::-1].index("systemctl restart docker")
    assert github_env == f"KNIGHT_WITNESS_RANGE={picked}\n"


ADDRESS_FAILURES = {
    # case: (stand-in settings, restarts made, the line the step says)
    "both restarts fail": ({"RESTART_FAILS": "2"}, 2, "docker restart failed twice"),
    "reset-failed itself fails": ({"RESTART_FAILS": "1", "RESET_RC": "1"}, 1, "docker restart needed a second try"),
    "runsc not registered, the word only in a nested string": ({"RUNTIMES": NO_RUNSC_RUNTIMES}, 1, "runsc runtime is not registered after the restart"),
    "another pool": ({"POOLS": "10.200.0.0/20 "}, 1, "the docker address pools are not exactly the"),
    "the picked pool among others": ({"POOLS": "10.9.0.0/16 @ "}, 1, "the docker address pools are not exactly the"),
    "the picked pool before another": ({"POOLS": "@ 10.9.0.0/16 "}, 1, "the docker address pools are not exactly the"),
    "the picked pool with no trailing space": ({"POOLS": "@"}, 1, "the docker address pools are not exactly the"),
    "no pool": ({"POOLS": ""}, 1, "the docker address pools are not exactly the"),
    "plain docker info fails": ({"INFO_RC": "1"}, 1, "Docker address pool for this run"),
    "every range is under a route": ({"ROUTES": "taken"}, 0, "no free /20 found"),
}


@pytest.mark.parametrize("case", sorted(ADDRESS_FAILURES))
def test_the_new_address_step_fails_closed(body_run, case):
    settings, restarts, said = ADDRESS_FAILURES[case]
    code, out, calls, github_env, _ = body_run(_module(REPO).LAB_RUN_7_NEW, "github-hosted", **settings)
    assert code == 1, (out, calls)
    assert _restarts(calls) == restarts, calls
    assert said in out, out
    assert github_env == "", github_env
    if case == "both restarts fail":
        assert out.count("status text") == 2 and out.count("journal text") == 2, out


NOT_HOSTED = [None, "self-hosted", "GitHub-hosted", "github-hosted ", ""]


@pytest.mark.parametrize("runner", NOT_HOSTED)
def test_the_new_address_step_off_a_hosted_runner_only_reads_the_pool(body_run, runner):
    code, out, calls, github_env, _ = body_run(_module(REPO).LAB_RUN_7_NEW, runner, POOLS="172.25.16.0/20 ")
    assert code == 0, (out, calls)
    assert _privileged_calls(calls) == [], calls
    assert all(c.startswith("docker info") for c in calls), calls
    assert github_env == "KNIGHT_WITNESS_RANGE=172.25.16.0/20\n"


@pytest.mark.parametrize("runner", NOT_HOSTED)
def test_the_new_address_step_off_a_hosted_runner_with_no_pool_fails(body_run, runner):
    code, out, calls, github_env, _ = body_run(_module(REPO).LAB_RUN_7_NEW, runner, POOLS="")
    assert code == 1, (out, calls)
    assert "no docker address pool is configured" in out
    assert _privileged_calls(calls) == [], calls
    assert github_env == ""


@pytest.mark.parametrize("runner", NOT_HOSTED)
@pytest.mark.parametrize("pools", ["172.25.16.0/20 172.26.0.0/20 ", "172.25.16.0/20 10.9.0.0/16 172.26.0.0/20 "],
                         ids=["two", "three"])
def test_the_new_address_step_off_a_hosted_runner_needs_exactly_one_pool(body_run, runner, pools):
    # Failed before: with the spaces taken out, two pools became one garbled range and the step
    # passed (case A10). Off a hosted runner the step now counts the pools and refuses unless there is exactly one.
    code, out, calls, github_env, _ = body_run(_module(REPO).LAB_RUN_7_NEW, runner, POOLS=pools)
    assert code == 1, (out, calls)
    assert f"this runner has {len(pools.split())} docker address pools, not exactly one" in out
    assert _privileged_calls(calls) == [], calls
    assert github_env == ""


def test_the_new_gvisor_step_installs_runsc_without_a_restart(body_run):
    code, out, calls, _, _ = body_run(_module(REPO).LAB_RUN_6_NEW, "github-hosted")
    assert code == 0, (out, calls)
    assert any(c.startswith("curl ") for c in calls), calls
    assert "sudo tar -xjf gvisor.tar.bz2 -C /usr/bin runsc gvisor-bin" in calls
    assert any(c.startswith("sudo /usr/bin/runsc install ") for c in calls), calls
    assert not any("systemctl" in c for c in calls), calls
    assert calls[-1] == "rm -f gvisor.tar.bz2", calls


GVISOR_OFF_HOSTED = {
    # case: (runsc on PATH, docker runtimes, exit code, the line the step says)
    "runsc there and registered": (True, RUNSC_RUNTIMES, 0, None),
    "runsc not installed": (False, RUNSC_RUNTIMES, 1, "runsc is not installed"),
    "runsc not registered": (True, NO_RUNSC_RUNTIMES, 1, "runsc is not a registered docker runtime on this runner"),
}


@pytest.mark.parametrize("runner", NOT_HOSTED)
@pytest.mark.parametrize("case", sorted(GVISOR_OFF_HOSTED))
def test_the_new_gvisor_step_off_a_hosted_runner_only_checks(body_run, runner, case):
    runsc, runtimes, want, said = GVISOR_OFF_HOSTED[case]
    code, out, calls, _, _ = body_run(_module(REPO).LAB_RUN_6_NEW, runner, runsc=runsc, RUNTIMES=runtimes)
    assert code == want, (out, calls)
    assert _privileged_calls(calls) == [], calls
    assert not any(c.startswith("runsc") for c in calls), calls
    if said is not None:
        assert said in out, out


# --- The widen of the three pull request path for the disk step: a lab job may hold the shape with
# that step, LAB_STEPS, or the shape before it, LAB_STEPS_BEFORE_DISK, each whole, and every lab job holds the same one.
# The helpers put a job on either shape whatever ci.yml holds, so these tests stand when ci.yml takes the step. ---

DISK_STEP = "Free the hosted runner's unused toolchains, and print the disk before and after"
DISK_FOLDERS = ("/usr/local/lib/android", "/usr/share/dotnet", "/usr/local/.ghcup", "/usr/share/swift", "/opt/hostedtoolcache/CodeQL")
DISK_RUN = (
    "set -euo pipefail\n"
    "df -h /\n"
    'if [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]; then\n'
    f"  sudo rm -rf {' '.join(DISK_FOLDERS)}\n"
    "  df -h /\n"
    "fi\n"
)
PIP_STEP = {"run": "pip install --require-hashes -r requirements-dev.txt"}
# SHA-256 of each pinned shape as canonical JSON (sorted keys, ASCII, no spaces). BEFORE_DISK_SHA256 is LAB_STEPS as it
# was before the rule was widened, so the widening changed no step of it.
BEFORE_DISK_SHA256 = "1ff01d4646675237b3e828b900ab617b51f593580fb9b1ad251a348599443700"
DISK_SHA256 = "686bb1d927154a2c3052920242454b60fb263f50053d2d152ed9b1a1206f8965"


def _named(steps, prefix):
    return next(s for s in steps if str(s.get("name") or "").startswith(prefix))


def _before(job):
    """Put one lab job (or a pinned shape held as {"steps": [...]}) on the shape before the disk step."""
    job["steps"] = [s for s in job["steps"] if s.get("name") != DISK_STEP]


def _disk(job):
    """Put one lab job (or a pinned shape) on the shape with the disk step, right after the pip install."""
    _before(job)
    job["steps"].insert(job["steps"].index(PIP_STEP) + 1, {"name": DISK_STEP, "run": DISK_RUN})


def _both_disk(doc):
    _both(doc, _disk)


def _from_before(fn):
    """Put every lab job on the shape before the disk step, then make the test's own edit."""
    def edit(doc):
        _both(doc, _before)
        fn(doc)
    return edit


def _shape_sha256(steps):
    return hashlib.sha256(json.dumps(steps, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def test_the_two_pinned_shapes_are_the_frozen_ones():
    # LAB_STEPS_BEFORE_DISK is main's LAB_STEPS before the widen, whole; LAB_STEPS is that with the disk step and nothing
    # else.
    mod = _module(REPO)
    assert _shape_sha256(mod.LAB_STEPS_BEFORE_DISK) == BEFORE_DISK_SHA256
    assert _shape_sha256(mod.LAB_STEPS) == DISK_SHA256
    widened = {"steps": copy.deepcopy(mod.LAB_STEPS_BEFORE_DISK)}
    _disk(widened)
    assert widened["steps"] == mod.LAB_STEPS and len(mod.LAB_STEPS) == len(mod.LAB_STEPS_BEFORE_DISK) + 1
    assert [shape for shape, _ in mod.LAB_SHAPES] == ["LAB_STEPS", "LAB_STEPS_BEFORE_DISK"]
    assert mod.LAB_SHAPES[0][1] is mod.LAB_STEPS and mod.LAB_SHAPES[1][1] is mod.LAB_STEPS_BEFORE_DISK


@pytest.mark.parametrize("put", [_before, _disk], ids=["before", "disk"])
def test_either_shape_in_every_lab_job_passes(lab_list, put):
    assert lab_list.edit(lambda d: _both(d, put)) == []


@pytest.mark.parametrize("disk_job", ["lab", "lab-2"])
def test_lab_jobs_on_different_shapes_are_refused(lab_list, disk_job):
    # Each job alone equals a pinned shape, but one job on the new shape and the rest on the old is refused, naming each
    # job and the shape it holds.
    other = "lab-2" if disk_job == "lab" else "lab"
    errors = lab_list.edit(_from_before(lambda d: _disk(d["jobs"][disk_job])))
    assert len(errors) == 1, errors
    assert "hold different pinned shapes" in errors[0], errors
    assert f"{disk_job} holds LAB_STEPS," in errors[0] or f"{disk_job} holds LAB_STEPS)" in errors[0], errors
    assert f"{other} holds LAB_STEPS_BEFORE_DISK" in errors[0], errors


def _off_run(change):
    def edit(job):
        _disk(job)
        step = _named(job["steps"], DISK_STEP)
        step["run"] = change(DISK_RUN)
        assert step["run"] != DISK_RUN
    return edit


def _off_moved(job):
    _disk(job)
    step = _named(job["steps"], DISK_STEP)
    job["steps"].remove(step)
    job["steps"].insert(job["steps"].index(_named(job["steps"], "Write the CI runner marker")) + 1, step)


def _off_key(key, value):
    def edit(job):
        _disk(job)
        _named(job["steps"], DISK_STEP)[key] = value
    return edit


# The new step in any form but its one form, each refused in a job that otherwise holds the new shape.
OFF_FORMS = {
    "moved after the runner marker": _off_moved,
    "one character off": _off_run(lambda r: r.replace("android", "androit")),
    "deletes on any runner": _off_run(lambda r: r.replace('if [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]; then', "if true; then")),
    "deletes before the runner test": _off_run(lambda r: r.replace("df -h /\nif", "sudo rm -rf /usr/share/dotnet\nif", 1)),
    "deletes the Python it tests with": _off_run(lambda r: r.replace("/CodeQL", "/CodeQL /opt/hostedtoolcache/Python")),
    "failures let through": _off_run(lambda r: r.replace("set -euo pipefail\n", "")),
    "continue-on-error": _off_key("continue-on-error", True),
    "switched off": _off_key("if", "false"),
    "an env of its own": _off_key("env", {"RUNNER_ENVIRONMENT": "github-hosted"}),
}


@pytest.mark.parametrize("job", ["lab", "lab-2"])
@pytest.mark.parametrize("form", sorted(OFF_FORMS))
def test_the_disk_step_in_any_other_form_or_place_is_refused(lab_list, form, job):
    def edit(doc):
        _both_disk(doc)
        OFF_FORMS[form](doc["jobs"][job])

    errors = lab_list.edit(edit)
    assert len(errors) == 1, errors
    assert errors[0].startswith(f"{CI}: the {job} job's step 6 differs from the pinned lab step 6 of LAB_STEPS ("), errors


# Before the widen for the disk step two shapes were accepted that differed by four edits of the joust. The
# shape without them is gone, so a job that drops any one of the four, in every lab job alike, holds neither shape.
def _drop_joust(part, job):
    steps = job["steps"]
    if part == "env":
        del _live_step(steps)["env"]["KNIGHT_JOUST_TESTS"]
    elif part == "step":
        steps.remove(_named(steps, "Copy Falco's alert file out when the job failed"))
    elif part == "upload":
        up = next(s for s in steps if "upload-artifact" in str(s.get("uses", "")))
        path = up["with"]["path"]
        up["with"]["path"] = "".join(line for line in path.splitlines(keepends=True) if "falco" not in line)
        assert up["with"]["path"] != path
    else:
        down = _named(steps, "Take the lab down")
        assert " --profile joust" in down["run"]
        down["run"] = down["run"].replace(" --profile joust", "")


@pytest.mark.parametrize("put", [_before, _disk], ids=["before", "disk"])
@pytest.mark.parametrize("parts", [("env",), ("step",), ("upload",), ("take_down",), ("env", "step", "upload", "take_down")], ids="+".join)
def test_a_lab_shape_without_the_joust_is_refused(lab_list, parts, put):
    def edit(doc):
        def drop(job):
            put(job)
            for part in parts:
                _drop_joust(part, job)
        _both(doc, drop)

    errors = lab_list.edit(edit)
    for name in ("lab", "lab-2"):
        assert any(e.startswith(f"{CI}: the {name} job") and ("pinned lab step" in e or "steps, not" in e) for e in errors), errors


def test_a_job_on_neither_shape_names_both_in_its_error(lab_list):
    # The step count error and the first differing step error each name both shapes, so a reader finds both.
    def extra(doc):
        doc["jobs"]["lab-2"]["steps"] += [{"run": "true"}, {"run": "true"}]
        _named(doc["jobs"]["lab"]["steps"], "Stop the capture witness")["run"] = "echo stopped"

    errors = lab_list.edit(_from_before(extra))
    count = [e for e in errors if "the lab-2 job has" in e]
    differ = [e for e in errors if "the lab job's step" in e]
    assert len(count) == 1 and len(differ) == 1, errors
    assert "of LAB_STEPS_BEFORE_DISK" in differ[0] and "LAB_STEPS and LAB_STEPS_BEFORE_DISK" in differ[0], errors
    # Each count is the length of the shape it names, less the lab-only steps for a lab-<n> job.
    assert "the lab-2 job has 17 steps, not 16 (LAB_STEPS) or 15 (LAB_STEPS_BEFORE_DISK);" in count[0], errors


def test_a_lab_job_on_neither_length_gives_each_shape_s_whole_count(lab_list):
    # lab keeps the lab-only steps, so each count is its shape's whole length, paired with its name.
    def extra(doc):
        doc["jobs"]["lab"]["steps"] += [{"run": "true"}, {"run": "true"}]

    errors = lab_list.edit(_from_before(extra))
    count = [e for e in errors if "the lab job has" in e]
    assert len(count) == 1, errors
    assert "the lab job has 19 steps, not 18 (LAB_STEPS) or 17 (LAB_STEPS_BEFORE_DISK);" in count[0], errors


@pytest.mark.parametrize("put", [_before, _disk], ids=["before", "disk"])
def test_a_lab_n_that_keeps_the_lab_only_steps_is_refused(lab_list, put):
    # lab-2 made a whole copy of lab, its own live step and artifact name kept, holds the lab-only steps, which a lab-<n>
    # omits: it equals neither shape less those steps, whichever shape every job is on.
    def copy_lab(doc):
        _both(doc, put)
        live2 = _live_step(doc["jobs"]["lab-2"]["steps"])
        up2 = next(s for s in doc["jobs"]["lab-2"]["steps"] if "upload-artifact" in str(s.get("uses", "")))
        steps = copy.deepcopy(doc["jobs"]["lab"]["steps"])
        steps[_live_index(steps)] = live2
        next(s for s in steps if "upload-artifact" in str(s.get("uses", "")))["with"] = up2["with"]
        doc["jobs"]["lab-2"]["steps"] = steps

    errors = lab_list.edit(copy_lab)
    assert len(errors) == 1 and errors[0].startswith(f"{CI}: the lab-2 job has"), errors


@pytest.mark.parametrize(("put", "local", "pinned", "constant"), [
    (_before, 15, 17, "LAB_STEPS_BEFORE_DISK"),
    (_disk, 16, 18, "LAB_STEPS"),
], ids=["before", "disk"])
def test_a_lab_n_step_mismatch_names_the_step_s_place_in_the_pinned_shape(lab_list, put, local, pinned, constant):
    # lab-2 omits the lab-only steps, so its take-down is its step 15 (16 with the disk step) but the pinned shape's step
    # 17 (18). The message gives the step's place in the constant it names, which is the take-down.
    def edit(doc):
        _both(doc, put)
        _named(doc["jobs"]["lab-2"]["steps"], "Take the lab down")["run"] += " --volumes"

    errors = lab_list.edit(edit)
    assert len(errors) == 1, errors
    assert f"the lab-2 job's step {local} differs from the pinned lab step {pinned} of {constant} (" in errors[0], errors
    assert getattr(_module(REPO), constant)[pinned - 1]["name"] == "Take the lab down"


def test_a_lab_job_that_cannot_be_read_names_both_shapes(lab_list):
    # While two shapes are accepted, the error for a lab job the checks cannot read names both.
    errors = lab_list(lambda run: run + " \\")
    unread = [e for e in errors if "could not be read" in e]
    assert len(unread) == 1, errors
    assert unread[0].endswith("; a lab job must parse to one of the pinned shapes, LAB_STEPS or LAB_STEPS_BEFORE_DISK in scripts/check_repo.py"), errors


# --- The disk step's own body, run under bash with the stand-ins, so nothing real is deleted ---


def test_the_disk_step_is_valid_bash_and_the_pinned_one():
    mod = _module(REPO)
    assert mod.LAB_DISK_STEP == DISK_STEP and mod.LAB_RUN_DISK == DISK_RUN
    done = subprocess.run([shutil.which("bash") or "/bin/bash", "-n"], input=DISK_RUN, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


def test_the_disk_step_on_a_hosted_runner_deletes_the_five_folders_alone_and_prints_the_disk_twice(body_run):
    code, _, calls, github_env, _ = body_run(_module(REPO).LAB_RUN_DISK, "github-hosted")
    assert code == 0, calls
    assert calls == ["df -h /", "sudo rm -rf " + " ".join(DISK_FOLDERS), "df -h /"], calls
    assert github_env == ""


@pytest.mark.parametrize("runner", NOT_HOSTED)
def test_the_disk_step_off_a_hosted_runner_only_prints_the_disk(body_run, runner):
    code, _, calls, _, _ = body_run(_module(REPO).LAB_RUN_DISK, runner)
    assert code == 0, calls
    assert calls == ["df -h /"] and _privileged_calls(calls) == [], calls


def test_the_disk_step_leaves_what_the_job_uses():
    # setup-python's Python and the pip packages, the tool cache's other folders a setup action may fill, Docker's images,
    # the programs on the path and the checkout: no folder deleted holds one of them or sits inside one.
    # The folders are read from the step's own text, so a folder added to it is held to this too.
    [removal] = [line.split("sudo rm -rf ", 1)[1] for line in _module(REPO).LAB_RUN_DISK.splitlines() if "sudo rm -rf " in line]
    assert len(removal.split()) == 5
    for folder in removal.split():
        assert folder.count("/") >= 3 and folder == str(Path(folder)) and ".." not in folder and "*" not in folder, folder
        for kept in ("/opt/hostedtoolcache/Python", "/opt/hostedtoolcache/opa", "/var/lib/docker", "/usr/bin", "/usr/local/bin", "/home/runner"):
            assert not Path(kept).is_relative_to(folder) and not Path(folder).is_relative_to(kept), (folder, kept)


# --- The docker-restart rule and the two shapes together: each rule holds under the other's world, and the restart rule
# runs before the shape rule. ---

RESTART_ACROSS = "every lab job uses the same docker-restart form"
RESTART_WITHIN = "both keep the old docker restart or both take the new one"
SHAPES_ACROSS = "hold different pinned shapes"


@pytest.mark.parametrize("put", [_before, _disk], ids=["before", "disk"])
def test_either_shape_on_the_new_restart_pair_passes(lab_list, put):
    mod = _module(REPO)

    def edit(doc):
        _both(doc, put)
        _both(doc, lambda j: _set_restart_pair(mod, j, "new", "new"))

    assert lab_list.edit(edit) == []


def test_mixed_shapes_on_the_new_restart_pair_are_refused_by_the_shape_rule_alone(lab_list):
    mod = _module(REPO)

    def edit(doc):
        _both(doc, lambda j: _set_restart_pair(mod, j, "new", "new"))
        _disk(doc["jobs"]["lab"])

    errors = lab_list.edit(_from_before(edit))
    assert len(errors) == 1 and SHAPES_ACROSS in errors[0], errors


def test_mixed_restart_pairs_on_the_disk_shape_are_refused_by_the_restart_rule_alone(lab_list):
    mod = _module(REPO)

    def edit(doc):
        _both_disk(doc)
        _set_restart_pair(mod, doc["jobs"]["lab"], "old", "old")
        _set_restart_pair(mod, doc["jobs"]["lab-2"], "new", "new")

    errors = lab_list.edit(edit)
    assert len(errors) == 1 and RESTART_ACROSS in errors[0], errors


def test_mixed_shapes_and_mixed_restart_pairs_give_both_errors_restart_first(lab_list):
    # Each job alone passes the per-job compare, so the guarded restart rule runs and the shape rule runs after it:
    # exactly the two errors, in that order. With the shape rule first, its error trips the restart rule's guard and the
    # restart error is lost.
    mod = _module(REPO)

    def edit(doc):
        _disk(doc["jobs"]["lab"])
        _set_restart_pair(mod, doc["jobs"]["lab"], "old", "old")
        _set_restart_pair(mod, doc["jobs"]["lab-2"], "new", "new")

    errors = lab_list.edit(_from_before(edit))
    assert len(errors) == 2, errors
    assert RESTART_ACROSS in errors[0] and SHAPES_ACROSS in errors[1], errors


@pytest.mark.parametrize("put", [_before, _disk], ids=["before", "disk"])
def test_one_job_mixed_inside_itself_is_refused_by_the_restart_rule(lab_list, put):
    # Every job on one shape; in lab the gVisor step is new and the address step old: the within-job error.
    mod = _module(REPO)

    def edit(doc):
        _both(doc, put)
        _set_restart_pair(mod, doc["jobs"]["lab"], "new", "old")

    errors = lab_list.edit(edit)
    assert any("the lab job" in e and RESTART_WITHIN in e for e in errors), errors
    assert not any(SHAPES_ACROSS in e for e in errors), errors


# --- The hang dump, the capture buffer and the container listing: the live step takes
# exactly the hang dump form with its unbuffered env, the capture start step exactly the 32 MiB body, and every lab job
# holds the listing step byte for byte right before the lab goes down; the forms the lab jobs held before, and
# anything else, are refused.
START_STEP = "Start the capture witness on the runner's own network namespace, outside every container"
DUMP_OPEN = "timeout --signal=ABRT --kill-after=60 2520 python -X faulthandler -u -m pytest -q -rs -v "
DUMP_CLOSE = " -o faulthandler_timeout=900"


def _start_step(job):
    return next(s for s in job["steps"] if s.get("name") == START_STEP)


def _job_modules(job):
    """The job's live modules and its durations figure, read from its own live step."""
    run = str(_live_step(job["steps"])["run"])
    return [w for w in shlex.split(run) if w.endswith(".py")], int(re.search(r"--durations=(\d+)", run).group(1))


def _with_dump(job, run_change=lambda r: r, env=("PYTHONUNBUFFERED", "1")):
    step = _live_step(job["steps"])
    step["run"] = run_change(_live_run(*_job_modules(job)))
    step["env"] = {k: v for k, v in step["env"].items() if k != "PYTHONUNBUFFERED"}
    if env is not None:
        step["env"] = {**step["env"], env[0]: env[1]}


def _refused(errors):
    return any("exact form" in e or "PYTHONUNBUFFERED" in e or "differs from the pinned lab step" in e for e in errors)


def test_the_live_step_in_the_hang_dump_form_passes_in_every_lab_job(lab_list):
    assert lab_list.edit(lambda d: _both(d, _with_dump)) == []


@pytest.mark.parametrize("change", [
    lambda r: r.replace(" 2520 ", " 2580 ", 1),
    lambda r: r.replace(" 2520 ", " 2519 ", 1),
    lambda r: r.replace("--signal=ABRT", "--signal=TERM", 1),
    lambda r: r.replace("--kill-after=60", "--kill-after=600", 1),
    lambda r: r.replace(" -q -rs -v ", " -q -rs ", 1),
    lambda r: r.replace(" -u -m ", " -m ", 1),
    lambda r: r.replace(" -X faulthandler ", " ", 1),
    lambda r: r.replace(DUMP_CLOSE, " -o faulthandler_timeout=901", 1),
    lambda r: r.replace(DUMP_CLOSE, "", 1),
    lambda r: r.replace(DUMP_CLOSE, DUMP_CLOSE + DUMP_CLOSE, 1),
    lambda r: r + " -o log_cli=true",
    lambda r: r.replace(DUMP_CLOSE, "", 1).replace(" -q -rs -v ", " -q -rs -v" + DUMP_CLOSE + " ", 1),
    lambda r: r.replace(" -q -rs -v ", " -q -rs -v -k not_this ", 1),
    lambda r: r.replace("timeout --signal=ABRT --kill-after=60 2520 ", "", 1),
], ids=["a_later_abort", "an_earlier_abort", "another_signal", "another_kill_after", "no_v", "no_u", "no_faulthandler",
        "another_dump_value", "no_dump", "a_second_dump", "another_option", "the_dump_before_the_modules", "dash_k",
        "no_timeout"])
def test_a_live_step_off_its_one_form_is_refused(lab_list, change):
    errors = lab_list.edit(lambda d: _with_dump(d["jobs"]["lab"], change))
    assert _refused(errors), errors


# The step may end with one option more, the retention option, while ci.yml still holds the form without it: a pull
# request's workflows are checked with main's check_repo, so main takes both forms before ci.yml moves to this one.
KEEP_ALL = " -o tmp_path_retention_policy=all"


@pytest.mark.parametrize("where", ["every lab job", "lab alone"])
def test_the_live_step_that_keeps_every_tmp_path_passes_too(lab_list, where):
    def edit(d):
        if where == "every lab job":
            _both(d, lambda job: _with_dump(job, lambda r: r + KEEP_ALL))
        else:
            _with_dump(d["jobs"]["lab"], lambda r: r + KEEP_ALL)

    assert lab_list.edit(edit) == []


@pytest.mark.parametrize("change", [
    lambda r: r + " -o tmp_path_retention_policy=failed",
    lambda r: r + " -o tmp_path_retention_policy=none",
    lambda r: r + " -o tmp_path_retention_count=0",
    lambda r: r + KEEP_ALL + KEEP_ALL,
    lambda r: r + KEEP_ALL + " -k not_this",
    lambda r: r.replace(DUMP_CLOSE, KEEP_ALL + DUMP_CLOSE, 1),
    lambda r: r.replace(DUMP_CLOSE, KEEP_ALL, 1),
    lambda r: r.replace(" -q -rs -v ", " -q -rs -v" + KEEP_ALL + " ", 1),
], ids=["failed", "none", "another_retention_option", "twice", "an_option_after_it", "before_the_dump", "without_the_dump",
        "before_the_modules"])
def test_the_retention_option_in_any_other_shape_or_place_is_refused(lab_list, change):
    errors = lab_list.edit(lambda d: _with_dump(d["jobs"]["lab"], change))
    assert _refused(errors), errors


@pytest.mark.parametrize("env", [None, ("PYTHONUNBUFFERED", "true"), ("PYTHONUNBUFFERED", "0"), ("PYTHONUNBUFFERED", "")],
                         ids=["no_env", "true", "zero", "empty"])
def test_the_hang_dump_form_without_its_unbuffered_env_is_refused(lab_list, env):
    errors = lab_list.edit(lambda d: _with_dump(d["jobs"]["lab"], env=env))
    assert _refused(errors), errors


# The step may take -rfEsp in place of -rs, which names each passed test in the summary with none of its output,
# while ci.yml still holds -rs: main takes both forms before ci.yml moves to this one.
NAMES_PASSED = " -q -rfEsp -v "


@pytest.mark.parametrize("where", ["every lab job", "lab alone"])
def test_the_live_step_that_names_each_passed_test_passes_too(lab_list, where):
    def edit(d):
        if where == "every lab job":
            _both(d, lambda job: _with_dump(job, lambda r: r.replace(" -q -rs -v ", NAMES_PASSED, 1)))
        else:
            _with_dump(d["jobs"]["lab"], lambda r: r.replace(" -q -rs -v ", NAMES_PASSED, 1))

    assert lab_list.edit(edit) == []


# -rA and -rP print the captured output of every passing test into a log anyone can read, so neither passes.
@pytest.mark.parametrize("report", ["-rA", "-rP", "-rfEsP", "-rfEspP", "-rp", "-ra", "-rN", "-rs -rfEsp", "-rfEsp -rs", "-r fEsp"])
def test_a_live_step_with_any_other_report_option_is_refused(lab_list, report):
    errors = lab_list.edit(lambda d: _with_dump(d["jobs"]["lab"], lambda r: r.replace(" -q -rs -v ", f" -q {report} -v ", 1)))
    assert _refused(errors), errors


# The forms every lab job held before the hang dump path: each of the three pieces alone, in one job
# and in every job, is refused. Each is built from its own text here, not from a check_repo constant, since the
# narrowing removes the old ones.
OLD_RUN_OPEN = "python -m pytest -q -rs "


def _old_live_step(job, env=False):
    """The job's live step back on the plain form; with `env`, still unbuffered, else with that env key gone too."""
    step = _live_step(job["steps"])
    modules, durations = _job_modules(job)
    step["run"] = OLD_RUN_OPEN + " ".join(modules) + f" --durations={durations}"
    if not env:
        step["env"] = {k: v for k, v in step["env"].items() if k != "PYTHONUNBUFFERED"}


def _old_start(job):
    """The capture start back on libpcap's default buffer: the 32 MiB body less its -B."""
    mod = _module(REPO)
    body = mod.LAB_RUN_8_NEW.replace(" -U -B 32768 -s 128 ", " -U -s 128 ", 1)
    assert body != mod.LAB_RUN_8_NEW and "-B" not in body.split("tcpdump -i any", 1)[1].split("\n", 1)[0]
    _start_step(job)["run"] = body


def _no_listing(job):
    mod = _module(REPO)
    assert mod.LAB_LISTING_STEP in job["steps"]
    job["steps"] = [s for s in job["steps"] if s != mod.LAB_LISTING_STEP]


def _old_job(job):
    _old_live_step(job)
    _old_start(job)
    _no_listing(job)


OLD_PIECES = {
    "the_plain_live_run": _old_live_step,
    "the_plain_live_run_unbuffered": lambda j: _old_live_step(j, env=True),
    "the_start_without_its_buffer": _old_start,
    "no_listing_step": _no_listing,
    "all_three_old": _old_job,
}


@pytest.mark.parametrize("where", ["lab", "lab-2", "every_lab_job"])
@pytest.mark.parametrize("piece", list(OLD_PIECES))
def test_the_old_form_of_each_piece_is_refused(lab_list, piece, where):
    def edit(d):
        if where == "every_lab_job":
            _both(d, OLD_PIECES[piece])
        else:
            OLD_PIECES[piece](d["jobs"][where])

    errors = lab_list.edit(edit)
    jobs = list(_lab_jobs(yaml.safe_load((lab_list.root / CI).read_text()))) if where == "every_lab_job" else [where]
    for job in jobs:
        assert any(f"the {job} job" in e and ("exact form" in e or "differs from the pinned lab step" in e
                                               or "steps, not" in e) for e in errors), (job, errors)


def test_the_capture_start_with_the_32_mib_buffer_passes_in_every_lab_job(lab_list):
    mod = _module(REPO)
    assert mod.LAB_RUN_8_NEW.count(" -U -B 32768 -s 128 --nano ") == 1
    assert lab_list.edit(lambda d: _both(d, lambda j: _start_step(j).__setitem__("run", mod.LAB_RUN_8_NEW))) == []


@pytest.mark.parametrize("change", [
    (" -B 32768 ", " -B 65536 "),
    (" -B 32768 ", " -B 16384 "),
    (" -U -B 32768 -s 128 ", " -U -s 128 -B 32768 "),
    (" -B 32768 ", " --buffer-size=32768 "),
    (" -B 32768 ", " -B 32768 -c 100 "),
    (" -B 32768 ", " -B 32768 -B 32768 "),
], ids=["a_larger_buffer", "a_smaller_buffer", "another_place", "another_spelling", "another_option", "twice"])
def test_a_capture_start_with_any_other_buffer_is_refused(lab_list, change):
    mod = _module(REPO)
    body = mod.LAB_RUN_8_NEW.replace(*change)
    assert body != mod.LAB_RUN_8_NEW, change
    errors = lab_list.edit(lambda d: _both(d, lambda j: _start_step(j).__setitem__("run", body)))
    assert any("differs from the pinned lab step" in e for e in errors), errors


def _listing(job, step=None, before="Take the lab down", times=1):
    mod = _module(REPO)
    job["steps"] = [s for s in job["steps"] if s != mod.LAB_LISTING_STEP]
    steps = job["steps"]
    at = next(i for i, s in enumerate(steps) if s.get("name") == before)
    for _ in range(times):
        steps.insert(at, dict(step or mod.LAB_LISTING_STEP))


def test_the_listing_step_before_the_lab_goes_down_passes_in_every_lab_job(lab_list):
    assert lab_list.edit(lambda d: _both(d, _listing)) == []


def _listing_off(**change):
    mod = _module(REPO)
    return {k: v for k, v in {**mod.LAB_LISTING_STEP, **change}.items() if v is not None}


@pytest.mark.parametrize("edit", [
    lambda j: _listing(j, _listing_off(run=_listing_off()["run"].replace(" || true", ""))),
    lambda j: _listing(j, _listing_off(run=_listing_off()["run"].replace("}}'\n", "}}' || true\n", 1))),
    lambda j: _listing(j, _listing_off(run=_listing_off()["run"].replace("--since 50m", "--since 5m"))),
    lambda j: _listing(j, _listing_off(run=_listing_off()["run"].replace(' {{.Label "knight.deadline"}}', ""))),
    lambda j: _listing(j, _listing_off(run=_listing_off()["run"] + "docker system prune -f\n")),
    lambda j: _listing(j, _listing_off(**{"if": None})),
    lambda j: _listing(j, _listing_off(**{"continue-on-error": True})),
    lambda j: _listing(j, _listing_off(name="List the containers")),
    lambda j: _listing(j, times=2),
    lambda j: _listing(j, before="Stop the capture witness, and fail if it dropped a packet"),
], ids=["no_or_true", "or_true_on_ps", "a_shorter_window", "a_label_dropped", "a_command_added", "no_if_always",
        "continue_on_error", "another_name", "twice", "another_place"])
def test_a_listing_step_off_its_one_form_or_place_is_refused(lab_list, edit):
    errors = lab_list.edit(lambda d: edit(d["jobs"]["lab-2"]))
    assert any("lab-2" in e and ("differs from the pinned lab step" in e or "steps, not" in e) for e in errors), errors
