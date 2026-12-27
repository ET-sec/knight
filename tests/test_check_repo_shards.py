"""scripts/check_repo.py `check_shards`: the unit tests run in the shard jobs the `policy` job needs, and every test
module is in exactly one shard.

The shards name their test modules one by one, so a new test module that no shard names would never run in CI and
its tests would pass review unrun. A module named by two shards runs twice and skews the balance. The `policy` job's
own gate over the shards is checked by scripts/facts.py `gate_errors`, which this check also runs.
"""

import copy
import importlib.util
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
SHARDS = ("unit-1", "unit-2", "unit-3", "unit-4", "unit-5")
# The one way a shard runs pytest: work stealing evens out the workers, and the 30 slowest tests' times are printed for
# balancing the shards. No other option is accepted, so a shard cannot add -k, -m, --deselect and the like.
RUN = "python -m pytest -q -n auto --dist worksteal --durations=30"
# The shapes the shards may take: how many there are, and the timeout-minutes each of them has. Three of 30 is what
# ci.yml held until the unit suite outgrew it; four of 45 gave every shard about 15 minutes of room on the slowest
# module times seen, until runners 1.15 to 1.67 times as slow cut two of them; five of 60 gives
# every shard about 24 minutes of room on those runners. All three are accepted while ci.yml moves from one to the next
# (docs/maintenance.md, the workflow guard).
SHAPES = {3: 30, 4: 45, 5: 60}


def _module(root):
    spec = importlib.util.spec_from_file_location("check_repo_shards_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOT = root
    return mod


def check_repo_facts():
    """scripts/facts.py as check_repo imports it."""
    return _module(REPO).facts


def _tests():
    """The modules pytest collects under tests/ by its default patterns, test_*.py and *_test.py."""
    return [n for n in tracked.files(REPO) if n.startswith("tests/") and n.endswith(".py")
            and (n.rsplit("/", 1)[-1].startswith("test_") or n.endswith("_test.py"))]


def _shard_step(job):
    return next(s for s in job["steps"] if "-m pytest" in str(s.get("run", "")))


@pytest.fixture
def shards(tmp_path):
    """A tree with the real ci.yml and an empty file for each test module; `run(edit)` lets `edit` change the loaded
    ci.yml, then checks. check_shards reads the modules' names and never their text, and with the text (22 MB) each
    test's own `git add` hashed them all, which a slow disk can hold past gitrepo's limit."""
    mod = _module(tmp_path)
    for name in [CI, "src/knight/opa.py", "scripts/requirements.txt"]:  # the shard setup reads the last two
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)
    for name in _tests():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).touch()
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")

    def run(edit=None):
        if edit:
            path = tmp_path / CI
            doc = yaml.safe_load(path.read_text())
            edit(doc)
            path.write_text(yaml.safe_dump(doc, sort_keys=False))
        errors: list[str] = []
        mod.check_shards(errors)
        return errors

    run.root = tmp_path
    return run


def _files(doc, shard):
    return _shard_step(doc["jobs"][shard])["run"].split()[len(RUN.split()):]


def _set_files(doc, shard, files):
    _shard_step(doc["jobs"][shard])["run"] = " ".join([RUN, *files])


def test_the_real_shards_pass():
    errors: list[str] = []
    _module(REPO).check_shards(errors)
    assert errors == []


def test_the_tree_holds_every_test_module_by_name_and_none_of_its_text(shards):
    assert set(tracked.files(shards.root)) == {CI, "src/knight/opa.py", "scripts/requirements.txt", *_tests()}
    assert [n for n in _tests() if (shards.root / n).stat().st_size] == []
    assert shards() == []


def test_each_shard_runs_pytest_with_work_stealing_and_the_slowest_tests_timed():
    doc = yaml.safe_load((REPO / CI).read_text())
    assert _module(REPO).SHARD_RUN == tuple(RUN.split())
    for shard in SHARDS:
        assert _shard_step(doc["jobs"][shard])["run"].split()[:len(RUN.split())] == RUN.split(), shard


def test_the_shards_are_the_policy_jobs_needs_and_split_every_module():
    doc = yaml.safe_load((REPO / CI).read_text())
    assert doc["jobs"]["policy"]["needs"] == list(SHARDS)
    listed = [f for shard in SHARDS for f in _files(doc, shard)]
    assert sorted(listed) == sorted(_tests())


def test_a_module_in_no_shard_is_reported(shards):
    def drop(doc):
        files = _files(doc, "unit-2")
        _set_files(doc, "unit-2", files[1:])
        drop.gone = files[0]

    errors = shards(drop)
    assert errors == [f"{drop.gone}: no unit test shard in {CI} runs it; add it to the list of one shard the policy job needs"]


def test_a_new_module_no_shard_names_is_reported(shards):
    (shards.root / "tests/test_brand_new.py").write_text("def test_x():\n    pass\n")
    gitrepo.stage(shards.root, "tests/test_brand_new.py")
    assert shards() == [f"tests/test_brand_new.py: no unit test shard in {CI} runs it; add it to the list of one shard the policy job needs"]
    assert shards(lambda doc: _set_files(doc, "unit-3", [*_files(doc, "unit-3"), "tests/test_brand_new.py"])) == []


def test_a_module_in_two_shards_is_reported(shards):
    def twice(doc):
        twice.name = _files(doc, "unit-1")[0]
        _set_files(doc, "unit-3", [*_files(doc, "unit-3"), twice.name])

    errors = shards(twice)
    assert errors == [f"{twice.name}: runs in 2 unit test shards in {CI} (unit-1, unit-3); list it in one"]


def test_a_listed_module_that_is_gone_is_reported(shards):
    errors = shards(lambda doc: _set_files(doc, "unit-1", [*_files(doc, "unit-1"), "tests/test_gone.py"]))
    assert errors == [f"{CI}: shard unit-1 names tests/test_gone.py, which is not a tracked test module"]


@pytest.mark.parametrize("prefix", [
    RUN + " -k not_slow",
    RUN + " --deselect tests/test_x.py::test_y",
    RUN + " -m not_slow",
    RUN + " --maxfail=1",
    "python -m pytest -q",
    "python -m pytest -q -n auto",
    "python -m pytest -q -n auto --dist worksteal",
    "python -m pytest -q -n auto --durations=30",
    "python -m pytest -q -n auto --durations=30 --dist worksteal",
    "python -m pytest -q -n auto --dist load --durations=30",
    "python -m pytest -q -n auto --dist=worksteal --durations=30",
    RUN + " tests",
])
def test_a_shard_that_runs_pytest_any_other_way_is_reported(shards, prefix):
    # A filter, a folder or a missing worker count would change what the shard runs while the file list still matched.
    def other(doc):
        step = _shard_step(doc["jobs"]["unit-1"])
        step["run"] = step["run"].replace(RUN, prefix, 1)

    errors = shards(other)
    assert f"{CI}: shard unit-1 runs pytest some other way; a shard runs `{RUN}` followed only by test modules" in errors


def test_a_shard_that_runs_pytest_with_no_modules_is_reported(shards):
    # pytest with no paths collects from its rootdir, every module, so the shard would rerun the whole suite.
    errors = shards(lambda doc: _set_files(doc, "unit-2", []))
    assert f"{CI}: shard unit-2 runs pytest some other way; a shard runs `{RUN}` followed only by test modules" in errors


@pytest.mark.parametrize("name", ["'{}'", '"{}"', "{}''", "{};true", "{}$IFS", "tests/x;{}", "tests/gitrepo.py"])
def test_a_module_name_with_shell_syntax_is_reported(shards, name):
    # The shell reads the module list, so quotes or a separator in a name would run what the list does not show.
    def quoted(doc):
        files = _files(doc, "unit-3")
        _set_files(doc, "unit-3", [name.format(files[0]), *files[1:]])

    assert shards(quoted)[:1] == [f"{CI}: shard unit-3 runs pytest some other way; a shard runs `{RUN}`"
                                  " followed only by test modules"]


def test_a_test_module_outside_tests_is_no_shard_module(shards):
    (shards.root / "scripts").mkdir(exist_ok=True)  # the fixture holds scripts/requirements.txt
    (shards.root / "scripts/test_helper.py").write_text("def test_x():\n    pass\n")
    gitrepo.stage(shards.root, "scripts/test_helper.py")
    assert shards() == []
    errors = shards(lambda doc: _set_files(doc, "unit-1", [*_files(doc, "unit-1"), "scripts/test_helper.py"]))
    assert errors[:1] == [f"{CI}: shard unit-1 runs pytest some other way; a shard runs `{RUN}` followed only by test modules"]


def test_a_new_module_named_the_other_pytest_way_is_reported(shards):
    (shards.root / "tests/brand_new_test.py").write_text("def test_x():\n    pass\n")
    gitrepo.stage(shards.root, "tests/brand_new_test.py")
    assert shards() == [f"tests/brand_new_test.py: no unit test shard in {CI} runs it; add it to the list of one shard the policy job needs"]
    assert shards(lambda doc: _set_files(doc, "unit-3", [*_files(doc, "unit-3"), "tests/brand_new_test.py"])) == []


def test_an_untracked_ci_yml_is_reported(tmp_path):
    (tmp_path / CI).parent.mkdir(parents=True)
    shutil.copy2(REPO / CI, tmp_path / CI)
    gitrepo.init(tmp_path)
    errors: list[str] = []
    _module(tmp_path).check_shards(errors)
    assert errors == [f"{CI}: missing or not tracked; its shard jobs run the unit tests"]


def test_a_shard_with_no_pytest_step_is_reported(shards):
    def none(doc):
        doc["jobs"]["unit-2"]["steps"].remove(_shard_step(doc["jobs"]["unit-2"]))

    errors = shards(none)
    assert errors[0] == f"{CI}: shard unit-2 needs exactly one pytest step, found 0"


def test_a_shard_with_two_pytest_steps_is_reported(shards):
    def two(doc):
        steps = doc["jobs"]["unit-2"]["steps"]
        steps.append(dict(_shard_step(doc["jobs"]["unit-2"])))

    assert shards(two)[0] == f"{CI}: shard unit-2 needs exactly one pytest step, found 2"


@pytest.mark.parametrize("key, value", [
    ("continue-on-error", True),
    ("continue-on-error", "${{ true }}"),
    ("env", {"PYTEST_ADDOPTS": "--collect-only"}),
    ("env", {"BASH_ENV": "/dev/null"}),
    ("defaults", {"run": {"shell": "true {0}"}}),
    ("container", "python:3.12"),
    ("services", {"db": {"image": "postgres"}}),
    ("strategy", {"matrix": {"python": ["3.12"]}}),
    ("name", "Python unit tests"),
])
def test_a_shard_job_key_that_could_change_what_it_runs_is_reported(shards, key, value):
    # A job that may fail reports success to the policy job; job env and defaults reach the pytest step. A shard named
    # policy is refused by scripts/facts.py too (tests/injection/test_required_checks.py).
    def soften(doc):
        doc["jobs"]["unit-3"][key] = value

    assert shards(soften) == [f"{CI}: shard unit-3 sets {key}; a shard job has only runs-on, timeout-minutes, outputs,"
                              " steps and the one if that skips it on a pull request, so nothing around its steps changes"
                              " what they run"]


# The Actions minutes trim (2026-11-05): until the repository's debut the shards run in the daily run on main and in a
# run by hand, and skip on a pull request. The policy job's gate step passes a pull request only when every shard
# was skipped (tests/injection/test_required_checks.py).
SKIP_ON_PULL_REQUEST = "github.event_name != 'pull_request'"


def test_each_shard_skips_on_a_pull_request_with_the_one_if_the_template_holds():
    doc = yaml.safe_load((REPO / CI).read_text())
    assert _module(REPO).SHARD_JOB["if"] == SKIP_ON_PULL_REQUEST
    want = _module(REPO).shard_job(doc["jobs"]["policy"], 1, 3, ["tests/test_x.py"])
    assert set(want) == {"runs-on", "timeout-minutes", "outputs", "steps", "if"}
    assert want["if"] == SKIP_ON_PULL_REQUEST
    for shard in SHARDS:
        assert doc["jobs"][shard]["if"] == SKIP_ON_PULL_REQUEST, shard


@pytest.mark.parametrize("value", [
    None,
    "false",
    "always()",
    "github.event_name == 'pull_request'",
    "github.event_name != 'schedule'",
    "${{ github.event_name != 'pull_request' }}",
    "github.event_name != 'pull_request' || true",
    "github.event_name != 'pull_request' && false",
], ids=["dropped", "false", "always", "only-on-pull-requests", "skips-the-daily-run", "wrapped", "or-true",
        "and-false"])
def test_a_shard_if_other_than_the_one_that_skips_it_on_a_pull_request_is_reported(shards, value):
    # The value is fixed, a wrapped form of the same test included, so no shard can skip the daily run, run on a pull
    # request alone or never run.
    def other(doc):
        job = doc["jobs"]["unit-1"]
        if value is None:
            job.pop("if")
        else:
            job["if"] = value

    assert shards(other) == [f"{CI}: shard unit-1 differs from the shard template at if; only its module list may"
                             " change (scripts/check_repo.py shard_job)"]


def _runs_everywhere(doc, shards=SHARDS, policy=True):
    """ci.yml as it is once the shards run on a pull request too: no `if` on `shards`, and policy's first step without a skip."""
    for shard in shards:
        doc["jobs"][shard].pop("if")
    if policy:
        doc["jobs"]["policy"]["steps"][0] = check_repo_facts().gate_step(list(SHARDS), skips=False)


def test_the_shards_may_run_on_a_pull_request_when_policy_wants_each_of_them_passed(shards):
    """The workflow guard judges with main's copy of this check, so main has to take the new form before ci.yml has it.
    Failed before: each shard differed from the template at `if`."""
    assert shards(_runs_everywhere) == []


@pytest.mark.parametrize("change, count", [
    (lambda doc: _runs_everywhere(doc, policy=False), 1),
    (lambda doc: _runs_everywhere(doc, shards=()), 1),
    (lambda doc: _runs_everywhere(doc, shards=SHARDS[1:]), 5),
    (lambda doc: _runs_everywhere(doc, shards=SHARDS[:1], policy=False), 1),
], ids=["policy-still-lets-a-skip-through", "the-shards-still-skip", "one-shard-still-skips", "one-shard-runs-alone"])
def test_the_two_forms_never_mix(shards, change, count):
    errors = shards(change)
    assert len(errors) == count, errors
    assert all("first step of the policy job must be exactly this" in e or "differs from the shard template at if" in e for e in errors), errors


@pytest.mark.parametrize("value", [SKIP_ON_PULL_REQUEST, "always()", "false", True, None])
def test_with_the_shards_running_everywhere_an_if_on_one_is_refused_whatever_it_says(shards, value):
    def one(doc):
        _runs_everywhere(doc)
        doc["jobs"]["unit-2"]["if"] = value

    errors = shards(one)
    assert any("first step of the policy job must be exactly this" in e for e in errors), errors
    assert sum("differs from the shard template at if" in e for e in errors) == len(SHARDS) - (value == SKIP_ON_PULL_REQUEST), errors


@pytest.mark.parametrize("change", [
    {"continue-on-error": True},
    {"continue-on-error": "${{ true }}"},
    {"if": "false"},
    {"shell": "bash {0} || true"},
    {"env": {"PYTHONPATH": "src", "KNIGHT_SEMGREP": "${{ runner.temp }}/semgrep/bin/semgrep", "KNIGHT_SHARD_COUNT": "1",
             "PYTEST_ADDOPTS": "--collect-only"}},
    {"env": {"PYTHONPATH": "src", "KNIGHT_SEMGREP": "${{ runner.temp }}/semgrep/bin/semgrep", "KNIGHT_SHARD_COUNT": "1",
             "BASH_ENV": "/dev/null"}},
    {"env": {"PYTHONPATH": "src"}},
    {"name": "Python unit tests"},
])
def test_a_pytest_step_off_the_template_is_reported(shards, change):
    def soften(doc):
        _shard_step(doc["jobs"]["unit-3"]).update(change)

    assert shards(soften) == [f"{CI}: shard unit-3 differs from the shard template at step 7; only its module list may"
                              " change (scripts/check_repo.py shard_job)"]


COLLECTED = {"collected": "${{ steps.pytest.outputs.collected }}"}


def test_each_shard_publishes_the_count_its_pytest_step_writes():
    # tests/shardcount.py writes collected=<n> to GITHUB_OUTPUT when KNIGHT_SHARD_COUNT is 1; the job output carries it
    # to the policy job, which needs the shard (GA-314).
    doc = yaml.safe_load((REPO / CI).read_text())
    want = _module(REPO).shard_job(doc["jobs"]["policy"], 1, 3, ["tests/test_x.py"])
    assert want["outputs"] == COLLECTED
    assert want["steps"][-1]["id"] == "pytest" and want["steps"][-1]["env"]["KNIGHT_SHARD_COUNT"] == "1"
    for shard in SHARDS:
        job = doc["jobs"][shard]
        assert job["outputs"] == COLLECTED, shard
        assert _shard_step(job)["id"] == "pytest", shard
        assert _shard_step(job)["env"]["KNIGHT_SHARD_COUNT"] == "1", shard


@pytest.mark.parametrize("outputs", [
    None,
    {},
    {"collected": "${{ steps.tests.outputs.collected }}"},
    {"collected": "7917"},
    {**COLLECTED, "other": "${{ steps.pytest.outputs.other }}"},
], ids=["dropped", "empty", "another-step", "a-literal", "a-second-output"])
def test_a_shard_whose_outputs_are_off_the_template_is_reported(shards, outputs):
    # A literal count, or one read from another step, would satisfy the policy job's floor whatever pytest ran.
    def other(doc):
        job = doc["jobs"]["unit-2"]
        if outputs is None:
            job.pop("outputs")
        else:
            job["outputs"] = outputs

    assert shards(other) == [f"{CI}: shard unit-2 differs from the shard template at outputs; only its module list may"
                             " change (scripts/check_repo.py shard_job)"]


@pytest.mark.parametrize("change", [
    lambda step: step.pop("id"),
    lambda step: step.update(id="tests"),
    lambda step: step["env"].pop("KNIGHT_SHARD_COUNT"),
    lambda step: step["env"].update(KNIGHT_SHARD_COUNT="0"),
], ids=["id-dropped", "id-renamed", "switch-dropped", "switch-off"])
def test_a_pytest_step_that_would_publish_no_count_is_reported(shards, change):
    def other(doc):
        change(_shard_step(doc["jobs"]["unit-1"]))

    assert shards(other) == [f"{CI}: shard unit-1 differs from the shard template at step 7; only its module list may"
                             " change (scripts/check_repo.py shard_job)"]


def test_an_earlier_step_that_sets_the_environment_is_reported(shards):
    # A line written to $GITHUB_ENV becomes the environment of every later step, the pytest step's too.
    def env(doc):
        doc["jobs"]["unit-3"]["steps"].insert(6, {"run": 'echo "PYTEST_ADDOPTS=--collect-only" >> "$GITHUB_ENV"'})

    assert shards(env) == [f"{CI}: shard unit-3 differs from the shard template at step 7; only its module list may"
                           " change (scripts/check_repo.py shard_job)"]


@pytest.mark.parametrize("index, change", [
    (0, {"uses": "actions/checkout@v4"}),
    (1, {"with": {"version": "latest"}}),
    (2, {"run": "true"}),
    (4, {"run": "pip install -r requirements-dev.txt"}),
])
def test_a_setup_step_off_the_template_is_reported(shards, index, change):
    # The shards copy the policy job's setup, so an unpinned action or an unchecked OPA would not pass review here.
    def other(doc):
        doc["jobs"]["unit-1"]["steps"][index].update(change)

    assert shards(other) == [f"{CI}: shard unit-1 differs from the shard template at step {index + 1}; only its module"
                             " list may change (scripts/check_repo.py shard_job)"]


def test_a_workflow_env_or_defaults_is_reported(shards):
    def top(doc):
        doc["env"] = {"PYTEST_ADDOPTS": "--collect-only"}

    assert shards(top) == ["ci.yml: the workflow sets env, which reaches the policy job and every shard it needs; it sets none"]


def test_a_policy_job_that_needs_no_shard_is_reported(shards):
    def alone(doc):
        doc["jobs"]["policy"].pop("needs")
        doc["jobs"]["policy"].pop("if")
        doc["jobs"]["policy"]["steps"].pop(0)

    errors = shards(alone)
    assert errors[0] == f"{CI}: the policy job needs no unit test shard, so no job runs the unit tests"


def test_the_gate_errors_are_reported_here_too(shards):
    errors = shards(lambda doc: doc["jobs"]["policy"].pop("if"))
    assert len(errors) == 1 and "always()" in errors[0]


def test_a_step_after_the_pytest_step_is_reported(shards):
    # A later step could overwrite what the tests wrote or fail the job for another reason; the template ends with pytest.
    def after(doc):
        doc["jobs"]["unit-2"]["steps"].append({"run": "true"})

    assert shards(after) == [f"{CI}: shard unit-2 differs from the shard template at its number of steps; only its"
                             " module list may change (scripts/check_repo.py shard_job)"]


@pytest.mark.parametrize("found", [0, 2])
def test_a_policy_job_without_one_setup_step_for_the_shards_to_copy_is_reported(shards, found):
    # With two, the shards would copy one while policy also ran the other; with none, there is nothing to copy.
    def setup(doc):
        steps = doc["jobs"]["policy"]["steps"]
        checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@"))
        steps.remove(checkout)
        steps[1:1] = [dict(checkout, **{"with": {"persist-credentials": False, "fetch-depth": 0}})] * found

    assert shards(setup) == [f"{CI}: the policy job needs exactly one step with uses actions/checkout@, which each shard"
                             f" copies; found {found}"]


@pytest.mark.parametrize("rename", [True, False])
def test_a_dropped_fifth_shard_leaves_four_of_four(shards, rename):
    # Each pytest step names its shard and the count, so a change of count renames the others with it, and four
    # shards take the four shard limit.
    def four(doc):
        jobs = doc["jobs"]
        _set_files(doc, "unit-4", [*_files(doc, "unit-4"), *_files(doc, "unit-5")])
        del jobs["unit-5"]
        needs = list(SHARDS[:4])
        jobs["policy"]["needs"] = needs
        jobs["policy"]["steps"][0] = check_repo_facts().gate_step(needs)
        for shard in needs:
            jobs[shard]["timeout-minutes"] = SHAPES[4]
        if rename:
            for n, shard in enumerate(needs, 1):
                _shard_step(jobs[shard])["name"] = f"Python unit tests, shard {n} of 4"

    assert shards(four) == ([] if rename else [
        f"{CI}: shard {s} differs from the shard template at step 7; only its module list may change"
        " (scripts/check_repo.py shard_job)" for s in SHARDS[:4]])


DROPPED = object()


def _reshape(doc, count, minutes, names=None):
    """Spread the real modules over `count` shards copied from unit-1, named `names` (by default unit-1 to unit-count)
    and each with `minutes` as its timeout-minutes (DROPPED leaves the key out), with the policy job needing them."""
    jobs = doc["jobs"]
    modules = [f for shard in SHARDS for f in _files(doc, shard)]
    names = names or [f"unit-{n}" for n in range(1, count + 1)]
    made = {}
    for n, name in enumerate(names):
        job = copy.deepcopy(jobs["unit-1"])
        if minutes is DROPPED:
            job.pop("timeout-minutes")
        else:
            job["timeout-minutes"] = minutes
        step = _shard_step(job)
        step["name"] = f"Python unit tests, shard {name.split('-')[1]} of {count}"
        step["run"] = " ".join([RUN, *modules[n::len(names)]])
        made[name] = job
    rest = {k: v for k, v in jobs.items() if k not in SHARDS}
    doc["jobs"] = {**made, **rest}
    rest["policy"]["needs"] = list(names)
    rest["policy"]["steps"][0] = check_repo_facts().gate_step(list(names))


def _differs_at_limit(*names):
    return [f"{CI}: shard {name} differs from the shard template at timeout-minutes; only its module list may change"
            " (scripts/check_repo.py shard_job)" for name in names]


def test_the_shapes_are_three_shards_of_30_minutes_four_of_45_and_five_of_60():
    assert _module(REPO).SHARD_SHAPES == SHAPES


def test_the_real_shards_take_one_of_the_shapes():
    doc = yaml.safe_load((REPO / CI).read_text())
    needs = doc["jobs"]["policy"]["needs"]
    assert needs == [f"unit-{n}" for n in range(1, len(needs) + 1)]
    assert {doc["jobs"][shard]["timeout-minutes"] for shard in needs} == {SHAPES[len(needs)]}


@pytest.mark.parametrize("count, minutes", SHAPES.items())
def test_each_shape_passes(shards, count, minutes):
    assert shards(lambda doc: _reshape(doc, count, minutes)) == []


@pytest.mark.parametrize("count, minutes", [
    (3, 29), (3, 31), (3, 40), (3, 45), (3, 60), (3, "30"), (3, None), (3, DROPPED),
    (4, 30), (4, 40), (4, 44), (4, 46), (4, 60), (4, "45"), (4, None), (4, DROPPED),
    (5, 30), (5, 45), (5, 59), (5, 61), (5, 90), (5, "60"), (5, None), (5, DROPPED),
])
def test_a_limit_off_the_shape_is_reported_on_every_shard(shards, count, minutes):
    # Three shards have 30 minutes, four have 45 and five have 60, so no limit passes with another count.
    errors = shards(lambda doc: _reshape(doc, count, minutes))
    assert errors == _differs_at_limit(*(f"unit-{n}" for n in range(1, count + 1)))


@pytest.mark.parametrize("count, odd", [(3, 1), (3, 3), (4, 1), (4, 4), (5, 1), (5, 5)])
@pytest.mark.parametrize("other", [30, 45, 40, 60])
def test_a_limit_that_differs_between_shards_is_reported(shards, count, odd, other):
    if other == SHAPES[count]:
        pytest.skip("the shape's own limit")

    def mixed(doc):
        _reshape(doc, count, SHAPES[count])
        doc["jobs"][f"unit-{odd}"]["timeout-minutes"] = other

    assert shards(mixed) == _differs_at_limit(f"unit-{odd}")


def _count_error(count):
    return (f"{CI}: the policy job needs {count} unit test shards; there are 3 shards of 30 minutes each or 4 shards of"
            " 45 minutes each or 5 shards of 60 minutes each (scripts/check_repo.py SHARD_SHAPES)")


@pytest.mark.parametrize("count", [1, 2, 6, 7])
@pytest.mark.parametrize("minutes", [30, 45, 60, 40, None, DROPPED])
def test_any_other_number_of_shards_is_reported(shards, count, minutes):
    # The count's one finding stands for the limit, which no shape gives that count.
    errors = shards(lambda doc: _reshape(doc, count, minutes))
    assert errors == [_count_error(count)]


def test_another_number_of_shards_still_has_each_shard_held_to_the_template(shards):
    def soften(doc):
        _reshape(doc, 2, SHAPES[3])
        _shard_step(doc["jobs"]["unit-1"])["env"]["KNIGHT_SHARD_COUNT"] = "0"

    assert shards(soften) == [_count_error(2), f"{CI}: shard unit-1 differs from the shard template at step 7; only its"
                              " module list may change (scripts/check_repo.py shard_job)"]


def test_another_number_of_shards_out_of_order_is_reported_once(shards):
    assert shards(lambda doc: _reshape(doc, 2, SHAPES[3], ["unit-1", "unit-3"])) == [_count_error(2)]


def test_a_need_given_twice_is_left_to_the_gate_errors(shards):
    # One shard needed twice: no count, limit or order finding is added to gate_errors' own.
    def twice(doc):
        needs = [*SHARDS, SHARDS[-1]]
        doc["jobs"]["policy"]["needs"] = needs
        doc["jobs"]["policy"]["steps"][0] = check_repo_facts().gate_step(needs)

    errors = shards(twice)
    assert f"ci.yml: the policy job needs {SHARDS[-1]} more than once" in errors
    assert not [e for e in errors if "timeout-minutes" in e or "unit test shards;" in e or "in that order" in e], errors


def test_a_need_that_is_no_job_is_left_to_the_gate_errors(shards):
    # Three needs on the shards unit-1 and unit-2 of 60 minutes: the one finding is the missing job, not the three
    # shard limit.
    def missing(doc):
        needs = ["unit-1", "unit-2", "unit-6"]
        doc["jobs"]["policy"]["needs"] = needs
        doc["jobs"]["policy"]["steps"][0] = check_repo_facts().gate_step(needs)
        for shard in ("unit-3", "unit-4", "unit-5"):
            _set_files(doc, "unit-2", [*_files(doc, "unit-2"), *_files(doc, shard)])
            del doc["jobs"][shard]
        for n, shard in enumerate(needs[:2], 1):
            _shard_step(doc["jobs"][shard])["name"] = f"Python unit tests, shard {n} of 3"

    assert shards(missing) == ["ci.yml: the policy job needs unit-6, which is not a job in ci.yml"]


@pytest.mark.parametrize("names", [
    ["unit-1", "unit-2", "unit-4"],
    ["unit-2", "unit-1", "unit-3"],
    ["unit-1", "unit-2", "unit-3", "unit-5"],
    ["unit-2", "unit-3", "unit-4", "unit-5"],
])
def test_shards_not_named_unit_1_onward_in_order_are_reported(shards, names):
    # Each pytest step names its place among the shards, so a shard of three is never unit-4.
    errors = shards(lambda doc: _reshape(doc, len(names), SHAPES[len(names)], names))
    assert errors == [f"{CI}: the policy job needs {', '.join(names)}; {len(names)} shards are named unit-1 to"
                      f" unit-{len(names)} in that order, each pytest step naming its place"]


@pytest.mark.parametrize("key, value", [("env", {"PYTEST_ADDOPTS": "--collect-only"}), ("continue-on-error", True)])
def test_a_fourth_shard_off_the_template_is_reported(shards, key, value):
    def soften(doc):
        _reshape(doc, 4, SHAPES[4])
        doc["jobs"]["unit-4"][key] = value

    assert shards(soften) == [f"{CI}: shard unit-4 sets {key}; a shard job has only runs-on, timeout-minutes, outputs,"
                              " steps and the one if that skips it on a pull request, so nothing around its steps changes"
                              " what they run"]


def test_a_fourth_shard_whose_pytest_step_differs_is_reported(shards):
    def soften(doc):
        _reshape(doc, 4, SHAPES[4])
        _shard_step(doc["jobs"]["unit-4"])["env"]["KNIGHT_SHARD_COUNT"] = "0"

    assert shards(soften) == [f"{CI}: shard unit-4 differs from the shard template at step 7; only its module list may"
                              " change (scripts/check_repo.py shard_job)"]


OPA_CHECK = "Check the OPA binary against the SHA-256 src/knight/opa.py pins"
SEMGREP_INSTALL = "Install Semgrep in an environment of its own (version and hashes pinned)"
PIP_INSTALL = "pip install --require-hashes -r requirements-dev.txt"


def _setup_step(job, key, value):
    return next(s for s in job["steps"]
                if (str(s.get(key, "")).startswith(value) if key == "uses" else s.get(key) == value))


@pytest.mark.parametrize("key, value, change", [
    ("name", SEMGREP_INSTALL, lambda s: {"run": s["run"] + 'echo "PYTEST_ADDOPTS=--collect-only" >> "$GITHUB_ENV"\n'}),
    ("name", SEMGREP_INSTALL, lambda s: {"run": s["run"] + 'echo "$RUNNER_TEMP/fake" >> "$GITHUB_PATH"\n'}),
    ("name", OPA_CHECK, lambda s: {"run": "true\n"}),
    ("name", OPA_CHECK, lambda s: {"env": {"BASH_ENV": "/dev/null"}}),
    ("uses", "actions/checkout@", lambda s: {"with": {**s["with"], "ref": "main"}}),
    ("uses", "open-policy-agent/setup-opa@", lambda s: {"with": {"version": "latest"}}),
    ("uses", "actions/setup-python@", lambda s: {"with": {"python-version": "3.13"}}),
    ("run", PIP_INSTALL, lambda s: {"env": {"PIP_INDEX_URL": "https://example.invalid/simple"}}),
], ids=["semgrep-github-env", "semgrep-github-path", "opa-run", "opa-env", "checkout-ref", "opa-version",
        "python-version", "pip-env"])
def test_a_setup_step_changed_in_policy_and_every_shard_alike_is_reported(shards, key, value, change):
    # The shards copy policy's setup steps, so a change made to all of them alike would match the template; each setup
    # step is held to the constants in scripts/check_repo.py instead, all but the pinned ref of its action.
    def alike(doc):
        for jid in ("policy", *SHARDS):
            step = _setup_step(doc["jobs"][jid], key, value)
            step.update(change(step))

    assert shards(alike) == [f"{CI}: the policy job's setup step with {key} {value} differs from the setup each shard"
                             " copies; only the pinned ref of its action may change (scripts/check_repo.py SHARD_SETUP)"]


def test_an_action_pin_bumped_in_every_job_alike_passes(shards):
    # Dependabot moves one action's pin in every job at once, which changes no step but the ref.
    def bump(doc):
        for job in doc["jobs"].values():
            for step in job["steps"]:
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    step["uses"] = "actions/checkout@" + "0" * 40

    assert shards(bump) == []


@pytest.mark.parametrize("key, value", [("runs-on", "ubuntu-24.04"), ("timeout-minutes", 300)])
def test_a_shard_job_key_off_the_template_is_reported(shards, key, value):
    def other(doc):
        doc["jobs"]["unit-2"][key] = value

    assert shards(other) == [f"{CI}: shard unit-2 differs from the shard template at {key}; only its module list may"
                             " change (scripts/check_repo.py shard_job)"]


def test_a_need_outside_the_shard_names_is_left_to_the_gate_errors(shards):
    def outside(doc):
        jobs = doc["jobs"]
        needs = [*SHARDS, "shard_1"]
        doc["jobs"] = {**{k: v for k, v in jobs.items() if k != "policy"}, "shard_1": copy.deepcopy(jobs["unit-3"]),
                       "policy": jobs["policy"]}
        jobs["policy"]["needs"] = needs
        jobs["policy"]["steps"][0] = check_repo_facts().gate_step(needs)
        for n, shard in enumerate(SHARDS, 1):  # policy needs six jobs, so the shards are five of six
            _shard_step(jobs[shard])["name"] = f"Python unit tests, shard {n} of 6"

    assert shards(outside) == ["ci.yml: the policy job needs shard_1; the jobs it needs are the unit test shards, named"
                               " unit-1, unit-2 and so on, one result variable each"]


def test_a_tests_file_that_is_no_python_module_needs_no_shard(shards):
    (shards.root / "tests/test_data.json").write_text("{}\n")
    gitrepo.stage(shards.root, "tests/test_data.json")
    assert shards() == []


def test_a_key_given_twice_in_ci_yml_is_reported(shards):
    # PyYAML keeps the last value of a key given twice, so this check could read another job than the one that runs.
    path = shards.root / CI
    text = path.read_text()
    limit = f"    timeout-minutes: {_module(REPO).SHARD_SHAPES[4]}\n"
    path.write_text(text.replace(limit, limit + "    timeout-minutes: 1\n", 1))
    line = text[:text.index(limit)].count("\n") + 2
    assert shards() == [f"{CI}: line {line}: the key timeout-minutes is given twice in one mapping; GitHub and these"
                        " checks could read different values, so each key appears once"]


def test_a_policy_container_that_could_pass_the_gate_step_is_reported(shards):
    # BASH_ENV in a container's env runs before the gate step's script, so the exact step could exit 0 every time.
    def container(doc):
        doc["jobs"]["policy"]["container"] = {"image": "ubuntu:24.04",
                                              "env": {"BASH_ENV": '$(printf "exit 0\\n" > /tmp/g; echo /tmp/g)'}}

    assert shards(container) == ["ci.yml: the policy job sets container; it has only needs, if, runs-on, timeout-minutes"
                                 " and steps, so nothing around its gate step changes what it runs"]
