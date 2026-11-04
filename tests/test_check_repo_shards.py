"""scripts/check_repo.py `check_shards`: the unit tests run in the shard jobs the `policy` job needs, and every test
module is in exactly one shard.

The shards name their test modules one by one, so a new test module that no shard names would never run in CI and
its tests would pass review unrun. A module named by two shards runs twice and skews the balance. The `policy` job's
own gate over the shards is checked by scripts/facts.py `gate_errors`, which this check also runs.
"""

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
SHARDS = ("unit-1", "unit-2", "unit-3")


def _module(root):
    spec = importlib.util.spec_from_file_location("check_repo_shards_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOT = root
    return mod


def _tests():
    return [n for n in tracked.files(REPO) if n.startswith("tests/") and n.rsplit("/", 1)[-1].startswith("test_") and n.endswith(".py")]


def _shard_step(job):
    return next(s for s in job["steps"] if "-m pytest" in str(s.get("run", "")))


@pytest.fixture
def shards(tmp_path):
    """A tree with the real ci.yml and test modules; `run(edit)` lets `edit` change the loaded ci.yml, then checks."""
    mod = _module(tmp_path)
    for name in [CI, *_tests()]:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)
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
    return _shard_step(doc["jobs"][shard])["run"].split()[6:]


def _set_files(doc, shard, files):
    _shard_step(doc["jobs"][shard])["run"] = " ".join(["python -m pytest -q -n auto", *files])


def test_the_real_shards_pass():
    errors: list[str] = []
    _module(REPO).check_shards(errors)
    assert errors == []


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
    "python -m pytest -q -n auto -k not_slow",
    "python -m pytest -q -n auto --deselect tests/test_x.py::test_y",
    "python -m pytest -q",
    "python -m pytest -q -n auto tests",
])
def test_a_shard_that_runs_pytest_any_other_way_is_reported(shards, prefix):
    # A filter, a folder or a missing worker count would change what the shard runs while the file list still matched.
    def other(doc):
        step = _shard_step(doc["jobs"]["unit-1"])
        step["run"] = step["run"].replace("python -m pytest -q -n auto", prefix, 1)

    errors = shards(other)
    assert f"{CI}: shard unit-1 runs pytest some other way; a shard runs `python -m pytest -q -n auto` followed only by test modules" in errors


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


@pytest.mark.parametrize("where, key, value", [
    ("job", "continue-on-error", True),
    ("step", "continue-on-error", True),
    ("step", "if", "false"),
    ("step", "shell", "bash {0} || true"),
])
def test_a_shard_that_can_pass_with_its_tests_unrun_or_failed_is_reported(shards, where, key, value):
    # A job that may fail reports success to the policy job, and a pytest step that is skipped leaves the shard green.
    def soften(doc):
        job = doc["jobs"]["unit-3"]
        (job if where == "job" else _shard_step(job))[key] = value

    errors = shards(soften)
    assert errors[0] == f"{CI}: shard unit-3 has no continue-on-error, and its pytest step has only a name, env and run"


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
