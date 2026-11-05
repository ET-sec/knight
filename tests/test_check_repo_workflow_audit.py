"""scripts/check_repo.py `check_workflow_audit`: the workflow-audit job runs zizmor online, with no way back to offline.

Offline, zizmor skips its online audits, impostor-commit among them, so an action pinned to a commit that exists only
in a fork of the action's repository passes it: GitHub serves every commit of a fork network under the parent's
name. Online, with the workflow's read-only token at step level, zizmor asks GitHub whether the commit belongs to a
branch or tag of that repository. zizmor with no token runs offline and passes, so the token is part of the
template; with a token and no route to GitHub's API it fails, so the job fails closed. The job is held whole: a job
key, an extra step or a softened step could put it back offline.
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

CI = ".github/workflows/ci.yml"
AUDIT = "workflow-audit"
TEMPLATE = (f"{CI}: the {AUDIT} job differs from its template at {{}}; zizmor runs online with the workflow's token"
            " at step level and no fallback to --offline (scripts/check_repo.py AUDIT_JOB)")


def _module(root):
    spec = importlib.util.spec_from_file_location("check_repo_audit_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOT = root
    return mod


def _audit_step(job):
    return next(s for s in job["steps"] if "zizmor" in str(s.get("run", "")))


@pytest.fixture
def audit(tmp_path):
    """A tree with the real ci.yml; `run(edit)` lets `edit` change the loaded ci.yml, then checks."""
    mod = _module(tmp_path)
    (tmp_path / CI).parent.mkdir(parents=True)
    shutil.copy2(REPO / CI, tmp_path / CI)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, CI)

    def run(edit=None):
        if edit:
            path = tmp_path / CI
            doc = yaml.safe_load(path.read_text())
            edit(doc["jobs"][AUDIT])
            path.write_text(yaml.safe_dump(doc, sort_keys=False))
        errors: list[str] = []
        mod.check_workflow_audit(errors)
        return errors

    run.root = tmp_path
    return run


def test_the_real_workflow_audit_passes():
    errors: list[str] = []
    _module(REPO).check_workflow_audit(errors)
    assert errors == []


def test_zizmor_runs_online_with_the_workflow_token_at_step_level():
    job = yaml.safe_load((REPO / CI).read_text())["jobs"][AUDIT]
    step = _audit_step(job)
    assert step["run"] == "zizmor .github/workflows"
    assert step["env"] == {"GH_TOKEN": "${{ github.token }}"}
    assert not any("--offline" in str(s.get("run", "")) for s in job["steps"])
    assert "permissions" not in job and "env" not in job


def test_the_check_runs_with_the_repository_checks():
    assert "check_workflow_audit(errors)" in (REPO / "scripts/check_repo.py").read_text()


@pytest.mark.parametrize("change", [
    {"run": "zizmor --offline .github/workflows"},
    {"run": "zizmor -o .github/workflows"},
    {"run": "zizmor .github/workflows || zizmor --offline .github/workflows"},
    {"run": "zizmor --no-online-audits .github/workflows"},
    {"env": {}},
    {"env": {"GH_TOKEN": "${{ github.token }}", "ZIZMOR_OFFLINE": "true"}},
    {"env": {"GH_TOKEN": "${{ github.token }}", "ZIZMOR_NO_ONLINE_AUDITS": "true"}},
    {"env": {"GH_TOKEN": "${{ secrets.ADMIN_TOKEN }}"}},
    {"continue-on-error": True},
    {"if": "false"},
], ids=["offline", "offline-short", "fallback", "no-online-audits", "no-token", "zizmor-offline-env",
        "no-online-audits-env", "another-token", "may-fail", "switched-off"])
def test_an_audit_step_that_could_run_offline_or_pass_failing_is_reported(audit, change):
    # With no token zizmor runs offline and exits 0, so dropping the env is as good as --offline.
    def soften(job):
        step = _audit_step(job)
        step.update(change)
        if change.get("env") == {}:
            step.pop("env")

    assert audit(soften) == [TEMPLATE.format("step 4")]


def test_a_fallback_step_after_the_audit_is_reported(audit):
    def fallback(job):
        job["steps"].append({"if": "failure()", "run": "zizmor --offline .github/workflows"})

    assert audit(fallback) == [TEMPLATE.format("its number of steps")]


def test_an_earlier_step_that_sets_the_environment_is_reported(audit):
    # A line written to $GITHUB_ENV becomes the environment of every later step, zizmor's too.
    def env(job):
        job["steps"].insert(3, {"run": 'echo "ZIZMOR_OFFLINE=true" >> "$GITHUB_ENV"'})

    assert audit(env) == [TEMPLATE.format("step 4")]


def test_a_template_change_made_in_ci_yml_alone_is_reported(audit):
    # The template is the constant in scripts/check_repo.py, so loosening it takes an edit there too, where review sees it.
    def renamed(job):
        _audit_step(job)["name"] = "Audit the workflows"

    assert audit(renamed) == [TEMPLATE.format("step 4")]


def test_zizmor_installed_without_its_hashes_is_reported(audit):
    def unhashed(job):
        job["steps"][2]["run"] = "pip install zizmor"

    assert audit(unhashed) == [TEMPLATE.format("step 3")]


@pytest.mark.parametrize("key, value", [
    ("permissions", {"contents": "read"}),
    ("permissions", "write-all"),
    ("env", {"GH_TOKEN": "${{ github.token }}"}),
    ("env", {"ZIZMOR_OFFLINE": "true"}),
    ("continue-on-error", True),
    ("defaults", {"run": {"shell": "true {0}"}}),
    ("if", "false"),
    ("container", "python:3.12"),
])
def test_a_job_key_that_could_change_what_zizmor_runs_is_reported(audit, key, value):
    # The token belongs to the one step that reads it, and the workflow's contents: read is all it needs.
    def soften(job):
        job[key] = value

    assert audit(soften) == [f"{CI}: the {AUDIT} job sets {key}; it has only runs-on, timeout-minutes and steps, so"
                             " nothing around its steps changes what zizmor runs"]


@pytest.mark.parametrize("key, value", [("runs-on", "self-hosted"), ("timeout-minutes", 300)])
def test_a_job_key_off_the_template_is_reported(audit, key, value):
    def other(job):
        job[key] = value

    assert audit(other) == [TEMPLATE.format(key)]


def test_an_action_pin_bumped_passes(audit):
    # Dependabot moves the pin after the `@`; check_workflows holds it to a full commit SHA.
    def bump(job):
        job["steps"][0]["uses"] = "actions/checkout@" + "0" * 40

    assert audit(bump) == []


def test_another_action_in_place_of_checkout_is_reported(audit):
    def other(job):
        job["steps"][0]["uses"] = "example/checkout@" + "0" * 40

    assert audit(other) == [TEMPLATE.format("step 1")]


def test_a_missing_audit_job_is_reported(audit):
    def gone(doc):
        doc["jobs"].pop(AUDIT)

    path = audit.root / CI
    doc = yaml.safe_load(path.read_text())
    gone(doc)
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    errors: list[str] = []
    _module(audit.root).check_workflow_audit(errors)
    assert errors == [f"{CI}: no {AUDIT} job; it audits the workflows with zizmor, online"]


def test_an_untracked_ci_yml_is_reported(tmp_path):
    # The checks read only what git tracks, so a ci.yml left out of the index is not the one a pull request runs.
    (tmp_path / CI).parent.mkdir(parents=True)
    shutil.copy2(REPO / CI, tmp_path / CI)
    gitrepo.init(tmp_path)
    errors: list[str] = []
    _module(tmp_path).check_workflow_audit(errors)
    assert errors == [f"{CI}: missing or not tracked; its {AUDIT} job audits the workflows"]


def test_a_key_given_twice_is_reported_not_read_by_its_last_value(audit):
    # A second workflow-audit job below the first would be the one yaml.safe_load keeps.
    path = audit.root / CI
    path.write_text(path.read_text() + "  workflow-audit:\n    runs-on: ubuntu-latest\n    steps: []\n")
    errors = audit()
    assert len(errors) == 1 and "the key workflow-audit is given twice in one mapping" in errors[0]
