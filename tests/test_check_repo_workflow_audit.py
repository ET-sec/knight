"""scripts/check_repo.py `check_workflow_audit`: the workflow-audit job runs zizmor online, with no way back to offline.

Offline, zizmor skips its online audits, impostor-commit among them, so an action pinned to a commit that exists only
in a fork of the action's repository passes it: GitHub serves every commit of a fork network under the parent's
name. Online, with the workflow's read-only token at step level, zizmor asks GitHub whether the commit belongs to a
branch or tag of that repository. zizmor with no token runs offline and passes, so the token is part of the
template; with a token and no route to GitHub's API it fails, so the job fails closed. The job is held whole: a job
key, an extra step or a softened step could put it back offline. A finding can also be hidden: a zizmor.yml found
by itself can switch the audit off, an ignore comment on the uses line hides it, and a .gitignore hides a tracked
workflow from collection. --no-config, --no-ignores and --collect=all close those, and no zizmor config file is kept.
A workflow zizmor cannot parse is skipped with a warning, so --strict-collection makes it fail the job instead.

No action runs before zizmor (M1, 2026-11-05): an action pinned to an impostor commit could plant a zizmor of its
own, so the job fetches the commit with plain git, the token on that one command line, checks the runner's python3
is the Python scripts/requirements.txt is hashed for, and installs zizmor by hash in a venv of it. The step tests run
the fetch as CI does, for the merge commit a pull request runs on and for main's head in a daily or by-hand run; the
real proof is this pull request's own CI run.
"""

import argparse
import base64
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import gitrepo
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

CI = ".github/workflows/ci.yml"
AUDIT = "workflow-audit"
RUNNER = "ubuntu-24.04"
TOKEN_ENV = {"GH_TOKEN": "${{ github.token }}"}
ZIZMOR = '"$RUNNER_TEMP/zizmor/bin/zizmor"'
# zizmor reads a copy of .github without workflow-guard.yml, which scripts/check_repo.py holds byte for byte instead.
COPY = ('mkdir "$RUNNER_TEMP/audit"\n'
        'cp -R .github "$RUNNER_TEMP/audit/.github"\n'
        'rm "$RUNNER_TEMP/audit/.github/workflows/workflow-guard.yml"\n')
RUN = f'{COPY}{ZIZMOR} --no-config --no-ignores --collect=all --strict-collection "$RUNNER_TEMP/audit/.github"\n'
# The job's run lines, word for word, so a change to the template in scripts/check_repo.py alone is caught here.
FETCH = ("git init -q\n"
         "git -c http.extraheader=\"AUTHORIZATION: basic $(printf 'x-access-token:%s' \"$GH_TOKEN\" | base64 | tr -d"
         " '\\n')\" fetch -q --no-tags --depth=1 \"https://github.com/${GITHUB_REPOSITORY:?}\" \"+${GITHUB_SHA:?}\"\n"
         "git checkout -q --detach FETCH_HEAD\n")
PYTHON_CHECK = ("want=\"$(sed -n 's/^# Hashed for Python \\([0-9]*\\.[0-9]*\\) .*/\\1/p' scripts/requirements.txt)\"\n"
                "have=\"$(python3 -c 'import sys; print(\"%d.%d\" % sys.version_info[:2])')\"\n"
                "if [ -z \"$want\" ] || [ \"$have\" != \"$want\" ]; then\n"
                "  echo \"python3 is $have; scripts/requirements.txt is hashed for Python ${want:-it does not name}\" >&2\n"
                "  exit 1\n"
                "fi\n")
VENV = ("python3 -m venv \"$RUNNER_TEMP/zizmor\"\n"
        "\"$RUNNER_TEMP/zizmor/bin/pip\" install --require-hashes -r scripts/requirements.txt\n")
TEMPLATE = (f"{CI}: the {AUDIT} job differs from its template at {{}}; it runs no action, fetches the commit with"
            " plain git and the token on the fetch command alone, installs zizmor by hash in a venv of the runner's"
            " checked python3, and zizmor runs online with the workflow's token at step level, reads no config file,"
            " ignore comment or .gitignore, audits all of .github but workflow-guard.yml, which check_workflow_guard"
            " holds byte for byte, fails on a file it cannot parse and has no fallback to --offline"
            " (scripts/check_repo.py AUDIT_JOB)")
STEP_SECONDS = 60
FAKE_TOKEN = "knight-test-token-0f1e2d3c4b5a"  # a stand-in, not a credential
CONFIG = ("{}: a zizmor config file, which could switch an audit off; the {} job runs zizmor with --no-config, and"
          " no config file is kept in the tree")


def _module(root):
    spec = importlib.util.spec_from_file_location("check_repo_audit_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOT = root
    return mod


def _audit_step(job):
    return next(s for s in job["steps"] if s.get("name") == "Audit this repository's own workflows")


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
    assert step["run"] == RUN
    assert step["env"] == TOKEN_ENV
    assert not any("--offline" in str(s.get("run", "")) for s in job["steps"])
    assert "permissions" not in job and "env" not in job


def test_the_job_runs_no_action_and_is_held_to_these_lines():
    # Each line here is the template's, so loosening scripts/check_repo.py AUDIT_JOB and ci.yml together still fails.
    job = yaml.safe_load((REPO / CI).read_text())["jobs"][AUDIT]
    assert job["runs-on"] == RUNNER
    assert [s.get("run") for s in job["steps"]] == [FETCH, PYTHON_CHECK, VENV, RUN]
    assert [s.get("env") for s in job["steps"]] == [TOKEN_ENV, None, None, TOKEN_ENV]
    assert not any("uses" in s for s in job["steps"])
    assert _module(REPO).AUDIT_JOB == job
    # Every other job keeps its actions; only this one has none.
    others = [j for jid, j in yaml.safe_load((REPO / CI).read_text())["jobs"].items() if jid != AUDIT]
    assert any("uses" in s for j in others for s in j.get("steps", []))


@pytest.mark.parametrize("change", [
    {"run": "zizmor --offline .github/workflows"},
    {"run": "zizmor -o .github/workflows"},
    {"run": f"{ZIZMOR} .github/workflows || {ZIZMOR} --offline .github/workflows\n"},
    {"run": f"{ZIZMOR} --no-online-audits .github/workflows\n"},
    {"run": f"{ZIZMOR} --no-ignores --collect=all --strict-collection .github\n"},
    {"run": f"{ZIZMOR} --no-config --collect=all --strict-collection .github\n"},
    {"run": f"{ZIZMOR} --no-config --no-ignores --strict-collection .github\n"},
    {"run": f"{ZIZMOR} --no-config --no-ignores --collect=all --strict-collection .github/workflows\n"},
    {"run": f"{ZIZMOR} --no-config --no-ignores --collect=all .github\n"},
    {"env": {}},
    {"env": {"GH_TOKEN": "${{ github.token }}", "ZIZMOR_OFFLINE": "true"}},
    {"env": {"GH_TOKEN": "${{ github.token }}", "ZIZMOR_NO_ONLINE_AUDITS": "true"}},
    {"env": {"GH_TOKEN": "${{ secrets.ADMIN_TOKEN }}"}},
    {"continue-on-error": True},
    {"if": "false"},
], ids=["offline", "offline-short", "fallback", "no-online-audits", "config-read", "ignores-honoured",
        "gitignore-honoured", "workflows-only", "unparsable-skipped", "no-token", "zizmor-offline-env",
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


@pytest.mark.parametrize("key, value", [("runs-on", "self-hosted"), ("runs-on", "ubuntu-latest"),
                                        ("runs-on", "ubuntu-22.04"), ("timeout-minutes", 300)])
def test_a_job_key_off_the_template_is_reported(audit, key, value):
    # ubuntu-latest moves to a new image, and its python3, when GitHub says so; the runner is named.
    def other(job):
        job[key] = value

    assert audit(other) == [TEMPLATE.format(key)]


CHECKOUT = {"uses": "actions/checkout@" + "0" * 40, "with": {"persist-credentials": False}}
SETUP = {"uses": "actions/setup-python@" + "0" * 40, "with": {"python-version": "3.12"}}


@pytest.mark.parametrize("at, step, where", [
    (0, CHECKOUT, "step 1"),
    (1, SETUP, "step 2"),
    (3, {"uses": "example/tool@" + "0" * 40}, "step 4"),
    (None, CHECKOUT, "step 1"),
], ids=["checkout-first", "setup-python", "any-action", "checkout-in-place-of-the-fetch"])
def test_an_action_before_zizmor_is_reported(audit, at, step, where):
    # An action pinned to an impostor commit runs before zizmor and could put a zizmor of its own on the path.
    def action(job):
        if at is None:
            job["steps"][0] = dict(step)
        else:
            job["steps"].insert(at, dict(step))

    assert audit(action) == [TEMPLATE.format(where)]


@pytest.mark.parametrize("index, change", [
    (0, {"run": FETCH.replace("git checkout -q --detach FETCH_HEAD", "git checkout -q FETCH_HEAD")}),
    (0, {"run": FETCH.replace("git init -q\n", "git init -q\ngit config http.extraheader \"AUTHORIZATION: basic"
                                               " $(printf 'x-access-token:%s' \"$GH_TOKEN\" | base64)\"\n")}),
    (0, {"run": "set -x\n" + FETCH}),
    (0, {"run": FETCH.replace("--depth=1 ", "")}),
    (0, {"env": {}}),
    (1, {"run": "true\n"}),
    (1, {"env": TOKEN_ENV}),
    (2, {"env": TOKEN_ENV}),
    (2, {"run": VENV.replace("--require-hashes ", "")}),
], ids=["no-detach", "token-in-git-config", "trace", "full-history", "fetch-no-token", "no-python-check",
        "token-to-python-check", "token-to-install", "install-unhashed"])
def test_a_changed_fetch_check_or_install_step_is_reported(audit, index, change):
    def soften(job):
        step = job["steps"][index]
        step.update(change)
        if change.get("env") == {}:
            step.pop("env")

    assert audit(soften) == [TEMPLATE.format(f"step {index + 1}")]


def _git_env(tmp_path: Path) -> dict[str, str]:
    """git as a clean runner has it: no system or global config but the one written here, no hook's GIT_DIR."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"HOME": str(tmp_path / "home"), "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": str(tmp_path / "gitconfig"), "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})
    return env


def _git(cwd: Path, env: dict[str, str], *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=STEP_SECONDS,
                          check=True).stdout.strip()


def _commit(work: Path, env: dict[str, str], name: str) -> str:
    (work / name).write_text(name)
    _git(work, env, "add", name)
    _git(work, env, "commit", "-q", "-m", name)
    return _git(work, env, "rev-parse", "HEAD")


@pytest.fixture
def origin(tmp_path):
    """A repository served the way github.com serves this one: main, and a pull request's merge commit held only under
    refs/pull/1/merge. https://github.com/<owner>/<repo> is rewritten to it, and git logs each command line it runs."""
    env = _git_env(tmp_path)
    (tmp_path / "home").mkdir()
    work = tmp_path / "work"
    work.mkdir()
    _git(work, env, "init", "-q", "-b", "main")
    main = _commit(work, env, "main.txt")
    _git(work, env, "checkout", "-q", "-b", "feature")
    _commit(work, env, "feature.txt")
    _git(work, env, "checkout", "-q", "main")
    _git(work, env, "merge", "-q", "--no-ff", "--no-edit", "feature")
    merge = _git(work, env, "rev-parse", "HEAD")
    _git(work, env, "reset", "-q", "--hard", main)
    _git(work, env, "update-ref", "refs/pull/1/merge", merge)
    _git(work, env, "branch", "-q", "-D", "feature")
    served = tmp_path / "served.git"
    _git(tmp_path, env, "clone", "-q", "--mirror", str(work), str(served))
    _git(served, env, "config", "uploadpack.allowReachableSHA1InWant", "true")
    (tmp_path / "gitconfig").write_text(f'[url "file://{served}"]\n\tinsteadOf = https://github.com/owner/repo\n\tinsteadOf = https://github.com/\n')
    real = shutil.which("git")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/git").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> "{tmp_path}/argv.log"\nexec "{real}" "$@"\n')
    (tmp_path / "bin/git").chmod(0o755)
    env["PATH"] = f"{tmp_path / 'bin'}{os.pathsep}{env['PATH']}"
    return {"env": env, "main": main, "merge": merge, "root": tmp_path}


def _run_step(script: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
    # GitHub runs a bash step as bash --noprofile --norc -eo pipefail {0}.
    return subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=STEP_SECONDS, check=False)


@pytest.mark.parametrize("event, sha", [("pull_request", "merge"), ("schedule", "main"), ("workflow_dispatch", "main")])
def test_the_fetch_step_checks_out_the_commit_ci_runs_on(origin, event, sha):
    # On pull_request GITHUB_SHA is the merge commit GitHub keeps under refs/pull/<n>/merge, on no branch; in the daily
    # run and a run by hand it is main's head. Either is fetched alone, by its SHA, and checked out detached.
    job = yaml.safe_load((REPO / CI).read_text())["jobs"][AUDIT]
    step = job["steps"][0]
    want = origin[sha]
    ws = origin["root"] / "workspace"
    ws.mkdir()
    env = {**origin["env"], **{k: v.replace("${{ github.token }}", FAKE_TOKEN) for k, v in step["env"].items()},
           "GITHUB_REPOSITORY": "owner/repo", "GITHUB_SHA": want, "GITHUB_EVENT_NAME": event}
    ran = _run_step(step["run"], ws, env)
    assert ran.returncode == 0, ran.stdout + ran.stderr
    assert _git(ws, env, "rev-parse", "HEAD") == want
    assert subprocess.run(["git", "symbolic-ref", "-q", "HEAD"], cwd=ws, env=env, check=False).returncode != 0
    assert _git(ws, env, "rev-list", "--count", "HEAD") == "1"
    assert (ws / "feature.txt").exists() == (sha == "merge")
    # The token went out once, as the fetch's basic auth header, and is nowhere in the step's output or the clone.
    argv = (origin["root"] / "argv.log").read_text().splitlines()
    headers = [a for a in argv if a.startswith("http.extraheader=")]
    assert len(headers) == 1
    assert base64.b64decode(headers[0].split("basic ", 1)[1]).decode() == f"x-access-token:{FAKE_TOKEN}"
    assert FAKE_TOKEN not in ran.stdout + ran.stderr
    encoded = headers[0].split("basic ", 1)[1]
    for path in (ws / ".git").rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert FAKE_TOKEN.encode() not in data and encoded.encode() not in data, path
    assert "extraheader" not in _git(ws, env, "config", "--list", "--show-origin")


@pytest.mark.parametrize("name, value", [("GITHUB_SHA", None), ("GITHUB_SHA", ""), ("GITHUB_REPOSITORY", None),
                                         ("GITHUB_REPOSITORY", "")],
                         ids=["sha-unset", "sha-empty", "repository-unset", "repository-empty"])
def test_the_fetch_step_fails_without_a_commit_or_repository_to_fetch(origin, name, value):
    # With GITHUB_SHA empty the refspec is a bare +, which fetches the remote's HEAD and exits 0, so main would be
    # audited in place of the commit under test; with GITHUB_REPOSITORY empty the URL names no repository. The served
    # repository answers for https://github.com/ too, so only the step's own check stops either fetch.
    step = yaml.safe_load((REPO / CI).read_text())["jobs"][AUDIT]["steps"][0]
    ws = origin["root"] / "workspace"
    ws.mkdir()
    env = {**origin["env"], "GH_TOKEN": FAKE_TOKEN, "GITHUB_REPOSITORY": "owner/repo", "GITHUB_SHA": origin["merge"]}
    if value is None:
        env.pop(name)
    else:
        env[name] = value
    ran = _run_step(step["run"], ws, env)
    assert ran.returncode != 0, ran.stdout + ran.stderr
    head = subprocess.run(["git", "rev-parse", "-q", "--verify", "HEAD"], cwd=ws, env=env, capture_output=True,
                          text=True, check=False)
    assert head.returncode != 0 and origin["main"] not in head.stdout
    assert not (ws / ".git/FETCH_HEAD").exists()

def _python_check(tmp_path: Path, version: str | None, header: bool = True) -> subprocess.CompletedProcess:
    """The python3 check step, with a python3 on the path that reports `version`, or fails when it is None."""
    job = yaml.safe_load((REPO / CI).read_text())["jobs"][AUDIT]
    (tmp_path / "scripts").mkdir()
    text = (REPO / "scripts/requirements.txt").read_text()
    if not header:
        text = re.sub(r"(?m)^# Hashed for Python .*\n", "", text)
    (tmp_path / "scripts/requirements.txt").write_text(text)
    (tmp_path / "bin").mkdir()
    body = f"echo {version}" if version else "exit 127"
    (tmp_path / "bin/python3").write_text(f"#!/bin/sh\n{body}\n")
    (tmp_path / "bin/python3").chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    return _run_step(job["steps"][1]["run"], tmp_path, env)


def test_the_python_check_passes_the_python_requirements_txt_is_hashed_for(tmp_path):
    want = re.search(r"(?m)^# Hashed for Python (\d+\.\d+) ", (REPO / "scripts/requirements.txt").read_text())
    assert want, "scripts/requirements.txt names no Python it is hashed for"
    ran = _python_check(tmp_path, want.group(1))
    assert ran.returncode == 0, ran.stdout + ran.stderr


@pytest.mark.parametrize("version, header", [("3.11", True), ("3.13", True), ("3.1", True), (None, True),
                                             ("3.12", False)],
                         ids=["older", "newer", "prefix", "no-python3", "no-header"])
def test_the_python_check_fails_closed_on_another_python(tmp_path, version, header):
    ran = _python_check(tmp_path, version, header)
    assert ran.returncode != 0, ran.stdout + ran.stderr


def test_requirements_txt_names_the_python_every_ci_job_sets_up():
    # The other jobs install scripts/requirements.txt under setup-python; the version they ask for is the one it names.
    want = re.search(r"(?m)^# Hashed for Python (\d+\.\d+) ", (REPO / "scripts/requirements.txt").read_text())
    jobs = yaml.safe_load((REPO / CI).read_text())["jobs"].values()
    asked = {str(s["with"]["python-version"]) for j in jobs for s in j.get("steps", [])
             if str(s.get("uses", "")).startswith("actions/setup-python@")}
    assert want and asked == {want.group(1)}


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


@pytest.mark.parametrize("name", ["zizmor.yml", "zizmor.yaml", ".github/zizmor.yml", ".github/zizmor.yaml",
                                  "docs/zizmor.yml", ".github/Zizmor.YML"])
def test_a_tracked_zizmor_config_file_is_reported(audit, name):
    # --no-config already keeps zizmor from reading one; refusing the file keeps a later run line from finding it.
    (audit.root / name).parent.mkdir(parents=True, exist_ok=True)
    (audit.root / name).write_text("rules:\n  impostor-commit:\n    disable: true\n")
    gitrepo.stage(audit.root, name)
    assert audit() == [CONFIG.format(name, AUDIT)]


def test_an_untracked_zizmor_config_file_is_not_the_tree_ci_audits(audit):
    (audit.root / "zizmor.yml").write_text("rules: {}\n")
    assert audit() == []


def test_a_file_that_only_starts_like_a_zizmor_config_passes(audit):
    (audit.root / "docs").mkdir()
    (audit.root / "docs/zizmor.yml.md").write_text("# notes\n")
    gitrepo.stage(audit.root, "docs/zizmor.yml.md")
    assert audit() == []


def test_a_non_mapping_audit_job_is_reported_as_missing(audit):
    path = audit.root / CI
    doc = yaml.safe_load(path.read_text())
    doc["jobs"][AUDIT] = "zizmor"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    assert audit() == [f"{CI}: no {AUDIT} job; it audits the workflows with zizmor, online"]


@pytest.mark.parametrize("text", ["", "[]\n", "jobs: []\n"])
def test_a_ci_yml_with_no_jobs_mapping_is_reported_as_missing_the_job(audit, text):
    (audit.root / CI).write_text(text)
    assert audit() == [f"{CI}: no {AUDIT} job; it audits the workflows with zizmor, online"]


def test_audit_steps_that_are_not_a_list_are_reported(audit):
    def mapping(job):
        job["steps"] = {"run": RUN}

    assert audit(mapping) == [TEMPLATE.format("step 1")]


def test_check_repo_reports_a_softened_audit_job(audit, capsys):
    # run() itself, with every other check stood down, so the one error printed is this check's.
    mod = _module(audit.root)
    for name in [n for n in vars(mod) if n.startswith("check_") and n != "check_workflow_audit"]:
        setattr(mod, name, lambda *args, **kwargs: None)
    path = audit.root / CI
    doc = yaml.safe_load(path.read_text())
    _audit_step(doc["jobs"][AUDIT])["run"] = "zizmor --offline .github/workflows"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    assert mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert f"error: {TEMPLATE.format('step 4')}" in out.splitlines()
    assert "1 errors, 0 warnings" in out


@pytest.mark.parametrize("name", [".github/workflows/x.yml", ".github/actions/setup/action.yml",
                                  ".github/action.yaml", ".github/a/b/c/action.yml"])
def test_an_unpinned_action_in_a_workflow_or_a_composite_action_is_reported(tmp_path, name):
    # zizmor audits all of .github, composite actions too, and every uses: there is pinned to a full commit SHA.
    (tmp_path / name).parent.mkdir(parents=True)
    (tmp_path / name).write_text("runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n")
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, name)
    errors: list[str] = []
    _module(tmp_path).check_workflows(errors)
    assert errors == [f"{name}:4: 'actions/checkout@v4' is not pinned to a commit SHA"]


def test_a_pinned_composite_action_passes(tmp_path):
    name = ".github/actions/setup/action.yml"
    (tmp_path / name).parent.mkdir(parents=True)
    (tmp_path / name).write_text(f"runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@{'0' * 40}\n")
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, name)
    errors: list[str] = []
    _module(tmp_path).check_workflows(errors)
    assert errors == []
