"""scripts/audit_workflows.py: every workflow rule scripts/check_repo.py runs on the repository's own .github runs on a
.github folder given by path, with this checkout's checks.

A pull request that edits ci.yml and scripts/check_repo.py together passes its own repo-checks, since that job runs the
checker the pull request brings. audit_workflows reads a .github folder kept apart from the checkout as data and holds
it to the checkout's rules, the same functions check_repo calls, so a guard can audit a pull request's workflows with
main's copy of the checks (CI from main).
"""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import childenv
import gitrepo
import pytest
import textstore
import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import tracked  # noqa: E402

CI = ".github/workflows/ci.yml"
SCRIPT = REPO / "scripts" / "audit_workflows.py"
SHARD_RUN = "python -m pytest -q -n auto --dist worksteal --durations=30"


def _module():
    spec = importlib.util.spec_from_file_location("audit_workflows_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    textstore.keep(mod.check_repo)
    return mod


def _github_names():
    return [n for n in tracked.files(REPO) if n.startswith(".github/")]


def _copy_github(to: Path) -> Path:
    """The tracked files of this repository's .github, copied under `to`/.github, which no git repository holds."""
    for name in _github_names():
        (to / name).parent.mkdir(parents=True, exist_ok=True)
        (to / name).write_bytes((REPO / name).read_bytes())
    return to / ".github"


def _shard_modules(doc, shard):
    step = next(s for s in doc["jobs"][shard]["steps"] if "-m pytest" in str(s.get("run", "")))
    return step["run"].split()[len(SHARD_RUN.split()):]


@pytest.fixture
def pr(tmp_path):
    """A copy of the real .github outside any repository; `audit(edit)` lets `edit` change its loaded ci.yml, then
    audits the copy with the rest of the files read from this repository."""
    github = _copy_github(tmp_path / "pr")
    mod = _module()

    def audit(edit=None, repo_root=None):
        if edit:
            path = github / "workflows/ci.yml"
            doc = yaml.safe_load(path.read_text())
            edit(doc)
            path.write_text(yaml.safe_dump(doc, sort_keys=False))
        return mod.audit(github, repo_root)

    audit.github = github
    return audit


def test_the_real_github_folder_reports_nothing():
    assert _module().audit(REPO / ".github") == []


def test_the_command_on_the_real_github_folder_exits_0():
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    run = subprocess.run([sys.executable, str(SCRIPT), "--workflows", str(REPO / ".github")], capture_output=True,
                         text=True, timeout=600, check=False, cwd=REPO, env=env)
    assert (run.returncode, run.stdout.strip().splitlines()[-1:]) == (0, ["0 errors"]), run.stdout + run.stderr


def test_a_copy_of_the_real_github_folder_outside_the_repository_reports_nothing(pr):
    assert pr() == []
    assert pr(lambda doc: None) == []  # loaded and written back as YAML, as every edit below is


def test_a_dropped_shard_is_reported(pr):
    def drop(doc):
        drop.modules = _shard_modules(doc, "unit-3")
        del doc["jobs"]["unit-3"]
        doc["jobs"]["policy"]["needs"].remove("unit-3")

    errors = pr(drop)
    for name in drop.modules:
        assert (f"{name}: no unit test shard in {CI} runs it; add it to the list of one shard the policy job needs"
                in errors), name
    assert any(e.startswith("ci.yml: the first step of the policy job must be exactly this") for e in errors), errors


def test_a_renamed_policy_job_is_reported(pr):
    def rename(doc):
        doc["jobs"] = {("gate" if k == "policy" else k): v for k, v in doc["jobs"].items()}

    assert f"{CI}: the policy job needs no unit test shard, so no job runs the unit tests" in pr(rename)


def test_a_job_level_permission_is_reported(pr):
    def grant(doc):
        doc["jobs"]["repo-checks"]["permissions"] = {"contents": "read"}

    assert ("ci.yml: the repo-checks job sets permissions; no job does, so each keeps the workflow's contents: read"
            in pr(grant))


def test_a_shard_that_strays_from_its_template_is_reported(pr):
    def stray(doc):
        step = next(s for s in doc["jobs"]["unit-2"]["steps"] if s.get("id") == "pytest")
        step["env"]["KNIGHT_SHARD_COUNT"] = "0"

    assert any(e.startswith(f"{CI}: shard unit-2 differs from the shard template at step 7") for e in pr(stray))


def test_a_changed_setup_step_in_the_policy_job_is_reported(pr):
    def soften(doc):
        step = next(s for s in doc["jobs"]["policy"]["steps"] if str(s.get("name", "")).startswith("Check the OPA"))
        step["run"] = "true\n"

    assert any("differs from the setup each shard copies" in e for e in pr(soften))


def test_a_changed_workflow_audit_job_is_reported(pr):
    def offline(doc):
        doc["jobs"]["workflow-audit"]["steps"][-1]["run"] = doc["jobs"]["workflow-audit"]["steps"][-1]["run"].replace(
            "zizmor\" ", "zizmor\" --offline ", 1)

    assert any(e.startswith(f"{CI}: the workflow-audit job differs from its template at step 4") for e in pr(offline))


HELD = ("policy", "repo-checks", "secrets")


@pytest.fixture
def held(tmp_path):
    """`held(edit)`: what check_held_jobs alone finds once `edit` changed the loaded ci.yml, of which only the three jobs are kept, since
    the other jobs are not read and take longer to write out. `held.mod` is the audit module, `held.jobs` the three jobs as they stand."""
    import copy

    mod = _module()
    path = tmp_path / ".github/workflows/ci.yml"
    path.parent.mkdir(parents=True)
    whole = yaml.safe_load((REPO / CI).read_text(encoding="utf-8"))
    whole["jobs"] = {name: whole["jobs"][name] for name in HELD}

    def found(edit=lambda doc: None):
        doc = copy.deepcopy(whole)
        edit(doc)
        path.write_text(yaml.safe_dump(doc, sort_keys=False))
        errors = []
        mod.check_repo.check_held_jobs(errors, mod.facts.Tree(REPO, tmp_path / ".github"))
        return errors

    found.mod, found.jobs = mod, whole["jobs"]
    return found


@pytest.mark.parametrize("change, says", [
    ({"steps": [{"run": "true"}]}, "the {job} job differs from the steps held for it at 'actions/checkout', where a step of the shape "),
    ({"steps": []}, "the {job} job differs from the steps held for it at 'actions/checkout', which is gone; "),
    ({"if": False}, "the {job} job sets if; "), ({"continue-on-error": True}, "the {job} job sets continue-on-error; "),
    ({"env": {"BASH_ENV": "x"}, "defaults": {"run": {"shell": "true {0}"}}}, "the {job} job sets defaults, env; "),
    ({"runs-on": "self-hosted"}, "the {job} job runs on self-hosted; it runs on ubuntu-24.04"),
], ids=["another-step", "no-step", "skipped", "may-fail", "env-and-shell", "another-runner"])
def test_a_required_job_that_is_emptied_skipped_or_may_fail_is_reported(held, change, says):
    for job in HELD[1:]:
        [said] = held(lambda doc, job=job: doc["jobs"][job].update(change))
        assert said.startswith(f"{CI}: {says.format(job=job)}")


def test_the_audit_main_runs_on_a_pull_request_reports_an_emptied_secret_scan(pr):
    found = pr(lambda doc: doc["jobs"]["secrets"].update(steps=[{"run": "true"}]))
    assert [e for e in found if e.startswith(f"{CI}: the secrets job differs from the steps held for it at ")], found


def test_a_required_job_that_is_gone_is_reported(held):
    for job in HELD:
        [said] = held(lambda doc, job=job: doc["jobs"].pop(job))
        assert said.startswith(f"{CI}: no {job} job; it is a required check")


@pytest.mark.parametrize("job", HELD)
def test_every_step_of_a_required_job_is_held_by_itself(held, job):
    """One step gone, one that may fail, one that is skipped, one whose run line ends well whatever it did, and one put before it, which
    could change what it runs. The policy job's first step is scripts/facts.py gate_errors' to hold."""
    assert held() == []
    for n in range(1 if job == "policy" else 0, len(held.jobs[job]["steps"])):
        edits = [lambda steps, n=n: steps.pop(n), lambda steps, n=n: steps[n].update({"continue-on-error": True}),
                 lambda steps, n=n: steps[n].update({"if": "false"}), lambda steps, n=n: steps.insert(n, {"run": "echo /tmp/mine >> $GITHUB_PATH"})]
        if "run" in held.jobs[job]["steps"][n]:
            edits.append(lambda steps, n=n: steps[n].update(run=steps[n]["run"] + " || true"))
        for edit in edits:
            [said] = held(lambda doc, edit=edit: edit(doc["jobs"][job]["steps"]))
            assert said.startswith(f"{CI}: the {job} job differs from the steps held for it at "), (n, said)


def test_a_step_added_behind_the_last_one_is_reported(held):
    [said] = held(lambda doc: doc["jobs"]["secrets"]["steps"].append({"run": "true"}))
    assert "the secrets job differs from the steps held for it at its end, where 1 more stand" in said


def test_a_version_bump_of_a_held_step_needs_no_change_on_main_first(held):
    """What Dependabot and a release bump move: an action's commit, a release's number and SHA-256. A tag in a commit's place is another step."""
    moved = []

    def bump(doc):
        for job in ("repo-checks", "secrets"):
            for step in doc["jobs"][job]["steps"]:
                was = repr(step)
                if step.get("uses", "").startswith("actions/checkout@"):
                    step["uses"] = "actions/checkout@" + "a" * 40
                if "go-version" in step.get("with", {}):
                    step["with"]["go-version"] = "1.99.1"
                if "' go1." in step.get("run", ""):
                    step["run"] = "go version | grep -F ' go1.99.1 '"
                if "SHA256" in step.get("env", {}):
                    step["env"] = {"VERSION": "9.0.1", "SHA256": "b" * 64}
                moved.append(repr(step) != was)

    assert held(bump) == [] and sum(moved) == 5
    [said] = held(lambda doc: doc["jobs"]["secrets"]["steps"][0].update(uses="actions/checkout@v9"))
    assert "the secrets job differs from the steps held for it at 'actions/checkout'" in said


def test_a_job_may_take_either_of_two_held_shapes_while_a_step_is_changed(held, monkeypatch):
    """The three pull requests of docs/maintenance.md: main first holds both shapes, then ci.yml moves, then main drops the old one."""
    table = held.mod.check_repo.HELD_JOBS
    [old] = table["secrets"]
    monkeypatch.setitem(table, "secrets", (old, old[:-1]))
    assert [len(held(lambda doc, n=n: doc["jobs"]["secrets"].update(steps=doc["jobs"]["secrets"]["steps"][:n]))) for n in (5, 4, 3)] == [0, 0, 1]


def test_the_name_beside_each_held_shape_is_its_steps_own(held):
    for job, shapes in held.mod.check_repo.HELD_JOBS.items():
        steps = held.jobs[job]["steps"][1 if job == "policy" else 0:]
        names = [step.get("name") or step.get("uses", "").split("@")[0] or step["run"].strip() for step in steps]
        assert names in [[name for name, _ in shape] for shape in shapes], job


def test_every_required_job_is_held_by_one_of_the_rules(held):
    """A new required job is held by a rule of its own, or a pull request could empty it unseen."""
    required = set(held.mod.facts.required_jobs(yaml.safe_load((REPO / CI).read_text(encoding="utf-8"))))
    others = {job for job in required if job != "lab" and not job.startswith("lab-")}
    assert others == {*HELD, "workflow-audit"} == {*held.mod.check_repo.HELD_JOBS, held.mod.check_repo.AUDIT}


def test_an_unpinned_action_in_any_workflow_is_reported(pr):
    path = pr.github / "workflows/tool-freshness.yml"
    text = path.read_text()
    first = next(line for line in text.splitlines() if "uses: actions/checkout@" in line)
    path.write_text(text.replace(first, first.split("@")[0] + "@v7", 1))
    n = text.splitlines().index(first) + 1
    assert f".github/workflows/tool-freshness.yml:{n}: 'actions/checkout@v7' is not pinned to a commit SHA" in pr()


def test_another_workflow_with_a_required_checks_name_is_reported(pr):
    (pr.github / "workflows/other.yml").write_text(
        "name: other\non: push\npermissions:\n  contents: read\njobs:\n  policy:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - run: \"true\"\n")
    assert any(e.startswith(".github/workflows/other.yml: the policy job could report its check as policy") for e in pr())


@pytest.mark.parametrize("name, says", [
    ("zizmor.yml", "a zizmor config file, which could switch an audit off"),
    ("workflows/ZIZMOR.yaml", "a zizmor config file, which could switch an audit off"),
    (".semgrepignore", "a .semgrepignore file, which takes files out of the policy job's Semgrep scan"),
])
def test_a_refused_file_in_the_github_folder_is_reported(pr, name, says):
    (pr.github / name).write_text("rules: {}\n")
    assert any(e.startswith(f".github/{name}: {says}") for e in pr()), pr()


def test_a_symbolic_link_in_the_github_folder_stops_the_audit(pr, tmp_path):
    (tmp_path / "outside.yml").write_text("on: push\n")
    os.symlink(tmp_path / "outside.yml", pr.github / "workflows/linked.yml")
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    run = subprocess.run([sys.executable, str(SCRIPT), "--workflows", str(pr.github)], capture_output=True, text=True,
                         timeout=600, check=False, cwd=REPO, env=env)
    assert run.returncode == 1
    assert "error: .github/workflows/linked.yml: a symbolic link" in run.stdout, run.stdout + run.stderr


def test_the_command_reports_a_finding_and_exits_1(pr):
    (pr.github / "zizmor.yml").write_text("rules: {}\n")
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    run = subprocess.run([sys.executable, str(SCRIPT), "--workflows", str(pr.github)], capture_output=True, text=True,
                         timeout=600, check=False, cwd=REPO, env=env)
    assert run.returncode == 1
    assert run.stdout.strip().splitlines()[-2:][0].startswith("error: .github/zizmor.yml: a zizmor config file")
    assert run.stdout.strip().splitlines()[-1] == "1 errors"


def test_a_missing_github_folder_exits_1(tmp_path):
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    run = subprocess.run([sys.executable, str(SCRIPT), "--workflows", str(tmp_path / "none")], capture_output=True,
                         text=True, timeout=600, check=False, cwd=REPO, env=env)
    assert run.returncode == 1 and "is not a folder" in run.stdout, run.stdout + run.stderr


def _copy_tracked(at: Path, where=lambda name: True) -> Path:
    """The tracked files of this repository that `where` accepts, copied under the git repository `at` and staged. The
    `git add` names their top folders, so what `at` held before is not hashed again."""
    names = [n for n in tracked.files(REPO) if where(n)]
    for name in names:
        (at / name).parent.mkdir(parents=True, exist_ok=True)
        (at / name).write_bytes((REPO / name).read_bytes())
    gitrepo.stage(at, *sorted({n.split("/")[0] for n in names}))
    return at


@pytest.fixture(scope="module")
def root_template(tmp_path_factory):
    """The tree `root` copies, built once per worker: every tracked file of this repository outside .github, copied and
    staged in a git repository. Its one `git add` hashes the whole tree (48 MB), which took 1.2 to 1.9 s alone and
    outran the 60 s gitrepo then gave in a whole suite's disk stall (cause e), so it is built under the 600 s a hang
    guard gives, once, not under each test."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(gitrepo, "GIT_SECONDS", 600)
        return _copy_tracked(gitrepo.init(tmp_path_factory.mktemp("root-template") / "root"), lambda n: not n.startswith(".github/"))


@pytest.fixture
def root(tmp_path, root_template):
    """A git repository holding every tracked file of this one outside .github, the files the rules read beside the
    workflows. No .github folder, so every workflow comes from the folder given by --workflows. A copy of
    `root_template`, its git index with it, so a test that changes and stages its own files changes no other test's."""
    return Path(shutil.copytree(root_template, tmp_path / "root", symlinks=True))


@pytest.fixture
def whole(root):
    """`root` with this repository's own .github in it, staged: every tracked file, of which the test's own `git add`
    hashes .github alone."""
    return _copy_tracked(root, lambda n: n.startswith(".github/"))


@pytest.mark.parametrize("name", ["root", "whole"])
def test_the_root_copy_hashes_no_tree_under_its_own_test(tmp_path, monkeypatch, request, name):
    # Each test's root once copied the whole tree and ran one `git add .` over it under the 60 s of then,
    # which a whole suite's disk stall outran (two setup errors; 1.2 to 1.9 s alone). A git add under this
    # test's own folder is refused here, but for .github's: the copy it gets is a whole one all the same.
    real = gitrepo._git

    def no_add_here(at, *args):
        if "add" in args and args[-2:] != ("--", ".github") and Path(at).resolve().is_relative_to(tmp_path.resolve()):
            raise subprocess.TimeoutExpired(["git", "add"], gitrepo.GIT_SECONDS)
        return real(at, *args)

    monkeypatch.setattr(gitrepo, "_git", no_add_here)
    got = request.getfixturevalue(name)
    assert set(tracked.files(got)) == {n for n in tracked.files(REPO) if name == "whole" or not n.startswith(".github/")}


def test_the_test_modules_come_from_the_repo_root_given(pr, root):
    assert pr(repo_root=root) == []
    (root / "tests/test_only_in_this_root.py").write_text("")
    gitrepo.stage(root, "tests/test_only_in_this_root.py")
    assert pr(repo_root=root) == [f"tests/test_only_in_this_root.py: no unit test shard in {CI} runs it; add it to the"
                                  " list of one shard the policy job needs"]
    assert pr() == []  # without --repo-root the modules are this repository's


@pytest.mark.parametrize(("env", "says"), [
    ({}, None), ({"VERSION": "8.99.0", "SHA256": "a" * 64}, None),
    ({"VERSION": "8.9.1", "SHA256": "a" * 64}, "fetches gitleaks 8.9.1, and main's fetches "), ({"SHA256": "a" * 64}, "to another SHA-256 than main does"),
    ({"VERSION": "latest"}, "names no release number"), ({"VERSION": "<version>", "SHA256": "<sha256>"}, "names no release number"),
], ids=["as-main", "higher", "lower", "another-sum", "a-word", "the-shapes-own-words"])
def test_the_secret_scanner_is_no_older_than_mains(tmp_path, env, says):
    """The held shape of its step leaves the number and the sum out, so that a bump passes, and one back passed as well. 8.9.1 reads higher than 8.30.1 as text."""
    mod = _module()
    path = tmp_path / ".github/workflows/ci.yml"
    path.parent.mkdir(parents=True)
    doc = yaml.safe_load((REPO / CI).read_text(encoding="utf-8"))
    doc["jobs"] = {"secrets": doc["jobs"]["secrets"]}
    (step,) = [s for s in doc["jobs"]["secrets"]["steps"] if s.get("name") == mod.SCANNER_STEP]
    step["env"].update(env)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    found = mod.scanner_errors(mod.facts.Tree(REPO, tmp_path / ".github"))
    assert found == [] if says is None else len(found) == 1 and says in found[0], found


def test_the_audit_main_runs_reports_an_older_secret_scanner(pr):
    def older(doc):
        for step in doc["jobs"]["secrets"]["steps"]:
            if "VERSION" in (step.get("env") or {}):
                step["env"]["VERSION"] = "8.18.0"

    assert any("the secrets job fetches gitleaks 8.18.0, and main's fetches " in error for error in pr(older))

    def unnamed(doc):
        for step in doc["jobs"]["secrets"]["steps"]:
            if "VERSION" in (step.get("env") or {}):
                step["env"]["VERSION"] = "latest"

    # A step that names no number is of another shape, and is reported for that.
    assert any("the secrets job differs from the steps held for it" in error for error in pr(unnamed))


def test_the_floor_comes_from_the_repo_root_given(pr, root):
    floor = int((root / "scripts/ci-floor.toml").read_text().split("=")[1])
    (root / "scripts/ci-floor.toml").write_text(f"collected = {floor + 1}\n")
    errors = pr(repo_root=root)
    assert len(errors) == 1 and "first step" in errors[0] and f"-ge {floor + 1} ||" in errors[0], errors
    assert pr() == []


def test_a_workflow_the_folder_lacks_is_not_read_from_the_repository(pr):
    # The folder stands in for the whole of .github: a workflow it deleted is gone, not taken from this repository.
    (pr.github / "workflows/tool-freshness.yml").unlink()
    assert pr() == []
    (pr.github / "workflows/ci.yml").unlink()
    assert f"{CI}: missing or not tracked; its shard jobs run the unit tests" in pr()


def test_the_repositorys_own_github_folder_is_read_as_git_tracks_it(whole):
    # Given the .github of the repo root itself, the audit reads it as check_repo does, so an untracked draft beside
    # the tracked workflows is never read.
    at = whole
    (at / ".github/zizmor.yml").write_text("rules: {}\n")
    assert _module().audit(at / ".github", at) == []
    gitrepo.stage(at, ".github/zizmor.yml")
    assert [e.split(":")[0] for e in _module().audit(at / ".github", at)] == [".github/zizmor.yml"]


def test_a_repo_root_that_is_no_git_repository_stops_the_audit(pr, tmp_path):
    (tmp_path / "plain").mkdir()
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    run = subprocess.run([sys.executable, str(SCRIPT), "--workflows", str(pr.github), "--repo-root",
                          str(tmp_path / "plain")], capture_output=True, text=True, timeout=600, check=False, cwd=REPO, env=env)
    assert run.returncode == 1 and "error: git ls-files failed" in run.stdout, run.stdout + run.stderr


def test_check_repo_reports_the_same_findings_on_the_same_tree(whole):
    """One source: check_repo's own functions, on a git repository holding the edited tree, find what the audit
    finds on it."""
    spec = importlib.util.spec_from_file_location("check_repo_beside_audit", REPO / "scripts" / "check_repo.py")
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)  # with no store (tests/textstore.py), so its answers are its own
    at = whole
    doc = yaml.safe_load((at / CI).read_text())
    # A lab-list finding (a live module on no lab job) and a shard finding (a deleted shard), both read by the audit
    # and by check_repo. A lab job shape change would short-circuit check_lab_list before the partition, so the planted
    # lab-list finding is the dropped module, not a job-key change.
    del doc["jobs"]["unit-1"]
    lab = next(s for s in doc["jobs"]["lab"]["steps"] if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")
    lab["run"] = lab["run"].replace(" tests/test_graph.py", "")  # a module still on lab after the lab-2 split
    (at / CI).write_text(yaml.safe_dump(doc, sort_keys=False))
    _plant_hook(at)
    gitrepo.stage(at, CI, "tests/hook_helper.py")
    check_repo.ROOT = at
    found: list[str] = []
    for check in (check_repo.check_workflows, check_repo.check_shards, check_repo.check_workflow_audit, check_repo.check_held_jobs,
                  check_repo.check_semgrepignore, check_repo.check_lab_list, check_repo.check_test_hooks,
                  check_repo.check_opa_versions, check_repo.check_pins, check_repo.check_workflow_guard):
        check(found)
    assert any("tests/test_graph.py: holds a KNIGHT_LAB_TESTS marker but no lab job" in e for e in found) and any("pytest_runtest_call" in e for e in found), found
    assert sorted(_module().audit(at / ".github", at)) == sorted(found)


# The rules that read files outside .github too (CI from main): each finds a violation planted in
# a copy, read from the copy it is handed, while the same rule on this repository finds nothing.


def _real(check_name):
    spec = importlib.util.spec_from_file_location(f"check_repo_real_{check_name}", REPO / "scripts" / "check_repo.py")
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    errors: list[str] = []
    getattr(textstore.keep(check_repo), check_name)(errors)
    return errors


def _plant_hook(at: Path) -> str:
    (at / "tests/hook_helper.py").write_text("def pytest_runtest_call(item):\n    return None\n")
    return "tests/hook_helper.py:1: defines pytest_runtest_call"


def _lab_step(doc):
    return next(s for s in doc["jobs"]["lab"]["steps"] if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")


def test_a_live_module_the_lab_job_drops_is_reported(pr):
    assert _real("check_lab_list") == []

    def drop(doc):
        _lab_step(doc)["run"] = _lab_step(doc)["run"].replace(" tests/test_graph.py", "")  # on lab after the split

    assert any(e.startswith("tests/test_graph.py: holds a KNIGHT_LAB_TESTS marker but no lab job's live test step")
               for e in pr(drop)), pr(drop)


def test_the_live_markers_come_from_the_repo_root_given(pr, root):
    (root / "tests/test_zap.py").write_text("def test_nothing_live():\n    pass\n")
    gitrepo.stage(root, "tests/test_zap.py")
    # tests/test_zap.py runs in lab-4.
    assert (f"{CI}: the lab-4 job's live test step names tests/test_zap.py, which is not a tracked test module with a"
            " KNIGHT_LAB_TESTS marker") in pr(repo_root=root)


def test_a_pytest_report_hook_in_the_repo_root_given_is_reported(pr, root):
    assert _real("check_test_hooks") == []
    assert pr(repo_root=root) == []
    says = _plant_hook(root)
    gitrepo.stage(root, "tests/hook_helper.py")
    assert any(e.startswith(says) for e in pr(repo_root=root)), pr(repo_root=root)
    assert pr() == []  # without --repo-root the tests are this repository's


def test_another_opa_version_in_any_workflow_is_reported(pr):
    assert _real("check_opa_versions") == []
    sha = (pr.github / "workflows/ci.yml").read_text().split("uses: open-policy-agent/setup-opa@")[1].split()[0]
    (pr.github / "workflows/other.yml").write_text(
        "name: other\non: push\npermissions:\n  contents: read\njobs:\n  opa:\n    runs-on: ubuntu-latest\n"
        f"    steps:\n      - uses: open-policy-agent/setup-opa@{sha}\n        with:\n          version: 1.21.0\n")
    assert (".github/workflows/other.yml: job opa installs OPA 1.21.0 with setup-opa, and src/knight/opa.py VERSION"
            " is 1.23.0") in pr()


def test_the_opa_version_comes_from_the_repo_root_given(pr, root):
    opa = root / "src/knight/opa.py"
    opa.write_text(opa.read_text().replace('\nVERSION = "1.23.0"\n', '\nVERSION = "1.24.0"\n', 1))
    gitrepo.stage(root, "src/knight/opa.py")
    assert any(e.endswith("installs OPA 1.23.0 with setup-opa, and src/knight/opa.py VERSION is 1.24.0")
               for e in pr(repo_root=root)), pr(repo_root=root)


def test_an_unhashed_pip_install_in_any_workflow_is_reported(pr):
    assert _real("check_pins") == []
    (pr.github / "workflows/other.yml").write_text(
        "name: other\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - run: pip install requests\n")
    assert (".github/workflows/other.yml:9: pip install requests does not install with --require-hashes -r FILE, so"
            " pip takes whatever the package index serves") in pr()


def test_the_requirement_files_and_build_files_come_from_the_repo_root_given(pr, root):
    req = root / "requirements-dev.txt"
    req.write_text(req.read_text() + "planted==1.0\n")
    (root / "planted").mkdir()
    (root / "planted/Dockerfile").write_text("FROM example/planted:1.0\n")
    gitrepo.stage(root, "requirements-dev.txt", "planted/Dockerfile")
    errors = pr(repo_root=root)
    assert any("pip install --require-hashes -r requirements-dev.txt reads requirements-dev.txt, whose line" in e
               and "(planted==1.0) has no --hash=sha256:" in e for e in errors), errors
    assert any(e.startswith("planted/Dockerfile:1: example/planted:1.0 is not pinned by digest") for e in errors), errors
    assert any(e.startswith("planted/Dockerfile: the folder /planted is not under the docker entry") for e in errors)
