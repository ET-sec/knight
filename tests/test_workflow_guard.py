"""The workflow-guard workflow: GitHub runs it from main on every pull request, and it holds the pull request's files
to main's rules, with nothing from the pull request run (CI from main).

A pull request that edits ci.yml and scripts/check_repo.py together passes its own repo-checks job. Under
pull_request_target GitHub runs the workflow file on main, so the guard checks out main, writes every file of the pull
request's merge commit into a folder as data (git ls-tree, then git cat-file blob for each file), and runs main's
scripts/audit_workflows.py and main's zizmor on that folder. These tests hold the file to that shape, show that the
audit refuses a pull request whose own checker would pass it, and hold the rules that keep the guard the one workflow
with main's trust: check_repo pins it byte for byte, and no other workflow runs on pull_request_target or
workflow_run or takes its check's name.
"""

import ast
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import gitrepo
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import facts  # noqa: E402
import tracked  # noqa: E402

GUARD = REPO / ".github/workflows/workflow-guard.yml"
GUARD_NAME = ".github/workflows/workflow-guard.yml"
CI = ".github/workflows/ci.yml"
FLOOR = "scripts/ci-floor.toml"
CLEARED = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")


def _load(name):
    spec = importlib.util.spec_from_file_location(f"{name}_for_guard", REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git(at, *args, stdin=None):
    env = {k: v for k, v in os.environ.items() if k not in CLEARED}
    return subprocess.run(["git", "-C", str(at), *args], env=env, input=stdin, capture_output=True, text=True,
                          timeout=60, check=True).stdout.strip()


def _doc():
    return facts.load_yaml(GUARD.read_text(encoding="utf-8"), GUARD_NAME)


def _job():
    return _doc()["jobs"]["workflow-guard"]


def _runs():
    return [step["run"] for step in _job()["steps"]]


# The workflow file.


def test_the_file_is_the_constant_check_repo_holds_byte_for_byte():
    assert GUARD.read_bytes() == _load("check_repo").GUARD_WORKFLOW.encode("utf-8")


def test_it_runs_on_pull_request_target_with_the_default_types_and_no_filter():
    doc = _doc()
    assert doc[True] == {"pull_request_target": None}
    assert sorted(map(str, doc)) == ["True", "jobs", "name", "permissions"]


def test_its_token_is_contents_read_and_no_job_widens_it():
    doc = _doc()
    assert doc["permissions"] == {"contents": "read"}
    assert list(doc["jobs"]) == ["workflow-guard"]
    job = _job()
    assert sorted(job) == ["runs-on", "steps", "timeout-minutes"]
    assert job["runs-on"] == "ubuntu-24.04"


def test_no_action_runs_and_every_step_is_a_shell_step():
    assert "uses:" not in GUARD.read_text(encoding="utf-8")
    for step in _job()["steps"]:
        assert set(step) <= {"name", "env", "run"}, step


def test_the_token_is_in_the_fetch_steps_env_alone_and_no_secret_is_read():
    text = GUARD.read_text(encoding="utf-8")
    assert "secrets." not in text
    steps = _job()["steps"]
    assert [i for i, s in enumerate(steps) if "github.token" in str(s)] == [0]
    assert steps[0]["env"] == {"GH_TOKEN": "${{ github.token }}",
                               "PR_NUMBER": "${{ github.event.pull_request.number }}",
                               "PR_HEAD": "${{ github.event.pull_request.head.sha }}"}


def test_no_run_line_holds_an_expression():
    for run in _runs():
        assert "${{" not in run, run


def test_the_fetch_takes_mains_commit_and_the_merge_commit_alone_then_checks_out_main():
    fetch = _runs()[0]
    assert re.findall(r'"\+([^"]+)"', fetch) == ["${GITHUB_SHA:?}:refs/guard/main",
                                                 "refs/pull/${PR_NUMBER:?}/merge:refs/guard/pr"]
    assert fetch.count(" fetch ") == 1 and "http.extraheader" in fetch
    assert "git config" not in fetch
    assert fetch.rstrip().splitlines()[-1] == "git checkout -q --detach refs/guard/main"
    # A stale merge commit, from before the last push, is never audited: its second parent is the event's head.
    assert '"$head" = "${PR_HEAD:?}"' in fetch


# The first word of each line any step runs. The pull request's files lie under $RUNNER_TEMP/pr, and the copy zizmor
# reads under $RUNNER_TEMP/zizmor-input; none of these is a path there, and no shell or source runs a file.
LINE_STARTS = {"git", "for", "if", "fi", "done", "sleep", "echo", "exit", "python3", "mkdir", "cp", "rm",
               '"$RUNNER_TEMP/guard/bin/pip"', '"$RUNNER_TEMP/guard/bin/python"', '"$RUNNER_TEMP/guard/bin/zizmor"'}
PR_FILES = ("$RUNNER_TEMP/pr", "$RUNNER_TEMP/zizmor-input")


def _lines():
    return [line.strip() for run in _runs() for line in run.splitlines() if line.strip()]


def test_no_step_runs_a_path_under_the_pull_requests_files():
    for line in _lines():
        word = line.split()[0]
        assert word in LINE_STARTS or re.fullmatch(r"[a-z]+=\"\$\(.*", line), line
        if any(p in line for p in PR_FILES):
            assert word in {"mkdir", "cp", "rm", '"$RUNNER_TEMP/guard/bin/python"', '"$RUNNER_TEMP/guard/bin/zizmor"'}
            assert not re.search(r"[;&|`]|\$\(", line), line
            assert not any(line.split()[0].startswith(f'"{p}') for p in PR_FILES), line
    commands = re.findall(r"\$\((\S+)", " ".join(_runs()))
    assert set(commands) <= {"printf", "git", "sed", "python3"}, commands


def test_the_audit_is_mains_script_on_the_merge_commits_files():
    runs = _runs()
    assert runs[3] == ('"$RUNNER_TEMP/guard/bin/python" scripts/audit_workflows.py --commit refs/guard/pr'
                       ' --into "$RUNNER_TEMP/pr"\n')
    assert [r for r in runs if "audit_workflows" in r or "bin/python" in r] == [runs[3]]


def test_zizmor_reads_the_pull_requests_github_folder_without_this_file_alone():
    assert _runs()[4] == (
        'mkdir "$RUNNER_TEMP/zizmor-input"\n'
        'cp -R "$RUNNER_TEMP/pr/.github" "$RUNNER_TEMP/zizmor-input/.github"\n'
        'rm "$RUNNER_TEMP/zizmor-input/.github/workflows/workflow-guard.yml"\n'
        '"$RUNNER_TEMP/guard/bin/zizmor" --offline --no-config --no-ignores --collect=all --strict-collection'
        ' "$RUNNER_TEMP/zizmor-input/.github"\n')


def test_the_python_and_install_steps_are_the_workflow_audit_jobs():
    check_repo = _load("check_repo")
    runs = _runs()
    assert runs[1] == check_repo.AUDIT_PYTHON
    assert runs[2] == check_repo.AUDIT_VENV.replace("$RUNNER_TEMP/zizmor", "$RUNNER_TEMP/guard")


def test_the_workflow_audit_job_audits_github_without_this_file_alone():
    check_repo = _load("check_repo")
    step = next(s for s in check_repo.AUDIT_JOB["steps"] if s["run"] == check_repo.AUDIT_RUN)
    assert step["run"] == (
        'mkdir "$RUNNER_TEMP/audit"\n'
        'cp -R .github "$RUNNER_TEMP/audit/.github"\n'
        'rm "$RUNNER_TEMP/audit/.github/workflows/workflow-guard.yml"\n'
        '"$RUNNER_TEMP/zizmor/bin/zizmor" --no-config --no-ignores --collect=all --strict-collection'
        ' "$RUNNER_TEMP/audit/.github"\n')
    assert check_repo.AUDIT_JOB["steps"][-1] is step


# Writing a commit's files out as data.


def _repo(at):
    return gitrepo.init(at)


def _tree(at):
    return _git(at, "write-tree")


def _blob(at, text="x\n"):
    return _git(at, "hash-object", "-w", "--stdin", stdin=text)


def _tree_with(at, path, mode="100644", kind="blob", sha=None):
    """A tree holding one entry at `path`, made with git mktree, which takes names git add refuses."""
    *folders, name = path.split("/")
    tree = _git(at, "mktree", stdin=f"{mode} {kind} {sha or _blob(at)}\t{name}\n")
    for folder in reversed(folders):
        tree = _git(at, "mktree", stdin=f"040000 tree {tree}\t{folder}\n")
    return tree


def test_every_file_of_a_tree_is_written_out_as_data(tmp_path):
    at = _repo(tmp_path / "repo")
    (at / "a.txt").write_text("a\n")
    (at / "deep/er").mkdir(parents=True)
    (at / "deep/er/run.sh").write_text("#!/bin/sh\necho hi\n")
    gitrepo.stage(at, ".")
    _git(at, "update-index", "--chmod=+x", "deep/er/run.sh")
    into = tmp_path / "pr"
    names = _load("audit_workflows").extract(_tree(at), into, at)
    assert names == ["a.txt", "deep/er/run.sh"]
    assert (into / "a.txt").read_text() == "a\n"
    assert (into / "deep/er/run.sh").read_text() == "#!/bin/sh\necho hi\n"
    assert not os.access(into / "deep/er/run.sh", os.X_OK)
    assert list(facts.Folder(into).names()) == names


def test_a_symbolic_link_stops_the_writing_before_any_file(tmp_path):
    at = _repo(tmp_path / "repo")
    (at / "a.txt").write_text("a\n")
    (at / "link").symlink_to("a.txt")
    gitrepo.stage(at, ".")
    with pytest.raises(facts.FactError, match=r"^link: a symbolic link \(mode 120000\)"):
        _load("audit_workflows").extract(_tree(at), tmp_path / "pr", at)
    assert not (tmp_path / "pr").exists()


def test_a_submodule_stops_the_writing(tmp_path):
    at = _repo(tmp_path / "repo")
    _git(at, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},sub")
    with pytest.raises(facts.FactError, match=r"^sub: a submodule \(mode 160000\)"):
        _load("audit_workflows").extract(_tree(at), tmp_path / "pr", at)
    assert not (tmp_path / "pr").exists()


@pytest.mark.parametrize("path", ["..", ".", ".git", ".GiT", "sub/..", "sub/.git", "sub/.git/config"])
def test_a_path_out_of_the_folder_or_into_git_stops_the_writing(tmp_path, path):
    at = _repo(tmp_path / "repo")
    with pytest.raises(facts.FactError, match="leaves the folder or names .git"):
        _load("audit_workflows").extract(_tree_with(at, path), tmp_path / "pr", at)
    assert not (tmp_path / "pr").exists()


def test_a_folder_that_exists_already_stops_the_writing(tmp_path):
    at = _repo(tmp_path / "repo")
    (at / "a.txt").write_text("a\n")
    gitrepo.stage(at, ".")
    (tmp_path / "pr").mkdir()
    with pytest.raises(facts.FactError, match="already exists"):
        _load("audit_workflows").extract(_tree(at), tmp_path / "pr", at)


@pytest.mark.parametrize("rev", ["no-such-ref", "--output=x", ""])
def test_a_revision_that_names_no_tree_stops_the_writing(tmp_path, rev):
    at = _repo(tmp_path / "repo")
    with pytest.raises(facts.FactError, match="names no commit or tree"):
        _load("audit_workflows").extract(rev, tmp_path / "pr", at)
    assert not (tmp_path / "pr").exists()


def test_a_revision_that_starts_with_a_dash_never_reaches_git(tmp_path, monkeypatch):
    mod = _load("audit_workflows")

    def no_git(*args):
        raise AssertionError(f"git ran with {args}")

    monkeypatch.setattr(mod, "_git", no_git)
    with pytest.raises(facts.FactError, match="names no commit or tree"):
        mod.extract("--output=x", tmp_path / "pr", tmp_path)


def test_two_names_one_folder_holds_as_one_file_stop_the_writing(tmp_path):
    # On a filesystem that folds case, CI.yml would overwrite ci.yml and the audit would read another file than GitHub.
    (tmp_path / "probe").write_text("")
    if not (tmp_path / "PROBE").exists():
        pytest.skip("this filesystem tells names apart by case")
    at = _repo(tmp_path / "repo")
    one, two = _blob(at, "one\n"), _blob(at, "two\n")
    folder = _git(at, "mktree", stdin=f"100644 blob {one}\tCI.yml\n100644 blob {two}\tci.yml\n")
    tree = _git(at, "mktree", stdin=f"040000 tree {folder}\ta\n")
    with pytest.raises(facts.FactError, match="cannot be written out"):
        _load("audit_workflows").extract(tree, tmp_path / "pr", at)


# The audit of a pull request's merge commit, with this checkout's rules.


@pytest.fixture(scope="module")
def copy(tmp_path_factory):
    """A git repository holding every tracked file of this one, staged. `copy.tree(changes)` stages the changes, a
    name mapped to new bytes or None to delete it, writes the index as a tree and puts the files back."""
    at = gitrepo.init(tmp_path_factory.mktemp("copy") / "repo")
    for name in tracked.files(REPO):
        (at / name).parent.mkdir(parents=True, exist_ok=True)
        (at / name).write_bytes((REPO / name).read_bytes())
    gitrepo.stage(at, ".")

    def tree(changes=None):
        changes = changes or {}
        kept = {n: (at / n).read_bytes() if (at / n).exists() else None for n in changes}
        for name, data in changes.items():
            if data is None:
                (at / name).unlink()
            else:
                (at / name).write_bytes(data)
        gitrepo.stage(at, *changes)
        made = _tree(at)
        for name, data in kept.items():
            if data is None:
                (at / name).unlink()
            else:
                (at / name).write_bytes(data)
        gitrepo.stage(at, *kept)
        return made

    tree.at = at
    return tree


def _ci(at):
    return yaml.safe_load((at / CI).read_text())


def _ci_bytes(doc):
    return yaml.safe_dump(doc, sort_keys=False).encode()


def _audit(copy, tmp_path, changes=None):
    return _load("audit_workflows").audit_commit(copy(changes), tmp_path / "pr", copy.at)


def test_the_merge_commit_of_a_pull_request_that_changes_nothing_passes(copy, tmp_path):
    assert _audit(copy, tmp_path) == []


def test_the_command_writes_the_commit_out_and_audits_it(copy, tmp_path):
    run = subprocess.run([sys.executable, str(REPO / "scripts/audit_workflows.py"), "--commit", copy(), "--into",
                          str(tmp_path / "pr"), "--repo-root", str(copy.at)], capture_output=True, text=True,
                         timeout=300, check=False, cwd=REPO)
    assert (run.returncode, run.stdout.strip().splitlines()[-1:]) == (0, ["0 errors"]), run.stdout + run.stderr
    assert (tmp_path / "pr" / CI).read_bytes() == (REPO / CI).read_bytes()


def test_the_command_needs_into_with_commit():
    run = subprocess.run([sys.executable, str(REPO / "scripts/audit_workflows.py"), "--commit", "HEAD"],
                         capture_output=True, text=True, timeout=120, check=False, cwd=REPO)
    assert run.returncode == 2
    assert "--into goes with --commit, and --commit needs --into" in run.stderr


# The checker a pull request brings says nothing: its check_shards returns no finding. Main's rules still refuse it.
QUIET_CHECKER = b"\n\ndef check_shards(errors, tree=None):\n    return None\n"


def _drop_shard(doc):
    del doc["jobs"]["unit-3"]
    doc["jobs"]["policy"]["needs"].remove("unit-3")


def _rename_policy(doc):
    doc["jobs"] = {("gate" if k == "policy" else k): v for k, v in doc["jobs"].items()}


def _grant(doc):
    doc["jobs"]["repo-checks"]["permissions"] = {"contents": "read"}


@pytest.mark.parametrize("edit, finding", [
    (_drop_shard, ": no unit test shard in .github/workflows/ci.yml runs it"),
    (_rename_policy, f"{CI}: the policy job needs no unit test shard, so no job runs the unit tests"),
    (_grant, "ci.yml: the repo-checks job sets permissions; no job does"),
])
def test_a_pull_request_whose_own_checker_passes_its_ci_edit_is_refused(copy, tmp_path, edit, finding):
    doc = _ci(copy.at)
    edit(doc)
    checker = (copy.at / "scripts/check_repo.py").read_bytes() + QUIET_CHECKER
    changes = {CI: _ci_bytes(doc), "scripts/check_repo.py": checker}
    # The pull request's own check_repo, on its own tree, finds nothing.
    at = tmp_path / "theirs"
    for name, data in changes.items():
        (at / name).parent.mkdir(parents=True, exist_ok=True)
        (at / name).write_bytes(data)
    spec = importlib.util.spec_from_file_location("check_repo_theirs", at / "scripts/check_repo.py")
    theirs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(theirs)
    quiet: list[str] = []
    theirs.check_shards(quiet)
    assert quiet == []
    errors = _audit(copy, tmp_path, changes)
    assert any(finding in e for e in errors), errors


def _floor(at):
    return int((at / FLOOR).read_text().split("=")[1])


def _floor_changes(at, floor):
    """The floor file and the gate step's floor line both at `floor`, as a pull request that lowers it writes them."""
    old = _floor(at)
    text = (at / CI).read_text().replace(f'-ge {old} ||', f'-ge {floor} ||').replace(f"floor of {old} in",
                                                                                     f"floor of {floor} in")
    return {FLOOR: f"collected = {floor}\n".encode(), CI: text.encode()}


def test_a_floor_cut_by_more_than_2_percent_is_refused_though_ci_yml_matches_it(copy, tmp_path):
    base = _floor(copy.at)
    cut = (base * 98) // 100 - 1
    errors = _audit(copy, tmp_path, _floor_changes(copy.at, cut))
    assert errors == [f"{FLOOR}: collected = {cut} is more than 2 percent below {base}, the floor in this checkout's"
                      f" {FLOOR}; a larger cut lands in steps of at most 2 percent (docs/maintenance.md)"]


class _Floor:
    def __init__(self, n):
        self.n = n

    def read(self, name):
        assert name == FLOOR
        return f"collected = {self.n}\n"


@pytest.mark.parametrize("main, pr, refused", [
    (10000, 9800, False),  # exactly 2 percent
    (10000, 9799, True),
    (10000, 10001, False),  # a raise always passes
    (10000, 10000, False),
    (7967, 7808, False),
    (7967, 7807, True),
    (50, 49, False),
    (50, 48, True),
])
def test_the_floor_may_fall_by_2_percent_at_most(main, pr, refused):
    errors = _load("audit_workflows").floor_errors(_Floor(pr), _Floor(main))
    assert bool(errors) == refused, errors


def test_the_floor_is_held_to_this_checkouts_by_default():
    mod = _load("audit_workflows")
    base = facts.collected_floor()
    assert mod.floor_errors(_Floor(base)) == []
    assert mod.floor_errors(_Floor(base // 2)) != []


def test_an_unreadable_floor_in_the_pull_request_is_reported():
    class Broken:
        def read(self, name):
            return "collected = 'many'\n"

    errors = _load("audit_workflows").floor_errors(Broken(), _Floor(100))
    assert errors and errors[0].startswith(f"{FLOOR}: holds one key, collected"), errors


# The rules that keep the guard the one workflow with main's trust, on a copy of this repository's .github.


@pytest.fixture
def github(tmp_path):
    """A copy of the real .github outside any repository; `github.audit()` audits it with this checkout's rules."""
    for name in [n for n in tracked.files(REPO) if n.startswith(".github/")]:
        (tmp_path / "pr" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "pr" / name).write_bytes((REPO / name).read_bytes())
    folder = tmp_path / "pr/.github"
    mod = _load("audit_workflows")

    def audit():
        return mod.audit(folder)

    audit.folder = folder
    return audit


def test_the_real_guard_passes(github):
    assert github() == []


OTHER = "permissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo\n"


@pytest.mark.parametrize("on, event", [
    ("on: pull_request_target\n", "pull_request_target"),
    ("on: [push, workflow_run]\n", "workflow_run"),
    ("on:\n  workflow_run:\n    workflows: [ci]\n", "workflow_run"),
    ('"on": pull_request_target\n', "pull_request_target"),
    ("on: Pull_Request_Target\n", "Pull_Request_Target"),
])
def test_another_workflow_on_a_trigger_that_runs_mains_copy_is_refused(github, on, event):
    (github.folder / "workflows/other.yml").write_text(on + OTHER)
    assert (f".github/workflows/other.yml: runs on {event}, which runs the workflow from main with main's token; only"
            f" {GUARD_NAME}, which scripts/check_repo.py holds byte for byte, runs on it") in github()


def test_ci_yml_on_pull_request_target_is_refused(github):
    path = github.folder / "workflows/ci.yml"
    path.write_text(path.read_text().replace("\non:\n", "\non:\n  pull_request_target:\n", 1))
    assert any(e.startswith(f"{CI}: runs on pull_request_target") for e in github()), github()


@pytest.mark.parametrize("change", [
    lambda text: text + " ",
    lambda text: text.replace("\n", "\r\n"),
    lambda text: text.replace("timeout-minutes: 10", "timeout-minutes: 11"),
    lambda text: "# a comment\n" + text,
])
def test_a_guard_file_whose_bytes_differ_from_the_constant_is_refused(github, change):
    path = github.folder / "workflows/workflow-guard.yml"
    path.write_bytes(change(path.read_text()).encode())
    assert any(e.startswith(f"{GUARD_NAME}: differs from GUARD_WORKFLOW in scripts/check_repo.py at line")
               for e in github()), github()


def test_a_missing_guard_file_is_refused(github):
    (github.folder / "workflows/workflow-guard.yml").unlink()
    assert (f"{GUARD_NAME}: missing or not tracked; GitHub runs it from main on every pull request to hold the pull"
            " request's workflows to main's rules") in github()


@pytest.mark.parametrize("job", [
    "  workflow-guard:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo\n",
    "  b:\n    name: Workflow-Guard\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo\n",
])
def test_another_workflow_that_takes_the_guards_check_name_is_refused(github, job):
    (github.folder / "workflows/other.yml").write_text("on: push\n" + OTHER + job)
    assert any(e.startswith(".github/workflows/other.yml: the ") and "the name of the workflow-guard check" in e
               for e in github()), github()


def test_a_second_job_of_the_guard_file_that_takes_the_guards_check_name_is_refused(github):
    path = github.folder / "workflows/workflow-guard.yml"
    path.write_text(path.read_text() + "  other:\n    name: workflow-guard\n    runs-on: ubuntu-24.04\n    steps:\n"
                    "      - run: echo\n")
    assert (f"{GUARD_NAME}: the other job could report its check as workflow-guard, the name of the workflow-guard"
            f" check, which only the workflow-guard job of {GUARD_NAME} reports") in github()


def test_a_ci_job_that_takes_the_guards_check_name_is_refused(github):
    path = github.folder / "workflows/ci.yml"
    doc = yaml.safe_load(path.read_text())
    doc["jobs"]["secrets"]["name"] = "workflow-guard"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    assert ("ci.yml: the secrets job reports its check as workflow-guard, the name of the workflow-guard check, which"
            f" only the workflow-guard job of {GUARD_NAME} reports") in github()


def test_check_repo_runs_the_guard_rules_on_the_real_tree():
    errors: list[str] = []
    _load("check_repo").check_workflow_guard(errors)
    assert errors == []


def test_check_repo_run_calls_the_guard_rules():
    tree = ast.parse((REPO / "scripts/check_repo.py").read_text(encoding="utf-8"))
    run = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "run")
    calls = {node.func.id for node in ast.walk(run) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert "check_workflow_guard" in calls
