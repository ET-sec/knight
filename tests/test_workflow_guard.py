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

import childenv
import gitrepo
import pytest
import textstore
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
    textstore.keep(mod if name == "check_repo" else mod.check_repo)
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


def test_it_runs_on_pull_request_target_and_again_when_the_pull_request_is_edited_or_retargeted():
    # A pull request moved to another base branch is an edited event, and the guard must judge it against main again.
    doc = _doc()
    assert doc[True] == {"pull_request_target": {"types": ["opened", "synchronize", "reopened", "edited"]}}
    assert sorted(map(str, doc)) == ["True", "concurrency", "jobs", "name", "permissions"]


def test_a_newer_event_of_the_pull_request_cancels_the_guard_still_running_on_it():
    # A guard waiting on a collider that never runs would hold a runner 360 minutes for every push. A
    # cancelled guard leaves the required check unsatisfied, since cancelled is never success, and the newer run decides.
    assert _doc()["concurrency"] == {"group": "workflow-guard-${{ github.event.pull_request.number }}",
                                     "cancel-in-progress": True}
    header = GUARD.read_text(encoding="utf-8").split("\nname:", 1)[0].replace("\n# ", " ")
    assert "a cancelled guard leaves the workflow-guard check unsatisfied, since cancelled is never success" in header


def test_every_step_before_the_collision_step_has_its_own_time_limit():
    # Only the collision step may wait out the job's 360 minutes.
    steps = _job()["steps"]
    assert [s.get("timeout-minutes") for s in steps] == [10] * (len(steps) - 1) + [None]


def test_its_token_reads_contents_checks_runs_pull_requests_and_statuses_and_no_job_widens_it():
    doc = _doc()
    assert doc["permissions"] == {"contents": "read", "checks": "read", "actions": "read", "pull-requests": "read",
                                  "statuses": "read"}
    assert list(doc["jobs"]) == ["workflow-guard"]
    job = _job()
    assert sorted(job) == ["runs-on", "steps", "timeout-minutes"]
    assert job["runs-on"] == "ubuntu-24.04"
    # The last step can wait for a colliding run as long as GitHub lets a job run.
    assert job["timeout-minutes"] == 360


def test_no_action_runs_and_every_step_is_a_shell_step():
    assert not re.search(r"^[ -]*uses:", GUARD.read_text(encoding="utf-8"), re.M)
    steps = _job()["steps"]
    for step in steps:
        assert set(step) <= {"name", "env", "run", "if", "timeout-minutes"}, step
    # The collision step runs after a failed step too, so the guard's failure is still the last check it reports.
    assert [s.get("if") for s in steps] == [None] * 7 + ["${{ !cancelled() }}"]


def test_the_token_is_in_the_two_fetch_steps_and_the_collision_steps_env_alone_and_no_secret_is_read():
    text = GUARD.read_text(encoding="utf-8")
    assert "secrets." not in text
    steps = _job()["steps"]
    assert [i for i, s in enumerate(steps) if "github.token" in str(s)] == [0, 3, 7]
    assert steps[0]["env"] == {"GH_TOKEN": "${{ github.token }}"}
    assert steps[3]["env"] == {"GH_TOKEN": "${{ github.token }}",
                               "PR_NUMBER": "${{ github.event.pull_request.number }}",
                               "PR_HEAD": "${{ github.event.pull_request.head.sha }}"}
    assert steps[7]["env"] == {"GH_TOKEN": "${{ github.token }}",
                               "PR_HEAD": "${{ github.event.pull_request.head.sha }}",
                               "GUARD_STATUS": "${{ job.status }}"}


def test_main_s_locked_policy_check_runs_on_the_merge_commit_after_main_s_rules_and_before_the_collision_step():
    # Main's scripts/locked_policy.py with --merge on the merge commit, by main's venv Python and by its
    # path, so main's scripts/ is first on the path; no token, no env, its own time limit; and the merge commit is
    # fetched with --depth=2 so its first parent, the base it is judged against, is in the clone. Failed before the
    # step was added: the guard ran no locked policy check.
    steps = _job()["steps"]
    names = [s["name"] for s in steps]
    at = names.index("Main's locked policy check on the merge commit, read from git")
    assert names[at - 1] == "Main's rules on every file of the merge commit, written out as data"
    assert at < names.index("No other workflow or app posts a check under a required check's name on the head commit")
    step = steps[at]
    assert step == {"name": "Main's locked policy check on the merge commit, read from git", "timeout-minutes": 10,
                    "run": '"$RUNNER_TEMP/guard/bin/python" scripts/locked_policy.py --merge refs/guard/pr\n'}
    fetch = next(s for s in steps if s["name"].startswith("Fetch the pull request's merge commit"))
    assert "--depth=2" in fetch["run"] and "--depth=1" not in fetch["run"]
    assert "+refs/pull/${PR_NUMBER:?}/merge:refs/guard/pr" in fetch["run"]


def test_no_run_line_holds_an_expression():
    for run in _runs():
        assert "${{" not in run, run


def test_the_first_step_fetches_mains_commit_alone_and_checks_it_out():
    fetch = _runs()[0]
    assert re.findall(r'"\+([^"]+)"', fetch) == ["${GITHUB_SHA:?}:refs/guard/main"]
    assert fetch.count(" fetch ") == 1 and "http.extraheader" in fetch
    assert "git config" not in fetch and "PR_" not in fetch
    assert fetch.splitlines()[0] == "git init -q"
    assert fetch.rstrip().splitlines()[-1] == "git checkout -q --detach refs/guard/main"


def test_the_merge_fetch_takes_the_merge_commit_alone_and_checks_nothing_out():
    fetch = _runs()[3]
    assert re.findall(r'"\+([^"]+)"', fetch) == ["refs/pull/${PR_NUMBER:?}/merge:refs/guard/pr"]
    assert fetch.count(" fetch ") == 1 and "http.extraheader" in fetch
    assert "git config" not in fetch and "checkout" not in fetch and "git init" not in fetch
    # A stale merge commit, from before the last push, is never audited: its second parent is the event's head.
    assert '"$head" = "${PR_HEAD:?}"' in fetch


def test_mains_checkout_and_the_venv_come_before_the_merge_fetch_so_the_collision_step_can_always_run():
    # When the merge commit cannot be fetched, the collision step still has main's script and its Python, so it can
    # wait for a collider still running before it fails.
    runs = _runs()
    checkout = next(i for i, r in enumerate(runs) if "git checkout" in r)
    venv = next(i for i, r in enumerate(runs) if "python3 -m venv" in r)
    merge = next(i for i, r in enumerate(runs) if "refs/pull/" in r)
    assert checkout < venv < merge < len(runs) - 1
    assert not any("refs/pull/" in r or "PR_NUMBER" in r for r in runs[:merge])


def test_the_first_step_checks_out_main(tmp_path):
    run, sleeps, checked_out = _fetch(tmp_path, ["ok"], step=0)
    assert run.returncode == 0, run.stderr
    assert sleeps == [] and checked_out
    assert "not-a-token" not in run.stdout + run.stderr


def test_the_header_says_why_the_token_reads_checks_runs_pull_requests_and_statuses():
    header = GUARD.read_text(encoding="utf-8").split("\nname:", 1)[0]
    assert "checks: read" in header and "actions: read" in header
    assert "pull-requests: read, to list the open pull requests whose head is the commit" in header
    assert "statuses: read, to list the commit's statuses" in header
    assert "scripts/guard_checks.py" in header


# The fetch step, run by bash -e as GitHub runs a step with no shell named, against a git that answers from a plan:
# each fetch takes the next word, "missing" (no refs/pull/<n>/merge yet), "stale" (a merge commit of an older head)
# or "ok". sleep only records how long it was asked to wait.
FAKE_GIT = r"""#!/bin/sh
case " $* " in
  *" fetch "*)
    n=$(( $(cat "$FAKE/fetches") + 1 )); echo "$n" > "$FAKE/fetches"
    word=$(echo "$FAKE_PLAN" | cut -d, -f"$n")
    echo "$word" > "$FAKE/state"
    if [ "$word" = missing ]; then echo "fatal: couldn't find remote ref refs/pull/7/merge" >&2; exit 128; fi ;;
  *" cat-file "*)
    if [ "$(cat "$FAKE/state")" = ok ]; then second="$PR_HEAD"; else second=$(printf 'e%.0s' $(seq 40)); fi
    printf 'tree %s\nparent %s\nparent %s\n\nmerge\n' "$(printf 'a%.0s' $(seq 40))" "$GITHUB_SHA" "$second" ;;
  *" checkout "*) echo checked-out > "$FAKE/checkout" ;;
esac
exit 0
"""


def _fetch(tmp_path, plan, step=3):
    fake = tmp_path / "fake"
    (fake / "bin").mkdir(parents=True)
    for name, text in (("git", FAKE_GIT), ("sleep", '#!/bin/sh\necho "$1" >> "$FAKE/sleeps"\n')):
        (fake / "bin" / name).write_text(text)
        (fake / "bin" / name).chmod(0o755)
    (fake / "fetches").write_text("0\n")
    (fake / "sleeps").write_text("")
    (fake / "step.sh").write_text(_runs()[step])
    env = {"PATH": f"{fake / 'bin'}:/usr/bin:/bin", "FAKE": str(fake), "FAKE_PLAN": ",".join(plan),
           "GH_TOKEN": "not-a-token", "PR_NUMBER": "7", "PR_HEAD": "b" * 40, "GITHUB_SHA": "c" * 40,
           "GITHUB_REPOSITORY": "example/knight"}
    run = subprocess.run(["bash", "-e", str(fake / "step.sh")], env=env, cwd=tmp_path, capture_output=True,
                         text=True, timeout=60, check=False)
    return run, (fake / "sleeps").read_text().split(), (fake / "checkout").exists()


@pytest.mark.parametrize("plan, tries", [
    (["ok"], 1),
    (["missing", "missing", "ok"], 3),  # GitHub had not made refs/pull/<n>/merge yet at the opened event
    (["stale", "ok"], 2),
    (["missing", "stale", "missing", "stale", "missing", "ok"], 6),
])
def test_the_fetch_waits_for_the_merge_commit_of_the_events_head(tmp_path, plan, tries):
    run, sleeps, checked_out = _fetch(tmp_path, plan)
    assert run.returncode == 0, run.stderr
    assert sleeps == ["10"] * (tries - 1)
    assert not checked_out
    assert "not-a-token" not in run.stdout + run.stderr


@pytest.mark.parametrize("word, says", [
    ("missing", "refs/pull/7/merge cannot be fetched"),
    ("stale", f"refs/pull/7/merge merges {'e' * 40}, not the head commit {'b' * 40}"),
])
def test_the_fetch_fails_after_six_tries(tmp_path, word, says):
    run, sleeps, checked_out = _fetch(tmp_path, [word] * 6)
    assert run.returncode == 1
    assert says in run.stderr, run.stderr
    assert sleeps == ["10"] * 5
    assert not checked_out


# The first word of each line any step runs. The pull request's files lie under $RUNNER_TEMP/pr, and the copy zizmor
# reads under $RUNNER_TEMP/zizmor-input; none of these is a path there, and no shell or source runs a file.
LINE_STARTS = {"git", "for", "if", "else", "fi", "done", "sleep", "echo", "exit", "python3", "mkdir", "cp", "rm",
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
    assert runs[4] == ('"$RUNNER_TEMP/guard/bin/python" scripts/audit_workflows.py --commit refs/guard/pr'
                       ' --into "$RUNNER_TEMP/pr"\n')
    assert [r for r in runs if "audit_workflows" in r] == [runs[4]]


def test_the_last_step_is_mains_collision_script():
    runs = _runs()
    assert runs[-1] == '"$RUNNER_TEMP/guard/bin/python" scripts/guard_checks.py\n'
    # Main's venv Python runs three of main's scripts, each by its path: the audit, the locked policy check and this.
    assert [r for r in runs if "bin/python" in r] == [runs[4], runs[5], runs[-1]]
    assert "scripts/audit_workflows.py" in runs[4] and "scripts/locked_policy.py --merge" in runs[5]


def test_zizmor_reads_the_pull_requests_github_folder_without_this_file_alone():
    assert _runs()[6] == (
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


def test_two_entries_of_one_name_stop_the_writing(tmp_path):
    # git mktree takes two entries of one name, which git add never makes; the second would overwrite the first, so
    # the audit would read another file than the one GitHub reads. This holds on any filesystem.
    at = _repo(tmp_path / "repo")
    one, two = _blob(at, "one\n"), _blob(at, "two\n")
    folder = _git(at, "mktree", stdin=f"100644 blob {one}\tci.yml\n100644 blob {two}\tci.yml\n")
    tree = _git(at, "mktree", stdin=f"040000 tree {folder}\ta\n")
    assert _git(at, "ls-tree", "-r", "--name-only", tree).splitlines() == ["a/ci.yml", "a/ci.yml"]
    with pytest.raises(facts.FactError, match="^a/ci.yml: cannot be written out"):
        _load("audit_workflows").extract(tree, tmp_path / "pr", at)
    assert (tmp_path / "pr/a/ci.yml").read_text() == "one\n"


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
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    run = subprocess.run([sys.executable, str(REPO / "scripts/audit_workflows.py"), "--commit", copy(), "--into",
                          str(tmp_path / "pr"), "--repo-root", str(copy.at)], capture_output=True, text=True,
                         timeout=300, check=False, cwd=REPO, env=env)
    assert (run.returncode, run.stdout.strip().splitlines()[-1:]) == (0, ["0 errors"]), run.stdout + run.stderr
    assert (tmp_path / "pr" / CI).read_bytes() == (REPO / CI).read_bytes()


def test_the_command_needs_into_with_commit():
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    run = subprocess.run([sys.executable, str(REPO / "scripts/audit_workflows.py"), "--commit", "HEAD"],
                         capture_output=True, text=True, timeout=120, check=False, cwd=REPO, env=env)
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


OPA_MODULE = "src/knight/opa.py"
PY_HASHED = "scripts/requirements.txt"


def _opa(at):
    return re.search(r'^VERSION = "([^"]+)"$', (at / OPA_MODULE).read_text(), re.M).group(1)


def _python(at):
    return re.search(r"^# Hashed for Python (\d+\.\d+) ", (at / PY_HASHED).read_text(), re.M).group(1)


# Each workflow that installs OPA, so the files a bump changes beside src/knight/opa.py.
OPA_WORKFLOWS = (CI, ".github/workflows/milestone-macos.yml")


def _opa_bump(at, new, ci=True, workflows=OPA_WORKFLOWS):
    old = _opa(at)
    changes = {OPA_MODULE: (at / OPA_MODULE).read_text().replace(f'VERSION = "{old}"', f'VERSION = "{new}"').encode()}
    if ci:
        changes |= {name: (at / name).read_text().replace(f"version: {old}\n", f"version: {new}\n").encode() for name in workflows}
    return changes


def _python_bump(at, new, ci=True):
    old = _python(at)
    changes = {PY_HASHED: (at / PY_HASHED).read_text().replace(f"# Hashed for Python {old} ",
                                                                 f"# Hashed for Python {new} ").encode()}
    if ci:
        changes[CI] = (at / CI).read_text().replace(f'python-version: "{old}"', f'python-version: "{new}"').encode()
    return changes


def test_the_pages_on_an_opa_bump_name_every_workflow_that_installs_opa():
    """A bump that leaves one of them at the old version is refused, so the steps a person follows name them all."""
    found = {f".github/workflows/{p.name}" for p in (REPO / ".github/workflows").glob("*.y*ml") if "open-policy-agent/setup-opa@" in p.read_text()}
    assert found == set(OPA_WORKFLOWS)
    steps = {"docs/maintenance.md": "OPA is the gate's judge and moves only", "docs/tool-freshness.md": "OPA is the gate's judge, so no Dependabot"}
    for page, start in steps.items():
        [step] = [line for line in (REPO / page).read_text().splitlines() if line.startswith(start)]
        assert [name for name in OPA_WORKFLOWS if f"`{name}`" not in step] == [], page


def test_an_opa_bump_that_leaves_a_workflow_at_the_old_version_is_refused(copy, tmp_path):
    errors = _audit(copy, tmp_path, _opa_bump(copy.at, "1.99.0", workflows=(CI,)))
    assert errors == [f"{OPA_WORKFLOWS[1]}: job unit-macos installs OPA {_opa(copy.at)} with setup-opa, and {OPA_MODULE} VERSION is 1.99.0"]


def test_an_opa_bump_of_opa_py_and_each_workflow_that_installs_opa_passes(copy, tmp_path):
    # The documented OPA bump changes src/knight/opa.py and the setup-opa steps of these workflows in one pull request; the
    # shard template takes the version from the tree it judges.
    changes = _opa_bump(copy.at, "1.99.0")
    assert (copy.at / CI).read_text().count(f"version: {_opa(copy.at)}\n") >= 4
    assert _audit(copy, tmp_path, changes) == []


def test_an_opa_bump_of_opa_py_alone_is_refused(copy, tmp_path):
    errors = _audit(copy, tmp_path, _opa_bump(copy.at, "1.99.0", ci=False))
    assert f"{CI}: job policy installs OPA {_opa(copy.at)} with setup-opa, and {OPA_MODULE} VERSION is 1.99.0" in errors
    assert any("the policy job's setup step with uses open-policy-agent/setup-opa@ differs" in e for e in errors), errors


def test_an_opa_bump_of_ci_yml_alone_is_refused(copy, tmp_path):
    changes = {CI: _opa_bump(copy.at, "1.99.0")[CI]}
    errors = _audit(copy, tmp_path, changes)
    assert any("the policy job's setup step with uses open-policy-agent/setup-opa@ differs" in e for e in errors), errors


def test_a_python_bump_of_the_requirements_header_and_ci_yml_passes(copy, tmp_path):
    changes = _python_bump(copy.at, "3.99")
    assert _audit(copy, tmp_path, changes) == []


def test_a_python_bump_of_ci_yml_alone_is_refused(copy, tmp_path):
    changes = {CI: _python_bump(copy.at, "3.99")[CI]}
    errors = _audit(copy, tmp_path, changes)
    assert any("the policy job's setup step with uses actions/setup-python@ differs" in e for e in errors), errors


@pytest.mark.parametrize("header", ["", "# Hashed for Python 3.12 on Linux\n# Hashed for Python 3.13 on Linux\n"])
def test_a_requirements_file_that_names_no_one_python_is_refused(copy, tmp_path, header):
    text = (copy.at / PY_HASHED).read_text()
    kept = "".join(line for line in text.splitlines(keepends=True) if not line.startswith("# Hashed for Python"))
    errors = _audit(copy, tmp_path, {PY_HASHED: (header + kept).encode()})
    assert any(e.startswith(f"{PY_HASHED}: names the Python it is hashed for") for e in errors), errors


def test_the_shard_setup_of_this_tree_names_its_opa_and_python():
    check_repo = _load("check_repo")
    setup = check_repo.shard_setup(facts.Tree(REPO))
    by_action = {s["uses"]: s.get("with") for s in setup if "uses" in s}
    assert by_action["open-policy-agent/setup-opa"] == {"version": _opa(REPO)}
    assert by_action["actions/setup-python"] == {"python-version": _python(REPO)}
    assert [{k: v for k, v in s.items() if k != "with"} for s in setup] == [
        {k: v for k, v in s.items() if k != "with"} for s in check_repo.SHARD_SETUP]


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
    ("on: issue_comment\n", "issue_comment"),
    ("on:\n  check_run:\n    types: [completed]\n", "check_run"),
    ("on: [check_suite]\n", "check_suite"),
    ("on: [push, status]\n", "status"),
])
def test_another_workflow_on_a_trigger_that_runs_mains_copy_is_refused(github, on, event):
    (github.folder / "workflows/other.yml").write_text(on + OTHER)
    assert (f".github/workflows/other.yml: runs on {event}, which runs the workflow from main with main's token; only"
            f" {GUARD_NAME}, which scripts/check_repo.py holds byte for byte, runs on it") in github()


def test_every_trigger_that_runs_mains_copy_is_held():
    assert facts.MAIN_TRIGGERS == ("pull_request_target", "workflow_run", "issue_comment", "check_run", "check_suite",
                                   "status")


def test_ci_yml_on_pull_request_target_is_refused(github):
    path = github.folder / "workflows/ci.yml"
    path.write_text(path.read_text().replace("\non:\n", "\non:\n  pull_request_target:\n", 1))
    assert any(e.startswith(f"{CI}: runs on pull_request_target") for e in github()), github()


@pytest.mark.parametrize("change", [
    lambda text: text + " ",
    lambda text: text.replace("\n", "\r\n"),
    lambda text: text.replace("timeout-minutes: 360", "timeout-minutes: 361"),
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


# The test jobs on Kali, Windows and macOS: when they start, and with which token. What they run is in tests/test_ci_job.py.
SYSTEMS = ("kali.yml", "windows.yml", "milestone-macos.yml")


def _workflow(name):
    return yaml.safe_load((REPO / ".github/workflows" / name).read_text(encoding="utf-8"))


def _starts(doc):
    """What starts a workflow, with every filter it sets; the unquoted key `on` loads as True."""
    return {event: None if event == "schedule" else rule for event, rule in doc[True].items()}


def test_the_tests_on_the_other_systems_start_whenever_ci_does():
    """On every pull request with no filter of paths, branches or people, once a day, and by hand, as ci.yml. Failed before:
    macOS and Windows ran only when somebody started them, and Kali nowhere."""
    want = _starts(_workflow("ci.yml"))
    assert want == {"pull_request": None, "workflow_dispatch": None, "schedule": None}
    crons = {}
    for name in ("ci.yml", *SYSTEMS):
        doc = _workflow(name)
        assert _starts(doc) == want, name
        [row] = doc[True]["schedule"]
        minute, hour, *every_day = row["cron"].split()
        assert minute.isdigit() and hour.isdigit() and every_day == ["*", "*", "*"], name
        crons[name] = row["cron"]
        assert doc["concurrency"] == {"group": f"{name.removesuffix('.yml')}-${{{{ github.ref }}}}", "cancel-in-progress": True}, name
    assert len(set(crons.values())) == len(crons), crons


@pytest.mark.parametrize("name", SYSTEMS)
def test_a_pull_request_from_a_fork_gets_no_more_than_a_read_token_on_the_other_systems(name):
    text, doc = (REPO / ".github/workflows" / name).read_text(encoding="utf-8"), _workflow(name)
    assert doc["permissions"] == {} and "secrets." not in text
    assert [job["permissions"] for job in doc["jobs"].values()] == [{"contents": "read"}] * len(doc["jobs"])


def test_the_long_matrices_leave_room_for_the_checks_a_merge_waits_for():
    """GitHub runs a fixed number of jobs at once for an account. Failed before: the 22 jobs on Kali and Windows could take all of
    them, and the required checks could wait behind jobs that block nothing."""
    for name in ("kali.yml", "windows.yml"):
        [job] = _workflow(name)["jobs"].values()
        assert job["strategy"]["max-parallel"] == 3 and len(job["strategy"]["matrix"]["job"]) > 3, name


def test_the_page_says_when_each_system_is_tested():
    rows = (REPO / "docs/maintenance.md").read_text(encoding="utf-8").splitlines()
    for name in SYSTEMS:
        [row] = [line for line in rows if line.startswith("|") and line.endswith(f"(`.github/workflows/{name}`) |")]
        assert row.startswith("| Every pull request, daily on `main`, and by hand |") and "does not block the merge" in row, name


def test_no_dependabot_entry_rebases_by_itself_and_each_has_at_most_two_open():
    """When main moved on 2026-12-27, Dependabot's open pull requests were rebased at once and each ran all of CI again, before the
    pull request a person waited for."""
    entries = yaml.safe_load((REPO / ".github/dependabot.yml").read_text(encoding="utf-8"))["updates"]
    assert len(entries) >= 13
    assert [e for e in entries if e.get("rebase-strategy") != "disabled" or e.get("open-pull-requests-limit") != 2] == []


def test_no_job_of_ci_is_left_out_for_a_dependabot_pull_request():
    """A required check that is skipped counts as passed, so a shorter run for them would let one in untested."""
    for name in ("ci.yml", *SYSTEMS):
        code = [line.split(" #")[0] for line in (REPO / ".github/workflows" / name).read_text(encoding="utf-8").splitlines()
                if not line.lstrip().startswith("#")]
        assert not [line for line in code if "dependabot" in line.casefold() or "github.actor" in line], name
    # The only job condition in ci.yml is always(), on the policy job: it runs even after a shard failed, and skips nothing.
    assert {job["if"] for job in _workflow("ci.yml")["jobs"].values() if "if" in job} <= {"always()"}
