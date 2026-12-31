"""scripts/guard_checks.py: the workflow guard's last step, which fails when another workflow posts a required check.

A required check is matched by name on the pull request's head commit, so a passing check under that name from any
other workflow, or a second workflow-guard check, could stand in for the real one. The
fixtures under tests/fixtures/workflow_guard/ are API answers in the shape of a recorded one: the fields the script
reads, kept from GitHub's check-runs and actions/runs answers for a public pull request (zizmorcore/zizmor #2521,
head 4455736e, 2026-11-05), with names, paths and ids set to this repository's checks. Each run keeps its
pull_requests list, and each fixture holds the answer of commits/{sha}/pulls under commit_pulls: in both,
pull request #7 of the head commit into main.
"""

import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests/fixtures/workflow_guard"
HEAD = "4f6c0a1d2e3b4c5d6e7f8091a2b3c4d5e6f70812"
REQUIRED = {"lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8", "policy", "repo-checks", "secrets", "workflow-audit", "workflow-guard"}
GUARD_RUN = 5002
T0 = datetime(2026, 11, 5, 9, 0, tzinfo=UTC).timestamp()


def _load():
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location("guard_checks_for_test", REPO / "scripts/guard_checks.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def gc():
    return _load()


def _data(name):
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def _fixture(name):
    data = _data(name)
    return data["check_runs"]["check_runs"], data["actions_runs"]["workflow_runs"]


def _pull(number, base, state="open", head=HEAD):
    return {"id": 30000 + number, "number": number, "state": state, "head": {"ref": "topic", "sha": head},
            "base": {"ref": base, "sha": "c0ffee00" * 5}}


INTO_MAIN = [_pull(7, "main")]


def _judge(gc, checks, runs, failing=False, pulls=None, statuses=()):
    return gc.decide(checks, runs, REQUIRED, failing, own=GUARD_RUN, pulls=INTO_MAIN if pulls is None else pulls,
                     statuses=list(statuses))


def _decide(gc, name, failing=False):
    checks, runs = _fixture(name)
    return _judge(gc, checks, runs, failing, pulls=_data(name)["commit_pulls"])


def test_the_required_names_are_ci_ymls_required_checks_and_the_guards(gc):
    assert gc.required_names() == REQUIRED


def test_no_collision_passes(gc):
    state, lines = _decide(gc, "clean")
    assert state == "pass", lines


@pytest.mark.parametrize("name, check, where", [
    ("fake-policy", "policy", ".github/workflows/other.yml on pull_request"),
    ("second-guard", "workflow-guard", ".github/workflows/other.yml on pull_request"),
    ("guard-file-on-pull-request", "workflow-guard", ".github/workflows/workflow-guard.yml on pull_request"),
    ("collider-done", "Workflow-Guard", ".github/workflows/other.yml on pull_request"),
    ("app-policy", "policy", "the some-app app, from no workflow run on this commit"),
])
def test_a_required_check_from_anywhere_but_its_own_workflow_fails(gc, name, check, where):
    state, lines = _decide(gc, name)
    assert state == "fail"
    assert any(line.startswith("check run 70") and f" {check} " in line and where in line for line in lines), lines


def test_a_collider_still_running_is_waited_for(gc):
    state, lines = _decide(gc, "collider-running")
    assert state == "wait"
    assert any("Workflow-Guard" in line and "has not completed" in line for line in lines), lines


def test_a_workflow_of_another_file_that_posts_no_required_name_passes(gc):
    assert _decide(gc, "other-running")[0] == "pass"


def test_after_a_failed_step_with_no_collision_it_fails_at_once(gc):
    # An earlier step found the pull request's files break main's rules. The step waits only for colliding runs
    # (ruled 2026-11-05, (i)), so a run of another workflow that posts no required name is not waited for.
    for name in ("clean", "other-running"):
        state, lines = _decide(gc, name, failing=True)
        assert state == "fail", name
        assert any(line.startswith("an earlier step of this job failed") for line in lines), lines
        assert not any("has not completed" in line for line in lines), lines


def test_after_a_failed_step_a_collider_is_still_waited_for_then_it_fails(gc):
    # The guard's failure must be the last workflow-guard check on the commit, so a colliding run still running is
    # waited for whether or not an earlier step failed.
    state, lines = _decide(gc, "collider-running", failing=True)
    assert state == "wait"
    assert any("Workflow-Guard" in line and "has not completed" in line for line in lines), lines
    state, lines = _decide(gc, "collider-done", failing=True)
    assert state == "fail"
    assert any(line.startswith("check run 7030 Workflow-Guard ") for line in lines), lines
    assert any(line.startswith("an earlier step of this job failed") for line in lines), lines


def _with(name, check=None, run=None):
    """The fixture `name` with one more check run and, if given, the workflow run it belongs to."""
    checks, runs = _fixture(name)
    return checks + ([check] if check else []), runs + ([run] if run else [])


def _check(id_, name, suite, status="completed"):
    return {"id": id_, "name": name, "status": status, "conclusion": "success" if status == "completed" else None,
            "check_suite": {"id": suite}, "app": {"slug": "github-actions"}}


def _run(id_, path, event, suite, status="completed", bases=("main",)):
    """A workflow run; `bases` are the base branches of the pull requests GitHub lists on it, none for a fork head."""
    prs = [{"id": 30000 + n, "number": n, "head": {"ref": "topic", "sha": HEAD}, "base": {"ref": base}}
           for n, base in enumerate(bases, 7)]
    return {"id": id_, "path": path, "event": event, "status": status, "check_suite_id": suite,
            "created_at": "2026-11-05T09:00:00Z", "pull_requests": prs}


def test_a_workflow_guard_check_in_other_case_from_ci_yml_is_a_collision(gc):
    # Names are compared without case, the guard's own name included, so Workflow-Guard from ci.yml is no ci.yml check.
    checks, runs = _fixture("clean")
    runs = [dict(r, status="completed") for r in runs]
    checks = [dict(c, status="completed") for c in checks] + [_check(7051, "Workflow-Guard", 9001)]
    state, lines = _judge(gc, checks, runs)
    assert state == "fail", lines
    assert any(line.startswith("check run 7051 Workflow-Guard comes from .github/workflows/ci.yml on") for line in lines)


def test_a_workflow_guard_check_from_ci_yml_is_a_collision(gc):
    checks, runs = _with("clean", _check(7050, "workflow-guard", 9001))
    state, lines = _judge(gc, checks, runs)
    assert state == "wait"  # ci.yml's run is still in progress
    assert any(line.startswith("check run 7050 workflow-guard comes from .github/workflows/ci.yml on pull_request")
               for line in lines), lines


def test_another_run_of_the_guard_file_on_pull_request_target_is_not_a_collision(gc):
    # An edited or reopened event runs the guard again from main on the same head commit.
    checks, runs = _with("clean", _check(7050, "workflow-guard", 9004),
                         _run(5004, ".github/workflows/workflow-guard.yml", "pull_request_target", 9004))
    assert _judge(gc, checks, runs)[0] == "pass"


def test_a_required_name_from_ci_yml_on_any_event_is_its_own(gc):
    checks, runs = _with("clean", _check(7050, "policy", 9005),
                         _run(5005, ".github/workflows/ci.yml", "push", 9005))
    assert _judge(gc, checks, runs)[0] == "pass"


def test_an_unfinished_check_from_no_workflow_run_is_waited_for(gc):
    checks, runs = _with("clean", {**_check(7050, "lab", 9050, status="in_progress"), "app": {"slug": "some-app"}})
    state, lines = _judge(gc, checks, runs)
    assert state == "wait"
    assert any(line.startswith("check run 7050 lab comes from the some-app app") and "has not completed" in line
               for line in lines), lines


def test_after_a_failed_step_the_guards_own_runs_are_not_waited_for(gc):
    checks, runs = _fixture("others-done")
    assert [r["status"] for r in runs if r["id"] == GUARD_RUN] == ["in_progress"]
    assert _judge(gc, checks, runs, True)[0] == "fail"


class _Api:
    """Answers from fixtures, one snapshot per poll, the last one repeated."""

    def __init__(self, names):
        self.snapshots = [_fixture(n) for n in names]
        self.pulled = [_data(n)["commit_pulls"] for n in names]
        self.calls = 0

    def _now(self):
        return self.snapshots[min(self.calls, len(self.snapshots) - 1)]

    def check_runs(self):
        return self._now()[0]

    def workflow_runs(self):
        snapshot = self._now()
        self.calls += 1
        return snapshot[1]

    def pulls(self):
        return self.pulled[min(self.calls, len(self.pulled)) - 1]

    def statuses(self):
        return []


def _watch(gc, names, start=T0, failing=False, run_id=GUARD_RUN):
    clock = [start]
    slept: list[float] = []

    def sleep(seconds):
        slept.append(seconds)
        clock[0] += seconds

    said: list[str] = []
    code = gc.watch(_Api(names), REQUIRED, run_id, failing, now=lambda: clock[0], sleep=sleep, say=said.append)
    return code, slept, said


def test_it_waits_out_the_grace_window_from_the_runs_creation_then_passes(gc):
    code, slept, _ = _watch(gc, ["clean"], start=T0 + 30)
    assert code == 0
    assert slept == [gc.GRACE_SECONDS - 30]


def test_past_the_grace_window_it_looks_at_once(gc):
    code, slept, _ = _watch(gc, ["clean"], start=T0 + 600)
    assert (code, slept) == (0, [])


def test_it_polls_a_running_collider_until_it_completes_then_fails(gc):
    code, slept, said = _watch(gc, ["clean", "collider-running", "collider-running", "collider-done"], start=T0)
    assert code == 1
    assert slept == [gc.GRACE_SECONDS, gc.POLL_SECONDS, gc.POLL_SECONDS]
    assert any("Workflow-Guard" in line for line in said)


def test_after_a_failed_step_it_waits_out_the_grace_window_then_fails_at_once(gc):
    code, slept, said = _watch(gc, ["other-running"], start=T0, failing=True)
    assert (code, slept) == (1, [gc.GRACE_SECONDS])
    assert any(line.startswith("an earlier step of this job failed") for line in said), said


def test_a_run_that_starts_after_the_guard_decides_is_not_seen(gc):
    # docs/engineering/known-gaps.md, the workflow guard row: once the guard has decided it stops looking, so a user with write
    # access who re-runs a colliding workflow after the guard finished posts a check the guard never sees.
    api = _Api(["clean", "clean", "second-guard"])
    clock = [T0 + 600]
    assert gc.watch(api, REQUIRED, GUARD_RUN, False, now=lambda: clock[0], sleep=lambda s: None, say=lambda s: None) == 0
    assert api.calls == 2


def test_its_own_run_missing_from_the_head_commits_runs_fails(gc):
    code, slept, said = _watch(gc, ["clean"], run_id=1)
    assert code == 1 and slept == []
    assert any("run 1 is not among the workflow runs" in line for line in said), said


class _Response:
    def __init__(self, body):
        self.body = json.dumps(body).encode()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_the_api_pages_through_both_lists_with_the_token_in_the_header_alone(gc):
    checks, runs = _fixture("clean")
    seen = []

    def opener(request, timeout):
        seen.append((request.full_url, dict(request.header_items()), timeout))
        key, items = ("check_runs", checks) if "/check-runs" in request.full_url else ("workflow_runs", runs)
        page = int(request.full_url.rsplit("page=", 1)[1])
        return _Response({"total_count": len(items), key: items[(page - 1) * 5:page * 5]})

    api = gc.Api("ET-sec/knight", HEAD, "tok", opener=opener)
    assert api.check_runs() == checks
    assert api.workflow_runs() == runs
    urls = [url for url, _, _ in seen]
    assert urls[0] == f"https://api.github.com/repos/ET-sec/knight/commits/{HEAD}/check-runs?filter=all&per_page=100&page=1"
    assert f"https://api.github.com/repos/ET-sec/knight/actions/runs?head_sha={HEAD}&per_page=100&page=1" in urls
    assert len(urls) == 2 + 1
    assert all(h["Authorization"] == "Bearer tok" for _, h, _ in seen)
    assert all("tok" not in url for url in urls)
    assert all(t == gc.REQUEST_SECONDS for _, _, t in seen)


def test_an_empty_page_ends_the_list_though_the_count_says_more(gc):
    # total_count can run ahead of the pages while runs are added; an empty page ends the list instead of looping.
    checks, _ = _fixture("clean")
    calls = []

    def opener(request, timeout):
        calls.append(request.full_url)
        assert len(calls) <= 3, "the list kept asking after an empty page"
        page = int(request.full_url.rsplit("page=", 1)[1])
        return _Response({"total_count": len(checks) + 5, "check_runs": checks if page == 1 else []})

    assert gc.Api("ET-sec/knight", HEAD, "tok", opener=opener).check_runs() == checks
    assert len(calls) == 2


def test_the_grace_window_is_the_one_the_header_and_the_docs_give(gc):
    header = (REPO / ".github/workflows/workflow-guard.yml").read_text(encoding="utf-8")
    docs = (REPO / "docs/maintenance.md").read_text(encoding="utf-8")
    assert f"waits {gc.GRACE_SECONDS} seconds from the run's start" in header
    assert f"grace window of {gc.GRACE_SECONDS} seconds" in docs


@pytest.mark.parametrize("repo, sha", [("ET-sec/knight/x", HEAD), ("ET-sec", HEAD), ("ET-sec/knight", "HEAD"),
                                       ("ET-sec/knight", HEAD[:-1]), ("ET-sec/k night", HEAD)])
def test_the_api_takes_only_a_repository_name_and_a_full_commit(gc, repo, sha):
    with pytest.raises(gc.GuardError):
        gc.Api(repo, sha, "tok")


def test_the_command_needs_its_environment_and_never_prints_the_token(gc, capsys):
    env = {"GH_TOKEN": "s3cr3t-token", "GITHUB_REPOSITORY": "ET-sec/knight", "GITHUB_RUN_ID": "5002",
           "PR_HEAD": "not-a-sha", "GUARD_STATUS": "success"}
    assert gc.main(env) == 2
    out = capsys.readouterr()
    assert "PR_HEAD" in out.err
    assert "s3cr3t-token" not in out.out + out.err
    del env["GH_TOKEN"]
    env["PR_HEAD"] = HEAD
    assert gc.main(env) == 2
    assert "GH_TOKEN" in capsys.readouterr().err


def test_an_api_failure_stops_the_step_and_names_no_token(gc):
    import urllib.error

    def opener(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, None)

    with pytest.raises(gc.GuardError) as err:
        gc.Api("ET-sec/knight", HEAD, "s3cr3t-token", opener=opener).check_runs()
    assert "403" in str(err.value) and "s3cr3t-token" not in str(err.value)


@pytest.mark.parametrize("status, failing", [("success", False), ("failure", True), ("cancelled", True)])
def test_the_command_reads_the_jobs_status_and_its_own_run(gc, monkeypatch, status, failing):
    seen = {}

    def watch(api, required, run_id, failing, now, sleep, say):
        seen.update(api=api, required=required, run_id=run_id, failing=failing)
        return 0

    monkeypatch.setattr(gc, "watch", watch)
    env = {"GH_TOKEN": "tok", "GITHUB_REPOSITORY": "ET-sec/knight", "GITHUB_RUN_ID": "5002", "PR_HEAD": HEAD,
           "GUARD_STATUS": status}
    assert gc.main(env) == 0
    assert (seen["run_id"], seen["failing"], seen["required"]) == (GUARD_RUN, failing, REQUIRED)
    assert seen["api"].sha == HEAD and seen["api"].repo == "ET-sec/knight"


@pytest.mark.parametrize("drop", ["GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GUARD_STATUS"])
def test_the_command_refuses_a_missing_variable(gc, capsys, drop):
    env = {"GH_TOKEN": "tok", "GITHUB_REPOSITORY": "ET-sec/knight", "GITHUB_RUN_ID": "5002", "PR_HEAD": HEAD,
           "GUARD_STATUS": "success"}
    del env[drop]
    assert gc.main(env) == 2
    assert drop in capsys.readouterr().err


def test_a_guard_check_from_another_file_on_pull_request_target_is_a_collision(gc):
    # The guard's own check is legitimate by its path and its event together: a pull_request_target run of another
    # file, which may come from another base branch, posts no workflow-guard check the guard takes as its own.
    checks, runs = _with("clean", _check(7050, "workflow-guard", 9006),
                         _run(5006, ".github/workflows/other.yml", "pull_request_target", 9006))
    state, lines = _judge(gc, checks, runs)
    assert state == "fail", lines
    assert any(line.startswith("check run 7050 workflow-guard comes from .github/workflows/other.yml on"
                               " pull_request_target") for line in lines), lines


def _headers(**fields):
    from email.message import Message

    headers = Message()
    for key, value in fields.items():
        headers[key.replace("_", "-")] = value
    return headers


def _scripted(gc, script):
    """An opener that answers each request with the next entry of `script`: a fixture name, whose list of the kind
    asked for it serves, or an HTTP status and headers, which it raises as an HTTPError."""
    import urllib.error

    asked = []

    def opener(request, timeout):
        asked.append(request.full_url)
        entry = script.pop(0)
        if isinstance(entry, tuple):
            code, headers = entry
            raise urllib.error.HTTPError(request.full_url, code, "error", headers, None)
        checks, runs = _fixture(entry)
        if "/pulls?" in request.full_url:
            return _Response(_data(entry)["commit_pulls"])
        if "/status?" in request.full_url:
            return _Response({"state": "pending", "total_count": 0, "statuses": []})
        key, items = ("check_runs", checks) if "/check-runs" in request.full_url else ("workflow_runs", runs)
        return _Response({"total_count": len(items), key: items})

    return opener, asked


def _watch_api(gc, script, start=T0):
    opener, asked = _scripted(gc, list(script))
    clock = [start]
    slept: list[float] = []

    def sleep(seconds):
        slept.append(seconds)
        clock[0] += seconds

    said: list[str] = []
    api = gc.Api("ET-sec/knight", HEAD, "s3cr3t-token", opener=opener)
    code = gc.watch(api, REQUIRED, GUARD_RUN, False, now=lambda: clock[0], sleep=sleep, say=said.append)
    return code, slept, said, clock[0]


# The requests one look makes: one page each of the check runs, the workflow runs, the pull requests of the head and
# its commit statuses.
LOOK = 4


def _look(name):
    return [name] * LOOK


def test_the_poll_keeps_a_six_hour_wait_within_the_shared_request_budget(gc):
    # The guard's token shares the repository's 1000 requests an hour with every other job, workflow-audit's online
    # zizmor included. The guard may spend at most 300 an hour while it waits for a collider.
    opener, asked = _scripted(gc, ["clean", *_look("clean")])
    clock = [T0 + 600]
    api = gc.Api("ET-sec/knight", HEAD, "tok", opener=opener)
    assert gc.watch(api, REQUIRED, GUARD_RUN, False, now=lambda: clock[0], sleep=lambda s: None, say=lambda s: None) == 0
    assert len(asked) - 1 == LOOK  # the own-run lookup, then one look
    assert LOOK * 3600 / gc.POLL_SECONDS <= 300


@pytest.mark.parametrize("failed", range(LOOK))
def test_a_failed_look_while_waiting_is_said_and_the_guard_looks_again(gc, failed):
    # The own-run lookup, one look at a running collider, then a look whose request number `failed` fails, then the
    # collider has completed. A failed look must not end the wait, or the collider's later success is the latest check.
    script = ["clean", *_look("collider-running"), *["collider-running"] * failed, (502, _headers()),
              *_look("collider-done")]
    code, slept, said, _ = _watch_api(gc, script)
    assert code == 1
    assert slept == [gc.GRACE_SECONDS, gc.POLL_SECONDS, gc.POLL_SECONDS]
    errors = [line for line in said if "HTTP 502" in line]
    assert len(errors) == 1 and "looks again" in errors[0], said
    assert any(line.startswith("check run 7030 Workflow-Guard ") and "has not completed" not in line
               for line in said), said
    assert not any("s3cr3t-token" in line for line in said)


def test_a_failed_look_with_no_collider_waits_for_the_next_look_to_pass(gc):
    code, slept, said, _ = _watch_api(gc, ["clean", (500, _headers()), *_look("clean")])
    assert (code, slept) == (0, [gc.GRACE_SECONDS, gc.POLL_SECONDS])
    assert said[-1].startswith("no check with a required check's name")


def test_a_rate_limited_look_waits_for_the_reset_time_the_answer_gives(gc):
    reset = int(T0) + gc.GRACE_SECONDS + 900
    limited = (403, _headers(x_ratelimit_remaining="0", x_ratelimit_reset=str(reset)))
    code, slept, _, end = _watch_api(gc, ["clean", limited, *_look("clean")])
    assert (code, slept) == (0, [gc.GRACE_SECONDS, 900])
    assert end == reset


def test_a_look_answered_with_retry_after_waits_that_long(gc):
    code, slept, _, _ = _watch_api(gc, ["clean", (429, _headers(retry_after="75")), *_look("clean")])
    assert (code, slept) == (0, [gc.GRACE_SECONDS, 75])


@pytest.mark.parametrize("headers", [
    _headers(retry_after="0"), _headers(retry_after="5"), _headers(retry_after="Wed, 05 Nov 2026 09:10:00 GMT"),
    _headers(x_ratelimit_remaining="12", x_ratelimit_reset=str(int(T0) + 3000)),
    _headers(x_ratelimit_remaining="0", x_ratelimit_reset=str(int(T0))),
])
def test_a_hint_that_is_unreadable_too_short_or_not_a_limit_waits_the_poll_time(gc, headers):
    # A short or past hint would spend the shared request budget faster than POLL_SECONDS allows, and a reset time
    # with requests left says nothing about this error.
    code, slept, _, _ = _watch_api(gc, ["clean", (403, headers), *_look("clean")])
    assert (code, slept) == (0, [gc.GRACE_SECONDS, gc.POLL_SECONDS])


def test_a_failed_own_run_lookup_still_ends_the_step(gc):
    # Before the wait begins the guard has not looked at all, so an error there fails the step at once.
    with pytest.raises(gc.GuardError, match="HTTP 502"):
        _watch_api(gc, [(502, _headers())])


def test_its_own_run_with_no_readable_creation_time_fails(gc):
    class Api(_Api):
        def workflow_runs(self):
            return [dict(run, created_at=None) for run in super().workflow_runs()]

    said: list[str] = []
    code = gc.watch(Api(["clean"]), REQUIRED, GUARD_RUN, False, now=lambda: T0, sleep=lambda s: None, say=said.append)
    assert code == 1
    assert any(line.startswith(f"run {GUARD_RUN} has no creation time") for line in said), said


@pytest.mark.parametrize("where", ["watch", "required_names"])
def test_an_error_in_the_command_fails_the_step_and_names_no_token(gc, monkeypatch, capsys, where):
    def guard_error(*args, **kwargs):
        raise gc.GuardError("GET https://api.github.com/repos/ET-sec/knight/x: HTTP 403 Forbidden")

    def fact_error(*args, **kwargs):
        raise gc.facts.FactError("ci.yml: cannot be read")

    monkeypatch.setattr(gc, where, guard_error if where == "watch" else fact_error)
    env = {"GH_TOKEN": "s3cr3t-token", "GITHUB_REPOSITORY": "ET-sec/knight", "GITHUB_RUN_ID": "5002",
           "PR_HEAD": HEAD, "GUARD_STATUS": "success"}
    assert gc.main(env) == 1
    out = capsys.readouterr()
    assert out.err.startswith("error: ")
    assert "s3cr3t-token" not in out.out + out.err


def test_the_limitations_row_names_the_jobs_time_limit(gc):
    # docs/engineering/known-gaps.md, the workflow guard row: a collider that runs longer than the guard's job wins, so the row names
    # the job's timeout-minutes.
    import yaml

    job = yaml.safe_load((REPO / ".github/workflows/workflow-guard.yml").read_text(encoding="utf-8"))["jobs"]["workflow-guard"]
    row = next(line for line in (REPO / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("| The workflow guard sees only the checks posted before it decides |"))
    assert f"outlasts the guard's job, which GitHub stops after {job['timeout-minutes']} minutes" in row


# A run for a pull request of the same head into another base branch runs that branch's files.


def test_a_passing_policy_from_a_second_pull_request_of_the_head_into_another_branch_fails(gc):
    # Branch x holds a ci.yml whose policy job passes anything. A second pull request of the same head into x runs it
    # on pull_request, from the merge with x, and its policy check lands on the head commit with path ci.yml.
    checks, runs = _with("clean", _check(7050, "policy", 9007),
                         _run(5007, ".github/workflows/ci.yml", "pull_request", 9007, bases=("x",)))
    state, lines = _judge(gc, checks, runs, pulls=[_pull(7, "main"), _pull(8, "x")])
    assert state == "fail", lines
    assert any(line.startswith("check run 7050 policy comes from .github/workflows/ci.yml on pull_request, run for a"
                               " pull request into x") for line in lines), lines
    assert any(line.startswith("pull request #8 of this head commit targets x, not main") for line in lines), lines


def test_a_guard_run_for_a_pull_request_into_another_branch_is_a_collision_and_is_waited_for(gc):
    # pull_request_target runs the base branch's copy of the guard, so x's copy posts a workflow-guard check on the
    # head commit from the guard's own path and event.
    run = _run(5008, ".github/workflows/workflow-guard.yml", "pull_request_target", 9008, status="in_progress",
               bases=("x",))
    checks, runs = _with("clean", _check(7050, "workflow-guard", 9008, status="in_progress"), run)
    state, lines = _judge(gc, checks, runs, pulls=[_pull(7, "main"), _pull(8, "x")])
    assert state == "wait", lines
    assert any(line.startswith("check run 7050 workflow-guard comes from .github/workflows/workflow-guard.yml on"
                               " pull_request_target, run for a pull request into x") and "has not completed" in line
               for line in lines), lines


def test_a_run_for_pull_requests_into_main_and_another_branch_is_a_collision(gc):
    checks, runs = _with("clean", _check(7050, "policy", 9007),
                         _run(5007, ".github/workflows/ci.yml", "pull_request", 9007, bases=("main", "x")))
    state, lines = _judge(gc, checks, runs)
    assert state == "fail", lines
    assert any(line.startswith("check run 7050 policy comes from .github/workflows/ci.yml on pull_request, run for a"
                               " pull request into main, x") for line in lines), lines


def test_an_open_pull_request_of_the_head_into_another_branch_fails_the_guard(gc):
    # Its runs may post no required check yet; the guard fails on the pull request itself.
    state, lines = _judge(gc, *_fixture("clean"), pulls=[_pull(7, "main"), _pull(9, "release")])
    assert state == "fail", lines
    assert lines == ["pull request #9 of this head commit targets release, not main: GitHub runs its workflows on this"
                     " commit with release's files, which main's rules never judged"]


def _fork(name):
    """The fixture `name` as GitHub answers for a head in a fork: no workflow run lists a pull request."""
    checks, runs = _fixture(name)
    return checks, [dict(run, pull_requests=[]) for run in runs]


def test_a_fork_heads_runs_are_judged_by_the_pull_requests_of_the_commit(gc):
    checks, runs = _fork("clean")
    assert _judge(gc, checks, runs, pulls=[_pull(7, "main")])[0] == "pass"
    state, lines = _judge(gc, checks, runs, pulls=[_pull(7, "main"), _pull(8, "x")])
    assert state == "wait", lines  # ci.yml's run is still in progress; once it completes the guard fails
    assert any(line.startswith("check run 7002 repo-checks comes from .github/workflows/ci.yml on pull_request, run"
                               " for no pull request GitHub names") for line in lines), lines
    assert any(line.startswith("pull request #8 of this head commit targets x") for line in lines), lines


def test_a_fork_heads_runs_are_never_passed_when_the_commit_lists_no_pull_request(gc):
    # An empty list says nothing about which base branch's files ran, so the run is a collider, never passed by default.
    checks, runs = _fork("clean")
    state, lines = _judge(gc, checks, runs, pulls=[])
    assert state == "wait", lines  # ci.yml's run is still in progress
    assert any(line.startswith("check run 7001 secrets comes from .github/workflows/ci.yml") for line in lines), lines


def test_the_guards_own_run_is_its_own_whatever_pull_requests_it_lists(gc):
    # The guard's own run is main's copy on this pull request; a fork head's run lists no pull request.
    checks, runs = _fixture("clean")
    runs = [dict(run, pull_requests=[]) if run["id"] == GUARD_RUN else run for run in runs]
    assert _judge(gc, checks, runs, pulls=[])[0] == "pass"
    # The same run, were it another guard run, would be a collider (still running, so waited for).
    state, lines = gc.decide(checks, runs, REQUIRED, False, own=GUARD_RUN + 1, pulls=[], statuses=[])
    assert state == "wait", lines
    assert any(line.startswith("check run 7010 workflow-guard comes from") for line in lines), lines


def test_the_guards_own_run_stands_only_for_its_own_check(gc):
    checks, runs = _with("clean", _check(7050, "policy", 9002))
    state, lines = _judge(gc, checks, runs)
    assert state == "wait", lines  # the guard's own run is still in progress
    assert any(line.startswith("check run 7050 policy comes from .github/workflows/workflow-guard.yml") for line in lines)


def test_the_pull_requests_of_the_commit_are_the_open_ones_whose_head_it_is(gc):
    pulls = [_pull(n, "main") for n in range(1, 151)] + [_pull(200, "x", state="closed"), _pull(201, "x", head="e" * 40)]
    seen = []

    def opener(request, timeout):
        seen.append(request.full_url)
        page = int(request.full_url.rsplit("page=", 1)[1])
        return _Response(pulls[(page - 1) * 100:page * 100])

    found = gc.Api("ET-sec/knight", HEAD, "tok", opener=opener).pulls()
    assert [pr["number"] for pr in found] == list(range(1, 151))
    assert seen[0] == f"https://api.github.com/repos/ET-sec/knight/commits/{HEAD}/pulls?per_page=100&page=1"
    assert len(seen) == 2


def test_an_answer_for_pull_requests_that_is_no_list_stops_the_look(gc):
    def opener(request, timeout):
        return _Response({"message": "Not Found"})

    with pytest.raises(gc.GuardError, match="no list of pull requests"):
        gc.Api("ET-sec/knight", HEAD, "tok", opener=opener).pulls()


# The ruleset takes a commit status of a required check's name as that check.


def _status(id_, context, state="success"):
    return {"id": id_, "context": context, "state": state, "description": None, "target_url": None,
            "created_at": "2026-11-05T09:00:30Z"}


@pytest.mark.parametrize("context, state", [("policy", "success"), ("Workflow-Guard", "pending"),
                                            ("repo-checks", "failure")])
def test_a_commit_status_of_a_required_name_is_a_collision(gc, context, state):
    # A token or app with statuses write sets it through the API; it has no run to wait for, so the guard fails.
    checks, runs = _fixture("others-done")
    checks = [dict(c, status="completed") for c in checks]
    state_, lines = _judge(gc, checks, runs, statuses=[_status(8001, "ci/other"), _status(8002, context, state)])
    assert state_ == "fail", lines
    assert lines == [f"commit status 8002 {context} is {state} on this commit; a required check comes only from a"
                     " check run of its own workflow, and the ruleset takes a commit status of that name for it"]


def test_a_commit_status_of_another_name_passes(gc):
    assert _judge(gc, *_fixture("clean"), statuses=[_status(8001, "ci/other"), _status(8002, "policy-docs")])[0] == "pass"


def test_a_colliding_status_does_not_end_the_wait_for_a_colliding_run(gc):
    state, lines = _judge(gc, *_fixture("collider-running"), statuses=[_status(8002, "lab")])
    assert state == "wait", lines
    assert any(line.startswith("commit status 8002 lab is success") for line in lines), lines


def test_the_commit_statuses_are_the_latest_of_each_context_every_page(gc):
    statuses = [_status(8000 + n, f"ctx-{n}") for n in range(130)]
    seen = []

    def opener(request, timeout):
        seen.append(request.full_url)
        page = int(request.full_url.rsplit("page=", 1)[1])
        return _Response({"state": "success", "total_count": 130, "statuses": statuses[(page - 1) * 100:page * 100]})

    assert gc.Api("ET-sec/knight", HEAD, "tok", opener=opener).statuses() == statuses
    assert seen[0] == f"https://api.github.com/repos/ET-sec/knight/commits/{HEAD}/status?per_page=100&page=1"
    assert len(seen) == 2


def test_a_watch_that_finds_a_colliding_status_fails(gc):
    class Api(_Api):
        def statuses(self):
            return [_status(8002, "secrets")]

    said: list[str] = []
    code = gc.watch(Api(["clean"]), REQUIRED, GUARD_RUN, False, now=lambda: T0 + 600, sleep=lambda s: None,
                    say=said.append)
    assert code == 1
    assert any(line.startswith("commit status 8002 secrets is success") for line in said), said
