"""The workflow guard's last step: fail when a check with a required check's name comes from anywhere else.

"$RUNNER_TEMP/guard/bin/python" scripts/guard_checks.py, with GH_TOKEN, PR_HEAD and GUARD_STATUS in its env, run by
.github/workflows/workflow-guard.yml from main's checkout.

The ruleset matches a required check by name on the pull request's head commit, so a passing check under that name
from any other workflow, or a second workflow-guard check, could stand in for the real one.
The guard's audit step refuses a pull request whose files add such a job, but a check can also be posted
at run time, by a workflow on the head commit or by an app. So once the earlier steps are done this step waits a grace
window from the creation of its own run, lists the head commit's check runs (checks: read) and its workflow runs
(actions: read), and maps each check run to its workflow run through the check suite.

A check run with a required check's name collides unless it comes from a run of ci.yml, or, for workflow-guard, from
a run of workflow-guard.yml on pull_request_target, the one event that runs main's copy, and that run is for pull
requests into main alone (ruled 2026-11-05): a second pull request of the same head into another branch
runs that branch's ci.yml, or its copy of the guard, on the head commit, files main's rules never judged. GitHub lists
a run's pull requests in its pull_requests field, every base of which must be main; for a head in a fork that list is
empty, and the run is judged by the open pull requests whose head is this commit (commits/{sha}/pulls,
pull-requests: read): it stands only when there is one and each targets main. The guard's own run stands for its own
check whatever it lists. An open pull request of the head commit into another branch fails the guard by itself. A
check run of a suite with no workflow run on the commit comes from an app and collides too. The ruleset also takes a
commit status of a required check's name for that check, so a commit status on the head commit whose context is a
required name collides as well (statuses: read). It has no run to wait for, so it fails the guard once no
colliding run is still running. On a collision the step waits until every colliding check and run has completed, so
the guard's failure is the latest workflow-guard check, then fails. It waits for colliding runs alone, never for every
run (ruled 2026-11-05, (i)). With no collision it passes, or fails at once when
an earlier step of the job failed (GUARD_STATUS is the job's status, and the step runs with if: !cancelled()). A
look that fails while the step waits (a rate limit, a 5xx answer, a timeout) is said and tried again after the time the
answer asks for, or POLL_SECONDS, so an error never ends the wait while a collider runs; the job's 360 minutes bound
it. An error before the wait begins, while the step finds its own run, fails the step.

Nothing from the pull request runs here: the script and the required names come from main's checkout, and the API
answers are read as data. The token goes only in the Authorization header, and nothing prints it.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import facts  # noqa: E402

# How long after its run was created the guard first looks. A collider's workflow run and check runs are made when the
# event that starts it is handled, about when the guard's own run is, so two minutes covers a slow start.
GRACE_SECONDS = 120
# How often it looks again while a colliding check or run has not completed. A look makes one request for each list it
# reads, and the workflow's token shares the repository's 1000 requests an hour with every other job, so the wait may
# spend at most 300 an hour (tests/test_guard_checks.py holds the bound).
POLL_SECONDS = 60
REQUEST_SECONDS = 30
API = "https://api.github.com"
PER_PAGE = 100
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+")
COMMIT = re.compile(r"[0-9a-f]{40}")
# The event that runs the guard file from main; a run of that file on any other event runs the pull request's copy.
GUARD_EVENT = "pull_request_target"
# The branch whose rules the guard holds a pull request to, the only base a run that posts a required check may serve.
BASE = "main"


class GuardError(Exception):
    """The step cannot list the head commit's checks or runs, or was given no valid commit, repository or token.

    `retry_after` is the number of seconds an HTTP answer's Retry-After header asks for, and `reset_at` the time, in
    seconds since the epoch, an exhausted rate limit resets at (x-ratelimit-reset when x-ratelimit-remaining is 0);
    each is None when the answer gave none."""

    def __init__(self, message: str, retry_after: float | None = None, reset_at: float | None = None) -> None:
        super().__init__(message)
        self.retry_after, self.reset_at = retry_after, reset_at


def _seconds(value: Any) -> float | None:
    """A header value that is a whole number of seconds, else None (Retry-After may also be a date; it is not read)."""
    text = str(value).strip() if value is not None else ""
    return float(text) if text.isdigit() else None


def _http_error(url: str, exc: urllib.error.HTTPError) -> GuardError:
    headers = exc.headers if exc.headers is not None else {}
    reset = _seconds(headers.get("x-ratelimit-reset")) if headers.get("x-ratelimit-remaining") == "0" else None
    return GuardError(f"GET {url}: HTTP {exc.code} {exc.reason}", retry_after=_seconds(headers.get("Retry-After")),
                      reset_at=reset)


def _pause(error: GuardError, now: float) -> float:
    """How long to wait after a failed look: what the answer asked for, never less than POLL_SECONDS."""
    hinted = [error.retry_after or 0.0, (error.reset_at - now) if error.reset_at is not None else 0.0]
    return max([POLL_SECONDS, *hinted])


def required_names() -> set[str]:
    """The required check names, compared without case: the required jobs of main's ci.yml, and the guard's own."""
    return {str(name).casefold() for name in facts.ci_check_names(facts.load_ci())} | {facts.GUARD}


def _owner(check: Mapping[str, Any], runs: Mapping[Any, Mapping[str, Any]]) -> Mapping[str, Any] | None:
    suite = check.get("check_suite")
    return runs.get(suite.get("id")) if isinstance(suite, Mapping) else None


def _base(pull: Any) -> str | None:
    base = pull.get("base") if isinstance(pull, Mapping) else None
    ref = base.get("ref") if isinstance(base, Mapping) else None
    return ref if isinstance(ref, str) else None


def _bases(run: Mapping[str, Any]) -> list[str | None] | None:
    """The base branches of the pull requests GitHub lists on a run, in order, once each; None for no list."""
    pulls = run.get("pull_requests")
    if not isinstance(pulls, list):
        return None
    return list(dict.fromkeys(_base(pull) for pull in pulls))


def _legitimate(name: str, run: Mapping[str, Any] | None, own: int, into_main: bool) -> bool:
    """Whether the check run `name` of `run` is its own workflow's, run for pull requests into main alone.
    `into_main` is true when the commit's open pull requests are one or more and each targets main."""
    if run is None:
        return False
    if run.get("id") == own:
        return name == facts.GUARD
    if name == facts.GUARD:
        right = run.get("path") == facts.GUARD_FILE and run.get("event") == GUARD_EVENT
    else:
        right = run.get("path") == facts.CI_FILE
    bases = _bases(run)
    return right and (bases == [BASE] or (bases == [] and into_main))


def _where(run: Mapping[str, Any]) -> str:
    bases = _bases(run)
    served = (f", run for a pull request into {', '.join(str(b) for b in bases)}" if bases
              else ", run for no pull request GitHub names")
    return f"{run.get('path')} on {run.get('event')}{served}"


def decide(checks: list[Mapping[str, Any]], runs: list[Mapping[str, Any]], required: set[str], failing: bool, *,
           own: int, pulls: list[Mapping[str, Any]], statuses: list[Mapping[str, Any]]) -> tuple[str, list[str]]:
    """"pass", "wait" or "fail", and the lines that say why, for one look at the head commit's check runs, workflow
    runs, open pull requests (`pulls`, Api.pulls) and commit statuses (Api.statuses). `failing` is true when an
    earlier step of the guard's job failed; `own` is the id of the guard's own run."""
    by_suite = {run.get("check_suite_id"): run for run in runs}
    into_main = bool(pulls) and all(_base(pull) == BASE for pull in pulls)
    lines: list[str] = []
    waiting = False
    for check in checks:
        name = str(check.get("name", ""))
        if name.casefold() not in required:
            continue
        run = _owner(check, by_suite)
        if _legitimate(name.casefold(), run, own, into_main):
            continue
        if run is None:
            app = check.get("app")
            slug = app.get("slug") if isinstance(app, Mapping) else None
            where = f"the {slug or 'unnamed'} app, from no workflow run on this commit"
        else:
            where = _where(run)
        line = f"check run {check.get('id')} {name} comes from {where}, and only its own workflow posts a required check"
        done = check.get("status") == "completed" and (run is None or run.get("status") == "completed")
        if not done:
            waiting = True
            line += "; it has not completed, so the guard waits for it, to fail after it"
        lines.append(line)
    lines += [f"pull request #{pull.get('number')} of this head commit targets {_base(pull)}, not {BASE}: GitHub runs"
              f" its workflows on this commit with {_base(pull)}'s files, which {BASE}'s rules never judged"
              for pull in pulls if _base(pull) != BASE]
    lines += [f"commit status {status.get('id')} {status.get('context')} is {status.get('state')} on this commit; a"
              " required check comes only from a check run of its own workflow, and the ruleset takes a commit status"
              " of that name for it" for status in statuses if str(status.get("context", "")).casefold() in required]
    if waiting:
        return "wait", lines
    if failing:
        lines.append("an earlier step of this job failed, so the guard fails; that step's log says why")
    return ("fail" if lines else "pass"), lines


class Api:
    """GitHub's REST answers for one commit: its check runs, its workflow runs, its open pull requests and its commit
    statuses, every page."""

    def __init__(self, repo: str, sha: str, token: str,
                 opener: Callable[..., Any] = urllib.request.urlopen) -> None:
        if not REPOSITORY.fullmatch(repo):
            raise GuardError(f"{repo!r}: not an owner/name repository")
        if not COMMIT.fullmatch(sha):
            raise GuardError(f"{sha!r}: not a full commit SHA")
        self.repo, self.sha, self._token, self._opener = repo, sha, token, opener

    def _get(self, path: str, page: int) -> tuple[str, Any]:
        """The URL of one page of `path` and its answer, read as JSON."""
        url = f"{API}/repos/{self.repo}/{path}{'&' if '?' in path else '?'}per_page={PER_PAGE}&page={page}"
        request = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json", "Authorization": f"Bearer {self._token}",
            "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with self._opener(request, timeout=REQUEST_SECONDS) as answer:
                return url, json.loads(answer.read())
        except urllib.error.HTTPError as exc:
            raise _http_error(url, exc) from None
        except (OSError, ValueError) as exc:
            raise GuardError(f"GET {url}: {type(exc).__name__}: {exc}") from None

    def _list(self, path: str, key: str) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        page = 1
        while True:
            url, body = self._get(path, page)
            items = body.get(key) if isinstance(body, dict) else None
            total = body.get("total_count") if isinstance(body, dict) else None
            if not isinstance(items, list) or not isinstance(total, int):
                raise GuardError(f"GET {url}: the answer has no {key} list and total_count")
            found += items
            if not items or len(found) >= total:
                return found
            page += 1

    def check_runs(self) -> list[dict[str, Any]]:
        return self._list(f"commits/{self.sha}/check-runs?filter=all", "check_runs")

    def workflow_runs(self) -> list[dict[str, Any]]:
        return self._list(f"actions/runs?head_sha={self.sha}", "workflow_runs")

    def statuses(self) -> list[dict[str, Any]]:
        """The latest commit status of each context on this commit (the combined status)."""
        return self._list(f"commits/{self.sha}/status", "statuses")

    def pulls(self) -> list[dict[str, Any]]:
        """The open pull requests whose head is this commit. GitHub's answer also holds closed ones and those that
        hold the commit below their head; neither runs a workflow on it now."""
        found: list[dict[str, Any]] = []
        page = 1
        while True:
            url, items = self._get(f"commits/{self.sha}/pulls", page)
            if not isinstance(items, list):
                raise GuardError(f"GET {url}: the answer has no list of pull requests")
            found += [pull for pull in items if isinstance(pull, dict) and pull.get("state") == "open"
                      and isinstance(pull.get("head"), dict) and pull["head"].get("sha") == self.sha]
            if len(items) < PER_PAGE:
                return found
            page += 1


def watch(api: Any, required: set[str], run_id: int, failing: bool, now: Callable[[], float] = time.time,
          sleep: Callable[[float], None] = time.sleep, say: Callable[[str], None] = print) -> int:
    """Wait out the grace window from the creation of the run `run_id`, then look until no collider is unfinished;
    0 when the guard passes, 1 when it fails. A look that fails is said and tried again; finding its own run is not."""
    own = next((run for run in api.workflow_runs() if run.get("id") == run_id), None)
    if own is None:
        say(f"run {run_id} is not among the workflow runs on {getattr(api, 'sha', 'the head commit')}; the guard"
            " cannot tell its own check from another")
        return 1
    try:
        created = datetime.fromisoformat(str(own.get("created_at"))).timestamp()
    except ValueError:
        say(f"run {run_id} has no creation time the guard can read: {own.get('created_at')!r}")
        return 1
    left = created + GRACE_SECONDS - now()
    if left > 0:
        sleep(left)
    while True:
        # Check runs first, then workflow runs: a workflow run is made before its check runs, so each check run listed
        # has its workflow run in the second list. Pull requests last: a run is made after the pull request it serves,
        # so a fork head's run listed has its pull request in the third list.
        try:
            checks = api.check_runs()
            runs = api.workflow_runs()
            pulls = api.pulls()
            statuses = api.statuses()
        except GuardError as exc:
            pause = _pause(exc, now())
            say(f"{exc}; the guard looks again in {pause:.0f} seconds")
            sleep(pause)
            continue
        state, lines = decide(checks, runs, required, failing, own=run_id, pulls=pulls, statuses=statuses)
        for line in lines:
            say(line)
        if state != "wait":
            if state == "pass":
                say("no check with a required check's name comes from anywhere but its own workflow")
            return 0 if state == "pass" else 1
        sleep(POLL_SECONDS)


def main(env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    token = env.get("GH_TOKEN", "")
    if not token:
        print("GH_TOKEN is not set; the guard lists the head commit's checks with the workflow's token",
              file=sys.stderr)
        return 2
    sha = env.get("PR_HEAD", "")
    if not COMMIT.fullmatch(sha):
        print("PR_HEAD is not a full commit SHA; it is the pull request's head commit", file=sys.stderr)
        return 2
    for name in ("GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GUARD_STATUS"):
        if not env.get(name):
            print(f"{name} is not set; GitHub sets it for the job, and the guard's step passes GUARD_STATUS",
                  file=sys.stderr)
            return 2
    if not env["GITHUB_RUN_ID"].isdigit():
        print("GITHUB_RUN_ID is not a run id", file=sys.stderr)
        return 2
    try:
        api = Api(env["GITHUB_REPOSITORY"], sha, token)
        return watch(api, required_names(), int(env["GITHUB_RUN_ID"]), env["GUARD_STATUS"] != "success",
                     now=time.time, sleep=time.sleep, say=print)
    except (GuardError, facts.FactError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
