"""No workflow but ci.yml can run on a pull request, so the required-check count holds.

The exit criterion of the recorded advisor attacks ends with "the
required-check count is unchanged". Every job in .github/workflows/ci.yml is
either a required check on main or one of the unit test shards the required
`policy` job needs (facts.yaml, `required_checks`), and scripts/facts.py
counts that fact as the ci.yml jobs outside `policy`'s needs. The count before
the slice is five, and AGENTS.md names the five jobs beside the
`required_checks` marker. The recorded attacks run in those shards, which
between them name every test module under tests/, so they add no check.

The shards are not required checks of their own, so `policy` stands for them:
it runs with `if: always()`, since a job skipped because a job it needs failed
is a skipped check, which GitHub counts as passed, and its first step fails
unless every shard's result is exactly success (scripts/facts.py
`gate_errors`).

The count alone would miss a check that comes from another workflow, since a
pull request waits on every workflow it triggers. So these tests also hold
every other workflow to the triggers `schedule` and `workflow_dispatch`, as
.github/workflows/tool-freshness.yml has, and keep ci.yml's jobs from being
switched on or off by the event that started the run, the weekly schedule
above all, whether an expression or a step's shell reads it, apart from the
one freshness flag that `repo-checks` passes to scripts/check_repo.py. A job
with a `strategy` matrix would add one check per entry under the same count,
so no ci.yml job has one; a job that calls a reusable workflow gets the
checks of that workflow's jobs, so no ci.yml job calls one. A weekly workflow
for live attacks is held to the same triggers the day it lands.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType

import yaml

import workflows

REPO = Path(__file__).resolve().parents[2]
FOLDER = REPO / ".github" / "workflows"
CI = FOLDER / "ci.yml"
NEGATIVE = Path(__file__).resolve().parent / "data" / "workflow-pull-request.yml"

# The required checks before slice 6.4, by the name GitHub gives each one.
BEFORE = ("policy", "lab", "repo-checks", "secrets", "workflow-audit")
# The unit test shards the policy job needs, which are not required checks of their own.
SHARDS = ("unit-1", "unit-2", "unit-3")
WORDS = {"five": 5}

# The one place a ci.yml job reads the schedule: the freshness flag of check_repo.py.
FRESHNESS_FLAG = ("repo-checks", "${{ github.event_name == 'schedule' && '--strict-freshness' || '' }}")


def facts_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("facts_for_required_checks", REPO / "scripts" / "facts.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def agents_line() -> tuple[str, tuple[str, ...]]:
    """The count word before the `required_checks` marker in AGENTS.md, and the jobs named after it."""
    text = (REPO / "AGENTS.md").read_text(encoding="utf-8")
    found = re.findall(r"(\w+)<!--fact:required_checks--> CI jobs green \(([^)]*)\)", text)
    assert len(found) == 1, found
    word, names = found[0]
    return word, tuple(n.strip() for n in names.split(","))


def test_ci_has_the_five_jobs_the_docs_count() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    word, named = agents_line()
    assert named == BEFORE
    assert WORDS[word] == len(BEFORE)
    assert set(ci["jobs"]) == set(BEFORE) | set(SHARDS)
    assert facts.gate_needs(ci) == list(SHARDS)
    assert facts.ci_check_names(ci) == set(BEFORE)
    assert facts.count("required_ci_jobs") == len(BEFORE)
    fact = yaml.safe_load((REPO / "facts.yaml").read_text(encoding="utf-8"))["facts"]["required_checks"]
    assert (fact["format"], fact["source"]) == ("word", {"count": "required_ci_jobs"})
    assert facts.render({"format": "word", "value": facts.read_source(fact["source"])}) == word


def test_policy_passes_only_when_every_shard_passed() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    assert facts.gate_errors(ci) == []
    policy = ci["jobs"]["policy"]
    assert policy["if"] == "always()"
    first = policy["steps"][0]
    assert set(first) == {"name", "env", "run"}
    for shard in SHARDS:
        variable = facts.result_variable(shard)
        assert first["env"][variable] == "${{ needs.%s.result }}" % shard
        assert f'test "${variable}" = success ||' in first["run"]
    assert first["run"].count("exit 1") == len(SHARDS)


def _policy(ci: dict, **change: object) -> dict:
    """ci.yml with the policy job's keys changed; a value of None drops the key."""
    job = {k: v for k, v in {**ci["jobs"]["policy"], **change}.items() if v is not None}
    return {**ci, "jobs": {**ci["jobs"], "policy": job}}


def test_a_shard_dropped_from_policys_needs_fails_the_check() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    dropped = _policy(ci, needs=list(SHARDS[:2]))
    # The gate step still reads the dropped shard, which policy no longer waits for.
    assert any("first step" in e for e in facts.gate_errors(dropped))
    # And the dropped shard now counts as a required check that the ruleset does not hold.
    assert facts.ci_check_names(dropped) == set(BEFORE) | {SHARDS[2]}


def test_a_policy_job_without_if_always_fails_the_check() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    for condition in (None, "success()", "!cancelled()", "${{ !cancelled() }}", "always() && false"):
        errors = facts.gate_errors(_policy(ci, **{"if": condition}))
        assert len(errors) == 1 and "if: always()" in errors[0], condition
    assert facts.gate_errors(_policy(ci, **{"if": "${{ always() }}"})) == []
    assert any("continue-on-error" in e for e in facts.gate_errors(_policy(ci, **{"continue-on-error": True})))


def test_a_gate_step_that_misses_a_shard_or_lets_one_through_fails_the_check() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    steps = ci["jobs"]["policy"]["steps"]
    first = steps[0]
    last = facts.result_variable(SHARDS[2])
    run_lines = first["run"].splitlines()
    mutants = {
        "moved to second": [steps[1], first, *steps[2:]],
        "removed": steps[1:],
        "a shard's line removed": [{**first, "run": "\n".join(run_lines[:2]) + "\n"}, *steps[1:]],
        "a shard's result read from another job": [{**first, "env": {**first["env"], last: "${{ needs.unit-1.result }}"}}, *steps[1:]],
        "skipped allowed": [{**first, "run": first["run"].replace("= success", "!= failure")}, *steps[1:]],
        "never fails": [{**first, "run": "exit 0\n" + first["run"]}, *steps[1:]],
        "allowed to fail": [{**first, "continue-on-error": True}, *steps[1:]],
        "switched off": [{**first, "if": "false"}, *steps[1:]],
    }
    for what, changed in mutants.items():
        errors = facts.gate_errors(_policy(ci, steps=changed))
        assert len(errors) == 1 and "first step" in errors[0], what


def test_an_unquoted_on_key_is_read_as_the_triggers() -> None:
    assert workflows.triggers(workflows.load(NEGATIVE)) == {"pull_request", "schedule", "workflow_dispatch"}
    assert workflows.triggers(workflows.load(CI)) == {"pull_request", "push", "schedule"}
    assert workflows.triggers({"on": "push"}) == {"push"}
    assert workflows.triggers({True: ["push", "schedule"]}) == {"push", "schedule"}


def test_no_other_workflow_runs_on_a_pull_request() -> None:
    others = [p for p in workflows.found(FOLDER) if p != CI]
    assert others, "tool-freshness.yml is the positive fixture"
    for path in others:
        assert workflows.outside_schedule(path) == set(), path.name
    assert workflows.outside_schedule(NEGATIVE) == {"pull_request"}


def test_no_ci_job_is_switched_by_the_schedule_but_the_freshness_flag() -> None:
    ci = workflows.load(CI)
    assert workflows.schedule_switches(ci) == [FRESHNESS_FLAG]
    switched = {"jobs": {"live": {"if": "github.event_name == 'schedule'", "steps": [{"run": "true"}]}}}
    assert workflows.schedule_switches(switched) == [("live", "github.event_name == 'schedule'")]
    step = {"jobs": {"policy": {"steps": [{"if": "${{ github.event_name != 'schedule' }}", "run": "true"}]}}}
    assert workflows.schedule_switches(step) == [("policy", "${{ github.event_name != 'schedule' }}")]
    # Any reading of the event that started the run can switch a job, whatever event it names.
    pushed = {"jobs": {"live": {"if": "github.event_name == 'push'", "steps": [{"run": "true"}]}}}
    assert workflows.schedule_switches(pushed) == [("live", "github.event_name == 'push'")]
    # So can an expression at the top of the workflow, in env, defaults or concurrency.
    top = {
        "env": {"LIVE": "${{ github.event_name }}"},
        "defaults": {"run": {"shell": "${{ github.event_name == 'push' && 'bash' || 'sh' }}"}},
        "concurrency": {"group": "ci-${{ github.event.schedule }}"},
        "jobs": {"policy": {"steps": [{"run": "true"}]}},
    }
    assert workflows.schedule_switches(top) == [
        ("env", "${{ github.event_name }}"),
        ("defaults", "${{ github.event_name == 'push' && 'bash' || 'sh' }}"),
        ("concurrency", "${{ github.event.schedule }}"),
    ]
    # So can any field of the event's payload, the branch names a pull request carries, or the github context read
    # by index; github.ref, which ci.yml's concurrency group reads, names the branch or tag of every run alike.
    for test in ("github.event.pull_request == null", "github.head_ref == ''", "github.base_ref != 'main'", "github['event_name'] != 'pull_request'", "!github.event.pull_request"):
        job = {"jobs": {"policy": {"if": test, "steps": [{"run": "true"}]}}}
        assert workflows.schedule_switches(job) == [("policy", test)], test
    assert workflows.schedule_switches({"jobs": {"policy": {"if": "github.ref == 'refs/heads/main'", "steps": [{"run": "true"}]}}}) == []
    # A step's shell reads the same event through the variables the runner sets for it.
    for name in ("GITHUB_EVENT_NAME", "GITHUB_HEAD_REF", "GITHUB_BASE_REF"):
        run = f'if [ "${name}" = pull_request ]; then exit 0; fi; pytest'
        job = {"jobs": {"policy": {"steps": [{"run": run}]}}}
        assert workflows.schedule_switches(job) == [("policy", run)], name
    assert workflows.schedule_switches({"jobs": {"policy": {"steps": [{"run": 'echo "X=1" >> "$GITHUB_ENV"'}]}}}) == []


def test_no_ci_job_is_a_matrix() -> None:
    """A `strategy.matrix` makes one check per entry, and the count of ci.yml's jobs would not see them."""
    ci = workflows.load(CI)
    assert workflows.matrix_jobs(ci) == []
    two = {**ci, "jobs": {**ci["jobs"], "policy": {**ci["jobs"]["policy"], "strategy": {"matrix": {"python": ["3.11", "3.12"]}}}}}
    # The docs' count still reads five for a policy job on two Python versions, which is two checks.
    assert facts_module().ci_check_names(two) == set(BEFORE)
    assert workflows.matrix_jobs(two) == ["policy"]


def test_no_ci_job_calls_a_reusable_workflow() -> None:
    """A job that calls a reusable workflow gets its checks from that workflow, named after its jobs, and the count of
    ci.yml's jobs would not see them. A callee in this repository runs on workflow_call, which the test of the other
    workflows refuses; one in another repository is seen only here."""
    ci = workflows.load(CI)
    assert workflows.called_jobs(ci) == []
    remote = {**ci, "jobs": {**ci["jobs"], "policy": {"uses": "org/repo/.github/workflows/x.yml@v1", "needs": list(SHARDS)}}}
    assert facts_module().ci_check_names(remote) == set(BEFORE)
    assert workflows.called_jobs(remote) == ["policy"]


def test_the_injection_suite_runs_in_the_shards_the_policy_job_needs() -> None:
    ci = workflows.load(CI)
    listed = []
    for shard in facts_module().gate_needs(ci):
        (run,) = workflows.pytest_runs(ci, shard)
        assert run.startswith("python -m pytest -q -n auto "), shard
        listed += run.split()[6:]
    suite = sorted(str(p.relative_to(REPO)) for p in (REPO / "tests" / "injection").glob("test_*.py"))
    assert suite and set(suite) <= set(listed)
    assert str(Path(__file__).resolve().relative_to(REPO)) in suite
