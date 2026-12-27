"""No workflow but ci.yml can run on a pull request, so the required-check count holds.

The exit criterion of the recorded advisor attacks ends with "the
required-check count is unchanged". Every job in .github/workflows/ci.yml is
either a required check on main or one of the unit test shards the required
`policy` job needs (config/facts.yaml, `required_checks`), and scripts/facts.py
counts that fact as the ci.yml jobs outside `policy`'s needs. The count is ten
since the sixth lab job lab-6 landed, and AGENTS.md names the ten jobs beside the
`required_checks` marker. The recorded attacks run in those shards, which
between them name every test module under tests/, so they add no check.

The shards are not required checks of their own, so `policy` stands for them:
it runs with `if: always()`, since a job skipped because a job it needs failed
is a skipped check, which GitHub counts as passed, and its first step fails
unless every shard's result is exactly success (scripts/facts.py
`gate_errors`). Until the repository's debut the shards skip on a pull
request (the Actions minutes trim, 2026-11-05), and there the first step
fails unless every shard's result is exactly skipped, so a shard that ran and
failed still fails it.

The count alone would miss a check that comes from another workflow, since a
pull request waits on every workflow it triggers. So these tests also hold
every other workflow to the triggers `schedule` and `workflow_dispatch`, as
.github/workflows/image-arch.yml has, apart from the one file
.github/workflows/workflow-guard.yml, which GitHub runs from main on
pull_request_target and scripts/check_repo.py holds byte for byte, and keep ci.yml's jobs from being
switched on or off by the event that started the run, the daily schedule
above all, whether an expression or a step's shell reads it, apart from the
one freshness flag that `repo-checks` passes to scripts/check_repo.py, the
one `if` each shard carries to skip on a pull request, and the policy gate
step's read of the event, which scripts/check_repo.py `shard_job` and
scripts/facts.py `gate_step` hold exactly. A job
with a `strategy` matrix would add one check per entry under the same count,
so no ci.yml job has one; a job that calls a reusable workflow gets the
checks of that workflow's jobs, so no ci.yml job calls one. A required check
is matched by name, so no two jobs report one check name, and a key given
twice in ci.yml is refused rather than read by its last value. A weekly workflow
for live attacks is held to the same triggers the day it lands.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import tomllib
from pathlib import Path
from types import ModuleType

import pytest
import yaml

import workflows

REPO = Path(__file__).resolve().parents[2]
FOLDER = REPO / ".github" / "workflows"
CI = FOLDER / "ci.yml"
GUARD = FOLDER / "workflow-guard.yml"
NEGATIVE = Path(__file__).resolve().parent / "data" / "workflow-pull-request.yml"

# The required checks, by the name GitHub gives each one (lab-2
# is the second lab job; lab-3 the third; lab-4 the fourth; lab-5 the fifth; lab-6 the sixth).
BEFORE = ("policy", "lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "repo-checks", "secrets", "workflow-audit")
# The unit test shards the policy job needs, which are not required checks of their own.
SHARDS = ("unit-1", "unit-2", "unit-3", "unit-4", "unit-5")
WORDS = {"ten": 10}

# The one place a ci.yml job reads the schedule: the freshness flag of check_repo.py.
FRESHNESS_FLAG = ("repo-checks", "${{ github.event_name == 'schedule' && '--strict-freshness' || '' }}")
# The Actions minutes trim (2026-11-05): until the debut each shard skips on a pull request through this one if, and the
# policy job's gate step reads the event to pass a pull request only when every shard was skipped.
SKIP_ON_PULL_REQUEST = "github.event_name != 'pull_request'"
GATE_EVENT = "${{ github.event_name }}"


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


def test_ci_has_the_ten_jobs_the_docs_count() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    word, named = agents_line()
    assert named == BEFORE
    assert WORDS[word] == len(BEFORE)
    assert set(ci["jobs"]) == set(BEFORE) | set(SHARDS)
    assert facts.gate_needs(ci) == list(SHARDS)
    assert facts.ci_check_names(ci) == set(BEFORE)
    assert facts.count("required_ci_jobs") == len(BEFORE)
    fact = yaml.safe_load((REPO / "config/facts.yaml").read_text(encoding="utf-8"))["facts"]["required_checks"]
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
        assert f'  test "${variable}" = skipped ||' in first["run"]
    # On a pull request one exit for each shard's result unless it was skipped; on any other event one for each shard's
    # result, one for each shard's count, and one for the floor.
    assert first["run"].count("exit 1") == 3 * len(SHARDS) + 1


def test_policy_on_a_pull_request_passes_only_when_every_shard_was_skipped() -> None:
    ci = workflows.load(CI)
    first = ci["jobs"]["policy"]["steps"][0]
    assert first["env"]["EVENT_NAME"] == GATE_EVENT
    lines = first["run"].splitlines()
    assert lines[0] == 'if [ "$EVENT_NAME" = pull_request ]; then'
    block = lines[1:lines.index("fi")]
    assert block[:len(SHARDS)] == [
        f'  test "${facts_module().result_variable(s)}" = skipped || {{ echo "{s} ended'
        f' ${facts_module().result_variable(s)} on a pull request, where every unit test shard is skipped"; exit 1; }}'
        for s in SHARDS]
    assert block[len(SHARDS):] == [
        "  echo \"On a pull request every unit test shard is skipped: the unit tests run in the daily run on main and"
        " on the developer's machine\"", "  exit 0"]
    for shard in SHARDS:
        assert ci["jobs"][shard]["if"] == SKIP_ON_PULL_REQUEST, shard


def _policy(ci: dict, **change: object) -> dict:
    """ci.yml with the policy job's keys changed; a value of None drops the key."""
    job = {k: v for k, v in {**ci["jobs"]["policy"], **change}.items() if v is not None}
    return {**ci, "jobs": {**ci["jobs"], "policy": job}}


def test_a_shard_dropped_from_policys_needs_fails_the_check() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    for shard in SHARDS:
        dropped = _policy(ci, needs=[s for s in SHARDS if s != shard])
        # The gate step still reads the dropped shard, which policy no longer waits for.
        assert any("first step" in e for e in facts.gate_errors(dropped)), shard
        # And the dropped shard now counts as a required check that the ruleset does not hold.
        assert facts.ci_check_names(dropped) == set(BEFORE) | {shard}, shard


def test_a_policy_job_without_if_always_fails_the_check() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    for condition in (None, "success()", "!cancelled()", "${{ !cancelled() }}", "always() && false"):
        errors = facts.gate_errors(_policy(ci, **{"if": condition}))
        assert len(errors) == 1 and "if: always()" in errors[0], condition
    assert facts.gate_errors(_policy(ci, **{"if": "${{ always() }}"})) == []
    for value in (True, "${{ true }}"):
        assert any("continue-on-error" in e for e in facts.gate_errors(_policy(ci, **{"continue-on-error": value}))), value


def test_a_gate_step_that_misses_a_shard_or_lets_one_through_fails_the_check() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    steps = ci["jobs"]["policy"]["steps"]
    first = steps[0]
    last = facts.result_variable(SHARDS[-1])
    run_lines = first["run"].splitlines()
    mutants = {
        "moved to second": [steps[1], first, *steps[2:]],
        "removed": steps[1:],
        "a shard's line removed": [{**first, "run": "\n".join(run_lines[:2]) + "\n"}, *steps[1:]],
        "a shard's result read from another job": [{**first, "env": {**first["env"], last: "${{ needs.unit-1.result }}"}}, *steps[1:]],
        "skipped allowed": [{**first, "run": first["run"].replace("= success", "!= failure")}, *steps[1:]],
        "never fails": [{**first, "run": "exit 0\n" + first["run"]}, *steps[1:]],
        "allowed to fail": [{**first, "continue-on-error": True}, *steps[1:]],
        "allowed to fail by an expression": [{**first, "continue-on-error": "${{ true }}"}, *steps[1:]],
        "switched off": [{**first, "if": "false"}, *steps[1:]],
        # On a pull request the shards are skipped, and the step passes only then.
        "a failed shard let through on a pull request":
            [{**first, "run": first["run"].replace("= skipped ||", "!= success ||")}, *steps[1:]],
        "any result let through on a pull request":
            [{**first, "run": "".join(line for line in first["run"].splitlines(keepends=True)
                                      if not line.startswith('  test "$RESULT_'))}, *steps[1:]],
        "one shard's result left out on a pull request":
            [{**first, "run": first["run"].replace(f'  test "${last}" = skipped', f'  true "${last}" = skipped')},
             *steps[1:]],
        "the event given as a literal": [{**first, "env": {**first["env"], "EVENT_NAME": "pull_request"}}, *steps[1:]],
        "the event read from elsewhere":
            [{**first, "env": {**first["env"], "EVENT_NAME": "${{ github.event.action }}"}}, *steps[1:]],
        "the pull request branch taken on every event but the daily run":
            [{**first, "run": first["run"].replace('[ "$EVENT_NAME" = pull_request ]', '[ "$EVENT_NAME" != schedule ]')},
             *steps[1:]],
    }
    for what, changed in mutants.items():
        assert changed != steps, what
        errors = facts.gate_errors(_policy(ci, steps=changed))
        assert len(errors) == 1 and "first step" in errors[0], what


# The fewest tests the shards may run between them (GA-314): tests/shardcount.py counts what each one ran, each shard
# publishes it as its collected output, and the policy job's first step sums them.
FLOOR_FILE = REPO / "scripts" / "ci-floor.toml"


def floor() -> int:
    return tomllib.loads(FLOOR_FILE.read_text(encoding="utf-8"))["collected"]


def test_policy_fails_unless_the_shards_ran_the_floor_of_tests_between_them() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    assert facts.collected_floor() == floor()
    first = ci["jobs"]["policy"]["steps"][0]
    for shard in SHARDS:
        variable = facts.collected_variable(shard)
        assert first["env"][variable] == "${{ needs.%s.outputs.collected }}" % shard
        assert f'[[ "${variable}" =~ ' in first["run"]
    assert "total=$((" + " + ".join(facts.collected_variable(s) for s in SHARDS) + "))" in first["run"]
    assert f'test "$total" -ge {floor()} ||' in first["run"]


def test_a_gate_step_that_loses_the_count_or_the_floor_fails_the_check() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    steps = ci["jobs"]["policy"]["steps"]
    first = steps[0]
    last = facts.collected_variable(SHARDS[-1])
    lines = first["run"].splitlines(keepends=True)
    counts = [line for line in lines if line.startswith("[[ ")]
    results_only = {**first, "env": {k: v for k, v in first["env"].items() if k.startswith("RESULT_")},
                    "run": "".join(line for line in lines if line.startswith("test \"$RESULT_"))}
    mutants = {
        "the count missing": results_only,
        "a shard's count left out of the sum": {**first, "run": first["run"].replace(f" + {last}))", "))")},
        "a shard's count read from another shard": {**first, "env": {**first["env"], last: "${{ needs.unit-1.outputs.collected }}"}},
        "a shard's count read from its result": {**first, "env": {**first["env"], last: "${{ needs.%s.result }}" % SHARDS[-1]}},
        "a shard's count not checked": {**first, "run": first["run"].replace(counts[1], "")},
        "an empty count allowed": {**first, "run": first["run"].replace("{0,8})$ ]]", "{0,8})?$ ]]")},
        "a count of any digits allowed": {**first, "run": first["run"].replace("^(0|[1-9][0-9]{0,8})$", "^[0-9]*$")},
        "the floor lowered in the step": {**first, "run": first["run"].replace(f"-ge {floor()} ", "-ge 0 ")},
        "the floor read from elsewhere": {**first, "env": {**first["env"], "FLOOR": "${{ vars.FLOOR }}"},
                                          "run": first["run"].replace(f"-ge {floor()} ", '-ge "$FLOOR" ')},
        "the sum compared the other way": {**first, "run": first["run"].replace(" -ge ", " -le ")},
    }
    # Each shard's count left out of the sum, the first one's included.
    total = "total=$((" + " + ".join(facts.collected_variable(s) for s in SHARDS) + "))"
    for shard in SHARDS:
        kept = " + ".join(facts.collected_variable(s) for s in SHARDS if s != shard)
        mutants[f"{shard}'s count left out of the sum"] = {**first, "run": first["run"].replace(total, f"total=$(({kept}))")}
    for what, changed in mutants.items():
        assert changed != first, what
        errors = facts.gate_errors(_policy(ci, steps=[changed, *steps[1:]]))
        assert len(errors) == 1 and "first step" in errors[0], what


def test_the_floor_is_read_from_its_own_file(tmp_path: Path) -> None:
    """The gate step's floor is the one in scripts/ci-floor.toml, so a step whose floor differs fails the check."""
    ci = workflows.load(CI)
    facts = facts_module()
    (tmp_path / "scripts").mkdir()
    facts.ROOT = tmp_path
    (tmp_path / "scripts" / "ci-floor.toml").write_text(f"collected = {floor()}\n")
    assert facts.gate_errors(ci) == []
    (tmp_path / "scripts" / "ci-floor.toml").write_text(f"collected = {floor() + 1}\n")
    errors = facts.gate_errors(ci)
    assert len(errors) == 1 and "first step" in errors[0] and f"-ge {floor() + 1} ||" in errors[0]
    (tmp_path / "scripts" / "ci-floor.toml").unlink()
    errors = facts.gate_errors(ci)
    assert len(errors) == 1 and errors[0].startswith("scripts/ci-floor.toml: "), errors


def _gate_run(facts: ModuleType, counts: list[str], results: list[str] | None = None,
              event: str = "schedule") -> subprocess.CompletedProcess[str]:
    """The gate step's script, run by bash -e as GitHub runs a step, for these shard outputs on this event."""
    step = facts.gate_step(list(SHARDS), floor=30)
    env = {"PATH": os.environ.get("PATH", ""), "EVENT_NAME": event}
    for shard, count, result in zip(SHARDS, counts, results or ["success"] * len(SHARDS), strict=True):
        env[facts.result_variable(shard)] = result
        env[facts.collected_variable(shard)] = count
    assert set(env) - {"PATH"} == set(step["env"])
    return subprocess.run(["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=30,
                          check=False)


def _gate_script(facts: ModuleType, counts: list[str], results: list[str] | None = None,
                 event: str = "schedule") -> int:
    """The exit status of the gate step's script for these shard outputs on this event."""
    return _gate_run(facts, counts, results, event).returncode


SKIPPED = ["skipped"] * len(SHARDS)


def test_the_gate_script_on_a_pull_request_passes_only_when_every_shard_was_skipped() -> None:
    facts = facts_module()
    passed = _gate_run(facts, ["", "", "", "", ""], SKIPPED, "pull_request")
    assert passed.returncode == 0
    assert passed.stdout == ("On a pull request every unit test shard is skipped: the unit tests run in the daily run on"
                             " main and on the developer's machine\n")
    # A shard that ran on a pull request fails the step, whatever it ended in and whatever count it published.
    for result in ("failure", "cancelled", "success", ""):
        for i, shard in enumerate(SHARDS):
            results = [*SKIPPED[:i], result, *SKIPPED[i + 1:]]
            failed = _gate_run(facts, ["10", "10", "5", "3", "2"], results, "pull_request")
            assert failed.returncode == 1, (result, shard)
            assert failed.stdout == f"{shard} ended {result} on a pull request, where every unit test shard is skipped\n"
    # On every other event a skipped shard fails the step, as before.
    for event in ("schedule", "workflow_dispatch", "push", "", "pull_request_target", "Pull_Request"):
        assert _gate_script(facts, ["", "", "", "", ""], SKIPPED, event) == 1, event
        assert _gate_script(facts, ["10", "10", "5", "3", "2"], None, event) == 0, event


def test_the_gate_script_of_shards_that_run_everywhere_passes_no_skip_on_any_event() -> None:
    """The form where the shards run on a pull request too: the script reads no event, so nothing about one lets a shard through."""
    facts = facts_module()
    step = facts.gate_step(list(SHARDS), floor=30, skips=False)
    assert "EVENT_NAME" not in step["env"] and "skipped" not in step["run"] and "EVENT_NAME" not in step["run"]
    assert "skipped" not in step["name"] and step["run"].count("exit 1") == 2 * len(SHARDS) + 1 and "exit 0" not in step["run"]

    def ended(results: list[str], counts: list[str]) -> int:
        env = {"PATH": os.environ.get("PATH", ""), "EVENT_NAME": "pull_request"}
        for shard, count, result in zip(SHARDS, counts, results, strict=True):
            env[facts.result_variable(shard)], env[facts.collected_variable(shard)] = result, count
        return subprocess.run(["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=30, check=False).returncode

    passed, counts = ["success"] * len(SHARDS), ["10", "10", "5", "3", "2"]
    assert ended(passed, counts) == 0
    assert ended(SKIPPED, [""] * len(SHARDS)) == 1 and ended(passed, ["10", "10", "5", "3", "1"]) == 1
    for result in ("skipped", "failure", "cancelled", ""):
        for i in range(len(SHARDS)):
            assert ended([*passed[:i], result, *passed[i + 1:]], counts) == 1, (result, i)


def test_the_gate_script_passes_only_a_whole_count_at_or_over_the_floor(tmp_path: Path) -> None:
    facts = facts_module()
    assert _gate_script(facts, ["10", "10", "5", "3", "2"]) == 0
    assert _gate_script(facts, ["0", "0", "0", "0", "30"]) == 0
    assert _gate_script(facts, ["10", "10", "5", "3", "1"]) == 1
    assert _gate_script(facts, ["10", "10", "5", "3", "2"], ["success", "success", "success", "success", "failure"]) == 1
    marker = tmp_path / "ran"
    for bad in ["", " ", "x", "12a", "-5", "+5", "1e3", " 30", "30 ", "30\n", "5\n25", "030", "0x1f", "1" * 10,
                f"a[$(touch {marker})]", f"$(touch {marker})", "COLLECTED_UNIT_1"]:
        assert _gate_script(facts, ["10", "10", "5", "5", bad]) == 1, repr(bad)
        assert _gate_script(facts, [bad, "10", "10", "5", "5"]) == 1, repr(bad)
    assert not marker.exists()


def _gated(ci: dict, facts: ModuleType, needs: list[str], **jobs: object) -> dict:
    """ci.yml with the policy job needing `needs` through the gate step built for them, and `jobs` added."""
    policy = {**ci["jobs"]["policy"], "needs": needs, "steps": [facts.gate_step(needs), *ci["jobs"]["policy"]["steps"][1:]]}
    return {**ci, "jobs": {**ci["jobs"], **jobs, "policy": policy}}


def test_two_needs_that_share_a_result_variable_fail_the_check() -> None:
    """result_variable maps unit-1, unit_1 and Unit-1 to one name, so a gate step built for both reads one result
    once and the other shard could fail unseen."""
    ci = workflows.load(CI)
    facts = facts_module()
    for twin in ("unit_1", "Unit-1"):
        errors = facts.gate_errors(_gated(ci, facts, [SHARDS[0], twin, *SHARDS[1:]], **{twin: ci["jobs"][SHARDS[0]]}))
        assert any("share the result variable RESULT_UNIT_1" in e for e in errors), (twin, errors)
        assert any(f"needs {twin}; " in e for e in errors), (twin, errors)
    errors = facts.gate_errors(_gated(ci, facts, [SHARDS[0], *SHARDS]))
    assert errors == [f"ci.yml: the policy job needs {SHARDS[0]} more than once"]


def test_a_need_outside_the_shard_names_fails_the_check() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    for name in ("lab", "unit-0", "unit-01", "unit-4a", "shard-4", "tests"):
        jobs = {} if name in ci["jobs"] else {name: ci["jobs"][SHARDS[0]]}
        errors = facts.gate_errors(_gated(ci, facts, [*SHARDS, name], **jobs))
        assert errors == [f"ci.yml: the policy job needs {name}; the jobs it needs are the unit test shards, named"
                          " unit-1, unit-2 and so on, one result variable each"], name
    assert facts.gate_errors(_gated(ci, facts, [*SHARDS, "unit-6"], **{"unit-6": ci["jobs"][SHARDS[0]]})) == []


def test_a_need_that_is_no_job_fails_the_check() -> None:
    ci = workflows.load(CI)
    facts = facts_module()
    missing = "ci.yml: the policy job needs unit-6, which is not a job in ci.yml"
    assert facts.gate_errors(_gated(ci, facts, [*SHARDS, "unit-6"])) == [missing]
    assert facts.gate_errors(_gated(ci, facts, [*SHARDS, "unit-6"], **{"unit-6": None})) == [missing]


def test_needs_written_as_one_string_are_read() -> None:
    facts = facts_module()
    assert facts.gate_needs({"jobs": {"policy": {"needs": "unit-1"}}}) == ["unit-1"]
    assert facts.gate_needs({"jobs": {"policy": {"steps": []}}}) == []


def test_a_policy_job_with_no_steps_fails_the_check() -> None:
    ci = workflows.load(CI)
    errors = facts_module().gate_errors(_policy(ci, steps=None))
    assert len(errors) == 1 and "first step" in errors[0]


ROUTES = (("env", {"PYTEST_ADDOPTS": "--collect-only"}), ("env", {"BASH_ENV": "/dev/null"}),
          ("defaults", {"run": {"shell": "true {0}"}}))


def test_env_or_defaults_on_the_policy_job_fail_the_check() -> None:
    """Job env reaches the gate step, and a default shell of `true {0}` would pass it without running a line."""
    ci = workflows.load(CI)
    facts = facts_module()
    for key, value in ROUTES:
        errors = facts.gate_errors(_policy(ci, **{key: value}))
        assert errors == [f"ci.yml: the policy job sets {key}, which reaches its gate step; it sets none"], (key, value)


def test_env_or_defaults_on_the_workflow_fail_the_check() -> None:
    """Workflow env and defaults reach the gate step and every shard: PYTEST_ADDOPTS=--collect-only would run no
    test, BASH_ENV runs a file before each step, and a default shell can skip the commands."""
    ci = workflows.load(CI)
    facts = facts_module()
    for key, value in ROUTES:
        errors = facts.gate_errors({**ci, key: value})
        assert errors == [f"ci.yml: the workflow sets {key}, which reaches the policy job and every shard it needs; it"
                          " sets none"], (key, value)


def test_an_unquoted_on_key_is_read_as_the_triggers() -> None:
    assert workflows.triggers(workflows.load(NEGATIVE)) == {"pull_request", "schedule", "workflow_dispatch"}
    assert workflows.triggers(workflows.load(CI)) == {"pull_request", "schedule", "workflow_dispatch"}
    assert workflows.triggers({"on": "push"}) == {"push"}
    assert workflows.triggers({True: ["push", "schedule"]}) == {"push", "schedule"}


def test_ci_runs_on_pull_requests_once_a_day_and_by_hand_and_never_on_a_push() -> None:
    # The Actions minutes trim (2026-11-05): a merge to main starts no run, so the daily schedule is the run that
    # tests main, and a person can start one by hand. The trigger mapping is read as written, its values included.
    on = workflows.load(CI)["on"]
    assert on == {"pull_request": None, "workflow_dispatch": None, "schedule": [{"cron": "17 9 * * *"}]}


def check_repo_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_repo_for_required_checks", REPO / "scripts" / "check_repo.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_other_workflow_runs_on_a_pull_request() -> None:
    # The one exception, by exact name: workflow-guard.yml runs on pull_request_target, as main's copy, and adds the
    # workflow-guard check. scripts/check_repo.py holds it byte for byte, so it is the file this assert reads.
    assert GUARD.read_bytes() == check_repo_module().GUARD_WORKFLOW.encode("utf-8")
    assert workflows.triggers(workflows.load(GUARD)) == {"pull_request_target"}
    others = [p for p in workflows.found(FOLDER) if p != CI and p.name != "workflow-guard.yml"]
    assert others, "tool-freshness.yml is the positive fixture"
    for path in others:
        assert workflows.outside_schedule(path) == set(), path.name
    assert workflows.outside_schedule(NEGATIVE) == {"pull_request"}


def test_no_ci_job_is_switched_by_the_schedule_but_the_freshness_flag() -> None:
    # Besides the freshness flag, only each shard's skip on a pull request and the gate step's read of the event, which
    # the shard template and the gate step hold exactly.
    ci = workflows.load(CI)
    assert workflows.schedule_switches(ci) == [*((s, SKIP_ON_PULL_REQUEST) for s in SHARDS), ("policy", GATE_EVENT),
                                               FRESHNESS_FLAG]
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


def test_a_second_check_with_a_required_checks_name_fails_the_check() -> None:
    """A required check is matched by name, so a second job reporting the name `policy` could answer for it."""
    ci = workflows.load(CI)
    facts = facts_module()
    for name in ("policy", "Policy", "repo-checks", "${{ 'policy' }}"):
        lab = {**ci["jobs"]["lab"], "name": name}
        errors = facts.gate_errors({**ci, "jobs": {**ci["jobs"], "lab": lab}})
        assert errors == [f"ci.yml: the lab job reports its check as {name}; each job's check takes a name of its own,"
                          " written out, so no second check can answer for a required one"], name
    assert facts.gate_errors({**ci, "jobs": {**ci["jobs"], "lab": {**ci["jobs"]["lab"], "name": "lab tests"}}}) == []


def test_a_key_given_twice_in_a_workflow_is_refused() -> None:
    """PyYAML keeps the last of two equal keys, so the checks could read another job than the one GitHub runs."""
    facts = facts_module()
    text = "jobs:\n  policy:\n    steps: []\n  policy:\n    steps: []\n"
    try:
        facts.load_yaml(text, "ci.yml")
    except facts.FactError as exc:
        assert str(exc) == ("ci.yml: line 4: the key policy is given twice in one mapping; GitHub and these checks could"
                            " read different values, so each key appears once")
    else:
        raise AssertionError("a key given twice loaded")
    assert facts.load_yaml(text.replace("  policy:\n    steps: []\n", "", 1) + "on: [push]\n", "ci.yml") == {
        "jobs": {"policy": {"steps": []}}, True: ["push"]}


GATE_KEYS = "it has only needs, if, runs-on, timeout-minutes and steps, so nothing around its gate step changes what it runs"
BASH_ENV = {"BASH_ENV": '$(printf "exit 0\\n" > /tmp/g; echo /tmp/g)'}


@pytest.mark.parametrize("key, value", [
    ("container", "attacker/image:1"),
    ("container", {"image": "ubuntu:24.04", "env": BASH_ENV}),
    ("services", {"db": {"image": "postgres"}}),
    ("strategy", {"matrix": {"n": [1]}}),
], ids=["container-image", "container-env", "services", "strategy"])
def test_a_policy_job_key_that_reaches_its_gate_step_fails_the_check(key: str, value: object) -> None:
    """A container's env reaches every step: BASH_ENV can make the exact gate step exit 0 whatever the shards ended
    in. A container image, services or a matrix change where and how the gate step runs."""
    errors = facts_module().gate_errors(_policy(workflows.load(CI), **{key: value}))
    assert errors == [f"ci.yml: the policy job sets {key}; {GATE_KEYS}"]


def test_a_policy_job_off_ubuntu_latest_fails_the_check() -> None:
    errors = facts_module().gate_errors(_policy(workflows.load(CI), **{"runs-on": "self-hosted"}))
    assert errors == ["ci.yml: the policy job runs on self-hosted; it runs on ubuntu-latest, as the shards do"]


@pytest.mark.parametrize("jid, value", [
    ("policy", "write-all"), ("lab", "write-all"), ("policy", {"checks": "write"}), ("lab", {"checks": "write"}),
], ids=["policy-write-all", "lab-write-all", "policy-checks-write", "lab-checks-write"])
def test_job_permissions_fail_the_check(jid: str, value: object) -> None:
    """Every job keeps the workflow's contents: read; a job's own permissions could hand its steps a write token, and
    checks: write lets a step post a passing check under any name, policy's too."""
    ci = workflows.load(CI)
    job = {**ci["jobs"][jid], "permissions": value}
    errors = facts_module().gate_errors({**ci, "jobs": {**ci["jobs"], jid: job}})
    assert errors == [f"ci.yml: the {jid} job sets permissions; no job does, so each keeps the workflow's contents: read"]


@pytest.mark.parametrize("value", ["write-all", {"contents": "write"}, {"contents": "read", "actions": "write"}, None],
                         ids=["write-all", "contents-write", "actions-write", "none"])
def test_workflow_permissions_other_than_contents_read_fail_the_check(value: object) -> None:
    ci = workflows.load(CI)
    assert ci["permissions"] == {"contents": "read"}
    changed = {k: v for k, v in {**ci, "permissions": value}.items() if v is not None}
    errors = facts_module().gate_errors(changed)
    assert errors == [f"ci.yml: the workflow's permissions are {value}; they are exactly contents: read"]
