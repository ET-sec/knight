"""A Semgrep rule that runs out of time on a file is skipped on that file, and the scan still exits 0, so the policy
job's Semgrep step passed with a rule that never ran. The step now writes the
scan's JavaScript Object Notation (JSON) to a file and scripts/semgrep_clean.py fails it when the JSON lists any
error, a timeout among them, any result, or any rule it lists in skipped_rules.

The tests that run Semgrep need it, found as tests/test_semgrep.py finds it: they skip without it and fail under CI.
"""

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import childenv
import pytest
import yaml
from test_semgrep import REPO, SCAN_SECONDS, SEMGREP, needs_semgrep

CHECKER = REPO / "scripts" / "semgrep_clean.py"
WORKFLOW = REPO / ".github" / "workflows" / "ci.yml"
SEMGREP_IN_CI = '"$RUNNER_TEMP/semgrep/bin/semgrep"'
CHECK_SECONDS = 60
# The policy job's scan before this fix, word for word.
OLD_SCAN = ["scan", "--metrics=off", "--error", "--disable-nosem", "--config", "scripts/semgrep/knight.yml",
            "--exclude", "scripts/semgrep", "."]
# Four calls joined by ellipses: in one function of 3000 calls the matcher tries ordered choices of four calls, which
# takes far longer than a second (more than 20 seconds on a laptop). The name on the last line sits in a comment, so
# Semgrep's prefilter lets the rule run, and no call matches it, so the rule finds nothing.
SLOW_RULE = """rules:
  - id: knight.test-slow
    languages: [python]
    severity: ERROR
    message: a rule too slow to finish on a large function
    pattern: |
      $A(...)
      ...
      $B(...)
      ...
      $C(...)
      ...
      $D(...)
      ...
      never_called_anywhere()
"""
CALLS = 3000


def slow_tree(tmp_path: Path) -> Path:
    """A tree whose scripts/semgrep/knight.yml is the slow rule, with one large function for it to time out on."""
    root = tmp_path / "tree"
    (root / "scripts" / "semgrep").mkdir(parents=True)
    (root / "scripts" / "semgrep" / "knight.yml").write_text(SLOW_RULE, encoding="utf-8")
    body = "".join(f"    g{i}(x)\n" for i in range(CALLS))
    (root / "big.py").write_text(f"def f(x):\n{body}# never_called_anywhere\n", encoding="utf-8")
    return root


def semgrep_env(tmp_path: Path) -> dict[str, str]:
    return {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0", "RUNNER_TEMP": str(tmp_path / "runner"),
            "SEMGREP_SETTINGS_FILE": str(tmp_path / "semgrep-settings.yml"),
            "SEMGREP_LOG_FILE": str(tmp_path / "semgrep.log")}


def scan_step() -> list[str]:
    """The run lines of the policy job step that runs the Semgrep scan."""
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    steps = [s for s in jobs["policy"]["steps"] if f"{SEMGREP_IN_CI} scan" in str(s.get("run", ""))]
    assert len(steps) == 1, steps
    return [line for line in steps[0]["run"].splitlines() if line.strip()]


def check(path: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    return subprocess.run([sys.executable, str(CHECKER), str(path)], capture_output=True, text=True,
                          timeout=CHECK_SECONDS, check=False, env=env)


@needs_semgrep
def test_a_rule_that_times_out_on_a_file_fails_the_policy_job_semgrep_step(tmp_path):
    # Failed before its fix: the step ran the old scan alone, which exits 0 with the timeout only in its JSON errors.
    if SEMGREP is None:
        pytest.fail("CI is set and Semgrep is missing, so the policy job's scan was never tested")
    root = slow_tree(tmp_path)
    env = semgrep_env(tmp_path)
    (tmp_path / "runner").mkdir()
    # An integer timeout: a fractional --timeout makes Semgrep 1.182.1 exit 2 with no output.
    old = subprocess.run([SEMGREP, OLD_SCAN[0], "--timeout", "1", *OLD_SCAN[1:], "--json-output",
                          str(tmp_path / "old.json")], cwd=root, env=env, capture_output=True, text=True,
                         timeout=SCAN_SECONDS, check=False)
    assert old.returncode == 0, old.stdout + old.stderr
    seen = json.loads((tmp_path / "old.json").read_text(encoding="utf-8"))
    assert seen["results"] == []
    # Semgrep names a rule from a local file by the file's path, then the rule's id.
    errors = [(e["type"], e["rule_id"], e["path"]) for e in seen["errors"]]
    assert errors == [("Timeout", "scripts.semgrep.knight.test-slow", "big.py")]

    # The step as CI runs it under bash -e, with the same timeout added to its scan and the planted case test left
    # out, since the tree has no planted cases.
    lines = [line for line in scan_step() if " --test " not in line]
    script = "\n".join(lines).replace(f"{SEMGREP_IN_CI} scan", f"{shlex.quote(SEMGREP)} scan --timeout 1").replace(
        "python scripts/", f"{shlex.quote(sys.executable)} {shlex.quote(str(REPO))}/scripts/")
    step = subprocess.run(["bash", "-e", "-c", script], cwd=root, env=env, capture_output=True, text=True,
                          timeout=SCAN_SECONDS, check=False)
    assert step.returncode != 0, step.stdout + step.stderr
    assert "Timeout" in step.stdout + step.stderr
    assert "knight.test-slow" in step.stdout + step.stderr


@pytest.mark.parametrize("data, fails, says", [
    ({"results": [], "errors": []}, False, "0 results, 0 errors"),
    ({"results": [], "errors": [{"type": "Timeout", "rule_id": "knight.x", "path": "a.py", "level": "warn",
                                 "message": "Timeout when running knight.x on a.py:\n "}]}, True, "Timeout"),
    ({"results": [], "errors": [{"type": "Syntax error", "path": "b.py", "level": "warn", "message": "bad"}]},
     True, "Syntax error"),
    ({"results": [{"check_id": "knight.subprocess-shell", "path": "c.py", "start": {"line": 3}}], "errors": []},
     True, "knight.subprocess-shell"),
    ({"results": []}, True, "errors"),
    ({"errors": []}, True, "results"),
    ({"results": [], "errors": "none"}, True, "errors"),
    ([], True, "object"),
    ({"results": [], "errors": [], "skipped_rules": []}, False, "0 results, 0 errors"),
    ({"results": [], "errors": [], "skipped_rules": [{"rule_id": "knight.x", "details": "invalid pattern\n more",
                                                      "position": {"path": "knight.yml", "line": 4}}]},
     True, "skipped rule: knight.x: invalid pattern"),
    ({"results": [], "errors": [], "skipped_rules": "none"}, True, "skipped_rules"),
    ({"results": [], "errors": [], "skipped_rules": None}, True, "skipped_rules"),
], ids=["clean", "timeout", "syntax-error", "result", "no-errors-key", "no-results-key", "errors-not-a-list",
        "not-an-object", "clean-with-no-skipped-rule", "skipped-rule", "skipped-rules-not-a-list",
        "skipped-rules-null"])
def test_the_checker_passes_only_a_scan_with_no_result_and_no_error(tmp_path, data, fails, says):
    # Failed before its fix: there was no checker. The skipped-rule cases failed before the checker read skipped_rules:
    # a rule Semgrep lists there never ran, and the scan passed.
    path = tmp_path / "semgrep.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    run = check(path)
    assert run.returncode == (1 if fails else 0), run.stdout + run.stderr
    assert says in run.stdout + run.stderr


@pytest.mark.parametrize("content", [None, "", "{not json"], ids=["missing", "empty", "not-json"])
def test_the_checker_fails_when_the_scan_left_no_readable_json(tmp_path, content):
    # Failed before its fix: there was no checker. A scan that wrote nothing must not pass.
    path = tmp_path / "semgrep.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    run = check(path)
    assert run.returncode == 1, run.stdout + run.stderr
