"""Knight's own Semgrep rules, scripts/semgrep/knight.yml: each one has a planted case, and the scan the policy job runs
fails on a planted call.

The scan test needs Semgrep, found through KNIGHT_SEMGREP or on the path. It skips on a machine without it and fails
under CI, where the unit test shards install it from scripts/requirements-semgrep.txt.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "scripts" / "semgrep" / "knight.yml"
PLANTED = REPO / "scripts" / "semgrep" / "knight.py"
SEMGREP = os.environ.get("KNIGHT_SEMGREP") or shutil.which("semgrep")
SCAN_SECONDS = 300
# The line before each policy scan, word for word: a .semgrepignore file in any folder, tracked or not, takes files out
# of the scan and it still exits 0, so the step fails before the scan when find sees one.
# find skips the top .git folder, which Semgrep does not read, so a stray file there does not fail the step.
SEMGREPIGNORE_GUARD = ('found="$(find . -path ./.git -prune -o -iname .semgrepignore -print)" && test -z "$found" ||'
                       ' { echo "semgrep: no scan runs while a .semgrepignore file is in the tree, since it takes files'
                       ' out of the scan: $found" >&2; exit 1; }')

needs_semgrep = pytest.mark.skipif(SEMGREP is None and "CI" not in os.environ,
                                   reason="semgrep not installed; set KNIGHT_SEMGREP or put it on the path")


# Each rule by id, in order, with the sha256 of everything it does: the canonical JSON (sorted keys) of the whole rule
# but its message and metadata. A pattern-not-inside, a languages or paths edit or any other change to what a rule
# matches moves its digest; `rule_digest` gives the new value.
RULE_DIGESTS = {
    "knight.subprocess-shell": "54627aff60b8276e2037a52bbe037b67895c9157369551bfbadd64e9c35c1d06",
    "knight.os-shell": "e7e88013e138ce87a5f200734bcb508b9346082ab3b400147c42a8dea8ddcb82",
    "knight.eval-exec": "5b3dfc4fe5cd69d2fff91837051468d6f15ebeb5e425f09d19d0a7bb2c82fad8",
    "knight.unsafe-load": "aba3a7e50dddbc3f47e271c32ce3cc6a5dab0e2921745df5064060d6629b1a88",
    "knight.archive-extract": "1f9478dde6f93a475d2755393f920a03ee3a7a876fcb7095b18ea443359d840f",
    "knight.tls-unverified": "8f8f9f79ef7f81101ba59f21a47a637adb011a48ec89a5a00e30f4a8e2608c96",
    "knight.tempfile-mktemp": "dc4886daa505393db8e648086d6993a91e36f0bd18cd1a6ec67fce58142bc918",
    "knight.subprocess-timeout": "3183884e5ccf82398dc6dcb76e4bc14be573b07e1cf6c71c460f71f658886d3c",
    "knight.no-container-logs": "226bd40b12a8da6ca4ca56a8dc5b5c19f05c554df043806c73cef57c13ed8652",
}


def rule_digest(rule: dict) -> str:
    """The sha256 of the canonical JSON of `rule` without its message and metadata, which change no match."""
    logic = {k: v for k, v in rule.items() if k not in ("message", "metadata")}
    return hashlib.sha256(json.dumps(logic, sort_keys=True).encode("utf-8")).hexdigest()


def rule_ids() -> list[str]:
    return [r["id"] for r in yaml.safe_load(RULES.read_text(encoding="utf-8"))["rules"]]


def scan(root: Path, tmp_path: Path, rules: Path = RULES) -> subprocess.CompletedProcess:
    """The rule-matching part of the policy job's scan (its size flag and JSON check are pinned by
    test_every_policy_scan_reads_files_of_any_size_and_its_json_is_checked), run in `root` with the rules file
    `rules`, with Semgrep's settings and log kept in the test's own folder."""
    if SEMGREP is None:
        pytest.fail("CI is set and Semgrep is missing, so the policy job's scan was never tested")
    env = {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0",
           "SEMGREP_SETTINGS_FILE": str(tmp_path / "semgrep-settings.yml"),
           "SEMGREP_LOG_FILE": str(tmp_path / "semgrep.log")}
    return subprocess.run([SEMGREP, "scan", "--metrics=off", "--error", "--disable-nosem", "--json", "--config",
                           str(rules), "--exclude", "scripts/semgrep", "."],
                          cwd=root, env=env, capture_output=True, text=True, timeout=SCAN_SECONDS, check=False)


def found(proc: subprocess.CompletedProcess) -> set[str]:
    """The ids of Knight's rules with a result in the scan's JSON, read by field: Semgrep names a result by the rule's
    id behind the path of its rules file's folder in dots, and its text output can cut that name across two lines
    (test_a_long_rules_path_does_not_hide_a_finding)."""
    named = {result["check_id"] for result in json.loads(proc.stdout)["results"]}
    return {rid for rid in RULE_DIGESTS for name in named if name == rid or name.endswith("." + rid)}


def test_every_knight_semgrep_rule_has_a_planted_case():
    # Failed before its fix: there was no rules file.
    ids = rule_ids()
    assert len(ids) == len(set(ids)) == 9
    text = PLANTED.read_text(encoding="utf-8")
    for rid in ids:
        assert re.search(rf"#\s*ruleid:\s*{re.escape(rid)}\s*$", text, re.M), f"{rid} has no # ruleid: case"
        assert re.search(rf"#\s*ok:\s*{re.escape(rid)}\s*$", text, re.M), f"{rid} has no # ok: case"


def test_each_rule_keeps_its_id_and_what_it_matches():
    """Each rule's id, the count and the digest of its logic are pinned, so a change to what a rule matches is loud in
    two places, the rule and RULE_DIGESTS, in the same pull request. Review is the control: a pull request can move
    both, and the pin only makes sure the second place shows in the diff.

    Failed before its fix, in a copy whose eval-exec rule gained a `pattern-not-inside: from __future__ import
    annotations ...` that skips 87 of the 88 files in src/: the old pin read only each rule's paths, so every test
    passed.
    """
    rules = yaml.safe_load(RULES.read_text(encoding="utf-8"))["rules"]
    assert [r["id"] for r in rules] == list(RULE_DIGESTS) and len(rules) == 9
    assert {r["id"]: rule_digest(r) for r in rules} == RULE_DIGESTS


# A narrowing that reads only a module's header: every module in src/ but one opens with this import, so a rule behind
# it skipped 87 of the 88 files there.
HEADER_SKIP = "from __future__ import annotations\n...\n"


def narrowed(rule: dict) -> dict:
    """`rule` with its patterns behind a pattern-not-inside of HEADER_SKIP."""
    logic = [{k: rule.pop(k)} for k in ("pattern", "pattern-either", "patterns", "pattern-regex") if k in rule]
    return {**rule, "patterns": [{"pattern-not-inside": HEADER_SKIP}, *logic]}


def planted_test(rules: list[dict], tmp_path: Path) -> subprocess.CompletedProcess:
    """`semgrep --test`, as the policy job runs it but with --json so each rule's result is read by field and with
    --strict so a rules file that does not load fails the run, over `rules` and a copy of the planted cases."""
    if SEMGREP is None:
        pytest.fail("CI is set and Semgrep is missing, so the planted cases were never tested")
    folder = tmp_path / "planted"
    folder.mkdir(exist_ok=True)
    shutil.copy2(PLANTED, folder / "knight.py")
    (folder / "knight.yml").write_text(yaml.safe_dump({"rules": rules}, sort_keys=False), encoding="utf-8")
    env = {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0",
           "SEMGREP_SETTINGS_FILE": str(tmp_path / "semgrep-settings.yml"),
           "SEMGREP_LOG_FILE": str(tmp_path / "semgrep.log")}
    return subprocess.run([SEMGREP, "--test", "--json", "--strict", "--metrics=off", str(folder)], env=env,
                          capture_output=True, text=True, timeout=SCAN_SECONDS, check=False)


def planted_checks(proc: subprocess.CompletedProcess) -> dict[str, dict]:
    """Each rule's check in a `planted_test` run's JSON, by rule id, after asserting the rules file loaded and the run
    checked exactly the nine rules of RULE_DIGESTS."""
    data = json.loads(proc.stdout)
    assert data["config_with_errors"] == [], proc.stdout + proc.stderr
    (config,) = data["results"].values()
    assert set(config["checks"]) == set(RULE_DIGESTS), proc.stdout + proc.stderr
    return config["checks"]


@needs_semgrep
def test_a_rule_that_skips_a_module_header_fails_its_planted_cases(tmp_path):
    """Every rule's planted cases sit below a header like a src module's, so a rule narrowed to skip such a module
    catches none of them and `semgrep --test` fails, whichever rule it is.

    Failed before its fix: the planted file opened with comments and no __future__ import, so eval-exec behind
    HEADER_SKIP still caught its cases and `semgrep --test` passed while the scan skipped nearly all of src/.
    """
    rules = yaml.safe_load(RULES.read_text(encoding="utf-8"))["rules"]
    ok = planted_test(rules, tmp_path)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    # The exit code alone would pass a run that checked fewer rules: each of the nine is checked and passed.
    assert [rid for rid, check in planted_checks(ok).items() if not check["passed"]] == [], ok.stdout + ok.stderr
    bad = planted_test([narrowed(dict(r)) for r in rules], tmp_path)
    assert bad.returncode != 0, bad.stdout + bad.stderr
    checks = planted_checks(bad)
    # Semgrep marks a check that errored as not passed, so with no error a false passed can only be a miss: each
    # narrowed rule ran and missed its cases.
    assert [rid for rid, check in checks.items() if check["errors"]] == [], bad.stdout + bad.stderr
    assert {rid for rid, check in checks.items() if not check["passed"]} == set(RULE_DIGESTS), bad.stdout + bad.stderr


@needs_semgrep
def test_a_planted_shell_true_call_fails_the_policy_job_semgrep_scan(tmp_path):
    # Failed before its fix: there was no rules file.
    root = tmp_path / "tree"
    (root / "src" / "knight").mkdir(parents=True)
    module = root / "src" / "knight" / "paths.py"
    clean = (REPO / "src" / "knight" / "paths.py").read_text(encoding="utf-8")
    module.write_text(clean, encoding="utf-8")
    ok = scan(root, tmp_path)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    module.write_text(clean + '\n\nimport subprocess\n\nsubprocess.run("id", shell=True, timeout=5, check=False)\n',
                      encoding="utf-8")
    bad = scan(root, tmp_path)
    assert bad.returncode == 1, bad.stdout + bad.stderr
    assert "knight.subprocess-shell" in found(bad), bad.stdout + bad.stderr


# Semgrep names a finding by the rule's id behind the path of its rules file's folder in dots, and under pytest it
# writes its text 120 columns wide whatever the terminal (its console module fixes the width when PYTEST_CURRENT_TEST is
# set), wrapping a rule's name at 111. So in a checkout with a long path the name runs past the line and is cut across
# two, and a rule id looked for in that text is not found while the scan still exits 1. Nine tests here were once red
# so: a checkout's path was 74 characters, so every shell and timeout id ran past
# 111 and the shorter tls-unverified id did not, and exactly the six shell and three timeout cases failed. The tests
# read each result's check_id from the JSON instead. Failed before its fix, reading the text: with this rules path, a
# folder name of 92 letters, Semgrep 1.183.0 cut knight.subprocess-shell inside its name (subproce, then ss-shell).
LONG_RULES = Path("rr") / ("a" * 92) / "knight.yml"


@needs_semgrep
def test_a_long_rules_path_does_not_hide_a_finding(tmp_path):
    root = tmp_path / "tree"
    (root / "src" / "knight").mkdir(parents=True)
    (root / LONG_RULES).parent.mkdir(parents=True)
    shutil.copy2(RULES, root / LONG_RULES)
    (root / "src" / "knight" / "stray.py").write_text(
        'import subprocess\n\nsubprocess.run("id", shell=True, timeout=5, check=False)\n', encoding="utf-8")
    bad = scan(root, tmp_path, LONG_RULES)
    assert bad.returncode == 1, bad.stdout + bad.stderr
    assert "knight.subprocess-shell" in found(bad), bad.stdout + bad.stderr
    # The scan read the rules at the long path, so the name it gave the result is the long one.
    assert [r["check_id"] for r in json.loads(bad.stdout)["results"]] == [
        "rr." + "a" * 92 + ".knight.subprocess-shell"], bad.stdout


@needs_semgrep
@pytest.mark.parametrize("planted, rule", [
    ('from subprocess import run\n\nrun(["id"], check=False)\n', "knight.subprocess-timeout"),
    ('import subprocess\n\nsubprocess.run(["id"], timeout=None, check=False)\n', "knight.subprocess-timeout"),
    ('from subprocess import run\n\nrun(["id"], timeout=None, check=False)\n', "knight.subprocess-timeout"),
    ('from subprocess import Popen\n\nPopen("id", shell=True)\n', "knight.subprocess-shell"),
    ('import subprocess as sp\n\nsp.run("id", shell=True, timeout=5, check=False)\n', "knight.subprocess-shell"),
], ids=["imported-run", "timeout-none", "imported-run-timeout-none", "imported-popen-shell", "aliased-module-shell"])
def test_an_imported_name_or_a_timeout_of_none_does_not_get_past_the_scan(tmp_path, planted, rule):
    # timeout=None waits forever, as a call with no timeout does.
    root = tmp_path / "tree"
    (root / "src" / "knight").mkdir(parents=True)
    (root / "src" / "knight" / "stray.py").write_text(planted, encoding="utf-8")
    bad = scan(root, tmp_path)
    assert bad.returncode == 1, bad.stdout + bad.stderr
    assert rule in found(bad), bad.stdout + bad.stderr


@needs_semgrep
@pytest.mark.parametrize("planted", [
    "import ssl\n\nssl._create_default_https_context = ssl._create_unverified_context\n",
    "import ssl\n\nmake = ssl._create_unverified_context\n",
    "import requests\n\nsession = requests.Session()\nsession.verify = False\n",
], ids=["default-context-swapped", "unverified-factory-kept", "session-verify-false"])
def test_turning_certificate_checks_off_for_later_calls_fails_the_scan(tmp_path, planted):
    # Failed before its fix: the rule matched only a call to ssl._create_unverified_context, so a
    # line that makes every later urllib call or every request of a session skip the check passed.
    root = tmp_path / "tree"
    (root / "src" / "knight").mkdir(parents=True)
    (root / "src" / "knight" / "stray.py").write_text(planted, encoding="utf-8")
    bad = scan(root, tmp_path)
    assert bad.returncode == 1, bad.stdout + bad.stderr
    assert "knight.tls-unverified" in found(bad), bad.stdout + bad.stderr


@needs_semgrep
@pytest.mark.parametrize("comment", ["# nosem", "# nosemgrep", "# nosemgrep: knight.subprocess-shell"])
def test_a_nosem_comment_does_not_get_a_call_past_the_scan(tmp_path, comment):
    # Failed before its fix: Semgrep honours an inline nosem comment, so one comment let a
    # shell=True call through the policy job's scan.
    workflow = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    scans = [line for line in workflow.splitlines() if "semgrep/bin/semgrep\" scan" in line]
    assert scans and all("--disable-nosem" in line for line in scans), scans
    root = tmp_path / "tree"
    (root / "src" / "knight").mkdir(parents=True)
    (root / "src" / "knight" / "stray.py").write_text(
        f'import subprocess\n\nsubprocess.run("id", shell=True, timeout=5, check=False)  {comment}\n', encoding="utf-8")
    bad = scan(root, tmp_path)
    assert bad.returncode == 1, bad.stdout + bad.stderr
    assert "knight.subprocess-shell" in found(bad), bad.stdout + bad.stderr


def test_every_policy_scan_reads_files_of_any_size_and_its_json_is_checked():
    # Without --max-target-bytes=0 a file over a megabyte is skipped with no error
    # in the JSON, so the step stays green; and the scan's JSON must go through scripts/semgrep_clean.py. The guard
    # before each scan failed before its fix: there was none, so a .semgrepignore file emptied the scan.
    lines = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8").splitlines()
    scans = [i for i, line in enumerate(lines) if "semgrep/bin/semgrep\" scan" in line]
    assert scans, "no Semgrep scan line in ci.yml"
    for i in scans:
        assert lines[i - 1].strip() == SEMGREPIGNORE_GUARD, lines[i - 1]
        assert "--max-target-bytes=0" in lines[i].split(), lines[i]
        assert "--json-output" in lines[i].split(), lines[i]
        assert lines[i + 1].strip().startswith("python scripts/semgrep_clean.py "), lines[i + 1]
