"""A .semgrepignore file in any folder takes the files it lists out of the policy job's Semgrep scan, and the scan still
exits 0: one listing Semgrep's defaults took src/ from 88 files scanned to 0.
scripts/check_repo.py `check_semgrepignore` refuses a tracked one, matched by name without case, and the policy job's
Semgrep step fails before its scan when find sees one at scan time, tracked or not, as the zizmor config file is
refused in the workflow-audit job.
Another test runs the step on the real tree and pins what it scans: every tracked Python file but the planted
cases and tests/, which Semgrep's built-in ignore list leaves out.

The step tests run Semgrep, found as tests/test_semgrep.py finds it: they skip without it and fail under CI.
"""

import argparse
import importlib.util
import json
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import gitrepo
import pytest
from test_semgrep import REPO, RULES, SCAN_SECONDS, SEMGREP, SEMGREPIGNORE_GUARD, needs_semgrep, scan
from test_semgrep_timeout import SEMGREP_IN_CI, scan_step, semgrep_env

REFUSED = ("{}: a .semgrepignore file, which takes files out of the policy job's Semgrep scan while the scan still"
           " exits 0; none is kept in the tree")
GUARD_SAYS = "no scan runs while a .semgrepignore file is in the tree"
SHELL_CALL = 'import subprocess\n\nsubprocess.run("id", shell=True, timeout=5, check=False)\n'
# The top folders and files the policy scan reads, and in containers/ and sandbox/ each folder by itself. test_the_docs_name_the_folders_the_scan_reads holds the Semgrep
# bullet in docs/maintenance.md to the same list.
SCANNED_TOP = {"checker", "containers/agent-probe", "containers/agent-scan", "containers/api-map", "containers/browser", "containers/caldera-import", "containers/browser-signin", "containers/canary", "containers/confirm", "containers/crawler", "containers/directory-paths", "containers/dnsx", "containers/ffuf", "containers/garak", "containers/github-org", "containers/jwt_tool", "containers/kubescape", "containers/graphql-cop", "containers/grpcurl", "containers/mcp-call", "containers/mcpfuzz", "containers/nuclei", "containers/oast", "containers/oidcflow", "containers/osint", "containers/param-finder", "containers/pyrit", "containers/re-identify", "containers/replay", "containers/s3scanner", "containers/signin", "containers/smugglex", "containers/sqlmap", "containers/stealth", "containers/wcvs", "containers/zap", "containers/zap-active", "containers/zeek", "evals", "lab", "sandbox/broker", "sandbox/egress", "sandbox/proxy", "scripts", "setup.py", "src"}


def _module(root: Path):
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location("check_repo_semgrepignore_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOT = root
    return mod


def refused(root: Path) -> list[str]:
    errors: list[str] = []
    _module(root).check_semgrepignore(errors)
    return errors


def plant(root: Path, name: str, text: str = "src/\n", track: bool = True) -> None:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    if track:
        gitrepo.stage(root, name)


def test_the_real_tree_keeps_no_semgrepignore():
    assert refused(REPO) == []


@pytest.mark.parametrize("name", [".semgrepignore", "src/.semgrepignore", "src/knight/.semgrepignore",
                                  ".SemgrepIgnore", "docs/.SEMGREPIGNORE"])
def test_a_tracked_semgrepignore_anywhere_is_refused(tmp_path, name):
    # Failed before its fix: check_repo had no such check, so a pull request could add one and empty the scan.
    gitrepo.init(tmp_path)
    plant(tmp_path, name)
    assert refused(tmp_path) == [REFUSED.format(name)]


def test_an_untracked_semgrepignore_is_left_to_the_step(tmp_path):
    # check_repo reads only tracked files; the policy job's step finds one that is not tracked.
    gitrepo.init(tmp_path)
    plant(tmp_path, ".semgrepignore", track=False)
    assert refused(tmp_path) == []


@pytest.mark.parametrize("name", ["docs/semgrepignore.md", ".semgrepignore.bak", "semgrepignore", "x.semgrepignore"])
def test_a_file_that_only_looks_like_a_semgrepignore_passes(tmp_path, name):
    gitrepo.init(tmp_path)
    plant(tmp_path, name)
    assert refused(tmp_path) == []


def test_check_repo_reports_a_tracked_semgrepignore(tmp_path, capsys):
    # run() itself, with every other check stood down, so the one error printed is this check's.
    gitrepo.init(tmp_path)
    plant(tmp_path, ".semgrepignore")
    mod = _module(tmp_path)
    for name in [n for n in vars(mod) if n.startswith("check_") and n != "check_semgrepignore"]:
        setattr(mod, name, lambda *args, **kwargs: None)
    assert mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert f"error: {REFUSED.format('.semgrepignore')}" in out.splitlines()
    assert "1 errors, 0 warnings" in out


def tree(tmp_path: Path, module: str) -> Path:
    """A git tree with Knight's rules at scripts/semgrep/knight.yml, as the step names them, and one tracked module."""
    root = gitrepo.init(tmp_path / "tree")
    (root / "scripts" / "semgrep").mkdir(parents=True)
    shutil.copy2(RULES, root / "scripts" / "semgrep" / "knight.yml")
    (root / "src" / "knight").mkdir(parents=True)
    (root / "src" / "knight" / "stray.py").write_text(module, encoding="utf-8")
    gitrepo.stage(root, "scripts/semgrep/knight.yml", "src/knight/stray.py")
    (tmp_path / "runner").mkdir()
    return root


def step(root: Path, tmp_path: Path, timeout: str | None = None) -> subprocess.CompletedProcess:
    """The policy job's Semgrep step as CI runs it under bash -e, in `root`, with the planted case test left out, since
    the tree has no planted cases.

    Semgrep's scan has a per-rule, per-file timeout (5 seconds by default, used here since the CI scan line sets none),
    and `--error` turns a timeout into a non-zero exit. A GitHub runner is idle enough to scan the largest file,
    src/knight/cli.py, well inside 5 seconds, but on a developer box running a mutation run and several suites at once
    (load 15 to 19) the same scan can pass 5 seconds and the step exits non-zero on a timeout, not a finding. A test
    that only cares which folders the ignore file leaves in or out, not the timeout behaviour, passes `timeout="0"` to
    turn the per-rule timeout off, so its result is decided by the scan, not the clock; the overall run is still bounded
    by this call's SCAN_SECONDS. The CI step keeps the default, and test_semgrep_timeout.py tests that a timeout there
    fails the step."""
    if SEMGREP is None:
        pytest.fail("CI is set and Semgrep is missing, so the policy job's scan was never tested")
    lines = [line for line in scan_step() if " --test " not in line]
    script = "\n".join(lines).replace(SEMGREP_IN_CI, shlex.quote(SEMGREP)).replace(
        "python scripts/", f"{shlex.quote(sys.executable)} {shlex.quote(str(REPO))}/scripts/")
    if timeout is not None:
        target = f"{shlex.quote(SEMGREP)} scan"
        assert script.count(target) == 1, (
            f"cannot add the timeout: the scan line {target!r} appears {script.count(target)} times in the step, not once,"
            " so this replace would miss it and the test would run with Semgrep's default timeout and go quiet on a load flake")
        script = script.replace(target, f"{target} --timeout {shlex.quote(timeout)}", 1)
    return subprocess.run(["bash", "-e", "-c", script], cwd=root, env=semgrep_env(tmp_path), capture_output=True,
                          text=True, timeout=SCAN_SECONDS, check=False)


@needs_semgrep
def test_the_step_passes_a_clean_tree(tmp_path):
    root = tree(tmp_path, 'import subprocess\n\nsubprocess.run(["id"], timeout=5, check=False)\n')
    run = step(root, tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "0 results, 0 errors" in run.stdout


@needs_semgrep
@pytest.mark.parametrize("name, text, track", [
    (".semgrepignore", "src/\n", True),
    (".semgrepignore", "src/\n", False),
    ("src/knight/.semgrepignore", "*\n", False),
], ids=["tracked-at-the-root", "untracked-at-the-root", "untracked-in-a-subfolder"])
def test_a_planted_semgrepignore_fails_the_step(tmp_path, name, text, track):
    # Failed before its fix: Semgrep skipped the files the planted file lists, found nothing and exited 0, and the
    # step passed with a shell=True call in src/.
    root = tree(tmp_path, SHELL_CALL)
    caught = step(root, tmp_path)
    assert caught.returncode != 0 and "knight.subprocess-shell" in caught.stdout + caught.stderr, caught.stderr
    plant(root, name, text, track)
    # The scan alone, without the guard, finds nothing: the file still empties it in this Semgrep.
    bare = scan(root, tmp_path)
    assert bare.returncode == 0, bare.stdout + bare.stderr
    run = step(root, tmp_path)
    assert run.returncode != 0, run.stdout + run.stderr
    assert GUARD_SAYS in run.stderr and f"./{name}" in run.stderr, run.stderr


@needs_semgrep
def test_the_step_scans_every_python_file_but_the_tests_and_the_planted_cases(tmp_path):
    # The scan reads every tracked Python file but tests/, which Semgrep's built-in ignore list leaves out, and the
    # planted cases the step excludes, so today the folders in SCANNED_TOP. The step itself runs on the real tree, so
    # a flag added to its scan line that drops a folder fails here, as does a Semgrep that stops leaving tests/ out or
    # a new folder of Python that SCANNED_TOP, and so the docs, do not name.
    (tmp_path / "runner").mkdir()
    # timeout="0" so a loaded box cannot trip the per-rule timeout on src/knight/cli.py and decide this with the clock;
    # the ignore file's effect, which folders are scanned, is what this asserts.
    run = step(REPO, tmp_path, timeout="0")
    assert run.returncode == 0, run.stdout + run.stderr
    scanned = set(json.loads((tmp_path / "runner" / "semgrep.json").read_text(encoding="utf-8"))["paths"]["scanned"])
    sys.path.insert(0, str(REPO / "scripts"))
    import tracked

    python = [n for n in tracked.files(REPO) if n.endswith(".py")]
    wanted = {n for n in python if not n.startswith(("tests/", "scripts/semgrep/"))}
    assert len(wanted) > 100 and not wanted - scanned, sorted(wanted - scanned)
    assert any(n.startswith("tests/") for n in python)
    assert not {n for n in scanned if n.startswith(("tests/", "scripts/semgrep/"))}
    assert {"/".join(n.split("/")[: 2 if n.startswith(("containers/", "sandbox/")) else 1]) for n in scanned} == SCANNED_TOP, "update the Semgrep bullet in docs/maintenance.md too"


@needs_semgrep
def test_a_semgrepignore_named_in_another_case_fails_the_step(tmp_path):
    # A file system that ignores case, as a Mac's does, lets Semgrep read .SemgrepIgnore, so the step refuses every
    # case of the name, as check_repo does.
    root = tree(tmp_path, SHELL_CALL)
    plant(root, ".SemgrepIgnore", track=False)
    run = step(root, tmp_path)
    assert run.returncode != 0, run.stdout + run.stderr
    assert GUARD_SAYS in run.stderr and "./.SemgrepIgnore" in run.stderr, run.stderr


@needs_semgrep
@pytest.mark.parametrize("name", [".git/.semgrepignore", ".git/info/.semgrepignore"])
def test_a_semgrepignore_inside_git_leaves_the_step_to_its_scan(tmp_path, name):
    # Failed before its fix: find read .git/ too, so a stray file there failed the step for nothing. Semgrep does not
    # read it, as the scan here still reports the planted call, so the guard skips .git/ and the scan runs.
    root = tree(tmp_path, SHELL_CALL)
    plant(root, name, track=False)
    run = step(root, tmp_path)
    assert GUARD_SAYS not in run.stderr, run.stderr
    assert run.returncode != 0 and "knight.subprocess-shell" in run.stdout + run.stderr, run.stdout + run.stderr


@needs_semgrep
@pytest.mark.parametrize("name", [".github/.semgrepignore", ".gitx/.semgrepignore", "src/.git/.semgrepignore"])
def test_a_semgrepignore_beside_git_still_fails_the_step(tmp_path, name):
    # The guard leaves out the top .git folder only, so a folder whose name starts .git, or a .git folder further down,
    # is still searched.
    root = tree(tmp_path, 'import subprocess\n\nsubprocess.run(["id"], timeout=5, check=False)\n')
    plant(root, name, track=False)
    run = step(root, tmp_path)
    assert run.returncode != 0, run.stdout + run.stderr
    assert GUARD_SAYS in run.stderr and f"./{name}" in run.stderr, run.stderr


def test_the_docs_name_the_folders_the_scan_reads():
    # Failed before its fix: no test read the list, so a folder dropped from it passed.
    text = (REPO / "docs" / "maintenance.md").read_text(encoding="utf-8")
    found = re.findall(r"Today that is the Python files under (.+?)\. ", text)
    assert len(found) == 1, found
    assert {name.rstrip("/") for name in re.findall(r"`([^`]+)`", found[0])} == SCANNED_TOP


def test_the_local_command_stops_on_a_semgrepignore_as_ci_does():
    # Failed before its fix: the local command's bare test -z stopped the chain with no
    # word of why. It runs CI's guard, with false for exit 1, so a pasted command does not close the shell.
    text = (REPO / ".github/CONTRIBUTING.md").read_text(encoding="utf-8")
    local = SEMGREPIGNORE_GUARD.replace("exit 1; }", "false; }")
    assert local != SEMGREPIGNORE_GUARD
    lines = [line for line in text.splitlines() if line.startswith("semgrep --test ")]
    assert len(lines) == 1 and f"&& {{ {local}; }} && semgrep scan " in lines[0], lines


def test_the_local_command_runs_ci_s_semgrep_lines():
    # Failed before its fix: only the guard was pinned, so a local line without --disable-nosem passed.
    # The local command is the policy step's four lines joined by &&, with only the binaries and the JSON path swapped
    # and the guard grouped, ending false for exit 1.
    ci = [line.strip() for line in scan_step()]
    assert len(ci) == 4 and ci[1] == SEMGREPIGNORE_GUARD, ci
    swap = [(f"{SEMGREP_IN_CI} ", "semgrep "), ('"$RUNNER_TEMP/semgrep.json"', "/tmp/semgrep.json"),
            ("python scripts/", "python3 scripts/")]
    local = []
    for line in ci:
        for old, new in swap:
            line = line.replace(old, new)
        local.append(line)
    local[1] = "{ " + local[1].replace("exit 1; }", "false; }") + "; }"
    assert not any("RUNNER_TEMP" in line for line in local), local
    lines = [line for line in (REPO / ".github/CONTRIBUTING.md").read_text(encoding="utf-8").splitlines()
             if line.startswith("semgrep --test ")]
    assert lines == [" && ".join(local)]
