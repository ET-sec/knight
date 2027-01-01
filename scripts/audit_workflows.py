"""Hold a .github folder given by path, or every file of a commit, to every workflow rule of this checkout's checks.

python scripts/audit_workflows.py --workflows <folder> [--repo-root <folder>]
python scripts/audit_workflows.py --commit <rev> --into <new folder> [--repo-root <folder>]

A pull request that edits ci.yml and scripts/check_repo.py together passes its own repo-checks job, which runs the
checker the pull request brings. This runs the rules of the checkout it lives in on another .github folder, such as a
pull request's, so main's copy of the rules can judge it. The rules are the functions scripts/check_repo.py runs on
the repository's own .github, called here as they are, so they have one source:

- check_shards: each unit test shard equals the shard template and its setup steps (SHARD_SETUP), every tracked test
  module is in exactly one shard, and, through scripts/facts.py gate_errors, the policy job's gate step, its floor,
  its job keys and the workflow's permissions;
- check_workflow_audit: the workflow-audit job equals AUDIT_JOB, and no zizmor config file is kept;
- check_held_jobs: the policy, repo-checks and secrets jobs have exactly the steps HELD_JOBS holds, whatever versions they
  name, and the last two no key that skips them or lets them fail;
- check_semgrepignore: no .semgrepignore file is kept;
- scripts/facts.py other_workflow_errors: no other workflow takes a required check's name, writes checks or
  statuses, or leaves its permissions unset;
- check_workflows: every action is pinned to a commit;
- check_lab_list: a lab job is one pinned shape (lab equals one of two pinned shapes, LAB_STEPS and
  LAB_STEPS_BEFORE_DISK, step for step, every lab-<n> equals the same one less the lab-only steps it omits, and all
  the lab jobs hold the same shape, until the narrow pull request of the three pull request path leaves LAB_STEPS
  alone; the lab jobs are exactly one set of LAB_JOB_NAME_SETS, the runner and timeout are pinned by value, the live
  step is the exact pytest form, and KNIGHT_LAB_TESTS is found by name only in a lab job's live step env across all of
  .github/),
  and over that every marked module is on exactly one lab job's list, none a non-live module;
- check_test_hooks: no Python file under tests/ or src/ defines a pytest hook that can rewrite a test's result;
- check_opa_versions: every setup-opa step installs the OPA version src/knight/opa.py pins;
- check_pins: every image and release binary a workflow, profile, Dockerfile or compose file names is pinned, every
  pip install is hashed, and Dependabot watches every build folder (scripts/pins.py);
- check_workflow_guard: .github/workflows/workflow-guard.yml is check_repo's GUARD_WORKFLOW byte for byte, and no
  other workflow runs on pull_request_target, workflow_run, issue_comment, check_run, check_suite or status;
- scanner_errors, here alone: the secrets job fetches the secret scanner at no lower release than this checkout's, and under
  the same SHA-256 where the release is the same;
- floor_errors, here alone: the floor in scripts/ci-floor.toml is at most 2 percent below this checkout's, so a pull
  request cannot lower the floor of tests far along with the tests (a raise always passes).

--commit is how .github/workflows/workflow-guard.yml runs it, from main, on a pull request's merge commit: every file
of the commit, listed with git ls-tree and read with git cat-file blob from the repository at --repo-root, by default
this checkout's, is written into a new folder as plain data, and the rules read the whole tree from there. A symbolic
link, a submodule, or a path that leaves the folder or names .git stops it before any file is written.

The folder is read as data: nothing in it is run, imported or sourced, and a symbolic link in it stops the audit. A
rule that reads a file outside .github (the test modules, their live markers and hooks, scripts/ci-floor.toml,
src/knight/opa.py, the requirement files a pip install reads, the profiles and the build files) reads it from
--repo-root, a git repository, as git tracks it there, else from this repository. Exit code is non-zero on any
finding.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_repo  # noqa: E402
import facts  # noqa: E402
import tracked  # noqa: E402


def audit(github: Path, repo_root: Path | None = None) -> list[str]:
    """The findings of every workflow rule on the .github folder `github`, with the files outside it read from
    `repo_root`, by default this repository. FactError or TrackedError stops it before any rule runs."""
    return audit_tree(facts.Tree(check_repo.ROOT if repo_root is None else repo_root, github))


def audit_tree(tree: facts.Tree) -> list[str]:
    """The findings of every workflow rule on `tree`."""
    names = tree.names()  # a symbolic link in the folder, or a root git cannot list, stops the audit here
    errors: list[str] = []
    check_repo.check_workflows(errors, tree)
    check_repo.check_lab_list(errors, tree)
    check_repo.check_shards(errors, tree)
    check_repo.check_test_hooks(errors, tree)
    check_repo.check_workflow_audit(errors, tree)
    check_repo.check_held_jobs(errors, tree)
    check_repo.check_workflow_guard(errors, tree)
    check_repo.check_semgrepignore(errors, tree)
    check_repo.check_opa_versions(errors, tree)
    check_repo.check_pins(errors, tree)
    if check_repo.CI in names:
        try:
            ci = facts.load_yaml(tree.read(check_repo.CI), check_repo.CI)
        except facts.FactError:
            ci = None  # check_shards has reported it
        if isinstance(ci, dict):
            errors += facts.other_workflow_errors(ci, tree)
    errors += [e for e in floor_errors(tree) if e not in errors]  # gate_errors reports a floor it cannot read too
    errors += scanner_errors(tree)
    return errors


# How far below this checkout's floor a tree's may be. Removing a handful of tests is ordinary work, and 2 percent of
# about 8000 is about 160 tests; dropping a shard, a large module or a filter that skips many tests would cut far more,
# so a cut that large lands in steps, each on main before the next (docs/maintenance.md).
FLOOR_DROP_PERCENT = 2


def floor_errors(tree, main=None) -> list[str]:
    """The floor `tree` holds in scripts/ci-floor.toml is at most FLOOR_DROP_PERCENT below the floor of `main`, by
    default this checkout. The floor is read as data; a raise always passes."""
    try:
        base = facts.collected_floor(main or facts.Tree(check_repo.ROOT))
        floor = facts.collected_floor(tree)
    except facts.FactError as exc:
        return [str(exc)]
    if 100 * (base - floor) > FLOOR_DROP_PERCENT * base:
        return [f"{facts.FLOOR_FILE}: collected = {floor} is more than {FLOOR_DROP_PERCENT} percent below {base}, the"
                f" floor in this checkout's {facts.FLOOR_FILE}; a larger cut lands in steps of at most"
                f" {FLOOR_DROP_PERCENT} percent (docs/maintenance.md)"]
    return []


# The step of the secrets job that fetches the scanner (check_repo.HELD_JOBS holds its shape, which leaves out the release's number and its sum).
SCANNER_STEP = "Install gitleaks (version and checksum pinned)"


def _scanner(tree) -> tuple[tuple[int, ...], str] | None:
    """The release of the secret scanner `tree`'s ci.yml fetches, as its number and its SHA-256, or None when it has no such step. The number is
    empty when the step does not name both: the words a held shape puts in their place, written there themselves, pass the shape."""
    try:
        ci = facts.load_yaml(tree.read(check_repo.CI), check_repo.CI)
        (env,) = [step["env"] for step in ci["jobs"]["secrets"]["steps"] if isinstance(step, dict) and step.get("name") == SCANNER_STEP]
        number, digest = str(env["VERSION"]), str(env["SHA256"])
    except (facts.FactError, OSError, KeyError, TypeError, ValueError):
        return None
    if not check_repo.SHAPE_VERSION.fullmatch(number) or not check_repo.SHAPE_SHA256.fullmatch(digest):
        return (), digest
    return tuple(int(part) for part in number.split(".")), digest


def scanner_errors(tree, main=None) -> list[str]:
    """The secrets job of `tree` fetches the secret scanner at no lower release than `main`, by default this checkout, and under main's sum
    where the release is main's. An older release knows fewer kinds of secret, and the job would stay green."""
    base, have = _scanner(main or facts.Tree(check_repo.ROOT)), _scanner(tree)
    if base is None or not base[0]:
        return [f"{check_repo.CI}: this checkout's own step {SCANNER_STEP!r} names no release number and SHA-256, so no other can be held to it"]
    if have is None:
        return []  # no such step: check_held_jobs reports it
    if not have[0]:
        return [f"{check_repo.CI}: the secrets job's step {SCANNER_STEP!r} names no release number and SHA-256"]
    shown, held = (".".join(str(part) for part in number) for number in (have[0], base[0]))
    if have[0] < base[0]:
        return [f"{check_repo.CI}: the secrets job fetches gitleaks {shown}, and main's fetches {held}; an older release knows fewer kinds of secret"]
    if have[0] == base[0] and have[1] != base[1]:
        return [f"{check_repo.CI}: the secrets job holds gitleaks {shown} to another SHA-256 than main does for the same release"]
    return []


# The modes git gives a regular file, as git ls-tree prints them. Anything else is refused by name.
FILE_MODES = ("100644", "100755")
REFUSED_MODES = {"120000": "a symbolic link", "160000": "a submodule"}


def _git(repo: Path, *args: str) -> bytes:
    env = {k: v for k, v in os.environ.items() if k not in tracked.CLEARED}
    try:
        run = subprocess.run(["git", "-C", str(repo), *args], env=env, capture_output=True,
                             timeout=tracked.GIT_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise facts.FactError(f"git {args[0]} failed in {repo}: {exc}") from exc
    if run.returncode != 0:
        line = next((x for x in run.stderr.decode(errors="replace").splitlines() if x.strip()),
                    f"git {args[0]} exited {run.returncode}")
        raise facts.FactError(f"git {args[0]} failed in {repo}: {line.strip()}")
    return run.stdout


def extract(rev: str, into: Path, repo: Path | None = None) -> list[str]:
    """Write every file of the commit or tree `rev`, from the git repository `repo` (by default this checkout's),
    into the new folder `into`, as plain files, and return their names, sorted.

    git ls-tree lists the tree and git cat-file blob reads each file, so nothing in the commit runs: no checkout, no
    filter or hook, and no attribute applies. Every entry is checked before the folder is made: a symbolic link or a
    submodule is refused, as is any mode but a regular file's, and a name with an empty, `.` or
    `..` part, or a part that is .git in any case, which would land outside the folder or in a repository's own
    files. Each file is written with mode 0644, so none is executable."""
    repo = check_repo.ROOT if repo is None else repo
    if not rev or rev.startswith("-"):
        raise facts.FactError(f"{rev!r}: names no commit or tree in {repo}")
    try:
        tree = _git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{tree}}").decode().strip()
    except facts.FactError:
        raise facts.FactError(f"{rev!r}: names no commit or tree in {repo}") from None
    files: list[tuple[str, str]] = []
    for entry in _git(repo, "ls-tree", "-r", "-z", "--full-tree", tree).split(b"\0"):
        if not entry:
            continue
        meta, _, raw = entry.partition(b"\t")
        mode, kind, blob = meta.decode().split(" ")
        name = os.fsdecode(raw)
        if mode in REFUSED_MODES:
            raise facts.FactError(f"{name}: {REFUSED_MODES[mode]} (mode {mode}); the guard writes out only regular"
                                  " files")
        if mode not in FILE_MODES or kind != "blob":
            raise facts.FactError(f"{name}: a {kind} of mode {mode}; the guard writes out only regular files")
        parts = name.split("/")
        if any(part in ("", ".", "..") or part.casefold() == ".git" for part in parts):
            raise facts.FactError(f"{name}: a path that leaves the folder or names .git; the guard writes out only"
                                  " plain paths")
        files.append((name, blob))
    try:
        into.mkdir(parents=True)
    except FileExistsError:
        raise facts.FactError(f"{into}: already exists; the guard writes the commit's files into a new folder") from None
    for name, blob in files:
        target = into.joinpath(*PurePosixPath(name).parts)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "xb") as out:
                out.write(_git(repo, "cat-file", "blob", blob))
            target.chmod(0o644)
        except OSError as exc:
            raise facts.FactError(f"{name}: cannot be written out: {exc}") from exc
    return sorted(name for name, _ in files)


def audit_commit(rev: str, into: Path, repo: Path | None = None) -> list[str]:
    """Every workflow rule on every file of the commit `rev`, written out into the new folder `into` first."""
    extract(rev, into, repo)
    return audit_tree(facts.Folder(into))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--workflows", type=Path, help="the .github folder to audit")
    what.add_argument("--commit", help="a commit or tree whose every file is written out into --into and audited")
    ap.add_argument("--into", type=Path, help="with --commit, the new folder the commit's files are written into")
    ap.add_argument("--repo-root", type=Path,
                    help="a git repository holding the files outside .github the rules read, or with --commit the"
                    " commit; default this repository")
    args = ap.parse_args(argv)
    if (args.commit is None) != (args.into is None):
        ap.error("--into goes with --commit, and --commit needs --into")
    try:
        if args.commit is not None:
            errors = audit_commit(args.commit, args.into, args.repo_root)
        elif not args.workflows.is_dir() or args.workflows.is_symlink():
            errors = [f"{args.workflows}: is not a folder; --workflows names the .github folder to audit"]
        else:
            errors = audit(args.workflows, args.repo_root)
    except (facts.FactError, tracked.TrackedError) as exc:
        errors = [str(exc)]
    for e in errors:
        print("error:", e)
    print(f"{len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
