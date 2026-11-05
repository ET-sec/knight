"""Hold a .github folder given by path to every workflow rule of this checkout's repository checks.

python scripts/audit_workflows.py --workflows <folder> [--repo-root <folder>]

A pull request that edits ci.yml and scripts/check_repo.py together passes its own repo-checks job, which runs the
checker the pull request brings. This runs the rules of the checkout it lives in on another .github folder, such as a
pull request's, so main's copy of the rules can judge it. The rules are the functions scripts/check_repo.py runs on
the repository's own .github, called here as they are, so they have one source:

- check_shards: each unit test shard equals the shard template and its setup steps (SHARD_SETUP), every tracked test
  module is in exactly one shard, and, through scripts/facts.py gate_errors, the policy job's gate step, its floor,
  its job keys and the workflow's permissions;
- check_workflow_audit: the workflow-audit job equals AUDIT_JOB, and no zizmor config file is kept;
- check_semgrepignore: no .semgrepignore file is kept;
- scripts/facts.py other_workflow_errors: no other workflow takes a required check's name, writes checks or
  statuses, or leaves its permissions unset;
- check_workflows: every action is pinned to a commit;
- check_lab_list: the lab job's live test step names every test module with a KNIGHT_LAB_TESTS marker, and no other;
- check_test_hooks: no Python file under tests/ or src/ defines a pytest hook that can rewrite a test's result;
- check_opa_versions: every setup-opa step installs the OPA version src/knight/opa.py pins;
- check_pins: every image and release binary a workflow, profile, Dockerfile or compose file names is pinned, every
  pip install is hashed, and Dependabot watches every build folder (scripts/pins.py).

The folder is read as data: nothing in it is run, imported or sourced, and a symbolic link in it stops the audit. A
rule that reads a file outside .github (the test modules, their live markers and hooks, scripts/ci-floor.toml,
src/knight/opa.py, the requirement files a pip install reads, the profiles and the build files) reads it from
--repo-root, a git repository, as git tracks it there, else from this repository. Exit code is non-zero on any
finding.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_repo  # noqa: E402
import facts  # noqa: E402
import tracked  # noqa: E402


def audit(github: Path, repo_root: Path | None = None) -> list[str]:
    """The findings of every workflow rule on the .github folder `github`, with the files outside it read from
    `repo_root`, by default this repository. FactError or TrackedError stops it before any rule runs."""
    tree = facts.Tree(check_repo.ROOT if repo_root is None else repo_root, github)
    names = tree.names()  # a symbolic link in the folder, or a root git cannot list, stops the audit here
    errors: list[str] = []
    check_repo.check_workflows(errors, tree)
    check_repo.check_lab_list(errors, tree)
    check_repo.check_shards(errors, tree)
    check_repo.check_test_hooks(errors, tree)
    check_repo.check_workflow_audit(errors, tree)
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
    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--workflows", type=Path, required=True, help="the .github folder to audit")
    ap.add_argument("--repo-root", type=Path,
                    help="a git repository holding the files outside .github the rules read; default this repository")
    args = ap.parse_args(argv)
    if not args.workflows.is_dir() or args.workflows.is_symlink():
        errors = [f"{args.workflows}: is not a folder; --workflows names the .github folder to audit"]
    else:
        try:
            errors = audit(args.workflows, args.repo_root)
        except (facts.FactError, tracked.TrackedError) as exc:
            errors = [str(exc)]
    for e in errors:
        print("error:", e)
    print(f"{len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
