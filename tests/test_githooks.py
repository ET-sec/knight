"""The hooks in .githooks find the gitignored author list and private gitleaks rules from a linked worktree.

Git checks out tracked files only, so a worktree made with `git worktree add`
has no .githooks/authors.allow and no .gitleaks.local.toml of its own. The
hooks ask private_file in .githooks/lib.sh for each: the worktree's own copy
first, then the main checkout's, taken as the parent of the common git
directory when that directory is named .git and the repository is not
bare. A bare repository has no main checkout, even when it is kept as
<dir>/.git, so a worktree of one reads only its own copies, as does a
worktree of a repository whose git directory has another name. private_file
returns 1 when neither place has the file, and the hook goes on without it;
any other failure, a git call that fails or a lib.sh that defines no
private_file, blocks the hook.

Each test builds its own repository, a main checkout and one linked
worktree, so no test reads this checkout's private files. The repository
sits in a directory named "test repos" and the linked worktree is named
"linked tree", so every path a hook builds holds a space, and a missing
pair of quotes in a hook or in lib.sh fails a test. Git runs with no
system config and no system attributes file, Apple Git's Command Line Tools
copies of both included, an empty global config, and HOME and
XDG_CONFIG_HOME set to the test's own directory, so the developer's ignore
and attributes files stay out.
Identities come from the environment, and every GIT_ variable and
KNIGHT_AUTHORS_OK in the developer's shell is dropped, so the developer's
git setup never reaches a test. A real commit would also run pre-commit,
which calls scripts/check_repo.py, so the test repository's core.hooksPath
holds only this checkout's commit-msg and pre-push, linked in; pre-push
runs only on a push, to a bare repository beside the checkouts. The
private gitleaks rules are tested through pre-push and through the part of
pre-commit that picks the config and runs gitleaks, read from the hook
itself. A stub gitleaks first on PATH records the config each hook passes,
so those tests run without gitleaks, as in the CI job that runs this
suite; where gitleaks is installed, it also catches a canary that only the
private rules match. commit-msg and pre-push block when gitleaks is not
installed, so every test repository starts with a stand-in scanner first on
PATH, and every commit and push runs on a machine without gitleaks; a test
of the real scanner takes the stand-in off and is skipped where gitleaks is
not installed, and one test leaves no scanner at all. Each lookup calls private_file on the left of an ||,
as the hooks do, where set -e stops nothing, and exits with its status.
"""

import base64
import json
import os
import re
import shlex
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
HOOKS = REPO / ".githooks"
LIB = HOOKS / "lib.sh"
AUTHORS = ".githooks/authors.allow"
RULES = ".gitleaks.local.toml"
PRIVATE = (AUTHORS, RULES)

# The test repository's public rules: the canary matches none of them.
PUBLIC_RULES = """\
title = "public rules of the test repository"

[[rules]]
id = "public-test-rule"
description = "A public rule the canary does not match"
regex = '''public-rule-[0-9]{12}'''
"""
# Rules only the main checkout holds, as a maintainer's private tripwires are.
PRIVATE_RULES = """\
title = "private rules of the test repository"

[[rules]]
id = "private-test-canary"
description = "A tripwire only the private rules hold"
regex = '''knight-canary-[0-9]{6}'''
"""
CANARY = "knight-canary-314159"
# Every test repository starts with this scanner first on PATH (Repository below).
STAND_IN = r"""#!/bin/sh
# Stands in for gitleaks: for `git --log-opts=...` it reads the commits git log names with the hook's options, split on
# spaces as gitleaks splits them; for `git --staged` it reads the staged diff; for `stdin` it reads its own stdin. It
# finds the public rule's pattern. As gitleaks does, it finds no leak in a range git cannot read.
code=1 opts= prev= src= staged=
for a in "$@"; do
  [ "$prev" = --exit-code ] && code=$a
  case $a in --log-opts=*) opts=${a#--log-opts=} ;; --staged) staged=1 ;; esac
  prev=$a src=$a
done
if [ "${1:-}" = stdin ]; then
  grep -q 'public-rule-[0-9]\{12\}' && exit "$code"
  exit 0
fi
if [ -n "$staged" ]; then
  git -C "$src" diff --cached -U0 | grep -q 'public-rule-[0-9]\{12\}' && exit "$code"
  exit 0
fi
git -C "$src" log -p -U0 --format= $opts 2>/dev/null | grep -q 'public-rule-[0-9]\{12\}' && exit "$code"
exit 0
"""


def put(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def found(result: subprocess.CompletedProcess) -> Path:
    """The one path private_file printed."""
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert len(lines) == 1, result.stdout
    return Path(lines[0]).resolve()


def missing(result: subprocess.CompletedProcess) -> None:
    """private_file found no copy: it printed nothing, said nothing and returned 1."""
    assert (result.returncode, result.stdout, result.stderr) == (1, "", "")


def configs(log: Path) -> list[Path]:
    """The --config of each call the stub gitleaks recorded, in order; none when it was never called."""
    if not log.exists():
        return []
    calls = [call.split("\n") for call in log.read_text().split("\n\n") if call]
    return [Path(args[args.index("--config") + 1]).resolve() for args in calls]


class Repository:
    """A new repository: a main checkout, one linked worktree, and this checkout's commit-msg and pre-push as its only hooks."""

    def __init__(self, base: Path):
        self.base = base
        (base / "global.gitconfig").write_text("")
        (base / "system.gitconfig").write_text("")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "KNIGHT_AUTHORS_OK"}
        self.env.update(
            # Git reads the default ignore and attributes files under XDG_CONFIG_HOME, or else under HOME. Apple Git
            # also reads the Command Line Tools' gitconfig when GIT_CONFIG_SYSTEM is set; only GIT_CONFIG_NOSYSTEM stops it.
            # The system attributes file, Apple Git's bundled one or $(sysconfdir)/gitattributes, needs GIT_ATTR_NOSYSTEM.
            HOME=str(base),
            XDG_CONFIG_HOME=str(base),
            GIT_CONFIG_NOSYSTEM="1",
            GIT_ATTR_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=str(base / "global.gitconfig"),
            GIT_CONFIG_SYSTEM=str(base / "system.gitconfig"),
            GIT_AUTHOR_NAME="Listed Author",
            GIT_AUTHOR_EMAIL="ok@example.test",
            GIT_COMMITTER_NAME="Listed Author",
            GIT_COMMITTER_EMAIL="ok@example.test",
        )
        # commit-msg and pre-push block when no gitleaks is on PATH, and CI has none, so every commit and push here runs
        # the stand-in unless a test calls real_scanner() or no_scanner().
        self.stand_in = base / "stand-in"
        put(self.stand_in, "gitleaks", STAND_IN).chmod(0o755)
        self.env["PATH"] = f"{self.stand_in}{os.pathsep}{self.env['PATH']}"
        self.main = base / "main"
        self.git(base, "init", "-q", "-b", "main", str(self.main))
        put(self.main, ".gitignore", f"{AUTHORS}\n{RULES}\n")
        put(self.main, ".gitleaks.toml", PUBLIC_RULES)
        # The hooks source lib.sh from the checkout they run in, so the repository tracks a copy of this one's.
        # Copied only when present, so hooks from before lib.sh fail these tests on what they do.
        if LIB.is_file():
            put(self.main, ".githooks/lib.sh", LIB.read_text())
        self.git(self.main, "add", "-A")
        self.git(self.main, "commit", "-q", "-m", "initial")
        hooks = base / "hooks"
        hooks.mkdir()
        # pre-push runs only on a push, so a commit runs commit-msg alone.
        for hook in ("commit-msg", "pre-push"):
            (hooks / hook).symlink_to(HOOKS / hook)
        self.git(self.main, "config", "core.hooksPath", str(hooks))
        self.linked = base / "linked tree"
        self.git(self.main, "worktree", "add", "-q", "-b", "side", str(self.linked))

    def git(self, where: Path, *args: str) -> str:
        done = subprocess.run(["git", *args], cwd=where, env=self.env, capture_output=True, text=True, check=False)
        assert done.returncode == 0, f"git {' '.join(args)}: {done.stderr}"
        return done.stdout

    def commits(self, where: Path) -> int:
        return int(self.git(where, "rev-list", "--count", "HEAD"))

    def commit(self, where: Path, email: str) -> subprocess.CompletedProcess:
        """Commits one new file with `email` as author and committer, through the commit-msg hook under test."""
        n = self.commits(where)
        put(where, f"change-{n}.txt", f"change {n}\n")
        self.git(where, "add", f"change-{n}.txt")
        env = {**self.env, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_EMAIL": email}
        return subprocess.run(["git", "commit", "-q", "-m", f"change {n}"], cwd=where, env=env, capture_output=True, text=True, check=False)

    def commit_message(self, where: Path, message: str) -> subprocess.CompletedProcess:
        """Commits one new file with `message` as its commit message, as the listed identity, through the commit-msg hook under test."""
        n = self.commits(where)
        put(where, f"change-{n}.txt", f"change {n}\n")
        self.git(where, "add", f"change-{n}.txt")
        return subprocess.run(["git", "commit", "-q", "-m", message], cwd=where, env=self.env, capture_output=True, text=True, check=False)

    def lookup(self, where: Path, name: str) -> subprocess.CompletedProcess:
        """Sources this checkout's lib.sh under set -euo pipefail and asks private_file for `name` as the hooks do, left of an ||.

        There set -e stops nothing, so a check in lib.sh that holds only under set -e fails here as it fails in the hooks.
        The script exits with the status private_file returned.
        """
        script = r"""set -euo pipefail; . "$1"; out="$(private_file "$2")" || exit $?; printf '%s\n' "$out";"""
        return subprocess.run(["bash", "-c", script, "lookup", str(LIB), name], cwd=where, env=self.env, capture_output=True, text=True, check=False)

    def clone(self) -> Path:
        path = self.base / "clone"
        self.git(self.base, "clone", "-q", str(self.main), str(path))
        return path

    def bare_worktree(self, at: str) -> Path:
        """A worktree of a bare clone at `at`, added from the bare repository, so its common git directory is `at`."""
        bare = self.base / at
        self.git(self.base, "clone", "-q", "--bare", str(self.main), str(bare))
        path = self.base / "bare-worktree"
        self.git(bare, "worktree", "add", "-q", str(path), "main")
        return path

    def separate_worktree(self) -> tuple[Path, Path]:
        """A clone made with --separate-git-dir=store/knight.git and a linked worktree of it; returns the clone and the worktree."""
        (self.base / "store").mkdir()
        checkout = self.base / "separate"
        self.git(self.base, "clone", "-q", f"--separate-git-dir={self.base / 'store' / 'knight.git'}", str(self.main), str(checkout))
        path = self.base / "separate-worktree"
        self.git(checkout, "worktree", "add", "-q", "-b", "other", str(path))
        return checkout, path

    def scan(self, where: Path) -> subprocess.CompletedProcess:
        """Runs the pre-commit hook up to its gitleaks scan, everything before the repo checker, in `where`."""
        lines = (HOOKS / "pre-commit").read_text().splitlines(keepends=True)
        end = next(i for i, line in enumerate(lines) if "scripts/check_repo.py" in line)
        script = "".join(lines[:end])
        assert "gitleaks git --staged" in script
        return subprocess.run(["bash", "-c", script], cwd=where, env=self.env, capture_output=True, text=True, check=False)

    def policy_gate(self, where: Path) -> tuple[subprocess.CompletedProcess, Path]:
        """Runs the pre-commit policy gate (everything after the repo checker to the end of the hook), with a stub
        `opa` first on PATH that records each call and exits 0; returns the result and the stub's log.

        The gate decides from git's own pathspec match whether a policy, catalog or example scope file is staged and
        runs the policy tests when one is. The hook's setup lines (set -euo pipefail and ROOT) are kept so the gate
        runs as in the hook; the gitleaks scan and the repo checker before it are left out, so the test turns on the
        gate alone. The log is empty when the gate skipped opa.
        """
        lines = (HOOKS / "pre-commit").read_text().splitlines(keepends=True)
        setup_end = next(i for i, line in enumerate(lines) if line.startswith("ROOT="))
        gate_start = next(i for i, line in enumerate(lines) if "check_repo.py" in line) + 1
        script = "".join(lines[: setup_end + 1]) + "".join(lines[gate_start:])
        assert "opa test" in script, script
        bin_dir = self.base / "opa-bin"
        bin_dir.mkdir(exist_ok=True)
        log = self.base / "opa.log"
        log.write_text("")
        stub = bin_dir / "opa"
        stub.write_text(f"#!/bin/sh\nprintf '%s ' \"$@\" >> {shlex.quote(str(log))}\nprintf '\\n' >> {shlex.quote(str(log))}\n")
        stub.chmod(0o755)
        env = {**self.env, "PATH": f"{bin_dir}{os.pathsep}{self.env['PATH']}"}
        return subprocess.run(["bash", "-c", script], cwd=where, env=env, capture_output=True, text=True, check=False), log

    def commit_through_pre_commit(self, where: Path, *commit_args: str, check_repo_exit: int = 0) -> tuple[subprocess.CompletedProcess, Path]:
        """Runs a real `git commit` with the FULL pre-commit hook active, with a stub gitleaks, check_repo and opa
        (gitleaks and opa exit 0, opa records its calls; the stub check_repo exits `check_repo_exit`, printing an
        `error:` line first when that is non-zero), and returns the result and the opa log.

        This drives the policy gate over the TEMPORARY index git builds for `git commit -a` or a pathspec commit, where
        `git diff --cached` reads GIT_INDEX_FILE rather than the repository's own index.
        """
        pc = (self.base / "hooks") / "pre-commit"
        if not pc.exists():
            pc.symlink_to(HOOKS / "pre-commit")
        if check_repo_exit:
            put(where, "scripts/check_repo.py", f"import sys\nprint('error: planted check_repo failure')\nsys.exit({check_repo_exit})\n")
        else:
            put(where, "scripts/check_repo.py", "import sys\nsys.exit(0)\n")
        bin_dir = self.base / "pc-bin"
        bin_dir.mkdir(exist_ok=True)
        (bin_dir / "gitleaks").write_text("#!/bin/sh\nexit 0\n")
        (bin_dir / "gitleaks").chmod(0o755)
        log = self.base / "opa-commit.log"
        log.write_text("")
        opa = bin_dir / "opa"
        opa.write_text(f"#!/bin/sh\nprintf '%s ' \"$@\" >> {shlex.quote(str(log))}\nprintf '\\n' >> {shlex.quote(str(log))}\n")
        opa.chmod(0o755)
        env = {**self.env, "PATH": f"{bin_dir}{os.pathsep}{self.env['PATH']}"}
        result = subprocess.run(["git", "commit", *commit_args], cwd=where, env=env, capture_output=True, text=True, check=False)
        return result, log

    def remote(self) -> Path:
        """A new bare repository beside the checkouts, added as origin, for pushes through the pre-push hook under test."""
        path = self.base / "remote.git"
        self.git(self.base, "init", "-q", "--bare", str(path))
        self.git(self.main, "remote", "add", "origin", str(path))
        return path

    def push(self, where: Path, branch: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "push", "-q", "origin", branch], cwd=where, env=self.env, capture_output=True, text=True, check=False)

    def failing_git(self, argument: str) -> None:
        """Puts a git first on PATH that fails every call given `argument` and hands any other call to the real git."""
        bin_dir = self.base / "failing git"
        bin_dir.mkdir()
        wrapper = bin_dir / "git"
        wrapper.write_text(
            "#!/bin/sh\n"
            f'for a in "$@"; do [ "$a" = {shlex.quote(argument)} ] && {{ echo "git: $a fails in this test" >&2; exit 128; }}; done\n'
            f'exec {shlex.quote(shutil.which("git"))} "$@"\n'
        )
        wrapper.chmod(0o755)
        self.env["PATH"] = f"{bin_dir}{os.pathsep}{self.env['PATH']}"

    def real_scanner(self) -> None:
        """Takes the stand-in off PATH, so the hooks run the installed gitleaks; for a test skipped where none is installed."""
        self.env["PATH"] = os.pathsep.join(d for d in self.env["PATH"].split(os.pathsep) if d != str(self.stand_in))
        found = shutil.which("gitleaks", path=self.env["PATH"])
        # A stub this test put on PATH first would stand in for the real one unseen.
        assert found and not Path(found).resolve().is_relative_to(self.base), f"no installed gitleaks first on PATH: {found}"

    def no_scanner(self) -> None:
        """Leaves no gitleaks on PATH: the stand-in comes off, and each other folder holding one gives way to a folder of
        links to everything else in it, so git and the shell resolve as before."""
        dirs = []
        for i, d in enumerate(self.env["PATH"].split(os.pathsep)):
            if d == str(self.stand_in):
                continue
            if d and (Path(d) / "gitleaks").exists():
                shadow = self.base / f"no gitleaks {i}"
                shadow.mkdir()
                for entry in Path(d).iterdir():
                    if entry.name != "gitleaks":
                        (shadow / entry.name).symlink_to(entry)
                d = str(shadow)
            dirs.append(d)
        self.env["PATH"] = os.pathsep.join(dirs)
        assert shutil.which("gitleaks", path=self.env["PATH"]) is None

    def stub_gitleaks(self) -> Path:
        """Puts a gitleaks first on PATH that finds nothing and records the arguments of each call; returns its log."""
        bin_dir = self.base / "bin"
        bin_dir.mkdir()
        log = self.base / "gitleaks.log"
        stub = bin_dir / "gitleaks"
        # One argument per line, and a blank line after each call. In stdin mode it drains its stdin, as a scanner
        # reading a message does, so the hook's `git log ... | gitleaks stdin` pipe does not break.
        stub.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$@\" '' >> {shlex.quote(str(log))}\n[ \"$1\" = stdin ] && cat >/dev/null\nexit 0\n")
        stub.chmod(0o755)
        self.env["PATH"] = f"{bin_dir}{os.pathsep}{self.env['PATH']}"
        return log


@pytest.fixture
def repo(tmp_path):
    base = tmp_path.resolve() / "test repos"
    base.mkdir()
    return Repository(base)


@pytest.mark.parametrize("xdg", [False, True], ids=["home", "xdg-config-home"])
def test_git_in_a_test_repository_reads_no_config_ignore_or_attributes_file_from_outside_it(tmp_path, monkeypatch, xdg):
    # A developer's git files where git looks for them by default: under XDG_CONFIG_HOME when it is set, else under HOME.
    home = tmp_path.resolve() / "developer"
    config = home / "xdg" if xdg else home / ".config"
    put(home, ".gitconfig", "[user]\n\temail = developer@example.test\n")
    put(config, "git/config", "[user]\n\temail = developer@example.test\n")
    put(config, "git/ignore", "notes.txt\nchange-*.txt\n")
    put(config, "git/attributes", "*.txt binary\n")
    monkeypatch.setenv("HOME", str(home))
    if xdg:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    else:
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    base = tmp_path.resolve() / "test repos"
    base.mkdir()
    repo = Repository(base)
    for where in (repo.main, repo.linked):
        scopes = {line.split("\t")[0] for line in repo.git(where, "config", "--list", "--show-scope").splitlines()}
        ignored = subprocess.run(["git", "check-ignore", "notes.txt", "change-1.txt"], cwd=where, env=repo.env, capture_output=True, text=True, check=False)
        # Apple Git's bundled gitattributes sets diff=swift and diff=objc on the other two.
        attributes = repo.git(where, "check-attr", "-a", "notes.txt", "App.swift", "View.m")
        # Only the test repository's own config, no file ignored and no attribute set.
        assert (scopes, ignored.returncode, ignored.stdout, attributes) == ({"local"}, 1, "", "")


# Each test below failed before lib.sh: in the linked worktree the unlisted author's commit went through and the
# pre-commit scan used the public rules and let the canary through, and the lookup did not exist.


def test_commit_msg_in_a_linked_worktree_checks_authors_against_the_main_checkouts_list(repo):
    put(repo.main, AUTHORS, "# approved identities\nok@example.test\n")
    before = repo.commits(repo.linked)
    refused = repo.commit(repo.linked, "bad@example.test")
    assert refused.returncode != 0
    assert "commit-msg: BLOCKED, identity 'bad@example.test' is not approved" in refused.stdout + refused.stderr
    assert repo.commits(repo.linked) == before
    allowed = repo.commit(repo.linked, "ok@example.test")
    assert allowed.returncode == 0, allowed.stdout + allowed.stderr
    assert repo.commits(repo.linked) == before + 1


def test_a_linked_worktree_finds_the_main_checkouts_private_gitleaks_rules(repo):
    put(repo.main, RULES, PRIVATE_RULES)
    assert found(repo.lookup(repo.linked, RULES)) == (repo.main / RULES).resolve()
    # In the main checkout both places are the same one.
    assert found(repo.lookup(repo.main, RULES)) == (repo.main / RULES).resolve()


def test_a_linked_worktrees_own_copy_wins_over_the_main_checkouts(repo):
    for name in PRIVATE:
        put(repo.main, name, "main checkout\n")
        put(repo.linked, name, "linked worktree\n")
        assert found(repo.lookup(repo.linked, name)) == (repo.linked / name).resolve()
        assert found(repo.lookup(repo.main, name)) == (repo.main / name).resolve()


def test_with_no_copy_anywhere_the_lookup_prints_nothing_and_commit_msg_lets_the_commit_through(repo):
    for where in (repo.main, repo.linked):
        for name in PRIVATE:
            missing(repo.lookup(where, name))
    # As before: a contributor has no such list, and a lookup that finds no file stops no hook.
    result = repo.commit(repo.linked, "bad@example.test")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("argument", ["--show-toplevel", "--git-common-dir", "core.bare"])
def test_a_git_call_that_fails_makes_the_lookup_print_nothing_and_return_2(repo, argument):
    # Without the failure, the lookup would print the main checkout's copy.
    put(repo.main, RULES, PRIVATE_RULES)
    repo.failing_git(argument)
    result = repo.lookup(repo.linked, RULES)
    assert (result.returncode, result.stdout) == (2, "")
    assert f"git: {argument} fails in this test" in result.stderr


@pytest.mark.parametrize(
    ("lib", "reason"),
    [("", ".githooks/lib.sh defines no private_file"), ("private_file() { return 2; }\n", "private file lookup failed")],
    ids=["no-private-file", "lookup-fails"],
)
def test_a_lib_sh_without_private_file_or_a_failed_lookup_blocks_every_hook(repo, lib, reason):
    log = repo.stub_gitleaks()
    remote = repo.remote()
    put(repo.main, AUTHORS, "ok@example.test\n")
    put(repo.main, RULES, PRIVATE_RULES)
    # The hooks source the lib.sh of the worktree they run in.
    put(repo.linked, ".githooks/lib.sh", lib)
    results = {
        "commit-msg": repo.commit(repo.linked, "bad@example.test"),
        "pre-commit": repo.scan(repo.linked),
        "pre-push": repo.push(repo.linked, "side"),
    }
    blocked = {hook: (r.returncode != 0, f"{hook}: BLOCKED, {reason}" in r.stdout + r.stderr) for hook, r in results.items()}
    assert blocked == dict.fromkeys(results, (True, True)), {hook: r.stdout + r.stderr for hook, r in results.items()}
    # No hook went on without the list or with the public rules: gitleaks never ran and nothing reached the remote.
    assert configs(log) == []
    assert repo.git(remote, "branch", "--list") == ""


def test_a_plain_clone_resolves_its_own_files_and_never_its_origins(repo):
    clone = repo.clone()
    for name in PRIVATE:
        put(repo.main, name, "origin\n")
        missing(repo.lookup(clone, name))
        put(clone, name, "clone\n")
        assert found(repo.lookup(clone, name)) == (clone / name).resolve()


# A bare clone kept as knight/.git passes the .git check, as a maintainer's bare clone with worktrees beside it does.
# A sparse checkout in the worktree moves core.bare out of the config the worktree reads, into the bare repository's
# config.worktree, so the lookup must read core.bare through the common git directory.
@pytest.mark.parametrize("sparse", [False, True], ids=["full", "sparse"])
@pytest.mark.parametrize("at", ["knight.git", "knight/.git"], ids=["knight.git", "dot-git"])
def test_a_worktree_of_a_bare_repository_resolves_its_own_files_and_never_those_beside_the_repository(repo, at, sparse):
    tree = repo.bare_worktree(at)
    if sparse:
        repo.git(tree, "sparse-checkout", "set")
    for name in PRIVATE:
        # A bare repository has no main checkout, so the directory that holds it is never read as one.
        put((repo.base / at).parent, name, f"beside {at}\n")
        missing(repo.lookup(tree, name))
        put(tree, name, "worktree\n")
        assert found(repo.lookup(tree, name)) == (tree / name).resolve()


def test_a_worktree_of_a_repository_whose_git_directory_is_not_named_dot_git_resolves_only_its_own_files(repo):
    checkout, tree = repo.separate_worktree()
    for name in PRIVATE:
        # The parent of store/knight.git is not the main checkout, and the lookup does not find the main checkout here.
        put(repo.base / "store", name, "beside knight.git\n")
        put(checkout, name, "main checkout\n")
        missing(repo.lookup(tree, name))
        put(tree, name, "worktree\n")
        assert found(repo.lookup(tree, name)) == (tree / name).resolve()


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_the_pre_commit_scan_in_a_linked_worktree_uses_the_main_checkouts_private_rules(repo):
    repo.real_scanner()
    put(repo.main, RULES, PRIVATE_RULES)
    put(repo.linked, "notes.txt", "nothing to report\n")
    repo.git(repo.linked, "add", "notes.txt")
    # gitleaks exits 1 on a config it cannot load as it does on a finding, so first show the private rules load and pass a harmless change.
    clean = repo.scan(repo.linked)
    assert clean.returncode == 0, clean.stdout + clean.stderr
    put(repo.linked, "notes.txt", f"{CANARY}\n")
    repo.git(repo.linked, "add", "notes.txt")
    caught = repo.scan(repo.linked)
    assert caught.returncode == 1, caught.stdout + caught.stderr
    assert "pre-commit: BLOCKED" in caught.stdout
    # The public rules alone let the canary through, so the catch came from the main checkout's private rules.
    (repo.main / RULES).unlink()
    assert repo.scan(repo.linked).returncode == 0


def test_the_stand_in_reads_the_staged_change_the_pre_commit_scan_names(repo):
    # The pre-commit scan is `gitleaks git --staged`, so the stand-in every test repository starts with reads the index:
    # a staged leak blocks the scan there and a clean change passes, as with gitleaks.
    put(repo.linked, "notes.txt", CLEAN)
    repo.git(repo.linked, "add", "notes.txt")
    clean = repo.scan(repo.linked)
    assert clean.returncode == 0, clean.stdout + clean.stderr
    put(repo.linked, "notes.txt", f"{LEAK}\n")
    repo.git(repo.linked, "add", "notes.txt")
    caught = repo.scan(repo.linked)
    assert caught.returncode == 1, caught.stdout + caught.stderr
    assert "pre-commit: BLOCKED" in caught.stdout


def test_the_pre_commit_scan_in_a_linked_worktree_gives_gitleaks_the_main_checkouts_private_rules_or_else_the_public_ones(repo):
    # The stub stands in for gitleaks, so this runs where gitleaks is not installed, as in CI.
    log = repo.stub_gitleaks()
    put(repo.main, RULES, PRIVATE_RULES)
    first = repo.scan(repo.linked)
    assert first.returncode == 0, first.stdout + first.stderr
    (repo.main / RULES).unlink()
    second = repo.scan(repo.linked)
    assert second.returncode == 0, second.stdout + second.stderr
    assert configs(log) == [(repo.main / RULES).resolve(), (repo.linked / ".gitleaks.toml").resolve()]


def test_pre_push_in_a_linked_worktree_gives_gitleaks_the_main_checkouts_private_rules_or_else_the_public_ones(repo):
    log = repo.stub_gitleaks()
    remote = repo.remote()

    def commit_and_push() -> None:
        committed = repo.commit(repo.linked, "ok@example.test")
        assert committed.returncode == 0, committed.stdout + committed.stderr
        pushed = repo.push(repo.linked, "side")
        assert pushed.returncode == 0, pushed.stdout + pushed.stderr
        assert repo.git(remote, "rev-parse", "side") == repo.git(repo.linked, "rev-parse", "HEAD")

    put(repo.main, RULES, PRIVATE_RULES)
    commit_and_push()
    # With no private rules anywhere, the push goes on with the public rules, as before.
    (repo.main / RULES).unlink()
    commit_and_push()
    # Each commit_and_push records three gitleaks calls with the config in force: the commit-msg message scan, the
    # push's content scan, and the push's commit-message scan. First under the main checkout's private rules, then the
    # public config once they are gone.
    main_rules = (repo.main / RULES).resolve()
    public = (repo.linked / ".gitleaks.toml").resolve()
    assert configs(log) == [main_rules, main_rules, main_rules, public, public, public]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_pre_push_in_a_linked_worktree_blocks_a_canary_only_the_main_checkouts_private_rules_catch(repo):
    repo.real_scanner()
    repo.remote()
    put(repo.main, RULES, PRIVATE_RULES)
    # As in the pre-commit test, first show the private rules load and pass a harmless push.
    assert repo.commit(repo.linked, "ok@example.test").returncode == 0
    clean = repo.push(repo.linked, "side")
    assert clean.returncode == 0, clean.stdout + clean.stderr
    put(repo.linked, "notes.txt", f"{CANARY}\n")
    repo.git(repo.linked, "add", "notes.txt")
    repo.git(repo.linked, "commit", "-q", "-m", "canary")
    caught = repo.push(repo.linked, "side")
    assert caught.returncode != 0
    assert "pre-push: BLOCKED" in caught.stdout + caught.stderr
    # The public rules alone let the canary through, so the block came from the main checkout's private rules.
    (repo.main / RULES).unlink()
    passed = repo.push(repo.linked, "side")
    assert passed.returncode == 0, passed.stdout + passed.stderr


# The commit-msg hook refuses a dash used as punctuation in the message git keeps. Each dash is built here from an
# escape or a repeat, so no line of this file holds one, and every message comes from the listed identity, so a
# refusal comes from the dash check and never from the identity check. Before the dash check, each of these went through.
HYPHENS = " " + "-" * 2 + " "
EN_DASH = "\u2013"
EM_DASH = "\u2014"
DASH_BLOCKED = "commit-msg: BLOCKED, the commit message uses a dash as punctuation"


def assert_refused_for_a_dash(repo: Repository, message: str, with_list: bool = True) -> None:
    if with_list:
        put(repo.main, AUTHORS, "ok@example.test\n")
    before = repo.commits(repo.linked)
    refused = repo.commit_message(repo.linked, message)
    assert refused.returncode != 0, refused.stdout + refused.stderr
    assert DASH_BLOCKED in refused.stdout + refused.stderr
    assert "is not approved" not in refused.stdout + refused.stderr
    assert repo.commits(repo.linked) == before


@pytest.mark.parametrize("dash", [HYPHENS, EN_DASH, EM_DASH], ids=["space-hyphen-hyphen-space", "en-dash", "em-dash"])
def test_commit_msg_refuses_a_subject_with_a_dash_used_as_punctuation(repo, dash):
    assert_refused_for_a_dash(repo, f"fix(osint): the security pass{dash}a reason code per bound")


def test_commit_msg_refuses_a_body_line_with_a_dash_used_as_punctuation(repo):
    assert_refused_for_a_dash(repo, f"fix(osint): the security pass\n\nA reason code per bound{HYPHENS}and the killing tests.\n")


@pytest.mark.parametrize(
    "body",
    [f"A reason code per bound{HYPHENS.rstrip()}\nand the killing tests.", f"A reason code per bound\n{HYPHENS.lstrip()}and the killing tests."],
    ids=["dash-ends-a-line", "dash-starts-a-line"],
)
def test_commit_msg_refuses_a_dash_split_over_two_lines_where_a_body_is_wrapped(repo, body):
    assert_refused_for_a_dash(repo, f"fix(osint): the security pass\n\n{body}\n")


def test_commit_msg_refuses_a_dash_on_a_line_that_begins_with_a_hash(repo):
    # With -m, -F or --cleanup=verbatim no editor runs, so git keeps a line that begins with #, such as an issue number.
    assert_refused_for_a_dash(repo, f"fix: x\n\n#181{HYPHENS}y\n")
    assert_refused_for_a_dash(repo, f"#181{HYPHENS}y\n")


@pytest.mark.parametrize(
    ("key", "char"),
    [("core.commentChar", "#"), ("core.commentChar", ";"), ("core.commentChar", "auto"), ("core.commentString", "//")],
    ids=["hash", "semicolon", "auto", "comment-string"],
)
def test_commit_msg_skips_the_verbose_diff_below_the_scissors_line_whatever_the_comment_character(repo, key, char):
    # git commit -v writes the scissors line with the comment prefix git is set to, and git drops it and the diff below it.
    put(repo.main, AUTHORS, "ok@example.test\n")
    repo.git(repo.linked, "config", key, char)
    before = repo.commits(repo.linked)
    put(repo.linked, "notes.txt", f"git diff{HYPHENS}notes.txt\n")
    repo.git(repo.linked, "add", "notes.txt")
    env = {**repo.env, "GIT_EDITOR": "true"}
    verbose = ["git", "commit", "-q", "-v", "-e", "-m", "docs: a note on git diff"]
    allowed = subprocess.run(verbose, cwd=repo.linked, env=env, capture_output=True, text=True, check=False)
    assert allowed.returncode == 0, allowed.stdout + allowed.stderr
    assert repo.commits(repo.linked) == before + 1
    assert repo.git(repo.linked, "log", "-1", "--format=%B").strip() == "docs: a note on git diff"


@pytest.mark.parametrize(
    "lookalike",
    [f"x {'-' * 3} >8 {'-' * 3}", f"# {'-' * 3} >8 {'-' * 3}", f"; {'-' * 24} >8 {'-' * 24}", f"# {'-' * 25} >8 {'-' * 24}"],
    ids=["short-any-prefix", "short-comment-prefix", "other-comment-char", "one-hyphen-too-many"],
)
def test_commit_msg_checks_the_lines_below_a_line_that_only_looks_like_the_scissors_line(repo, lookalike):
    # Only the line git writes, the comment prefix, one space, 24 hyphens, " >8 " and 24 hyphens, ends the checked
    # text. Without -v git keeps a look-alike and every line under it, so a dash there would be committed.
    assert_refused_for_a_dash(repo, f"fix: x\n\n{lookalike}\nA reason code per bound{HYPHENS}and the killing tests.\n")


def test_commit_msg_refuses_a_dash_with_no_author_list_anywhere(repo):
    # No authors.allow in either checkout and no KNIGHT_AUTHORS_OK (the fixture drops it), as for a contributor or a CI
    # checkout: the identity checks are skipped, and the dash check still runs.
    for where in (repo.main, repo.linked):
        missing(repo.lookup(where, AUTHORS))
    assert_refused_for_a_dash(repo, f"fix: a{HYPHENS}b", with_list=False)


def test_commit_msg_lets_through_a_flag_with_a_double_hyphen_and_a_colon(repo):
    put(repo.main, AUTHORS, "ok@example.test\n")
    before = repo.commits(repo.linked)
    message = "build(deps): pip installs with --require-hashes\n\nThe install: pip install --require-hashes -r requirements-dev.txt\n"
    allowed = repo.commit_message(repo.linked, message)
    assert allowed.returncode == 0, allowed.stdout + allowed.stderr
    assert repo.commits(repo.linked) == before + 1
    assert repo.git(repo.linked, "log", "-1", "--format=%B").strip() == message.strip()


# pre-push scans what each push sends: git hands the hook one line per ref it updates, the local ref and commit, the
# remote ref and the commit the remote holds there, and the hook scans the commits each line adds. Before, it scanned
# the commits on local branches that no remote held, whatever the push sent, so a commit pushed from a detached head,
# by bare hash or as a tag went out unscanned. Each push below runs through gitleaks where it is installed and through
# a stand-in everywhere, so CI, which has no gitleaks, runs every shape too.
LEAK = "public-rule-271828182845"  # A fake value only the test repository's public rule matches.
CLEAN = "nothing to report\n"
LEAK_BLOCKED = "pre-push: BLOCKED, secret or personal data in unpushed history"
SCANNER_BLOCKED = "pre-push: BLOCKED, the secret scanner failed"
NO_REFS = "pre-push: git named no refs to push"
SCANNERS = [pytest.param("gitleaks", marks=pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")), "stand-in"]
# How a commit leaves: from the branch, from a detached head, by bare hash to a new or an existing remote ref, as a tag.
SHAPES = ["branch", "detached-head", "bare-hash-new-ref", "bare-hash-existing-ref", "annotated-tag", "lightweight-tag"]


class Pushes:
    """Pushes from the linked worktree to a bare origin that already holds side's first commit."""

    def __init__(self, repo: Repository):
        self.repo = repo
        self.tree = repo.linked
        self.remote = repo.remote()
        first = self.run("side")
        assert first.returncode == 0, first.stdout + first.stderr

    def run(self, *specs: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "push", "-q", "origin", *specs], cwd=self.tree, env=self.repo.env, capture_output=True, text=True, check=False)

    def run_to(self, remote: str, *specs: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "push", "-q", remote, *specs], cwd=self.tree, env=self.repo.env, capture_output=True, text=True, check=False)

    def commit(self, text: str, where: Path | None = None) -> str:
        """Commits one new file holding `text` where HEAD is, through the commit-msg hook under test; returns the commit."""
        where = where or self.tree
        n = self.repo.commits(where)
        put(where, f"notes-{n}.txt", text)
        self.repo.git(where, "add", f"notes-{n}.txt")
        self.repo.git(where, "commit", "-q", "-m", f"notes {n}")
        return self.repo.git(where, "rev-parse", "HEAD").strip()

    def detach(self) -> None:
        self.repo.git(self.tree, "checkout", "-q", "--detach")

    def refs(self) -> str:
        return self.repo.git(self.remote, "for-each-ref", "--format=%(refname) %(objectname)")

    def on_remote(self, ref: str) -> str | None:
        """The commit the remote holds at `ref`, or None when it holds no such ref."""
        done = subprocess.run(["git", "rev-parse", "-q", "--verify", f"{ref}^{{commit}}"], cwd=self.remote, env=self.repo.env, capture_output=True, text=True, check=False)
        return done.stdout.strip() if done.returncode == 0 else None

    def elsewhere(self) -> Path:
        """A clone of origin with no hooks, for commits that reach the remote from another machine or from before the hook."""
        path = self.repo.base / "other clone"
        self.repo.git(self.repo.base, "clone", "-q", "-b", "side", str(self.remote), str(path))
        return path

    def hook(self, stdin: str) -> subprocess.CompletedProcess:
        """Runs this checkout's pre-push in the linked worktree as git does, with `stdin` as the lines git hands it."""
        return subprocess.run([str(HOOKS / "pre-push"), "origin", str(self.remote)], cwd=self.tree, env=self.repo.env, input=stdin, capture_output=True, text=True, check=False)


@pytest.fixture(params=SCANNERS)
def pushes(repo, request):
    if request.param == "gitleaks":
        repo.real_scanner()
    return Pushes(repo)


def send(pushes: Pushes, shape: str, text: str) -> tuple[subprocess.CompletedProcess, str, str]:
    """Commits `text` and pushes that commit in `shape`; returns the push, the remote ref it names and the commit."""
    if shape == "branch":
        commit = pushes.commit(text)
        return pushes.run("side"), "refs/heads/side", commit
    pushes.detach()
    commit = pushes.commit(text)
    if shape == "detached-head":
        return pushes.run("HEAD:refs/heads/detached"), "refs/heads/detached", commit
    # Back on side, the commit is on no local branch and away from HEAD.
    pushes.repo.git(pushes.tree, "checkout", "-q", "side")
    if shape == "bare-hash-new-ref":
        return pushes.run(f"{commit}:refs/heads/by-hash"), "refs/heads/by-hash", commit
    if shape == "bare-hash-existing-ref":
        return pushes.run(f"{commit}:refs/heads/side"), "refs/heads/side", commit
    if shape == "annotated-tag":
        pushes.repo.git(pushes.tree, "tag", "-a", "-m", "release", "v1", commit)
    else:
        pushes.repo.git(pushes.tree, "tag", "v1", commit)
    return pushes.run("refs/tags/v1"), "refs/tags/v1", commit


def assert_blocked(pushed: subprocess.CompletedProcess, reason: str) -> None:
    out = pushed.stdout + pushed.stderr
    assert pushed.returncode != 0, out
    assert reason in out, out
    # The scanner runs with --redact and the hook never prints what it found.
    assert LEAK not in out


@pytest.mark.parametrize("shape", SHAPES)
def test_pre_push_blocks_a_leak_in_every_shape_a_commit_is_pushed(pushes, shape):
    # The branch shape was blocked before too. Every other shape went through, and the leak reached the remote.
    before = pushes.refs()
    pushed, _, _ = send(pushes, shape, LEAK)
    assert_blocked(pushed, LEAK_BLOCKED)
    assert pushes.refs() == before


@pytest.mark.parametrize("shape", SHAPES)
def test_pre_push_lets_a_clean_commit_through_in_every_shape(pushes, shape):
    # Passed before too: the per-ref scan must not block what holds no leak.
    pushed, ref, commit = send(pushes, shape, CLEAN)
    assert pushed.returncode == 0, pushed.stdout + pushed.stderr
    assert pushes.on_remote(ref) == commit


def test_pre_push_lets_a_delete_through_while_a_leak_waits_on_an_unpushed_local_branch(pushes):
    # A delete sends no commits. Before, the hook scanned every local branch whatever the push sent, and blocked it.
    assert pushes.run("side:refs/heads/doomed").returncode == 0
    pushes.commit(LEAK)
    deleted = pushes.run(":refs/heads/doomed")
    assert deleted.returncode == 0, deleted.stdout + deleted.stderr
    assert pushes.on_remote("refs/heads/doomed") is None


@pytest.mark.parametrize("target", ["refs/heads/side"], ids=["update"])
def test_pre_push_does_not_flag_again_a_leak_the_remote_already_holds(pushes, target):
    # Passed before too. An update scans from the commit the remote says it holds at the ref, so the leak under the clean
    # commit is not scanned again. A new ref is no longer here: since read O086 the tracking refs count for nothing, so a
    # new ref's whole history is scanned (test_pre_push_scans_a_first_push_to_a_new_repository_whole_...).
    other = pushes.elsewhere()
    pushes.commit(LEAK, where=other)
    pushes.repo.git(other, "push", "-q", "origin", "HEAD:refs/heads/side")
    pushes.repo.git(pushes.tree, "fetch", "-q", "origin")
    pushes.repo.git(pushes.tree, "checkout", "-q", "--detach", "origin/side")
    commit = pushes.commit(CLEAN)
    pushed = pushes.run(f"HEAD:{target}")
    assert pushed.returncode == 0, pushed.stdout + pushed.stderr
    assert pushes.on_remote(target) == commit


@pytest.mark.parametrize("leaks", [True, False], ids=["leak", "clean"])
def test_pre_push_scans_a_forced_update_over_a_remote_commit_this_clone_has_never_seen(pushes, leaks):
    # The remote's commit at side came from elsewhere and was never fetched, so the hook cannot start the range there:
    # it scans the pushed commit's whole history. Before, a leak from a detached head went out.
    other = pushes.elsewhere()
    theirs = pushes.commit(CLEAN, where=other)
    pushes.repo.git(other, "push", "-q", "origin", "HEAD:refs/heads/side")
    pushes.detach()
    ours = pushes.commit(LEAK if leaks else CLEAN)
    pushed = pushes.run("+HEAD:refs/heads/side")
    if leaks:
        assert_blocked(pushed, LEAK_BLOCKED)
        assert pushes.on_remote("refs/heads/side") == theirs
    else:
        assert pushed.returncode == 0, pushed.stdout + pushed.stderr
        assert pushes.on_remote("refs/heads/side") == ours


@pytest.mark.parametrize("how", ["set-url", "pushurl"])
def test_pre_push_scans_a_first_push_to_a_new_repository_whole_whatever_old_tracking_refs_hold(pushes, how):
    # Read O086 (leads-O.md): the hook left out what refs/remotes/<name>/* hold, which is what was last fetched under that
    # name, not what the address pushed to holds. With origin pointed at a new, empty repository, a leak the old one
    # already held was left out of the first push, and the whole history went to the new one unscanned. Only what the
    # remote itself says it holds, the remote hash git hands the hook, counts as already there now. Failed before: the
    # push went through and the leak reached the new repository.
    other = pushes.elsewhere()
    pushes.commit(LEAK, where=other)
    pushes.repo.git(other, "push", "-q", "origin", "HEAD:refs/heads/side")
    pushes.repo.git(pushes.tree, "fetch", "-q", "origin")
    pushes.repo.git(pushes.tree, "checkout", "-q", "--detach", "origin/side")
    pushes.commit(CLEAN)
    fresh = pushes.repo.base / "new-public.git"
    pushes.repo.git(pushes.repo.base, "init", "-q", "--bare", str(fresh))
    if how == "set-url":
        pushes.repo.git(pushes.tree, "remote", "set-url", "origin", str(fresh))
    else:
        pushes.repo.git(pushes.tree, "remote", "set-url", "--push", "origin", str(fresh))
    pushed = pushes.run("HEAD:refs/heads/main")
    assert_blocked(pushed, LEAK_BLOCKED)
    assert pushes.repo.git(pushes.repo.base, "--git-dir", str(fresh), "for-each-ref").strip() == ""


def test_pre_push_blocks_a_merge_of_three_or_more_branches_it_cannot_scan(pushes):
    # git skips the remerge diff of a merge with three or more parents ("octopus") and shows
    # nothing, so the scanner saw nothing and said all was well. The hook cannot scan such a merge, so it blocks it and
    # says so, whatever it holds: this one is clean. Failed before: the push went through.
    base = pushes.repo.git(pushes.tree, "rev-parse", "HEAD").strip()
    parents = []
    for n in range(3):
        pushes.repo.git(pushes.tree, "checkout", "-q", "-b", f"part-{n}", base)
        put(pushes.tree, f"part-{n}.txt", CLEAN)
        pushes.repo.git(pushes.tree, "add", f"part-{n}.txt")
        pushes.repo.git(pushes.tree, "commit", "-q", "-m", f"part {n}")
        parents.append(pushes.repo.git(pushes.tree, "rev-parse", "HEAD").strip())
    pushes.repo.git(pushes.tree, "checkout", "-q", "side")
    pushes.repo.git(pushes.tree, "merge", "-q", "--no-ff", "-m", "three parts", *[f"part-{n}" for n in range(3)])
    assert len(pushes.repo.git(pushes.tree, "rev-list", "--parents", "-1", "HEAD").split()) == 5
    before = pushes.refs()
    pushed = pushes.run("side")
    assert_blocked(pushed, "a merge of three or more branches, which the hook cannot scan")
    assert pushes.refs() == before


@pytest.mark.parametrize("merged_already", [False, True], ids=["new-merge", "parents-on-remote"])
def test_pre_push_blocks_a_leak_only_a_merge_commit_brings(pushes, merged_already):
    # Read A039 (verdicts-A.md): git log prints no patch for a merge commit unless asked, so content that only the merge
    # itself adds, a file neither parent holds, went out unscanned. The merge is made by commit-tree, as a hook that was
    # passed by would leave it; both parents are clean. With merged_already both parents are on the remote first, so
    # only the merge is new. Failed before: the push went through and the leak reached the remote.
    base = pushes.repo.git(pushes.tree, "rev-parse", "HEAD").strip()
    ours = pushes.commit(CLEAN)
    pushes.repo.git(pushes.tree, "checkout", "-q", "-b", "other", base)
    put(pushes.tree, "other-side.txt", CLEAN)  # a name of its own, so the two clean sides merge with no conflict
    pushes.repo.git(pushes.tree, "add", "other-side.txt")
    pushes.repo.git(pushes.tree, "commit", "-q", "-m", "other side")
    theirs = pushes.repo.git(pushes.tree, "rev-parse", "HEAD").strip()
    pushes.repo.git(pushes.tree, "checkout", "-q", "side")
    if merged_already:
        assert pushes.run("side", "other").returncode == 0
    pushes.repo.git(pushes.tree, "merge", "-q", "--no-commit", "--no-ff", "other")
    put(pushes.tree, "merged-only.txt", LEAK)
    pushes.repo.git(pushes.tree, "add", "merged-only.txt")
    tree = pushes.repo.git(pushes.tree, "write-tree").strip()
    merge = pushes.repo.git(pushes.tree, "commit-tree", tree, "-p", ours, "-p", theirs, "-m", "merge other").strip()
    pushes.repo.git(pushes.tree, "merge", "--abort")
    pushes.repo.git(pushes.tree, "reset", "-q", "--hard", merge)
    before = pushes.refs()
    pushed = pushes.run("side")
    assert_blocked(pushed, LEAK_BLOCKED)
    assert pushes.refs() == before


@pytest.mark.parametrize("leak_first", [False, True], ids=["clean-first", "leak-first"])
def test_pre_push_blocks_a_push_of_two_refs_when_one_of_them_leaks(pushes, leak_first):
    # Before, the clean branch was scanned and the leak, on no branch, went out with it.
    pushes.commit(CLEAN)
    pushes.detach()
    leak = pushes.commit(LEAK)
    pushes.repo.git(pushes.tree, "checkout", "-q", "side")
    specs = ["side", f"{leak}:refs/heads/leaky"]
    before = pushes.refs()
    pushed = pushes.run(*(reversed(specs) if leak_first else specs))
    assert_blocked(pushed, LEAK_BLOCKED)
    assert pushes.refs() == before


def test_pre_push_with_no_refs_to_push_scans_every_local_branch_and_says_so(pushes):
    # git runs pre-push with no lines when every ref is up to date. Nothing leaves then, and the hook runs the scan it
    # ran before, over every commit on every local branch, and says it did. Before, it said nothing.
    first = pushes.repo.git(pushes.tree, "rev-parse", "HEAD").strip()
    quiet = pushes.run("side")
    assert quiet.returncode == 0, quiet.stdout + quiet.stderr
    assert NO_REFS in quiet.stdout + quiet.stderr
    pushes.commit(LEAK)
    caught = pushes.run(f"{first}:refs/heads/side")
    assert_blocked(caught, LEAK_BLOCKED)
    assert NO_REFS in caught.stdout + caught.stderr


@pytest.mark.parametrize(
    "line",
    [f"refs/heads/side {'1' * 40} refs/heads/side {'0' * 40}\n", "refs/heads/side\n"],
    ids=["commit-not-held", "short-line"],
)
def test_pre_push_blocks_a_line_it_cannot_scan(pushes, line):
    # Before, the hook read no lines and passed both.
    result = pushes.hook(line)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "pre-push: BLOCKED" in result.stdout + result.stderr


@pytest.mark.parametrize(("code", "says"), [(1, ""), (2, ""), (0, "ERR [git] fatal: bad object")], ids=["exit-1", "exit-2", "error-with-exit-0"])
def test_pre_push_blocks_when_the_scanner_fails_and_says_it_failed(repo, code, says):
    # gitleaks exits 1 on an error of its own, and it reports a range git cannot read as an error and exits 0. Before,
    # the hook called every failure a leak, and let the last through.
    remote = repo.remote()
    # The setup commit is made before the failing scanner is installed, so the commit-msg message scan passes; the
    # failing scanner is for the push.
    assert repo.commit(repo.linked, "ok@example.test").returncode == 0
    bin_dir = repo.base / "failing scanner"
    bin_dir.mkdir()
    put(bin_dir, "gitleaks", f"#!/bin/sh\necho {shlex.quote(says)} >&2\nexit {code}\n").chmod(0o755)
    repo.env["PATH"] = f"{bin_dir}{os.pathsep}{repo.env['PATH']}"
    pushed = repo.push(repo.linked, "side")
    assert_blocked(pushed, SCANNER_BLOCKED)
    assert repo.git(remote, "branch", "--list") == ""


def test_pre_push_blocks_a_pushed_range_whose_commits_cannot_be_listed(pushes):
    # The listing wall, before the scanner: the hook lists the commits a ref sends with `git rev-list`, and a range git
    # cannot walk -- an ancestor's object missing from the clone -- blocks the push. Both scanners find no leak in a
    # range git cannot read, so without this wall the push would pass.
    held = pushes.on_remote("refs/heads/side")
    child = pushes.commit(CLEAN)
    common = pushes.repo.git(pushes.tree, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    obj = Path(common) / "objects" / held[:2] / held[2:]
    assert obj.exists(), obj
    obj.unlink()
    result = pushes.hook(f"refs/heads/side {child} refs/heads/side {held}\n")
    assert result.returncode != 0, result.stdout + result.stderr
    assert "git cannot list the commits" in result.stdout + result.stderr
    assert LEAK not in result.stdout + result.stderr


def test_the_policy_gate_runs_opa_when_a_catalog_file_is_staged_in_a_large_commit(repo):
    # Regression for the C1 fail-open in the old gate. The old gate read the staged files with
    # `git diff --cached --name-only | grep -qE '^(policy|catalog|examples/scope)/'`. On a commit large enough that the
    # names ran past the pipe buffer, grep -q matched an early catalog/ name and closed the pipe, git was killed by
    # SIGPIPE, and under set -euo pipefail the gate read "no policy file staged" and skipped opa. The new gate uses
    # git's pathspec match, which has no pipe, so opa runs here whatever the commit's size; this fails on the old hook
    # and passes on the new.
    where = repo.main
    put(where, "catalog/a.yaml", "name: a\n")
    long = "x" * 180
    for i in range(3000):
        put(where, f"docs/{long}_{i}.md", "")
    repo.git(where, "add", "catalog", "docs")
    names = repo.git(where, "diff", "--cached", "--name-only")
    # The staged names run past the 64 KiB pipe buffer, with catalog/a.yaml early in the sorted list.
    assert len(names.encode()) > 64 * 1024
    assert names.splitlines()[0].startswith("catalog/")
    result, opa_log = repo.policy_gate(where)
    assert result.returncode == 0, result.stdout + result.stderr
    assert opa_log.read_text() != "", (
        "the policy gate skipped opa on a large commit that staged catalog/a.yaml: the staged-name pipe fail-open"
    )


def test_the_policy_gate_blocks_the_commit_when_the_staged_files_cannot_be_checked(repo):
    # The other half of the fix: a listing that fails must block the commit, never read as "nothing staged". A git
    # that fails on `diff` (but still answers `rev-parse`, so ROOT resolves) makes the gate's check fail; the commit
    # must stop with a message, and opa must not run.
    where = repo.main
    put(where, "catalog/a.yaml", "name: a\n")
    repo.git(where, "add", "catalog/a.yaml")
    repo.failing_git("diff")
    result, opa_log = repo.policy_gate(where)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "could not check the staged policy files" in result.stdout + result.stderr
    assert opa_log.read_text() == "", "opa ran even though the staged-file check failed"


@pytest.mark.parametrize("path", ["policy/p.rego", "catalog/a.yaml", "examples/scope/s.yaml"])
def test_the_policy_gate_runs_opa_for_a_file_staged_in_each_policy_directory(repo, path):
    # Each of the three pathspec entries is covered, so a typo or a dropped entry that would skip opa for one of them
    # fails here.
    where = repo.main
    put(where, path, "x\n")
    repo.git(where, "add", path.split("/", 1)[0])
    result, opa_log = repo.policy_gate(where)
    assert result.returncode == 0, result.stdout + result.stderr
    assert opa_log.read_text() != "", f"opa did not run for a staged {path}"


def test_the_policy_gate_skips_opa_when_no_policy_file_is_staged(repo):
    # The negative case: a commit that touches none of policy, catalog or examples/scope does not run the policy tests.
    where = repo.main
    put(where, "docs/note.md", "hello\n")
    repo.git(where, "add", "docs/note.md")
    result, opa_log = repo.policy_gate(where)
    assert result.returncode == 0, result.stdout + result.stderr
    assert opa_log.read_text() == "", "opa ran when no policy, catalog or example scope file was staged"


def test_the_policy_gate_runs_opa_for_a_staged_catalog_file_with_a_quoted_name(repo):
    # Under the default core.quotePath, git diff --cached --name-only prints a non-ASCII name quoted (with a leading
    # double quote), so the old name-list gate's `^catalog/` missed it and skipped opa. git's pathspec match does not.
    # Fails on the old hook, passes on the new.
    where = repo.main
    put(where, "catalog/é.yaml", "x\n")
    repo.git(where, "add", "catalog")
    result, opa_log = repo.policy_gate(where)
    assert result.returncode == 0, result.stdout + result.stderr
    assert opa_log.read_text() != "", "opa did not run for a staged catalog file with a non-ASCII name"


def test_the_policy_gate_runs_opa_when_a_diff_driver_would_erase_a_staged_policy_change(repo):
    # A diff driver with a textconv can convert two different blobs to the same text, so a porcelain
    # `git diff --quiet` would read a real staged change as "no change" and skip opa. --no-textconv in the gate keeps
    # that from happening. Commit a .rego under such a driver, then modify and stage it: with the driver both sides
    # convert to the same text, so only --no-textconv sees the change.
    where = repo.main
    put(where, ".gitattributes", "*.rego diff=erase\n")
    repo.git(where, "config", "diff.erase.textconv", "sh -c 'echo same'")
    put(where, "policy/p.rego", "package a\n")
    repo.git(where, "add", ".gitattributes", "policy/p.rego")
    repo.git(where, "commit", "-q", "-m", "base policy")
    put(where, "policy/p.rego", "package b\n")
    repo.git(where, "add", "policy/p.rego")
    # Sanity: with the textconv driver the two blobs read as the same text, so a plain --quiet would skip.
    erased = subprocess.run(
        ["git", "-C", str(where), "diff", "--cached", "--quiet", "--", "policy"], env=repo.env, capture_output=True, check=False
    )
    assert erased.returncode == 0, "the textconv driver did not erase the change; the test cannot prove the fix"
    result, opa_log = repo.policy_gate(where)
    assert result.returncode == 0, result.stdout + result.stderr
    assert opa_log.read_text() != "", "opa did not run: a textconv diff driver let a staged policy change read as no change"


@pytest.mark.parametrize(
    "commit_args",
    [["-a", "-q", "-m", "change"], ["-q", "-m", "change", "--", "policy/p.rego"]],
    ids=["commit-a", "commit-pathspec"],
)
def test_the_policy_gate_runs_opa_over_the_temporary_index_of_a_partial_commit(repo, commit_args):
    # `git commit -a` and `git commit -- <path>` build a temporary index and set GIT_INDEX_FILE for the hooks. The
    # gate's `git -C "$ROOT" diff --cached` must read that index, not the repository's own, or it skips the policy
    # tests on the commonest ways to commit. A tracked policy file is modified and committed each way; opa must run.
    where = repo.main
    put(where, "policy/p.rego", "package a\n")
    repo.git(where, "add", "policy/p.rego")
    repo.git(where, "commit", "-q", "-m", "base policy")
    put(where, "policy/p.rego", "package b\n")
    result, opa_log = repo.commit_through_pre_commit(where, *commit_args)
    assert result.returncode == 0, result.stdout + result.stderr
    assert opa_log.read_text() != "", "opa did not run over the temporary index of the commit"


def test_the_pre_commit_blocks_a_commit_when_the_repo_checker_fails(repo):
    # The whole hook must stop a commit when scripts/check_repo.py fails; it runs the checker before the policy gate
    # and exits 1 on its failure, printing the checker's `error:` lines. A policy file is staged, so if the hook went
    # on after the failure the policy gate would run opa; an empty opa log shows the checker's failure stopped it.
    where = repo.main
    put(where, "policy/p.rego", "package a\n")
    repo.git(where, "add", "policy/p.rego")
    result, opa_log = repo.commit_through_pre_commit(where, "-q", "-m", "change", check_repo_exit=1)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "error: planted check_repo failure" in result.stdout + result.stderr
    assert opa_log.read_text() == "", "the hook ran the policy gate after the repo checker failed"
def test_pre_push_blocks_a_leak_in_an_annotated_tag_message(pushes):
    # An annotated tag carries its own message, which the commit scan does not see; before, a key block in the message
    # went out. Both scanners scan the message now. The commit is clean, so only the message blocks.
    commit = pushes.commit(CLEAN)
    pushes.repo.git(pushes.tree, "tag", "-a", "-m", f"release {LEAK}", "v9", commit)
    before = pushes.refs()
    pushed = pushes.run("refs/tags/v9")
    assert_blocked(pushed, "secret or personal data in the tag message")
    assert pushes.refs() == before


def test_pre_push_scans_a_commit_only_another_remote_holds_pushed_to_a_new_remote(pushes):
    # A commit a DIFFERENT remote already holds is still scanned when pushed to a new remote. Before, the hook left out
    # the commits ANY remote held (--not --remotes), so a key block origin held went out to a second remote unscanned.
    other = pushes.elsewhere()
    leak = pushes.commit(LEAK, where=other)
    pushes.repo.git(other, "push", "-q", "origin", "HEAD:refs/heads/leaky")
    pushes.repo.git(pushes.tree, "fetch", "-q", "origin")
    backup = pushes.repo.base / "backup.git"
    pushes.repo.git(pushes.repo.base, "init", "-q", "--bare", str(backup))
    pushes.repo.git(pushes.tree, "remote", "add", "backup", str(backup))
    pushed = pushes.run_to("backup", f"{leak}:refs/heads/newref")
    assert_blocked(pushed, LEAK_BLOCKED)
    assert pushes.repo.git(backup, "branch", "--list") == ""

def test_pre_push_blocks_a_leak_in_the_message_of_an_inner_tag_of_a_chain(pushes):
    # A tag can point to another tag. The inner tag's message is scanned by walking the chain; before, only the outer
    # one was. The outer tag's message and the commit are clean.
    commit = pushes.commit(CLEAN)
    pushes.repo.git(pushes.tree, "tag", "-a", "-m", f"inner {LEAK}", "inner", commit)
    inner = pushes.repo.git(pushes.tree, "rev-parse", "inner").strip()
    pushes.repo.git(pushes.tree, "tag", "-a", "-m", "outer clean", "outer", inner)
    before = pushes.refs()
    pushed = pushes.run("refs/tags/outer")
    assert_blocked(pushed, "secret or personal data in the tag message")
    assert pushes.refs() == before


def test_pre_push_with_no_remote_argument_does_not_crash_on_an_unbound_variable(repo):
    # Run directly with no arguments. Before, the per-remote exclusion's `git remote get-url "$1"` stopped on an unbound
    # variable under set -u; now it falls back to no exclusion and the no-refs scan runs.
    repo.remote()
    assert repo.commit(repo.linked, "ok@example.test").returncode == 0
    result = subprocess.run([str(HOOKS / "pre-push")], cwd=repo.linked, env=repo.env, input="", capture_output=True, text=True, check=False)
    assert "unbound variable" not in result.stdout + result.stderr, result.stdout + result.stderr
    assert result.returncode == 0, result.stdout + result.stderr

def test_pre_push_scans_everything_when_the_remote_is_a_bare_address(pushes):
    # "A bare address leaves nothing out": pushing to a URL that is not a configured remote scans the whole reachable
    # history, so a leak another remote already holds is still caught. The mutant that excludes all remotes for a bare
    # address let it through.
    other = pushes.elsewhere()
    leak = pushes.commit(LEAK, where=other)
    pushes.repo.git(other, "push", "-q", "origin", "HEAD:refs/heads/leaky")
    pushes.repo.git(pushes.tree, "fetch", "-q", "origin")
    backup = pushes.repo.base / "backup.git"
    pushes.repo.git(pushes.repo.base, "init", "-q", "--bare", str(backup))
    pushed = pushes.run_to(str(backup), f"{leak}:refs/heads/newref")
    assert_blocked(pushed, LEAK_BLOCKED)
    assert pushes.repo.git(backup, "branch", "--list") == ""


def test_pre_push_blocks_when_the_tag_message_scanner_fails(repo):
    # scan_message blocks when the scanner FAILS on a tag message, not only when it finds a leak. A gitleaks that errors
    # on stdin (the tag-message scan) but not on git (the commit scan) must still block.
    remote = repo.remote()
    # The setup commit is made before the failing scanner is installed, so the commit-msg message scan passes.
    assert repo.commit(repo.linked, "ok@example.test").returncode == 0
    commit = repo.git(repo.linked, "rev-parse", "HEAD").strip()
    bin_dir = repo.base / "failing tag scanner"
    bin_dir.mkdir()
    put(bin_dir, "gitleaks", '#!/bin/sh\n[ "$1" = stdin ] && exit 1\nexit 0\n').chmod(0o755)
    repo.env["PATH"] = f"{bin_dir}{os.pathsep}{repo.env['PATH']}"
    repo.git(repo.linked, "tag", "-a", "-m", "release", "v1", commit)
    pushed = repo.push(repo.linked, "refs/tags/v1")
    assert pushed.returncode != 0, pushed.stdout + pushed.stderr
    assert "the secret scanner failed" in pushed.stdout + pushed.stderr
    assert repo.git(remote, "branch", "--list") == ""


def test_pre_push_blocks_a_leak_in_a_commit_message(pushes):
    # gitleaks git scans diffs, not commit messages; the push scan reads the range's messages too, so a key block in a
    # message made on another machine (no commit-msg hook) does not go out. The file content is clean. The commit is
    # fetched from the other clone, not through origin, so origin does not already hold it.
    other = pushes.elsewhere()
    put(other, "clean.txt", CLEAN)
    pushes.repo.git(other, "add", "clean.txt")
    pushes.repo.git(other, "commit", "-q", "-m", f"notes {LEAK}")
    leak = pushes.repo.git(other, "rev-parse", "HEAD").strip()
    pushes.repo.git(pushes.tree, "fetch", "-q", str(other), "HEAD")
    before = pushes.refs()
    pushed = pushes.run(f"{leak}:refs/heads/viamsg")
    assert_blocked(pushed, "secret or personal data in a commit message")
    assert pushes.refs() == before


@pytest.mark.parametrize("scanner", SCANNERS)
def test_commit_msg_blocks_a_leak_in_the_commit_message(repo, scanner):
    # The commit-msg hook scans the message being written; a key block in it blocks the commit. Before, it checked only
    # identities and dashes.
    if scanner == "gitleaks":
        repo.real_scanner()
    before = repo.commits(repo.linked)
    put(repo.linked, "f.txt", "x\n")
    repo.git(repo.linked, "add", "f.txt")
    result = subprocess.run(["git", "commit", "-q", "-m", f"notes {LEAK}"], cwd=repo.linked, env=repo.env, capture_output=True, text=True, check=False)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "secret or personal data in the commit message" in result.stdout + result.stderr
    assert LEAK not in result.stdout + result.stderr
    assert repo.commits(repo.linked) == before


def test_pre_push_walks_a_tag_chain_whose_outer_message_begins_with_object(pushes):
    # An outer tag whose MESSAGE has a line beginning with "object " must not hide the inner tag: the walk reads only
    # the header's first line for the pointed object. The inner tag's message holds the leak.
    commit = pushes.commit(CLEAN)
    pushes.repo.git(pushes.tree, "tag", "-a", "-m", f"inner {LEAK}", "inner", commit)
    inner = pushes.repo.git(pushes.tree, "rev-parse", "inner").strip()
    pushes.repo.git(pushes.tree, "tag", "-a", "-m", "release notes\nobject storage was renamed this release", "outer", inner)
    before = pushes.refs()
    pushed = pushes.run("refs/tags/outer")
    assert_blocked(pushed, "secret or personal data in the tag message")
    assert pushes.refs() == before


def test_pre_push_scans_only_the_tag_message_not_its_tagger_header(pushes):
    # Only the tag MESSAGE is scanned, not the header's tagger line, as a commit's author is not scanned. A tag whose
    # tagger address would match the rule but whose message is clean is not blocked.
    commit = pushes.commit(CLEAN)
    env = {**pushes.repo.env, "GIT_COMMITTER_EMAIL": f"{LEAK}@example.test", "GIT_COMMITTER_NAME": "Tagger"}
    subprocess.run(["git", "tag", "-a", "-m", "release clean", "v1", commit], cwd=pushes.tree, env=env, check=True)
    pushed = pushes.run("refs/tags/v1")
    assert pushed.returncode == 0, pushed.stdout + pushed.stderr
    assert "refs/tags/v1" in pushes.refs()


def test_pre_push_blocks_when_the_message_scanner_fails(repo):
    # The pre-push message scan blocks on a scanner FAILURE, not only a finding. The content scan passes (git mode),
    # the message scan fails (stdin mode).
    remote = repo.remote()
    assert repo.commit(repo.linked, "ok@example.test").returncode == 0
    bin_dir = repo.base / "failing message scanner"
    bin_dir.mkdir()
    put(bin_dir, "gitleaks", '#!/bin/sh\n[ "$1" = stdin ] && exit 1\nexit 0\n').chmod(0o755)
    repo.env["PATH"] = f"{bin_dir}{os.pathsep}{repo.env['PATH']}"
    pushed = repo.push(repo.linked, "side")
    assert pushed.returncode != 0, pushed.stdout + pushed.stderr
    assert "the secret scanner failed" in pushed.stdout + pushed.stderr
    assert repo.git(remote, "branch", "--list") == ""


@pytest.mark.parametrize("hook", ["commit-msg", "pre-push", "pre-commit"])
def test_each_hook_blocks_when_gitleaks_is_not_installed(repo, hook):
    # The stand-in every test repository starts with must not hide this: with no gitleaks on PATH, as on a CI runner,
    # each hook that scans refuses to go on unscanned.
    remote = repo.remote()
    if hook == "pre-push":
        assert repo.commit(repo.linked, "ok@example.test").returncode == 0
    before = repo.commits(repo.linked)
    repo.no_scanner()
    if hook == "commit-msg":
        result = repo.commit(repo.linked, "ok@example.test")
        assert repo.commits(repo.linked) == before
        says = "commit-msg: BLOCKED, the secret scanner failed: gitleaks is not installed"
    elif hook == "pre-push":
        result = repo.push(repo.linked, "side")
        assert repo.git(remote, "branch", "--list") == ""
        says = "pre-push: BLOCKED, the secret scanner failed: gitleaks is not installed"
    else:
        put(repo.linked, "notes.txt", "nothing to report\n")
        repo.git(repo.linked, "add", "notes.txt")
        result = repo.scan(repo.linked)
        says = "pre-commit: install gitleaks first"
    assert result.returncode != 0, result.stdout + result.stderr
    assert says in result.stdout + result.stderr


def test_commit_msg_blocks_when_the_message_scanner_fails(repo):
    # commit-msg blocks on a scanner FAILURE at commit, not only a finding.
    bin_dir = repo.base / "failing commit scanner"
    bin_dir.mkdir()
    put(bin_dir, "gitleaks", '#!/bin/sh\n[ "$1" = stdin ] && exit 1\nexit 0\n').chmod(0o755)
    repo.env["PATH"] = f"{bin_dir}{os.pathsep}{repo.env['PATH']}"
    put(repo.linked, "f.txt", "x\n")
    repo.git(repo.linked, "add", "f.txt")
    result = subprocess.run(["git", "commit", "-q", "-m", "change"], cwd=repo.linked, env=repo.env, capture_output=True, text=True, check=False)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "the secret scanner failed" in result.stdout + result.stderr


def test_pre_push_blocks_a_leak_in_a_commit_message_below_the_tip(pushes):
    # The push scan reads every message in the range, not only the tip's: a leak one commit below the tip of a pushed
    # range still blocks. The commits are made on another machine (no commit-msg hook) and fetched, not through origin.
    other = pushes.elsewhere()
    put(other, "a.txt", CLEAN)
    pushes.repo.git(other, "add", "a.txt")
    pushes.repo.git(other, "commit", "-q", "-m", f"notes {LEAK}")
    put(other, "b.txt", CLEAN)
    pushes.repo.git(other, "add", "b.txt")
    pushes.repo.git(other, "commit", "-q", "-m", "clean tip")
    tip = pushes.repo.git(other, "rev-parse", "HEAD").strip()
    pushes.repo.git(pushes.tree, "fetch", "-q", str(other), "HEAD")
    before = pushes.refs()
    pushed = pushes.run(f"{tip}:refs/heads/belowtip")
    assert_blocked(pushed, "secret or personal data in a commit message")
    assert pushes.refs() == before


def test_ci_scans_this_branch_commit_messages_in_the_secrets_job():
    # Holds the whole step block, its shell line and the three run lines with nothing after the scanner call, so a
    # dropped `shell: bash`, a dropped `set -euo pipefail`, or a `|| true` that throws the scanner's result away is
    # caught, not only a full delete.
    ci = (REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    block = (
        "      - name: Scan this branch's commit messages for secrets\n"
        "        shell: bash\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        "          git rev-parse --verify refs/remotes/origin/main >/dev/null\n"
        "          git log --format=%B refs/remotes/origin/main..HEAD | ./gitleaks stdin --redact --no-banner --config .gitleaks.toml\n"
    )
    assert block in ci, ci


def test_commit_msg_blocks_when_the_message_scanner_prints_an_error_but_exits_zero(repo):
    # The scanner can report an error and still exit 0; commit-msg blocks on any output, not only a non-zero exit.
    bin_dir = repo.base / "noisy commit scanner"
    bin_dir.mkdir()
    put(bin_dir, "gitleaks", '#!/bin/sh\n[ "$1" = stdin ] && { echo "ERR bad object" >&2; exit 0; }\nexit 0\n').chmod(0o755)
    repo.env["PATH"] = f"{bin_dir}{os.pathsep}{repo.env['PATH']}"
    put(repo.linked, "f.txt", "x\n")
    repo.git(repo.linked, "add", "f.txt")
    result = subprocess.run(["git", "commit", "-q", "-m", "change"], cwd=repo.linked, env=repo.env, capture_output=True, text=True, check=False)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "the secret scanner failed" in result.stdout + result.stderr


# --- both forms of a GitHub App installation token -----------------------------------------------------------------------


def made_up_tokens() -> tuple[str, str]:
    """An installation token in GitHub's short form and one in its longer form, each put together here from parts that open nothing, so
    no line of this file holds one."""
    start = "gh" + "s_"
    head, body = (base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=")
                  for part in ({"alg": "none", "typ": "JWT"}, {"made": "up", "for": "a test of the secret scan", "fill": "x1Y2" * 60}))
    return start + "aB3dE6gH9" * 4, f"{start}1234567_{head}.{body}." + "Zz09_-" * 14


# What the rule must pass: a long word with two dots, a JSON Web Token alone, the short form, which the stock rule finds, the start
# with one dot after it, and a sentence that names the start.
def not_the_longer_form() -> list[str]:
    short, longer = made_up_tokens()
    word = "aVeryLongWordOfNoMeaning" * 2
    return [f"{word}.{word}.{word}", longer.split("_", 2)[2], short, longer.rsplit(".", 1)[0], f"a token begins with {short[:4]} and ends."]


def test_the_secret_scan_has_a_rule_for_the_longer_form_of_a_github_app_token():
    """Failed before: no rule of the file named the form, and the installed scanner passed one by. The pattern is read from the file, so
    this holds it where no gitleaks is installed, as in the CI job that runs this suite."""
    [rule] = [r for r in tomllib.loads((REPO / ".gitleaks.toml").read_text(encoding="utf-8"))["rules"] if r["id"] == "github-app-token-stateless"]
    _short, longer = made_up_tokens()
    found = re.compile(rule["regex"])
    assert len(longer) > 400 and longer.count(".") == 2
    for text in (longer, f'token = "{longer}"', f"Authorization: Bearer {longer}\n"):
        assert found.search(text) and found.search(text)[0] == longer, text[:40]
    assert not [text[:40] for text in not_the_longer_form() if found.search(text)]
    assert "allowlist" not in rule and "allowlists" not in rule and rule["keywords"] == [longer[:4]]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_the_installed_scanner_finds_both_forms_of_a_github_app_token_and_no_long_word(tmp_path):
    def rules_that_find(text: str) -> list[str]:
        report = tmp_path / "found.json"
        subprocess.run(["gitleaks", "stdin", "--no-banner", "--redact", "--config", str(REPO / ".gitleaks.toml"), "--report-path", str(report), "--exit-code", "0"],
                       input=f"token = {text}\n", text=True, cwd=tmp_path, check=True, capture_output=True)
        return sorted({found["RuleID"] for found in json.loads(report.read_text(encoding="utf-8"))})

    short, longer = made_up_tokens()
    assert "github-app-token" in rules_that_find(short)
    # Failed before: the scanner passed the longer form by.
    assert "github-app-token-stateless" in rules_that_find(longer)
    assert not [text[:40] for text in not_the_longer_form() if "github-app-token-stateless" in rules_that_find(text)]
