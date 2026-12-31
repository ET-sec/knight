"""The files git tracks, the only files a repository check may read.

A working tree holds more than the repository: `pip install .` copies the lab,
the profiles and the configs into build/lib/knight/_resources, editors and
the Mac Finder leave files beside the real ones, and a draft nobody has added
yet sits next to the docs. A check that walks the disk reads all of them, so
scripts/check_repo.py, scripts/facts.py and scripts/pins.py list files here.

git runs on every call, with no cache, so a file staged between two checks is
seen by the second. When git cannot list the files, the checks fail closed
with TrackedError and never fall back to walking the disk. files() counts a
tracked symbolic link only when it points at another tracked file, so no check
reads a file outside the repository through one. entries() lists every name in
git's index with its mode, links to folders or outside the repository and
submodules included, for checks about the names; no check reads content
through it.
"""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path, PurePosixPath

# A hang guard and no measure of git: a busy disk outran 60 seconds in a test's tree, with nothing wrong.
# The gate asks here too, two git calls each time (gate._tracked): a git that hangs holds a call up to six minutes, and then it is refused.
GIT_SECONDS = 180
# A git hook or the shell may set these; any of them would point git at another repository or index.
CLEARED = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")


class TrackedError(Exception):
    """git cannot list the files it tracks, so a repo check has nothing it may read."""


def _git(root: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if k not in CLEARED}
    try:
        run = subprocess.run(["git", "-C", str(root), *args], env=env, capture_output=True, text=True,
                             timeout=GIT_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise TrackedError(f"git ls-files failed in {root}: {exc}; the repo checks read only files git tracks") from exc
    if run.returncode != 0:
        line = next((x for x in run.stderr.splitlines() if x.strip()), f"git {args[0]} exited {run.returncode}")
        raise TrackedError(f"git ls-files failed in {root}: {line.strip()}; the repo checks read only files git tracks")
    return run.stdout


def files(root: Path) -> tuple[str, ...]:
    """Every path git tracks under `root` that exists as a file, relative to `root`, sorted.

    `root` must be the top of its repository (_top).
    """
    root = _top(Path(root))
    names = {n for n in _git(root, "ls-files", "--cached", "-z").split("\0") if n}
    return tuple(sorted(n for n in names if _regular(f"{root}/{n}") or ((root / n).is_file() and _inside(root, n, names))))


def entries(root: Path) -> tuple[tuple[str, str], ...]:
    """Every path git tracks under `root` with the mode git records for it, such as 100644 or 120000 for a symbolic
    link, sorted by path, whether or not the working tree holds it as a file.

    A check about the names themselves reads these, since files() leaves out a name the working tree lacks and a link
    to a folder or to a file outside the repository, any of which a clone of the repository has. `root` must be the
    top of its repository, as for files().
    """
    root = _top(Path(root))
    found: dict[str, str] = {}
    for record in _git(root, "ls-files", "--cached", "--stage", "-z").split("\0"):
        meta, tab, name = record.partition("\t")
        if tab:
            found[name] = meta.split(" ", 1)[0]
    return tuple(sorted(found.items()))


def _top(root: Path) -> Path:
    """`root`, once git says it is the top of its repository, compared as resolved paths because a macOS temporary
    folder sits under /private; a folder inside a repository would otherwise list only part of it."""
    top = _git(root, "rev-parse", "--show-toplevel").strip()
    if Path(top).resolve() != root.resolve():
        raise TrackedError(f"git ls-files failed in {root}: the repository's top is {top}; "
                           "the repo checks read only files git tracks")
    return root


def _regular(path: str) -> bool:
    """Whether `path` itself is a regular file, asked of the disk once. Every other answer, a link, a name that is gone
    or one that cannot be read, is left to is_file and _inside: a run lists the files over a hundred times."""
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _inside(root: Path, name: str, names: set[str]) -> bool:
    """Whether `name` is a real file, or a symbolic link whose target is itself a tracked file in the repository.

    A tracked link to a file outside the repository, or to one git does not track, would make the checks read
    content that is not in the repository.
    """
    path = root / name
    if not path.is_symlink():
        return True
    target = path.resolve()
    try:
        return target.relative_to(root.resolve()).as_posix() in names
    except ValueError:
        return False


def match(names: tuple[str, ...] | list[str], pattern: str) -> list[str]:
    """The names that `pattern` matches as a whole path: each `*` stays inside one folder name.

    Python 3.11 and 3.12 have no PurePosixPath.full_match, so this is a right-anchored match with an equal count
    of parts.
    """
    want = len(PurePosixPath(pattern).parts)
    return [n for n in names if len(PurePosixPath(n).parts) == want and PurePosixPath(n).match(pattern)]


def matching(root: Path, pattern: str) -> list[str]:
    """The tracked files under `root` that `pattern`, relative to `root`, matches as a whole path."""
    return match(files(root), pattern)


def has_dir(root: Path, rel: str) -> bool:
    """Whether a tracked file sits under the folder `rel`, relative to `root`. The root itself is "" or "."."""
    folder = PurePosixPath(rel).as_posix().strip("/")
    names = files(root)
    if folder in ("", "."):
        return bool(names)
    return any(n.startswith(folder + "/") for n in names)
