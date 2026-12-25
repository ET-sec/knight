"""Test trees that git tracks, for the repository checks, which read only the files git tracks (scripts/tracked.py).

A helper that writes a file into such a tree stages it with `stage`, so the
checks see it. Nothing is committed, so no git identity is needed.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

# A hang guard and no measure of git: one `git add` of a whole copy outran 60 seconds on a busy disk, with nothing wrong.
GIT_SECONDS = 600
# Set by a git hook or by the shell, any of these would point git at another repository or index.
CLEARED = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")


def _git(root: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if k not in CLEARED}
    subprocess.run(["git", "-C", str(root), *args], env=env, capture_output=True, text=True,
                   timeout=GIT_SECONDS, check=True)


def init(root: Path) -> Path:
    """Make `root` the top of a new, empty git repository."""
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-q")
    return root


def stage(root: Path, *paths: str | Path) -> None:
    """`git add` each path, relative to `root` or inside it. A developer's global excludes never decide a test."""
    names = []
    for p in paths:
        p = Path(p)
        names.append(str(p.resolve().relative_to(root.resolve())) if p.is_absolute() else str(p))
    _git(root, "-c", "core.excludesFile=/dev/null", "add", "--", *names)
