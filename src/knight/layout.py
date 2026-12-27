"""Where a folder Knight builds from, or keeps its sandbox in, stands in the repository.

A profile, a tool lock, a trust row, an image tag and the hash a call is bound to all name such a folder by its short
name, `nmap` or `guard`, and none of them says where it stands. This module says it, and nothing else in Knight does:
the parts of Knight's own sandbox stand in sandbox/, and every image of a tool in containers/. An installed package
holds its folders in the same places under knight/_resources.

Nothing here searches. A name has one place, so a folder put anywhere else is never built from: `strays` names it, and
scripts/check_repo.py refuses it. The module imports the standard library alone, since the repository's checks read it
before Knight's dependencies are installed.
"""
from __future__ import annotations

import re
from pathlib import Path

CONTAINERS = "containers"
SANDBOX = "sandbox"
# Knight's own sandbox: the images that hold a call in, the wrapper inside a tool's container, the seccomp profiles and
# the virtual machines. Every other name is a tool's.
SANDBOX_NAMES = frozenset({"broker", "egress", "guard", "holder", "proxy", "seccomp", "vm", "wrapper"})
# One plain folder name. A name with a slash is refused wherever one is read, so no name reaches out of its place.
NAME = re.compile(r"[a-z0-9_-]+")


def place(name: str) -> str:
    """The folder `name` as a path from the repository's root, such as containers/nmap or sandbox/guard."""
    return f"{SANDBOX if name in SANDBOX_NAMES else CONTAINERS}/{name}"


def folder(name: str, root: Path) -> Path:
    """The folder `name` under `root`, whether or not it is there. The caller holds `name` to NAME first."""
    return root / place(name)


def short(path: str) -> str | None:
    """The short name of the folder at `path`, a path from the repository's root, or None when no name has that place."""
    name = path.rpartition("/")[2]
    return name if NAME.fullmatch(name) and place(name) == path else None


def linked(name: str, root: Path) -> str | None:
    """The part of the folder's path that is a symbolic link, the folder itself or the one that holds it, or None."""
    path = folder(name, root)
    for part in (path.parent, path):
        if part.is_symlink():
            return part.relative_to(root).as_posix()
    return None


def holding(root: Path, pattern: str = "Dockerfile") -> list[str]:
    """The short name of every folder in its place that holds a file whose name matches `pattern`, sorted."""
    found = {path.parent.relative_to(root).as_posix() for top in (CONTAINERS, SANDBOX) for path in root.glob(f"{top}/*/{pattern}")}
    return sorted(name for name in map(short, found) if name is not None)


def strays(root: Path, pattern: str = "Dockerfile") -> list[str]:
    """Every file whose name matches `pattern` in a folder that is no name's place, as a path from `root`, sorted: one
    folder deep at the top, or in containers/ or sandbox/ beside the folders that belong there."""
    found = [path for glob in (pattern, f"*/{pattern}", f"{CONTAINERS}/*/{pattern}", f"{SANDBOX}/*/{pattern}") for path in root.glob(glob)]
    return sorted({path.relative_to(root).as_posix() for path in found if short(path.parent.relative_to(root).as_posix()) is None})
