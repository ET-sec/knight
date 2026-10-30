"""The environment of a Python a test spawns: Knight importable from this tree, and the child reads no anchor.

PYTHONPATH names src and tests/noanchor, whose sitecustomize.py the child imports at startup; see that module.
"""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOANCHOR = ROOT / "tests" / "noanchor"


def child_env(home: str | os.PathLike[str], **extra: str) -> dict[str, str]:
    """Environment for a child that uses `home` as its Knight home: PATH, PYTHONPATH with the no-anchor shim, and `extra`."""
    return {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), str(NOANCHOR)]), "KNIGHT_HOME": str(home), **extra}
