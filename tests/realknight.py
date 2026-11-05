"""A tripwire for a test that must never reach this machine's real Knight state (pipeline rule 32).

tests/conftest.py gives every test a private KNIGHT_HOME and points the anchor at a file that does not exist. A test
that called `monkeypatch.undo()` dropped those patches with its own, and ran its asserts against the root-owned anchor,
/etc/knight/anchor.toml, and the operator's ~/.knight. A test that asks for `real_knight_untouched` arms a process
audit hook (sys.addaudithook) for its own run: an open, a listing, a write, a rename or a remove of a path under
/etc/knight or under the real home's .knight raises RealKnightTouched before it happens, so the file is never read,
and the test fails when it ends even if the code under test caught the error. The real home is the one HOME named when
this module was imported and the one the password database names, so a throwaway HOME still guards both.

A path is matched by the name it is given, made absolute; a link elsewhere that points into a watched folder is not
followed. Audit hooks cannot be removed, so the hook is added once per process and does nothing while no test is armed.
"""

from __future__ import annotations

import os
import pwd
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager

import pytest

# The audit events whose arguments name a path that is read, listed, written, moved or removed.
EVENTS = frozenset({
    "open", "os.listdir", "os.scandir", "os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.chmod", "os.chown",
    "os.link", "os.symlink", "os.truncate", "os.utime", "os.chflags", "os.lchflags", "os.getxattr", "os.listxattr",
    "os.removexattr", "os.setxattr", "shutil.copyfile", "shutil.copymode", "shutil.copystat", "shutil.copytree",
    "shutil.move", "shutil.rmtree",
})


def real_roots() -> tuple[str, ...]:
    """The folders a unit test never touches: the anchor's folder, as named and as macOS resolves it, and .knight in
    each real home."""
    homes = {os.path.expanduser("~"), pwd.getpwuid(os.getuid()).pw_dir}
    return tuple(sorted({"/etc/knight", "/private/etc/knight", *(os.path.join(h, ".knight") for h in homes)}))


REAL_ROOTS = real_roots()


class RealKnightTouched(Exception):
    """Raised by the hook in place of the operation. Not an OSError, so code that passes over a missing file still
    stops here."""


_lock = threading.Lock()
_armed: list[tuple[tuple[str, ...], list[str]]] = []
_installed = False


def _name(arg: object) -> str | None:
    if isinstance(arg, (str, bytes, os.PathLike)):
        try:
            return os.path.abspath(os.fsdecode(arg))
        except (TypeError, ValueError):
            return None
    return None


def under(name: str, roots: tuple[str, ...]) -> bool:
    return any(name == root or name.startswith(root.rstrip(os.sep) + os.sep) for root in roots)


def _hook(event: str, args: tuple[object, ...]) -> None:
    if not _armed or event not in EVENTS:
        return
    roots, hits = _armed[-1]
    for arg in args:
        name = _name(arg)
        if name is not None and under(name, roots):
            hits.append(f"{event} {name}")
            raise RealKnightTouched(f"a unit test reached {name} ({event}); tests/conftest.py's private home and anchor seams must stand for it")


@contextmanager
def watching(roots: tuple[str, ...]) -> Iterator[list[str]]:
    """Refuse every operation on a path under `roots` while the block runs, and list each one refused."""
    global _installed
    hits: list[str] = []
    entry = (roots, hits)
    with _lock:
        if not _installed:
            sys.addaudithook(_hook)
            _installed = True
        _armed.append(entry)
    try:
        yield hits
    finally:
        with _lock:
            _armed[:] = [armed for armed in _armed if armed is not entry]


@contextmanager
def armed(roots: tuple[str, ...]) -> Iterator[None]:
    """`watching`, failing with AssertionError when the block ends after any refused operation, even one the code
    under test caught."""
    with watching(roots) as hits:
        yield
    assert hits == [], f"the test reached this machine's real Knight state: {hits}"


@pytest.fixture
def real_knight_untouched() -> Iterator[None]:
    """The test fails when it touches /etc/knight or the real home's .knight. Ask for it first, so it is armed before
    the test's other fixtures are set up."""
    with armed(REAL_ROOTS):
        yield
