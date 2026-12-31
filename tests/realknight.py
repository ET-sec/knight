"""A tripwire for a test that must never reach this machine's real Knight state (pipeline rule 32).

tests/conftest.py gives every test a private KNIGHT_HOME and points the anchor at a file that does not exist. A test
that called `monkeypatch.undo()` dropped those patches with its own, and ran its asserts against the root-owned anchor,
/etc/knight/anchor.toml, and the operator's ~/.knight. A test that asks for `real_knight_untouched` arms a process
audit hook (sys.addaudithook) for its own run: an open, a listing, a write, a rename or a remove of a path under a
watched folder, a sqlite3 connect to a file there, or an AF_UNIX connect or bind to a socket there raises
RealKnightTouched before it happens, so the file is never read, and the test fails when it ends even if the code under
test caught the error. The test also fails when it ends with the seams gone, KNIGHT_HOME unset or under a watched
folder, the VM script's folder (paths.vm_state) under one (but for a folder `but` names, as a live test of knight-re may have), or the anchor back at its real path, which catches a lost
isolation however the real state was reached.

The watched folders are /etc/knight as named and as macOS resolves it, .knight in the home HOME named when this module
was imported and in the home the password database names, so a throwaway HOME still guards both, and the KNIGHT_HOME
set at import, as named and resolved. A KNIGHT_HOME pinned in the real anchor is not watched: the anchor is not read.

A path is matched by the name it is given, made absolute against the working folder, with a leading "//" taken as "/"
and, on macOS, case folded. The hook does not see a name relative to a dir_fd, follow a link elsewhere that points into
a watched folder, see stat, exists or access (they raise no audit event), or see a child process. Audit hooks cannot be
removed, so the hook is added once per process and does nothing while no test is armed.

A live test of knight-re may be given one folder there (`but`). For that test the hook also asks where a path really
stands and leads, and lets it through by one rule alone (`_in_the_folder`). Two things no path can show stay unseen: a second
name (a hard link) a file of a watched folder had before the test, and a link put in after the hook has asked and before
the system opens.
"""

from __future__ import annotations

import os
import pwd
import sys
import threading
import urllib.parse
from collections.abc import Iterator, Mapping
from contextlib import contextmanager

import pytest

from knight import anchor, paths

# The audit events whose arguments name a path that is read, listed, written, moved, removed, opened as a database or
# reached as a socket.
EVENTS = frozenset({
    "open", "os.listdir", "os.scandir", "os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.chmod", "os.chown",
    "os.link", "os.symlink", "os.truncate", "os.utime", "os.chflags", "os.lchflags", "os.getxattr", "os.listxattr",
    "os.removexattr", "os.setxattr", "shutil.copyfile", "shutil.copymode", "shutil.copystat", "shutil.copytree",
    "shutil.move", "shutil.rmtree", "sqlite3.connect", "socket.connect", "socket.bind",
})


def real_roots(environ: Mapping[str, str] = os.environ) -> tuple[str, ...]:
    """The folders a unit test never touches: the anchor's folder, as named and as macOS resolves it, .knight in each
    real home, and a KNIGHT_HOME `environ` sets, as named and resolved."""
    pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    roots = {"/etc/knight", "/private/etc/knight"}
    roots.update(os.path.join(home, ".knight") for home in {environ.get("HOME") or pw_dir, pw_dir})
    if environ.get("KNIGHT_HOME"):
        roots.update({os.path.abspath(environ["KNIGHT_HOME"]), os.path.realpath(environ["KNIGHT_HOME"])})
    return tuple(sorted(roots))


REAL_ROOTS = real_roots()


class RealKnightTouched(Exception):
    """Raised by the hook in place of the operation. Not an OSError, so code that passes over a missing file still
    stops here."""


_lock = threading.Lock()
_armed: list[tuple[tuple[str, ...], list[str], tuple[str, ...]]] = []
_installed = False


def _given(arg: object, uri: bool = False) -> str | None:
    if isinstance(arg, (str, bytes, os.PathLike)):
        try:
            name = os.fsdecode(arg)
            if uri and name.startswith("file:"):
                name = urllib.parse.unquote(urllib.parse.urlsplit(name).path)
            return name
        except (TypeError, ValueError):
            return None
    return None


def _norm(name: str) -> str:
    name = os.path.abspath(name)
    if name.startswith("//"):
        name = "/" + name.lstrip("/")
    return name.casefold() if sys.platform == "darwin" else name


def under(name: str, roots: tuple[str, ...]) -> bool:
    name = _norm(name)
    return any(name == root or name.startswith(root.rstrip(os.sep) + os.sep) for root in map(_norm, roots))


def _in_the_folder(event: str, given: str, but: tuple[str, ...]) -> bool:
    """The one rule by which a path is let through: it has no ".." part, and with every link followed, both the place where its
    name stands and the place it leads to lie in a real folder of `but`, asked now, as the system is about to act on it. Every
    other path is refused. The folder itself is only opened and listed, so moving a file to it by the folder's own name is
    refused too, and so is removing a link in it that leads out of it. A folder that is itself a link is no real folder."""
    if ".." in given.split(os.sep):
        return False
    folders = tuple(os.path.join(os.path.realpath(os.path.dirname(folder)), os.path.basename(folder)) for folder in but)
    places = _stands(given), os.path.realpath(given)
    itself = any(_norm(place) in map(_norm, folders) for place in places)
    return all(under(place, folders) for place in places) and (not itself or event in ("open", "os.listdir", "os.scandir"))


def _stands(given: str) -> str:
    """Where the name `given` itself stands, with every link on the way to it followed and not the last."""
    return os.path.join(os.path.realpath(os.path.dirname(given)), os.path.basename(given))


def _refused(event: str, given: str, roots: tuple[str, ...], but: tuple[str, ...]) -> bool:
    """Whether a test that was given the folder of `but` is refused `given`: it is watched by its words, by where it stands or by
    where it leads, and `_in_the_folder` does not let it through. What cannot be asked is refused: a path the system cannot
    resolve, and dots after no root, which may count from a folder's handle the hook is not told of."""
    try:
        every = (*roots, *map(os.path.realpath, roots))
        watched = any(under(place, every) for place in (given, _stands(given), os.path.realpath(given)))
        return (watched or (".." in given.split(os.sep) and not os.path.isabs(given))) and not _in_the_folder(event, given, but)
    except (OSError, ValueError):
        return True


def _hook(event: str, args: tuple[object, ...]) -> None:
    if event not in EVENTS:
        return
    top = _armed[-1:]
    if not top:
        return
    roots, hits, but = top[0]
    for arg in args:
        given = _given(arg, uri=event == "sqlite3.connect")
        if given is not None and (_refused(event, given, roots, but) if but else under(given, roots)):
            name = os.path.abspath(given)
            hits.append(f"{event} {name}")
            raise RealKnightTouched(f"a unit test reached {name} ({event}); tests/conftest.py's private home and anchor seams must stand for it")


def lost_seams(roots: tuple[str, ...], but: tuple[str, ...] = ()) -> list[str]:
    """What is left of tests/conftest.py's private home, VM folder and anchor seams that would let a test reach `roots`, but for the
    VM folder when `but` names it."""
    lost = []
    home = os.environ.get("KNIGHT_HOME")
    if not home:
        lost.append("KNIGHT_HOME is unset")
    elif under(home, roots):
        lost.append(f"KNIGHT_HOME names {home}, under a watched folder")
    if under(str(paths.vm_state()), roots) and not under(str(paths.vm_state()), but):
        lost.append(f"paths.vm_state() names {paths.vm_state()}, under a watched folder")
    if anchor.anchor_path() == anchor.REAL_PATH:
        lost.append(f"anchor.anchor_path() is the real anchor, {anchor.REAL_PATH}")
    return lost


@contextmanager
def watching(roots: tuple[str, ...], but: tuple[str, ...] = ()) -> Iterator[list[str]]:
    """Refuse every operation on a path under `roots` while the block runs, and list each one refused. A path that
    lies in a folder of `but` is left alone (`_in_the_folder`): tests/conftest.py names one there, for a live test of knight-re
    alone (`vm_folder_of`)."""
    global _installed
    hits: list[str] = []
    entry = (roots, hits, but)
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
def untouched(roots: tuple[str, ...], but: tuple[str, ...] = ()) -> Iterator[None]:
    """`watching`, failing with AssertionError when the block ends after any refused operation, even one the code
    under test caught."""
    with watching(roots, but) as hits:
        yield
    assert hits == [], f"the test reached this machine's real Knight state: {hits}"


def check_seams(roots: tuple[str, ...], but: tuple[str, ...] = ()) -> None:
    """Fail with AssertionError when the private home or the anchor seam is lost."""
    lost = lost_seams(roots, but)
    assert lost == [], f"the test lost its isolation: {'; '.join(lost)}"


@contextmanager
def armed(roots: tuple[str, ...]) -> Iterator[None]:
    """`untouched`, and `check_seams` when the block ends."""
    with untouched(roots):
        yield
    check_seams(roots)


@pytest.fixture
def real_knight_untouched() -> Iterator[None]:
    """The test fails when it touches /etc/knight or a real home's .knight, or ends with the seams lost. Autouse
    fixtures are always set up before it; a module that wants it around its other fixtures lists it first in its
    usefixtures mark, and a test lists it as its first argument. Its check runs before monkeypatch undoes the seams."""
    with armed(REAL_ROOTS):
        yield
