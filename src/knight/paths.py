"""The Knight home, owner-only folders and files under it, and the one rule for an id that names one.

`named_home` is the one place that reads KNIGHT_HOME, and only `home` and the
`knight anchor` commands call it: every module takes the home from `home`,
directly or through `passkey.home` and `approval.default_ledger`, and
`scripts/check_repo.py` `check_home_reads` refuses a read in any other module
under src/knight. `home_env` names the variable for a process Knight starts
(knightd.py `clean_env`), so that name too is written only here. With the
root-owned anchor installed (anchor.py), the home is the state folder it
pins: `home` refuses another. Two callers ask it not to (`strict=False`):
the kill switch, and daemons.py `config_path`, which the halt's sweep shares
with every caller that reads the docker settings.

Engagement and run ids become folder and file names, so every module that
reads or writes by id checks it with `safe_id`: letters, digits, dot, dash
or underscore, 1 to 128 characters, and never `.` or `..`. Each caller
raises its own error with its own wording when the check fails.

`write_private` and `replace_private` flush each file and its folder to the
drive, since a decision rests on what they hold. `replace_volatile` swaps a
small file in whole with no flush at all: it is for state a crash may lose
and nobody decides from, such as the command a call has in flight
(observe.py), which only knight status reads.
"""

from __future__ import annotations

import fcntl
import os
import re
import sys
import tempfile
from pathlib import Path

from knight import anchor

SAFE_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# macOS's fcntl command that asks the drive to write out its cache; Python's fcntl module names it only on macOS.
F_FULLFSYNC = 51


class HomeError(anchor.AnchorError):
    """KNIGHT_HOME names no folder Knight can use: a value that is not an absolute path. An AnchorError, so every
    command that refuses an unsafe home already refuses this one in its own words."""


# How much of a KNIGHT_HOME value a refusal echoes, so a very long value cannot flood the terminal.
SHOWN = 80


def default_home() -> Path:
    """`.knight` in the user's home folder: the Knight home when KNIGHT_HOME is unset."""
    return Path.home() / ".knight"


def home_problem() -> str | None:
    """Why KNIGHT_HOME names no folder Knight can use, or None: a value that is not an absolute path, an empty one
    included. Such a home would depend on the folder a command runs in, and the gate runs OPA from a temporary
    folder, where a relative path names nothing. It is never resolved against the working folder."""
    named = os.environ.get("KNIGHT_HOME")
    if named is None or os.path.isabs(named):
        return None
    shown = named if len(named) <= SHOWN else named[:SHOWN] + "..."
    return (f"KNIGHT_HOME is {shown!r}, which is not an absolute path; Knight never reads its home against the folder a "
            "command runs in, so set KNIGHT_HOME to an absolute path, or unset it for ~/.knight")


def named_home() -> Path:
    """The folder the environment names as the Knight home, KNIGHT_HOME or `.knight` in the user's home folder, read without the anchor.

    Only `home`, which holds it to the anchor, and `knight anchor check` and `init`, which show it beside what the
    anchor pins, read it; every folder Knight keeps state in comes from `home`. A KNIGHT_HOME that is not an absolute
    path, an empty one included, raises HomeError (`home_problem`).
    """
    problem = home_problem()
    if problem is not None:
        raise HomeError(problem)
    named = os.environ.get("KNIGHT_HOME")
    return default_home() if named is None else Path(named)


def home_fallback() -> Path | None:
    """The folder a non-strict read uses because KNIGHT_HOME is not an absolute path and no anchor that can be trusted
    pins one: `default_home`. None when the variable is usable, or when a trusted anchor pins the state folder.
    The kill switch reports a halt made there as incomplete (cli.py `_halt`)."""
    if home_problem() is None:
        return None
    try:
        found = anchor.load()
    except anchor.AnchorError:
        return default_home()
    return default_home() if found is None else None


def home_env(home: Path) -> dict[str, str]:
    """The environment entry that names `home`, as an absolute path, as the Knight home of a process Knight starts."""
    return {"KNIGHT_HOME": str(Path(home).absolute())}


def home(strict: bool = True) -> Path:
    """The Knight home: the folder KNIGHT_HOME names, or `.knight` in the user's home folder when it names none, held to the state folder the root-owned anchor pins when one is installed.

    Strict, the default, it raises AnchorError when the environment names another folder, naming both, and when the
    anchor is unsafe or not understood, so nothing reads or writes state in a folder an agent chose. With
    `strict=False` it gets the pinned folder when the environment names another, and the named folder when the
    anchor cannot be trusted, so a halt never waits on the anchor and never raises because of it. audit.py `halt` and
    its sweep ask that way, and so does daemons.py `config_path` for every caller, since the sweep shares it: each
    command that reads the docker settings (knight run, knight lab, image builds, the doctor rows) reads them from
    the pinned folder and never raises here. A KNIGHT_HOME that is not an absolute path raises HomeError when
    strict; not strict, it gives the pinned folder of a trusted anchor, or `default_home` with none (`home_fallback`).
    """
    # Strict, a KNIGHT_HOME that is not absolute raises HomeError here. Not strict, it names no folder: the halt then
    # takes the pinned folder from a trusted anchor, or default_home (home_fallback), and never raises.
    named = named_home() if strict or home_problem() is None else None
    try:
        found = anchor.load()
    except anchor.AnchorError:
        if strict:
            raise
        return default_home() if named is None else named
    if found is None:
        return default_home() if named is None else named
    if named is not None and anchor.same_path(named, found.state):
        return named
    if strict:
        raise anchor.AnchorError(f"the Knight home {named} is not the state folder the anchor pins: {found.path} pins {found.state}; "
                                 f"set KNIGHT_HOME to {found.state}")
    return found.state


def safe_id(value: str) -> bool:
    """True when `value` can name a file or folder. A caller that may hold a non-string checks the type first."""
    return SAFE_ID.fullmatch(value) is not None and value not in (".", "..")


def private_dir(path: Path) -> Path:
    """Create each missing level owner-only; mkdir's mode covers only the last one otherwise."""
    for level in reversed([path, *path.parents]):
        if not level.exists():
            # Another writer may create it between the check and the mkdir.
            level.mkdir(mode=0o700, exist_ok=True)
    return path


def flush(fd: int) -> None:
    """Flush `fd` to the drive itself, not only to the drive's cache, or raise OSError.

    On macOS `fsync` hands the data to the drive, which may keep it in a volatile cache; F_FULLFSYNC asks the drive
    to write its cache out. A volume that refuses F_FULLFSYNC (some network and external volumes) gets `fsync`, the
    most it offers. Elsewhere `fsync` is the full flush.
    """
    if sys.platform == "darwin":
        try:
            fcntl.fcntl(fd, F_FULLFSYNC)
            return
        except OSError:
            pass
    os.fsync(fd)


def fsync_dir(path: Path) -> None:
    """Flush folder `path`, so a file created, renamed or removed in it keeps its name after a power loss."""
    fd = os.open(path, os.O_RDONLY)
    try:
        flush(fd)
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def write_private(path: Path, data: bytes) -> None:
    """Write a new owner-only file and flush it and its folder. An existing file is never overwritten: that raises FileExistsError."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _write_all(fd, data)
        flush(fd)
    finally:
        os.close(fd)
    fsync_dir(path.parent)


def replace_private(path: Path, data: bytes) -> None:
    """Replace `path` with `data`, owner-only, through a temp file beside it that is flushed before it takes the name; then flush the folder.

    The temp file is new, with a name nobody can predict (tempfile.mkstemp opens it with O_CREAT and O_EXCL, mode 0600),
    so a link planted beside `path` is never followed. A temp file a failed write leaves is removed.
    """
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(name)
    try:
        try:
            _write_all(fd, data)
            flush(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    fsync_dir(path.parent)


def replace_volatile(path: Path, data: bytes) -> None:
    """Replace `path` with `data`, owner-only, through a temp file beside it, and flush neither the file nor its folder.

    For small files a crash may lose and nobody decides from, such as the in-flight record observe.py keeps. The temp
    file is made as `replace_private` makes its own (tempfile.mkstemp: a new name nobody can predict, O_CREAT and
    O_EXCL, mode 0600), so a link planted beside `path` is never followed, and it is removed when any step fails. The
    folder must exist; the caller makes it with `private_dir`. Never use it for evidence, chain entries, queue rows,
    pause flags or any file a decision rests on: those take `write_private` or `replace_private`.
    """
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(name)
    try:
        try:
            _write_all(fd, data)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def shared(folder: Path) -> bool:
    """True when users other than the owner can write `folder`: its group or others hold the write bit."""
    return folder.stat().st_mode & 0o022 != 0
