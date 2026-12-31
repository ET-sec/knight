"""The folders Docker builds from, as an installed Knight holds them: one archive in the package.

A clone reads each build folder where it lies. An installed Knight cannot: pip compiles every Python file it installs,
and a folder that gained a `__pycache__` no longer hashes as it did, so images.py refuses it, and rightly. So the build
(scripts/release_files.py) puts the folders into `knight/_resources/folders.zip`, which pip leaves alone. The few files
of those folders Knight itself decides from, each tool.lock, PyRIT's technique words and the lab's compose files, lie
in the package as plain files too, and are read there. A folder has the same place in the archive as in the repository,
such as containers/nmap (layout.place).

`tree` gives a build folder: a path in a clone and under every root a test names, and a `Packed` for this very
package's own bundle. A `Packed` is read from the archive's own bytes, so a folder's hash and the pins an install checks
never pass through a file on disk. No unpacked copy is kept: `copy` lays a folder where the caller is about to build
it, and images.py holds that copy to the hash before Docker reads it, as it holds a clone's. The lab is the exception:
docker compose builds its services from a copy that is held to no hash (lab.py `_files`), as it does in a clone.

An upgrade under a running Knight puts a new archive under the old code. The archive is therefore held to what it was
when this module was loaded, and one that moved is refused with the words to restart.

The standard library alone: scripts/check_repo.py loads supply.py, which reads folders through here.
"""
from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ARCHIVE = "folders.zip"
_OWN = Path(__file__).resolve().parent / "_resources" / ARCHIVE
MOVED = ("the installed Knight was replaced while this one runs, so its build folders are not the ones this code knows; "
         "restart it, knightd too")


class PackedError(OSError):
    """The archive cannot be read, or a folder of it cannot be laid on this machine. An OSError, so that what already
    answers for a folder that cannot be read or copied answers for this too."""


class Moved(PackedError):
    """The archive is not the one this code was loaded beside: the operator replaced Knight while it ran."""


def _key(found: os.stat_result) -> tuple[int, int, int, int]:
    return found.st_dev, found.st_ino, found.st_size, found.st_mtime_ns


def _born() -> tuple[int, int, int, int] | None:
    try:
        return _key(os.stat(_OWN))
    except OSError:
        return None


_BORN = _born()


@dataclass(frozen=True)
class Packed:
    """A folder or a file of the archive, by its name there. It answers as a Path does to the few questions Knight asks
    of a build folder, and nothing in it is a link."""

    rel: str

    def __truediv__(self, name: str) -> Packed:
        return Packed(f"{self.rel}/{name}")

    @property
    def name(self) -> str:
        return PurePosixPath(self.rel).name

    @property
    def parent(self) -> Packed:
        return Packed(PurePosixPath(self.rel).parent.as_posix())

    def files(self) -> dict[tuple[str, ...], bytes]:
        """Every file under this folder, by the parts of its path below it."""
        front = f"{self.rel}/"
        return {PurePosixPath(name.removeprefix(front)).parts: data for name, data in _read(front).items()}

    def is_symlink(self) -> bool:
        return False

    def is_file(self) -> bool:
        return self.rel in _read(self.rel)

    def is_dir(self) -> bool:
        return bool(_read(f"{self.rel}/"))

    def exists(self) -> bool:
        return self.is_file() or self.is_dir()

    def read_bytes(self) -> bytes:
        found = _read(self.rel).get(self.rel)
        if found is None:
            raise PackedError(f"the installed package's {ARCHIVE} holds no file {self.rel}")
        return found

    def read_text(self, encoding: str) -> str:
        # As Path.read_text gives it: every line end read as a line feed.
        return self.read_bytes().decode(encoding).replace("\r\n", "\n").replace("\r", "\n")


# A build folder: where it lies in a clone, or its name in the archive.
Tree = Path | Packed


def _read(front: str) -> dict[str, bytes]:
    """The archive's files whose names start with `front`, each checked against the archive's own checksum. The archive
    is looked at before and after, on the one open file, and is the one this module was loaded beside."""
    try:
        with open(_OWN, "rb") as held:
            before = _key(os.fstat(held.fileno()))
            with zipfile.ZipFile(held) as zipped:
                found = {info.filename: zipped.read(info) for info in zipped.infolist() if info.filename.startswith(front)}
            after = _key(os.fstat(held.fileno()))
    except (OSError, zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError) as exc:
        raise PackedError(f"the installed package's {ARCHIVE} cannot be read: {exc}; install Knight again") from exc
    if not before == after == _BORN:
        raise Moved(MOVED)
    for name in found:
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or path.as_posix() != name:
            raise PackedError(f"the installed package's {ARCHIVE} holds {name!r}, which is no plain file name; install Knight again")
    return found


def tree(root: Path, name: str) -> Tree:
    """Folder or file `name` under `root`: in the archive when `root` is this package's own bundle, and a path otherwise.

    The gate says whether `root` is that bundle (gate.py `_installed_bundle`), so the two can never disagree. It is
    asked only where an archive lies, since the repository checker loads this module without the gate's dependencies."""
    root = Path(root)
    if (root / ARCHIVE).is_file():
        from knight import gate

        if gate._installed_bundle(root):
            return Packed(name)
    return root / name


def copy(source: Tree, target: Path) -> None:
    """Copy build folder `source` to `target`, a new folder. Raises OSError.

    From a path, links are copied as links, so the copy's hash refuses them as the folder's does. From the archive each
    file is readable to all and each folder open to all, whatever the umask: Docker's COPY keeps the mode, and a tool
    runs as another user than the one that builds."""
    if isinstance(source, Path):
        shutil.copytree(source, target, symlinks=True)
        return
    folders = {target}
    os.mkdir(target)
    for parts, data in source.files().items():
        place = target.joinpath(*parts)
        place.parent.mkdir(parents=True, exist_ok=True)
        folders.update(target.joinpath(*parts[:n]) for n in range(1, len(parts)))
        write(place, data)
    for folder in folders:
        folder.chmod(0o755)


def write(place: Path, data: bytes) -> None:
    """Write `data` to `place`, a new file readable to all whatever the umask."""
    with open(place, "xb") as out:
        os.fchmod(out.fileno(), 0o644)
        out.write(data)


@contextlib.contextmanager
def scratch(prefix: str, *, held: bool) -> Iterator[Path]:
    """A new folder only this user can open, gone with all in it when the block ends, however it ends.

    With `held`, for a folder laid from the archive, it is refused where another user could swap it
    (admission.folders_problem), and the current folder is never taken: Python falls back to it when no temporary
    folder can be written. Raises PackedError."""
    try:
        if held:
            _named(tempfile.gettempdir())
        made = tempfile.TemporaryDirectory(prefix=prefix)
    except PackedError:
        raise
    except OSError as exc:
        raise PackedError(f"no temporary folder can be made: {exc}; free some space, or set TMPDIR to a folder you can write") from exc
    with made as place:
        if held:
            from knight import admission

            why = admission.folders_problem(Path(place), "Knight's temporary folder")
            if why is not None:
                raise PackedError(f"the temporary folder is not safe to build from: {why}; set TMPDIR to a folder that only you can write")
        yield Path(place)


def _named(place: str) -> None:
    """Refuse `place` when it is the current folder and nothing names it as a temporary one."""
    named = [*(os.environ.get(key) for key in ("TMPDIR", "TEMP", "TMP")), "/tmp", "/var/tmp", "/usr/tmp"]
    if os.path.realpath(place) not in {os.path.realpath(each) for each in named if each}:
        raise PackedError("no temporary folder can be written; free some space, or set TMPDIR to a folder you can write")
