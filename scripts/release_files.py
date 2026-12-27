"""Which of the repository's files an installed Knight carries, and the list a source package carries of them.

An installed Knight reads its gate, catalog and profiles, and builds its images, from files of the repository outside
src/. setup.py asks this module for them. It names no build folder: one in containers/ or sandbox/ is taken from the day git
tracks a Dockerfile at its top, so a new tool's folder can not be forgotten. The names come from git
(scripts/tracked.py), so a file nobody added never ships.

What Knight decides from lies in the package as plain files. The folders Docker builds from go into one archive,
folders.zip, since pip compiles every Python file it installs and Knight refuses a build folder that gained a compiled
file (src/knight/packed.py reads the archive). The few files of those folders Knight itself decides from are plain too.

setuptools picks the rest by itself, from what lies on the disk: the modules under src/, tests/test*.py and setup.cfg,
and a wheel takes whatever an older build left in its build folder. So each of those is held to the same names: one
that git does not track stops the build and is named, since a package that is out cannot be called back. git's names say
nothing of an edit to a file it tracks: such a file ships as the disk has it, so a release is built from a clean clone.

A source package holds no git. It carries `RELEASE-FILES` in its place, one line per file with its SHA-256, for every
file in it but the ones setuptools writes itself (`setup.cfg`, `PKG-INFO` and the egg-info folder). A build from a source
package takes its names from that list and stops at the first file that differs, and at a file under src/ the list does
not name. The list says that the package is whole and nothing about who made it: whoever can edit a file in it can edit
the list. In a clone git alone is asked, whatever list lies there. git never tracks the list (scripts/check_repo.py
check_release_list), since a download of the tree without git would then build from an old one.

It loads with the standard library alone, so a test can call it with no setuptools.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import shutil
import zipfile
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from types import ModuleType

LIST = "RELEASE-FILES"
# What Knight decides from, and the checker it prints the path of.
DECIDES = ("policy", "catalog", "profiles", "sandbox/seccomp", "examples/scope", "config", "demo", "checker")
# In config/ and in no installed package: the knowledge base, which no released lane reads, and the registry of the
# documents' facts, which only the repository's own checks read.
LEFT_OUT = ("config/kb/", "config/facts.yaml")
# What Docker builds from beside the folders with a Dockerfile of their own: the tree images.WRAPPED folders take, and
# the lab, whose Dockerfiles are one folder further down.
BUILDS = ("sandbox/wrapper", "lab")
# The files of those folders Knight decides from: these, and the tool.lock at the top of any of them.
PLAIN = ("lab/answer-key.yaml", "lab/compose.ipv6.yaml", "lab/compose.yaml", "containers/pyrit/techniques.yaml")
LOCK = "tool.lock"
# A file at the top of a build folder, by the folder's place (src/knight/layout.py) and its own name.
HELD = re.compile(r"((?:containers|sandbox)/[^/]+)/([^/]+)")
ARCHIVE = "folders.zip"   # src/knight/packed.py ARCHIVE
DAY = (1980, 1, 1, 0, 0, 0)   # one fixed date, so a clone and a source package give the same bytes
# What a build runs, its two settings, this module and the one it reads git with, and the pages a package shows.
BUILD = ("LICENSE", "NOTICE", "README.md", "pyproject.toml", "setup.py", "scripts/release_files.py", "scripts/tracked.py")
SOURCE = "src"
PACKAGE = "src/knight"
RESOURCES = "_resources"   # where the folders lie in the package: gate.py _root_for
# What setuptools writes at the top of a source package. In a clone, where nothing wrote them, they are files like any.
SETTINGS = "setup.cfg"
WRITTEN = ("PKG-INFO", SETTINGS)
ROW = re.compile(r"([0-9a-f]{64})  (\S.*)")
PLAIN_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")


class ReleaseError(Exception):
    """The files an installed Knight needs cannot be named, or one of them is not the file it should be."""


def bundled(names: list[str]) -> list[str]:
    """Those of the repository's file `names` an installed Knight carries, sorted."""
    decided = (n for n in names if any(n.startswith(f"{folder}/") for folder in DECIDES) and not n.startswith(LEFT_OUT))
    return sorted({*archived(names), *decided})


def archived(names: list[str]) -> list[str]:
    """Those of `names` in a folder Docker builds from, sorted: what the archive holds."""
    folders = {*BUILDS, *(found[1] for n in names if (found := HELD.fullmatch(n)) and found[2] == "Dockerfile")}
    return sorted(n for n in names if any(n.startswith(f"{folder}/") for folder in folders))


def plain(names: list[str]) -> list[str]:
    """Those of `names` an installed Knight holds as plain files, sorted: all it decides from, build folders' included."""
    packed = set(archived(names))
    return [n for n in bundled(names) if n not in packed or n in PLAIN or ((found := HELD.fullmatch(n)) and found[2] == LOCK)]


def _known(root: Path) -> list[str]:
    """Every file name of `root` its record holds: git's in a clone, where `.git` stands, and otherwise those of
    `RELEASE-FILES`, each held to its hash. Raises ReleaseError with neither, and when git gives no answer: a list
    beside it is never the second choice."""
    if _clone(root):
        tracked = _tracked()
        try:
            entries = dict(tracked.entries(root))
        except tracked.TrackedError as exc:
            raise ReleaseError(f"git does not name the files of this clone: {exc}") from exc
        for name in archived(list(entries)):
            # An installed Knight lays every file of the archive readable and none executable (packed.copy).
            if entries[name] == "100755" and not _mode_given(root, name):
                raise ReleaseError(f"{name} is executable in git, and an installed Knight would lay it without that mode;"
                                   " give the mode in the Dockerfile beside it, with --chmod on each COPY that takes the file")
        return list(entries)
    listing = root / LIST
    if listing.exists() or listing.is_symlink():
        return _listed(root, listing)
    raise ReleaseError(f"Knight builds from a clone, or from its source package, which carries {LIST}; this folder has neither")


def _mode_given(root: Path, name: str) -> bool:
    """Whether the Dockerfile beside `name` sets the file's mode itself, so the image is the same whatever mode the file
    is laid with: one COPY or ADD takes it by name, and each that takes it, or that could, has a --chmod. A source that
    is no plain name of another file (a folder, a pattern, a variable, the JSON form) could."""
    place = PurePosixPath(name)
    folder = root / place.parent
    if not (folder / "Dockerfile").is_file():
        return False
    taken = False
    for line in (folder / "Dockerfile").read_text(encoding="utf-8").replace("\\\n", " ").splitlines():
        words = line.split()
        if not words or words[0].upper() not in ("COPY", "ADD"):
            continue
        flags = [word for word in words[1:] if word.startswith("--")]
        if any(flag.startswith("--from=") for flag in flags):
            continue
        sources = [word.removeprefix("./") for word in words[1:] if not word.startswith("--")][:-1]
        named = place.name in sources
        could = any("://" not in each and (not PLAIN_NAME.fullmatch(each) or (folder / each).is_dir()) for each in sources)
        if (named or could) and not any(flag.startswith("--chmod=") for flag in flags):
            return False
        taken = taken or named
    return taken


def _clone(root: Path) -> bool:
    return (root / ".git").exists()


def _unnamed(root: Path, name: str) -> ReleaseError:
    if _clone(root):
        return ReleaseError(f"{name} is not a file git tracks, and the package would carry it: add it to git, or move it away")
    return ReleaseError(f"{name} is not on {LIST}")


def _named(root: Path, place: Path, front: str, known: Iterable[str]) -> None:
    """Raise ReleaseError for the first file under `place` that `known` does not hold under `front`, a link counted as a
    file. Compiled files, setuptools' own egg-info and hidden files are left out: setuptools takes none of them."""
    held = set(known)
    for path in sorted(place.rglob("*")):
        parts = path.relative_to(place).parts
        if any(part == "__pycache__" or part.startswith(".") or part.endswith(".egg-info") for part in parts):
            continue
        name = "/".join((front, *parts))
        if (path.is_symlink() or path.is_file()) and name not in held:
            if not os.path.lexists(root / name):
                raise ReleaseError(f"{'/'.join(parts)} lies in the build folder {place} and not under {SOURCE}/: an older"
                                   " build left it there, and the package would carry it; delete the build folder")
            raise _unnamed(root, name)


def check_package(root: Path, built: Path) -> None:
    """Raise ReleaseError when `built`, the folder setuptools laid a wheel's packages in, holds a file `root`'s record does
    not name: a module or a whole package nobody added, or one an older build left there. A setup.cfg nobody added is
    refused too, since setuptools takes its settings from one and they can add files."""
    known = _known(root)
    if _clone(root) and SETTINGS not in known and (root / SETTINGS).exists():
        raise _unnamed(root, SETTINGS)
    laid = (f"{PACKAGE}/{RESOURCES}/{name}" for name in [*plain(known), ARCHIVE])
    _named(root, built, SOURCE, [*known, *laid])


def names(root: Path) -> list[str]:
    """The files of `root` an installed Knight carries beside its package, sorted."""
    return _whole(bundled(_known(root)))


def _whole(kept: list[str]) -> list[str]:
    """`kept`, once each folder Knight reads holds a file in it: a list cut short, or a folder renamed and not here,
    would otherwise give a package that lacks its rules."""
    for folder in (*DECIDES, *BUILDS):
        if not any(name.startswith(f"{folder}/") for name in kept):
            raise ReleaseError(f"no file under {folder}/ is named, and an installed Knight reads that folder")
    for name in PLAIN:
        if name not in kept:
            raise ReleaseError(f"{name} is not named, and an installed Knight reads it")
    return kept


def lay(root: Path, dest: Path) -> None:
    """Lay the files an installed Knight carries from `root` in `dest`, which is made new: the plain ones, and the
    archive of the folders Docker builds from, its files in order, uncompressed and under one date."""
    kept = names(root)
    if dest.exists():
        shutil.rmtree(dest)
    for name in plain(kept):
        _regular(root, name)
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, dest / name)
    with zipfile.ZipFile(dest / ARCHIVE, "x", zipfile.ZIP_STORED) as out:
        for name in archived(kept):
            info = zipfile.ZipInfo(name, DAY)
            info.create_system, info.external_attr = 3, 0o100644 << 16
            out.writestr(info, _regular(root, name).read_bytes())


def released(root: Path, handed: Iterable[str]) -> list[str]:
    """The files a source package of `root` holds by its list, sorted: the folders, everything under src/, what a build
    runs, and each file setuptools `handed` over. Raises ReleaseError for one the record does not name."""
    known = set(_known(root))
    _named(root, root / SOURCE, SOURCE, known)
    picked = {name for name in handed if not written(root, name)}
    for name in sorted({*picked, *BUILD} - known):
        raise _unnamed(root, name)
    return sorted({*_whole(bundled(sorted(known))), *(name for name in known if name.startswith(f"{SOURCE}/")), *BUILD, *picked})


def written(root: Path, name: str) -> bool:
    """Whether setuptools writes `name` itself, so no list holds it: its egg-info, and in a source package the files of
    WRITTEN and the list."""
    parts = PurePosixPath(name).parts
    return any(part.endswith(".egg-info") for part in parts[:-1]) or name == LIST or (name in WRITTEN and not _clone(root))


def listing(root: Path, kept: list[str]) -> str:
    """The text of `RELEASE-FILES` for `kept`, the files of `released`: a line each, its SHA-256, two spaces, its name."""
    for name in kept:
        if not ROW.fullmatch(f"{'0' * 64}  {name}") or not _inside(name):
            raise ReleaseError(f"{name!r} is no name {LIST} can hold on a line")
    return "".join(f"{_sha256(root, name)}  {name}\n" for name in kept)


def _listed(root: Path, listing: Path) -> list[str]:
    kept = []
    # Split at line feeds alone, as they are written: splitlines would also cut a name at other separators.
    text = _regular(root, listing.name).read_bytes().decode("utf-8", errors="replace")
    for number, line in enumerate(text.removesuffix("\n").split("\n"), 1):
        row = ROW.fullmatch(line)
        if row is None or not _inside(row[2]):
            raise ReleaseError(f"{LIST} line {number} is not a SHA-256 and a name")
        if _sha256(root, row[2]) != row[1]:
            raise ReleaseError(f"{row[2]} is not the file {LIST} names")
        kept.append(row[2])
    _named(root, root / SOURCE, SOURCE, kept)
    return kept


def _inside(name: str) -> bool:
    """Whether `name` is a plain path below the folder it is read against, written the one way git writes it."""
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and path.as_posix() == name


def _regular(root: Path, name: str) -> Path:
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise ReleaseError(f"{name} is no regular file")
    return path


def _sha256(root: Path, name: str) -> str:
    return hashlib.sha256(_regular(root, name).read_bytes()).hexdigest()


def _tracked() -> ModuleType:
    """scripts/tracked.py from the file beside this one, whatever the import path holds."""
    spec = importlib.util.spec_from_file_location("knight_release_tracked", Path(__file__).resolve().parent / "tracked.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
