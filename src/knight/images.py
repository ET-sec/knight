"""Images Knight builds from folders in this repository.

A tool profile can name `build: <folder>` instead of a pinned image. Knight
builds a folder of its own with Docker the first time it is needed and tags it
`knight-<folder>:<hash>`, where the hash covers every file in the folder, so
a changed Dockerfile, script or lock file always gives a new image and an old
build is never reused by mistake. A third-party folder's tool.lock is
replaced in the hashed and built context by the machine lock's row for its
tool when the Knight home holds one (supply.effective_lock), so the hash and
the image name the version installed on this machine. The folder pins its
own base image by digest and its packages by hash. `knight tools build` builds
Knight's own folders ahead of time; a third-party folder is built only by
`knight tools install` (supply.install), and a call or a scan only asks the
daemon for its tag's id and holds it against the manifest (`ready`,
supply.installed_refusal). A tool's second image (supply.SECOND_IMAGES,
containers/browser-signin/ beside containers/browser/) holds no lock, and is built and used only
while it is the folder a person reviewed beside that tool's own and the
operator's yes to the tool stands (`second_refusal`). The egress guard is built the same way as Knight's own folders. Each image is looked up and
built on the daemon the caller names (daemons.py), the one its containers
will run on. A plain build never runs on knight-re or on knight-net: the
images a call there runs are made on the lanes daemon, saved by `knight re
images export` or `knight net images export` with a manifest of each tar's
SHA-256 and image id, and loaded by the VM wrapper's build phase, which
checks each tar against its line first. On knight-re `ready` uses such an
image only when the id knight-re gives its tag is the one the export
recorded, read from the manifest on the Mac, which the guest cannot write.
`bake`, which has no caller until a later change wires one in, will make
images on knight-re from a Dockerfile that only copies files the folder
hash covers onto a base already on the daemon, so the build has nothing to
run and nothing to fetch.

The folders in WRAPPED (directory-paths, ghidra, kubescape, naabu, nmap, re-identify, tshark, rea, zap-active and zeek)
carry the in-image wrapper: their hash covers the wrapper tree under wrapper/ beside
the folder's own files, and `stage_wrapper` copies that tree into the build
context, so an edit to the wrapper gives each of those images a new tag. `bake` copies the folder alone and
stages no wrapper tree. The folders in STAGED take single files from other
folders the same way: zap-active's hash covers containers/zap/harden.py as its own
harden.py, and `stage_wrapper` copies the file into its build context, so one
script strips and checks both ZAP images and an edit to it moves both tags.

`knight tools scan` (imagescan.py) scans a built image with Grype and keeps
the fixable Critical and High findings in `$KNIGHT_HOME/freshness/`, under
the image's id. `ensure` refuses an image whose scan record lists one,
unless `$KNIGHT_HOME/waivers/` holds a waiver for that same id with a reason
and an `expires` time still ahead; a waiver applied to a call is written to
its engagement's audit chain. An image with no scan record runs as before,
and `knight doctor` names it. A clean record older than SCAN_MAX_DAYS runs
too, with an entry in the call's chain and a warning from doctor.
docs/tool-freshness.md describes both files.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from knight import approval, audit, confine, daemons, failure, layout, observe, onekey, packed, parse, supply
from knight.gate import repo_root

FOLDER = layout.NAME
# The build folders whose image carries the in-image wrapper (wrapper/, at container.WRAPPER). The wrapper tree is
# hashed into each one's folder hash as paths under wrapper/, and staged into each one's build context there
# (`stage_wrapper`), so a wrapper edit moves the tag and `build:<folder>@<hash>`. Every other folder hashes and builds
# from its own files alone.
# zap-active joined for ZAP's API scan, zap.api, the one profile of that image that declares an output manifest;
# its active scan declares none and still runs unwrapped.
# re-identify joined because the wrapper is what hands a tool its input bodies on standard input, and that is the only
# way its reader takes a binary. ghidra joined for the same reason, for its
# export entry, and rea for Knight's driver of REA.
# zeek joined for Zeek's parse profile, whose recording reaches it as input frames and whose rows are the one
# member it fills.
# directory-paths joined for Knight's own reader of a collected directory, whose one file
# reaches it as input frames.
WRAPPED = ("directory-paths", "ghidra", "kubescape", "naabu", "nmap", "re-identify", "tshark", "rea", "zap-active", "zeek")
# The wrapper tree's short name (layout.place says where it stands), and its path in a build context.
WRAPPER_TREE = "wrapper"
# The build folders whose image takes files held in another folder: each row is (the file's name in the build
# context, the short name of the build folder that holds it under that name). The file hashes into the folder's hash as that name, as a copy holding it
# would, and `stage_wrapper` copies it into each build context, so an edit to it moves the folder's tag; a folder
# holding a file of that name of its own refuses. zap-active builds with zap's harden.py, so one script and one set of
# pins strip and check both ZAP images. stealth builds with the browser image's browse.py beside its own driver, so
# the disguised crawl keeps browse.py's walls and an edit to them moves both browser images' tags.
STAGED: dict[str, tuple[tuple[str, str], ...]] = {"zap-active": (("harden.py", "zap"),),
                                                  "stealth": (("browse.py", "browser"),)}
BUILD_SECONDS = 1800
# How often a running build reads the wall clock against its window's end, as the guard reads it:
# a host that sleeps moves the wall clock and not the monotonic one a single wait would count.
BUILD_SLICE = 5.0
# The end a build on this thread must finish by, set by builds_until for the length of a call; None,
# as for knight tools build and install, leaves a build BUILD_SECONDS.
_BUILD_END = threading.local()
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
# A full folder hash, as `source_sha256` gives it and the `knight.src` label and a scan record's `source_sha256` hold it.
SOURCE = re.compile(r"[0-9a-f]{64}")
# The levels a fixable finding refuses an image at: scripts/tool_freshness.py SEVERITIES, which the daily scan reports.
SEVERITIES = ("Critical", "High")
# The audit chain entry an applied waiver writes; decision.NO_FACT lists it.
WAIVER = "image_waiver"
# A clean scan record older than this many days misses advisories published since, so it is stale. The limit counts
# back from now to the scan time and to the build time of the vulnerability database the scan used, each on its own.
SCAN_MAX_DAYS = 14
# A database build time later than now by more than this cannot be the database this machine used, so it reads as
# unreadable. The allowance is for a clock a little behind the database listing's.
DB_CLOCK_SKEW = timedelta(hours=1)
# Why a clean record is stale (stale_reason): the words its audit chain entry and knight doctor use. The two database
# marks stay apart: a database of unknown age needs a rescan whatever its scan time says.
NO_SCAN_TIME = "no readable scan time"
SCAN_OLD = f"scanned more than {SCAN_MAX_DAYS} days ago"
DB_UNKNOWN = "database age unknown"
DB_OLD = f"database older than {SCAN_MAX_DAYS} days"
# The audit chain entry a call on a stale clean record writes; decision.NO_FACT lists it.
STALE = "image_scan_stale"
# The first bytes of every folder hash. Its version names the length-prefixed encoding, which keeps these hashes
# apart from those of the older NUL-separated one.
TREE = b"knight-tree/2\n"
# The instructions a bake allows; every other one, RUN and ADD first, is refused (bake_refusal).
BAKE_INSTRUCTIONS = ("FROM", "COPY", "USER", "LABEL", "ENTRYPOINT")
# A bake's base: one image name pinned by digest, the whole FROM argument, with no flag, stage name or variable.
BAKE_BASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:-]*@sha256:[0-9a-f]{64}")
# A COPY source: a relative path of plain characters, so no flag, glob, variable, URL or JSON form gets through.
BAKE_SOURCE = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_./+-]*")
# `# syntax=` makes BuildKit fetch a frontend image; `escape` and `check` change how the file is read.
DIRECTIVE = re.compile(r"#\s*(syntax|escape|check)\s*=", re.IGNORECASE)
USER_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]*)?")
# A third-party folder's tool lock (supply.LOCK), which a machine lock row can replace in the hashed and built context.
LOCK = supply.LOCK


class UnreadableRecord(Exception):
    """An earlier image's scan record that cannot be read, met while the image asked about has no record of its own
    (`earlier_refusal`). Whether it refuses that image's build folder cannot be told, so vet refuses, as it refuses an
    image whose own record cannot be read."""

    def __init__(self, path: Path, why: str) -> None:
        super().__init__(f"the scan record {path} of an earlier image cannot be read ({why}), so whether it refuses this build folder is unknown")
        self.path = path


class ImageError(Exception):
    """The folder is missing or unsafe, or Docker could not build it."""


class SourceMoved(ImageError):
    """The folder no longer hashes to the one a call's exec_sha256 bound (binding.py), so nothing is built for it."""


class NotInstalled(ImageError):
    """A third-party folder's image is not the one knight tools install recorded, or its supply state cannot be
    trusted: the message is supply.installed_refusal's reason, which starts with supply.NOT_INSTALLED, supply.ID_MOVED
    or supply.UNTRUSTED, or names a machine lock Knight refuses after supply.UNTRUSTED. Or the folder is a tool's second
    image, and the operator's yes to that tool does not stand or either folder is not the one reviewed (`second_refusal`). Or the
    recording relay's image is not installed: the message is then run.relay_image's own words, with no reason code, so it counts as a policy
    refusal. Nothing was built."""


class Replaced(ImageError):
    """The installed Knight was replaced while this one runs (packed.Moved). The operator did that, and no target and no
    model, so a call it refuses is class operator, which no run credential counts (failure.of_error)."""
    failure_class = failure.OPERATOR


@contextlib.contextmanager
def _plain() -> Iterator[None]:
    """A folder of an installed Knight's archive that cannot be read or laid (packed.PackedError) refuses as every
    other fault of a build folder does."""
    try:
        yield
    except packed.Moved as exc:
        raise Replaced(str(exc)) from exc
    except packed.PackedError as exc:
        raise ImageError(str(exc)) from exc


def third_party(name: str, root: Path | None = None) -> bool:
    """Whether build folder `name` carries a tool.lock, a link in its place included: a third-party tool's folder,
    whose image only knight tools install builds (supply.install)."""
    committed = layout.folder(name, root or repo_root()) / LOCK
    return committed.is_symlink() or committed.exists()


def second_refusal(name: str, root: Path | None = None, full: str | None = None) -> str | None:
    """Why build folder `name`, a third-party tool's second image, may not be built or run now, or None when it may
    (supply.second_image_refusal); None for every other folder, for which nothing is read. `full` is the folder's
    source hash when the caller holds it: `ready` gives the one it builds from, so no edit fits between this answer and the
    build. Raises ImageError when either folder cannot be hashed."""
    first = supply.SECOND_IMAGES.get(name)
    if first is None:
        return None
    try:
        own = build_ref(first, source_sha256(first, root, lock=supply.effective_lock(first, root)))
        return supply.second_image_refusal(name, full or source_sha256(name, root), own, root)
    except supply.LockError as exc:
        return supply.untrusted(exc)


def _folder(name: str, root: Path | None = None) -> packed.Tree:
    if not FOLDER.fullmatch(name):
        raise ImageError(f"build folder {name!r} must be one folder name")
    base = root or repo_root()
    path = packed.tree(base, layout.place(name))
    if (link := layout.linked(name, base)) is not None:
        raise ImageError(f"build folder {name} is a symbolic link{'' if link == layout.place(name) else f' at {link}/'}; make it a real folder in the repository")
    if not (path / "Dockerfile").is_file():
        raise ImageError(f"build folder {name} has no Dockerfile at {layout.place(name)}/; add one, or fix `build` in the profile")
    if isinstance(path, packed.Packed):
        _one_lock(name, path / LOCK, layout.folder(name, base) / LOCK)
    return path


def _one_lock(name: str, held: packed.Packed, beside: Path) -> None:
    """Refuse an installed copy's folder whose tool.lock in the archive, `held`, is not the plain one in the package,
    `beside`. The hash reads the first; whether the folder is a third-party tool's (third_party, supply.locked_build) is
    read from the second, so with that one gone the tool would run with no consent and no install record."""
    want = held.read_bytes() if held.exists() else None
    try:
        found = beside.read_bytes() if beside.exists() else None
    except OSError as exc:
        raise ImageError(f"build folder {name}'s {LOCK} in the installed package cannot be read: {exc}; install Knight again") from exc
    if beside.is_symlink() or found != want:
        raise ImageError(f"build folder {name}'s {LOCK} in the installed package is not the one its {packed.ARCHIVE} holds; install Knight again")


@_plain()
def source_sha256(name: str, root: Path | None = None, *, lock: bytes | None = None) -> str:
    """The hash of every file Docker reads from the folder, with its path. Symbolic links and cached bytecode are refused.

    `lock`, when given, stands in for the folder's own tool.lock, as the build context holds it (supply.effective_lock).
    A folder in WRAPPED hashes with the wrapper tree under wrapper/, and a folder in STAGED with each file it takes, as
    its build context holds them (`stage_wrapper`).
    """
    return _tree_sha256(name, _folder(name, root), lock=lock, wrapper=_wrapper_tree(name, root), staged=_staged_files(name, root))


def stages(name: str) -> bool:
    """Whether build folder `name` builds from a context `stage_wrapper` adds to: the wrapper tree (WRAPPED) or files
    held in other folders (STAGED)."""
    return name in WRAPPED or name in STAGED


def _staged_files(name: str, root: Path | None) -> dict[str, packed.Tree]:
    """The files folder `name` takes from other folders (STAGED), by their name in its build context; empty for any
    other folder. Raises ImageError when one is a symbolic link or is not a file."""
    files: dict[str, packed.Tree] = {}
    base = root or repo_root()
    for dest, holder in STAGED.get(name, ()):
        path, src = packed.tree(base, layout.place(holder)) / dest, f"{layout.place(holder)}/{dest}"
        if path.is_symlink() or layout.linked(holder, base) is not None:
            raise ImageError(f"{src} is a symbolic link, and build folder {name} takes it as its {dest}; make it a real file so the hash covers what Docker reads")
        if not path.is_file():
            raise ImageError(f"{src} is missing, and build folder {name} takes it as its {dest}; restore it from the repository")
        files[dest] = path
    return files


def _holds_own(name: str, dest: str, holder: str) -> str:
    return f"build folder {name} holds its own {dest}, where {layout.place(holder)}/{dest} is staged; delete it so the one in {layout.place(holder)}/ is built"


def _wrapper_tree(name: str, root: Path | None) -> packed.Tree | None:
    """The repository's wrapper tree when folder `name` carries the wrapper (WRAPPED), or None for any other folder.

    Raises ImageError when the tree is a symbolic link or is not a folder."""
    if name not in WRAPPED:
        return None
    base = root or repo_root()
    tree = packed.tree(base, layout.place(WRAPPER_TREE))
    if (link := layout.linked(WRAPPER_TREE, base)) is not None:
        raise ImageError(f"the wrapper tree {link}/ is a symbolic link; make it a real folder in the repository so the hash of build folder {name} covers what Docker reads")
    if not tree.is_dir():
        raise ImageError(f"build folder {name} carries the in-image wrapper, and the repository has no {layout.place(WRAPPER_TREE)}/ folder to build it from")
    return tree


@_plain()
def stage_wrapper(name: str, root: Path | None, context: Path) -> None:
    """Copy the wrapper tree to `context/wrapper` when folder `name` carries the wrapper (WRAPPED), and each file it
    takes from another folder to its name in `context` (STAGED); nothing otherwise.

    The one way a build context gets the wrapper or a staged file: `_build`'s private copy, supply.stage's context for
    the daily scan and scripts/tool_freshness.py's copy of a folder with no tool.lock all call it. Links are copied as
    links, and a link anywhere in the copy refuses, so the copy is removed and nothing is built from it; a context that
    already holds a wrapper/, or a file of a staged file's name, is refused and left as it was. Raises ImageError.
    Neither goes into a lock: only the folder hash covers them."""
    files = _staged_files(name, root)
    for dest, holder in STAGED.get(name, ()):
        target = context / dest
        if target.is_symlink() or target.exists():
            raise ImageError(_holds_own(name, dest, holder))
        try:
            held = files[dest]
            if isinstance(held, Path):
                shutil.copyfile(held, target, follow_symlinks=False)
            else:
                packed.write(target, held.read_bytes())
        except OSError as exc:
            target.unlink(missing_ok=True)
            raise ImageError(f"cannot copy {layout.place(holder)}/{dest} into build folder {name}'s context: {exc}") from exc
    tree = _wrapper_tree(name, root)
    if tree is None:
        return
    staged = context / WRAPPER_TREE
    if staged.is_symlink() or staged.exists():
        raise ImageError(f"build folder {name} holds its own {WRAPPER_TREE}/, where the wrapper tree is staged; rename it")
    try:
        packed.copy(tree, staged)
        linked = sorted(f for f in staged.rglob("*") if f.is_symlink())
    except OSError as exc:
        shutil.rmtree(staged, ignore_errors=True)
        raise ImageError(f"cannot copy the wrapper tree into build folder {name}'s context: {exc}") from exc
    if linked:
        shutil.rmtree(staged, ignore_errors=True)
        raise ImageError(f"build folder {name} holds a symbolic link, {WRAPPER_TREE}/{linked[0].relative_to(staged)}; replace it with a real file so the hash covers what Docker reads")


def _under(tree: packed.Tree, *front: str) -> list[tuple[tuple[str, ...], Path | bytes]]:
    """What lies under `tree`, by its parts below it with `front` ahead of them: each path of a folder on disk, links
    and folders too, or each file's bytes from an installed Knight's archive."""
    if isinstance(tree, Path):
        return [((*front, *f.relative_to(tree).parts), f) for f in tree.rglob("*")]
    return [((*front, *parts), data) for parts, data in tree.files().items()]


def _tree_sha256(name: str, path: packed.Tree, *, lock: bytes | None = None, wrapper: packed.Tree | None = None, staged: dict[str, packed.Tree] | None = None) -> str:
    """Each file's path and content go in with their lengths as 8-byte prefixes, after the TREE tag, so no bytes in a
    file can stand for another file's path or content, and two different folders never give the same bytes to hash.

    With `lock` given, the folder hashes as if its top-level tool.lock held those bytes; a folder with no tool.lock
    refuses one. With none, every file hashes as it is on disk.

    With `wrapper` given, that tree's files hash too, as paths under wrapper/ in the same encoding and the same order, so
    the folder hashes as a copy of it holding the tree at wrapper/ does (`stage_wrapper`); a folder that holds its own
    wrapper/ refuses.

    With `staged` given, each file hashes as the top-level file of its name, so the folder hashes as a copy holding it
    does (`stage_wrapper`); a folder that holds a file of that name of its own refuses."""
    digest = hashlib.sha256(TREE)
    replaced = False
    # Sorted by path parts, which is the order sorted(path.rglob("*")) gave before the wrapper tree joined.
    files = _under(path)
    if wrapper is not None:
        own = path / WRAPPER_TREE
        if own.is_symlink() or own.exists():
            raise ImageError(f"build folder {name} holds its own {WRAPPER_TREE}/, where the wrapper tree is staged; rename it")
        files += _under(wrapper, WRAPPER_TREE)
    for dest, holder in STAGED.get(name, ()) if staged else ():
        own = path / dest
        if own.is_symlink() or own.exists():
            raise ImageError(_holds_own(name, dest, holder))
        held = staged[dest]
        files.append(((dest,), held if isinstance(held, Path) else held.read_bytes()))
    for parts, f in sorted(files, key=lambda each: each[0]):
        shown = "/".join(parts)
        if "__pycache__" in (parts if isinstance(f, bytes) else f.parts) or parts[-1] == ".dockerignore":
            raise ImageError(f"build folder {name} holds {shown}; Docker would read files the hash leaves out, so delete it")
        if isinstance(f, Path) and f.is_symlink():
            raise ImageError(f"build folder {name} holds a symbolic link, {shown}; replace it with a real file so the hash covers what Docker reads")
        if isinstance(f, bytes) or f.is_file():
            rel = shown.encode()
            if lock is not None and parts == (LOCK,):
                content, replaced = lock, True
            else:
                content = f if isinstance(f, bytes) else f.read_bytes()
            digest.update(len(rel).to_bytes(8, "big") + rel + len(content).to_bytes(8, "big") + content)
    if lock is not None and not replaced:
        raise ImageError(f"build folder {name} has no tool.lock, so no lock can replace it; a machine lock row is only for a folder that carries one")
    return digest.hexdigest()


def build_ref(name: str, full: str) -> str:
    """`build:<folder>@<full hash>`: how exec_sha256 names an image Knight builds from a folder (binding.py)."""
    return f"build:{name}@{full}"


def tag(name: str, root: Path | None = None) -> str:
    """`knight-<folder>:<first 16 hex of the folder hash>`; the full hash goes in the image's `knight.src` label."""
    return f"knight-{name}:{source_sha256(name, root)[:16]}"


def ensure(name: str, root: Path | None = None, *, daemon: daemons.Daemon, engagement: str | None = None, bound: str | None = None) -> str:
    """The image tag for this folder, made ready as `ready` makes it (a third-party folder's is only looked up and held
    against the manifest, and raises NotInstalled), and refused when its scan record lists a fixable Critical or High
    finding that no waiver covers (`vet`).

    A waiver applied for a call is written to `engagement`'s audit chain. `bound` is as for `ready`. Raises
    daemons.DaemonError when no docker command line can be found.

    The folder's tool.lock is replaced by the machine lock's row for its tool when there is one (supply.effective_lock),
    read here as binding.py reads it for the hash, so a machine lock that moved after the hash was taken refuses with
    SourceMoved, and one Knight cannot trust refuses with NotInstalled, naming the file after supply.UNTRUSTED, which a
    call classes as binding's refusal of it is classed.
    """
    try:
        lock = supply.effective_lock(name, root)
    except supply.LockError as exc:
        raise NotInstalled(supply.untrusted(exc)) from exc
    wanted = ready(name, root, daemon=daemon, bound=bound, lock=lock)
    vet(wanted, daemon=daemon, engagement=engagement)
    return wanted


def ready(name: str, root: Path | None = None, *, daemon: daemons.Daemon, bound: str | None = None, lock: bytes | None = None,
          artifacts: Collection[str] = (), installing: bool = False) -> str:
    """The image tag for this folder, building it first if `daemon` does not have it; no scan record is read.

    A third-party folder (`third_party`) is never built or pulled here unless `installing` is set, which only
    supply.install sets: its tag's id on `daemon` is held against the manifest (supply.installed_refusal), and NotInstalled
    is raised with the reason when the tool was not installed at this hash, the daemon holds no image under its tag, or
    its image id moved since. With
    `installing` set the folder is always built, even when an image with its label already holds the tag.

    A third-party tool's second image (supply.SECOND_IMAGES) raises NotInstalled before Docker is asked anything unless
    it is the folder a person reviewed beside that tool's own and the operator's yes to the tool stands
    (`second_refusal`), whether its image is there or not.

    `bound` is the image as a call's exec_sha256 names it (`build_ref`). When the folder hashes to anything else now,
    it changed after the hash was taken, and SourceMoved is raised before Docker is asked anything, so an approval or
    a standing entry over one folder never builds or runs another. A build reads a private copy of the folder whose
    own hash is the one checked and the one in the image's label, so an edit saved after the check is never built
    under the checked hash: one that reached the copy refuses with SourceMoved, and one after it is not read.

    `lock`, when given, takes the place of the folder's tool.lock in the hash and in the copy Docker builds from
    (`source_sha256`); with none the folder is hashed and built as it is.

    `artifacts` names the files the copy's tool.lock lists that a build needs as `artifacts/<name>`; only
    supply.install passes them, once the verified fetch has kept each one (`_place_artifacts`). With none, nothing is
    added to the copy.

    On knight-re nothing is built, an install's build included, and `bake` still has no caller: its images are made
    on the lanes daemon, exported by `knight re images export` and loaded by sandbox/vm/knight-re.sh build. An image there is
    used only as `_re_loaded` holds it: named in knight-re's manifest, with the id that manifest records for it and the
    folder hash in its label. Every other answer refuses before anything is built.

    On knight-net every build is refused too, an install's included, before Docker is asked anything that builds
    (decision 0020, as amended): its images are made on the lanes daemon, exported by `knight net images export` and
    loaded by sandbox/vm/knight-net.sh build. An image already there under the tag with the matching label is used.
    """
    if installing and daemon.on_knight_net:
        raise ImageError(_net_refusal(name))
    if installing and daemon.on_knight_re:
        raise ImageError(_re_refusal(name, "an install builds its image, and nothing is built on knight-re"))
    full = source_sha256(name, root, lock=lock)
    if bound is not None and build_ref(name, full) != bound:
        raise SourceMoved(f"build folder {name} changed after the call's exec_sha256 was taken: it hashes to {full[:12]} now, and the call is bound to {bound}; nothing was built or run, so run the call again, and sign it again if it needs a signature")
    wanted = f"knight-{name}:{full[:16]}"
    unasked = second_refusal(name, root, full)
    if unasked is not None:
        raise NotInstalled(unasked)
    if daemon.on_knight_re:
        # BuildKit fetches whatever token URL a hostile registry names, and VM root controls knight-re's daemon, so a
        # missing or changed image there is refused and never built.
        return _re_loaded(name, root, full, wanted, daemon=daemon)
    if not installing and third_party(name, root):
        # Only knight tools install builds this image, from the artifacts its verified fetch keeps; a call, a scan or a
        # build here would make it from the checkout with no consent, so the daemon is only asked for the tag's id.
        why = supply.installed_refusal(build_ref(name, full), image_id(wanted, daemon=daemon), root)
        if why is not None:
            raise NotInstalled(why)
        return wanted
    env = daemon.env()
    # An install always builds: an image already under the tag with the matching label may have been built or tagged
    # by anyone who can reach the daemon, and the install records the id it is about to vouch for.
    if installing or not _labelled(wanted, full, daemon=daemon):
        if daemon.on_knight_net:
            # knight-net has no internet and BuildKit fetches whatever a hostile registry names; only the load path fills it.
            raise ImageError(_net_refusal(name))
        _build(name, root, full, wanted, daemon, env, lock=lock, artifacts=artifacts)
    return wanted


def _net_refusal(name: str) -> str:
    """Why an image named for build folder `name` is not built on knight-net, and where its images come from."""
    return f"image builds on knight-net are refused: its images come from knight net images export on the lanes daemon, loaded by sandbox/vm/knight-net.sh build (decision 0020, as amended); {name} was not built there"


# How knight-re gets an image again: build loads it on an instance that has run no call, and a used one refuses build.
RE_RELOAD = ("; run knight re images export, then sandbox/vm/knight-re.sh build on a knight-re that has run no call, "
             "or delete, create and build on one that has")


def _re_refusal(name: str, why: str) -> str:
    """Why build folder `name`'s image is not used on knight-re, with where knight-re's images come from."""
    return (f"image builds on knight-re are refused: its images come from knight re images export on the lanes daemon, "
            f"loaded by sandbox/vm/knight-re.sh build; {name} cannot be used there: {why}")


def _re_loaded(name: str, root: Path | None, full: str, wanted: str, *, daemon: daemons.Daemon) -> str:
    """`wanted` when knight-re holds it as knight re images export saved it, else ImageError; nothing is ever built.

    The manifest is read first, on the Mac, before knight-re is asked anything: it must name `wanted`'s tar, so an
    image exported from another state of the folder is refused without a question to the guest. Then knight-re must
    give `wanted` the id that line records, and the folder hash in its `knight.src` label. Both are the daemon's own
    word, as every image id Knight records is (known-gaps.md); the id is what the Mac recorded before the guest held it.
    A third-party folder's image is held to its install record too (supply.installed_refusal), with the id knight-re
    gives it, so a tool installed with no consent at this hash never runs there either.
    """
    try:
        rows = read_re_manifest()
    except ImageError as exc:
        raise ImageError(_re_refusal(name, str(exc))) from exc
    file = _net_file(wanted)
    recorded = [image for _, tar, image in rows if tar == file]
    if not recorded:
        raise ImageError(_re_refusal(name, f"knight-re's manifest names no {file} for {wanted}{RE_RELOAD}"))
    if len(recorded) > 1:
        # The export writes each tar once; two lines for one tar leave no one id to hold knight-re to.
        raise ImageError(_re_refusal(name, f"knight-re's manifest names {file} {len(recorded)} times{RE_RELOAD}"))
    found = image_id(wanted, daemon=daemon)
    if found is None:
        raise ImageError(_re_refusal(name, f"{wanted} is not on knight-re{RE_RELOAD}"))
    if found != recorded[0]:
        raise ImageError(_re_refusal(name, f"{wanted} is {found[:19]} on knight-re, and knight re images export recorded {recorded[0][:19]}{RE_RELOAD}"))
    if not _labelled(wanted, full, daemon=daemon):
        raise ImageError(_re_refusal(name, f"{wanted} on knight-re does not carry its folder hash in its knight.src label{RE_RELOAD}"))
    if third_party(name, root):
        why = supply.installed_refusal(build_ref(name, full), found, root)
        if why is not None:
            raise NotInstalled(why)
    return wanted


class BuildCut(ImageError):
    """A build inside a call that the call's window end cut short, or left no time to start (builds_until)."""


@contextlib.contextmanager
def builds_until(end: datetime | None) -> Iterator[None]:
    """For the length of the block, a build on this thread waits at most until `end`, the call's window end, and one
    with no time left is never started (BuildCut): run.execute and osint readying a call's images. With None a build
    keeps BUILD_SECONDS."""
    before = getattr(_BUILD_END, "end", None)
    _BUILD_END.end = end
    try:
        yield
    finally:
        _BUILD_END.end = before


def _build_seconds(name: str) -> tuple[float, datetime | None]:
    """How long a build of `name` may take on this thread, and the window end that cut it, or None when nothing did."""
    from knight import credential  # credential's clock, which the tests move; imported here as daemons imports confine

    end = getattr(_BUILD_END, "end", None)
    if end is None:
        return BUILD_SECONDS, None
    left = (end - credential._now()).total_seconds()
    if left <= 0:
        raise BuildCut(f"{name} was not built: the engagement window ended at {end.strftime('%Y-%m-%dT%H:%M:%SZ')}, so nothing was built or run")
    return (left, end) if left < BUILD_SECONDS else (BUILD_SECONDS, None)


def _window_passed(end: datetime) -> bool:
    """Whether the wall clock (credential._now) has reached the window's `end`."""
    from knight import credential  # credential's clock, which the tests move; imported here as _build_seconds does

    return credential._now() >= end


@_plain()
def _build(name: str, root: Path | None, full: str, wanted: str, daemon: daemons.Daemon, env: dict[str, str], *, lock: bytes | None = None,
           artifacts: Collection[str] = ()) -> None:
    """Build `wanted` from a private copy of the folder, once the copy hashes to `full`, the hash its tag and label name.

    A given `lock` is written over the copy's tool.lock, and the wrapper tree for a folder in WRAPPED and the staged files for
    a folder in STAGED are copied into it (`stage_wrapper`), before the copy is hashed, so the copy Docker reads holds them all, and anything else that moved
    after the hash was taken still refuses with SourceMoved. Each of `artifacts` is
    added after that check, re-hashed against the copy's tool.lock, which the folder hash covers (`_place_artifacts`)."""
    folder = _folder(name, root)
    with packed.scratch("knight-build-", held=isinstance(folder, packed.Packed)) as tmp:
        copy = tmp / name
        try:
            # Links are copied as links, so the copy's hash refuses them as the folder's does.
            packed.copy(folder, copy)
            if lock is not None:
                # The copied tool.lock is unlinked first, so a link planted in its place is never written through.
                (copy / LOCK).unlink(missing_ok=True)
                with open(copy / LOCK, "xb") as out:
                    out.write(lock)
        except OSError as exc:
            raise ImageError(f"cannot copy build folder {name} to build it: {exc}") from exc
        # The wrapper tree joins the copy before its one re-hash, so an edit to it after the hash refuses too.
        stage_wrapper(name, root, copy)
        copied = _tree_sha256(name, copy)
        if copied != full:
            raise SourceMoved(f"build folder {name} changed after its hash was taken: the copy Knight builds from hashes to {copied[:12]}, not {full[:12]}; nothing was built or run, so run the call again, and sign it again if it needs a signature")
        if artifacts:
            _place_artifacts(name, copy, artifacts)
        seconds, cut_at = _build_seconds(name)
        end = getattr(_BUILD_END, "end", None)
        try:
            # A call bound to this thread (observe.bind, knightd's pump) is named as waiting on the build while it runs.
            with observe.in_flight("docker build"):
                built = _run_build(daemon.argv("build", "-q", "--label", f"knight.src={copied}", "-t", wanted, str(copy)), timeout=seconds, env=env, until=end)
        except subprocess.TimeoutExpired as exc:
            if cut_at is None and end is not None and _window_passed(end):
                # The wall clock passed the window's end before BUILD_SECONDS ran out: a host that slept.
                cut_at = end
            if cut_at is not None:
                raise BuildCut(f"building {name} did not finish before the engagement window ends at {cut_at.strftime('%Y-%m-%dT%H:%M:%SZ')}, so nothing was run") from exc
            raise ImageError(f"building {name} took longer than {BUILD_SECONDS} seconds; check network access to the base image registry, then run knight tools build") from exc
    if built.returncode != 0:
        raise ImageError(f"cannot build {name}: {built.stderr.strip()[-300:]}; run docker build on the folder for the full log")


def _place_artifacts(name: str, copy: Path, artifacts: Collection[str]) -> None:
    """Copy each of `artifacts` into `copy/artifacts/<name>` from where the verified fetch keeps it
    (supply.artifact_path), hashing it as it is copied; it must hash to the SHA-256 the copy's tool.lock names for it.

    Raises ImageError, and nothing is built, when the lock cannot be read or names no such file, the copy already holds
    an artifacts folder, a kept file is missing, is not a regular file or is a link, or a hash differs."""
    try:
        entry = supply.parse_lock((copy / LOCK).read_bytes(), f"{layout.place(name)}/{LOCK}")
    except (OSError, supply.LockError) as exc:
        raise ImageError(f"cannot read build folder {name}'s tool.lock to add its artifacts: {exc}") from exc
    named = {a["name"]: a["sha256"] for a in entry["artifacts"] if "sha256" in a}
    folder = copy / supply.ARTIFACTS
    try:
        # Only files that re-hash to the lock take this path, so a folder that already holds one refuses.
        folder.mkdir(mode=0o700)
    except OSError as exc:
        raise ImageError(f"build folder {name} cannot take its verified artifacts in {supply.ARTIFACTS}/: {exc}") from exc
    for each in artifacts:
        sha256 = named.get(each)
        if sha256 is None:
            raise ImageError(f"build folder {name}'s tool.lock names no file artifact {each!r}, so nothing was built")
        source = supply.artifact_path(sha256)
        digest = hashlib.sha256()
        try:
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as kept, open(folder / each, "xb") as out:
                if not stat.S_ISREG(os.fstat(kept.fileno()).st_mode):
                    raise ImageError(f"{name}'s artifact {each} at {source} is not a regular file; run knight tools install to fetch it again")
                while chunk := kept.read(supply.CHUNK):
                    digest.update(chunk)
                    out.write(chunk)
        except OSError as exc:
            raise ImageError(f"cannot copy {name}'s verified artifact {each} from {source}: {exc}; run knight tools install to fetch it again") from exc
        if digest.hexdigest() != sha256:
            raise ImageError(f"{name}'s artifact {each} at {source} hashes to {digest.hexdigest()}, and the lock names {sha256}; nothing was built, so run knight tools install to fetch and verify it again")


def _run_build(argv: list[str], *, timeout: float, env: dict[str, str], until: datetime | None = None) -> subprocess.CompletedProcess[str]:
    """Run one docker build in a session and process group of its own, its output read with errors replaced. On its
    timeout (BUILD_SECONDS, or what a call's window left) the build is cut before it is reaped (_cut_build), and
    subprocess.TimeoutExpired is raised as subprocess.run raises it. Anything else that
    ends the wait, Ctrl-C's KeyboardInterrupt included, cuts the build too and is raised on: the build has no terminal
    of its own, so the interrupt reaches Knight alone. The wait runs in slices of BUILD_SLICE seconds, and
    after each the wall clock (credential._now) is read against `until`, the call's window end, so a host that slept
    through it still cuts there."""
    deadline = time.monotonic() + timeout
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", env=env, start_new_session=True) as proc:
        try:
            while True:
                left = deadline - time.monotonic()
                try:
                    out, err = proc.communicate(timeout=max(0.0, min(BUILD_SLICE, left)))
                    break
                except subprocess.TimeoutExpired:
                    if left <= BUILD_SLICE or (until is not None and _window_passed(until)):
                        raise subprocess.TimeoutExpired(argv, timeout) from None
        except BaseException:
            _cut_build(proc, argv[-1])
            raise
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


def _cut_build(proc: subprocess.Popen[str], context: str) -> None:
    """Kill a build that is still running, then reap it. Its docker command line leads a session of its own, so its pid
    names that session's process group on every host, a Mac included: the group goes first, the buildx plugin and every
    process still in it with it, while the command line is unreaped and its pid cannot be reused. Then, where /proc can
    be read, every other group a process naming `context`, the build's private copy folder, moved to
    (_kill_build_group). The pipes are closed unread as the `with` block ends, so nothing holding them keeps the wait open."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)
    _kill_build_group(context)
    proc.kill()
    proc.wait()


def _kill_build_group(context: str) -> list[int]:
    """Kill the process group of each process whose command line names `context`, a build's private copy folder, and is
    in a group other than this process's own; the groups killed. Read from /proc, so on a host with none it kills nothing."""
    own = os.getpgid(0)
    marker = os.fsencode(context)
    killed: list[int] = []
    try:
        entries = [e for e in os.listdir("/proc") if e.isdigit()]
    except OSError:
        return killed
    for entry in entries:
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                if marker not in f.read().split(b"\0"):
                    continue
            group = os.getpgid(int(entry))
        except (OSError, ValueError):
            continue
        if group != own and group not in killed:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(group, signal.SIGKILL)
                killed.append(group)
    return killed


def _labelled(wanted: str, full: str, *, daemon: daemons.Daemon) -> bool:
    """Whether `daemon` holds `wanted` with the full folder hash in its `knight.src` label.

    The label is read with docker image inspect, as before. When that fails, the daemon is asked a question that needs
    no words of its answer: `docker image ls -q --filter reference=<tag>` that exits 0 and prints
    nothing means the image is not there, and only that sends a call to a build that can take BUILD_SECONDS. A tag it
    lists, an image ls that exits non-zero, or either question with no answer in INSPECT_SECONDS is the daemon's
    (daemons.DaemonError, or daemons.DaemonTimeout for no answer, item 7), so nothing is built on a daemon in trouble.
    Measured on Docker 29.10.1: an absent tag's image ls exits 0 with nothing printed, a present one's exits 0 with its
    id, and a socket with no daemon exits 1; a Podman socket was not at hand (known-gaps.md)."""
    # A local image under this tag counts only if its label carries the full hash, so a short-tag collision or
    # a stale build is rebuilt. Anyone who can run Docker here can still plant an image with a matching label;
    # Docker access is root on this machine, which the threat model treats as already compromised.
    have = _image_ask(daemon, ["image", "inspect", "--format", "{{index .Config.Labels \"knight.src\"}}", wanted], wanted, failed_ok=True)
    if have.returncode == 0:
        return have.stdout.strip() == full
    listed = _image_ask(daemon, ["image", "ls", "-q", "--filter", f"reference={wanted}"], wanted)
    if listed.stdout.strip():
        said = daemons.reason(subprocess.CompletedProcess(have.args, have.returncode, b"", have.stderr.encode("utf-8", "replace")), "docker image inspect")
        raise daemons.DaemonError(f"docker image inspect of {wanted} failed though the daemon lists it, so nothing was built: {said}")
    return False


def _image_ask(daemon: daemons.Daemon, args: list[str], wanted: str, *, failed_ok: bool = False) -> subprocess.CompletedProcess[str]:
    """One docker image question about `wanted`, bounded by INSPECT_SECONDS: its answer when it exits 0 (or any exit
    with `failed_ok`), else the daemon's error, the daemon's last line cleaned (daemons.reason); DaemonTimeout for no
    answer in time. Its output is read with errors replaced, so a reply that is not UTF-8 is never an exception of its
    own."""
    command = f"docker {args[0]} {args[1]}"
    try:
        # A call bound to this thread (observe.bind, knightd's pump) is named as waiting on the look at its image while
        # either question runs: the image ls is part of that one step, so it keeps the step's word in observe.LABELS.
        with observe.in_flight("docker image inspect"):
            proc = subprocess.run(daemon.argv(*args), capture_output=True, text=True, errors="replace", timeout=daemons.INSPECT_SECONDS, check=False, env=daemon.env())
    except subprocess.TimeoutExpired as exc:
        raise daemons.DaemonTimeout(f"{command} of {wanted} did not finish in {daemons.INSPECT_SECONDS} seconds, so nothing was built; check that the Docker daemon answers, then run knight doctor") from exc
    if proc.returncode != 0 and not failed_ok:
        said = daemons.reason(subprocess.CompletedProcess(proc.args, proc.returncode, b"", proc.stderr.encode("utf-8", "replace")), command)
        raise daemons.DaemonError(f"{command} of {wanted} failed, so nothing was built: {said}")
    return proc


def _instructions(text: str) -> list[tuple[int, str]]:
    """Each line of a Dockerfile that is not blank, with its number, stripped; a leading byte order mark is dropped."""
    lines = enumerate(text.removeprefix("﻿").splitlines(), start=1)
    return [(number, raw.strip()) for number, raw in lines if raw.strip()]


def _bake_source(source: str, folder: Path) -> str | None:
    """Why one COPY source is refused, or None when it is a regular file inside the folder."""
    if source.startswith("/"):
        return f"{source} is an absolute path; a source must be a relative path inside the folder"
    if ".." in source.split("/"):
        return f"{source} names a parent folder; a source must stay inside the folder"
    if not BAKE_SOURCE.fullmatch(source):
        return f"{source} holds a character a bake refuses; a source must be a plain file name, with no glob, variable or URL"
    path = folder / source
    if path.is_symlink() or not path.is_file():
        return f"{source} is not a file in the folder; COPY only files the folder hash covers"
    return None


def _bake_line(keyword: str, rest: str, folder: Path) -> str | None:
    """Why one COPY, USER, LABEL or ENTRYPOINT instruction is refused, or None."""
    if keyword == "COPY":
        parts = rest.split()
        if any(part.startswith("-") for part in parts):
            return "COPY takes no flag, so no --from, --chown, --chmod or --link"
        if len(parts) < 2:
            return "COPY needs a source and a destination"
        for source in parts[:-1]:
            why = _bake_source(source, folder)
            if why:
                return why
    elif keyword == "USER":
        if not USER_NAME.fullmatch(rest):
            return "USER takes one user name or id, with an optional group"
    elif keyword == "LABEL":
        if "knight.src" in rest:
            return "the knight.src label is Knight's own; the bake sets it from the folder hash"
    elif keyword == "ENTRYPOINT":
        try:
            command = json.loads(rest)
        except ValueError:
            command = None
        if not (isinstance(command, list) and command and all(isinstance(part, str) for part in command)):
            return "ENTRYPOINT must be a JSON array of strings, the exec form"
    return None


def bake_refusal(text: str, folder: Path) -> str | None:
    """Why the Dockerfile `text` is no bake, naming the line, or None when it only copies files in `folder` onto a pinned base.

    A bake is one `FROM <name>@sha256:<64 hex>` first, then only `COPY` of regular files inside the folder,
    `USER`, `LABEL` and `ENTRYPOINT` in exec form, with comments and blank lines between. Parser directives,
    line continuations, heredocs and every flag are refused, so the build has nothing to run and nothing to fetch.
    """
    seen_from = False
    for number, line in _instructions(text):
        why = None
        if DIRECTIVE.match(line):
            why = "parser directives are refused; `syntax` makes BuildKit fetch a frontend image"
        elif line.endswith("\\"):
            why = "line continuations are refused; write each instruction on one line"
        elif line.startswith("#"):
            continue
        elif "<<" in line:
            why = "heredocs are refused; COPY a file from the folder instead"
        else:
            word, *more = line.split(None, 1)
            keyword, rest = word.upper(), (more[0].strip() if more else "")
            if keyword not in BAKE_INSTRUCTIONS:
                why = f"{keyword} is refused; a bake takes only {', '.join(BAKE_INSTRUCTIONS)}"
            elif keyword == "FROM":
                if seen_from:
                    why = "a bake has exactly one FROM"
                elif not BAKE_BASE.fullmatch(rest):
                    why = "FROM must name its base as <name>@sha256:<64 hexadecimal characters>, with no flag or stage name"
                seen_from = True
            elif not seen_from:
                why = "the first instruction must be FROM"
            else:
                why = _bake_line(keyword, rest, folder)
        if why:
            return f"line {number}, {line[:120]!r}: {why}"
    return None if seen_from else "the Dockerfile has no FROM line"


@_plain()
def bake(name: str, root: Path | None = None, *, daemon: daemons.Daemon, bound: str | None = None) -> str:
    """The image tag for this folder, baked first if `daemon` does not have it: how an image will be made on knight-re.

    A library function with no caller yet: `ensure` and `ready` never call it, and every image build on knight-re is
    refused until a caller is wired in a later change, which passes `bound` from the call's exec_sha256.

    The Dockerfile must pass `bake_refusal`, its base must already be on the daemon, and the build runs with
    `--pull=false` and no network, so nothing is fetched. The tag and the `knight.src` label are `ready`'s, and
    `bound` is as for `ready`. The folder is copied to a private folder first, and the copy must hash to the folder's
    hash or SourceMoved is raised. The Dockerfile `bake_refusal` checks is read from that copy, and the copy is the
    build context, so an edit saved after the check, a RUN or an ADD line among them, is never built under the
    checked hash: one that reached the copy refuses with SourceMoved, and one after it is not read.

    A second image of a third-party tool is held to its reviewed hash and the operator's yes first, as `ready` holds it
    (`second_refusal`). On knight-net a bake is refused before anything is read, as every build there is.
    """
    if daemon.on_knight_net:
        raise ImageError(_net_refusal(name))
    full = source_sha256(name, root)
    if bound is not None and build_ref(name, full) != bound:
        raise SourceMoved(f"build folder {name} changed after the call's exec_sha256 was taken: it hashes to {full[:12]} now, and the call is bound to {bound}; nothing was baked or run, so run the call again, and sign it again if it needs a signature")
    unasked = second_refusal(name, root, full)
    if unasked is not None:
        raise NotInstalled(unasked)
    wanted = f"knight-{name}:{full[:16]}"
    folder = _folder(name, root)
    with packed.scratch("knight-bake-", held=isinstance(folder, packed.Packed)) as tmp:
        copy = tmp / name
        try:
            # Links are copied as links, so the copy's hash refuses them as the folder's does.
            packed.copy(folder, copy)
        except OSError as exc:
            raise ImageError(f"cannot copy build folder {name} to bake it: {exc}") from exc
        copied = _tree_sha256(name, copy)
        if copied != full:
            raise SourceMoved(f"build folder {name} changed after its hash was taken: the copy Knight bakes from hashes to {copied[:12]}, not {full[:12]}; nothing was baked or run, so run the call again, and sign it again if it needs a signature")
        text = (copy / "Dockerfile").read_text(encoding="utf-8", errors="replace")
        why = bake_refusal(text, copy)
        if why:
            raise ImageError(f"cannot bake {name}: {why}; docs/runtime.md section 7")
        if _labelled(wanted, full, daemon=daemon):
            return wanted
        # bake_refusal passed, so the first line that is not a comment is the one FROM, and its argument is the base.
        base = next(line for _, line in _instructions(text) if not line.startswith("#")).split()[1]
        env = daemon.env()
        try:
            # A base's ONBUILD triggers run inside the child's build, so a base that carries one would bake a RUN or an ADD.
            have = subprocess.run(daemon.argv("image", "inspect", "--format", "{{json .Config.OnBuild}}", base), capture_output=True, text=True, timeout=daemons.INSPECT_SECONDS, check=False, env=env)
        except subprocess.TimeoutExpired as exc:
            raise ImageError(f"inspecting {base} took longer than {daemons.INSPECT_SECONDS} seconds; check that the Docker daemon answers, then run knight doctor") from exc
        if have.returncode != 0:
            raise ImageError(f"cannot bake {name}: the base {base} is not on the {daemon.name} daemon; it must already be there, since Knight fetches nothing; docs/runtime.md section 7")
        if have.stdout.strip() not in ("null", "[]"):
            raise ImageError(f"cannot bake {name}: the base {base} carries ONBUILD triggers, which would run inside the bake; use a base without them")
        try:
            built = _run_build(daemon.argv("build", "-q", "--pull=false", "--network", "none", "--label", f"knight.src={copied}", "-t", wanted, str(copy)), timeout=BUILD_SECONDS, env=env)
        except subprocess.TimeoutExpired as exc:
            raise ImageError(f"baking {name} took longer than {BUILD_SECONDS} seconds; check that the Docker daemon answers, then run knight doctor") from exc
    if built.returncode != 0:
        raise ImageError(f"cannot bake {name}: {built.stderr.strip()[-300:]}; run docker build on the folder for the full log")
    return wanted


def home() -> Path:
    return approval.default_ledger().parent


def _hex(image_id: str) -> str:
    if not IMAGE_ID.fullmatch(image_id):
        raise ImageError(f"{image_id!r} is not an image id of the form sha256:<64 hexadecimal characters>")
    return image_id.removeprefix("sha256:")


def record_path(image_id: str) -> Path:
    """`$KNIGHT_HOME/freshness/<hex>.json`: the newest scan of the image with this id, from `knight tools scan`."""
    return home() / "freshness" / f"{_hex(image_id)}.json"


def waiver_path(image_id: str) -> Path:
    """`$KNIGHT_HOME/waivers/<hex>.json`: the operator's dated waiver for the image with this id."""
    return home() / "waivers" / f"{_hex(image_id)}.json"


def _unlisted(wanted: str, *, daemon: daemons.Daemon) -> bool:
    """Whether the daemon, asked with docker image ls, which exits 0, lists no image under `wanted`: the one answer
    image_id reads as a missing image, as _labelled does, needing no words of the daemon's.
    A reference pinned by digest is asked by its repository, with the digest column, and its digest looked for
    whole: measured on Docker 29.10.1, a filter on name:tag@digest lists nothing even for an image that is there. An
    image ls that exits non-zero is False, so the inspect's failure stands; one with no answer in time raises
    daemons.DaemonTimeout (_image_ask)."""
    name, at, digest = wanted.partition("@")
    if at:
        repository = name.rsplit(":", 1)[0] if ":" in name.rsplit("/", 1)[-1] else name
        listed = _image_ask(daemon, ["image", "ls", "--digests", "--no-trunc", "--filter", f"reference={repository}", "--format", "{{.Digest}}"], wanted, failed_ok=True)
        return listed.returncode == 0 and digest not in listed.stdout.split()
    listed = _image_ask(daemon, ["image", "ls", "-q", "--filter", f"reference={wanted}"], wanted, failed_ok=True)
    return listed.returncode == 0 and not listed.stdout.strip()


def image_id(wanted: str, *, daemon: daemons.Daemon) -> str | None:
    """The id `daemon` gives the image `wanted`, or None when its inspect fails and its image ls lists no such image (_unlisted).

    Any other failure raises daemons.DaemonError, a daemon that does not answer in time included (daemons.DaemonTimeout):
    a daemon that did not answer has not said it lacks the image. An id that is not sha256:<64 hex> raises ImageError.
    """
    try:
        # Replacement, never a UnicodeDecodeError: a daemon's stderr is not checked to be UTF-8. A call bound to this
        # thread is named as waiting on the inspect while it runs, as in _labelled.
        with observe.in_flight("docker image inspect"):
            have = subprocess.run(
                daemon.argv("image", "inspect", "--format", "{{.Id}}", wanted),
                capture_output=True, text=True, errors="replace", timeout=daemons.INSPECT_SECONDS, check=False, env=daemon.env(),
            )
    except subprocess.TimeoutExpired as exc:
        raise daemons.DaemonTimeout(
            f"the Docker daemon {daemon.name} at {daemon.host} did not give the id of {wanted} in {daemons.INSPECT_SECONDS} seconds;"
            " check that the Docker daemon answers, then run knight doctor"
        ) from exc
    if have.returncode != 0:
        if _unlisted(wanted, daemon=daemon):
            return None
        lines = have.stderr.strip().splitlines()
        # The line goes into the call's record and its chain entry, so control and bidirectional characters are
        # stripped and it is capped, as daemons.reason does with every other line a daemon writes.
        said = (parse.clean(lines[-1]) if lines else None) or "no reason given"
        raise daemons.DaemonError(f"the Docker daemon {daemon.name} at {daemon.host} could not give the id of {wanted}: {said}")
    found = have.stdout.strip()
    if not IMAGE_ID.fullmatch(found):
        raise ImageError(f"the Docker daemon gave {wanted} the id {found[:80]!r}, which is not sha256:<64 hexadecimal characters>")
    return found


def scan_record(image_id: str) -> dict[str, Any] | None:
    """The scan record for this image id, or None when it was never scanned. A record that cannot be read refuses."""
    path = record_path(image_id)
    if not path.exists():
        return None
    try:
        rec = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ImageError(f"the scan record {path} cannot be read ({exc}); run knight tools scan again") from exc
    findings = rec.get("findings") if isinstance(rec, dict) else None
    if not isinstance(rec, dict) or rec.get("image_id") != image_id or not isinstance(findings, list) or not all(
        isinstance(f, dict) and isinstance(f.get("id"), str) and isinstance(f.get("severity"), str) for f in findings
    ):
        raise ImageError(f"the scan record {path} is not a scan of {image_id[:19]} with a list of findings; run knight tools scan again")
    return rec


def flagged(rec: dict[str, Any]) -> list[dict[str, Any]]:
    """The record's fixable findings at a level in SEVERITIES."""
    return [f for f in rec["findings"] if f["severity"] in SEVERITIES]


def _moment(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    # A bare date or a time with no zone is read in UTC.
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def db_moment(rec: dict[str, Any], now: datetime | None = None) -> datetime | None:
    """The build time of the database the record's scan used, or None when it names none, names one that cannot be
    read, or names one later than now by more than DB_CLOCK_SKEW."""
    built = _moment(rec.get("db_built"))
    if built is None or built > (now or datetime.now(UTC)) + DB_CLOCK_SKEW:
        return None
    return built


def stale_reason(rec: dict[str, Any], now: datetime | None = None) -> str | None:
    """Why the record is stale, in the words of NO_SCAN_TIME, SCAN_OLD, DB_UNKNOWN or DB_OLD, or None when it is not:
    its scan time and its database's build time are each readable and within SCAN_MAX_DAYS of now."""
    now = now or datetime.now(UTC)
    limit = timedelta(days=SCAN_MAX_DAYS)
    scanned = _moment(rec.get("scanned"))
    if scanned is None:
        return NO_SCAN_TIME
    if now - scanned > limit:
        return SCAN_OLD
    built = db_moment(rec, now)
    if built is None:
        return DB_UNKNOWN
    if now - built > limit:
        return DB_OLD
    return None


def stale(rec: dict[str, Any], now: datetime | None = None) -> bool:
    """Whether the record is stale for any reason stale_reason names."""
    return stale_reason(rec, now) is not None


def _refusing(image_id: str, image: object, source: object = None) -> list[tuple[Path, dict[str, Any]]]:
    """The records a new scan of `image_id` could clear: its own, any other image's under the same tag `image`, and any
    other image's whose `source_sha256` is the full folder hash `source`, each only when it lists a fixable Critical or
    High finding. Two folders with the same bytes have one folder hash and two tags, and earlier_refusal refuses by the
    hash, so the hash is matched as well as the tag. A file that cannot be read, holds JSON that is not an object, or
    holds an object that is not a scan record is left out here; knight tools scan names it (left_out_records), and vet
    refuses it on its own."""
    folder = home() / "freshness"
    found = []
    same_source = isinstance(source, str) and SOURCE.fullmatch(source) is not None
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            body = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(body, dict):
                continue
            named = body.get("image_id")
            if named != image_id and body.get("image") != image and not (same_source and body.get("source_sha256") == source):
                continue
            rec = scan_record(named) if isinstance(named, str) else None
        except (OSError, ValueError, ImageError):
            continue
        if rec is not None and record_path(named) == path and flagged(rec):
            found.append((path, rec))
    return found


def left_out_records() -> list[tuple[Path, str]]:
    """Each file in the scan record folder that _refusing leaves out of the keep decision, with why: one that cannot be
    read as JSON, one whose JSON is not an object, and an object that is not a scan record (scan_record refuses it, or
    the image id it names is not the one the file is filed under). knight tools scan names each, so none is passed over
    in silence."""
    folder = home() / "freshness"
    out = []
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            body = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            out.append((path, f"cannot be read as JSON ({exc})"))
            continue
        if not isinstance(body, dict):
            out.append((path, "is JSON but not a JSON object"))
            continue
        named = body.get("image_id")
        try:
            ok = isinstance(named, str) and IMAGE_ID.fullmatch(named) is not None and record_path(named) == path and (
                scan_record(named) is not None)
        except ImageError:
            ok = False
        if not ok:
            out.append((path, "is not a scan record"))
    return out


def not_kept(new: dict[str, Any], now: datetime | None = None) -> str | None:
    """Why the new scan record `new` must not be written, in fixed words, or None when it may.

    A scan never clears findings with less knowledge than found them: over a record that lists a fixable Critical or
    High finding for this image, or for another image under the same tag or with the same folder hash, the new record
    is written only when its own database date and that record's are both known (db_moment) and its own is not the
    older. A new record that lists a finding for its own image is always written over another image's record, since it
    adds a refusal and clears none.
    """
    new_db = db_moment(new, now)
    for path, old in _refusing(new["image_id"], new.get("image"), new.get("source_sha256")):
        if old["image_id"] != new["image_id"] and flagged(new):
            continue
        old_db = db_moment(old, now)
        if new_db is not None and old_db is not None and new_db >= old_db:
            continue
        found = flagged(old)
        if new_db is None:
            gap = "this scan's database is of unknown age"
        elif old_db is None:
            gap = "that record's database is of unknown age, so this scan cannot be shown to know as much"
        else:
            gap = f"this scan's database of {new.get('db_built')} is older"
        return (f"this scan was not kept: the record {path} for {old['image_id'][:19]} lists {len(found)} fixable "
                f"Critical or High finding{'' if len(found) == 1 else 's'} found with a database of "
                f"{old.get('db_built')}, and {gap}; a scan never clears findings with less knowledge than found them, so "
                "that record stays (docs/tool-freshness.md)")
    return None


WAIVER_FIELDS = {"image_id", "expires", "reason"}


def waiver(image_id: str, now: datetime | None = None) -> tuple[dict[str, Any] | None, str]:
    """The waiver for this image id when it applies now, with the hash of its file; otherwise None and why not."""
    path = waiver_path(image_id)
    if not path.exists():
        return None, f"no waiver at {path}"
    try:
        raw = path.read_bytes()
        body = onekey.value(raw)
    except onekey.FieldTwice:
        return None, f"the waiver {path} writes one field twice in one object, so what a person reads need not be what applies: write it once"
    except (OSError, ValueError, RecursionError):
        return None, f"the waiver {path} cannot be read as JSON"
    if not isinstance(body, dict):
        return None, f"the waiver {path} is not a JSON object"
    if not set(body) <= WAIVER_FIELDS:
        # A field Knight passes over in silence could show a person another end, or another image, than the one that applies.
        return None, f"the waiver {path} holds a field that is none of image_id, expires and reason; take it out"
    named = body.get("image_id")
    if named != image_id:
        return None, f"the waiver {path} names {str(named)[:19]}, another image"
    reason = body.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return None, f"the waiver {path} gives no reason"
    expires = _moment(body.get("expires"))
    if expires is None:
        return None, f"the waiver {path} has no expires date"
    if expires <= (now or datetime.now(UTC)):
        return None, f"the waiver {path} expired at {body['expires']}"
    return {"expires": body["expires"], "reason": reason, "sha256": hashlib.sha256(raw).hexdigest()}, ""


def _any_record() -> bool:
    folder = home() / "freshness"
    return folder.is_dir() and any(folder.glob("*.json"))


def source_label(image_id: str, *, daemon: daemons.Daemon) -> str | None:
    """The full folder hash in the `knight.src` label of the image with this id, or None when it carries none.

    A daemon that fails or does not answer in time raises daemons.DaemonError, as `image_id` does.
    """
    try:
        with observe.in_flight("docker image inspect"):
            have = subprocess.run(
                daemon.argv("image", "inspect", "--format", "{{index .Config.Labels \"knight.src\"}}", image_id),
                capture_output=True, text=True, errors="replace", timeout=daemons.INSPECT_SECONDS, check=False, env=daemon.env(),
            )
    except subprocess.TimeoutExpired as exc:
        raise daemons.DaemonTimeout(
            f"the Docker daemon {daemon.name} at {daemon.host} did not give the knight.src label of {image_id[:19]} in"
            f" {daemons.INSPECT_SECONDS} seconds; check that the Docker daemon answers, then run knight doctor"
        ) from exc
    if have.returncode != 0:
        lines = have.stderr.strip().splitlines()
        said = (parse.clean(lines[-1]) if lines else None) or "no reason given"
        raise daemons.DaemonError(f"the Docker daemon {daemon.name} at {daemon.host} could not give the knight.src label of {image_id[:19]}: {said}")
    found = have.stdout.strip()
    return found if SOURCE.fullmatch(found) else None


def earlier_refusal(image_id: str, *, daemon: daemons.Daemon) -> tuple[str, dict[str, Any]] | None:
    """The newest scan record filed under another id that lists a fixable Critical or High finding and carries the
    `knight.src` folder hash the image with this id carries now, as (that id, record); None when there is none.

    On Docker's containerd image store a rebuild of an unchanged folder gives the image a new id, so its refusing
    record would otherwise be left under the old one. Only records that carry `source_sha256`, which knight tools
    scan writes, can be matched. A record that cannot be read fails closed: when no readable record refuses, it raises
    UnreadableRecord, since it may be this folder's refusal cut short, and vet refuses as for the image's own record.
    The daemon is asked for the label only when a refusing record exists.
    """
    folder = home() / "freshness"
    candidates, unreadable = [], []
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        other = f"sha256:{path.stem}"
        if other == image_id or not IMAGE_ID.fullmatch(other):
            continue
        try:
            rec = scan_record(other)
        except ImageError as exc:
            unreadable.append((path, str(exc)))
            continue
        source = rec.get("source_sha256") if rec is not None else None
        if isinstance(source, str) and SOURCE.fullmatch(source) and flagged(rec):
            candidates.append((other, rec))
    if candidates:
        label = source_label(image_id, daemon=daemon)
        same = [(other, rec) for other, rec in candidates if label is not None and rec["source_sha256"] == label]
        if same:
            return max(same, key=lambda pair: (str(pair[1].get("scanned")), pair[0]))
    if unreadable:
        raise UnreadableRecord(*unreadable[0])
    return None


def refusing_records() -> list[tuple[str, dict[str, Any]]]:
    """Every readable scan record that lists a fixable Critical or High finding, as (its image id, record); one that
    cannot be read is left to the image it names (scan_record) and to earlier_refusal."""
    folder = home() / "freshness"
    out = []
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        other = f"sha256:{path.stem}"
        if not IMAGE_ID.fullmatch(other):
            continue
        try:
            rec = scan_record(other)
        except ImageError:
            continue
        if rec is not None and flagged(rec):
            out.append((other, rec))
    return out


def vet(wanted: str, *, daemon: daemons.Daemon, engagement: str | None = None) -> None:
    """Refuse the image `wanted` when its newest scan record lists a fixable Critical or High finding, unless a
    waiver bound to its id applies now; a waiver applied for a call goes into `engagement`'s audit chain.

    An image with no scan record of its own is refused as well when a record under an earlier id of the same build
    folder refuses (`earlier_refusal`), until its own id is scanned or waived; the earlier id's waiver does not carry
    over. An image with no scan record under any id for its folder hash passes, as every image did before scans were
    kept, and knight doctor names it. So does one whose clean record is stale (stale_reason); the call writes that,
    with the reason, to `engagement`'s chain.
    """
    if not _any_record():
        return  # nothing was ever scanned here, so no record can name this image
    found_id = image_id(wanted, daemon=daemon)
    if found_id is None:
        raise ImageError(f"the Docker daemon has no image {wanted} after it was built or found; run knight tools build")
    rec = scan_record(found_id)
    earlier = None
    if rec is None:
        try:
            earlier = earlier_refusal(found_id, daemon=daemon)
        except UnreadableRecord as exc:
            raise ImageError(f"{wanted} ({found_id[:19]}) is refused: it has no scan record of its own, and {exc}; run knight tools "
                             f"scan to scan this id, or remove {exc.path} (docs/tool-freshness.md)") from exc
        if earlier is None:
            return
        rec = earlier[1]
    found = flagged(rec)
    if not found:
        # A stale clean record is no worse than none, so the call runs, and its chain says the scan was old.
        why = stale_reason(rec)
        if engagement is not None and why is not None:
            audit.append(engagement, STALE, {"image": wanted, "image_id": found_id, "scanned": rec.get("scanned"),
                                             "db_built": rec.get("db_built"), "max_days": SCAN_MAX_DAYS, "reason": why})
        return
    applied, why = waiver(found_id)
    count = f"{len(found)} fixable Critical or High finding{'' if len(found) == 1 else 's'}"
    if applied is None:
        ids = ", ".join(f["id"] for f in found[:5]) + (", and more" if len(found) > 5 else "")
        if earlier is not None:
            raise ImageError(
                f"{wanted} ({found_id[:19]}) is refused: it has no scan record of its own, and the scan record "
                f"{record_path(earlier[0])} of the same build folder under the earlier id {earlier[0][:19]}, scanned "
                f"{rec.get('scanned')}, lists {count} ({ids}); run knight tools scan to scan this id, rebuild it on a "
                f"fixed base, or write a dated waiver for this image id ({why}; docs/tool-freshness.md)"
            )
        raise ImageError(
            f"{wanted} ({found_id[:19]}) is refused: its scan of {rec.get('scanned')} lists {count} ({ids}); "
            f"rebuild it on a fixed base and run knight tools scan again, or write a dated waiver for this image id "
            f"({why}; docs/tool-freshness.md)"
        )
    if engagement is not None:
        audit.append(engagement, WAIVER, {"image": wanted, "image_id": found_id, "findings": len(found), "scanned": rec.get("scanned"),
                                          "expires": applied["expires"], "reason": applied["reason"], "waiver_sha256": applied["sha256"]})


# --- the images knight-net loads -----------------------------------------------------------------
# knight-net builds nothing and fetches nothing while it runs, so every image a call there can run is made ready on the
# lanes daemon, saved to a folder by `knight net images export`, and loaded by sandbox/vm/knight-net.sh build, which checks
# each tar against the manifest line written here before it loads it.

# The manifest's name in the export folder, as sandbox/vm/knight-net.sh load reads it.
NET_MANIFEST = "manifest"
# A tar's name as sandbox/vm/knight-net.sh load accepts it: one plain file name ending in .tar.
NET_TAR = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.tar")


@dataclass(frozen=True)
class NetRow:
    """One manifest line: the tar's SHA-256 and file name, the image it holds and that image's id."""

    sha256: str
    file: str
    image: str
    image_id: str

    def line(self) -> str:
        return f"{self.sha256}  {self.file}  {self.image_id}\n"


# The lab page a disguised crawl's live proof reads on knight-net (lab/botcheck, lab.BOTCHECK_IMAGE).
NET_LAB_PAGE = "botcheck"
# The switch the live lab tests run under: only with it set does the export carry the lab page, so a host that runs no
# lab test never builds or ships the lab's bot check image.
NET_LAB_SWITCH = "KNIGHT_LAB_TESTS"
# The longest a lab image's build on the lanes daemon may take before it is refused.
LAB_BUILD_SECONDS = 1800


def lab_ref(name: str) -> str:
    """The tag a lab image of `name` has, as lab/compose.yaml's build gives it."""
    return f"knight-lab-{name}:local"


def net_images(root: Path | None = None, lab: bool | None = None) -> list[tuple[str, str]]:
    """Every image a call on knight-net can run, read from the profiles: ("build", folder) for one Knight builds,
    ("image", reference) for one pinned by digest. Each web profile's and each identity exploit class profile's,
    the resolver's (binding.RESOLVER) for such a profile with no resolve_argv of its own, the recording relay's
    (relaycall.FOLDER) once a web profile maps pages, the egress guard's, and the out-of-memory (OOM) holder's (OOM-FC), each once, in that order. ("lab", name) is a lab
    page a profile's live proof reads there, built on the lanes daemon (the bot check page once a profile names a
    disguised parser), and only while NET_LAB_SWITCH is set to 1; `lab`, when
    given, says it in place of the switch, so a reader such as doctor answers the same whatever the switch."""
    with_lab = os.environ.get(NET_LAB_SWITCH) == "1" if lab is None else lab
    # Imported here: binding imports this module, and profile is read only for the export.
    from knight import binding, profile, relaycall

    found: list[tuple[str, str]] = []

    def add(prof: profile.Profile) -> None:
        entry = ("build", prof.data["build"]) if "build" in prof.data else ("image", prof.data["image"])
        if entry not in found:
            found.append(entry)

    # Every web profile, and each identity profile of exploit class, which runs on knight-net alone; an
    # identity profile below exploit runs on the lanes daemon, so its image is not loaded into the VM.
    for lane, only in (("web", None), ("identity", "exploit")):
        for path in sorted(((root or repo_root()) / "profiles" / lane).glob("*.yaml")):
            tool, _, rest = path.name.removesuffix(".yaml").partition(".")
            prof = profile.load(lane, tool, root, rest or None)
            if only is not None and prof.tool_class != only:
                continue
            add(prof)
            if "resolve_argv" not in prof.data:
                add(profile.load(*binding.RESOLVER, root))
            # A browser map runs on knight-net alone, behind its relay, so
            # the export needs the relay's image installed, as it needs every web tool's.
            if profile.behind_relay(prof) and ("build", relaycall.FOLDER) not in found:
                found.append(("build", relaycall.FOLDER))
            # The disguised crawl's live proof runs on knight-net against the lab's bot check page, and knight-net builds
            # no image, so the export carries the page's lab image too: kind "lab", built on the lanes
            # daemon from lab/<name> and tagged knight-lab-<name>:local, as compose tags it.
            if prof.data.get("parser") in profile.DISGUISED_PARSERS and with_lab and ("lab", NET_LAB_PAGE) not in found:
                found.append(("lab", NET_LAB_PAGE))
    if ("build", "guard") not in found:
        found.append(("build", "guard"))
    # OOM-FC: every call that carries an id runs its tool under a holder of its own, so the holder image is built and
    # exported for the daemon too (src/knight/container.py Docker._holder_start).
    if ("build", "holder") not in found:
        found.append(("build", "holder"))
    return found


def build_lab_image(name: str, root: Path | None = None, *, daemon: daemons.Daemon) -> str:
    """Build the lab image of lab/<name> on the lanes `daemon` with plain docker build, tagged as compose tags it, and
    return its tag; ImageError when the build fails or the image is not there after it."""
    ref = lab_ref(name)
    folder = (root or repo_root()) / "lab" / name
    try:
        proc = subprocess.run(daemon.argv("build", "--tag", ref, str(folder)), env=daemon.env(), capture_output=True,
                              text=True, timeout=LAB_BUILD_SECONDS, check=False)
    except subprocess.TimeoutExpired as exc:  # A build that hangs is refused in fixed words
        raise ImageError(f"the lab image {ref} did not build on {daemon.name} in {LAB_BUILD_SECONDS} seconds") from exc
    if proc.returncode != 0 or image_id(ref, daemon=daemon) is None:
        raise ImageError(f"the lab image {ref} did not build on {daemon.name} from {folder}")
    return ref


# --- the images knight-re loads ---------------------------------------------------------
# knight-re builds nothing either, so its images take knight-net's road: made ready on the lanes daemon, saved by
# `knight re images export` into knight-re-images beside LIMA_HOME, with a manifest in knight-net's form, and loaded by
# sandbox/vm/knight-re.sh build with knight-net's load, word for word but for the names. The words each VM's refusals use.
VM_WORDS = {
    "knight-net": ("knight net images export", "sandbox/vm/knight-net.sh build"),
    "knight-re": ("knight re images export", "sandbox/vm/knight-re.sh build"),
}


def re_images(root: Path | None = None) -> list[tuple[str, str]]:
    """Every image a call on knight-re can run: ("build", folder) for each reverse engineering profile's, once each, in
    the order of the profile files. ImageError for a profile that names a pinned image, which profile.validate refuses
    first (milestone M7): a pinned image is used by its
    registry digest, and nothing shows yet that knight-re's daemon keeps that digest for an image it loaded from a tar
    (docs/runtime.md, section 9). No egress guard and no holder: a reverse engineering call has no network, and how
    its memory verdict is told on knight-re is set by the maintainer."""
    # Imported here, as net_images imports it: profile is read only for the export.
    from knight import profile

    found: list[tuple[str, str]] = []
    folder = (root or repo_root()) / "profiles" / "re"
    for path in sorted(folder.glob("*.yaml")):
        tool, _, rest = path.name.removesuffix(".yaml").partition(".")
        prof = profile.load("re", tool, root, rest or None)
        if "build" not in prof.data:
            raise ImageError(f"profiles/re/{path.name} names a pinned image, and only images Knight builds from a folder reach knight-re")
        entry = ("build", prof.data["build"])
        if entry not in found:
            found.append(entry)
    return found


def net_images_folder() -> Path:
    """Where `knight net images export` writes by default and sandbox/vm/knight-net.sh build reads: beside LIMA_HOME, in its
    resolved parent, as the load derives it, since Lima reads every folder under LIMA_HOME as an instance. ImageError,
    naming the folder, when that parent is /, missing, not the user's own or writable by its group or by everyone, as
    the load refuses it."""
    return _images_folder("knight-net")


def re_images_folder() -> Path:
    """Where `knight re images export` writes by default and sandbox/vm/knight-re.sh build reads, knight-re-images beside
    LIMA_HOME, refused as `net_images_folder` refuses knight-net's."""
    return _images_folder("knight-re")


def _images_folder(vm: str) -> Path:
    """`<vm>-images` in LIMA_HOME's resolved parent, or ImageError naming it when that parent may not hold it."""
    parent = confine.lima_home().resolve().parent
    folder = parent / f"{vm}-images"
    problem = _parent_problem(parent)
    if problem:
        raise ImageError(f"{folder} is refused: {problem}")
    return folder


def _parent_problem(parent: Path) -> str | None:
    """Why LIMA_HOME's resolved parent may not hold the export folder, or None."""
    if parent == parent.parent:
        return f"LIMA_HOME's parent is {parent}, the top of the disk"
    try:
        st = parent.stat()
    except OSError as exc:
        return f"cannot read LIMA_HOME's parent {parent}: {exc.strerror}"
    if st.st_uid != os.geteuid():
        return f"LIMA_HOME's parent {parent} is not yours"
    # Another account that may write the parent could make the export folder there first.
    if st.st_mode & 0o022:
        return f"LIMA_HOME's parent {parent} is writable by its group or by everyone"
    return None


def _folder_problem(folder: Path) -> str | None:
    """Why the export folder that exists at `folder` may not be written or read, or None: the build trusts the manifest
    in it, so nobody but the operator may have placed it or be able to change what it holds."""
    try:
        st = os.lstat(folder)
    except OSError as exc:
        return f"cannot read it: {exc.strerror}"
    if stat.S_ISLNK(st.st_mode):
        return "it is a symbolic link"
    if not stat.S_ISDIR(st.st_mode):
        return "it is not a folder"
    if st.st_uid != os.geteuid():
        return "it is not yours"
    if st.st_mode & 0o022:
        return "it is writable by its group or by everyone"
    return None


def _file_problem(path: Path) -> str | None:
    """Why the manifest or a tar that exists at `path` may not be trusted, or None: the build trusts the manifest, and
    hashes each tar in one pass and loads it in the next, so each is held as the folder is, the operator's own file
    that nobody else may change. A path that is not a plain file is left to the caller's word for a missing one."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        return f"cannot read it: {exc.strerror}"
    if stat.S_ISLNK(st.st_mode):
        return "it is a symbolic link"
    if not stat.S_ISREG(st.st_mode):
        return None
    if st.st_uid != os.geteuid():
        return "it is not yours"
    if st.st_mode & 0o022:
        return "it is writable by its group or by everyone"
    return None


def _inside(folder: Path, home: Path) -> bool:
    """True when `folder` is the resolved `home` or lies under it, by its text or on the disk: any folder on the way to
    `folder` that exists and is `home` itself under another spelling counts, such as a name in another case on a disk
    that folds case, or a path through a firmlink or a bind, which resolving does not undo. ImageError, naming
    LIMA_HOME, when `home` cannot be read, since no folder on the way can then be told apart from it."""
    resolved = folder.resolve()
    if resolved.is_relative_to(home):
        return True
    try:
        mark = os.stat(home)
    except OSError as exc:
        raise ImageError(f"{folder} is refused: cannot read LIMA_HOME {home}: {exc.strerror}, so the export cannot tell "
                         "whether the folder is inside it") from exc
    for step in (resolved, *resolved.parents):
        try:
            if os.path.samestat(os.stat(step), mark):
                return True
        except OSError:
            continue
    return False


def _net_file(image: str) -> str:
    """The tar's file name for `image`: its reference with every character a file name may not hold made a hyphen."""
    name = re.sub(r"[^A-Za-z0-9._-]", "-", image).lstrip("._-") + ".tar"
    if not NET_TAR.fullmatch(name):
        raise ImageError(f"no tar file name can be made for {image}")
    return name


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def net_refs(root: Path | None = None, lab: bool | None = None) -> dict[str, str]:
    """The tar file name `export_net` gives each image of `net_images`, and the image it holds as a call names it: a
    build folder's tag at the hash its folder and the machine lock give now, as `ensure` names it, and a pinned image's
    reference. No daemon is asked, so doctor maps knight-net's manifest back to the images a call runs."""
    return {file: ref for file, (ref, _) in _ref_rows(net_images(root, lab), root).items()}


def re_refs(root: Path | None = None) -> dict[str, str]:
    """`net_refs` for knight-re: the tar file name `export_re` gives each image of `re_images`, and the tag a call names
    it by (milestone M7), so doctor's re images row maps knight-re's manifest back to the images a call runs."""
    return {file: ref for file, (ref, _) in re_ref_rows(root).items()}


def re_ref_rows(root: Path | None = None) -> dict[str, tuple[str, str]]:
    """`re_refs`, each tag with how exec_sha256 names its image (build_ref): what a tool of others' install record is
    held to (supply.installed_refusal), as `_re_loaded` holds a call's own image."""
    rows: dict[str, tuple[str, str]] = {}
    for file, (ref, bound) in _ref_rows(re_images(root), root).items():
        if bound is None:
            # re_images names build folders alone; a pinned image is refused there first.
            raise ImageError(f"{ref} is a pinned image, and only images Knight builds from a folder reach knight-re")
        rows[file] = (ref, bound)
    return rows


def _ref_rows(listed: list[tuple[str, str]], root: Path | None) -> dict[str, tuple[str, str | None]]:
    """Each image of `listed` by the tar file name the export gives it: the tag a call names it by, and for a build
    folder its build_ref (None for a pinned image or a lab image), with no daemon asked."""
    rows: dict[str, tuple[str, str | None]] = {}
    for kind, name in listed:
        if kind == "build":
            try:
                lock = supply.effective_lock(name, root)
            except supply.LockError as exc:
                raise NotInstalled(supply.untrusted(exc)) from exc
            full = source_sha256(name, root, lock=lock)
            rows[_net_file(f"knight-{name}:{full[:16]}")] = (f"knight-{name}:{full[:16]}", build_ref(name, full))
        elif kind == "lab":
            rows[_net_file(lab_ref(name))] = (lab_ref(name), None)
        else:
            rows[_net_file(name)] = (name, None)
    return rows


def read_net_manifest(folder: Path | None = None) -> list[tuple[str, str, str]]:
    """Each line of the manifest in `folder` as (SHA-256, tar file, image id), read as sandbox/vm/knight-net.sh load reads it;
    ImageError when the folder is a link, not a folder or not only the operator's, when the manifest is missing,
    empty, or holds a line the load would refuse, and when the manifest or a tar it names that is there is a link, not
    the operator's or writable by its group or by everyone. A tar that is not there is left to the load."""
    return _read_manifest(folder or net_images_folder(), "knight-net")


def read_re_manifest(folder: Path | None = None) -> list[tuple[str, str, str]]:
    """Each line of knight-re's manifest, read and refused as `read_net_manifest` reads knight-net's, since
    sandbox/vm/knight-re.sh load is knight-net's load under knight-re's names."""
    return _read_manifest(folder or re_images_folder(), "knight-re")


def _read_manifest(folder: Path, vm: str) -> list[tuple[str, str, str]]:
    """The manifest in `folder` as `read_net_manifest` says, its refusals naming `vm`'s export and build."""
    command, build = VM_WORDS[vm]
    if os.path.lexists(folder):
        problem = _folder_problem(folder)
        if problem:
            raise ImageError(f"{folder} is refused: {problem}")
    manifest = folder / NET_MANIFEST
    if not manifest.is_symlink() and not manifest.is_file():
        raise ImageError(f"{manifest} is missing; run {command}, then {build}")
    problem = _file_problem(manifest)
    if problem:
        raise ImageError(f"{manifest} is refused: {problem}")
    try:
        text = manifest.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ImageError(f"cannot read {manifest}: {exc}") from exc
    rows: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        fields = line.split()
        if (len(fields) != 3 or not re.fullmatch(r"[0-9a-f]{64}", fields[0]) or not NET_TAR.fullmatch(fields[1])
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", fields[2])):
            raise ImageError(f"{manifest} holds a line {build} refuses: {(parse.clean(line) or '')[:120]!r}")
        tar = folder / fields[1]
        problem = _file_problem(tar) if os.path.lexists(tar) else None
        if problem:
            raise ImageError(f"{tar} is refused: {problem}")
        rows.append((fields[0], fields[1], fields[2]))
    if not rows:
        raise ImageError(f"{manifest} names no image; run {command}, then {build}")
    return rows


def export_net(folder: Path | None = None, *, daemon: daemons.Daemon, root: Path | None = None) -> list[NetRow]:
    """Save every image of `net_images` from the lanes `daemon` into `folder`, then write its manifest; the rows.

    Each image is made ready as a call would make it first (`ensure`): Knight's own folders are built when the daemon
    lacks them, a third-party tool not installed refuses with NotInstalled, and a pinned image must already be on the
    daemon, since nothing is pulled here. Only then is anything saved, so a refusal writes no tar and no manifest.
    Each tar is saved by `docker save` through `daemon`, owner-only, and its image's id is read before and after the
    save, so a tag moved meanwhile refuses. The manifest replaces the old one last, owner-only. Refused on knight-net
    and knight-re, whose images are not the lanes daemon's, for a folder inside LIMA_HOME, which Lima would list as a
    broken instance, checked again once the folder is made, for a LIMA_HOME it cannot read, and for a folder that is
    a link, not a folder, or not only the operator's to write.
    """
    return _export_images("knight-net", folder, daemon=daemon, root=root)


def export_re(folder: Path | None = None, *, daemon: daemons.Daemon, root: Path | None = None) -> list[NetRow]:
    """Save every image of `re_images` from the lanes `daemon` into `folder`, by default knight-re-images beside
    LIMA_HOME, then write its manifest; the rows. Made ready, saved and refused as `export_net` does for knight-net,
    and refused, writing nothing, while no reverse engineering profile names an image."""
    return _export_images("knight-re", folder, daemon=daemon, root=root)


def _export_images(vm: str, folder: Path | None, *, daemon: daemons.Daemon, root: Path | None) -> list[NetRow]:
    """`export_net` for `vm`, knight-net or knight-re: its image list, its default folder and its command's words."""
    # Imported here: paths imports anchor, which the image functions above never need.
    from knight import paths

    command = VM_WORDS[vm][0]
    if daemon.on_knight_net or daemon.on_knight_re:
        raise ImageError(f"{command} runs on the lanes daemon only, not {daemon.name} at {daemon.host}")
    folder = folder or _images_folder(vm)
    home = confine.lima_home().resolve()
    inside = f"{folder} is inside LIMA_HOME {home}, where Lima reads every folder as an instance; name a folder outside it"
    if _inside(folder, home):
        raise ImageError(inside)
    listed = net_images(root) if vm == "knight-net" else re_images(root)
    if not listed and vm == "knight-re":
        raise ImageError(f"no profile names an image a {vm} call runs, so {command} has nothing to save; nothing was written")
    wanted: list[str] = []
    for kind, name in listed:
        if kind == "build":
            wanted.append(ensure(name, root, daemon=daemon))
        elif kind == "lab":
            # Built here, on the lanes daemon, from its lab folder; knight-net itself builds nothing.
            wanted.append(build_lab_image(name, root, daemon=daemon))
        elif image_id(name, daemon=daemon) is None:
            raise ImageError(f"{name} is not on the lanes daemon {daemon.name}, and {command} pulls nothing; pull it at its digest first")
        else:
            wanted.append(name)
    if folder.is_symlink():
        raise ImageError(f"{folder} is a symbolic link; name a real folder for the export")
    # The folders the mkdir below makes, the leaf first: the folder and every missing one above it.
    made: list[Path] = []
    for step in (folder, *folder.parents):
        if os.path.lexists(step):
            break
        made.append(step)
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise ImageError(f"cannot make the export folder {folder}: {exc}") from exc
    # A folder that was already there is taken only when it is the operator's alone, as the load and doctor take it.
    problem = _folder_problem(folder)
    if problem:
        raise ImageError(f"{folder} is refused: {problem}")
    # Checked again now the folder is there, before any tar or the manifest is written: a folder on the way may have
    # become a link into LIMA_HOME since the first check. Every empty folder this export made is removed, the leaf
    # first, since Lima would list one there as a broken instance.
    if _inside(folder, home):
        for step in made:
            with contextlib.suppress(OSError):
                step.rmdir()
        raise ImageError(inside)
    env = daemon.env()
    rows: list[NetRow] = []
    for image in wanted:
        before = image_id(image, daemon=daemon)
        if before is None:
            raise ImageError(f"the lanes daemon {daemon.name} has no image {image} after it was made ready")
        fd, name = tempfile.mkstemp(dir=folder, prefix=".export-", suffix=".tar")
        os.close(fd)
        tmp = Path(name)
        try:
            try:
                # No observe.in_flight here: an export runs outside any call.
                proc = subprocess.run(daemon.argv("save", "--output", str(tmp), image), capture_output=True, text=True,
                                      errors="replace", timeout=BUILD_SECONDS, check=False, env=env)
            except subprocess.TimeoutExpired as exc:
                raise ImageError(f"docker save {image} took longer than {BUILD_SECONDS} seconds") from exc
            if proc.returncode != 0:
                lines = proc.stderr.strip().splitlines()
                raise ImageError(f"docker save {image} failed: {(parse.clean(lines[-1]) if lines else None) or 'no reason given'}")
            os.chmod(tmp, 0o600)
            sha = _sha256_file(tmp)
            after = image_id(image, daemon=daemon)
            if after != before:
                raise ImageError(f"{image} moved from {before[:19]} to {str(after)[:19]} while it was saved; export again")
            file = _net_file(image)
            os.replace(tmp, folder / file)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        rows.append(NetRow(sha256=sha, file=file, image=image, image_id=before))
    paths.replace_private(folder / NET_MANIFEST, "".join(row.line() for row in rows).encode())
    return rows
