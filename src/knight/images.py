"""Images Knight builds from folders in this repository.

A tool profile can name `build: <folder>` instead of a pinned image. Knight
builds that folder with Docker the first time it is needed and tags it
`knight-<folder>:<hash>`, where the hash covers every file in the folder, so
a changed Dockerfile, script or lock file always gives a new image and an old
build is never reused by mistake. The folder pins its own base image by
digest and its packages by hash; `knight tools build` builds every one ahead
of time. The egress guard is built the same way. Each image is looked up and
built on the daemon the caller names (daemons.py), the one its containers
will run on; nothing is built on knight-re until slice 3.6's bake path.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

from knight import daemons
from knight.gate import repo_root

FOLDER = re.compile(r"[a-z0-9_-]+")
BUILD_SECONDS = 1800


class ImageError(Exception):
    """The folder is missing or unsafe, or Docker could not build it."""


def _folder(name: str, root: Path | None = None) -> Path:
    if not FOLDER.fullmatch(name):
        raise ImageError(f"build folder {name!r} must be one folder name")
    path = (root or repo_root()) / name
    if path.is_symlink():
        raise ImageError(f"build folder {name} is a symbolic link; make it a real folder in the repository")
    if not (path / "Dockerfile").is_file():
        raise ImageError(f"build folder {name} has no Dockerfile; add one, or fix `build` in the profile")
    return path


def source_sha256(name: str, root: Path | None = None) -> str:
    """The hash of every file Docker reads from the folder, with its path. Symbolic links and cached bytecode are refused."""
    path = _folder(name, root)
    digest = hashlib.sha256()
    for f in sorted(path.rglob("*")):
        if "__pycache__" in f.parts or f.name == ".dockerignore":
            raise ImageError(f"build folder {name} holds {f.relative_to(path)}; Docker would read files the hash leaves out, so delete it")
        if f.is_symlink():
            raise ImageError(f"build folder {name} holds a symbolic link, {f.relative_to(path)}; replace it with a real file so the hash covers what Docker reads")
        if f.is_file():
            digest.update(str(f.relative_to(path)).encode() + b"\0" + f.read_bytes() + b"\0")
    return digest.hexdigest()


def tag(name: str, root: Path | None = None) -> str:
    """`knight-<folder>:<first 16 hex of the folder hash>`; the full hash goes in the image's `knight.src` label."""
    return f"knight-{name}:{source_sha256(name, root)[:16]}"


def ensure(name: str, root: Path | None = None, *, daemon: daemons.Daemon) -> str:
    """The image tag for this folder, building it first if `daemon` does not have it.

    Raises daemons.DaemonError when no docker command line can be found.
    """
    if daemon.on_knight_re:
        # BuildKit fetches whatever token URL a hostile registry names, and VM root controls knight-re's daemon.
        raise ImageError("image builds on knight-re wait for the bake path (slice 3.6); docs/runtime.md section 7")
    full = source_sha256(name, root)
    wanted = f"knight-{name}:{full[:16]}"
    # A local image under this tag counts only if its label carries the full hash, so a short-tag collision or
    # a stale build is rebuilt. Anyone who can run Docker here can still plant an image with a matching label;
    # Docker access is root on this machine, which the threat model treats as already compromised.
    env = daemon.env()
    try:
        have = subprocess.run(daemon.argv("image", "inspect", "--format", "{{index .Config.Labels \"knight.src\"}}", wanted), capture_output=True, text=True, timeout=daemons.INSPECT_SECONDS, check=False, env=env)
    except subprocess.TimeoutExpired as exc:
        raise ImageError(f"inspecting {wanted} took longer than {daemons.INSPECT_SECONDS} seconds; check that the Docker daemon answers, then run knight doctor") from exc
    if have.returncode != 0 or have.stdout.strip() != full:
        try:
            built = subprocess.run(daemon.argv("build", "-q", "--label", f"knight.src={full}", "-t", wanted, str(_folder(name, root))), capture_output=True, text=True, timeout=BUILD_SECONDS, check=False, env=env)
        except subprocess.TimeoutExpired as exc:
            raise ImageError(f"building {name} took longer than {BUILD_SECONDS} seconds; check network access to the base image registry, then run knight tools build") from exc
        if built.returncode != 0:
            raise ImageError(f"cannot build {name}: {built.stderr.strip()[-300:]}; run docker build on the folder for the full log")
    return wanted
