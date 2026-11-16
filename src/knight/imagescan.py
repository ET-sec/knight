"""`knight tools scan`: scan the images Knight builds with Grype, and keep what it finds where a run can read it.

The daily freshness workflow scans every image too, but its report is a CI
artifact and an issue, which a run on this machine cannot read. This scan
writes `$KNIGHT_HOME/freshness/<hex>.json` for the image's id, and
images.ensure reads that record before every call (images.vet).

Grype is pinned by version and by the SHA-256 of its release archive, as
.github/workflows/tool-freshness.yml pins it. Knight downloads the archive
for this machine once into `$KNIGHT_HOME/tools/`, checks its hash every time
before it takes the binary out of it, and never runs a Grype from PATH. The
image is handed to Grype as an archive that Knight's own daemon saves
(daemons.py), so Grype reads the image with this id, whatever daemon the
shell's Docker variables would pick. The scan itself, its fixable Critical
and High rows and the record's fields come from scripts/tool_freshness.py
(`local_record`), the code the daily scan runs, so this command runs from a
clone of the repository. Grype runs under `$KNIGHT_HOME/grype` with a config
Knight writes, never in the folder the command is typed in.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import platform
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

from knight import daemons, images, paths, supply

GRYPE_VERSION = "0.121.0"
# The SHA-256 of each release archive, from the release's checksums file; linux_amd64 is the one the workflow pins.
GRYPE_SHA256 = {
    "darwin_amd64": "27eef17e42f0340af6582cdbc33ad18faf9f601c613ab81d2e1658a94cbc357f",
    "darwin_arm64": "7be39d3a0428c664ce0183e4aba31ed9accffce9eda7e7f6fa84e9c512285f27",
    "linux_amd64": "64e07133d3486115de647a66581461dccf5c732748a0a3119077395565f15519",
    "linux_arm64": "86f570f75ca947ea3dd6486309232bcff6d78e44ba081ae75ab14eab72be3dae",
}
URL = "https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_{platform}.tar.gz"
FETCH_SECONDS = 120
MAX_ARCHIVE = 200 * 1024 * 1024
SAVE_SECONDS = 900
ARCH = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}


def platform_name() -> str:
    """This machine's release name, such as darwin_arm64; one Grype does not ship is an ImageError."""
    name = f"{sys.platform}_{ARCH.get(platform.machine().lower(), platform.machine().lower())}"
    if name not in GRYPE_SHA256:
        raise images.ImageError(f"Knight pins Grype for {', '.join(sorted(GRYPE_SHA256))}, not {name}")
    return name


def _tools_dir() -> Path:
    return images.home() / "tools"


def grype_path() -> Path:
    return _tools_dir() / f"grype-{GRYPE_VERSION}" / "grype"


def scanner_home() -> Path:
    """`$KNIGHT_HOME/grype`, owner-only: the scanner home every scan here runs Grype in. It keeps Grype's database in
    its db folder; each Grype run gets an empty working folder, HOME and config of its own under it, so the folder the
    command is typed in, the operator's HOME and their Grype cache are never read (scripts/tool_freshness.py
    _grype_run)."""
    return paths.private_dir(images.home() / "grype")


def _download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=FETCH_SECONDS) as reply:  # the default context verifies the certificate
        data: bytes = reply.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE:
        raise images.ImageError(f"the Grype download {url} is larger than {MAX_ARCHIVE} bytes")
    return data


def _write(path: Path, data: bytes, mode: int) -> None:
    """Replace `path` with `data`, owner-only, through a new file beside it, so a reader never sees half a file."""
    paths.private_dir(path.parent)
    tmp = path.with_name(f".{path.name}.{os.getpid()}")
    tmp.unlink(missing_ok=True)
    paths.write_private(tmp, data)
    tmp.chmod(mode)
    os.replace(tmp, path)


def grype() -> str:
    """The pinned Grype binary, taken out of its release archive after the archive's SHA-256 is checked."""
    name = platform_name()
    archive = _tools_dir() / f"grype_{GRYPE_VERSION}_{name}.tar.gz"
    data = archive.read_bytes() if archive.is_file() else b""
    if hashlib.sha256(data).hexdigest() != GRYPE_SHA256[name]:
        url = URL.format(version=GRYPE_VERSION, platform=name)
        data = _download(url)
        got = hashlib.sha256(data).hexdigest()
        if got != GRYPE_SHA256[name]:
            raise images.ImageError(f"the Grype download {url} has SHA-256 {got}, not the pinned {GRYPE_SHA256[name]}; nothing was kept")
        _write(archive, data, 0o600)
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            member = tar.extractfile("grype")
            binary = member.read() if member is not None else b""
    except (tarfile.TarError, KeyError) as exc:
        raise images.ImageError(f"the pinned Grype archive {archive} holds no grype binary: {exc}") from exc
    if not binary:
        raise images.ImageError(f"the pinned Grype archive {archive} holds no grype binary")
    path = grype_path()
    _write(path, binary, 0o700)
    return str(path)


def freshness() -> ModuleType:
    """scripts/tool_freshness.py, the daily scan's own code, loaded from this clone."""
    path = Path(__file__).resolve().parents[2] / "scripts" / "tool_freshness.py"
    if not path.is_file():
        raise images.ImageError("knight tools scan runs the daily scan's code in scripts/tool_freshness.py; run it from a clone of the repository")
    spec = importlib.util.spec_from_file_location("knight_tool_freshness", path)
    if spec is None or spec.loader is None:
        raise images.ImageError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scan(names: list[str], root: Path | None = None, *, daemon: daemons.Daemon,
         skipped: Callable[[str, str], None] | None = None) -> list[tuple[str, dict[str, Any]]]:
    """Build or find each folder's image on `daemon`, scan it by id, and write its record; returns (folder, record) pairs.

    The image is made ready without the scan check (images.ready), so a flagged image can be scanned again. A
    third-party folder's image is never built here: it is scanned under the tag knight tools install recorded, read
    with the machine lock in force (supply.effective_lock), and a folder not installed at that hash, whose image id
    moved since, or whose lock Knight cannot trust, is skipped and handed to `skipped` with the reason, so the folders
    after it are still scanned. A scan that images.not_kept holds back writes nothing: its record comes back with the
    reason under "kept", and the record on disk stays.
    """
    tf = freshness()
    binary = grype()
    out = []
    for name in names:
        try:
            lock = supply.effective_lock(name, root)
            wanted = images.ready(name, root, daemon=daemon, lock=lock)
        except (supply.LockError, images.NotInstalled) as exc:
            # A lock Knight cannot trust skips this folder alone, so guard, osint and replay are still
            # scanned.
            if skipped is not None:
                skipped(name, supply.untrusted(exc) if isinstance(exc, supply.LockError) else str(exc))
            continue
        image_id = images.image_id(wanted, daemon=daemon)
        if image_id is None:
            raise images.ImageError(f"the Docker daemon has no image {wanted} after it was built or found; run knight tools build")
        # The folder hash in the scanned image's own label goes into the record, so a rebuild of the same folder under
        # a new id still finds a refusing scan (images.earlier_refusal). An image with no such label gets no field.
        source = images.source_label(image_id, daemon=daemon)
        with tempfile.TemporaryDirectory(prefix="knight-scan-") as tmp:
            archive = Path(tmp) / "image.tar"
            try:
                saved = subprocess.run(daemon.argv("image", "save", "-o", str(archive), image_id), capture_output=True, text=True, timeout=SAVE_SECONDS, check=False, env=daemon.env())
            except subprocess.TimeoutExpired as exc:
                raise images.ImageError(f"saving {wanted} for its scan took longer than {SAVE_SECONDS} seconds") from exc
            if saved.returncode != 0:
                raise images.ImageError(f"cannot save {wanted} for its scan: {saved.stderr.strip()[-300:]}")
            try:
                record: dict[str, Any] = tf.local_record(f"docker-archive:{archive}", image_id, binary, home=scanner_home())
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                raise images.ImageError(f"the Grype scan of {wanted} failed: {exc}") from exc
        record |= {"image": wanted, "folder": name}
        if source is not None:
            record["source_sha256"] = source
        held = images.not_kept(record)
        if held is not None:
            # The record on disk stays; the scan's own answer is handed back with the reason, and nothing is written.
            out.append((name, record | {"kept": held}))
            continue
        _write(images.record_path(image_id), json.dumps(record, indent=2).encode() + b"\n", 0o600)
        out.append((name, record))
    return out
