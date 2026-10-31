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

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from knight import approval, audit, daemons
from knight.gate import repo_root

FOLDER = re.compile(r"[a-z0-9_-]+")
BUILD_SECONDS = 1800
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
# The levels a fixable finding refuses an image at: scripts/tool_freshness.py SEVERITIES, which the daily scan reports.
SEVERITIES = ("Critical", "High")
# The audit chain entry an applied waiver writes; decision.NO_FACT lists it.
WAIVER = "image_waiver"
# A clean scan record older than this many days misses advisories published since, so it is stale.
SCAN_MAX_DAYS = 14
# The audit chain entry a call on a stale clean record writes; decision.NO_FACT lists it.
STALE = "image_scan_stale"
# The first bytes of every folder hash. Its version names the length-prefixed encoding, which keeps these hashes
# apart from those of the older NUL-separated one.
TREE = b"knight-tree/2\n"


class ImageError(Exception):
    """The folder is missing or unsafe, or Docker could not build it."""


class SourceMoved(ImageError):
    """The folder no longer hashes to the one a call's exec_sha256 bound (binding.py), so nothing is built for it."""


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
    return _tree_sha256(name, _folder(name, root))


def _tree_sha256(name: str, path: Path) -> str:
    """Each file's path and content go in with their lengths as 8-byte prefixes, after the TREE tag, so no bytes in a
    file can stand for another file's path or content, and two different folders never give the same bytes to hash."""
    digest = hashlib.sha256(TREE)
    for f in sorted(path.rglob("*")):
        if "__pycache__" in f.parts or f.name == ".dockerignore":
            raise ImageError(f"build folder {name} holds {f.relative_to(path)}; Docker would read files the hash leaves out, so delete it")
        if f.is_symlink():
            raise ImageError(f"build folder {name} holds a symbolic link, {f.relative_to(path)}; replace it with a real file so the hash covers what Docker reads")
        if f.is_file():
            rel, content = str(f.relative_to(path)).encode(), f.read_bytes()
            digest.update(len(rel).to_bytes(8, "big") + rel + len(content).to_bytes(8, "big") + content)
    return digest.hexdigest()


def build_ref(name: str, full: str) -> str:
    """`build:<folder>@<full hash>`: how exec_sha256 names an image Knight builds from a folder (binding.py)."""
    return f"build:{name}@{full}"


def tag(name: str, root: Path | None = None) -> str:
    """`knight-<folder>:<first 16 hex of the folder hash>`; the full hash goes in the image's `knight.src` label."""
    return f"knight-{name}:{source_sha256(name, root)[:16]}"


def ensure(name: str, root: Path | None = None, *, daemon: daemons.Daemon, engagement: str | None = None, bound: str | None = None) -> str:
    """The image tag for this folder, building it first if `daemon` does not have it, and refusing it when its
    scan record lists a fixable Critical or High finding that no waiver covers (`vet`).

    A waiver applied for a call is written to `engagement`'s audit chain. `bound` is as for `ready`. Raises
    daemons.DaemonError when no docker command line can be found.
    """
    wanted = ready(name, root, daemon=daemon, bound=bound)
    vet(wanted, daemon=daemon, engagement=engagement)
    return wanted


def ready(name: str, root: Path | None = None, *, daemon: daemons.Daemon, bound: str | None = None) -> str:
    """The image tag for this folder, building it first if `daemon` does not have it; no scan record is read.

    `bound` is the image as a call's exec_sha256 names it (`build_ref`). When the folder hashes to anything else now,
    it changed after the hash was taken, and SourceMoved is raised before Docker is asked anything, so an approval or
    a standing entry over one folder never builds or runs another. A build reads a private copy of the folder whose
    own hash is the one checked and the one in the image's label, so an edit saved after the check is never built
    under the checked hash: one that reached the copy refuses with SourceMoved, and one after it is not read.
    """
    if daemon.on_knight_re:
        # BuildKit fetches whatever token URL a hostile registry names, and VM root controls knight-re's daemon.
        raise ImageError("image builds on knight-re wait for the bake path (slice 3.6); docs/runtime.md section 7")
    full = source_sha256(name, root)
    if bound is not None and build_ref(name, full) != bound:
        raise SourceMoved(f"build folder {name} changed after the call's exec_sha256 was taken: it hashes to {full[:12]} now, and the call is bound to {bound}; nothing was built or run, so run the call again, and sign it again if it needs a signature")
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
        _build(name, root, full, wanted, daemon, env)
    return wanted


def _build(name: str, root: Path | None, full: str, wanted: str, daemon: daemons.Daemon, env: dict[str, str]) -> None:
    """Build `wanted` from a private copy of the folder, once the copy hashes to `full`, the hash its tag and label name."""
    with tempfile.TemporaryDirectory(prefix="knight-build-") as tmp:
        copy = Path(tmp) / name
        try:
            # Links are copied as links, so the copy's hash refuses them as the folder's does.
            shutil.copytree(_folder(name, root), copy, symlinks=True)
        except OSError as exc:
            raise ImageError(f"cannot copy build folder {name} to build it: {exc}") from exc
        copied = _tree_sha256(name, copy)
        if copied != full:
            raise SourceMoved(f"build folder {name} changed after its hash was taken: the copy Knight builds from hashes to {copied[:12]}, not {full[:12]}; nothing was built or run, so run the call again, and sign it again if it needs a signature")
        try:
            built = subprocess.run(daemon.argv("build", "-q", "--label", f"knight.src={copied}", "-t", wanted, str(copy)), capture_output=True, text=True, timeout=BUILD_SECONDS, check=False, env=env)
        except subprocess.TimeoutExpired as exc:
            raise ImageError(f"building {name} took longer than {BUILD_SECONDS} seconds; check network access to the base image registry, then run knight tools build") from exc
    if built.returncode != 0:
        raise ImageError(f"cannot build {name}: {built.stderr.strip()[-300:]}; run docker build on the folder for the full log")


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


def image_id(wanted: str, *, daemon: daemons.Daemon) -> str | None:
    """The id `daemon` gives the image `wanted`, or None when it has no such image."""
    try:
        have = subprocess.run(daemon.argv("image", "inspect", "--format", "{{.Id}}", wanted), capture_output=True, text=True, timeout=daemons.INSPECT_SECONDS, check=False, env=daemon.env())
    except subprocess.TimeoutExpired as exc:
        raise ImageError(f"inspecting {wanted} took longer than {daemons.INSPECT_SECONDS} seconds; check that the Docker daemon answers, then run knight doctor") from exc
    if have.returncode != 0:
        return None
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


def stale(rec: dict[str, Any], now: datetime | None = None) -> bool:
    """Whether the record was made more than SCAN_MAX_DAYS ago, or names no time it was made."""
    scanned = _moment(rec.get("scanned"))
    return scanned is None or (now or datetime.now(UTC)) - scanned > timedelta(days=SCAN_MAX_DAYS)


def waiver(image_id: str, now: datetime | None = None) -> tuple[dict[str, Any] | None, str]:
    """The waiver for this image id when it applies now, with the hash of its file; otherwise None and why not."""
    path = waiver_path(image_id)
    if not path.exists():
        return None, f"no waiver at {path}"
    try:
        raw = path.read_bytes()
        body = json.loads(raw)
    except (OSError, ValueError):
        return None, f"the waiver {path} cannot be read as JSON"
    if not isinstance(body, dict):
        return None, f"the waiver {path} is not a JSON object"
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


def vet(wanted: str, *, daemon: daemons.Daemon, engagement: str | None = None) -> None:
    """Refuse the image `wanted` when its newest scan record lists a fixable Critical or High finding, unless a
    waiver bound to its id applies now; a waiver applied for a call goes into `engagement`'s audit chain.

    An image with no scan record passes, as every image did before scans were kept, and knight doctor names it.
    So does one whose clean record is older than SCAN_MAX_DAYS; the call writes that to `engagement`'s chain.
    """
    if not _any_record():
        return  # nothing was ever scanned here, so no record can name this image
    found_id = image_id(wanted, daemon=daemon)
    if found_id is None:
        raise ImageError(f"the Docker daemon has no image {wanted} after it was built or found; run knight tools build")
    rec = scan_record(found_id)
    if rec is None:
        return
    found = flagged(rec)
    if not found:
        # A stale clean record is no worse than none, so the call runs, and its chain says the scan was old.
        if engagement is not None and stale(rec):
            audit.append(engagement, STALE, {"image": wanted, "image_id": found_id, "scanned": rec.get("scanned"),
                                             "max_days": SCAN_MAX_DAYS})
        return
    applied, why = waiver(found_id)
    count = f"{len(found)} fixable Critical or High finding{'' if len(found) == 1 else 's'}"
    if applied is None:
        ids = ", ".join(f["id"] for f in found[:5]) + (", and more" if len(found) > 5 else "")
        raise ImageError(
            f"{wanted} ({found_id[:19]}) is refused: its scan of {rec.get('scanned')} lists {count} ({ids}); "
            f"rebuild it on a fixed base and run knight tools scan again, or write a dated waiver for this image id "
            f"({why}; docs/tool-freshness.md)"
        )
    if engagement is not None:
        audit.append(engagement, WAIVER, {"image": wanted, "image_id": found_id, "findings": len(found), "scanned": rec.get("scanned"),
                                          "expires": applied["expires"], "reason": applied["reason"], "waiver_sha256": applied["sha256"]})
