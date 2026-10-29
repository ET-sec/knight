"""The one Open Policy Agent (OPA) binary Knight runs: the release it installed and checked by hash.

The gate's answer is only as good as the OPA that computes it, so Knight
never runs an `opa` found on PATH. `knight opa install` puts the pinned
release in `$KNIGHT_HOME/bin/opa-<VERSION>`, owner-only, after checking its
SHA-256 against the table below, copied from the release's own `.sha256`
files. Before every run `verified()` checks the folder and the file again:

- the folder is a real folder, not a symbolic link, owned by this user and
  writable by nobody else;
- the binary is a regular file, not a symbolic link, owned by this user and
  writable by nobody else;
- its SHA-256, read through a descriptor opened with O_NOFOLLOW, is a
  release asset of VERSION for this machine;
- one `version` run reports `Version: <VERSION>`.

The result is kept against the file's (dev, ino, size, mtime_ns, ctime_ns),
so a later run costs one stat while the file is unchanged, and any change
checks it again from the start. Every OPA run gets an empty environment and
a timeout: a policy can read OPA's environment through opa.runtime().

This module is the only one under src/knight that names the binary
(scripts/check_repo.py `check_opa_calls`); every caller builds its command
with `argv`.
"""

from __future__ import annotations

import hashlib
import os
import platform
import secrets
import ssl
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from knight import approval, paths
from knight.scope import ScopeError

VERSION = "1.21.2"
# (sys.platform, machine) to {release asset: SHA-256}, from each asset's .sha256 file in the v1.21.2 release.
# No Windows build is pinned. On darwin_arm64 the static and the plain asset are the same file.
SHA256 = {
    ("darwin", "amd64"): {
        "opa_darwin_amd64": "4bd9627845899723add7d2dae1bdf97407b2c56fc8d4d15895c6de9c3aa64fec",
    },
    ("darwin", "arm64"): {
        "opa_darwin_arm64": "e358121f0d96a41103499d878184e493cc5ab10956f98e835089b9de0ac2de62",
        "opa_darwin_arm64_static": "e358121f0d96a41103499d878184e493cc5ab10956f98e835089b9de0ac2de62",
    },
    ("linux", "amd64"): {
        "opa_linux_amd64": "6cfd797fba23e1ce91f0fabd57c92a8a15d47502c5ac4d603aa31c21e4df5314",
        "opa_linux_amd64_static": "830ab11f61ffec760b5e19db0d7ad02bf037e13f5ef4d665faeaf17632177527",
    },
    ("linux", "arm64"): {
        "opa_linux_arm64": "5a97b4f52196da05d21497e7700074f705f25c1d71aa8d7faa20957b4855ba57",
        "opa_linux_arm64_static": "ed13bb8647b8a81e1f11741dd18babe02aced7a304314bd6bf8007793b6d4ff1",
    },
}
RELEASES = "https://github.com/open-policy-agent/opa/releases/download/"
URL = RELEASES + "v{version}/{asset}"
FETCH_SECONDS = 300
VERSION_SECONDS = 30
MAX_BINARY = 256 * 1024 * 1024
ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


class OpaError(ScopeError):
    """No checked OPA to run. A ScopeError, so every caller that refuses on a gate it cannot ask refuses on this too."""


@dataclass(frozen=True)
class Verified:
    path: Path
    version: str
    platform: str
    asset: str
    sha256: str


# str(path) to the stat key the check passed on, and its result.
_checked: dict[str, tuple[tuple[int, int, int, int, int], Verified]] = {}


def forget() -> None:
    """Drop every kept check, so the next run checks its binary from the start."""
    _checked.clear()


def platform_key() -> tuple[str, str]:
    """This machine as the table keys it: (sys.platform, machine), with x86_64 read as amd64 and aarch64 as arm64."""
    machine = platform.machine().lower()
    return sys.platform, ARCH.get(machine, machine)


def platform_name() -> str:
    return "_".join(platform_key())


def _table() -> dict[str, str]:
    table = SHA256.get(platform_key())
    if not table:
        pinned = ", ".join(sorted("_".join(k) for k in SHA256))
        raise OpaError(f"Knight pins OPA {VERSION} for {pinned}, not {platform_name()}")
    return table


def asset_for(sha256: str) -> str | None:
    """The release asset of VERSION for this machine with this SHA-256, or None."""
    return next((asset for asset, pinned in SHA256.get(platform_key(), {}).items() if pinned == sha256), None)


def download_asset() -> str:
    """The asset `install` downloads: the static build where the release has one, since it needs no system C library."""
    table = _table()
    static = f"opa_{platform_name()}_static"
    return static if static in table else f"opa_{platform_name()}"


def path() -> Path:
    """`$KNIGHT_HOME/bin/opa-<VERSION>`: the only OPA Knight runs."""
    return approval.default_ledger().parent / "bin" / f"opa-{VERSION}"


def _key(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _check_folder(folder: Path) -> None:
    try:
        st = os.lstat(folder)
    except FileNotFoundError:
        raise OpaError(f"no OPA {VERSION} is installed: {folder} does not exist; run knight opa install") from None
    except OSError as exc:
        raise OpaError(f"cannot read {folder}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise OpaError(f"{folder} is a symbolic link; Knight runs OPA only from a folder of its own")
    if not stat.S_ISDIR(st.st_mode):
        raise OpaError(f"{folder} is not a folder; Knight keeps its OPA there")
    if st.st_uid != os.getuid():
        raise OpaError(f"{folder} is owned by another user; Knight runs OPA only from a folder you own")
    if st.st_mode & 0o022:
        raise OpaError(f"{folder} is writable by group or others; run chmod go-w {folder}")


def _check_file(binary: Path) -> os.stat_result:
    try:
        st = os.lstat(binary)
    except FileNotFoundError:
        raise OpaError(f"no OPA {VERSION} is installed at {binary}; run knight opa install") from None
    except OSError as exc:
        raise OpaError(f"cannot read {binary}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise OpaError(f"{binary} is a symbolic link; Knight runs only the OPA file it installed; run knight opa install")
    if not stat.S_ISREG(st.st_mode):
        raise OpaError(f"{binary} is not a regular file; run knight opa install")
    if st.st_uid != os.getuid():
        raise OpaError(f"{binary} is owned by another user; run knight opa install")
    if st.st_mode & 0o022:
        raise OpaError(f"{binary} is writable by group or others; run knight opa install")
    return st


def _hash(binary: Path) -> tuple[str, os.stat_result]:
    """The SHA-256 of the file at `binary`, read through a descriptor that refuses a symbolic link, and its stat."""
    try:
        fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise OpaError(f"cannot open {binary} to check it: {exc}") from exc
    try:
        st = os.fstat(fd)
        digest = hashlib.sha256()
        while chunk := os.read(fd, 1 << 20):
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest(), st


def _version_problem(binary: Path) -> str | None:
    """Why `binary version` does not report VERSION, or None when it does. One run, no environment, a timeout."""
    try:
        proc = subprocess.run([str(binary), "version"], capture_output=True, text=True, timeout=VERSION_SECONDS, check=False, env={})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{binary} version did not run: {exc}"
    lines = [line.strip() for line in proc.stdout.splitlines()]
    if proc.returncode != 0 or f"Version: {VERSION}" not in lines:
        said = lines[0] if lines else proc.stderr.strip() or "nothing"
        return f"{binary} does not report Version: {VERSION} (it said {said!r})"
    return None


def verified() -> Verified:
    """The installed OPA once every check in the module docstring passes; otherwise an OpaError that says why."""
    binary = path()
    _check_folder(binary.parent)
    st = _check_file(binary)
    kept = _checked.get(str(binary))
    if kept is not None and kept[0] == _key(st):
        return kept[1]
    sha, opened = _hash(binary)
    if _key(opened) != _key(st):
        raise OpaError(f"{binary} changed while it was checked; run the command again")
    asset = asset_for(sha)
    if asset is None:
        raise OpaError(f"{binary} has SHA-256 {sha}, which is no OPA {VERSION} release asset for {platform_name()}; run knight opa install")
    problem = _version_problem(binary)
    if problem is not None:
        raise OpaError(f"{problem}; run knight opa install")
    if _key(_check_file(binary)) != _key(st):
        raise OpaError(f"{binary} changed while it was checked; run the command again")
    found = Verified(binary, VERSION, platform_name(), asset, sha)
    _checked[str(binary)] = (_key(st), found)
    return found


def argv(*args: str) -> list[str]:
    """The command line that runs the checked OPA with `args`. Run it with env={} and a timeout."""
    return [str(verified().path), *args]


def identity() -> dict[str, str]:
    """What a record names about the OPA that ran: its version, this platform and its SHA-256."""
    found = verified()
    return {"version": found.version, "platform": found.platform, "sha256": found.sha256}


def _fetch(url: str) -> bytes:
    """The release asset at `url`, over TLS with the system's certificate checks and a timeout."""
    if not url.startswith(RELEASES):
        raise OpaError(f"Knight downloads OPA only from {RELEASES}, not {url}")
    context = ssl.create_default_context()
    try:
        with urllib.request.urlopen(url, timeout=FETCH_SECONDS, context=context) as reply:
            data: bytes = reply.read(MAX_BINARY + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise OpaError(f"cannot download {url}: {exc}") from exc
    if len(data) > MAX_BINARY:
        raise OpaError(f"the download {url} is larger than {MAX_BINARY} bytes")
    return data


def install(source: Path | None = None) -> Verified:
    """Install the pinned OPA from `source`, or download its release asset for this machine, and return the check.

    The bytes must hash to a release asset of VERSION for this machine before
    anything is written. They go to a new owner-only file beside the target,
    which must report `Version: <VERSION>` before it replaces the target, so
    a refused binary leaves nothing behind.
    """
    _table()
    if source is None:
        where = URL.format(version=VERSION, asset=download_asset())
        data = _fetch(where)
    else:
        where = str(source)
        try:
            with open(source, "rb") as fh:
                data = fh.read(MAX_BINARY + 1)
        except OSError as exc:
            raise OpaError(f"cannot read {source}: {exc}") from exc
        if len(data) > MAX_BINARY:
            raise OpaError(f"{source} is larger than {MAX_BINARY} bytes")
    sha = hashlib.sha256(data).hexdigest()
    if asset_for(sha) is None:
        raise OpaError(f"{where} has SHA-256 {sha}, which is no OPA {VERSION} release asset for {platform_name()}; nothing was written")
    target = path()
    folder = target.parent
    try:
        paths.private_dir(folder)
    except OSError as exc:
        raise OpaError(f"cannot make {folder}: {exc.strerror or exc}; nothing was installed") from exc
    _check_folder(folder)
    tmp = folder / f".{target.name}.{secrets.token_hex(8)}"
    try:
        # An OSError from the copy or the replace is a refusal that names the folder; the
        # OpaError from the version check is not an OSError and passes through as it is.
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.chmod(tmp, 0o500)
            problem = _version_problem(tmp)
            if problem is not None:
                raise OpaError(f"{where}: {problem.replace(str(tmp), 'the copy')}; nothing was installed")
            os.replace(tmp, target)
        except OSError as exc:
            raise OpaError(f"cannot install OPA in {folder}: {exc.strerror or exc}; nothing was installed") from exc
    finally:
        tmp.unlink(missing_ok=True)
    _checked.pop(str(target), None)
    return verified()
