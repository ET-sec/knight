"""The root-owned anchor, /etc/knight/anchor.toml: what a process running as the operator cannot choose (step 3B).

This is the read side. Knight reads the anchor and never writes it: the owner installs it with one sudo command,
typed by hand. The file pins the operator's public keys by fingerprint, the passkeys that may approve, the folder
that holds Knight's state, the attestation roots, the hashes of data files and of the toolchain, and whether the
owner's admin mode is on (`admin`, decision B10 of the 3B plan). In this version `knight anchor show`, `knight
anchor check` and `knight doctor` read it; no other command acts on what it pins yet.

The root check. The anchor is trusted only when it is a regular file, not a symbolic link, owned by root and
writable by no group and no one else, and when every folder above it, by its real path up to /, is owned by root
and writable by no group and no one else. A user who owned any folder on that path could rename the root-owned
folder away and put one of their own in its place. `passkey._admin_secure` holds the administrator's file,
/etc/knight/knight.toml, to the same check, so both of its readers, `passkey.settings` and `passkey.edition`,
refuse the same files.

It fails closed. `parse` refuses a version other than 1, a key it does not know at any level and a value of the
wrong shape, so an anchor Knight does not fully understand is never read as if it said less.

Only the standard library is imported at the top, so the module can be imported before anything else loads;
`fingerprint` and `fingerprint_file` import `cryptography` when they run.

Test seams: `ROOT_UID` stands in for root's uid and `STOP_AT` ends the walk above the file at one folder. Here they
are 0 and None. tests/conftest.py `_no_anchor` points `anchor_path` at a file that does not exist and sets
`STOP_AT` to pytest's base temporary folder, so no test reads this machine's anchor.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

VERSION = 1
REAL_PATH = Path("/etc/knight/anchor.toml")
# Who must own the anchor and every folder above it. A module constant so tests can stand in for root.
ROOT_UID = 0
# The last folder the walk above the anchor checks; None walks to /. Only tests set it.
STOP_AT: Path | None = None
# One operator key per host, and two while a key is being rotated.
MAX_OPERATOR_KEYS = 2
# The COSE algorithm numbers passkey.py verifies: ES256, RS256, and EdDSA under its old and new number.
# tests/test_anchor.py holds this to passkey.ALGORITHMS, which this module cannot import (it imports cryptography).
ALGORITHMS = (-7, -257, -8, -19)

SHA256_HEX = re.compile(r"[0-9a-f]{64}")
FINGERPRINT = re.compile(r"sha256:[0-9a-f]{64}")
CREDENTIAL_ID = re.compile(r"[A-Za-z0-9_-]+")
# A startup file is named without a folder, then a colon and its SHA-256.
SITE_FILE = re.compile(r"[^/:\x00]+:[0-9a-f]{64}")

TOP_KEYS = frozenset({"version", "state", "admin", "attestation_roots", "operator", "approvers", "pins", "toolchain"})
REQUIRED = ("version", "state", "operator")
APPROVER_KEYS = frozenset({"credential_id", "name", "key_sha256", "alg", "synced", "attestation"})
TOOLCHAIN_KEYS = frozenset({"opa", "site_files"})


class AnchorError(Exception):
    """The anchor is unsafe to trust, cannot be read, or says something this Knight does not understand."""


@dataclass(frozen=True)
class Approver:
    """One passkey the anchor allows to approve: its credential ID, a name, the SHA-256 of its public key and its algorithm."""

    credential_id: str
    name: str
    key_sha256: str
    alg: int
    synced: bool
    attestation: str


@dataclass(frozen=True)
class Toolchain:
    """The SHA-256 of the OPA binary and of each interpreter startup file, as `name:hash`."""

    opa: str | None = None
    site_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class Anchor:
    """What an installed anchor pins. Operator keys are `sha256:` and the SHA-256 of the key's DER SubjectPublicKeyInfo."""

    path: Path
    state: Path
    operator_keys: tuple[str, ...]
    approvers: tuple[Approver, ...] = ()
    attestation_roots: tuple[str, ...] = ()
    pins: dict[str, str] = field(default_factory=dict)
    toolchain: Toolchain = Toolchain()
    admin: bool = False


def anchor_path() -> Path:
    """Where the anchor lives. Only root can write there when the system enforces ownership."""
    if os.name == "nt":  # pragma: no cover - the path only; Windows runs are manual
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Knight" / "anchor.toml"
    return REAL_PATH


def _folders(folder: Path, stop: Path | None) -> Iterator[Path]:
    """`folder` and each folder above it, up to and including `stop`, or up to / when `stop` is not above it."""
    for level in (folder, *folder.parents):
        yield level
        if level == stop:
            return


def root_owned_problem(path: Path, owner: int | None = None) -> str | None:
    """Why `path` cannot be trusted as a file only root can change, or None. OSError when it cannot be read.

    The file must be a regular file and not a symbolic link. It and every folder above it, by real path, must be
    owned by `owner` (ROOT_UID unless named) and writable by no group and no one else. A folder above may be a link,
    as /etc is on macOS: the walk follows it to where it really is and checks that.
    """
    if os.name == "nt":  # pragma: no cover - Windows runs are manual
        return f"{path}: ownership is not checked on Windows, so Knight trusts no anchor there"
    uid = ROOT_UID if owner is None else owner
    folder = Path(os.path.realpath(path.parent))
    target = folder / path.name
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode):
        return f"{target} is a symbolic link"
    if not stat.S_ISREG(st.st_mode):
        return f"{target} is not a regular file"
    stop = None if STOP_AT is None else Path(os.path.realpath(STOP_AT))
    for level in (target, *_folders(folder, stop)):
        level_st = st if level == target else os.lstat(level)
        if level_st.st_uid != uid:
            return f"{level} is not owned by root"
        if level_st.st_mode & 0o022:
            return f"{level} is writable by its group or by everyone"
    return None


def _hashes(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and SHA256_HEX.fullmatch(v) for v in value)


def _operator(where: Path, table: object) -> tuple[str, ...]:
    if not isinstance(table, dict) or set(table) != {"keys"}:
        raise AnchorError(f"{where}: [operator] takes only keys, the list of operator key fingerprints")
    keys = table["keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= MAX_OPERATOR_KEYS:
        raise AnchorError(f"{where}: [operator] keys lists one or two key fingerprints; two only while a key is rotated")
    for key in keys:
        if not isinstance(key, str) or not FINGERPRINT.fullmatch(key):
            raise AnchorError(f"{where}: [operator] key {key!r} is not sha256: followed by 64 lowercase hex digits")
    if len(set(keys)) != len(keys):
        raise AnchorError(f"{where}: [operator] keys lists one fingerprint twice")
    return tuple(keys)


def _approver(where: Path, n: int, entry: object) -> Approver:
    at = f"{where}: approvers entry {n}"
    if not isinstance(entry, dict) or set(entry) != APPROVER_KEYS:
        raise AnchorError(f"{at} takes exactly {', '.join(sorted(APPROVER_KEYS))}")
    cid, name, key, alg, synced, attestation = (entry[k] for k in ("credential_id", "name", "key_sha256", "alg", "synced", "attestation"))
    if not isinstance(cid, str) or not CREDENTIAL_ID.fullmatch(cid):
        raise AnchorError(f"{at}: credential_id is the passkey's credential ID in base64url")
    if not isinstance(name, str) or not name:
        raise AnchorError(f"{at}: name is a name for the passkey, not empty")
    if not isinstance(key, str) or not SHA256_HEX.fullmatch(key):
        raise AnchorError(f"{at}: key_sha256 is the SHA-256 of the passkey's public key, 64 lowercase hex digits")
    if type(alg) is not int or alg not in ALGORITHMS:
        raise AnchorError(f"{at}: alg {alg!r} is not an algorithm Knight verifies ({', '.join(map(str, ALGORITHMS))})")
    if not isinstance(synced, bool):
        raise AnchorError(f"{at}: synced is true or false")
    if not isinstance(attestation, str) or not attestation:
        raise AnchorError(f"{at}: attestation is the name of the passkey's attestation format, not empty")
    return Approver(cid, name, key, alg, synced, attestation)


def _approvers(where: Path, value: object) -> tuple[Approver, ...]:
    if not isinstance(value, list):
        raise AnchorError(f"{where}: approvers is a list of [[approvers]] tables")
    found = tuple(_approver(where, n, entry) for n, entry in enumerate(value, 1))
    seen: set[str] = set()
    for a in found:
        if a.credential_id in seen:
            raise AnchorError(f"{where}: credential ID {a.credential_id[:12]} is listed twice in approvers")
        seen.add(a.credential_id)
    return found


def _toolchain(where: Path, table: object) -> Toolchain:
    why = f"{where}: [toolchain] takes only opa, a SHA-256 in 64 lowercase hex digits, and site_files, a list of name:SHA-256"
    if not isinstance(table, dict) or set(table) - TOOLCHAIN_KEYS:
        raise AnchorError(why)
    opa = table.get("opa")
    files = table.get("site_files", [])
    if opa is not None and not (isinstance(opa, str) and SHA256_HEX.fullmatch(opa)):
        raise AnchorError(why)
    if not isinstance(files, list) or not all(isinstance(f, str) and SITE_FILE.fullmatch(f) for f in files):
        raise AnchorError(why)
    return Toolchain(opa, tuple(files))


def parse(text: str, where: Path) -> Anchor:
    """The anchor in `text`, read from `where`; AnchorError for anything this Knight does not fully understand."""
    try:
        doc: dict[str, Any] = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise AnchorError(f"cannot read {where}: {exc}") from exc
    unknown = sorted(set(doc) - TOP_KEYS)
    if unknown:
        raise AnchorError(f"{where}: unknown keys {', '.join(unknown)}; this Knight reads only {', '.join(sorted(TOP_KEYS))}")
    for name in REQUIRED:
        if name not in doc:
            raise AnchorError(f"{where}: missing {name}")
    version = doc["version"]
    if type(version) is not int or version != VERSION:
        raise AnchorError(f"{where}: anchor version {version!r} is not version {VERSION}, the only one this Knight reads")
    state = doc["state"]
    if not isinstance(state, str) or "\x00" in state or not Path(state).is_absolute():
        raise AnchorError(f"{where}: state is the absolute path of the folder that holds Knight's state")
    admin = doc.get("admin", False)
    if not isinstance(admin, bool):
        raise AnchorError(f"{where}: admin is true or false")
    roots = doc.get("attestation_roots", [])
    if not _hashes(roots):
        raise AnchorError(f"{where}: attestation_roots is a list of SHA-256 hashes, 64 lowercase hex digits each")
    pins = doc.get("pins", {})
    if not isinstance(pins, dict) or not all(k and isinstance(v, str) and SHA256_HEX.fullmatch(v) for k, v in pins.items()):
        raise AnchorError(f"{where}: [pins] maps each file name to its SHA-256, 64 lowercase hex digits")
    return Anchor(
        path=where,
        state=Path(state),
        operator_keys=_operator(where, doc["operator"]),
        approvers=_approvers(where, doc.get("approvers", [])),
        attestation_roots=tuple(roots),
        pins=dict(pins),
        toolchain=_toolchain(where, doc.get("toolchain", {})),
        admin=admin,
    )


def load() -> Anchor | None:
    """The installed anchor, or None when there is none; AnchorError when it is unsafe, unreadable or not understood."""
    path = anchor_path()
    try:
        why = root_owned_problem(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AnchorError(f"cannot read {path}: {exc}") from exc
    if why:
        raise AnchorError(f"refusing the anchor: {why}")
    try:
        # Root owns the folder, so nobody else can swap the file after the check; O_NOFOLLOW still refuses a link.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            text = handle.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AnchorError(f"cannot read {path}: {exc}") from exc
    return parse(text, path)


def fingerprint(public_key: Ed25519PublicKey) -> str:
    """`sha256:` and the SHA-256 of the key's DER SubjectPublicKeyInfo, the form the anchor pins operator keys in."""
    from cryptography.hazmat.primitives import serialization

    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256:" + hashlib.sha256(der).hexdigest()


def fingerprint_file(path: Path) -> str:
    """The fingerprint of the ed25519 public key in the PEM file `path`."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except OSError as exc:
        raise AnchorError(f"cannot read {path}: {exc}") from exc
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise AnchorError(f"{path} is not an ed25519 public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise AnchorError(f"{path} is not an ed25519 public key")
    return fingerprint(key)
