"""The root-owned anchor, /etc/knight/anchor.toml: what a process running as the operator cannot choose (step 3B).

This is the read side. Knight reads the anchor and never writes it: the owner installs it with one sudo command,
typed by hand. The file pins the operator's public keys by fingerprint, the passkeys that may approve, the folder
that holds Knight's state, the attestation roots, the hashes of data files and of the toolchain, and whether the
owner's admin mode is on (`admin`, decision B10 of the 3B plan). `knight anchor show`, `knight anchor check` and
`knight doctor` read it. Four pins are acted on so far. `check_key` refuses any other key wherever Knight signs or
verifies with the operator's key (scope.py `private_pair` and `public_pair`). The state folder is the Knight home:
paths.py `home` refuses a home the environment names elsewhere, and `check_ledger` refuses a spent-approval ledger
other than the pinned folder's (approval.py `Ledger`). The approvers and the attestation roots are read by passkey.py
`settings` and `attestation_roots`: only a passkey the anchor lists, with the public key it pins, approves, and with
admin mode off every approval and plan batch needs one (OQ7). And `require` makes the anchor itself a condition of
running anything: run.py `_execute` asks it for every call `knight run` starts once the call's profile loads, a dry
run included, dispatch.py asks it for each osint lane lookup `knight run` starts, and each refuses the call when none
is installed (decision B2: every class, so FREE_CLASSES is empty). Admin mode lets a call through as
any anchor does, and the call's commit in the audit chain says it ran under admin mode (commit.py `entry_data`),
as an osint lane lookup's call_started entry does (osint.py `execute`).
Its one waiver so far is passkey.py's: an approval or plan batch the key file alone signed. The owner authorization
lookups in letter mode, which decision B10 also names, still apply until the owner signs off on that authorize.py
change.

The write side is text only. `render` writes an anchor as TOML and `install_command` wraps that text in the one
command the owner pastes into a terminal of their own: `knight anchor init` prints both and runs neither. The
command carries the file inside it, byte for byte, so root installs exactly the text the owner read and nothing a
user could change in between. It names every program by its absolute path, makes the file under a temporary name it
creates afresh, so nothing left at that name in advance is written through, and moves it into place, so Knight never
reads half a file, and ends with `sudo -k`, so the password's grace period ends with it. Admin mode is on only when the owner asks `knight anchor init --admin`; turning it off is the same install
without the flag. It is never read from an environment variable or from the operator's own settings file. This
module starts no program: tests/test_anchor.py holds it to that.

The root check. The anchor is trusted only when it is a regular file, not a symbolic link, owned by root and
writable by no group and no one else, and when every folder above it, by its real path up to /, is owned by root
and writable by no group and no one else. A user who owned any folder on that path could rename the root-owned
folder away and put one of their own in its place. On macOS the file and every folder on that path must also carry no
access control list (ACL), since macOS keeps ACL entries apart from the mode bits and one can grant a user write to a
file of mode 0644. `load` then checks the file it opened, by its device and inode, its owner, its type and its mode,
so the text it reads is the text of the file the check found.

It fails closed. `parse` refuses a version other than 1, a key it does not know at any level and a value of the
wrong shape, so an anchor Knight does not fully understand is never read as if it said less.

Only the standard library is imported at the top, so the module can be imported before anything else loads;
`fingerprint` and `fingerprint_file` import `cryptography` when they run, and the text checks import output.py,
whose UNSAFE class names every character that changes what a reader sees. An approver's name and attestation
format holding one is refused, and `render` writes any other one as a TOML escape, so the command the owner pastes
shows each as text.

Test seams: `ROOT_UID` stands in for root's uid, `STOP_AT` ends the walk above the file at one folder, and `ENFORCE`
says whether `require` refuses a call when no anchor is installed. Here they are 0, None and True. tests/conftest.py
`_no_anchor` points `anchor_path` at a file that does not exist, sets `STOP_AT` to pytest's base temporary folder
and turns `ENFORCE` off, so no test reads this machine's anchor and the tests that run calls need none. They are
module constants, never an environment variable or a file, so no process outside Knight can switch them; an edit of
Knight's own code is the residual the anchor does not close. scripts/check_repo.py `check_anchor_enforce` fails
when any module binds `ENFORCE` or `FREE_CLASSES` again, or when `ENFORCE` is defined as anything but True.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import shlex
import stat
import sys
import tomllib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from knight.signer import PublicPair

VERSION = 1
REAL_PATH = Path("/etc/knight/anchor.toml")
# Who must own the anchor and every folder above it. A module constant so tests can stand in for root.
ROOT_UID = 0
# The last folder the walk above the anchor checks; None walks to /. Only tests set it.
STOP_AT: Path | None = None
# One operator key per host, and two while a key is being rotated.
MAX_OPERATOR_KEYS = 2
# The spent-approval ledger's name in the state folder; approval.py `default_ledger` names the same file.
LEDGER = "approvals.db"
# Whether `require` refuses a call when no anchor is installed. Only tests/conftest.py turns it off.
ENFORCE = True
# The tool classes `knight run` starts with no anchor installed. Empty: every call needs one (decision B2).
FREE_CLASSES: frozenset[str] = frozenset()
# The COSE algorithm numbers passkey.py verifies: ES256, RS256, and EdDSA under its old and new number.
# tests/test_anchor.py holds this to passkey.ALGORITHMS, which this module cannot import (it imports cryptography).
ALGORITHMS = (-7, -257, -8, -19)

SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# An operator key pin: `pair-sha256:` over a signer pair (the form the anchor pins), or
# `sha256:` over one Ed25519 key, which an anchor written before the pair holds and which pins no pair.
FINGERPRINT = re.compile(r"(?:pair-)?sha256:[0-9a-f]{64}")
PAIR_PREFIX = "pair-sha256:"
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
    # The SHA-256 of the text the anchor was read from, for the passkey settings each audit chain records. Left out of
    # comparisons, so an anchor rendered from these fields equals the one read back from its text.
    sha256: str = field(default="", compare=False)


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


# The type macOS keeps a file's ACL entries under, ACL_TYPE_EXTENDED in <sys/acl.h>.
ACL_TYPE_EXTENDED = 0x100


def _has_acl(path: Path) -> bool:
    """Whether `path` itself, never what a link names, carries an access control list. OSError when it cannot be read.

    Only macOS is asked: there ACL entries live apart from the mode bits. On Linux, chmod writes a POSIX ACL's mask
    into the group bits, so a named entry that grants write shows as the group write bit the root check refuses.
    The C library is called in process, through ctypes, so no program is started.
    """
    if sys.platform != "darwin":
        return False
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    get = libc.acl_get_link_np
    get.restype = ctypes.c_void_p
    get.argtypes = (ctypes.c_char_p, ctypes.c_int)
    acl = get(os.fsencode(path), ACL_TYPE_EXTENDED)
    if acl is None:
        # ENOENT is how macOS says the file has no ACL; the caller has just read the file itself with lstat.
        code = ctypes.get_errno()
        if code == errno.ENOENT:
            return False
        raise OSError(code, os.strerror(code), str(path))
    libc.acl_free.argtypes = (ctypes.c_void_p,)
    libc.acl_free(acl)
    return True


def _root_owned(path: Path, owner: int | None) -> tuple[str | None, os.stat_result]:
    """`root_owned_problem`, with the lstat of the file it checked, which `load` compares with the file it opens."""
    uid = ROOT_UID if owner is None else owner
    folder = Path(os.path.realpath(path.parent))
    target = folder / path.name
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode):
        return f"{target} is a symbolic link", st
    if not stat.S_ISREG(st.st_mode):
        return f"{target} is not a regular file", st
    stop = None if STOP_AT is None else Path(os.path.realpath(STOP_AT))
    for level in (target, *_folders(folder, stop)):
        level_st = st if level == target else os.lstat(level)
        if level_st.st_uid != uid:
            return f"{level} is not owned by root", st
        if level_st.st_mode & 0o022:
            return f"{level} is writable by its group or by everyone", st
        if _has_acl(level):
            return f"{level} carries an access control list, which can let an account other than root change it", st
    return None, st


def root_owned_problem(path: Path, owner: int | None = None) -> str | None:
    """Why `path` cannot be trusted as a file only root can change, or None. OSError when it cannot be read.

    The file must be a regular file and not a symbolic link. It and every folder above it, by real path, must be
    owned by `owner` (ROOT_UID unless named), writable by no group and no one else, and on macOS carry no access
    control list. A folder above may be a link, as /etc is on macOS: the walk follows it to where it really is and
    checks that.
    """
    if os.name == "nt":  # pragma: no cover - Windows runs are manual
        return f"{path}: ownership is not checked on Windows, so Knight trusts no anchor there"
    return _root_owned(path, owner)[0]


def _opened_problem(path: Path, opened: os.stat_result, checked: os.stat_result) -> str | None:
    """Why the file `load` opened at `path` is not the root-owned file the check found, or None."""
    if (opened.st_dev, opened.st_ino) != (checked.st_dev, checked.st_ino):
        return f"{path} is not the file the check found: it was replaced between the check and the read"
    if not stat.S_ISREG(opened.st_mode):
        return f"{path} is not a regular file"
    if opened.st_uid != ROOT_UID:
        return f"{path} is not owned by root"
    if opened.st_mode & 0o022:
        return f"{path} is writable by its group or by everyone"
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
            raise AnchorError(f"{where}: [operator] key {key!r} is not pair-sha256: (or sha256:) followed by 64 lowercase hex digits")
    if len(set(keys)) != len(keys):
        raise AnchorError(f"{where}: [operator] keys lists one fingerprint twice")
    return tuple(keys)


def approver(where: Path, n: int, entry: object) -> Approver:
    """Approver `n` of the list read from `where`, checked as the anchor's reader checks it; AnchorError otherwise."""
    at = f"{where}: approvers entry {n}"
    if not isinstance(entry, dict) or set(entry) != APPROVER_KEYS:
        raise AnchorError(f"{at} takes exactly {', '.join(sorted(APPROVER_KEYS))}")
    cid, name, key, alg, synced, attestation = (entry[k] for k in ("credential_id", "name", "key_sha256", "alg", "synced", "attestation"))
    if not isinstance(cid, str) or not CREDENTIAL_ID.fullmatch(cid):
        raise AnchorError(f"{at}: credential_id is the passkey's credential ID in base64url")
    if not isinstance(name, str) or not name:
        raise AnchorError(f"{at}: name is a name for the passkey, not empty")
    if _unseen(name):
        raise AnchorError(f"{at}: name holds a control, format or other invisible character, which could hide what the owner reads")
    if not isinstance(key, str) or not SHA256_HEX.fullmatch(key):
        raise AnchorError(f"{at}: key_sha256 is the SHA-256 of the passkey's public key, 64 lowercase hex digits")
    if type(alg) is not int or alg not in ALGORITHMS:
        raise AnchorError(f"{at}: alg {alg!r} is not an algorithm Knight verifies ({', '.join(map(str, ALGORITHMS))})")
    if not isinstance(synced, bool):
        raise AnchorError(f"{at}: synced is true or false")
    if not isinstance(attestation, str) or not attestation:
        raise AnchorError(f"{at}: attestation is the name of the passkey's attestation format, not empty")
    if _unseen(attestation):
        raise AnchorError(f"{at}: attestation holds a control, format or other invisible character, which could hide what the owner reads")
    return Approver(cid, name, key, alg, synced, attestation)


def _approvers(where: Path, value: object) -> tuple[Approver, ...]:
    if not isinstance(value, list):
        raise AnchorError(f"{where}: approvers is a list of [[approvers]] tables")
    found = tuple(approver(where, n, entry) for n, entry in enumerate(value, 1))
    seen: set[str] = set()
    for a in found:
        if a.credential_id in seen:
            raise AnchorError(f"{where}: credential ID {a.credential_id[:12]} is listed twice in approvers")
        seen.add(a.credential_id)
    # Names are compared ignoring case, as passkey.py `scope_problems` compares a scope's, so no row in a table the
    # owner reads can pass for another passkey's.
    names: set[str] = set()
    for a in found:
        if a.name.casefold() in names:
            raise AnchorError(f"{where}: two approvers share the name {a.name!r}, compared ignoring case; give each passkey "
                              "its own name so a summary cannot hide one behind another")
        names.add(a.name.casefold())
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
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
    )


def load() -> Anchor | None:
    """The installed anchor, or None when there is none; AnchorError when it is unsafe, unreadable or not understood."""
    path = anchor_path()
    if os.name == "nt":  # pragma: no cover - Windows runs are manual
        raise AnchorError(f"refusing the anchor: {root_owned_problem(path)}")
    try:
        why, checked = _root_owned(path, None)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AnchorError(f"cannot read {path}: {exc}") from exc
    if why:
        raise AnchorError(f"refusing the anchor: {why}")
    try:
        # O_NOFOLLOW refuses a link, and the file opened must be the one the check found, by device and inode, still
        # a regular file owned by root and writable by no group and no one else: a file swapped in or changed after
        # the check is refused rather than read.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            opened = _opened_problem(path, os.fstat(handle.fileno()), checked)
            if opened:
                raise AnchorError(f"refusing the anchor: {opened}")
            text = handle.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AnchorError(f"cannot read {path}: {exc}") from exc
    return parse(text, path)


def fingerprint(public_key: PublicPair | Ed25519PublicKey) -> str:
    """The pin of an operator key: for a signer pair, `pair-sha256:` and the hex of signer.binding, the SHA-256 of
    the Ed25519 public key's raw bytes then the module lattice digital signature algorithm (ML-DSA) public key's (the
    form the anchor pins, the one a bundle's manifest names, and the checker's pair fingerprint); for one Ed25519 key,
    `sha256:` and the SHA-256 of its DER SubjectPublicKeyInfo, the form an anchor written before the pair holds and the
    one a signer_pair entry names as the key's before the pair."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from knight import signer

    if type(public_key) is signer.PublicPair:
        return PAIR_PREFIX + signer.binding(public_key).hex()
    if not isinstance(public_key, Ed25519PublicKey):
        raise AnchorError(f"an operator key is a signer pair or an Ed25519 public key, not {type(public_key).__name__}")
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256:" + hashlib.sha256(der).hexdigest()


def check_key(public_key: PublicPair) -> None:
    """Refuse an operator pair the installed anchor does not pin. With no anchor installed, every pair passes.

    scope.private_pair and scope.public_pair call it on every pair they load, so every sign and verify of the operator
    key asks it. Only a signer pair is checked: an Ed25519 key alone is refused whatever the anchor holds, and an
    anchor that pins only `sha256:` fingerprints, written before the pair, refuses every pair until the maintainer
    installs one that pins the pair. An anchor that is unsafe or not understood raises here too: no key signs or
    verifies until it is fixed.
    """
    from knight import signer

    if type(public_key) is not signer.PublicPair:
        raise AnchorError(f"the operator key is a signer pair, never {type(public_key).__name__} alone")
    found = load()
    if found is None:
        return
    got = fingerprint(public_key)
    if got not in found.operator_keys:
        # An anchor written before the pair pins Ed25519 keys alone: the refusal says so and what to install.
        before = "" if any(pin.startswith(PAIR_PREFIX) for pin in found.operator_keys) else \
            f"; those are keys made before the signer pair, and the owner installs an anchor that pins {got}"
        raise AnchorError(f"operator key {got} is not the key the anchor pins: {found.path} pins {', '.join(found.operator_keys)}{before}")


def require(tool_class: str) -> Anchor | None:
    """The installed anchor, which every call `knight run` starts needs; AnchorError when none is installed.

    run.py `_execute` asks it once the profile names the call's class, before a dry run returns and before any
    lookup, claim or spend, so a plan batch's dry run asks it too. dispatch.py `execute_many` asks it once before any
    call of a run, so a run on a host with none writes nothing, and again for each osint lane call before the lane
    starts; `knight osint run` does not ask it. A class in FREE_CLASSES (none) and a test with
    ENFORCE off get None with no anchor installed. An anchor that is unsafe or not understood raises whatever the
    class: no call starts until it is fixed. The anchor is returned whether its admin mode is on or off, and the run
    records admin mode in the call's commit, or in an osint lane lookup's call_started entry.
    """
    found = load()
    if found is None and ENFORCE and tool_class not in FREE_CLASSES:
        raise AnchorError(f"no anchor at {anchor_path()}: knight run starts no {tool_class} call until the owner installs one; "
                          "run knight anchor init in your own terminal and install what it prints")
    return found


def same_path(a: Path, b: Path) -> bool:
    """Whether `a` and `b` name one file or folder: the same file when both exist, else the same path once links are followed."""
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.realpath(a) == os.path.realpath(b)


def check_ledger(path: Path) -> None:
    """Refuse a spent-approval ledger other than LEDGER in the pinned state folder. With no anchor installed, any path passes.

    approval.Ledger calls it before it creates anything, so `--ledger` on `knight gate check` and `knight run`, and the
    run loop's default ledger, all ask it. A ledger of an agent's own would be empty, and a nonce spent in the real one
    would pass there. An anchor that is unsafe or not understood raises here too: no ledger opens until it is fixed.
    """
    found = load()
    if found is None:
        return
    pinned = found.state / LEDGER
    if not same_path(path, pinned):
        raise AnchorError(f"the ledger {path} is not the ledger the anchor pins: {found.path} pins the state folder {found.state}, so the ledger is {pinned}")


def fingerprint_file(path: Path) -> str:
    """The fingerprint of the signer pair in the public key file `path`, read by scope's strict parser and not checked
    against the anchor, since this is what prints or pins it."""
    from knight import scope

    try:
        return fingerprint(scope.read_public_pair(path))
    except OSError as exc:
        raise AnchorError(f"cannot read {path}: {exc}") from exc
    except scope.ScopeError as exc:
        raise AnchorError(str(exc)) from exc


def certificate_hashes(path: Path) -> list[str]:
    """The SHA-256 over the DER bytes of each certificate in the PEM file `path`, the form the anchor pins attestation roots in."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    try:
        data = path.read_bytes()
    except OSError as exc:
        raise AnchorError(f"cannot read {path}: {exc}") from exc
    try:
        certs = x509.load_pem_x509_certificates(data)
    except ValueError as exc:
        raise AnchorError(f"{path} is not a PEM certificate file") from exc
    return [hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest() for c in certs]


# --- the write side: text the owner reads, and the command the owner runs -----------------------------------------

# The line that ends the here-document the install command carries the file in. A version 2 anchor gets a new word.
HEREDOC = "KNIGHT_ANCHOR_V1"
# The programs the install command runs, by absolute path on each system, so a changed PATH cannot stand in for one.
# On Linux chown lives in /bin (a link to /usr/bin on merged systems); on macOS it is in /usr/sbin.
PROGRAMS: Mapping[str, Mapping[str, str]] = {
    "darwin": {"sudo": "/usr/bin/sudo", "sh": "/bin/sh", "install": "/usr/bin/install", "rm": "/bin/rm", "cat": "/bin/cat",
               "chown": "/usr/sbin/chown", "chmod": "/bin/chmod", "mv": "/bin/mv"},
    "linux": {"sudo": "/usr/bin/sudo", "sh": "/bin/sh", "install": "/usr/bin/install", "rm": "/bin/rm", "cat": "/bin/cat",
              "chown": "/bin/chown", "chmod": "/bin/chmod", "mv": "/bin/mv"},
}
# A user or group name the command may hand to chown: a plain POSIX name, nothing a shell would read twice.
ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")


def default_group(platform: str = sys.platform) -> str:
    """The group root's files carry: wheel on macOS, root elsewhere."""
    return "wheel" if platform == "darwin" else "root"


def _programs(platform: str) -> Mapping[str, str]:
    return PROGRAMS["darwin" if platform == "darwin" else "linux"]


def _unseen(value: str) -> bool:
    """Whether `value` holds a character that changes what a reader sees without being seen (output.UNSAFE)."""
    from knight import output

    return output.UNSAFE.search(value) is not None


def _string(value: str) -> str:
    """`value` as a TOML basic string: quotes and backslashes escaped, and every character output.UNSAFE names
    (C0 and C1 controls, format characters such as the bidirectional overrides and isolates, the line and paragraph
    separators and the other invisible ones) as a \\u or \\U escape, which TOML reads back as the same character.
    So the install command shows each such character as text and a terminal acts on none of them."""
    from knight import output

    out = []
    for ch in value:
        if ch in '"\\':
            out.append("\\" + ch)
        elif ord(ch) < 0x20 or ord(ch) == 0x7F or output.UNSAFE.fullmatch(ch):
            out.append(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _strings(values: tuple[str, ...]) -> str:
    return "[" + ", ".join(_string(v) for v in values) + "]"


def render(found: Anchor) -> str:
    """The anchor `found` as the TOML text `knight anchor init` prints; AnchorError when it would not read back the same.

    `admin` is written whether it is on or off, so the owner reads it in the file.
    """
    lines = [
        f"version = {VERSION}",
        f"state = {_string(str(found.state))}",
        f"admin = {'true' if found.admin else 'false'}",
        f"attestation_roots = {_strings(found.attestation_roots)}",
        "",
        "[operator]",
        f"keys = {_strings(found.operator_keys)}",
    ]
    for a in found.approvers:
        lines += [
            "",
            "[[approvers]]",
            f"credential_id = {_string(a.credential_id)}",
            f"name = {_string(a.name)}",
            f"key_sha256 = {_string(a.key_sha256)}",
            f"alg = {a.alg}",
            f"synced = {'true' if a.synced else 'false'}",
            f"attestation = {_string(a.attestation)}",
        ]
    if found.pins:
        lines += ["", "[pins]", *(f"{_string(name)} = {_string(digest)}" for name, digest in sorted(found.pins.items()))]
    if found.toolchain != Toolchain():
        lines += ["", "[toolchain]"]
        if found.toolchain.opa is not None:
            lines.append(f"opa = {_string(found.toolchain.opa)}")
        lines.append(f"site_files = {_strings(found.toolchain.site_files)}")
    text = "\n".join(lines) + "\n"
    back = parse(text, found.path)
    if back != found:
        raise AnchorError(f"the anchor for {found.path} would not read back as written")  # pragma: no cover - a defect in render
    return text


def install_command(text: str, *, group: str, owner: str = "root", path: Path = REAL_PATH, platform: str = sys.platform) -> str:
    """The command that installs `text` at `path`, owned by `owner` and `group`, mode 0644, in a folder of mode 0755.

    Two sudo words: one runs the install, the last ends the password's grace period. Tests name their own owner and
    path, so the command runs without sudo in a folder of their own; `knight anchor init` names only the group.

    The folder may have existed before, writable by the operator, with a link planted at the temporary name. So once
    `install -d` has made the folder or set its owner and mode, the command stops unless `owner` owns it, removes the
    temporary name and creates it afresh with the shell's noclobber on, which refuses any name that came back in
    between. Root's write, chown and chmod then reach only the new file, never what a link would name. The operator
    may also have given the folder an access control list (ACL), which macOS keeps apart from the mode bits and a new
    file inherits, so on macOS `chmod -N` strips any ACL from the folder once its owner is checked and from the new
    file before it is moved into place. Linux needs no such step: its chmod writes a POSIX ACL's mask into the group
    bits, where the root check refuses a write entry.
    """
    for what, name in (("owner", owner), ("group", group)):
        if not ACCOUNT.fullmatch(name):
            raise AnchorError(f"{what} {name!r} is not a plain user or group name")
    if not text.endswith("\n") or HEREDOC in text.splitlines():
        raise AnchorError(f"the anchor text must end in a new line and hold no line {HEREDOC}, which would end the command early")
    if "\x00" in str(path) or "\n" in str(path) or not path.is_absolute():
        raise AnchorError(f"{path!r} is not an absolute path the command can name")
    p = _programs(platform)
    folder, new = shlex.quote(str(path.parent)), shlex.quote(f"{path}.new")
    darwin = platform == "darwin"
    strip_folder = f"{p['chmod']} -N {folder}; " if darwin else ""
    strip_new = f"{p['chmod']} -N {new}; " if darwin else ""
    script = (
        f"set -e; umask 022; {p['install']} -d -m 0755 -o {owner} -g {group} {folder}; [ -O {folder} ]; {strip_folder}"
        f"{p['rm']} -f {new}; set -C; {p['cat']} > {new}; {p['chown']} {owner}:{group} {new}; {p['chmod']} 0644 {new}; "
        f"{strip_new}{p['mv']} -f {new} {shlex.quote(str(path))}"
    )
    return f"{p['sudo']} {p['sh']} -c {shlex.quote(script)} <<'{HEREDOC}'\n{text}{HEREDOC}\n{p['sudo']} -k\n"
