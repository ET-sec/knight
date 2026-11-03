"""How each third-party tool Knight builds is checked before it is used: the trust root table.

config/supply/trust.yaml holds one row per third-party tool Knight builds from a folder of its own. A row names what
the tool's upstream signs (`kind`, one of `TRUST_KINDS`), the key or identity Knight pins for it, the only HTTPS hosts
a fetch for it may reach, a second source where the upstream signs nothing Knight checks, and the cooldown a new
release waits. `trust_rows` reads the table from the checkout (`knight.gate.repo_root`) and nowhere else: never from
the network and never from the Knight home, so the roots change only with a Knight release. It refuses the whole
table on any problem, and `problems` lists every one, so `scripts/check_repo.py` and a run refuse the same table.

An OpenPGP row's key file is read once and checked against its SHA-256 pin, and the row carries the bytes that were
checked, so what a signature is later verified against is what was pinned.

OPA has no row and never gets one: it is the gate's judge, pinned by hash in `src/knight/opa.py` and in the anchor's
`[toolchain]`, and it moves only with a Knight release.

Each folder with a row also holds a tool lock, `tool.lock`, naming the exact artifacts Knight builds the tool from.
The lock sits in the folder, so the folder hash covers it and a lock edit moves the exec_sha256 of every call built
from the folder (launch plan D3, option A). `read_lock` reads one, and `lock_problems` holds each to its row and to
the pins its folder builds from; the tool lock section below says how.

A machine lock in the Knight home, `machine_lock_path`, can hold a row per tool that replaces the folder's committed
lock in the context Knight hashes and builds (`effective_lock`), so exec_sha256 names the version installed on this
machine. It is the only thing this module reads from the home, and it is never trust data: a row is held to the
folder's committed lock, and the trust table stays the checkout's. The machine lock section below says how.

This module imports only the standard library and PyYAML at load time, so the repository checker, which runs without
Knight's dependencies, reads the table through it.

Acronyms: Open Policy Agent (OPA), OpenPGP (the Open Pretty Good Privacy standard), Secure Hash Algorithm 256
(SHA-256), HyperText Transfer Protocol Secure (HTTPS), Python Package Index (PyPI), JavaScript Object Notation
(JSON).
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import http.client
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Hashable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

FORMAT = "knight-trust/1"
TABLE = "trust.yaml"
KEYS = "keys"
# What an upstream signs. Order is the order error messages list them in.
TRUST_KINDS = ("openpgp", "gosumdb", "registry_digest", "pypi_hash", "sigstore", "none")
# Kinds whose signature Knight does not check, so a version is checked against a second source (GA-305a PR2).
# Sigstore is one until a verifier is approved (plan, Stop and ask 5).
NEEDS_SECOND_SOURCE = frozenset({"registry_digest", "pypi_hash", "sigstore", "none"})
# Kinds that pin a key file.
KEYED = frozenset({"openpgp"})
# Kinds whose identity is empty: the lock's own hashes are what Knight checks.
NO_IDENTITY = frozenset({"registry_digest", "pypi_hash", "none"})
ROW_KEYS = ("tool", "kind", "identity", "key_file", "file_sha256", "hosts", "second_source", "cooldown_days")
# The judge's names, refused as a row however they are written.
JUDGE = frozenset({"opa", "open-policy-agent", "openpolicyagent"})
MAX_COOLDOWN_DAYS = 365

TOOL = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
# Two labels or more, the last starting with a letter, so an address never passes for a name.
HOST_NAME = re.compile(rf"{LABEL}(?:\.{LABEL})*\.[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?")
HOST = re.compile(rf"https://(?P<host>{HOST_NAME.pattern})")
# A Go checksum database verifier key: <name>+<first four bytes of SHA-256(name, newline, key), as hex>+<base64 key>,
# where the key is one algorithm byte (1, Ed25519) and 32 key bytes.
GOSUMDB = re.compile(rf"(?P<name>{HOST_NAME.pattern})\+(?P<hash>[0-9a-f]{{8}})\+(?P<key>[A-Za-z0-9+/]{{44}})")
ED25519 = 1
# A Sigstore identity: the certificate's subject, a space, and the issuer's address.
SIGSTORE = re.compile(r"(\S+) (https://\S+)")


class TrustRootError(Exception):
    """The trust root table cannot be read, or one of its rows breaks a rule."""


@dataclass(frozen=True)
class TrustRow:
    """One tool's trust root. `hosts` holds bare host names; `key` holds the key file's bytes as checked."""

    tool: str
    kind: str
    identity: str
    key_file: str
    file_sha256: str
    key: bytes
    hosts: tuple[str, ...]
    second_source: tuple[str, ...]
    cooldown_days: int


class _Loader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing a mapping that holds one key twice; a plain load keeps the last silently."""


def _mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> dict[Hashable, Any]:
    seen: set[Hashable] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node)
        if isinstance(key, Hashable):
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
            seen.add(key)
    return loader.construct_mapping(node)


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def folder(root: Path | None = None) -> Path:
    """config/supply in the checkout (`root`, by default the gate's root), where the table and its keys live."""
    if root is None:
        # Imported here: the repository checker loads this module without the package's dependencies.
        from knight.gate import repo_root

        root = repo_root()
    return root / "config" / "supply"


def trust_rows(root: Path | None = None) -> tuple[TrustRow, ...]:
    """Every row of the table in the checkout, in the table's order; raises TrustRootError on any problem."""
    rows, found = _read(folder(root))
    if found:
        raise TrustRootError("config/supply/trust.yaml: " + "; ".join(found))
    return rows


def problems(root: Path | None = None) -> list[str]:
    """Every problem with the table in the checkout, in the table's order; empty when trust_rows reads it."""
    return _read(folder(root))[1]


def _read(where: Path) -> tuple[tuple[TrustRow, ...], list[str]]:
    shown = "config/supply/" + TABLE
    try:
        doc = yaml.load((where / TABLE).read_bytes().decode("utf-8"), Loader=_Loader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return (), [f"cannot read {shown}: {' '.join(str(exc).split())}"]
    if not isinstance(doc, dict) or set(doc) != {"format", "rows"}:
        return (), [f"{shown} must be a mapping of format and rows, and nothing else"]
    if doc["format"] != FORMAT:
        return (), [f"format must be {FORMAT}, the one this Knight reads"]
    if not isinstance(doc["rows"], list) or not doc["rows"]:
        return (), ["rows must be a list of one or more rows"]
    rows: list[TrustRow] = []
    found: list[str] = []
    seen: set[str] = set()
    for index, raw in enumerate(doc["rows"]):
        row = _row(where, index, raw, found)
        if row is None:
            continue
        if row.tool in seen:
            found.append(f"{row.tool}: listed twice")
            continue
        seen.add(row.tool)
        rows.append(row)
    return tuple(rows), found


def _row(where: Path, index: int, raw: object, found: list[str]) -> TrustRow | None:
    """The row at `index`, or None with each of its problems added to `found`."""
    if not isinstance(raw, dict):
        found.append(f"row {index + 1}: must be a mapping")
        return None
    tool = raw.get("tool")
    name = tool if isinstance(tool, str) and tool else f"row {index + 1}"
    before = len(found)
    found.extend(f"{name}: missing {key}" for key in ROW_KEYS if key not in raw)
    found.extend(f"{name}: unknown key {key}" for key in sorted(map(str, set(raw) - set(ROW_KEYS))))
    if len(found) > before:
        return None
    if isinstance(tool, str) and tool.lower() in JUDGE:
        found.append(f"{tool}: OPA is Knight's judge, pinned by hash in src/knight/opa.py and the anchor's [toolchain]; "
                     "it moves only with a Knight release and has no trust row")
        return None
    if not isinstance(tool, str) or not TOOL.fullmatch(tool):
        found.append(f"{name}: tool must be a catalog tool's name, lower case")
        return None
    kind, identity, key_file, file_sha256 = raw["kind"], raw["identity"], raw["key_file"], raw["file_sha256"]
    if kind not in TRUST_KINDS:
        found.append(f"{tool}: kind {kind!r} is not one of {', '.join(TRUST_KINDS)}")
        return None
    if not all(isinstance(v, str) for v in (identity, key_file, file_sha256)):
        found.append(f"{tool}: identity, key_file and file_sha256 must be strings")
        return None
    _identity(tool, kind, identity, found)
    key = _key(where, tool, kind, key_file, file_sha256, found)
    hosts = _hosts(tool, raw["hosts"], found)
    second = raw["second_source"]
    if not isinstance(second, list) or not all(isinstance(s, str) and s.strip() for s in second):
        found.append(f"{tool}: second_source must be a list of non-empty strings")
    elif kind in NEEDS_SECOND_SOURCE and not second:
        found.append(f"{tool}: kind {kind} has no signature Knight checks, so second_source must name at least one "
                     "second source")
    days = raw["cooldown_days"]
    if type(days) is not int or not 0 <= days <= MAX_COOLDOWN_DAYS:
        found.append(f"{tool}: cooldown_days must be a whole number of days from 0 to {MAX_COOLDOWN_DAYS}")
    if len(found) > before:
        return None
    return TrustRow(tool=tool, kind=kind, identity=identity, key_file=key_file, file_sha256=file_sha256, key=key,
                    hosts=hosts, second_source=tuple(second), cooldown_days=days)


def _identity(tool: str, kind: str, identity: str, found: list[str]) -> None:
    if kind in NO_IDENTITY:
        if identity:
            found.append(f"{tool}: kind {kind} pins no identity, so identity must be empty")
    elif kind == "openpgp":
        if not FINGERPRINT.fullmatch(identity):
            found.append(f"{tool}: kind openpgp needs identity to be the key's fingerprint, 40 upper-case hexadecimal "
                         "digits")
    elif kind == "gosumdb":
        if not _verifier_key(identity):
            found.append(f"{tool}: kind gosumdb needs identity to be the checksum database's verifier key line, "
                         "<name>+<key hash>+<Ed25519 key>")
    elif kind == "sigstore" and not SIGSTORE.fullmatch(identity):
        found.append(f"{tool}: kind sigstore needs identity to be the certificate identity, a space, and the issuer's "
                     "https:// address")


def _verifier_key(line: str) -> bool:
    """Whether `line` is a well-formed Go checksum database verifier key whose key hash matches its key."""
    match = GOSUMDB.fullmatch(line)
    if match is None:
        return False
    name, key_hash, encoded = match["name"], match["hash"], match["key"]
    try:
        key = base64.b64decode(encoded, validate=True)
    except binascii.Error:
        return False
    if len(key) != 33 or key[0] != ED25519:
        return False
    return hashlib.sha256(name.encode() + b"\n" + key).hexdigest()[:8] == key_hash


def _key(where: Path, tool: str, kind: str, key_file: str, file_sha256: str, found: list[str]) -> bytes:
    """The key file's bytes for a keyed row, checked against its pin; b"" for any other row or on a problem."""
    if kind not in KEYED:
        if key_file or file_sha256:
            found.append(f"{tool}: kind {kind} pins no key, so key_file and file_sha256 must be empty")
        return b""
    if not key_file:
        found.append(f"{tool}: kind {kind} needs key_file, a file under config/supply/{KEYS}/")
        return b""
    if not SHA256.fullmatch(file_sha256):
        found.append(f"{tool}: kind {kind} needs file_sha256, the 64 hexadecimal digit SHA-256 of its key file")
        return b""
    relative = PurePosixPath(key_file)
    path = where / key_file
    keys = (where / KEYS).resolve()
    inside = (not relative.is_absolute() and ".." not in relative.parts and len(relative.parts) == 2
              and relative.parts[0] == KEYS and path.resolve().parent == keys)
    if not inside or path.is_symlink() or not path.is_file():
        found.append(f"{tool}: key_file {key_file} is not a file under config/supply/{KEYS}/")
        return b""
    try:
        data = path.read_bytes()
    except OSError as exc:
        found.append(f"{tool}: cannot read {key_file}: {exc}")
        return b""
    got = hashlib.sha256(data).hexdigest()
    if got != file_sha256:
        found.append(f"{tool}: {key_file} has SHA-256 {got}, pinned {file_sha256}; a key changes only with a Knight "
                     "release that moves its pin")
        return b""
    return data


def _hosts(tool: str, raw: object, found: list[str]) -> tuple[str, ...]:
    """The bare host names of a row's `hosts`, each written https://<host name>."""
    if not isinstance(raw, list):
        found.append(f"{tool}: hosts must be a list")
        return ()
    hosts: list[str] = []
    for entry in raw:
        match = HOST.fullmatch(entry) if isinstance(entry, str) else None
        if match is None:
            if isinstance(entry, str) and entry.lower().startswith("http://"):
                found.append(f"{tool}: host {entry} is plain HTTP; a fetch reaches HTTPS hosts only")
            else:
                found.append(f"{tool}: host {entry!r} must be https:// and a lower-case host name, with no port, path "
                             "or user")
            continue
        if match["host"] in hosts:
            found.append(f"{tool}: host {entry} is listed twice")
            continue
        hosts.append(match["host"])
    return tuple(hosts)


# --- the tool lock -------------------------------------------------------------------------------------------------
#
# Each third-party build folder carries a tool lock, `tool.lock`: what Knight builds the folder's tool from. The lock
# sits in the folder, so the folder hash (images.source_sha256) covers it, and a lock edit moves `build:<folder>@<hash>`
# and with it the exec_sha256 of every call built from the folder; an approval, a standing entry or a plan bound to the
# old hash then refuses (launch plan D3, option A; `knight-exec/1` is unchanged).
#
# A lock is one JSON object, written as `canonical_lock_bytes` gives it, which is the encoding binding.canonical_bytes
# uses: sorted keys, no spaces, UTF-8, no trailing newline. `lock_sha256` is the SHA-256 of those bytes, so it is the
# SHA-256 of the committed file.

LOCK_FORMAT = "knight-tool-lock/1"
LOCK = "tool.lock"
# `repo`: the lock committed in a build folder, the version Knight's CI tested. `latest`: a machine lock row, the
# user's latest verified version (GA-305a PR2).
TIERS = ("repo", "latest")
LOCK_KEYS = ("format", "tool", "version", "tier", "artifacts", "signer", "signature", "released", "folder")
# What a lock's artifacts are, by the kind of its trust row: a file fetched by address (a tarball, a wheel), a Go
# module checked against the Go checksum database, or an image pinned by digest.
FILE_KEYS = frozenset({"name", "url", "sha256", "size"})
MODULE_KEYS = frozenset({"name", "path", "version", "h1"})
IMAGE_KEYS = frozenset({"name", "ref"})
ARTIFACT_SHAPE = {"openpgp": "file", "gosumdb": "module", "registry_digest": "image", "pypi_hash": "file",
                  "sigstore": "file", "none": "file"}
# A build folder's name, as images.FOLDER reads it.
FOLDER = re.compile(r"[a-z0-9_-]+")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}")
# An HTTPS address with a host name and a plain path: no port, user, query or fragment.
URL = re.compile(rf"https://(?P<host>{HOST_NAME.pattern})/(?P<path>[A-Za-z0-9._~/+-]+)")
MODULE_PATH = re.compile(r"[a-z0-9.-]+\.[a-z]+(?:/[A-Za-z0-9._~-]+)+")
MODULE_VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?")
H1 = re.compile(r"h1:[A-Za-z0-9+/]{43}=")
IMAGE_REF = re.compile(r"(?P<name>[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?/[a-z0-9._/-]+):(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})"
                       r"@sha256:[0-9a-f]{64}")
WHEEL = re.compile(r"(?P<dist>[A-Za-z0-9_.]+)-(?P<version>[^-]+)-.+\.whl")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# The largest artifact a lock may name, four gibibytes.
MAX_SIZE = 4 << 30


class LockError(Exception):
    """A tool lock cannot be read, or breaks a rule."""


def canonical_lock_bytes(entry: dict[str, Any]) -> bytes:
    """The exact bytes of a lock entry: sorted-key compact JSON in UTF-8, as binding.canonical_bytes encodes."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def lock_sha256(entry: dict[str, Any]) -> str:
    """The SHA-256 of a lock entry's canonical bytes, in lower-case hex: the SHA-256 of a committed tool.lock."""
    return hashlib.sha256(canonical_lock_bytes(entry)).hexdigest()


def _repo(root: Path | None) -> Path:
    if root is None:
        # Imported here: the repository checker loads this module without the package's dependencies.
        from knight.gate import repo_root

        root = repo_root()
    return root


def read_lock(name: str, root: Path | None = None) -> dict[str, Any]:
    """The committed tool lock of build folder `name` in the checkout (`root`, by default the gate's root).

    Raises LockError when the folder names OPA, the file is missing, a symbolic link or not a regular file, is not
    canonical JSON, or breaks a rule of `knight-tool-lock/1`, or when the lock names another folder or is not the
    repository tier. Only the lock's own shape is checked here; `lock_problems` holds it to its trust row and pins.
    """
    shown = f"{name}/{LOCK}"
    if not FOLDER.fullmatch(name):
        raise LockError(f"{shown}: {name!r} is not one build folder name")
    if name in JUDGE:
        raise LockError(f"{shown}: {_JUDGE_TEXT}")
    path = _repo(root) / name / LOCK
    if path.is_symlink():
        raise LockError(f"{shown}: is a symbolic link; a lock is a regular file in its build folder")
    if not path.exists():
        raise LockError(f"{shown}: missing")
    if not path.is_file():
        raise LockError(f"{shown}: is not a regular file")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise LockError(f"{shown}: cannot be read: {exc}") from exc
    entry = parse_lock(data, shown)
    if entry["folder"] != name:
        raise LockError(f"{shown}: names folder {entry['folder']}, and it sits in {name}")
    if entry["tier"] != "repo":
        raise LockError(f"{shown}: tier is {entry['tier']}; a lock committed in a build folder is the repo tier")
    return entry


def parse_lock(data: bytes, shown: str) -> dict[str, Any]:
    """The lock entry `data` holds; raises LockError, naming `shown`, unless it is a canonical `knight-tool-lock/1`."""
    try:
        entry = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise LockError(f"{shown}: not JSON: {exc}") from exc
    if not isinstance(entry, dict):
        raise LockError(f"{shown}: must be one JSON object")
    found = _lock_shape(entry)
    if found:
        raise LockError(f"{shown}: " + "; ".join(found))
    if data != canonical_lock_bytes(entry):
        raise LockError(f"{shown}: not canonical JSON; write it as supply.canonical_lock_bytes gives it, sorted keys, "
                        "no spaces and no trailing newline, so its SHA-256 is the lock hash")
    return entry


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


_JUDGE_TEXT = ("OPA is Knight's judge, pinned by hash in src/knight/opa.py and the anchor's [toolchain]; it moves only "
               "with a Knight release and has no tool lock")


def _lock_shape(entry: dict[str, Any]) -> list[str]:
    """Every rule of `knight-tool-lock/1` the entry breaks, in the order of LOCK_KEYS."""
    found = [f"missing {key}" for key in LOCK_KEYS if key not in entry]
    found.extend(f"unknown key {key}" for key in sorted(set(entry) - set(LOCK_KEYS)))
    if found:
        return found
    tool, folder_name = entry["tool"], entry["folder"]
    if isinstance(tool, str) and tool.lower() in JUDGE or isinstance(folder_name, str) and folder_name.lower() in JUDGE:
        return [_JUDGE_TEXT]
    if entry["format"] != LOCK_FORMAT:
        found.append(f"format must be {LOCK_FORMAT}, the one this Knight reads")
    if not isinstance(tool, str) or not TOOL.fullmatch(tool):
        found.append("tool must be a catalog tool's name, lower case")
    if not isinstance(entry["version"], str) or not VERSION.fullmatch(entry["version"]):
        found.append("version must be the upstream's version, letters, digits, dots, plus signs, underscores and "
                     "hyphens")
    if entry["tier"] not in TIERS:
        found.append(f"tier must be one of {', '.join(TIERS)}")
    if not isinstance(folder_name, str) or not FOLDER.fullmatch(folder_name):
        found.append("folder must be one build folder name")
    if not isinstance(entry["released"], str) or not _date(entry["released"]):
        found.append("released must be a date, YYYY-MM-DD, the upstream's release date")
    signer = entry["signer"]
    kind = signer.get("kind") if isinstance(signer, dict) else None
    if not isinstance(signer, dict) or set(signer) != {"kind", "identity"} or kind not in TRUST_KINDS \
            or not isinstance(signer["identity"], str):
        found.append(f"signer must be {{kind, identity}}, kind one of {', '.join(TRUST_KINDS)}, copied from the tool's "
                     "trust row")
        kind = None
    signature = entry["signature"]
    if not isinstance(signature, str):
        found.append("signature must be a string")
    elif kind == "openpgp" and not signature:
        found.append("signer kind openpgp needs a signature address, the detached signature's https:// address")
    elif signature and not URL.fullmatch(signature):
        found.append(f"signature {signature!r} must be https://<host name>/<path>, with no port, user or query")
    artifacts = entry["artifacts"]
    if not isinstance(artifacts, list) or not artifacts:
        found.append("artifacts must be a list of one or more")
    else:
        names: set[str] = set()
        for index, artifact in enumerate(artifacts):
            found.extend(_artifact(index, artifact, ARTIFACT_SHAPE.get(kind or ""), names))
    return found


def _date(text: str) -> bool:
    if not DATE.fullmatch(text):
        return False
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _artifact(index: int, artifact: object, shape: str | None, names: set[str]) -> list[str]:
    at = f"artifact {index + 1}"
    if not isinstance(artifact, dict):
        return [f"{at} must be an object"]
    name = artifact.get("name")
    if isinstance(name, str) and name:
        at = f"artifact {name}"
        if name in names:
            return [f"{at} is listed twice"]
        names.add(name)
    keys = frozenset(artifact)
    if shape == "file" or shape is None and keys == FILE_KEYS:
        return _file_artifact(at, artifact) if keys == FILE_KEYS else [f"{at} must hold exactly {', '.join(sorted(FILE_KEYS))}"]
    if shape == "module" or shape is None and keys == MODULE_KEYS:
        return _module_artifact(at, artifact) if keys == MODULE_KEYS else [f"{at} must hold exactly {', '.join(sorted(MODULE_KEYS))}"]
    if shape == "image" or shape is None and keys == IMAGE_KEYS:
        return _image_artifact(at, artifact) if keys == IMAGE_KEYS else [f"{at} must hold exactly {', '.join(sorted(IMAGE_KEYS))}"]
    return [f"{at} must be a file, a module or an image"]


def _file_artifact(at: str, artifact: dict[str, Any]) -> list[str]:
    found = []
    name, url, sha256, size = artifact["name"], artifact["url"], artifact["sha256"], artifact["size"]
    if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
        found.append(f"{at}: name must be the file's name")
    match = URL.fullmatch(url) if isinstance(url, str) else None
    if match is None:
        found.append(f"{at}: url {url!r} must be https://<host name>/<path>, with no port, user or query")
    elif match["path"].rsplit("/", 1)[-1] != name:
        found.append(f"{at}: url must end in the file's name")
    if not isinstance(sha256, str) or not SHA256.fullmatch(sha256):
        found.append(f"{at}: sha256 must be 64 lower-case hexadecimal digits")
    # null: no byte count was recorded with the lock; the fetch caps the body at its own maximum either way.
    if size is not None and (type(size) is not int or not 0 < size <= MAX_SIZE):
        found.append(f"{at}: size must be a whole number of bytes above 0, or null, and at most {MAX_SIZE}")
    return found


def _module_artifact(at: str, artifact: dict[str, Any]) -> list[str]:
    found = []
    if artifact["name"] != "module":
        found.append(f"{at}: a Go module's name is module")
    if not isinstance(artifact["path"], str) or not MODULE_PATH.fullmatch(artifact["path"]):
        found.append(f"{at}: path must be a Go module path")
    if not isinstance(artifact["version"], str) or not MODULE_VERSION.fullmatch(artifact["version"]):
        found.append(f"{at}: version must be a Go module version, v<major>.<minor>.<patch>")
    if not isinstance(artifact["h1"], str) or not H1.fullmatch(artifact["h1"]):
        found.append(f"{at}: h1 must be the module's go.sum hash, h1:<base64 SHA-256>")
    return found


def _image_artifact(at: str, artifact: dict[str, Any]) -> list[str]:
    found = []
    if artifact["name"] != "image":
        found.append(f"{at}: an image's name is image")
    if not isinstance(artifact["ref"], str) or not IMAGE_REF.fullmatch(artifact["ref"]):
        found.append(f"{at}: ref must be <registry>/<repository>:<tag>@sha256:<digest>")
    return found


def locked_folders(root: Path | None = None) -> dict[str, str]:
    """Each build folder that takes a tool lock, with the tool whose trust row it answers to: the catalog's wrapper
    folder of every tool with a trust row. Raises TrustRootError when the table cannot be read, and LockError when
    the catalog cannot."""
    repo = _repo(root)
    rows = trust_rows(repo)
    try:
        catalog = yaml.safe_load((repo / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError) as exc:
        raise LockError(f"catalog/tools.yaml: cannot be read: {exc}") from exc
    found: dict[str, str] = {}
    for row in rows:
        entry = catalog.get(row.tool) if isinstance(catalog, dict) else None
        wrapper = entry.get("wrapper") if isinstance(entry, dict) else None
        if isinstance(wrapper, str) and FOLDER.fullmatch(wrapper.rstrip("/")):
            found[wrapper.rstrip("/")] = row.tool
    return found


def lock_problems(root: Path | None = None) -> list[str]:
    """Every problem with the tool locks in the checkout; empty when each folder that takes a lock holds one that
    reads, names its trust row's tool and signer and the pins its folder builds from, and no other folder holds one."""
    repo = _repo(root)
    try:
        locked = locked_folders(repo)
        rows = {row.tool: row for row in trust_rows(repo)}
    except (TrustRootError, LockError) as exc:
        return [f"cannot check the tool locks: {exc}"]
    found: list[str] = []
    for name in sorted(p.parent.name for p in repo.glob(f"*/{LOCK}")):
        if name in locked:
            continue
        found.append(f"{name}/{LOCK}: {name} has no trust row with a build folder in catalog/tools.yaml, so it takes "
                     "no tool lock")
        try:
            read_lock(name, repo)
        except LockError as exc:
            if _JUDGE_TEXT in str(exc):
                found.append(str(exc))
    for name, tool in sorted(locked.items()):
        try:
            entry = read_lock(name, repo)
        except LockError as exc:
            message = str(exc)
            if message == f"{name}/{LOCK}: missing":
                message += f"; {tool} has a trust row, so its build folder needs a tool lock"
            found.append(message)
            continue
        found.extend(pin_problems(repo / name, entry, rows[tool]))
    return found


def pin_problems(path: Path, entry: dict[str, Any], row: TrustRow) -> list[str]:
    """Where a committed lock disagrees with its trust row or with the pins its build folder `path` builds from.

    The lock names its row's tool and signer, every address it names is on one of the row's hosts, and each artifact
    is the one the folder builds today: for openpgp a file the Dockerfile copies from the verified artifacts, with no
    ADD fetching anything during the build; for gosumdb the module line of go.sum and go.mod; for registry_digest the
    Dockerfile's base; and for pypi_hash a hash requirements.txt pins for the same version.
    """
    shown = f"{path.name}/{LOCK}"
    found: list[str] = []
    if entry["tool"] != row.tool:
        found.append(f"{shown}: names tool {entry['tool']}, and its folder's trust row is {row.tool}'s")
    want = {"kind": row.kind, "identity": row.identity}
    if entry["signer"] != want:
        found.append(f"{shown}: signer is {_sorted(entry['signer'])}, and {row.tool}'s trust row pins {_sorted(want)}")
        return found
    if row.kind != "openpgp" and entry["signature"]:
        found.append(f"{shown}: signer kind {row.kind} has no detached signature, so signature must be empty")
    addresses = [a["url"] for a in entry["artifacts"] if "url" in a] + ([entry["signature"]] if entry["signature"] else [])
    for address in addresses:
        match = URL.fullmatch(address)
        if match is not None and match["host"] not in row.hosts:
            found.append(f"{shown}: {match['host']} is not one of the hosts {row.tool}'s trust row names "
                         f"({', '.join(row.hosts) or 'none'})")
    try:
        if row.kind == "openpgp":
            found.extend(_copied(path, shown, entry))
        elif row.kind == "gosumdb":
            found.extend(_modules(path, shown, entry))
        elif row.kind == "registry_digest":
            found.extend(_bases(path, shown, entry))
        elif row.kind == "pypi_hash":
            found.extend(_wheels(path, shown, entry))
    except (OSError, UnicodeDecodeError) as exc:
        found.append(f"{shown}: cannot read the pins in {path.name}: {exc}")
    return found


def _sorted(mapping: dict[str, Any]) -> dict[str, Any]:
    return dict(sorted(mapping.items()))


def _logical_lines(text: str) -> list[str]:
    """The lines of a Dockerfile or requirements file with each backslash continuation joined to the next line."""
    return [" ".join(line.split()) for line in re.sub(r"\\\n", " ", text).splitlines()]


# A file the build copies from the verified artifacts Knight places beside the Dockerfile (supply.fetch).
COPY_ARTIFACT = re.compile(r"COPY (?:--\S+ )*artifacts/(?P<name>\S+) \S+")
FROM_LINE = re.compile(r"FROM (?:--platform=\S+ )?(?P<ref>\S+)(?: AS \S+)?", re.IGNORECASE)


def _copied(path: Path, shown: str, entry: dict[str, Any]) -> list[str]:
    """A signed tool's build copies each artifact the host fetch verified, by its lock name, and fetches nothing."""
    lines = _logical_lines((path / "Dockerfile").read_text(encoding="utf-8"))
    copied = {m["name"] for line in lines if (m := COPY_ARTIFACT.fullmatch(line))}
    found = [f"{shown}: artifact {a['name']} is not a file {path.name}/Dockerfile copies from artifacts/"
             for a in entry["artifacts"] if a["name"] not in copied]
    for line in lines:
        words = line.split(" ")
        remote = [w for w in words[1:] if "://" in w] if words[0].upper() == "ADD" else []
        if remote:
            found.append(f"{path.name}/Dockerfile: ADD fetches {remote[0]} during the build; Knight fetches and "
                         "verifies each artifact on the host (supply.fetch) and the Dockerfile copies it from "
                         "artifacts/")
    return found


def _modules(path: Path, shown: str, entry: dict[str, Any]) -> list[str]:
    sums = set((path / "go.sum").read_text(encoding="utf-8").splitlines())
    mod = (path / "go.mod").read_text(encoding="utf-8")
    found = []
    for a in entry["artifacts"]:
        at = f"{shown}: artifact module {a['path']} {a['version']}"
        if f"{a['path']} {a['version']} {a['h1']}" not in sums:
            found.append(f"{at} is not a line of {path.name}/go.sum with {a['h1']}")
        if not re.search(rf"(?m)^\s*(?:require\s+)?{re.escape(a['path'])} {re.escape(a['version'])}(?:\s|$)", mod):
            found.append(f"{at} is not what {path.name}/go.mod requires")
        if a["version"] != "v" + entry["version"]:
            found.append(f"{at}: the lock's version {entry['version']} is not the module's")
    return found


def _bases(path: Path, shown: str, entry: dict[str, Any]) -> list[str]:
    bases = {m["ref"] for line in _logical_lines((path / "Dockerfile").read_text(encoding="utf-8"))
             if (m := FROM_LINE.fullmatch(line))}
    found = []
    for a in entry["artifacts"]:
        if a["ref"] not in bases:
            found.append(f"{shown}: artifact image {a['ref']} is not a base {path.name}/Dockerfile builds from")
        match = IMAGE_REF.fullmatch(a["ref"])
        if match is not None and match["tag"] != entry["version"]:
            found.append(f"{shown}: version {entry['version']} is not the tag of the image it names, {match['tag']}")
    return found


REQUIREMENT = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9,._-]*\])?==(?P<version>\S+)")


def _normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _wheels(path: Path, shown: str, entry: dict[str, Any]) -> list[str]:
    pinned: dict[tuple[str, str], set[str]] = {}
    for line in _logical_lines((path / "requirements.txt").read_text(encoding="utf-8")):
        words = line.split(" ")
        match = REQUIREMENT.fullmatch(words[0]) if words and not words[0].startswith("#") else None
        if match is not None:
            hashes = {w.removeprefix("--hash=sha256:") for w in words[1:] if w.startswith("--hash=sha256:")}
            pinned[(_normal(match["name"]), match["version"])] = hashes
    found = []
    for a in entry["artifacts"]:
        wheel = WHEEL.fullmatch(a["name"])
        if wheel is None:
            found.append(f"{shown}: artifact {a['name']} is not a wheel; pip installs wheels only (--only-binary)")
            continue
        if wheel["version"] != entry["version"]:
            found.append(f"{shown}: artifact {a['name']} is not version {entry['version']}, the lock's")
        if a["sha256"] not in pinned.get((_normal(wheel["dist"]), wheel["version"]), set()):
            found.append(f"{shown}: artifact {a['name']} is not a hash {path.name}/requirements.txt pins for "
                         f"{wheel['dist']}=={wheel['version']}")
    return found


# --- the machine lock ----------------------------------------------------------------------------------------------
#
# The committed tool.lock is the repository tier, the version Knight's CI tested. A machine lock row names the version
# installed on this machine instead (GA-305a PR2 writes the latest verified one there). The machine lock is one file in
# the pinned Knight home, `machine_lock_path`, a JSON object of tool to lock entry, owner-only in an owner-only folder.
# `effective_lock` gives a folder's row as canonical lock bytes, and images.source_sha256 hashes and builds the folder
# as if its tool.lock held them, so `build:<folder>@<hash>`, and with it exec_sha256, names the installed version and
# `knight-exec/1` is unchanged (launch plan D3, option A). A machine lock Knight cannot trust refuses every call to a
# third-party tool, naming the file. A folder with no tool.lock never reads it, so its hash never moves.

TOOLS = "tools"
MACHINE_LOCK = "lock.json"
# The largest machine lock read, one mebibyte; a handful of rows is a few kilobytes.
MAX_MACHINE_LOCK = 1 << 20


class MachineLockError(LockError):
    """The machine lock in the Knight home is unsafe, cannot be read, or holds a row Knight refuses."""


def machine_lock_path() -> Path:
    """`<Knight home>/tools/lock.json`, under the home `paths.home` pins, and nowhere else."""
    # Imported here: the repository checker loads this module without the package's dependencies.
    from knight import paths

    return paths.home() / TOOLS / MACHINE_LOCK


def machine_lock() -> dict[str, dict[str, Any]]:
    """Each row of the machine lock, by tool; empty when there is no machine lock.

    Raises MachineLockError, naming the file, when it is a symbolic link or not a regular file, when it or its folder
    is not the user's own and owner-only, or when it is not a JSON object of tool to `knight-tool-lock/1` entry, each
    listed under the tool it names.
    """
    path = machine_lock_path()
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise MachineLockError(f"the machine lock {path} cannot be read: {exc}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise MachineLockError(f"the machine lock {path} is a symbolic link; it must be a regular file Knight wrote, "
                               "so remove it and run knight tools install")
    _private_folder(path)
    try:
        # No link is followed and a pipe never blocks the read.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise MachineLockError(f"the machine lock {path} cannot be read: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise MachineLockError(f"the machine lock {path} is not a regular file; remove it and run knight tools "
                                   "install")
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise MachineLockError(f"the machine lock {path} is not owner-only (mode {stat.S_IMODE(info.st_mode):o}): "
                                   "another user could change the version Knight builds, so remove it and run knight "
                                   "tools install")
        data = b""
        while len(data) <= MAX_MACHINE_LOCK:
            chunk = os.read(fd, MAX_MACHINE_LOCK + 1 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError as exc:
        raise MachineLockError(f"the machine lock {path} cannot be read: {exc}") from exc
    finally:
        os.close(fd)
    if len(data) > MAX_MACHINE_LOCK:
        raise MachineLockError(f"the machine lock {path} is over {MAX_MACHINE_LOCK} bytes")
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise MachineLockError(f"the machine lock {path} is not JSON: {exc}") from exc
    return _machine_rows(path, doc)


def _private_folder(path: Path) -> None:
    """Refuse a machine lock whose folder is a link, or not the user's own and closed to other users' writes."""
    folder = path.parent
    try:
        info = os.lstat(folder)
    except OSError as exc:
        raise MachineLockError(f"the machine lock {path} cannot be read: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise MachineLockError(f"the machine lock {path} sits in {folder}, which is a link, not the user's own, or "
                               "writable by other users, so another user could replace it; make the folder owner-only")


def _machine_rows(path: Path | str, doc: object) -> dict[str, dict[str, Any]]:
    """The rows of a machine lock, checked; raises MachineLockError naming `path` on the first problem."""
    if not isinstance(doc, dict):
        raise MachineLockError(f"the machine lock {path} must be one JSON object of tool to lock entry")
    rows: dict[str, dict[str, Any]] = {}
    for tool, entry in doc.items():
        if not isinstance(entry, dict):
            raise MachineLockError(f"the machine lock {path}: the row listed under {tool} is not a lock entry")
        found = _lock_shape(entry)
        if found:
            raise MachineLockError(f"the machine lock {path}: the row listed under {tool}: " + "; ".join(found))
        if entry["tool"] != tool:
            raise MachineLockError(f"the machine lock {path}: a row is listed under {tool} and names tool "
                                   f"{entry['tool']}; each row is listed under the tool it names")
        rows[tool] = entry
    return rows


def write_machine_lock(rows: dict[str, dict[str, Any]]) -> None:
    """Replace the machine lock with `rows`, each checked as `machine_lock` reads it, in an owner-only folder
    (paths.private_dir) through an owner-only temp file that takes the name only once it is flushed
    (paths.replace_private)."""
    from knight import paths

    path = machine_lock_path()
    checked = _machine_rows(path, rows)
    paths.private_dir(path.parent)
    paths.replace_private(path, canonical_lock_bytes(checked))


def effective_lock(folder: str, root: Path | None = None) -> bytes | None:
    """The bytes the context Knight hashes and builds for build folder `folder` holds in place of its tool.lock: the
    machine lock's row for the tool the folder's committed lock names, as canonical lock bytes, or None to keep the
    committed file.

    A folder with no tool.lock is None without reading the machine lock. Raises MachineLockError when the machine lock
    cannot be trusted (`machine_lock`) or when the row names another folder, and LockError when the committed lock
    cannot be read while the machine lock holds rows.
    """
    committed = _repo(root) / folder / LOCK
    if not FOLDER.fullmatch(folder) or not (committed.is_symlink() or committed.exists()):
        return None
    rows = machine_lock()
    if not rows:
        return None
    tool = read_lock(folder, root)["tool"]
    row = rows.get(tool)
    if row is None:
        return None
    if row["folder"] != folder:
        raise MachineLockError(f"the machine lock {machine_lock_path()}: the {tool} row names folder {row['folder']}, "
                               f"and {tool}'s committed lock sits in {folder}; remove the row and run knight tools "
                               "install")
    return canonical_lock_bytes(row)


# --- the verified fetch --------------------------------------------------------------------------------------------
#
# `fetch` gets a lock's artifacts from the tool's official source and keeps each one only once it verifies. It reaches
# only HTTPS hosts the trust row names, redirects included, through a TLS context built from the pinned certificate
# bundle alone (trust.context), and has no handler for any other scheme. Every body has a size cap, every socket a
# timeout, and nothing runs in the background: gpgv runs to its end inside the call. For an OpenPGP row the detached
# signature must verify with the system gpgv against the pinned key alone, and the good signature's primary key must be
# the row's fingerprint; then, for every kind, the artifact's SHA-256 must equal the lock's. Only then does the file
# take its name, `artifact_path(sha256)`, owner-only in the Knight home. A refusal removes what it wrote and leaves
# every artifact kept earlier as it was.
#
# At the repository tier only nmap's tarball is fetched on the host. naabu's module comes through the pinned Go
# builder, which checks it against go.sum, whose h1: line the lock names (`pin_problems`), so its fetch keeps nothing.
# A row that pins no identity (nobody has confirmed what its upstream signs) refuses, as does a Sigstore row
# until a verifier is approved.

ARTIFACTS = "artifacts"
# The largest artifact a fetch keeps, 256 mebibytes, whatever the lock says; nmap's tarball is about 13.
MAX_ARTIFACT = 256 << 20
# The largest detached signature a fetch reads, 64 kibibytes.
MAX_SIGNATURE = 64 << 10
# Seconds each socket operation of a fetch, and gpgv, may take.
FETCH_SECONDS = 60
MAX_REDIRECTS = 5
CHUNK = 1 << 20
# gpgv status keywords that refuse a signature whatever else the run printed.
REFUSING_STATUS = frozenset({"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY", "KEYEXPIRED",
                             "KEYREVOKED", "FAILURE", "NODATA", "UNEXPECTED", "BADARMOR"})
ARMOR_BEGIN = b"-----BEGIN PGP PUBLIC KEY BLOCK-----"
ARMOR_END = b"-----END PGP PUBLIC KEY BLOCK-----"


class FetchError(Exception):
    """An artifact was not fetched, or did not verify, so nothing was kept."""


def artifact_path(sha256: str) -> Path:
    """`<Knight home>/tools/artifacts/<sha256>`: where a verified artifact is kept, named by its SHA-256."""
    if not SHA256.fullmatch(sha256):
        raise FetchError(f"{sha256!r} is not a SHA-256, 64 lower-case hexadecimal digits")
    return machine_lock_path().parent / ARTIFACTS / sha256


def fetch(entry: dict[str, Any], row: TrustRow, *, today: datetime.date | None = None) -> dict[str, Path]:
    """Fetch the artifacts of lock `entry` from their official source, verify each under trust `row`, and keep them.

    Returns each kept artifact's name with its path, `artifact_path(sha256)`; empty when the tool's artifacts are not
    fetched on the host. `today` (by default the date in Coordinated Universal Time) is what the row's cooldown is
    counted to. Raises FetchError, having kept nothing, when the lock or the row breaks a rule, the release is younger
    than the cooldown, an address or a redirect leaves the row's hosts or HTTPS, a body is over its cap, gpgv is
    missing or does not report a good signature from the pinned key, or a SHA-256 differs from the lock's.
    """
    files = _fetchable(entry, row, today or datetime.datetime.now(datetime.UTC).date())
    if not files:
        return {}

    def owner_only() -> Path:
        from knight import paths

        folder = artifact_path(files[0]["sha256"]).parent
        paths.private_dir(folder)
        _owner_only_folder(folder)
        return folder

    return _verified(files, entry, row, owner_only, lambda artifact: artifact_path(artifact["sha256"]))


def _verified(files: list[dict[str, Any]], entry: dict[str, Any], row: TrustRow, prepare: Callable[[], Path],
              place: Callable[[dict[str, Any]], Path]) -> dict[str, Path]:
    """Download `files` into temp files in the folder `prepare` makes and returns once the signature is in hand, verify
    each, and only then give each its name, `place(artifact)`; on any refusal remove every temp file and keep nothing.
    """
    if shutil.which("gpgv") is None:
        raise FetchError(f"{row.tool}: gpgv is not installed, so the signature on {row.tool}'s release cannot be "
                         "checked; install GnuPG's gpgv and run knight doctor")
    # Imported here: the repository checker loads this module without the package's dependencies.
    from knight import paths, trust

    try:
        opener = _opener(row, trust.context())
    except trust.TrustError as exc:
        raise FetchError(f"{row.tool}: no TLS context from the pinned certificate bundle: {exc}") from exc
    signature = _download_bytes(opener, entry["signature"], MAX_SIGNATURE, f"{row.tool}'s signature")
    folder = prepare()
    temps: list[Path] = []
    try:
        for artifact in files:
            temp = _download_file(opener, artifact, folder, row.tool)
            temps.append(temp)
            verify_openpgp(signature, temp, row)
            verify_sha256(temp, artifact["sha256"], f"{row.tool} artifact {artifact['name']}")
        kept: dict[str, Path] = {}
        for artifact, temp in zip(files, temps, strict=True):
            path = place(artifact)
            os.replace(temp, path)
            kept[artifact["name"]] = path
        paths.fsync_dir(folder)
        return kept
    finally:
        for temp in temps:
            temp.unlink(missing_ok=True)


def stage(folder: str, lock: bytes, workdir: Path, *, root: Path | None = None,
          today: datetime.date | None = None) -> Path:
    """A build context for build folder `folder` at `workdir/<folder>`: a copy of the checkout's folder whose tool.lock
    holds `lock`, with each artifact the lock names fetched and verified as `fetch` verifies it and kept in the copy as
    `artifacts/<name>`, the path the folder's Dockerfile copies. Returns the context.

    It writes in `workdir` alone, never in the Knight home or the checkout (`root`, by default the gate's root), so the
    daily freshness scan (scripts/tool_freshness.py) builds the verified version and leaves no state behind. Raises
    FetchError, having removed the copy, when `lock` cannot be read or names another folder, its tool has no trust
    row, the folder cannot be copied, or `fetch` would refuse it, a row that pins no identity included.
    """
    shown = f"{folder}/{LOCK}"
    if not FOLDER.fullmatch(folder):
        raise FetchError(f"{shown}: {folder!r} is not one build folder name")
    repo = _repo(root)
    try:
        entry = parse_lock(lock, shown)
        rows = {row.tool: row for row in trust_rows(repo)}
    except (LockError, TrustRootError) as exc:
        raise FetchError(str(exc)) from exc
    if entry["folder"] != folder:
        raise FetchError(f"{shown}: names folder {entry['folder']}, and it is staged for {folder}")
    row = rows.get(entry["tool"])
    if row is None:
        raise FetchError(f"{shown}: {entry['tool']} has no trust row, so nothing its lock names can be verified")
    files = _fetchable(entry, row, today or datetime.datetime.now(datetime.UTC).date())
    context = workdir / folder
    if context.is_symlink() or context.exists():
        raise FetchError(f"cannot stage {folder}: {context} already exists")
    try:
        # Links are copied as links, as images._build copies a folder, so a link never brings in a file outside it.
        shutil.copytree(repo / folder, context, symlinks=True)
        # The copied tool.lock is unlinked first, so a link planted in its place is never written through.
        (context / LOCK).unlink(missing_ok=True)
        with open(context / LOCK, "xb") as out:
            out.write(lock)
    except OSError as exc:
        shutil.rmtree(context, ignore_errors=True)
        raise FetchError(f"cannot copy build folder {folder} to stage it: {exc}") from exc
    if not files:
        return context
    artifacts = context / ARTIFACTS

    def fresh() -> Path:
        try:
            # A folder that already holds an artifacts folder refuses: only verified files take that path.
            artifacts.mkdir(mode=0o700)
        except OSError as exc:
            raise FetchError(f"cannot stage {folder}'s artifacts in {artifacts}: {exc}") from exc
        return artifacts

    try:
        _verified(files, entry, row, fresh, lambda artifact: artifacts / artifact["name"])
    except BaseException:
        shutil.rmtree(context, ignore_errors=True)
        raise
    return context


def _fetchable(entry: dict[str, Any], row: TrustRow, today: datetime.date) -> list[dict[str, Any]]:
    """The file artifacts of `entry` to fetch on the host, once the lock and the row allow a fetch at all."""
    found = _lock_shape(entry)
    if found:
        raise FetchError(f"{row.tool}: the lock breaks {LOCK_FORMAT}: " + "; ".join(found))
    if entry["tool"] != row.tool:
        raise FetchError(f"{row.tool}: the lock names tool {entry['tool']}, and the trust row is {row.tool}'s")
    want = {"kind": row.kind, "identity": row.identity}
    if entry["signer"] != want:
        raise FetchError(f"{row.tool}: the lock's signer is {_sorted(entry['signer'])}, and the trust row pins "
                         f"{_sorted(want)}")
    if not row.identity:
        raise FetchError(f"{row.tool}: the trust row pins no identity (kind {row.kind}); nobody has confirmed "
                         "what its upstream signs, so Knight fetches nothing for it")
    if row.kind == "gosumdb":
        # The pinned Go builder fetches the module and checks it against go.sum, which the lock's h1: line matches.
        return []
    if row.kind != "openpgp":
        raise FetchError(f"{row.tool}: Knight has no verifier for kind {row.kind}, so it fetches nothing for it")
    released = datetime.date.fromisoformat(entry["released"])
    if (today - released).days < row.cooldown_days:
        raise FetchError(f"{row.tool} {entry['version']} came out on {released}, under the {row.cooldown_days}-day "
                         "cooldown its trust row sets; it can be fetched from "
                         f"{released + datetime.timedelta(days=row.cooldown_days)}")
    files = entry["artifacts"]
    if len(files) != 1:
        raise FetchError(f"{row.tool}: an openpgp lock names one artifact, the file its detached signature signs, and "
                         f"this one names {len(files)}")
    for address in [a["url"] for a in files] + [entry["signature"]]:
        _allowed(row, address, "the lock names")
    return list(files)


def _allowed(row: TrustRow, address: str, how: str) -> None:
    """Refuse an address that is not https:// on one of the row's hosts, with no port, user or password."""
    try:
        parts = urllib.parse.urlsplit(address)
        port = parts.port
    except ValueError as exc:
        raise FetchError(f"{row.tool}: {how} {address!r}, which is not an address: {exc}") from exc
    if parts.scheme != "https" or port is not None or parts.username is not None or parts.password is not None:
        raise FetchError(f"{row.tool}: {how} {address}; a fetch reaches https:// addresses only, with no port or user")
    if parts.hostname not in row.hosts:
        raise FetchError(f"{row.tool}: {how} {address}, and {parts.hostname} is not one of the hosts its trust row "
                         f"names ({', '.join(row.hosts) or 'none'})")


def _https_handler(context: Any) -> urllib.request.BaseHandler:
    """urllib's HTTPS handler on `context`; the tests put a fake in its place."""
    return urllib.request.HTTPSHandler(context=context)


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to an https:// address on one of the row's hosts."""

    max_redirections = MAX_REDIRECTS

    def __init__(self, row: TrustRow) -> None:
        self.row = row

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any,
                         newurl: str) -> urllib.request.Request | None:
        try:
            _allowed(self.row, newurl, f"{req.full_url} answered {code} with a redirect to")
        except FetchError:
            fp.close()
            raise
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener(row: TrustRow, context: Any) -> urllib.request.OpenerDirector:
    """An opener with HTTPS as its only scheme and redirects held to the row's hosts; no proxy, file or FTP handler."""
    opener = urllib.request.OpenerDirector()
    for handler in (_https_handler(context), _Redirects(row), urllib.request.HTTPDefaultErrorHandler(),
                    urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


def _open(opener: urllib.request.OpenerDirector, address: str, what: str, cap: int) -> Any:
    """The response for `address`, refused when its final address left the row's hosts or it announces over `cap`."""
    request = urllib.request.Request(address, headers={"User-Agent": "knight", "Accept-Encoding": "identity"})
    try:
        response = opener.open(request, timeout=FETCH_SECONDS)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise FetchError(f"{what}: {address} answered {exc.code} {exc.reason}") from exc
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        raise FetchError(f"{what}: {address} could not be fetched: {exc}") from exc
    try:
        length = response.headers.get("Content-Length")
        if length is not None and (not length.strip().isdigit() or int(length) > cap):
            raise FetchError(f"{what}: {address} announces {length.strip()} bytes, over its size cap of {cap}")
    except BaseException:
        response.close()
        raise
    return response


def _chunks(response: Any, address: str, what: str, cap: int) -> Iterator[bytes]:
    """Each chunk of a body, refused as soon as the total runs over `cap`."""
    total = 0
    try:
        while chunk := response.read(CHUNK):
            total += len(chunk)
            if total > cap:
                raise FetchError(f"{what}: {address} sent more than its size cap of {cap} bytes")
            yield chunk
    except (OSError, http.client.HTTPException) as exc:
        raise FetchError(f"{what}: {address} could not be read: {exc}") from exc


def _download_bytes(opener: urllib.request.OpenerDirector, address: str, cap: int, what: str) -> bytes:
    response = _open(opener, address, what, cap)
    with response:
        return b"".join(_chunks(response, address, what, cap))


def _download_file(opener: urllib.request.OpenerDirector, artifact: dict[str, Any], folder: Path, tool: str) -> Path:
    """The artifact's body in a new owner-only temp file in `folder`, held to the lock's size and MAX_ARTIFACT."""
    # Imported here: the repository checker loads this module without the package's dependencies.
    from knight import paths

    what = f"{tool} artifact {artifact['name']}"
    size = artifact["size"]
    cap = MAX_ARTIFACT if size is None else min(size, MAX_ARTIFACT)
    response = _open(opener, artifact["url"], what, cap)
    fd, name = tempfile.mkstemp(dir=folder, prefix=".", suffix=".part")
    temp = Path(name)
    try:
        with response, os.fdopen(fd, "wb") as out:
            total = 0
            for chunk in _chunks(response, artifact["url"], what, cap):
                out.write(chunk)
                total += len(chunk)
            out.flush()
            paths.flush(out.fileno())
        if size is not None and total != size:
            raise FetchError(f"{what}: {artifact['url']} sent {total} bytes, and the lock's size is {size}")
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    return temp


def _owner_only_folder(folder: Path) -> None:
    """Refuse an artifacts folder that is a link, or not the user's own and closed to other users' writes."""
    info = os.lstat(folder)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise FetchError(f"{folder} is a link, not the user's own, or writable by other users, so another user could "
                         "replace a verified artifact; make the folder owner-only")


def verify_sha256(path: Path, sha256: str, what: str) -> None:
    """Refuse the file at `path` unless its SHA-256 is `sha256`."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
    got = digest.hexdigest()
    if got != sha256:
        raise FetchError(f"{what}: SHA-256 is {got}, and the lock names {sha256}")


def verify_openpgp(signature: bytes, path: Path, row: TrustRow) -> None:
    """Refuse the file at `path` unless `signature` is a good detached signature over it from the row's pinned key.

    The system gpgv checks it against a keyring holding the pinned key alone, in an empty home folder of its own, so
    no key the user's own GnuPG trusts takes part. It passes only on a zero exit with a good signature whose primary
    key fingerprint is the row's identity, and with no status that marks a bad, expired or revoked signature or key.
    """
    gpgv = shutil.which("gpgv")
    if gpgv is None:
        raise FetchError(f"{row.tool}: gpgv is not installed, so the signature cannot be checked; install GnuPG's gpgv "
                         "and run knight doctor")
    keyring = _keyring(row.key)
    with tempfile.TemporaryDirectory(prefix="knight-gpgv-") as work:
        folder = Path(work)
        home = folder / "home"
        home.mkdir(mode=0o700)
        (folder / "pinned.gpg").write_bytes(keyring)
        (folder / "artifact.sig").write_bytes(signature)
        argv = [gpgv, "--homedir", str(home), "--status-fd", "1", "--keyring", str(folder / "pinned.gpg"),
                str(folder / "artifact.sig"), str(path)]
        try:
            run = subprocess.run(argv, capture_output=True, timeout=FETCH_SECONDS, check=False,
                                 env={"LC_ALL": "C", "PATH": os.defpath})
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FetchError(f"{row.tool}: gpgv did not run to its end: {exc}") from exc
    problem = _signature_problem(run.stdout.decode("utf-8", "replace"), run.returncode, row.identity)
    if problem is not None:
        raise FetchError(f"{row.tool}: the signature on {path.name} does not verify against the pinned key "
                         f"{row.identity}: {problem}")


def _signature_problem(status: str, code: int, identity: str) -> str | None:
    """Why gpgv's status lines and exit code do not show a good signature from primary key `identity`, or None."""
    lines = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] ")]
    words = [line[1:] for line in lines if len(line) > 1]
    refusing = sorted({w[0] for w in words if w[0] in REFUSING_STATUS})
    if refusing:
        return "gpgv reported " + ", ".join(refusing)
    if code != 0:
        return f"gpgv exited {code}"
    signatures = sum(1 for w in words if w[0] == "NEWSIG")
    good = sum(1 for w in words if w[0] == "GOODSIG")
    valid = [w for w in words if w[0] == "VALIDSIG"]
    if not valid or good != len(valid) or signatures not in (0, len(valid)):
        return "gpgv did not report a good signature for every signature it read"
    for w in valid:
        primary = w[10] if len(w) == 11 else ""
        if primary != identity:
            return f"it was made by key {primary or 'unknown'}, and the trust row pins {identity}"
    return None


def _keyring(key: bytes) -> bytes:
    """The pinned key as the binary OpenPGP packets gpgv reads as a keyring; an armored key is decoded first."""
    if not key.lstrip().startswith(ARMOR_BEGIN):
        return key
    text = key.replace(b"\r\n", b"\n")
    try:
        body = text.split(ARMOR_BEGIN, 1)[1].split(ARMOR_END, 1)[0]
        # Armor headers end at the first empty line; the line that starts with "=" is the optional checksum.
        lines = body.split(b"\n\n", 1)[1].split(b"\n")
        data = b"".join(line.strip() for line in lines if line.strip() and not line.startswith(b"="))
        return base64.b64decode(data, validate=True)
    except (IndexError, binascii.Error) as exc:
        raise FetchError(f"the pinned key is not armored OpenPGP text: {exc}") from exc
