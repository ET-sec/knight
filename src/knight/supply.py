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

This module imports only the standard library and PyYAML at load time, so the repository checker, which runs without
Knight's dependencies, reads the table through it.

Acronyms: Open Policy Agent (OPA), OpenPGP (the Open Pretty Good Privacy standard), Secure Hash Algorithm 256
(SHA-256), HyperText Transfer Protocol Secure (HTTPS), Python Package Index (PyPI).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Hashable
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
