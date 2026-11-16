"""One wrapped root per engagement: the key its evidence is sealed to, how that key is kept, and the writer card.

Each engagement gets 32 random bytes, its root. Every key the engagement needs is derived from the root with
HKDF-SHA256 (salt `knight/<engagement>`, one `info` per use, `USES`): the ML-KEM-768 seed and the X25519 private key
that make the evidence key pair (evidence.py), the name key for keyed file names, the token key for OSINT person
tokens, the loot handle key, and two uses kept for later (`payload`, `alias`). Deleting the one wrapped root
therefore destroys the evidence private key, so nothing sealed opens again. The name, token and loot handle keys
also sit in clear on the writer card, and a migrated engagement's carried token and loot handle keys sit in its
old plaintext key files too; those are gone only once close has run its writer card row and its plaintext
layout row.

The root is kept only wrapped, under a custody kind (KEY-01):

- `passphrase`: a key encryption key derived from the operator's passphrase with Argon2id (`ARGON2ID`: passes,
  memory in KiB, lanes), recorded beside the wrapped root so it can be read again. The passphrase comes from a
  prompt on the terminal or a file descriptor a script names (`passphrase_prompt`, `passphrase_fd`); nothing caches
  it between commands, and one read from a descriptor is zeroed once the command's reader has unwrapped its key.
- `file`: a random key encryption key in `$KNIGHT_HOME/kek.file`, for tests and CI and for scopes the operator owns.
  It is refused for a letter mode scope, since the key that unwraps sits on the same disk as the store: when a key
  is made, and at each later call or migration under a letter mode scope of an engagement keyed under it
  (`letter_refusal`).

Both can destroy the root by deleting its wrapped file. Copies of that file in backups made before the store was
excluded from them are out of reach; close says so. A kind that cannot destroy refuses to make a key, so every
engagement's evidence can be shredded at close.

The writer card (`writer.json`) holds the evidence public key, the suite writers seal with, and the name, token and
loot handle keys. It holds nothing that opens evidence, so runs and OSINT lookups read only the card: the run loop
never unwraps the root and never asks for a passphrase (owner decision A, encrypt-only). The one exception is a replay
call, which reads its finding from sealed records: the command that runs it (knight run, knight verify) unwraps the
root once before its first call and hands the run that reader (run.replay_reader). Before its first entry a call asks
`ensure` for the card, which makes the key there only under file custody. Read commands unwrap the root through
custody (`unwrapped`).

Making a key appends one `evidence_key` entry (`KEY`) to the engagement's audit chain with the public key's SHA-256,
the card's SHA-256, the suite and the custody kind. `writer_card` refuses a card that does not match that entry, and
`unwrapped` refuses a root whose derived public key does not, so a planted card or wrapped root is refused. A key is
made once, under the chain's lock, and never for an engagement whose chain holds `engagement_closed` or whose closed
marker (audit.closed_path) is there, whatever its chain holds; `ensure` hands out no card for one either. Key files the
chain does not name are never deleted or replaced: they are refused, or set aside when a creation cut short left them.

While a root is unwrapped, the process's core size limit is set to 0 for the rest of its life (RLIMIT_CORE, hard
limit included) and the root's bytes live in a bytearray that is zeroed after use. The limit stops a core file the
kernel writes itself; it does not stop a dump the kernel pipes to a collector, as a `core_pattern` that starts a
program does, since the kernel does not apply a limit of 0 there (core(5)). The collector's own rules decide whether
the dump is kept: Ubuntu's apport keeps the core of a packaged program, so a root can be left in /var/crash
(LIMITATIONS.md). Making a root sets the limit to 0 first too, before the root exists and before a passphrase is read. A passphrase read from a descriptor is held in a bytearray zeroed once the command has unwrapped
its key (`FdPassphrase.drop`). Python and the cryptography library make copies of key and passphrase bytes that cannot
be zeroed, such as the `bytes` a passphrase source returns and the copy Argon2id derives from, so this narrows what a
memory dump could hold; it does not promise a key or a passphrase is never copied.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import resource
import secrets
import sqlite3
import stat
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from knight import audit, evidence, paths, queuestore, records

KEY = "evidence_key"
CLOSED = audit.CLOSED
ROOT_BYTES = 32
# What the root derives, with the length of each: the evidence key pair, then the writer card's keys, then two uses
# kept for knightd's payload store and target aliases.
USES = {"evidence/mlkem768": 64, "evidence/x25519": 32, "names": 32, "tokens": 32, "loot-handles": 32,
        "payload": 32, "alias": 32}
# Argon2id for passphrase custody: passes, memory in KiB (64 MiB) and lanes. A wrapped root records its own, and a
# reader takes any between these and the ceiling below, so the figures can rise later.
ARGON2ID = (3, 65536, 4)
_ARGON2ID_CEILING = (64, 4 * 1024 * 1024, 64)
KINDS = ("passphrase", "file")
WRAPPED = "root.wrapped"
CARD = "writer.json"
KEK = "kek.file"
_VERSION = 1
_PASSPHRASE_BYTES = 4096
# The fewest characters a passphrase that wraps a new root may have, so a copied wrapped root does not fall to an
# offline guess of every short passphrase. Never applied when a root is unwrapped, so roots wrapped before stay readable.
PASSPHRASE_MIN = 12

Ask = Callable[[bool], bytes]


class KeystoreError(Exception):
    """An engagement's evidence key cannot be made, read or unwrapped as asked."""


def _check_id(engagement: str) -> None:
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise KeystoreError(f"engagement id {engagement!r} cannot name a key")


def _zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


def _no_core() -> None:
    """Set the core size limit to 0 for the rest of the process, hard limit included. It stops a core file the kernel
    writes itself, not a dump the kernel pipes to a collector (core(5)), so a collector that keeps dumps can still hold
    a root."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError) as exc:
        raise KeystoreError(f"core dumps could not be switched off ({exc}), so no root is unwrapped") from exc


def _read_private(path: Path) -> bytes:
    """The bytes of an owner-only regular file, never through a link. FileNotFoundError when it is missing."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KeystoreError(f"{path} is not a regular file")
        if st.st_mode & 0o077:
            raise KeystoreError(f"{path} can be read or written by users other than its owner; it must be mode 0600")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read()
    finally:
        os.close(fd)


def _create_whole(path: Path, data: bytes) -> None:
    """Make `path` an owner-only file holding `data`, unless another writer made it first.

    The bytes go to a new file beside it, which is then linked in under the name. A link never replaces a file, so the
    first writer wins, and a reader that finds the name finds every byte: two calls starting at once never read a
    key encryption key half written."""
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(name)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            paths.flush(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass
    finally:
        tmp.unlink(missing_ok=True)
    paths.fsync_dir(path.parent)


def _hex(doc: dict[str, Any], field: str, length: int, what: str) -> bytes:
    value = doc.get(field)
    try:
        raw = bytes.fromhex(value) if isinstance(value, str) else None
    except ValueError:
        raw = None
    if raw is None or len(raw) != length:
        raise KeystoreError(f"{what} has no {length}-byte {field} in hexadecimal")
    return raw


def _derive(root: bytearray, engagement: str, use: str) -> bytes:
    return HKDF(hashes.SHA256(), USES[use], salt=b"knight/" + engagement.encode("ascii"),
                info=b"knight/" + use.encode("ascii")).derive(root)


def fingerprint(public_key: evidence.PublicKey) -> str:
    """The SHA-256 the audit chain records for an evidence public key, over its X25519 and ML-KEM-768 parts."""
    mlkem_part = public_key.mlkem768.public_bytes_raw() if public_key.mlkem768 else b""
    return hashlib.sha256(b"knight-evidence-key/1\x00" + public_key.x25519.public_bytes_raw() + mlkem_part).hexdigest()


@dataclass(frozen=True)
class WriterCard:
    """What a writer holds: the evidence public key, the suite it seals with, and the keys that name, link and hand out."""

    engagement: str
    suite: int
    x25519: bytes
    mlkem768: bytes
    name_key: bytes
    token_key: bytes
    loot_key: bytes

    @property
    def public_key(self) -> evidence.PublicKey:
        return evidence.PublicKey(x25519.X25519PublicKey.from_public_bytes(self.x25519),
                                  mlkem.MLKEM768PublicKey.from_public_bytes(self.mlkem768))

    def fingerprint(self) -> str:
        return fingerprint(self.public_key)

    def encode(self) -> bytes:
        return (json.dumps({"version": _VERSION, "engagement": self.engagement, "suite": self.suite,
                            "x25519": self.x25519.hex(), "mlkem768": self.mlkem768.hex(),
                            "name_key": self.name_key.hex(), "token_key": self.token_key.hex(),
                            "loot_key": self.loot_key.hex()}, sort_keys=True) + "\n").encode("ascii")

    def sha256(self) -> str:
        return hashlib.sha256(self.encode()).hexdigest()


_CARD_FIELDS = {"version", "engagement", "suite", "x25519", "mlkem768", "name_key", "token_key", "loot_key"}


def _decode_card(raw: bytes, path: Path) -> WriterCard:
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise KeystoreError(f"{path} is not a writer card: it is not JSON") from exc
    if not isinstance(doc, dict) or set(doc) != _CARD_FIELDS or doc["version"] != _VERSION:
        raise KeystoreError(f"{path} is not a version {_VERSION} writer card")
    if type(doc["suite"]) is not int or doc["suite"] not in evidence.SUITE_NAMES:
        raise KeystoreError(f"{path} names suite {doc['suite']!r}, which this version does not write")
    if not isinstance(doc["engagement"], str):
        raise KeystoreError(f"{path} names no engagement")
    what = f"the writer card {path}"
    card = WriterCard(engagement=doc["engagement"], suite=doc["suite"], x25519=_hex(doc, "x25519", 32, what),
                      mlkem768=_hex(doc, "mlkem768", 1184, what), name_key=_hex(doc, "name_key", 32, what),
                      token_key=_hex(doc, "token_key", 32, what), loot_key=_hex(doc, "loot_key", 32, what))
    try:
        card.fingerprint()
    except ValueError as exc:
        raise KeystoreError(f"{path} holds a public key that does not parse") from exc
    return card


def _keys(root: bytearray, engagement: str, suite: int) -> tuple[evidence.PrivateKey, WriterCard]:
    private = evidence.PrivateKey(
        x25519=x25519.X25519PrivateKey.from_private_bytes(_derive(root, engagement, "evidence/x25519")),
        mlkem768=mlkem.MLKEM768PrivateKey.from_seed_bytes(_derive(root, engagement, "evidence/mlkem768")))
    public = private.public_key()
    assert public.mlkem768 is not None
    card = WriterCard(engagement=engagement, suite=suite, x25519=public.x25519.public_bytes_raw(),
                      mlkem768=public.mlkem768.public_bytes_raw(), name_key=_derive(root, engagement, "names"),
                      token_key=_derive(root, engagement, "tokens"), loot_key=_derive(root, engagement, "loot-handles"))
    return private, card


# --- custody ----------------------------------------------------------------------


def _aad(engagement: str, kind: str) -> bytes:
    return b"knight/root/1\x00" + kind.encode("ascii") + b"\x00" + engagement.encode("ascii")


def _wrapped_doc(raw: bytes, kind: str) -> dict[str, Any]:
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise KeystoreError("its wrapped root is not JSON") from exc
    if not isinstance(doc, dict) or doc.get("version") != _VERSION or doc.get("kind") not in KINDS:
        raise KeystoreError(f"its wrapped root is not a version {_VERSION} wrapped root of a known custody kind")
    if doc["kind"] != kind:
        raise KeystoreError(f"its root is wrapped under {doc['kind']} custody, not {kind}")
    return doc


class Custody:
    """How an engagement's root is kept: wrapped by `wrap`, read back by `unwrap`, shredded by `destroy`."""

    kind = ""
    can_destroy = False

    def wrap(self, engagement: str, root: bytearray) -> bytes:
        raise NotImplementedError

    def unwrap(self, engagement: str, wrapped: bytes) -> bytearray:
        raise NotImplementedError

    def destroy(self, engagement: str) -> None:
        """Delete the engagement's wrapped root, so nothing left on this disk unwraps it."""
        path = records.keys_dir(engagement) / WRAPPED
        path.unlink(missing_ok=True)
        if path.parent.is_dir():
            paths.fsync_dir(path.parent)


class FileCustody(Custody):
    """A random key encryption key in `$KNIGHT_HOME/kek.file` wraps each root. For tests, CI and scopes the operator owns."""

    kind = "file"
    can_destroy = True

    @staticmethod
    def path() -> Path:
        return records.home() / KEK

    def _kek(self, create: bool) -> bytes:
        path = self.path()
        if create and not path.exists():
            paths.private_dir(path.parent)
            _create_whole(path, secrets.token_bytes(32))
        try:
            kek = _read_private(path)
        except FileNotFoundError as exc:
            raise KeystoreError(f"no key encryption key at {path}") from exc
        if len(kek) != 32:
            raise KeystoreError(f"{path} is not a 32-byte key encryption key")
        return kek

    def wrap(self, engagement: str, root: bytearray) -> bytes:
        nonce = secrets.token_bytes(12)
        sealed = AESGCM(self._kek(create=True)).encrypt(nonce, bytes(root), _aad(engagement, self.kind))
        return (json.dumps({"version": _VERSION, "kind": self.kind, "nonce": nonce.hex(), "wrapped": sealed.hex()},
                           sort_keys=True) + "\n").encode("ascii")

    def unwrap(self, engagement: str, wrapped: bytes) -> bytearray:
        doc = _wrapped_doc(wrapped, self.kind)
        nonce, sealed = _hex(doc, "nonce", 12, "its wrapped root"), _hex(doc, "wrapped", ROOT_BYTES + 16, "its wrapped root")
        try:
            return bytearray(AESGCM(self._kek(create=False)).decrypt(nonce, sealed, _aad(engagement, self.kind)))
        except InvalidTag as exc:
            raise KeystoreError(f"its wrapped root does not open with the key encryption key in {self.path()}, "
                                "or it belongs to another engagement") from exc


class PassphraseCustody(Custody):
    """A key encryption key derived from the operator's passphrase with Argon2id wraps the root.

    `ask(new)` returns the passphrase; `new` is true when a root is being wrapped, so a prompt can ask twice, and then
    a passphrase shorter than PASSPHRASE_MIN characters is refused.
    """

    kind = "passphrase"
    can_destroy = True

    def __init__(self, ask: Ask | None = None) -> None:
        self._ask = ask

    def _passphrase(self, new: bool) -> bytearray:
        if self._ask is None:
            raise KeystoreError("passphrase custody needs the evidence key's passphrase, and this caller has no source "
                                "for one: run a command that reads evidence on a terminal, or give it --passphrase-fd N")
        value = bytearray(self._ask(new))
        if not value:
            raise KeystoreError("the passphrase is empty")
        if new:
            length = len(bytes(value).decode("utf-8", errors="replace"))
            if length < PASSPHRASE_MIN:
                _zero(value)
                raise KeystoreError(f"a new evidence key passphrase must be at least {PASSPHRASE_MIN} characters long; "
                                    f"this one has {length}, and nothing was made")
        return value

    @staticmethod
    def _kek(passphrase: bytearray, salt: bytes, params: tuple[int, int, int]) -> bytes:
        iterations, memory, lanes = params
        return Argon2id(salt=salt, length=32, iterations=iterations, lanes=lanes, memory_cost=memory).derive(bytes(passphrase))

    def wrap(self, engagement: str, root: bytearray) -> bytes:
        passphrase = self._passphrase(new=True)
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        try:
            kek = self._kek(passphrase, salt, ARGON2ID)
        finally:
            _zero(passphrase)
        sealed = AESGCM(kek).encrypt(nonce, bytes(root), _aad(engagement, self.kind))
        iterations, memory, lanes = ARGON2ID
        return (json.dumps({"version": _VERSION, "kind": self.kind, "kdf": "argon2id", "iterations": iterations,
                            "memory_kib": memory, "lanes": lanes, "salt": salt.hex(), "nonce": nonce.hex(),
                            "wrapped": sealed.hex()}, sort_keys=True) + "\n").encode("ascii")

    def unwrap(self, engagement: str, wrapped: bytes) -> bytearray:
        doc = _wrapped_doc(wrapped, self.kind)
        params = (doc.get("iterations"), doc.get("memory_kib"), doc.get("lanes"))
        if doc.get("kdf") != "argon2id" or not all(type(p) is int and low <= p <= high for p, low, high
                                                   in zip(params, ARGON2ID, _ARGON2ID_CEILING, strict=True)):
            raise KeystoreError("its wrapped root names Argon2id settings below this version's floor or above its "
                                f"ceiling (passes, KiB, lanes from {ARGON2ID} to {_ARGON2ID_CEILING})")
        salt, nonce = _hex(doc, "salt", 16, "its wrapped root"), _hex(doc, "nonce", 12, "its wrapped root")
        sealed = _hex(doc, "wrapped", ROOT_BYTES + 16, "its wrapped root")
        passphrase = self._passphrase(new=False)
        try:
            kek = self._kek(passphrase, salt, (doc["iterations"], doc["memory_kib"], doc["lanes"]))
        finally:
            _zero(passphrase)
        try:
            return bytearray(AESGCM(kek).decrypt(nonce, sealed, _aad(engagement, self.kind)))
        except InvalidTag as exc:
            raise KeystoreError("the passphrase does not open it, or it belongs to another engagement") from exc


class FdPassphrase:
    """A passphrase source for scripts (an `Ask`): the first line read from file descriptor `fd`, read once, then the
    fd closed.

    The line is held in a bytearray, and each ask hands out a `bytes` copy of it. `drop` zeroes the bytearray, and
    every ask after it is refused: records.py drops the command's source once its reader has unwrapped the key, and
    the command drops it when it ends.
    """

    def __init__(self, fd: int) -> None:
        self.fd = fd
        self._held: bytearray | None = None
        self._dropped = False

    def __call__(self, new: bool) -> bytes:
        if self._dropped:
            raise KeystoreError(f"the passphrase read from file descriptor {self.fd} was dropped once this command "
                                "unwrapped its key; a descriptor gives its passphrase to one unwrap")
        if self._held is None:
            data = bytearray()
            with os.fdopen(self.fd, "rb", closefd=True) as fh:
                while len(data) <= _PASSPHRASE_BYTES and not data.endswith(b"\n"):
                    piece = fh.read(1)
                    if not piece:
                        break
                    data += piece
            if len(data) > _PASSPHRASE_BYTES:
                _zero(data)
                raise KeystoreError(f"the passphrase on file descriptor {self.fd} is longer than {_PASSPHRASE_BYTES} "
                                    "bytes")
            end = len(data)
            while end and data[end - 1] in b"\r\n":
                end -= 1
            self._held = data[:end]
            _zero(data)
        return bytes(self._held)

    def drop(self) -> None:
        """Zero the passphrase held, and refuse every later ask."""
        if self._held is not None:
            _zero(self._held)
        self._dropped = True


def passphrase_fd(fd: int) -> FdPassphrase:
    """A passphrase source for scripts: the first line read from file descriptor `fd`, read once, then the fd closed."""
    return FdPassphrase(fd)


def passphrase_prompt() -> Ask:
    """A passphrase source for a person: a prompt on the terminal that does not echo, asked twice for a new root."""

    def ask(new: bool) -> bytes:
        if not sys.stdin.isatty():
            raise KeystoreError("passphrase custody asks for the evidence key's passphrase on a terminal, and this "
                                "command has none; run it on a terminal, or give it --passphrase-fd N, which every "
                                "command that reads evidence and knight evidence migrate take")
        first = getpass.getpass("Evidence key passphrase: ")
        if new and getpass.getpass("The same passphrase again: ") != first:
            raise KeystoreError("the two passphrases differ; nothing was made")
        return first.encode("utf-8")

    return ask


def configured(ask: Ask | None = None) -> Custody:
    """The custody kind `[evidence] custody` names in `$KNIGHT_HOME/knight.toml`; passphrase when it names none."""
    path = records.home() / "knight.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise KeystoreError(f"cannot read {path}: {exc}") from exc
    table = doc.get("evidence", {})
    if not isinstance(table, dict):
        raise KeystoreError(f"{path}: [evidence] is a table")
    kind = table.get("custody", "passphrase")
    if kind == "passphrase":
        return PassphraseCustody(ask)
    if kind == "file":
        return FileCustody()
    raise KeystoreError(f"{path}: [evidence] custody {kind!r} is not a custody kind this version has; it has "
                        f"{' and '.join(KINDS)}, and no keychain kind is built")


def custody_of(entries: list[dict[str, Any]], ask: Ask | None = None) -> Custody:
    """The custody kind the chain's `evidence_key` entry names, which is the kind its root was wrapped under.

    knight.toml chooses the kind only for a key not yet made, so a home that changed it since still reads every older
    engagement. `ask` is the passphrase source for passphrase custody. A chain with no `evidence_key` entry gets the kind
    knight.toml names, and unwrapping then refuses it for having no key.
    """
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == KEY and isinstance(data, dict):
            kind = data.get("custody")
            if kind == PassphraseCustody.kind:
                return PassphraseCustody(ask)
            if kind == FileCustody.kind:
                return FileCustody()
            raise KeystoreError(f"the evidence_key entry names custody {kind!r}, which this version does not have; it has "
                                f"{' and '.join(KINDS)}")
    return configured(ask)


# --- making, reading and unwrapping -----------------------------------------------


def _entries(engagement: str) -> list[dict[str, Any]]:
    try:
        return audit.entries(engagement)
    except audit.AuditError as exc:
        raise KeystoreError(f"the audit chain of {engagement} does not verify: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise KeystoreError(_unreadable(engagement, exc)) from exc


def _unreadable(engagement: str, exc: Exception) -> str:
    return (f"the audit chain of {engagement} cannot be read ({exc}); no key is read or made for it, and its key files "
            "are kept as they are: restore the chain from a backup first")


# What a key file a creation cut short left is renamed to: its name, this, and the time in UTC.
SET_ASIDE = ".set-aside-"
# How many names, the dated one and then -1, -2 and on, a move aside tries before it gives up.
SET_ASIDE_TRIES = 1000


def _chain_file(engagement: str) -> tuple[int, int, int] | None:
    """The device, inode and size of the engagement's chain file, or None when there is none."""
    try:
        found = os.lstat(audit.chain_path(engagement))
    except FileNotFoundError:
        return None
    except (OSError, audit.AuditError) as exc:
        raise KeystoreError(_unreadable(engagement, exc)) from exc
    return found.st_dev, found.st_ino, found.st_size


def _left(engagement: str) -> list[str]:
    """The names of the key files the engagement's keys folder holds, whatever they hold."""
    folder = records.keys_dir(engagement)
    return [name for name in (WRAPPED, CARD) if os.path.lexists(folder / name)]


def _stored(engagement: str) -> Path | str | None:
    """The first thing the engagement holds that was written under its key, or None when it holds nothing.

    Every place: the store outside its keys folder (evidence, runs, osint records and raw replies, loot, plans, tool
    keys), its reports folder (records.report_dir), and its rows in the queue (queuestore.queue_path), whose call
    documents are sealed under its payload key. A place that cannot be read refuses, so the key files are kept."""
    keys = records.keys_dir(engagement)
    pending = [records.engagement_dir(engagement), records.report_dir(engagement)]
    queue = queuestore.queue_path()
    if os.path.lexists(queue):
        try:
            store = queuestore.SqliteQueue(queue)
            try:
                rows = store.rows(engagement)
            finally:
                store.close()
        except (queuestore.QueueError, sqlite3.Error, OSError) as exc:
            raise KeystoreError(f"the queue at {queue} cannot be read for rows of {engagement} ({exc}), so its key files "
                                "are kept as they are") from exc
        if rows:
            return f"{len(rows)} queued call row(s) in {queue}"
    while pending:
        folder = pending.pop()
        try:
            with os.scandir(folder) as found:
                for item in found:
                    path = Path(item.path)
                    if path == keys:
                        continue
                    if not item.is_dir(follow_symlinks=False):
                        return path
                    pending.append(path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise KeystoreError(f"the store of {engagement} cannot be read at {folder} ({exc}), so its key files are "
                                "kept as they are") from exc
    return None


def _leftovers_refusal(engagement: str, entries: list[dict[str, Any]], chain: tuple[int, int, int] | None) -> str | None:
    """Why key files on disk with no `evidence_key` entry are kept and no key is made; None when there are none, or
    when they are what a creation cut short leaves.

    A creation writes its files under the chain's lock, and the lock comes with the chain file, so a creation cut short
    leaves an empty chain file: zero bytes, whatever a read of it gives. Only then, and only while the store holds
    nothing sealed, are the files set aside."""
    left = _left(engagement)
    if not left:
        return None
    folder = records.keys_dir(engagement)
    found = " and ".join(str(folder / name) for name in left)
    abandon = (f"or, to abandon the engagement on purpose, run knight halt {engagement} --reason <why>, then knight "
               f"engagement close {engagement}, and go on under a new engagement id")
    if chain is None:
        return (f"engagement {engagement} has no audit chain at {audit.chain_path(engagement)}, yet {found} are there: "
                "its chain was removed or lost, or a power loss took a new chain's name, and whatever was sealed under "
                "that key opens only with it. Knight kept the files as they are and made no key. Restore the chain "
                f"from a backup, {abandon}")
    if entries:
        return (f"the audit chain of {engagement} names no evidence key, yet {found} are there: they are not what a "
                "creation cut short leaves, and whatever was sealed under that key opens only with it. Knight kept the "
                f"files as they are and made no key. Restore the chain that names the key from a backup, {abandon}")
    if chain[2] != 0:
        return (f"the audit chain of {engagement} at {audit.chain_path(engagement)} reads as no entries but is not zero "
                f"bytes ({chain[2]}), yet {found} are there: only a chain file of zero bytes is what a creation cut short "
                f"leaves. Knight kept the files as they are and made no key. Restore the chain from a backup, {abandon}")
    stored = _stored(engagement)
    if stored is not None:
        return (f"the store of {engagement} holds {stored}, sealed under the key in {found}, which its empty audit chain "
                "does not name, and only that key opens it. Knight kept the files as they are and made no key. Restore "
                f"the chain from a backup, {abandon}")
    return None


def _set_aside(folder: Path, names: list[str]) -> list[str]:
    """Move each key file in `names` to a dated name no file holds. Nothing is deleted or written over.

    The move is a hard link to the new name, which fails on a name a file already holds, so a name taken between any
    look and the move is never replaced; the next name is tried. Only once the link stands is the old name removed. A
    move cut short between the two leaves the file under both names, and the next creation sets it aside again. Runs
    in `create`'s install, under the chain's lock, and raises OSError when no link can be made."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    moved = []
    for name in names:
        for n in range(SET_ASIDE_TRIES):
            target = folder / f"{name}{SET_ASIDE}{stamp}{f'-{n}' if n else ''}"
            try:
                os.link(folder / name, target, follow_symlinks=False)
                break
            except FileExistsError:
                continue
        else:
            raise OSError(f"no free name to set {folder / name} aside under after {SET_ASIDE_TRIES} tries")
        os.unlink(folder / name)
        moved.append(target.name)
    paths.fsync_dir(folder)
    return moved


def _marker_refusal(engagement: str) -> str | None:
    """Why no key is made or read for an engagement whose closed marker (audit.closed_path) is there; None when it is not.

    Read before the chain and whatever the chain holds: a closed engagement whose chain was removed still reads closed.
    A marker that cannot be looked at for any reason but its absence counts as there."""
    path = audit.closed_path(engagement)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        pass
    return (f"engagement {engagement} is closed ({path}): a closed engagement gets no new key and none is read for it, "
            "whatever its audit chain holds, and reopening it needs a new engagement id")


def _refusal(entries: list[dict[str, Any]], engagement: str) -> str | None:
    marked = _marker_refusal(engagement)
    if marked:
        return marked
    kinds = {entry.get("kind") for entry in entries}
    if CLOSED in kinds:
        return (f"engagement {engagement} is closed; a closed engagement gets no new key, and reopening it needs a "
                "new engagement id")
    if KEY in kinds:
        return f"engagement {engagement} has its evidence key already; a second root would orphan what is sealed"
    return None


def _anchor(entries: list[dict[str, Any]], engagement: str) -> dict[str, Any]:
    """The data of the chain's one `evidence_key` entry; refused once the engagement is closed, its key destroyed."""
    shut = audit.closed_entry(entries)
    if shut is not None:
        raise KeystoreError(audit.closed_refusal(engagement, shut))
    found = [entry for entry in entries if entry.get("kind") == KEY]
    if not found:
        raise KeystoreError(f"engagement {engagement} has no evidence key in its audit chain")
    if len(found) > 1:
        raise KeystoreError(f"the audit chain of {engagement} names {len(found)} evidence keys, and an engagement has "
                            "one")
    data = found[0].get("data")
    if not isinstance(data, dict) or type(data.get("suite")) is not int or data["suite"] not in evidence.SUITE_NAMES:
        raise KeystoreError(f"the evidence_key entry of {engagement} names no suite this version reads")
    return data


# Time Machine's command line; None where there is no Time Machine. Tests point it at a fake, or at None.
TMUTIL: str | None = "/usr/bin/tmutil" if sys.platform == "darwin" else None


def backup_targets() -> list[Path]:
    """What a backup must not copy: the sealed store, and the file custody key encryption key when there is one.

    The key encryption key is named by whether its file exists, never by the kind knight.toml names now, so a home
    that moved to passphrase custody still keeps the file older engagements' roots are wrapped under out of backups.
    """
    return [records.engagements_dir(), *([FileCustody.path()] if FileCustody.path().exists() else [])]


def exclude_from_backups(targets: list[Path]) -> tuple[list[Path], list[str]]:
    """Keep each existing path in `targets` out of Time Machine (`tmutil addexclusion`).

    Returns the paths excluded and, for each other one, why not. Off macOS there is no Time Machine, and nothing is
    done. An exclusion that already holds is set again, which tmutil accepts.
    """
    if TMUTIL is None:
        return [], []
    excluded: list[Path] = []
    missed: list[str] = []
    for path in targets:
        if not path.exists():
            continue
        try:
            done = subprocess.run([TMUTIL, "addexclusion", str(path)], capture_output=True, text=True, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            missed.append(f"{path}: {exc}")
            continue
        if done.returncode == 0:
            excluded.append(path)
        else:
            missed.append(f"{path}: tmutil exited {done.returncode}: {done.stderr.strip()[:200]}")
    return excluded, missed


def _letter(scope: dict[str, Any]) -> bool:
    """True for a letter mode scope, read as authorize.py reads it."""
    auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
    return isinstance(auth, dict) and auth.get("mode") == "letter"


def letter_refusal(engagement: str, entries: list[dict[str, Any]], scope: dict[str, Any]) -> str | None:
    """Why a key the chain says was made under file custody is refused for `scope`, a letter mode scope; else None.

    File custody is refused for a letter mode scope when a key is made (`create`), and a key keeps its custody kind for
    good, so a letter mode scope signed later for an engagement keyed under file custody is refused at every use.
    """
    if not _letter(scope) or not any(entry.get("kind") == KEY for entry in entries):
        return None
    if custody_of(entries).kind != FileCustody.kind:
        return None
    return (f"the evidence key of {engagement} was made under file custody, which is refused for a letter mode scope: its "
            "key encryption key sits on the same disk as the evidence; a key never changes custody, so do the client "
            "work under a new engagement id with [evidence] custody = \"passphrase\" in knight.toml")


def create(engagement: str, custody: Custody, *, scope: dict[str, Any], suite: int = evidence.HYBRID,
           carried: dict[str, bytes] | None = None) -> WriterCard:
    """Make `engagement`'s root, keep it wrapped under `custody`, write its writer card and anchor both in its chain.

    `scope` is the engagement's verified scope, read for its authorization mode. Refused when the custody kind
    cannot destroy, when it is file custody and the scope is letter mode, and when the chain already names a key or
    the engagement is closed. Key files the chain does not name are kept and refused (`_leftovers_refusal`), unless
    a creation cut short left them: an empty chain file and nothing in the store. Those are moved to a dated
    name no file holds (`_set_aside`), never deleted or written over, and the `evidence_key` entry names them under
    `set_aside`.
    `carried` holds the token key and loot handle key an engagement kept before its evidence was sealed, by the use
    USES names (`tokens`, `loot-handles`); the card holds them in place of the ones the root derives, so tokens and
    handles made before keep linking, and the `evidence_key` entry names which were carried.
    """
    _check_id(engagement)
    # Before the root exists and before custody reads a passphrase, as unwrapped does before it unwraps one.
    _no_core()
    if not custody.can_destroy:
        raise KeystoreError(f"{custody.kind} custody cannot destroy a key, so it cannot hold one: every engagement's "
                            "evidence must be shreddable at close; use passphrase or file custody")
    if custody.kind == FileCustody.kind and _letter(scope):
        raise KeystoreError("file custody is refused for a letter mode scope: its key encryption key sits on the same "
                            "disk as the evidence; set [evidence] custody = \"passphrase\" in knight.toml")
    if suite not in evidence.SUITE_NAMES:
        raise KeystoreError(f"suite {suite!r} is not one this version writes")
    carried = dict(carried or {})
    if not set(carried) <= {"tokens", "loot-handles"} or any(len(key) != USES[use] for use, key in carried.items()):
        raise KeystoreError("only a 32-byte token key and loot handle key can be carried into a writer card")
    entries = _entries(engagement)
    chain = _chain_file(engagement)
    why = _refusal(entries, engagement) or _leftovers_refusal(engagement, entries, chain)
    if why:
        raise KeystoreError(why)
    root = bytearray(secrets.token_bytes(ROOT_BYTES))
    try:
        _, card = _keys(root, engagement, suite)
        wrapped = custody.wrap(engagement, root)
    finally:
        _zero(root)
    card = replace(card, token_key=carried.get("tokens", card.token_key),
                   loot_key=carried.get("loot-handles", card.loot_key))
    data = {"fingerprint": card.fingerprint(), "card_sha256": card.sha256(), "suite": suite, "custody": custody.kind}
    if carried:
        data["carried"] = sorted(carried)
    # The store and the key encryption key leave Time Machine before the first object is sealed, whether a run or a
    # migration makes the key: a backup holding the wrapped root and what unwraps it outlives the shred at close. An
    # exclusion tmutil refused is named in the entry, so close names the backups it cannot reach.
    paths.private_dir(records.engagements_dir())
    _excluded, missed = exclude_from_backups(backup_targets())
    if missed:
        data["not_excluded"] = missed

    def install(entries: list[dict[str, Any]]) -> str | None:
        # Under the chain's lock: nothing can anchor another key between this check and the entry.
        # A chain file other than the one read before the lock counts as none: this append may have just made it.
        # The same file is judged by its size now.
        now = _chain_file(engagement)
        same = now is not None and chain is not None and now[:2] == chain[:2]
        refused = _refusal(entries, engagement) or _leftovers_refusal(engagement, entries, now if same else None)
        if refused:
            return refused
        folder = paths.private_dir(records.keys_dir(engagement))
        left = _left(engagement)
        if left:
            try:
                data["set_aside"] = _set_aside(folder, left)
            except OSError as exc:
                return f"the key files a creation of {engagement} cut short left could not be set aside ({exc})"
        paths.write_private(folder / WRAPPED, wrapped)
        paths.write_private(folder / CARD, card.encode())
        return None

    try:
        audit.append(engagement, KEY, data, check=install)
    except audit.AuditError as exc:
        raise KeystoreError(str(exc)) from exc
    return card


def writer_card(engagement: str) -> WriterCard:
    """The engagement's writer card, once it matches the `evidence_key` entry in the verified chain. Never unwraps."""
    _check_id(engagement)
    return _writer_card(engagement, _entries(engagement))


def _writer_card(engagement: str, entries: list[dict[str, Any]]) -> WriterCard:
    anchor = _anchor(entries, engagement)
    path = records.keys_dir(engagement) / CARD
    try:
        card = _decode_card(_read_private(path), path)
    except FileNotFoundError as exc:
        raise KeystoreError(f"engagement {engagement} has no writer card at {path}") from exc
    if card.engagement != engagement or card.suite != anchor["suite"] \
            or card.fingerprint() != anchor.get("fingerprint") or card.sha256() != anchor.get("card_sha256"):
        raise KeystoreError(f"the writer card {path} does not match the evidence key its audit chain names; a card "
                            "that may be planted is refused")
    return card


# The writer card ensure last read for each engagement in this process, by $KNIGHT_HOME and engagement. An engagement
# has one key for good, so a call seals with the card it was handed at its start, even when the chain breaks under it.
_ENSURED: dict[tuple[str, str], WriterCard] = {}


def ensured(engagement: str) -> WriterCard:
    """The writer card ensure handed out for the engagement in this process, or else writer_card's."""
    held = _ENSURED.get((str(records.home()), engagement))
    return held if held is not None else writer_card(engagement)


def forget() -> None:
    """Drop every writer card ensure handed out, so the next writer reads the card again."""
    _ENSURED.clear()


def scope_refusal(engagement: str, scope: dict[str, Any]) -> str | None:
    """Why a call naming `engagement` gets no evidence key under `scope`, a scope for another engagement; None when it names it."""
    if scope.get("engagement") == engagement:
        return None
    return (f"the call names engagement {engagement}, and its verified scope is for {scope.get('engagement')!r}; no "
            "evidence key is read or made for an engagement its scope does not name")


def ensure(engagement: str, *, scope: dict[str, Any]) -> WriterCard:
    """The writer card a run or a lookup seals with, its key made first under file custody when the engagement has none.

    The card is kept for the process (`ensured`), so what the call writes is sealed with it.
    """
    card = _ensure(engagement, scope)
    _ENSURED[(str(records.home()), engagement)] = card
    return card


def _ensure(engagement: str, scope: dict[str, Any]) -> WriterCard:
    """ensure's work.

    Asked before a call's first entry. A run's call refused here is not recorded; an OSINT lookup refused here is
    recorded as one refused `osint_query` entry, as every refused lookup is (osint.py). A run never asks for a passphrase, so
    under passphrase custody an engagement with no key is refused and pointed at `knight evidence migrate`, which
    makes one with the operator there. An engagement whose chain names records written before it had a key, or whose
    own plaintext folders still hold raw replies, loot or key files (records.unmigrated), is refused the same way, under
    either kind: a key made beside them would leave them unsealed. `scope` is the call's
    verified scope, which `create` reads for its authorization mode. A call whose engagement is not the scope's is
    refused before anything is read or written, so no key is made, or judged by its mode, under another engagement's
    scope. A chain lock that runs out raises audit.LockTimeout.
    """
    _check_id(engagement)
    try:
        why = scope_refusal(engagement, scope) or _marker_refusal(engagement)
    except audit.AuditError as exc:
        # audit.closed_path refuses an id that differs only by case from an existing one, as audit.entries does below:
        # the same KeystoreError, so a caller that catches it alone (run.py, osint.py, callback.py) still does.
        raise KeystoreError(f"the audit chain of {engagement} does not verify: {exc}") from exc
    if why:
        raise KeystoreError(why)
    try:
        entries = audit.entries(engagement)
    except audit.LockTimeout:
        # Knight's own lock: the caller classes it as infrastructure, never as a chain that does not verify.
        raise
    except audit.AuditError as exc:
        raise KeystoreError(f"the audit chain of {engagement} does not verify: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise KeystoreError(_unreadable(engagement, exc)) from exc
    # Before the key: a migration cut short after making it leaves records still unsealed.
    if records.unmigrated(entries, engagement):
        raise KeystoreError(records.migrate_refusal(engagement))
    if any(entry.get("kind") == KEY for entry in entries):
        refused = letter_refusal(engagement, entries, scope)
        if refused:
            raise KeystoreError(refused)
        return _writer_card(engagement, entries)
    custody = configured()
    if custody.kind != FileCustody.kind:
        raise KeystoreError(f"engagement {engagement} has no evidence key, and {custody.kind} custody makes one only with "
                            f"the operator there, never inside a run; run: {records.migrate_command(engagement)}")
    try:
        return create(engagement, custody, scope=scope)
    except KeystoreError:
        # Another call of the same engagement may have made the key between the read above and the chain's lock.
        again = _entries(engagement)
        if any(entry.get("kind") == KEY for entry in again):
            refused = letter_refusal(engagement, again, scope)
            if refused:
                raise KeystoreError(refused) from None
            return _writer_card(engagement, again)
        raise


@dataclass(frozen=True)
class Keys:
    """An unwrapped engagement key: the private key that opens its evidence, and its writer card."""

    private_key: evidence.PrivateKey
    card: WriterCard


@contextmanager
def unwrapped(engagement: str, custody: Custody) -> Iterator[Keys]:
    """The engagement's private key, unwrapped through `custody` for one read command, with the core size limit 0.

    The root is checked against the chain's `evidence_key` entry and zeroed when the block ends. Any failure raises
    KeystoreError naming the evidence key as unavailable.
    """
    _check_id(engagement)
    _no_core()
    root = bytearray()
    try:
        try:
            anchor = _anchor(_entries(engagement), engagement)
            path = records.keys_dir(engagement) / WRAPPED
            try:
                wrapped = _read_private(path)
            except FileNotFoundError as exc:
                raise KeystoreError(f"no wrapped root at {path}; it was destroyed at close, or never made") from exc
            root = custody.unwrap(engagement, wrapped)
            if len(root) != ROOT_BYTES:
                raise KeystoreError("its unwrapped root is not 32 bytes")
            private, card = _keys(root, engagement, anchor["suite"])
            if card.fingerprint() != anchor.get("fingerprint"):
                raise KeystoreError("its root does not give the public key its audit chain names")
        except KeystoreError as exc:
            raise KeystoreError(f"the evidence key for {engagement} is unavailable: {exc}") from exc
        yield Keys(private, card)
    finally:
        _zero(root)
