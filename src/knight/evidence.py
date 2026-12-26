"""The sealed object format: how one piece of an engagement's evidence is kept, encrypted to its public key.

Writers hold only the engagement's public key, so a process that seals evidence can never read it back (owner
decision A, 2026-10-25). Only a holder of the private key opens an object, and records.py is the one reader that
will. This module is pure: it names no path, reads and writes no file, and imports nothing else from Knight.

An object is three parts, one after the other:

1. The header, in clear: the magic `KNEV`, the format version (1), the suite id, the kind (such as `evidence`, `run`
   or `raw`) and the engagement id, each name after a one-byte length. It holds no plaintext hash: the audit chain
   keeps that, and a copy of the store without the chain, such as a backup, confirms no guessed output by it.
2. A fresh 256-bit content key, sealed with hybrid public key encryption (HPKE, RFC 9180) to the engagement's public
   key, with the header bytes as HPKE's `info`, so a changed header opens nothing.
3. The body: the plaintext in chunks of `CHUNK` bytes, each sealed with AES-256-GCM under the content key, the
   SHA-256 of the header as associated data, and a nonce of an 11-byte chunk counter and a last-chunk flag (the STREAM
   construction `age` uses). A chunk cut out, repeated or moved, or a body cut at a chunk boundary, fails its tag.

Suites: `HYBRID` (1) is ML-KEM-768 with X25519, HKDF-SHA256 and AES-256-GCM, the default, so evidence copied today
stays sealed against a later quantum attack for about 1.1 KB per object. `X25519` (2) is X25519 alone with the same
key derivation and cipher. A reader opens both with the same engagement key; a writer writes the suite it is given.

`open_` checks the engagement and kind against what the caller expects, then decrypts, then checks the plaintext
SHA-256 against the hash the caller's chain holds. `name` gives the file name an object is kept under: an HMAC-SHA256
of its kind and plaintext hash under the engagement's name key.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"KNEV"
VERSION = 1
HYBRID = 1
X25519 = 2
SUITE_NAMES = {HYBRID: "mlkem768-x25519", X25519: "x25519"}
_KEMS = {HYBRID: hpke.KEM.MLKEM768_X25519, X25519: hpke.KEM.X25519}
# Plaintext bytes per sealed chunk; each chunk adds a 16-byte tag.
CHUNK = 65536
TAG = 16
# A sealed content key: the KEM's encapsulation, then the 32-byte key and its tag.
_SEALED_KEY = 32 + TAG
# The id rule of paths.SAFE_ID, kept here so this module imports nothing from Knight.
_ENGAGEMENT = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_KIND = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_SHA256 = re.compile(r"[0-9a-f]{64}")

Sink = Callable[[bytes], object]


class EvidenceError(Exception):
    """A sealed object cannot be made, or does not open to what the caller expects."""


@dataclass(frozen=True)
class Header:
    """What an object says about itself in clear: the engagement it belongs to and its kind."""

    engagement: str
    kind: str

    def __post_init__(self) -> None:
        if not isinstance(self.engagement, str) or not _ENGAGEMENT.fullmatch(self.engagement) \
                or self.engagement in (".", ".."):
            raise EvidenceError(f"{self.engagement!r} is not an engagement id: letters, digits, dot, dash or "
                                "underscore, 1 to 128 characters")
        if not isinstance(self.kind, str) or not _KIND.fullmatch(self.kind):
            raise EvidenceError(f"{self.kind!r} is not a kind: a lower-case letter, then up to 31 lower-case letters, "
                                "digits, dashes or underscores")

    def encode(self, suite: int) -> bytes:
        kind, engagement = self.kind.encode("ascii"), self.engagement.encode("ascii")
        return MAGIC + bytes([VERSION, suite, len(kind)]) + kind + bytes([len(engagement)]) + engagement


@dataclass(frozen=True)
class PublicKey:
    """An engagement's evidence public key: its X25519 part, and its ML-KEM-768 part for the hybrid suite."""

    x25519: x25519.X25519PublicKey
    mlkem768: mlkem.MLKEM768PublicKey | None = None


@dataclass(frozen=True)
class PrivateKey:
    """An engagement's evidence private key. With its ML-KEM-768 part it opens both suites; without, X25519 alone."""

    x25519: x25519.X25519PrivateKey
    mlkem768: mlkem.MLKEM768PrivateKey | None = None

    def public_key(self) -> PublicKey:
        return PublicKey(self.x25519.public_key(), self.mlkem768.public_key() if self.mlkem768 else None)


def _suite(suite: int) -> hpke.Suite:
    return hpke.Suite(_KEMS[suite], hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


def _nonce(counter: int, last: bool) -> bytes:
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


class Writer:
    """Seals a stream to `sink` as it arrives, holding at most one chunk of plaintext.

    The header and the sealed content key go to `sink` at once; each full chunk goes once more data shows it is
    not the last. `close` seals the last chunk, marked as last, and returns the plaintext SHA-256 in hexadecimal,
    the hash the caller records in the chain.

    A sink that raises leaves the writer failed, and it refuses every later write and close: sealing a chunk again
    would reuse its nonce under the same content key, and close would return a hash over data never sealed.
    """

    def __init__(self, public_key: PublicKey, header: Header, sink: Sink, *, suite: int = HYBRID) -> None:
        if suite == HYBRID:
            if public_key.mlkem768 is None:
                raise EvidenceError("the hybrid suite needs the key's ML-KEM-768 part, and this public key has "
                                    "no ML-KEM-768 part")
            recipient: x25519.X25519PublicKey | hpke.MLKEM768X25519PublicKey = \
                hpke.MLKEM768X25519PublicKey(public_key.mlkem768, public_key.x25519)
        elif suite == X25519:
            recipient = public_key.x25519
        else:
            raise EvidenceError(f"suite {suite} is not one this version writes ({HYBRID} or {X25519})")
        head = header.encode(suite)
        content_key = secrets.token_bytes(32)
        sealed_key = _suite(suite).encrypt(content_key, recipient, info=head)
        self._aead = AESGCM(content_key)
        self._aad = hashlib.sha256(head).digest()
        self._sink = sink
        self._hash = hashlib.sha256()
        self._buffer = bytearray(CHUNK)
        self._fill = 0
        self._counter = 0
        self._closed = False
        self._failed = False
        sink(head + sealed_key)

    def write(self, data: bytes | bytearray | memoryview) -> None:
        self._usable()
        if self._closed:
            raise EvidenceError("this sealed object is closed; it takes no more data")
        view = memoryview(data).cast("B")
        self._hash.update(view)
        while view:
            if self._fill == CHUNK:
                self._emit(last=False)
            take = min(CHUNK - self._fill, len(view))
            self._buffer[self._fill:self._fill + take] = view[:take]
            self._fill += take
            view = view[take:]

    def close(self) -> str:
        self._usable()
        if self._closed:
            raise EvidenceError("this sealed object is closed already")
        self._emit(last=True)
        self._closed = True
        return self._hash.hexdigest()

    def _usable(self) -> None:
        if self._failed:
            raise EvidenceError("this sealed object failed: its sink refused a chunk, so it seals nothing more")

    def _emit(self, *, last: bool) -> None:
        chunk = memoryview(self._buffer)[:self._fill]
        sealed = self._aead.encrypt(_nonce(self._counter, last), chunk, self._aad)
        # Counted as used before the sink sees it, so a sink that raises leaves no nonce to seal under again.
        self._failed = True
        self._sink(sealed)
        self._failed = False
        self._counter += 1
        self._fill = 0


def seal(public_key: PublicKey, header: Header, data: bytes, *, suite: int = HYBRID) -> bytes:
    """`data` as one sealed object, in memory."""
    parts: list[bytes] = []
    writer = Writer(public_key, header, parts.append, suite=suite)
    writer.write(data)
    writer.close()
    return b"".join(parts)


def _read_header(blob: bytes) -> tuple[int, Header, int]:
    """The suite, the header and where the sealed content key starts."""
    if len(blob) < 8 or blob[:4] != MAGIC:
        raise EvidenceError("this is not a sealed object: it does not start with KNEV")
    if blob[4] != VERSION:
        raise EvidenceError(f"this sealed object is format version {blob[4]}; this version of Knight reads {VERSION}")
    suite = blob[5]
    if suite not in _KEMS:
        raise EvidenceError(f"this sealed object names suite {suite}, which this version does not read")
    end = 7 + blob[6]
    if len(blob) < end + 1 or len(blob) < end + 1 + blob[end]:
        raise EvidenceError("this sealed object is cut short in its header")
    kind, engagement = blob[7:end], blob[end + 1:end + 1 + blob[end]]
    try:
        header = Header(engagement=engagement.decode("ascii"), kind=kind.decode("ascii"))
    except UnicodeDecodeError as exc:
        raise EvidenceError("this sealed object's header names an engagement or kind that is not ASCII") from exc
    return suite, header, end + 1 + blob[end]


def open_(private_key: PrivateKey, blob: bytes, expect: Header, sha256: str) -> bytes:
    """The plaintext of `blob`, once it names `expect`'s engagement and kind, opens with `private_key`, has every
    chunk in place up to a marked last one, and hashes to `sha256`. Anything else raises EvidenceError.

    An object of another engagement is refused without saying whose it is: the words can reach a refused call's entry
    in the audit chain, which a bundle hands to the client."""
    if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
        raise EvidenceError(f"{sha256!r} is not a SHA-256 in lower-case hexadecimal")
    suite, header, start = _read_header(blob)
    if header.engagement != expect.engagement:
        raise EvidenceError(f"this sealed object belongs to another engagement, not {expect.engagement}")
    if header.kind != expect.kind:
        raise EvidenceError(f"this sealed object holds {header.kind}, not {expect.kind}")
    recipient: x25519.X25519PrivateKey | hpke.MLKEM768X25519PrivateKey
    if suite == HYBRID:
        if private_key.mlkem768 is None:
            raise EvidenceError("this sealed object is hybrid, and this private key has no ML-KEM-768 part")
        recipient = hpke.MLKEM768X25519PrivateKey(private_key.mlkem768, private_key.x25519)
    else:
        recipient = private_key.x25519
    body = start + _KEMS[suite].enc_length() + _SEALED_KEY
    if len(blob) < body + TAG:
        raise EvidenceError("this sealed object is cut short: its last chunk is missing")
    try:
        content_key = _suite(suite).decrypt(blob[start:body], recipient, info=blob[:start])
    except InvalidTag as exc:
        raise EvidenceError("this sealed object does not open with this key, or its header was changed") from exc
    aead = AESGCM(content_key)
    aad = hashlib.sha256(blob[:start]).digest()
    size = CHUNK + TAG
    count = -(-(len(blob) - body) // size)
    plain = bytearray()
    for index in range(count):
        piece = blob[body + index * size:body + (index + 1) * size]
        last = index == count - 1
        try:
            chunk = aead.decrypt(_nonce(index, last), piece, aad)
        except InvalidTag as exc:
            raise EvidenceError(f"chunk {index} of this sealed object is changed, out of order, or not the last one "
                                "the writer sealed: the object was cut, reordered or altered") from exc
        if last and not chunk and index:
            raise EvidenceError("this sealed object ends on an empty chunk, which no writer seals")
        plain += chunk
    if hashlib.sha256(plain).hexdigest() != sha256:
        raise EvidenceError(f"this sealed object does not match its hash {sha256}")
    return bytes(plain)


def name(name_key: bytes, kind: str, sha256: str) -> str:
    """The file name an object of `kind` with plaintext hash `sha256` is kept under: HMAC-SHA256 under the
    engagement's 32-byte name key, in hexadecimal. The same object gets the same name, so a store keeps it once."""
    if not isinstance(name_key, bytes) or len(name_key) != 32:
        raise EvidenceError("a name key is 32 bytes")
    if not isinstance(kind, str) or not _KIND.fullmatch(kind):
        raise EvidenceError(f"{kind!r} is not a kind")
    if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
        raise EvidenceError(f"{sha256!r} is not a SHA-256 in lower-case hexadecimal")
    return hmac.new(name_key, kind.encode("ascii") + b"\x00" + sha256.encode("ascii"), hashlib.sha256).hexdigest()
