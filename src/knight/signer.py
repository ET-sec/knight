"""The signer pair: the operator's Ed25519 key and a module lattice digital signature algorithm (ML-DSA) key beside it,
ML-DSA-65, signing one document together.

A pair signs a signature document `{"format": 2, "ed25519": <base64>, "mldsa65": <base64>}` over one document's
canonical bytes. Both halves sign one message: the kind's label (`knight/<kind>/2`), a zero byte, the pair's binding
(the SHA-256 of the Ed25519 public key's raw bytes then the ML-DSA-65 public key's raw bytes), then the bytes. The
ML-DSA-65 half also takes the label as its context; the library's Ed25519 takes none. Each half is so bound to its kind
and to the whole pair on its own: a scope's signature does not verify as an approval's, and when one key of a pair is
kept and the other replaced, no half signed under the old pair verifies under the new one.

Two functions verify, and neither picks its policy from the key it is handed. `verify` takes a PublicPair and nothing
else: the document is format 2 and both halves verify. A document missing either half, or with either half failing,
is refused, an ML-DSA half alone is refused always, and a format 1 signature, Ed25519 alone, is refused for the pair,
so the post-quantum half cannot be stripped. `verify_classical` takes a bare Ed25519 key and a format 1 document,
`{"format": 1, "ed25519": <base64>}` over the bare bytes as Knight signed before the pair, and only while the register
holds its row (CLASSICAL_ALLOWANCE): removing the row closes that door. A grep for verify_classical lists every place
that still takes Ed25519 alone.

This module loads no key from a file: every operator key is loaded in scope.private_pair or scope.public_pair, where
the anchor checks it (tests/test_anchor.py). Callers hand it loaded keys. It writes no file either: `pems` returns
the four PEM texts for the caller that writes the key files.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from knight import allowances, passkey

FORMAT_CLASSICAL = 1
FORMAT_PAIR = 2
ED25519 = "ed25519"
MLDSA65 = "mldsa65"
# The kinds of signed document, one per signing site of the plan's section 2. A label is the kind's own context;
# a new kind is a new word here, never a free string from a caller.
KINDS = frozenset(
    {
        "scope",
        "approval",
        "batch",
        "resume",
        "acknowledge",
        "repair",
        "release_hold",
        "callback",
        "close",
        "reject",
        # A person's yes to a business logic finding whose two runs they were shown.
        "confirm",
        "report",
        "continue",
        # The chain entry that marks where an engagement's history signed by Ed25519 alone ends and the pair
        # begins.
        "signer_pair",
        # The operator's statement over a bundle's manifest (decision 0047, item 4), which the stand-alone
        # checker verifies under this label.
        "bundle",
    }
)
# The exact byte lengths of each half's signature, and the exact length of its base64 text, checked before decoding.
LENGTHS = {ED25519: 64, MLDSA65: 3309}
TEXT_LENGTHS = {ED25519: 88, MLDSA65: 4412}
# The allowance register's row for format 1, Ed25519 alone (src/knight/allowances.py).
CLASSICAL_ALLOWANCE = "t1-23-signer-format-1"
# An Ed25519 signature as the chain stored it before the pair: 64 bytes, as 128 lowercase hex digits.
_HEX_SIGNATURE = re.compile(r"[0-9a-f]{128}")
_FIELDS = {FORMAT_CLASSICAL: frozenset({"format", ED25519}), FORMAT_PAIR: frozenset({"format", ED25519, MLDSA65})}


class SignerError(Exception):
    """A signature document is malformed, of another kind, or a half of it is missing or does not verify."""


@dataclass(frozen=True)
class PublicPair:
    """The public halves of a key pinned as a pair."""

    ed25519: Ed25519PublicKey
    mldsa65: MLDSA65PublicKey

    def __post_init__(self) -> None:
        if not isinstance(self.ed25519, Ed25519PublicKey) or not isinstance(self.mldsa65, MLDSA65PublicKey):
            raise SignerError("a public pair is an Ed25519 public key and an ML-DSA-65 public key")
        _not_small_order(self.ed25519)


@dataclass(frozen=True)
class PrivatePair:
    """The private halves: the Ed25519 key Knight has today and the ML-DSA-65 key beside it."""

    ed25519: Ed25519PrivateKey
    mldsa65: MLDSA65PrivateKey

    def __post_init__(self) -> None:
        if not isinstance(self.ed25519, Ed25519PrivateKey) or not isinstance(self.mldsa65, MLDSA65PrivateKey):
            raise SignerError("a private pair is an Ed25519 private key and an ML-DSA-65 private key")

    def public(self) -> PublicPair:
        return PublicPair(self.ed25519.public_key(), self.mldsa65.public_key())


def generate() -> PrivatePair:
    """A new pair."""
    return PrivatePair(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate())


def pems(pair: PrivatePair) -> tuple[bytes, bytes, bytes, bytes]:
    """The Ed25519 private and public PEM, then the ML-DSA-65 private and public PEM, unencrypted as scope.generate_key
    writes the Ed25519 key today.

    Whoever makes a key writes them so: one private key file holds both private
    halves, created with mode 0600 before a byte is written, and read back by one strict parser that returns the pair
    or an error, never one half alone. This function only returns the texts; it writes nothing."""
    out: list[bytes] = []
    for key in (pair.ed25519, pair.mldsa65):
        out.append(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        out.append(
            key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
    return out[0], out[1], out[2], out[3]


def binding(pair: PublicPair) -> bytes:
    """The SHA-256 of the Ed25519 public key's raw bytes then the ML-DSA-65 public key's raw bytes, each half's type
    checked first. A module function, so no subclass of PublicPair changes what is signed."""
    if not isinstance(pair.ed25519, Ed25519PublicKey) or not isinstance(pair.mldsa65, MLDSA65PublicKey):
        raise SignerError("a public pair is an Ed25519 public key and an ML-DSA-65 public key")
    return hashlib.sha256(pair.ed25519.public_bytes_raw() + pair.mldsa65.public_bytes_raw()).digest()


def _shown(value: object) -> str:
    """A value a document or a caller supplied, as a refusal may show it: a small int as itself, anything else by its
    type's name alone. Never its repr, whose work and size the value decides."""
    if type(value) is int and -1000 < value < 1000:
        return str(value)
    return f"a {type(value).__name__}"


def label(kind: str) -> bytes:
    """The kind's label: the ML-DSA half's context, and what both halves sign before the zero byte."""
    if not isinstance(kind, str) or kind not in KINDS:
        raise SignerError(f"no signed document kind of that name ({_shown(kind)}): the kinds are {', '.join(sorted(KINDS))}")
    return f"knight/{kind}/{FORMAT_PAIR}".encode("ascii")


def _bytes(data: object) -> bytes:
    if not isinstance(data, bytes):
        raise SignerError(f"the signed data must be bytes, not {type(data).__name__}")
    return data


def _not_small_order(key: Ed25519PublicKey) -> None:
    """Refuse an Ed25519 public key at a point of small order, which lets one signature verify over many messages.
    The signer checks it itself (passkey.small_order) and does not lean on the library."""
    if passkey.small_order(key.public_bytes_raw()):
        raise SignerError("the Ed25519 public key is a point of small order")


def _ed25519_verify(key: Ed25519PublicKey, signature: bytes, message: bytes) -> None:
    key.verify(signature, message)


def _mldsa65_verify(key: MLDSA65PublicKey, signature: bytes, message: bytes, context: bytes) -> None:
    key.verify(signature, message, context=context)


def _encode(signature: bytes) -> str:
    return base64.b64encode(signature).decode("ascii")


def sign(kind: str, data: bytes, pair: PrivatePair) -> dict[str, Any]:
    """A format 2 signature document over `data` as a document of `kind`."""
    if type(pair) is not PrivatePair:
        raise SignerError("sign takes a private pair, and no subclass of it")
    context = label(kind)
    message = _message(context, pair.public(), _bytes(data))
    return {
        "format": FORMAT_PAIR,
        ED25519: _encode(pair.ed25519.sign(message)),
        MLDSA65: _encode(pair.mldsa65.sign(message, context=context)),
    }


def _message(context: bytes, pair: PublicPair, data: bytes) -> bytes:
    """What both halves sign: the label, a zero byte, the pair's binding, then the bytes."""
    return context + b"\x00" + binding(pair) + data


def _half(document: dict[str, Any], half: str) -> bytes:
    """One half's signature bytes: one base64 spelling only, of the half's exact length."""
    text = document.get(half)
    if not isinstance(text, str) or not text:
        raise SignerError(f"the signature document has no {half} half")
    if len(text) != TEXT_LENGTHS[half]:
        raise SignerError(f"the {half} half is {len(text)} characters of base64, not {TEXT_LENGTHS[half]}")
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError as exc:  # binascii.Error is a ValueError
        raise SignerError(f"the {half} half is not base64") from exc
    if _encode(raw) != text:
        raise SignerError(f"the {half} half is not in the one base64 spelling of its bytes")
    if len(raw) != LENGTHS[half]:
        raise SignerError(f"the {half} half is {len(raw)} bytes, not {LENGTHS[half]}")
    return raw


def _format(document: object) -> tuple[dict[str, Any], int]:
    """The document as a mapping and its format, once its fields are exactly the format's."""
    if not isinstance(document, dict):
        raise SignerError("the signature document is not a mapping")
    found = document.get("format")
    # bool is an int in Python: True would read as format 1.
    if type(found) is not int or found not in _FIELDS:
        raise SignerError(f"the signature document's format is {_shown(found)}, not {FORMAT_CLASSICAL} or {FORMAT_PAIR}")
    # A missing half is refused by _half, which reads each half the format holds.
    # The count alone: a field name is the document writer's text, of any size and any characters.
    extra = len(set(document) - _FIELDS[found])
    if extra:
        raise SignerError(f"the format {found} signature document holds {extra} field{'s' if extra != 1 else ''} it may not")
    return document, found


def verify(kind: str, data: bytes, document: object, key: PublicPair) -> None:
    """Raise SignerError unless `document` is a format 2 document whose two halves both sign `data` as a document of
    `kind` for the pair `key`. Any key but a PublicPair is refused, so a bare Ed25519 key never reaches Ed25519 alone
    here; that is verify_classical, by name."""
    # The exact type: a subclass could skip the checks of __post_init__.
    if type(key) is not PublicPair:
        raise SignerError("verify takes a key pinned as a pair, and no subclass of it; Ed25519 alone is verify_classical")
    _bytes(data)
    context = label(kind)
    document, found = _format(document)
    if found != FORMAT_PAIR:
        raise SignerError("the key is pinned as a pair: a format 1 signature, Ed25519 alone, is refused for it")
    ed_signature, ml_signature = _half(document, ED25519), _half(document, MLDSA65)
    message = _message(context, key, data)
    try:
        _ed25519_verify(key.ed25519, ed_signature, message)
    except InvalidSignature as exc:
        raise SignerError(f"the ed25519 half does not verify as a {kind} signature for this key") from exc
    try:
        _mldsa65_verify(key.mldsa65, ml_signature, message, context)
    except InvalidSignature as exc:
        raise SignerError(f"the mldsa65 half does not verify as a {kind} signature for this key") from exc


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
        raise SignerError("a JSON object holds one name twice")
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise SignerError(f"JSON holds {name}, which is no number")


def _finite(text: str) -> float:
    """A JSON number with a fraction or an exponent, refused when it is past a float's range, as 1e999 is: it would
    read as an infinity, which the words NaN and Infinity are refused for."""
    value = float(text)
    if not math.isfinite(value):
        raise SignerError("JSON holds a number that is not finite")
    return value


def loads(text: str | bytes) -> Any:
    """The one strict JSON reader for what carries a signature document (condition 3): a name twice in one object,
    NaN or an infinity, written as a word or as a number past a float's range, and anything after the value but white
    space are refused with SignerError, as is text that is not JSON or nests past the interpreter's depth."""
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant, parse_float=_finite)
    except SignerError:
        raise
    except (ValueError, RecursionError) as exc:  # json.JSONDecodeError and UnicodeDecodeError are ValueErrors
        raise SignerError("the text is not one JSON value") from exc


def parse_document(text: str | bytes) -> dict[str, Any]:
    """A stored signature document read by `loads`: a mapping, or SignerError. What it holds is checked by `verify`."""
    found = loads(text)
    if not isinstance(found, dict):
        raise SignerError("a signature document is a JSON object")
    return found


def dumps(document: dict[str, Any]) -> str:
    """A signature document as one line of compact JSON with sorted names, the form a `.sig` file holds."""
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def classical_document(stored: object) -> dict[str, Any]:
    """The format 1 document for an Ed25519 signature stored before the pair as 128 lowercase hex digits, as the chain
    holds it: the reader wraps the stored bytes itself, so the stored value never names its own format (condition 2).
    Anything else is refused."""
    if not isinstance(stored, str) or not _HEX_SIGNATURE.fullmatch(stored):
        raise SignerError("a signature stored before the pair is 128 lowercase hex digits")
    return {"format": FORMAT_CLASSICAL, ED25519: _encode(bytes.fromhex(stored))}


def verify_classical(kind: str, data: bytes, document: object, key: Ed25519PublicKey) -> None:
    """Raise SignerError unless `document` is a format 1 document, Ed25519 alone over the bare bytes as Knight signs
    today, that verifies for the Ed25519 key `key`, and the allowance register still holds CLASSICAL_ALLOWANCE.

    Format 1 binds no kind: it signs the bare bytes, so it verifies as any kind over equal bytes. `kind` is checked
    to be a known kind and binds nothing more. A pair, a format 2 document and a key at a point of small order are
    refused."""
    try:
        allowances.require(CLASSICAL_ALLOWANCE)
    except allowances.AllowanceClosed as exc:
        raise SignerError(f"format 1 is closed: the allowance register no longer holds {CLASSICAL_ALLOWANCE}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise SignerError("verify_classical takes an Ed25519 public key alone; a pair is verify")
    _not_small_order(key)
    _bytes(data)
    label(kind)
    document, found = _format(document)
    if found != FORMAT_CLASSICAL:
        raise SignerError("a format 2 signature document needs verify and the pinned pair: its mldsa65 half cannot be checked")
    try:
        _ed25519_verify(key, _half(document, ED25519), data)
    except InvalidSignature as exc:
        raise SignerError("the ed25519 signature does not verify for this key") from exc
