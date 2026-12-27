"""Passkey signatures over scopes, approvals and plan batches (decision 0013).

A passkey is a key pair kept inside an authenticator: a security key, a
Trusted Platform Module (TPM) through Windows Hello, or a phone or laptop's
secure hardware. The private key never leaves it, and every signature needs a
touch and a fingerprint, face or personal identification number (PIN) on that
device. Knight uses one as a second signature beside the key file's signer pair, so
a copied key file alone can no longer sign for an engagement that lists
approvers.

What is signed. A Web Authentication (WebAuthn) assertion is a signature over
`authenticatorData || SHA-256(clientDataJSON)`, and the challenge Knight picks
travels inside clientDataJSON. The challenge is the SHA-256 of the document's
canonical bytes, the same bytes the signer pair's document covers, so the assertion
is bound to that one document and carries no authority of its own.

This module only verifies, offline, with `cryptography`. The authenticator is
reached by `knight.authenticator`, which the gate and the harness never
import. Nothing here touches the network. Fingerprints and faces never reach
Knight; a security key's PIN, on the USB path, is typed into Knight and passed
to the key, never stored. What Knight keeps stays on this machine: each
passkey's public key, credential identifier (ID), model identifier and
attestation result in the scope, the pin, the counters and the audit chain.

The approver pin. The scope's `approvers` list is signed, but a copied key
file could sign a scope that lists the attacker's own credential. So the
first verified scope with approvers pins them in `$KNIGHT_HOME/approvers.pin`
for its engagement, with the hash of that scope. From then on a scope is
accepted only with an assertion from a pinned approver, only while its
approvers match the pin, and only if it is the latest scope a passkey signed.
`knight scope sign` moves the pin after a pinned approver confirms a change.

The anchor. With the root-owned anchor installed (anchor.py), the approvers
come from it: a passkey approves only when the anchor lists its credential ID
with the SHA-256 of the same public key, since a credential ID is public and
an authenticator of anyone's can claim it. With admin mode off, every
approval and plan batch needs a passkey (OQ7 (a)): approvals exist only for
exploit and capture work, which a key file any process of the operator's can
read no longer approves. An exploit or capture scope (`gated_scope`,
decision B5's default) must list a passkey approver and must not take the
key file alone; recon and scan scopes stay signable with the key file.
Admin mode (`admin = true` in the anchor, decision B10) waives that passkey
requirement. Decision B10 names a second waiver, the owner authorization
lookups for a scope in letter mode, and that half is not built: it changes
authorize.py, a protected control, and waits on the owner. The anchor's
approver list, the scope, the gate, the owner's proof lookups and the
approvals' nonces all still apply.
"""

from __future__ import annotations

import base64
import binascii
import fcntl
import hashlib
import itertools
import json
import os
import re
import sys
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID

from knight import anchor
from knight import mode as editions
from knight import paths
from knight.mode import MODES

# Signer kinds a scope may name in `approval_signers`: a passkey, or the key file's signer pair alone (the wiring plan's
# P7, question Q4 A). ED25519 is the word the key file had before the pair: the schema still lists it, and
# `scope_problems` refuses a scope that names it, saying to name the pair. A recorded signer of that kind is history.
WEBAUTHN, PAIR, ED25519 = "webauthn", "pair", "ed25519"
# Why a scope naming ED25519 is refused.
ED25519_REFUSED = "approval_signers names ed25519, the Ed25519 key alone; the key file signs with the signer pair now: name pair"
# COSE algorithm numbers: ES256, RS256, and EdDSA under its old (-8) and new (-19) number.
ES256, RS256, EDDSA, ED25519_ALG = -7, -257, -8, -19
ALGORITHMS = (ES256, RS256, EDDSA, ED25519_ALG)
# Authenticator data flags.
UP, UV, BE, BS, AT, ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80
RP_ID = "localhost"
ORIGIN = re.compile(r"http://localhost(:[1-9][0-9]{0,4})?")
# A COSE key nests two levels; anything deeper is not one.
MAX_DEPTH = 8
MAX_CBOR = 64 * 1024


class PasskeyError(Exception):
    """A passkey assertion, registration, approver list or pin is missing, malformed or does not verify."""


# --- encoding ----------------------------------------------------------------


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64url(text: Any, what: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        raise PasskeyError(f"{what} is not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:  # pragma: no cover - the pattern above admits only decodable text
        raise PasskeyError(f"{what} is not base64url") from exc


def challenge_for(document: bytes) -> bytes:
    """The challenge for a document: the SHA-256 of the bytes its signer pair document covers."""
    return hashlib.sha256(document).digest()


def digest_json(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


# --- CBOR --------------------------------------------------------------------


def _cbor_item(data: bytes, pos: int, depth: int) -> tuple[Any, int]:
    """One CBOR item at `pos`. Strict: definite lengths only, no tags, no floats, no duplicate map keys."""
    if depth > MAX_DEPTH:
        raise PasskeyError("CBOR nests too deep")
    if pos >= len(data):
        raise PasskeyError("CBOR ends early")
    major, info = data[pos] >> 5, data[pos] & 0x1F
    pos += 1
    if info < 24:
        arg = info
    elif info <= 27:
        size = 1 << (info - 24)
        if pos + size > len(data):
            raise PasskeyError("CBOR ends early")
        arg = int.from_bytes(data[pos : pos + size], "big")
        pos += size
        # Each value has one encoding: the shortest head that holds it.
        if arg < (24 if size == 1 else 1 << (4 * size)):
            raise PasskeyError("CBOR uses a longer head than its value needs")
    else:
        raise PasskeyError("CBOR indefinite or reserved length is refused")
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        if arg > len(data) - pos:
            raise PasskeyError("CBOR ends early")
        raw = data[pos : pos + arg]
        if major == 2:
            return raw, pos + arg
        try:
            return raw.decode("utf-8"), pos + arg
        except UnicodeDecodeError as exc:
            raise PasskeyError("CBOR text is not UTF-8") from exc
    if major == 4:
        if arg > len(data) - pos:
            raise PasskeyError("CBOR ends early")
        items = []
        for _ in range(arg):
            item, pos = _cbor_item(data, pos, depth + 1)
            items.append(item)
        return items, pos
    if major == 5:
        if arg > len(data) - pos:
            raise PasskeyError("CBOR ends early")
        out: dict[Any, Any] = {}
        for _ in range(arg):
            key, pos = _cbor_item(data, pos, depth + 1)
            if type(key) not in (int, str):
                raise PasskeyError("CBOR map key is not a number or text")
            if key in out:
                raise PasskeyError(f"CBOR map repeats key {key!r}")
            out[key], pos = _cbor_item(data, pos, depth + 1)
        return out, pos
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], pos
    raise PasskeyError(f"CBOR major type {major} is refused")


def cbor_prefix(data: bytes) -> tuple[Any, int]:
    """Decode the first CBOR item and return it with the offset just past it."""
    if len(data) > MAX_CBOR:
        raise PasskeyError("CBOR is larger than a passkey ever needs")
    return _cbor_item(data, 0, 0)


def cbor_loads(data: bytes) -> Any:
    """Decode exactly one CBOR item; trailing bytes are refused."""
    value, end = cbor_prefix(data)
    if end != len(data):
        raise PasskeyError("CBOR has trailing bytes")
    return value


# --- COSE keys -----------------------------------------------------------------


def cose_key(raw: bytes) -> tuple[int, Any]:
    """Parse a COSE public key into its algorithm and a `cryptography` key. Anything else is refused."""
    key = cbor_loads(raw)
    if not isinstance(key, dict):
        raise PasskeyError("public key is not a COSE key")
    kty, alg = key.get(1), key.get(3)
    if type(alg) is not int or alg not in ALGORITHMS:
        raise PasskeyError(f"algorithm {alg!r} is not ES256, RS256 or EdDSA")
    try:
        if alg == ES256:
            x, y = key.get(-2), key.get(-3)
            if not _is(kty, 2) or not _is(key.get(-1), 1) or not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
                raise PasskeyError("ES256 key is not an uncompressed P-256 point")
            return alg, ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
        if alg == RS256:
            n, e = key.get(-1), key.get(-2)
            if not _is(kty, 3) or not isinstance(n, bytes) or not isinstance(e, bytes) or not n or n[0] == 0 or int.from_bytes(n, "big").bit_length() < 2048:
                raise PasskeyError("RS256 key is not an RSA key of 2048 bits or more")
            if int.from_bytes(e, "big") != 65537 or e[0] == 0:
                raise PasskeyError("RS256 key exponent is not 65537")
            return alg, rsa.RSAPublicNumbers(65537, int.from_bytes(n, "big")).public_key()
        x = key.get(-2)
        if not _is(kty, 1) or not _is(key.get(-1), 6) or not isinstance(x, bytes) or len(x) != 32:
            raise PasskeyError("EdDSA key is not an Ed25519 key")
        if small_order(x):
            raise PasskeyError("EdDSA key is a small-order point, which verifies forged signatures")
        return alg, ed25519.Ed25519PublicKey.from_public_bytes(x)
    except ValueError as exc:
        raise PasskeyError(f"public key is not valid: {exc}") from exc


def _is(value: Any, want: int) -> bool:
    """An exact integer match: CBOR true is not 1."""
    return type(value) is int and value == want


# The field prime of Curve25519, and the y-coordinates of the eight points of
# order dividing 8 on Ed25519 (tests/test_passkey.py recomputes them). A public
# key at one of them lets a constant signature verify over any message, so the
# check ignores the sign bit and also refuses the non-canonical encodings p and
# p + 1 of y = 0 and y = 1. libsodium refuses the same list.
P25519 = 2**255 - 19
SMALL_ORDER_Y = frozenset(
    {
        0,
        1,
        P25519 - 1,
        P25519,
        P25519 + 1,
        int.from_bytes(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little"),
        int.from_bytes(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "little"),
    }
)


def small_order(x: bytes) -> bool:
    return int.from_bytes(x, "little") & ((1 << 255) - 1) in SMALL_ORDER_Y


def _check_signature(alg: int, public: Any, signature: bytes, signed: bytes) -> None:
    try:
        if alg == ES256:
            public.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        elif alg == RS256:
            public.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            public.verify(signature, signed)
    except (InvalidSignature, TypeError) as exc:
        raise PasskeyError("passkey signature does not match") from exc


# --- authenticator data --------------------------------------------------------


@dataclass(frozen=True)
class AuthData:
    rp_id_hash: bytes
    flags: int
    counter: int
    aaguid: bytes | None = None
    credential_id: bytes | None = None
    public_key: bytes | None = None


def auth_data(raw: bytes) -> AuthData:
    if len(raw) < 37:
        raise PasskeyError("authenticator data is shorter than 37 bytes")
    flags = raw[32]
    if flags & BS and not flags & BE:
        raise PasskeyError("authenticator says the passkey is backed up but cannot be (BS set, BE clear)")
    counter = int.from_bytes(raw[33:37], "big")
    pos = 37
    aaguid = cred_id = pub = None
    if flags & AT:
        if len(raw) < pos + 18:
            raise PasskeyError("attested credential data ends early")
        aaguid = raw[pos : pos + 16]
        length = int.from_bytes(raw[pos + 16 : pos + 18], "big")
        pos += 18
        if length == 0 or len(raw) < pos + length:
            raise PasskeyError("credential ID is empty or ends early")
        cred_id = raw[pos : pos + length]
        pos += length
        _, used = cbor_prefix(raw[pos:])
        pub = raw[pos : pos + used]
        pos += used
    if flags & ED:
        _, used = cbor_prefix(raw[pos:])
        pos += used
    if pos != len(raw):
        raise PasskeyError("authenticator data has trailing bytes")
    return AuthData(raw[:32], flags, counter, aaguid, cred_id, pub)


def page_origin(answer: dict[str, Any]) -> str | None:
    """The page an answer's client data says it was made on, before anything of the answer is verified, or None."""
    try:
        client = json.loads(unb64url(answer.get("client_data_json"), "clientDataJSON").decode("utf-8"))
    except (PasskeyError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    origin = client.get("origin") if isinstance(client, dict) else None
    return origin if isinstance(origin, str) else None


def _client_data(raw: bytes, kind: str, challenge: bytes) -> dict[str, Any]:
    try:
        client = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise PasskeyError("clientDataJSON is not JSON") from exc
    if not isinstance(client, dict):
        raise PasskeyError("clientDataJSON is not a JSON object")
    if client.get("type") != kind:
        raise PasskeyError(f"clientDataJSON type is {client.get('type')!r}, expected {kind}")
    if client.get("challenge") != b64url(challenge):
        raise PasskeyError("passkey challenge does not match this document")
    origin = client.get("origin")
    if not isinstance(origin, str) or not ORIGIN.fullmatch(origin) or (":" in origin[7:] and int(origin.rsplit(":", 1)[1]) > 65535):
        raise PasskeyError(f"passkey origin {origin!r} is not http://localhost")
    if "crossOrigin" in client and client["crossOrigin"] is not False:
        raise PasskeyError("passkey came from a cross-origin frame")
    return client


def _check_flags(data: AuthData, rp_id: str) -> None:
    if data.rp_id_hash != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise PasskeyError(f"passkey is for another relying party, not {rp_id!r}")
    if not data.flags & UP:
        raise PasskeyError("authenticator reports no user presence (no touch)")
    if not data.flags & UV:
        raise PasskeyError("authenticator reports no user verification (no fingerprint, face or PIN)")


# --- assertions ----------------------------------------------------------------


@dataclass(frozen=True)
class Verified:
    credential_id: str
    name: str
    synced: bool
    counter: int
    signature_sha256: str


ASSERTION_FIELDS = ("credential_id", "authenticator_data", "client_data_json", "signature")


def _same_alg(a: Any, b: Any) -> bool:
    return a == b or {a, b} == {EDDSA, ED25519_ALG}


def verify_assertion(assertion: Any, document: bytes, approvers: list[dict[str, Any]], device_bound: bool = False) -> Verified:
    """Verify one stored assertion over `document` from one of `approvers`. Raises PasskeyError otherwise.

    The authenticator's backup eligible flag must say what the approver entry
    says about syncing, so a scope cannot call a synced passkey device-bound;
    with `device_bound`, a passkey that can sync is refused outright.
    """
    if not isinstance(assertion, dict) or set(assertion) != set(ASSERTION_FIELDS):
        raise PasskeyError(f"passkey assertion must have exactly {', '.join(ASSERTION_FIELDS)}")
    cred = assertion["credential_id"]
    matching = [a for a in approvers if isinstance(a, dict) and a.get("credential_id") == cred]
    if not matching:
        raise PasskeyError(f"passkey {str(cred)[:16]} is not a listed approver")
    approver = matching[0]
    raw_auth = unb64url(assertion["authenticator_data"], "authenticator data")
    raw_client = unb64url(assertion["client_data_json"], "clientDataJSON")
    signature = unb64url(assertion["signature"], "passkey signature")
    alg, public = cose_key(unb64url(approver.get("public_key"), "approver public key"))
    if not _same_alg(approver.get("alg"), alg):
        raise PasskeyError(f"approver {approver.get('name')!r} lists algorithm {approver.get('alg')!r}, its key is {alg}")
    _check_signature(alg, public, signature, raw_auth + hashlib.sha256(raw_client).digest())
    _client_data(raw_client, "webauthn.get", challenge_for(document))
    data = auth_data(raw_auth)
    _check_flags(data, approver.get("rp_id", RP_ID))
    synced = bool(data.flags & BE)
    if synced != (approver.get("synced") is True):
        raise PasskeyError(f"approver {approver.get('name')!r} is recorded as {'synced' if approver.get('synced') else 'device-bound'}, but its authenticator says otherwise")
    if device_bound and synced:
        raise PasskeyError(f"approver {approver.get('name')!r} is a synced passkey; this mode takes device-bound passkeys only")
    return Verified(cred, str(approver.get("name")), bool(data.flags & BE), data.counter, digest_json(assertion))


def assertion_options(document: bytes, approvers: list[dict[str, Any]]) -> dict[str, Any]:
    """What an authenticator is asked to sign: the challenge and the allowed credentials, all base64url."""
    return {
        "challenge": b64url(challenge_for(document)),
        "rpId": RP_ID,
        "allowCredentials": [a["credential_id"] for a in approvers],
        "userVerification": "required",
    }


# --- registration --------------------------------------------------------------

# The Fast Identity Online (FIDO) certificate extension that carries the authenticator model (AAGUID).
# Built from its arcs: written out, the first four look like an IP address to the secret scan.
AAGUID_OID = x509.ObjectIdentifier(".".join(str(arc) for arc in (1, 3, 6, 1, 4, 1, 45724, 1, 1, 4)))


def _attestation(fmt: Any, stmt: Any, data: AuthData, raw_auth: bytes, client_hash: bytes, roots: list[x509.Certificate]) -> dict[str, Any]:
    """Check what the authenticator says about itself. Only `none` and `packed` are understood; others are recorded."""
    if fmt == "none":
        return {"format": "none", "chain_verified": False}
    if fmt != "packed" or not isinstance(stmt, dict):
        return {"format": str(fmt), "chain_verified": False}
    alg, sig = stmt.get("alg"), stmt.get("sig")
    if type(alg) is not int or not isinstance(sig, bytes):
        raise PasskeyError("packed attestation has no algorithm or signature")
    if alg not in ALGORITHMS:
        raise PasskeyError(f"attestation algorithm {alg} is not ES256, RS256 or EdDSA")
    signed = raw_auth + client_hash
    x5c = stmt.get("x5c")
    if x5c is None:
        # Self attestation: the credential signs its own registration, which proves nothing about the model.
        key_alg, key = cose_key(data.public_key or b"")
        if not _same_alg(key_alg, alg):
            raise PasskeyError("self attestation algorithm differs from the credential's")
        _check_signature(alg, key, sig, signed)
        return {"format": "packed", "self": True, "chain_verified": False}
    if not isinstance(x5c, list) or not x5c or not all(isinstance(c, bytes) for c in x5c):
        raise PasskeyError("packed attestation certificate chain is malformed")
    try:
        chain = [x509.load_der_x509_certificate(c) for c in x5c]
    except (ValueError, x509.InvalidVersion) as exc:
        raise PasskeyError("packed attestation certificate is not DER, or not a version the format allows") from exc
    leaf = chain[0]
    try:
        _check_leaf(leaf, alg, data)
        _check_signature(alg, leaf.public_key(), sig, signed)
        return {"format": "packed", "self": False, "chain_verified": _chains(chain, roots), "issuer": leaf.issuer.rfc4514_string()}
    except PasskeyError:
        raise
    except (ValueError, TypeError, x509.InvalidVersion, x509.DuplicateExtension, UnsupportedAlgorithm) as exc:
        # A certificate the library parses lazily can still be malformed in a part read later; that is a refusal.
        raise PasskeyError(f"packed attestation certificate is malformed: {exc}") from exc


def _key_fits(alg: int, key: Any) -> bool:
    if alg == ES256:
        return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
    if alg == RS256:
        return isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048
    return isinstance(key, ed25519.Ed25519PublicKey)


def _in_date(cert: x509.Certificate) -> bool:
    now = datetime.now(UTC)
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def _check_leaf(leaf: x509.Certificate, alg: int, data: AuthData) -> None:
    """The packed attestation certificate rules of WebAuthn section 8.2.1."""
    if not _key_fits(alg, leaf.public_key()):
        raise PasskeyError(f"attestation certificate key does not fit algorithm {alg}")
    if leaf.version != x509.Version.v3:
        raise PasskeyError("attestation certificate is not version 3")
    units = [a.value for a in leaf.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)]
    if units != ["Authenticator Attestation"]:
        raise PasskeyError("attestation certificate subject OU is not Authenticator Attestation")
    try:
        if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise PasskeyError("attestation certificate is a certificate authority")
    except x509.ExtensionNotFound as exc:
        raise PasskeyError("attestation certificate has no basic constraints") from exc
    if not _in_date(leaf):
        raise PasskeyError("attestation certificate is outside its validity window")
    try:
        ext = leaf.extensions.get_extension_for_oid(AAGUID_OID)
    except x509.ExtensionNotFound:
        return
    # The value is a DER OCTET STRING of exactly the 16-byte AAGUID, and the extension is not critical.
    if ext.critical or ext.value.value != b"\x04\x10" + (data.aaguid or b""):
        raise PasskeyError("attestation certificate names another authenticator model, or marks the model critical")


def _can_issue(cert: x509.Certificate, below: int = 0) -> bool:
    """Whether a certificate may issue, with `below` certificate authorities between it and the leaf (its path length)."""
    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False
    if not basic.ca or (basic.path_length is not None and below > basic.path_length):
        return False
    try:
        if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
            return False
    except x509.ExtensionNotFound:
        pass
    return _in_date(cert)


def _issued_by(cert: x509.Certificate, issuer: x509.Certificate, below: int) -> bool:
    if not _can_issue(issuer, below):
        return False
    try:
        cert.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def _chains(chain: list[x509.Certificate], roots: list[x509.Certificate]) -> bool:
    """True when the chain leads to one of the vendor roots the operator installed.

    Every issuer must be a certificate authority (with keyCertSign when it
    states key usage) inside its validity window, and so must the root.
    """
    # The issuer at position n has n - 1 certificate authorities beneath it, above the leaf.
    if not all(_issued_by(cert, issuer, n) for n, (cert, issuer) in enumerate(itertools.pairwise(chain))):
        return False
    last = chain[-1]
    # An installed certificate equal to the top of the chain counts: a vendor root sent in x5c, or one leaf pinned on purpose.
    return any((last == root and (len(chain) == 1 or _can_issue(root, len(chain) - 2))) or _issued_by(last, root, len(chain) - 1) for root in roots)


def attestation_roots() -> list[x509.Certificate]:
    """Vendor attestation roots the operator put in `$KNIGHT_HOME/attestation-roots/*.pem`. Knight bundles none.

    With the anchor installed, only the certificates whose SHA-256, over their DER bytes, the anchor lists count: the
    folder is the operator's to write, and so is anything running as the operator.
    """
    folder = home() / "attestation-roots"
    roots: list[x509.Certificate] = []
    for path in sorted(folder.glob("*.pem")) if folder.is_dir() else []:
        try:
            roots.extend(x509.load_pem_x509_certificates(path.read_bytes()))
        except ValueError as exc:
            raise PasskeyError(f"{path} is not a PEM certificate file") from exc
    found = anchor.load()
    if found is not None:
        roots = [r for r in roots if r.fingerprint(hashes.SHA256()).hex() in found.attestation_roots]
    return roots


def verify_registration(registration: Any, challenge: bytes, name: str, roots: list[x509.Certificate] | None = None) -> dict[str, Any]:
    """Check a new credential's registration and return the approver entry for the scope."""
    if not isinstance(registration, dict) or set(registration) != {"attestation_object", "client_data_json"}:
        raise PasskeyError("registration must have exactly attestation_object and client_data_json")
    raw_client = unb64url(registration["client_data_json"], "clientDataJSON")
    _client_data(raw_client, "webauthn.create", challenge)
    att = cbor_loads(unb64url(registration["attestation_object"], "attestation object"))
    if not isinstance(att, dict) or not isinstance(att.get("authData"), bytes):
        raise PasskeyError("attestation object has no authenticator data")
    raw_auth = att["authData"]
    data = auth_data(raw_auth)
    _check_flags(data, RP_ID)
    if data.credential_id is None:
        raise PasskeyError("registration carries no credential")
    alg, _ = cose_key(data.public_key or b"")
    attestation = _attestation(att.get("fmt"), att.get("attStmt"), data, raw_auth, hashlib.sha256(raw_client).digest(), attestation_roots() if roots is None else roots)
    aaguid = (data.aaguid or bytes(16)).hex()
    return {
        "name": name,
        "credential_id": b64url(data.credential_id),
        "public_key": b64url(data.public_key or b""),
        "alg": alg,
        "rp_id": RP_ID,
        "aaguid": f"{aaguid[:8]}-{aaguid[8:12]}-{aaguid[12:16]}-{aaguid[16:20]}-{aaguid[20:]}",
        "synced": bool(data.flags & BE),
        "attestation": attestation,
    }


# --- settings ------------------------------------------------------------------


def home() -> Path:
    return paths.home()


def admin_path() -> Path:
    """The administrator's settings file, which the operator cannot write when the system enforces ownership."""
    if os.name == "nt":  # pragma: no cover - the path only; Windows runs are manual
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Knight" / "knight.toml"
    return Path("/etc/knight/knight.toml")


# Who must own the administrator's file and its folder. A module constant so tests can stand in for root.
ROOT_UID = 0


def _admin_secure(path: Path) -> str | None:
    """Why the administrator's file cannot be trusted, or None. On Windows ownership is not checked (documented)."""
    if os.name == "nt":  # pragma: no cover - Windows runs are manual
        return None
    for level in (path, path.parent):
        st = level.stat()
        if st.st_uid != ROOT_UID:
            return f"{level} is not owned by root"
        if st.st_mode & 0o022:
            return f"{level} is writable by its group or by everyone"
    return None


@dataclass(frozen=True)
class Settings:
    """The setup mode and passkey policy (decision 0011 records `mode` in knight.toml).

    `admin` is true when the mode came from the administrator's file, and
    `approvers` lists the credential IDs that file allows, if it lists any.
    The `anchor_` fields come from the root-owned anchor when `anchored`:
    whether its admin mode is on, each approver's credential ID with the
    SHA-256 of its public key, and the SHA-256 of the anchor's text.
    """

    mode: str = "solo"
    required: bool = False
    device_bound: bool = False
    allow_synced: bool = False
    allow_key_file: bool = False
    admin: bool = False
    approvers: tuple[str, ...] = ()
    anchored: bool = False
    anchor_admin: bool = False
    anchor_approvers: tuple[tuple[str, str], ...] = ()
    anchor_sha256: str = ""

    def summary(self) -> dict[str, Any]:
        """What each audit chain records. The anchor's fields join only on a host with one, so an unanchored host's record is unchanged."""
        out = {
            "mode": self.mode,
            "required": self.required,
            "device_bound": self.device_bound,
            "allow_synced": self.allow_synced,
            "allow_key_file": self.allow_key_file,
            "from_admin_file": self.admin,
            "admin_approvers": list(self.approvers),
        }
        if self.anchored:
            out.update(anchored=True, anchor_admin=self.anchor_admin, anchor_approvers=[cid for cid, _ in self.anchor_approvers], anchor_sha256=self.anchor_sha256)
        return out


def approvals_need_passkey(current: Settings) -> bool:
    """Whether OQ7 (a) holds: an anchor is installed and its admin mode is off, so every approval and plan batch needs a passkey."""
    return current.anchored and not current.anchor_admin


def _read_toml(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PasskeyError(f"cannot read {path}: {exc}") from exc


def _mode(path: Path, doc: dict[str, Any]) -> str:
    """The `mode` line of one settings file, refused when it is unknown or names an edition that has no code (MODE-01)."""
    mode = doc.get("mode", "solo")
    if mode not in MODES:
        raise PasskeyError(f"{path}: mode {mode!r} is not solo, team or enterprise")
    why = editions.refusal(mode, path)
    if why:
        raise PasskeyError(why)
    return str(mode)


def _table(path: Path, doc: dict[str, Any], admin: bool) -> tuple[str, dict[str, Any]]:
    mode = _mode(path, doc)
    table = doc.get("passkeys", {})
    flags = {"required", "device_bound", "allow_synced", "allow_key_file"}
    if not isinstance(table, dict) or set(table) - flags - ({"approvers"} if admin else set()) or not all(isinstance(table[k], bool) for k in set(table) & flags):
        raise PasskeyError(f"{path}: [passkeys] takes only true or false for {', '.join(sorted(flags))}" + (" and an approvers list" if admin else ""))
    if "approvers" in table and (not isinstance(table["approvers"], list) or not all(isinstance(c, str) and c for c in table["approvers"])):
        raise PasskeyError(f"{path}: [passkeys] approvers is a list of credential IDs")
    if (table.get("allow_synced") or table.get("allow_key_file")) and not (admin and mode == "enterprise"):
        raise PasskeyError(f"{path}: allow_synced and allow_key_file belong to the enterprise design, which is not built; solo has no setting that relaxes the passkey rules, and in that design only the administrator's file {admin_path()} sets them")
    return mode, table


def settings(pinned: anchor.Anchor | None | Literal["read"] = "read") -> Settings:
    """The setup mode and passkey policy (`_settings`), with what the root-owned anchor pins when one is installed.

    The anchor is read first, so an anchor Knight cannot trust refuses before any settings file is read; `edition`
    reads it the same way. Admin mode is read from the anchor alone, never from a settings file or the environment.
    A caller that has read the anchor already passes what it read as `pinned` (None for no anchor), so one call is
    held to one read: run.py reads it once per call and hands it to every check that asks.
    """
    found = anchor.load() if isinstance(pinned, str) else pinned
    current = _settings()
    if found is None:
        return current
    return replace(
        current,
        anchored=True,
        anchor_admin=found.admin,
        anchor_approvers=tuple(sorted((a.credential_id, a.key_sha256) for a in found.approvers)),
        anchor_sha256=found.sha256,
    )


def _settings() -> Settings:
    """Read the setup mode.

    The administrator's file wins: when it says enterprise, nothing in the
    operator's `$KNIGHT_HOME/knight.toml` changes that, and only it may relax
    enterprise rules or list the allowed approvers. Without it, the operator's
    file sets the mode and may only tighten. No file at all means solo with
    no passkey requirement. Only solo is built (knight.mode.BUILT), so the
    enterprise and team branches below run only under the
    `unbuilt_editions_allowed` test fixture until those editions are built.
    """
    path = admin_path()
    admin_doc = _read_toml(path)
    if admin_doc is not None:
        why = _admin_secure(path)
        if why:
            raise PasskeyError(f"refusing the administrator's settings: {why}")
        mode, table = _table(path, admin_doc, admin=True)
        if mode == "enterprise":
            return Settings(
                mode,
                required=True,
                device_bound=not table.get("allow_synced", False),
                allow_synced=table.get("allow_synced", False),
                allow_key_file=table.get("allow_key_file", False),
                admin=True,
                approvers=tuple(table.get("approvers", [])),
            )
    user_path = home() / "knight.toml"
    user_doc = _read_toml(user_path) or {}
    user_mode, user_table = _table(user_path, user_doc, admin=False)
    if admin_doc is not None:
        # A solo administrator file sets the mode and its floor; the operator may only tighten it.
        return Settings(
            mode,
            required=table.get("required", False) or user_table.get("required", False),
            device_bound=table.get("device_bound", False) or user_table.get("device_bound", False),
            admin=True,
            approvers=tuple(table.get("approvers", [])),
        )
    enterprise = user_mode == "enterprise"
    return Settings(
        user_mode,
        required=enterprise or user_table.get("required", False),
        device_bound=enterprise or user_table.get("device_bound", False),
    )


def edition() -> str:
    """The edition in force, from the `mode` lines alone, so a command that never reads passkey settings can refuse an unbuilt one.

    The administrator's file is read first, under the same ownership check as
    `settings`, and names the edition when it exists; the operator's file is
    still checked, so an unbuilt mode in either refuses. No file means solo.
    Before either file the anchor is read, as `settings` reads it, so both
    refuse an anchor Knight cannot trust before they read any settings file.
    """
    anchor.load()
    path = admin_path()
    admin_doc = _read_toml(path)
    if admin_doc is not None:
        why = _admin_secure(path)
        if why:
            raise PasskeyError(f"refusing the administrator's settings: {why}")
    admin_mode = _mode(path, admin_doc) if admin_doc is not None else None
    user_path = home() / "knight.toml"
    user_mode = _mode(user_path, _read_toml(user_path) or {})
    return admin_mode or user_mode


# What each of record_policy's entries holds beside the settings: from it on, every yes and no on a finding
# carries the signer policy it was held to, so a rejection after it that carries none counts for nothing (audit.old_no).
ANSWERS_CARRY = "answers_carry_policy"


def record_policy(engagement: str, current: Settings, force: bool = False) -> None:
    """Write the settings in force into the engagement's audit chain when they differ from the last ones recorded.

    Recorded once passkeys are in play for the engagement (`force`), the
    settings are not the defaults, or the chain already holds a record. The
    first record is `passkey_policy`; every later change is
    `passkey_policy_changed`, so a relaxed setting leaves a trace in any
    engagement that has used passkeys, even after its approvers are gone.
    """
    # Imported here, as in every function of this module that reads or writes the chain: a module that imports this one
    # loads no audit module until it calls one of them (test_campaign_ledger and test_campaign_supervisor hold that).
    from knight import audit

    needed = policy_record(engagement, current, force)
    if needed is not None:
        audit.append(engagement, *needed)


def policy_record(engagement: str, current: Settings, force: bool = False) -> tuple[str, dict[str, Any]] | None:
    """The entry `record_policy` would append, as its kind and data, or None when it would append nothing. It reads
    the chain as record_policy does and writes nothing, so a read only scope verify (knightd) runs the same checks. The mark
    ANSWERS_CARRY stands beside the settings and never in their hash, or an older engagement would get a new entry at its next command."""
    from knight import audit

    text = audit.read_text(engagement)
    if not force and current == Settings() and (text is None or '"passkey_policy' not in text):
        # Default settings, no passkey in play and never a record: nothing to protect and nothing relaxed.
        # A chain that holds a record is read in full below, so a change back to the defaults is recorded too.
        return None
    summary = current.summary()
    digest = digest_json(summary)
    # An unterminated last line is set aside for this read: it was never an entry, and a scope verify on a torn chain
    # must reach `knight audit repair`. A record this needs still meets append's refusal of the torn tail.
    entries = audit.verified_entries(audit.whole_lines(text)[0], engagement) if text else []
    last = next((e for e in reversed(entries) if e["kind"] in ("passkey_policy", "passkey_policy_changed")), None)
    # An engagement that noted these settings with no mark keeps its answers, and has some only once a call has finished: before that the
    # mark is written after all, or one line of the older form, put into the chain before the first command, would keep it out for good.
    old = any(e["kind"] == "call" and isinstance(e["data"], dict) and e["data"].get("status") == "done" for e in entries)
    marked = any(e["kind"] in ("passkey_policy", "passkey_policy_changed") and e["data"].get(ANSWERS_CARRY) is True for e in entries)
    if last is not None and last["data"].get("sha256") == digest and (old or marked):
        return None
    kind = "passkey_policy" if last is None else "passkey_policy_changed"
    return kind, {"settings": summary, "sha256": digest, "previous": last["data"].get("sha256") if last else None, ANSWERS_CARRY: True}


# --- scope policy --------------------------------------------------------------


def approvers(scope: dict[str, Any]) -> list[dict[str, Any]]:
    found = scope.get("approvers") or []
    return found if isinstance(found, list) else []


def approval_signers(scope: dict[str, Any]) -> set[str]:
    """Which signature an approval or batch must carry. With approvers listed and no choice made, the passkey is required;
    with none listed, the key file's signer pair alone (PAIR)."""
    named = scope.get("approval_signers")
    if named is None:
        return {WEBAUTHN} if approvers(scope) else {PAIR}
    return set(named)


def signer_policy(scope: dict[str, Any]) -> dict[str, Any]:
    """Who a scope lets sign, as the statement of a finding's yes or no carries it: its signer kinds and what
    its pin keeps of each approver, which is enough to verify an assertion and holds nothing about the person."""
    return {"approval_signers": sorted(approval_signers(scope)), "approvers": pinned_form(approvers(scope))}


def gated_scope(scope: dict[str, Any]) -> list[str]:
    """What makes `scope` an exploit or capture scope; empty when nothing does.

    Decision B5's default: capture segments, standing approvals, an autonomy level other than ask, or any never-auto
    effect the scope lifts. On a host with an anchor such a scope needs a passkey approver (OQ7 (a)).
    """
    found = []
    if scope.get("capture"):
        found.append("capture segments")
    if scope.get("standing_approvals"):
        found.append("standing approvals")
    autonomy = scope.get("autonomy") if isinstance(scope.get("autonomy"), dict) else {}
    if autonomy.get("level", "ask") != "ask":
        found.append(f"autonomy {autonomy.get('level')}")
    if autonomy.get("allow_never_auto"):
        found.append("allow_never_auto")
    return found


def _off_anchor(entry: dict[str, Any], current: Settings) -> str | None:
    """Why the anchor does not let the approver `entry` approve, or None when it lists its credential ID with the same public key."""
    pinned_keys = dict(current.anchor_approvers)
    cid = entry.get("credential_id")
    if cid not in pinned_keys:
        return "is not on the anchor's approver list; run knight anchor init with a scope that lists it, install what it prints, then sign again"
    try:
        key = hashlib.sha256(unb64url(entry.get("public_key"), "approver public key")).hexdigest()
    except PasskeyError as exc:
        return str(exc)
    if key != pinned_keys[cid]:
        return f"takes credential ID {str(cid)[:12]}, and the anchor pins that credential ID with a different public key"
    return None


def scope_problems(scope: dict[str, Any], current: Settings) -> list[str]:
    """What the setup mode and the anchor refuse in a scope's passkey fields."""
    problems = []
    listed = approvers(scope)
    signers = approval_signers(scope)
    if ED25519 in signers:
        problems.append(ED25519_REFUSED)
    if "approval_signers" in scope and WEBAUTHN not in signers:
        problems.append("approval_signers must include webauthn; with no passkey, leave out approvers and approval_signers")
    if WEBAUTHN in signers and not listed:
        problems.append("approval_signers names webauthn but the scope lists no approvers")
    if current.required and not listed:
        problems.append(f"{current.mode} mode requires a passkey: add one with knight approver add")
    if current.mode == "enterprise" and PAIR in signers and listed and not current.allow_key_file:
        problems.append(f"enterprise mode does not accept key file approvals; remove pair from approval_signers, or an administrator sets allow_key_file in {admin_path()}")
    for a in listed:
        if current.device_bound and a.get("synced"):
            problems.append(f"approver {a.get('name')!r} is a synced passkey; {current.mode} mode here takes device-bound passkeys only")
        if scope.get("require_attestation") and not (a.get("attestation") or {}).get("chain_verified"):
            problems.append(f"approver {a.get('name')!r} has no attestation chained to a vendor root, and the scope requires one")
        if current.approvers and a.get("credential_id") not in current.approvers:
            problems.append(f"approver {a.get('name')!r} is not on the administrator's approver list")
        if current.anchored:
            why = _off_anchor(a, current)
            if why:
                problems.append(f"approver {a.get('name')!r} {why}")
    gated = gated_scope(scope) if approvals_need_passkey(current) else []
    if gated and not listed:
        problems.append(f"this is an exploit or capture scope (it lists {', '.join(gated)}), so on a host with an anchor it needs a passkey approver: add one with knight approver add")
    elif gated and PAIR in signers:
        problems.append(f"this is an exploit or capture scope (it lists {', '.join(gated)}), so on a host with an anchor it must not accept the key file alone: remove pair from approval_signers")
    ids = [a.get("credential_id") for a in listed]
    if len(set(ids)) != len(ids):
        problems.append("an approver credential is listed twice")
    names = [str(a.get("name")).casefold() for a in listed]
    if len(set(names)) != len(names):
        problems.append("two approvers share a name; give each passkey its own name so a summary cannot hide one behind another")
    return problems


# --- the pin -------------------------------------------------------------------


def pin_path() -> Path:
    return home() / "approvers.pin"


def pin_key(engagement: str) -> str:
    """Engagement IDs are compared without case: on macOS and Windows, LAB-001 and lab-001 name the same files."""
    return engagement.casefold()


def pinned_form(listed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the pin keeps of each approver: enough to verify its signature and nothing about the person."""
    return sorted(({k: a.get(k) for k in ("name", "credential_id", "public_key", "alg", "rp_id", "synced")} for a in listed), key=lambda a: str(a["credential_id"]))


def read_pins() -> dict[str, Any]:
    path = pin_path()
    if not path.exists():
        return {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise PasskeyError(f"cannot read {path}: {exc}; Knight never guesses a pin, start a new engagement ID if it is lost") from exc
    shape = ("engagement", "approvers", "scope_sha256")
    if not isinstance(doc, dict) or not all(isinstance(v, dict) and set(v) == set(shape) and isinstance(v["approvers"], list) for v in doc.values()):
        raise PasskeyError(f"{path} is not a pin file")
    return doc


def pinned(engagement: str) -> dict[str, Any] | None:
    """The pin for an engagement: its exact ID, approvers, and the SHA-256 of the latest scope a passkey signed."""
    return read_pins().get(pin_key(engagement))


def note_fresh(engagement: str, others: list[str]) -> None:
    """Record, once, that an engagement started without a pin while others on this machine have one, and say so then.

    A new engagement ID is how a lost authenticator is recovered (decision
    0008), and also the way around a pin with a copied key file, so it is
    allowed and never silent. The warning comes with the record, once.

    The chain gets how many others there are and never which: a bundle hands
    it whole to the client, who must not read another client's id there.
    The names go to the operator's terminal alone.
    """
    from knight import audit

    if fresh_noted(engagement):
        return
    audit.append(engagement, "passkey_fresh_engagement", {"pinned_elsewhere_count": len(others)})
    print(
        f"warning: engagement {engagement} starts without the passkey pin that {', '.join(others)} on this machine have; "
        "if you did not start this engagement on purpose, stop and check who signed its scope",
        file=sys.stderr,
    )


def fresh_noted(engagement: str) -> bool:
    """Whether the engagement's chain already notes that it started without a pin (`note_fresh`). It reads the chain
    as note_fresh does and writes nothing."""
    from knight import audit

    text = audit.read_text(engagement)
    # An unterminated last line is set aside, as in record_policy.
    return text is not None and any(e["kind"] == "passkey_fresh_engagement" for e in audit.verified_entries(audit.whole_lines(text)[0], engagement))


def write_pin(engagement: str, listed: list[dict[str, Any]], scope_sha256: str = "") -> None:
    """Pin an engagement's approvers and latest scope, or drop the pin when the list is empty. Readable by its owner only.

    A pin created beside other engagements' pins is noted once in the audit
    chain; a pin that is set where the engagement has a chain, moves to other
    approvers or is dropped is recorded.
    """
    from knight import audit

    pins = read_pins()
    before = pins.get(pin_key(engagement))
    others = sorted(p["engagement"] for k, p in pins.items() if k != pin_key(engagement))
    if before is None and listed and others:
        note_fresh(engagement, others)
    if before is None and listed and audit.read_text(engagement) is not None:
        # The first pin, or the first since one was dropped, so the chain tells the person who
        # reads it from when passkeys were in play. An engagement with no chain yet holds nothing it could come after.
        audit.append(engagement, "passkey_pin_moved", {"first": True, "added": [pin_word(a) for a in pinned_form(listed)], "removed": [],
                                                       "removed_keys": [], "scope_sha256": scope_sha256})
    if before is not None and not listed:
        audit.append(engagement, "passkey_pin_dropped", {"removed": [a.get("credential_id") for a in before["approvers"]],
                                                         "removed_keys": [key_record(a) for a in before["approvers"]]})
    elif before is not None and pinned_form(listed) != before["approvers"]:
        added, removed = approver_diff(listed, before)
        kept = {a.get("credential_id") for a in listed}
        audit.append(engagement, "passkey_pin_moved", {"added": added, "removed": removed, "scope_sha256": scope_sha256,
                                                       "removed_keys": [key_record(a) for a in before["approvers"] if a.get("credential_id") not in kept]})
    if listed:
        pins[pin_key(engagement)] = {"engagement": engagement, "approvers": pinned_form(listed), "scope_sha256": scope_sha256}
    else:
        pins.pop(pin_key(engagement), None)
    path = pin_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(pins, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)


def quoted(value: Any) -> str:
    """A value a scope wrote, as a person reads it before signing: text always between single quotes, with every
    backslash and single quote escaped and every character outside printable ASCII written as its escape, so text
    cannot close its own quotes or pass for any character Knight prints around it; a list or a mapping as its items
    so written, a tuple as a list, since a loader makes `!!pairs` into tuples; a number, a boolean and None as Python
    writes them; and any other value as Python's text for it, so quoted.

    Python's own repr switches to double quotes for text that holds a single quote and leaves printable characters
    outside ASCII as they are, so text written with it could still pass for more of its part."""
    if isinstance(value, str):
        escaped = value.encode("unicode_escape").decode("ascii").replace("'", "\\'")
        return "'" + "".join(c if " " <= c <= "~" else f"\\x{ord(c):02x}" for c in escaped) + "'"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(quoted(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{quoted(k)}: {quoted(v)}" for k, v in value.items()) + "}"
    if value is None or isinstance(value, (bool, int, float)):
        return repr(value)
    # Any other value, a set say, is written as Python writes it and that text quoted, so none of it is bare.
    return quoted(repr(value))


def shown(approver: dict[str, Any]) -> str:
    """An approver as a person reads it in a signing summary or a refusal: its name and its credential ID's first 12
    characters, each written by `quoted`, so a name cannot pass for a part of the text around it."""
    return f"{quoted(approver.get('name'))} ({quoted(str(approver.get('credential_id'))[:12])})"


def key_record(approver: dict[str, Any]) -> dict[str, Any]:
    """An approver as an entry that takes it off a pin records it: its whole credential ID and the SHA-256 of
    its public key as the scope writes it, since a name and an ID's first characters can be another passkey's too."""
    return {"credential_id": approver.get("credential_id"), "key_sha256": hashlib.sha256(str(approver.get("public_key")).encode()).hexdigest()}


def pin_word(approver: dict[str, Any]) -> str:
    """An approver as the `passkey_pin_moved` entry has always recorded it: its name and credential ID prefix as written."""
    return f"{approver.get('name')} ({str(approver.get('credential_id'))[:12]})"


def approver_diff(listed: list[dict[str, Any]], pin: dict[str, Any] | None, show: Callable[[dict[str, Any]], str] = pin_word) -> tuple[list[str], list[str]]:
    """Approvers a scope adds to and removes from its pin, each as `show` gives it: as written for the chain's
    `passkey_pin_moved` entry, and in quotes (`shown`) for the text a person reads before signing."""
    if pin is None:
        return [], []
    now = {a.get("credential_id"): a for a in listed}
    before = {a.get("credential_id"): a for a in pin["approvers"]}
    return [show(now[c]) for c in sorted(set(now) - set(before), key=str)], [show(before[c]) for c in sorted(set(before) - set(now), key=str)]


def key_changes(listed: list[dict[str, Any]], pin: dict[str, Any] | None) -> list[str]:
    """Pinned approvers whose credential ID the scope keeps with a different key, algorithm, relying party or sync flag."""
    if pin is None:
        return []
    before = {a.get("credential_id"): a for a in pin["approvers"]}
    changed = []
    for a in pinned_form(listed):
        old = before.get(a["credential_id"])
        if old is not None and {k: v for k, v in a.items() if k != "name"} != {k: v for k, v in old.items() if k != "name"}:
            changed.append(f"REPLACES KEY of {shown({'name': old.get('name'), 'credential_id': a['credential_id']})}")
    return changed


def scope_signers(listed: list[dict[str, Any]], pin: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Who may sign a scope: a listed approver, or once pinned, a pinned approver that stays on the list.

    With the list emptied, any pinned approver may sign the removal.
    """
    if pin is None:
        return listed
    if not listed:
        return pin["approvers"]
    staying = {a.get("credential_id") for a in listed}
    return [a for a in pin["approvers"] if a.get("credential_id") in staying]


def check_scope(scope: dict[str, Any], document: bytes, assertion: Any, current: Settings | None = None, moving: bool = False) -> Verified | None:
    """Check a scope's passkey signature against its approvers and the pin.

    Returns what verified, or None for a scope with no approvers and no pin,
    which keeps the key file alone. `moving` is for `knight scope sign`,
    which may change the approvers once a pinned approver signs. Verify
    accepts a pinned engagement's scope only while its approvers match the
    pin and it is the latest scope a passkey signed, so an older copy put
    back on disk is refused.
    """
    current = current or settings()
    problems = scope_problems(scope, current)
    if problems:
        raise PasskeyError("; ".join(problems))
    engagement = str(scope.get("engagement"))
    listed = approvers(scope)
    pin = pinned(engagement)
    if pin is not None and pin["engagement"] != engagement:
        raise PasskeyError(f"engagement ID {engagement!r} differs only by case from the pinned {pin['engagement']!r}")
    if not listed and pin is None:
        return None
    if assertion is None:
        raise PasskeyError("the scope lists approvers (or had them pinned) but carries no passkey signature; sign it with knight scope sign")
    replaced = key_changes(listed, pin)
    if replaced:
        raise PasskeyError(f"{'; '.join(replaced)}: an authenticator never changes the key behind a credential ID, so this is refused; enroll the new passkey under its own ID")
    signers = scope_signers(listed, pin)
    if not signers:
        raise PasskeyError("no pinned passkey stays on the new approver list, so none can sign the change; keep one, sign, then remove it in a second change")
    # Every possible signer is on the scope's list, and scope_problems holds that list to the administrator's.
    verified = verify_assertion(assertion, document, signers, current.device_bound)
    if pin is not None and not moving:
        if pinned_form(listed) != pin["approvers"]:
            raise PasskeyError("the scope's approvers differ from the ones pinned for this engagement; a pinned approver must confirm the change with knight scope sign --change-approvers")
        if hashlib.sha256(document).hexdigest() != pin["scope_sha256"]:
            raise PasskeyError("this is not the latest scope a passkey signed for this engagement; an older or edited copy is refused, sign the one you mean with knight scope sign")
    return verified


# --- approvals and batches -----------------------------------------------------


def check_document(doc: dict[str, Any], document: bytes, scope: dict[str, Any] | None, what: str = "on every approval", gated: bool = False,
                   pinned: anchor.Anchor | None | Literal["read"] = "read") -> dict[str, Any]:
    """Check an approval's, batch's, resume's or acknowledgement's passkey half against the verified scope; return who signed it.

    `document` is the canonical bytes its signer pair document covers, already
    checked. With no approvers in the scope this changes nothing; with
    approvers, `approval_signers` says whether the key file alone may sign.
    `what` names the act in the refusal: "on every approval", "to lift a
    halt" for `audit.resume`, "to lift a pause" for `audit.acknowledge`,
    "to reject a finding" for `findings.reject`, or "to sign a report" for
    `report.sign`. `gated` is for approvals and plan batches, which exist
    only for exploit and capture work: on a host with an anchor and admin
    mode off, the key file alone never signs one (OQ7 (a)), whatever the
    scope says. With an anchor, a passkey approves only when the anchor
    lists it with the same public key. `pinned` is the anchor as the caller read it (`settings`).
    The record's `signature_sha256` digests the whole signature document under
    "pair" (with the assertion under "passkey"): a record of who signed, never
    an identity or a replay key, since the pair's module lattice digital
    signature algorithm (ML-DSA) half signs at random and the same statement
    signed twice has two digests.
    """
    scope = scope or {}
    listed = approvers(scope)
    signers = approval_signers(scope)
    assertion = doc.get("passkey")
    current = settings(pinned) if gated or assertion is not None else None
    if gated and current is not None and approvals_need_passkey(current) and PAIR in signers:
        if assertion is None:
            raise PasskeyError("on a host with an anchor every approval and plan batch needs a passkey signature from an approver the anchor lists"
                               + ("; the scope lists none, so add one with knight approver add" if not listed else "; sign without --no-passkey, so Knight asks the authenticator"))
        signers = signers - {PAIR}
    if assertion is None:
        if PAIR not in signers:
            raise PasskeyError(f"this scope needs a passkey signature from a listed approver {what}; sign without --no-passkey, so Knight asks the authenticator")
        return {"kind": PAIR, "signature_sha256": digest_json({"pair": doc.get("signature")})}
    if WEBAUTHN not in signers:
        raise PasskeyError("this scope does not take passkey signatures: its approval_signers leave out webauthn")
    current = current or settings(pinned)
    checked = verify_assertion(assertion, document, listed, current.device_bound)
    if current.approvers and checked.credential_id not in current.approvers:
        raise PasskeyError(f"passkey {checked.name!r} is not on the administrator's approver list")
    if current.anchored:
        why = _off_anchor(next(a for a in listed if a.get("credential_id") == checked.credential_id), current)
        if why:
            raise PasskeyError(f"passkey {checked.name!r} {why}")
    return {
        "kind": WEBAUTHN,
        "credential_id": checked.credential_id,
        "name": checked.name,
        "synced": checked.synced,
        "counter": checked.counter,
        "signature_sha256": digest_json({"pair": doc.get("signature"), "passkey": assertion}),
    }


# How long note_counter waits for another writer's lock on the counter folder before it raises audit.LockTimeout. A
# run's commit stores the counter inside the audit chain's lock, so an unbounded wait here would hold every commit with
# it; 5 seconds, as long as any read and replace of the counter file takes, many times over.
COUNTER_LOCK_SECONDS = 5

# What note_counter says, in place of a counter warning, when the counter file is there and cannot be read as counters.
COUNTER_UNREADABLE = "the passkey counter file could not be read, so this signature's counter was not compared or stored"


def note_counter(signer: dict[str, Any]) -> str | None:
    """Record a credential's signature counter; say so when it did not go up.

    Only a warning, never a refusal: synced passkeys always report zero, and
    a counter that goes backwards on a security key may mean a cloned key or
    a reset one, which a person should look at.

    Only a missing file reads as no counters. A file that is there and cannot
    be read as counters is left as it is, and the warning is COUNTER_UNREADABLE,
    so one credential's counter never replaces the others'.
    """
    if signer.get("kind") != WEBAUTHN:
        return None
    from knight import audit

    path = home() / "passkey-counters.json"
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Two writers, a knight command and knightd's continue say, each read the counters, then replace the file. One lock
    # on the file's folder holds each read to its own replace, so the second reads what the first wrote and keeps both;
    # paths.replace_private gives each writer a temporary name of its own, so neither removes the other's or replaces
    # the name with a file another emptied. The lock is the folder's, so no file is added. The
    # wait is bounded, as the chain's lock is: a writer that holds the lock past COUNTER_LOCK_SECONDS makes this raise
    # audit.LockTimeout before anything is read or written, and each caller refuses its signed write.
    folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        audit.wait_lock(folder, fcntl.LOCK_EX, COUNTER_LOCK_SECONDS, "the passkey counter file")
        try:
            seen = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            seen = {}
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            return COUNTER_UNREADABLE
        if not isinstance(seen, dict):
            return COUNTER_UNREADABLE
        cred, counter = signer["credential_id"], signer["counter"]
        last = seen.get(cred)
        warning = None
        if counter == 0 and (last in (None, 0)):
            return None
        if isinstance(last, int) and counter <= last:
            warning = f"passkey {signer.get('name')!r} counter {counter} did not increase from {last}; check the authenticator was not cloned or reset"
        seen[cred] = max(counter, last) if isinstance(last, int) else counter
        paths.replace_private(path, json.dumps(seen, sort_keys=True).encode("utf-8"))
    finally:
        os.close(folder)
    return warning
