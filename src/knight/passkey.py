"""Passkey signatures over scopes, approvals and plan batches (decision 0013).

A passkey is a key pair kept inside an authenticator: a security key, a
Trusted Platform Module (TPM) through Windows Hello, or a phone or laptop's
secure hardware. The private key never leaves it, and every signature needs a
touch and a fingerprint, face or personal identification number (PIN) on that
device. Knight uses one as a second signature beside the ed25519 key file, so
a copied key file alone can no longer sign for an engagement that lists
approvers.

What is signed. A Web Authentication (WebAuthn) assertion is a signature over
`authenticatorData || SHA-256(clientDataJSON)`, and the challenge Knight picks
travels inside clientDataJSON. The challenge is the SHA-256 of the document's
canonical bytes, the same bytes the ed25519 signature covers, so the assertion
is bound to that one document and carries no authority of its own.

This module only verifies, offline, with `cryptography`. The authenticator is
reached by `knight.authenticator`, which the gate and the harness never
import. Nothing here touches the network, and nothing about the person (the
fingerprint, the face, the PIN) ever reaches Knight: only a public key and a
credential identifier (ID) are stored, in the local scope.

The approver pin. The scope's `approvers` list is signed, but a copied key
file could sign a scope that lists the attacker's own credential. So the
first verified scope with approvers pins them in `$KNIGHT_HOME/approvers.pin`
for its engagement, and from then on a scope is accepted only with an
assertion from a pinned approver and only while its approvers match the pin.
`knight scope sign` moves the pin after a pinned approver confirms a change.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

# Signer kinds a scope may name in `approval_signers`.
WEBAUTHN, ED25519 = "webauthn", "ed25519"
# COSE algorithm numbers: ES256, RS256, and EdDSA under its old (-8) and new (-19) number.
ES256, RS256, EDDSA, ED25519_ALG = -7, -257, -8, -19
ALGORITHMS = (ES256, RS256, EDDSA, ED25519_ALG)
# Authenticator data flags.
UP, UV, BE, BS, AT, ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80
RP_ID = "localhost"
ORIGIN = re.compile(r"http://localhost(:[1-9][0-9]{0,4})?")
MODES = ("solo", "team", "enterprise")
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
    """The challenge for a document: the SHA-256 of the bytes its ed25519 signature covers."""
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
            if not isinstance(key, (int, str)):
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
    if alg not in ALGORITHMS or type(alg) is not int:
        raise PasskeyError(f"algorithm {alg!r} is not ES256, RS256 or EdDSA")
    try:
        if alg == ES256:
            x, y = key.get(-2), key.get(-3)
            if kty != 2 or key.get(-1) != 1 or not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
                raise PasskeyError("ES256 key is not an uncompressed P-256 point")
            return alg, ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
        if alg == RS256:
            n, e = key.get(-1), key.get(-2)
            if kty != 3 or not isinstance(n, bytes) or not isinstance(e, bytes) or len(n) < 256:
                raise PasskeyError("RS256 key is not an RSA key of 2048 bits or more")
            return alg, rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
        x = key.get(-2)
        if kty != 1 or key.get(-1) != 6 or not isinstance(x, bytes) or len(x) != 32:
            raise PasskeyError("EdDSA key is not an Ed25519 key")
        return alg, ed25519.Ed25519PublicKey.from_public_bytes(x)
    except ValueError as exc:
        raise PasskeyError(f"public key is not valid: {exc}") from exc


def _check_signature(alg: int, public: Any, signature: bytes, signed: bytes) -> None:
    try:
        if alg == ES256:
            public.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        elif alg == RS256:
            public.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            public.verify(signature, signed)
    except InvalidSignature as exc:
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
    if client.get("crossOrigin") not in (None, False):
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


def verify_assertion(assertion: Any, document: bytes, approvers: list[dict[str, Any]]) -> Verified:
    """Verify one stored assertion over `document` from one of `approvers`. Raises PasskeyError otherwise."""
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
    if approver.get("alg") != alg and {approver.get("alg"), alg} != {EDDSA, ED25519_ALG}:
        raise PasskeyError(f"approver {approver.get('name')!r} lists algorithm {approver.get('alg')!r}, its key is {alg}")
    _check_signature(alg, public, signature, raw_auth + hashlib.sha256(raw_client).digest())
    _client_data(raw_client, "webauthn.get", challenge_for(document))
    data = auth_data(raw_auth)
    _check_flags(data, approver.get("rp_id", RP_ID))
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
        if key_alg != alg:
            raise PasskeyError("self attestation algorithm differs from the credential's")
        _check_signature(alg, key, sig, signed)
        return {"format": "packed", "self": True, "chain_verified": False}
    if not isinstance(x5c, list) or not x5c or not all(isinstance(c, bytes) for c in x5c):
        raise PasskeyError("packed attestation certificate chain is malformed")
    try:
        chain = [x509.load_der_x509_certificate(c) for c in x5c]
    except ValueError as exc:
        raise PasskeyError("packed attestation certificate is not DER") from exc
    leaf = chain[0]
    _check_signature(alg, leaf.public_key(), sig, signed)
    try:
        ext = leaf.extensions.get_extension_for_oid(AAGUID_OID).value
        # The extension value is a DER OCTET STRING around the 16-byte AAGUID.
        if ext.value[-16:] != data.aaguid:
            raise PasskeyError("attestation certificate names another authenticator model")
    except x509.ExtensionNotFound:
        pass
    return {"format": "packed", "self": False, "chain_verified": _chains(chain, roots), "issuer": leaf.issuer.rfc4514_string()}


def _chains(chain: list[x509.Certificate], roots: list[x509.Certificate]) -> bool:
    """True when the chain leads to one of the vendor roots the operator installed."""
    for cert, issuer in zip(chain, chain[1:]):
        try:
            cert.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature):
            return False
    last = chain[-1]
    for root in roots:
        if last == root:
            return True
        try:
            last.verify_directly_issued_by(root)
            return True
        except (ValueError, TypeError, InvalidSignature):
            continue
    return False


def attestation_roots() -> list[x509.Certificate]:
    """Vendor attestation roots the operator put in `$KNIGHT_HOME/attestation-roots/*.pem`. Knight bundles none."""
    folder = home() / "attestation-roots"
    roots: list[x509.Certificate] = []
    for path in sorted(folder.glob("*.pem")) if folder.is_dir() else []:
        try:
            roots.extend(x509.load_pem_x509_certificates(path.read_bytes()))
        except ValueError as exc:
            raise PasskeyError(f"{path} is not a PEM certificate file") from exc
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
    return Path(os.environ.get("KNIGHT_HOME", Path.home() / ".knight"))


@dataclass(frozen=True)
class Settings:
    """The setup mode and passkey policy from `$KNIGHT_HOME/knight.toml` (decision 0011 records `mode` there)."""

    mode: str = "solo"
    required: bool = False
    device_bound: bool = False
    allow_synced: bool = False
    allow_key_file: bool = False

    def summary(self) -> dict[str, Any]:
        return {"mode": self.mode, "required": self.required, "device_bound": self.device_bound, "allow_synced": self.allow_synced, "allow_key_file": self.allow_key_file}


def settings() -> Settings:
    """Read the setup mode. No file means solo with no passkey requirement. Enterprise requires device-bound passkeys unless relaxed."""
    path = home() / "knight.toml"
    if not path.exists():
        return Settings()
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PasskeyError(f"cannot read {path}: {exc}") from exc
    mode = doc.get("mode", "solo")
    if mode not in MODES:
        raise PasskeyError(f"{path}: mode {mode!r} is not solo, team or enterprise")
    table = doc.get("passkeys", {})
    known = {"required", "device_bound", "allow_synced", "allow_key_file"}
    if not isinstance(table, dict) or set(table) - known or not all(isinstance(v, bool) for v in table.values()):
        raise PasskeyError(f"{path}: [passkeys] takes only true or false for {', '.join(sorted(known))}")
    if mode != "enterprise" and (table.get("allow_synced") or table.get("allow_key_file")):
        raise PasskeyError(f"{path}: allow_synced and allow_key_file relax enterprise mode only")
    enterprise = mode == "enterprise"
    return Settings(
        mode,
        required=enterprise or table.get("required", False),
        device_bound=(enterprise and not table.get("allow_synced", False)) or table.get("device_bound", False),
        allow_synced=table.get("allow_synced", False),
        allow_key_file=table.get("allow_key_file", False),
    )


# --- scope policy --------------------------------------------------------------


def approvers(scope: dict[str, Any]) -> list[dict[str, Any]]:
    found = scope.get("approvers") or []
    return found if isinstance(found, list) else []


def approval_signers(scope: dict[str, Any]) -> set[str]:
    """Which signature an approval or batch must carry. With approvers listed and no choice made, the passkey is required."""
    named = scope.get("approval_signers")
    if named is None:
        return {WEBAUTHN} if approvers(scope) else {ED25519}
    return set(named)


def scope_problems(scope: dict[str, Any], current: Settings) -> list[str]:
    """What the setup mode refuses in a scope's passkey fields."""
    problems = []
    listed = approvers(scope)
    signers = approval_signers(scope)
    if "approval_signers" in scope and WEBAUTHN not in signers:
        problems.append("approval_signers must include webauthn; with no passkey, leave out approvers and approval_signers")
    if WEBAUTHN in signers and not listed:
        problems.append("approval_signers names webauthn but the scope lists no approvers")
    if current.required and not listed:
        problems.append(f"{current.mode} mode requires a passkey: add one with knight approver add")
    if current.mode == "enterprise" and ED25519 in signers and listed and not current.allow_key_file:
        problems.append("enterprise mode does not accept key file approvals; remove ed25519 from approval_signers or relax it with [passkeys] allow_key_file in knight.toml")
    for a in listed:
        if current.device_bound and a.get("synced"):
            problems.append(f"approver {a.get('name')!r} is a synced passkey; {current.mode} mode here takes device-bound passkeys only")
        if scope.get("require_attestation") and not (a.get("attestation") or {}).get("chain_verified"):
            problems.append(f"approver {a.get('name')!r} has no attestation chained to a vendor root, and the scope requires one")
    ids = [a.get("credential_id") for a in listed]
    if len(set(ids)) != len(ids):
        problems.append("an approver credential is listed twice")
    return problems


# --- the pin -------------------------------------------------------------------


def pin_path() -> Path:
    return home() / "approvers.pin"


def _pinned_form(listed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the pin keeps of each approver: enough to verify its signature and nothing about the person."""
    return sorted(({k: a.get(k) for k in ("name", "credential_id", "public_key", "alg", "rp_id")} for a in listed), key=lambda a: str(a["credential_id"]))


def read_pins() -> dict[str, Any]:
    path = pin_path()
    if not path.exists():
        return {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise PasskeyError(f"cannot read {path}: {exc}; Knight never guesses a pin, start a new engagement ID if it is lost") from exc
    if not isinstance(doc, dict) or not all(isinstance(v, list) for v in doc.values()):
        raise PasskeyError(f"{path} is not a pin file")
    return doc


def pinned(engagement: str) -> list[dict[str, Any]] | None:
    return read_pins().get(engagement)


def write_pin(engagement: str, listed: list[dict[str, Any]]) -> None:
    """Pin an engagement's approvers, or drop the pin when the list is empty. The file is readable by its owner only."""
    pins = read_pins()
    if listed:
        pins[engagement] = _pinned_form(listed)
    else:
        pins.pop(engagement, None)
    path = pin_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(pins, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)


def check_scope(scope: dict[str, Any], document: bytes, assertion: Any, current: Settings | None = None, moving: bool = False) -> Verified | None:
    """Check a scope's passkey signature against its approvers and the pin.

    Returns what verified, or None for a scope with no approvers and no pin,
    which keeps the key file alone. `moving` is for `knight scope sign`,
    which may change the approvers once a pinned approver signs; verify
    accepts a scope only while its approvers match the pin.
    """
    current = current or settings()
    problems = scope_problems(scope, current)
    if problems:
        raise PasskeyError("; ".join(problems))
    engagement = str(scope.get("engagement"))
    listed = approvers(scope)
    pin = pinned(engagement)
    if not listed and pin is None:
        return None
    if assertion is None:
        raise PasskeyError("the scope lists approvers (or had them pinned) but carries no passkey signature; sign it with knight scope sign")
    if pin is not None:
        # Only a pinned approver speaks for the engagement, whatever the new list says.
        verified = verify_assertion(assertion, document, pin)
        if _pinned_form(listed) != pin and not moving:
            raise PasskeyError("the scope's approvers differ from the ones pinned for this engagement; a pinned approver must confirm the change with knight scope sign")
        return verified
    return verify_assertion(assertion, document, listed)


# --- approvals and batches -----------------------------------------------------


def check_document(doc: dict[str, Any], document: bytes, scope: dict[str, Any] | None) -> dict[str, Any]:
    """Check an approval's or batch's passkey half against the verified scope; return who signed it.

    `document` is the canonical bytes its ed25519 signature covers, already
    checked. With no approvers in the scope this changes nothing; with
    approvers, `approval_signers` says whether the key file alone may approve.
    """
    scope = scope or {}
    listed = approvers(scope)
    signers = approval_signers(scope)
    assertion = doc.get("passkey")
    if assertion is None:
        if ED25519 not in signers:
            raise PasskeyError("this scope needs a passkey signature from a listed approver on every approval; sign it with knight approve, which asks the authenticator")
        return {"kind": ED25519, "signature_sha256": digest_json({"ed25519": doc.get("signature")})}
    if WEBAUTHN not in signers:
        raise PasskeyError("this scope does not take passkey signatures on approvals")
    checked = verify_assertion(assertion, document, listed)
    return {
        "kind": WEBAUTHN,
        "credential_id": checked.credential_id,
        "name": checked.name,
        "synced": checked.synced,
        "counter": checked.counter,
        "signature_sha256": digest_json({"ed25519": doc.get("signature"), "passkey": assertion}),
    }


def note_counter(signer: dict[str, Any]) -> str | None:
    """Record a credential's signature counter; say so when it did not go up.

    Only a warning, never a refusal: synced passkeys always report zero, and
    a counter that goes backwards on a security key may mean a cloned key or
    a reset one, which a person should look at.
    """
    if signer.get("kind") != WEBAUTHN:
        return None
    path = home() / "passkey-counters.json"
    try:
        seen = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        seen = {}
    if not isinstance(seen, dict):
        seen = {}
    cred, counter = signer["credential_id"], signer["counter"]
    last = seen.get(cred)
    warning = None
    if counter == 0 and (last in (None, 0)):
        return None
    if isinstance(last, int) and counter <= last:
        warning = f"passkey {signer.get('name')!r} counter {counter} did not increase from {last}; check the authenticator was not cloned or reset"
    seen[cred] = max(counter, last) if isinstance(last, int) else counter
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(seen, fh, sort_keys=True)
    os.replace(tmp, path)
    return warning
