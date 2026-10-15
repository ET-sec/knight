"""A software authenticator that makes real passkey registrations and assertions.

It signs with ES256, RS256 or EdDSA and sets whichever flags a test asks
for, so `knight.passkey` is tested against genuine signatures without
hardware. A live check with a real security key stays manual.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID

from knight import passkey

ORIGIN = "http://localhost:8123"


def cbor(value: Any) -> bytes:
    """The CBOR encoding of the few types WebAuthn uses."""

    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + n.to_bytes(size, "big")
        raise ValueError(n)

    if value is False or value is True or value is None:
        return bytes([0xF4 if value is False else 0xF5 if value is True else 0xF6])
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return head(3, len(raw)) + raw
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(v) for v in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(type(value))


def client_data(kind: str, challenge: bytes, origin: str = ORIGIN, **extra: Any) -> bytes:
    return json.dumps({"type": kind, "challenge": passkey.b64url(challenge), "origin": origin, **extra}).encode("utf-8")


class SoftAuthenticator:
    def __init__(self, alg: int = passkey.ES256, backup: bool = False, rp_id: str = "localhost", aaguid: bytes = bytes(range(16))) -> None:
        self.alg = alg
        self.backup = backup
        self.rp_id = rp_id
        self.aaguid = aaguid
        self.credential_id = os.urandom(16)
        self.counter = 0
        if alg == passkey.ES256:
            self.key = ec.generate_private_key(ec.SECP256R1())
        elif alg == passkey.RS256:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        else:
            self.key = ed25519.Ed25519PrivateKey.generate()

    def cose(self) -> bytes:
        pub = self.key.public_key()
        if self.alg == passkey.ES256:
            n = pub.public_numbers()
            return cbor({1: 2, 3: self.alg, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        if self.alg == passkey.RS256:
            n = pub.public_numbers()
            return cbor({1: 3, 3: self.alg, -1: n.n.to_bytes(256, "big"), -2: n.e.to_bytes(3, "big")})
        raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return cbor({1: 1, 3: self.alg, -1: 6, -2: raw})

    def raw_sign(self, data: bytes, key: Any = None, alg: int | None = None) -> bytes:
        key, alg = key or self.key, alg or self.alg
        if alg == passkey.ES256:
            return key.sign(data, ec.ECDSA(hashes.SHA256()))
        if alg == passkey.RS256:
            return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        return key.sign(data)

    def flags(self, up: bool = True, uv: bool = True, attested: bool = False) -> int:
        f = (passkey.UP if up else 0) | (passkey.UV if uv else 0) | (passkey.AT if attested else 0)
        return f | (passkey.BE | passkey.BS if self.backup else 0)

    def auth_data(self, flags: int, rp_id: str | None = None, attested: bytes = b"", counter: int | None = None) -> bytes:
        rp = hashlib.sha256((rp_id or self.rp_id).encode()).digest()
        return rp + bytes([flags]) + (self.counter if counter is None else counter).to_bytes(4, "big") + attested

    def attested(self) -> bytes:
        return self.aaguid + len(self.credential_id).to_bytes(2, "big") + self.credential_id + self.cose()

    def register(self, challenge: bytes, fmt: str = "none", stmt: dict | None = None, up: bool = True, uv: bool = True, origin: str = ORIGIN, kind: str = "webauthn.create") -> dict[str, str]:
        auth = self.auth_data(self.flags(up, uv, attested=True), attested=self.attested())
        client = client_data(kind, challenge, origin)
        if fmt == "packed-self":
            fmt, stmt = "packed", {"alg": self.alg, "sig": self.raw_sign(auth + hashlib.sha256(client).digest())}
        return {"attestation_object": passkey.b64url(cbor({"fmt": fmt, "attStmt": stmt or {}, "authData": auth})), "client_data_json": passkey.b64url(client)}

    def approver(self, name: str = "laptop") -> dict[str, Any]:
        challenge = os.urandom(32)
        return passkey.verify_registration(self.register(challenge), challenge, name, roots=[])

    def assertion(
        self,
        document: bytes,
        *,
        challenge: bytes | None = None,
        kind: str = "webauthn.get",
        origin: str = ORIGIN,
        up: bool = True,
        uv: bool = True,
        rp_id: str | None = None,
        extra: dict | None = None,
    ) -> dict[str, str]:
        self.counter += 0 if self.backup else 1
        auth = self.auth_data(self.flags(up, uv), rp_id=rp_id)
        client = client_data(kind, passkey.challenge_for(document) if challenge is None else challenge, origin, **(extra or {}))
        return {
            "credential_id": passkey.b64url(self.credential_id),
            "authenticator_data": passkey.b64url(auth),
            "client_data_json": passkey.b64url(client),
            "signature": passkey.b64url(self.raw_sign(auth + hashlib.sha256(client).digest())),
        }

    def signer(self):
        """A `scope.PasskeySigner` that always answers with this authenticator."""
        return lambda document, approvers, summary: self.assertion(document)


def certificate(
    subject: str,
    key: Any,
    issuer: tuple[str, Any] | None = None,
    aaguid: bytes | None = None,
    ca: bool = False,
    ou: str | None = "auto",
    days: tuple[int, int] = (-1, 30),
    critical_aaguid: bool = False,
    key_usage: bool | None = None,
    basic: bool = True,
) -> x509.Certificate:
    """A certificate for attestation tests, self-signed unless an issuer name and key are given.

    A leaf gets the subject OU WebAuthn requires and a certificate authority
    gets none, unless `ou` says otherwise (None for no OU).
    """
    if ou == "auto":
        ou = None if ca else "Authenticator Attestation"
    issuer_name, issuer_key = issuer or (subject, key)
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)] + ([] if ou is None else [x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou)])))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=days[0]))
        .not_valid_after(now + datetime.timedelta(days=days[1]))
    )
    if basic:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    if key_usage is not None:
        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=key_usage, crl_sign=key_usage, encipher_only=False, decipher_only=False),
            critical=True,
        )
    if aaguid is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(passkey.AAGUID_OID, b"\x04\x10" + aaguid), critical=critical_aaguid)
    return builder.sign(issuer_key, hashes.SHA256())
