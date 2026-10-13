"""Signing and verifying the scope file.

The scope is the one document that says what Knight may touch, so it is
signed by the operator with an ed25519 key. The signature covers a canonical
JSON encoding of the scope, so the YAML can be reformatted without breaking
it but any change to a value does.

The policy gate never checks signatures itself. It refuses any scope whose
`authorization.signature_verified` is not true, and only this module sets
that flag, after the signature checks out. A value for the flag written in
the file is always discarded first, so a hand-edited scope cannot claim it.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SIGNATURE_SUFFIX = ".sig"


class ScopeError(Exception):
    """The scope file is missing, malformed or fails its signature check."""


def load(path: Path) -> dict[str, Any]:
    """Read a scope file and return the mapping under its top-level `scope` key."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ScopeError(f"cannot read scope {path}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("scope"), dict):
        raise ScopeError(f"{path} has no top-level `scope` mapping")
    return doc["scope"]


def unverified(scope: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the scope with any claimed verification removed."""
    clean = copy.deepcopy(scope)
    auth = clean.get("authorization")
    if isinstance(auth, dict):
        auth.pop("signature_verified", None)
    return clean


def canonical_bytes(scope: dict[str, Any]) -> bytes:
    """The exact bytes a signature covers."""
    try:
        return json.dumps(
            unverified(scope), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except TypeError as exc:
        # YAML turns an unquoted timestamp into a date object, which has no
        # single canonical text form, so it cannot be signed.
        raise ScopeError(f"scope holds a value that is not plain text, a number or a list ({exc}); quote timestamps") from exc


def generate_key(private_path: Path, public_path: Path) -> None:
    """Write a new ed25519 key pair. The private key file is readable by its owner only."""
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_path.touch(mode=0o600, exist_ok=False)
    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)


def _private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ScopeError(f"{path} is not an ed25519 private key")
    return key


def _public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ScopeError(f"{path} is not an ed25519 public key")
    return key


def signature_path(scope_path: Path) -> Path:
    return scope_path.with_name(scope_path.name + SIGNATURE_SUFFIX)


def sign(scope_path: Path, private_key_path: Path) -> Path:
    """Sign the scope and write the detached signature next to it."""
    signature = _private_key(private_key_path).sign(canonical_bytes(load(scope_path)))
    out = signature_path(scope_path)
    out.write_text(base64.b64encode(signature).decode("ascii") + "\n", encoding="ascii")
    return out


def verify(scope_path: Path, public_key_path: Path) -> dict[str, Any]:
    """Return the scope with `signature_verified: true` if, and only if, its signature is valid."""
    scope = load(scope_path)
    sig_file = signature_path(scope_path)
    try:
        signature = base64.b64decode(sig_file.read_text(encoding="ascii").strip(), validate=True)
    except (OSError, ValueError) as exc:
        raise ScopeError(f"no readable signature at {sig_file}: {exc}") from exc
    try:
        _public_key(public_key_path).verify(signature, canonical_bytes(scope))
    except InvalidSignature as exc:
        raise ScopeError(f"signature on {scope_path} does not match its contents") from exc
    # A correct signature over a malformed scope is still refused: the schema
    # catches a misspelled field the gate would otherwise just not read.
    from knight.schema import check_scope

    problems = check_scope({"scope": unverified(scope)})
    if problems:
        shown = "; ".join(problems[:5]) + (f"; and {len(problems) - 5} more" if len(problems) > 5 else "")
        raise ScopeError(f"{scope_path} does not match the scope schema: {shown}")
    verified = unverified(scope)
    auth = verified.get("authorization")
    if not isinstance(auth, dict):
        raise ScopeError(f"{scope_path} has no authorization block")
    auth["signature_verified"] = True
    return verified
