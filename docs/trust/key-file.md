# Key file (Ed25519)

Status: built. Every install has one. Part of [decision 0008](../decisions/0008-no-master-override.md) (per-install keys) and the base that [decision 0013](../decisions/0013-passkey-approvals.md) adds passkeys to.

Acronyms: Edwards-curve Digital Signature Algorithm (EdDSA), Elliptic Curve Digital Signature Algorithm (ECDSA), Request for Comments (RFC), JavaScript Object Notation (JSON), Secure Shell (SSH), multi-factor authentication (MFA).

## What it is

An Ed25519 private key in a file under `$KNIGHT_HOME`, readable by its owner only. Ed25519 is EdDSA on the curve Curve25519; the name comes from the Edwards curve form and the prime 2^255 minus 19 that the curve's arithmetic uses. It is standardized in RFC 8032 and is the same algorithm behind `ssh-ed25519` SSH keys, Signal and Tor.

The key signs three kinds of document: the scope, each per-call approval, and each plan batch. The signature covers a canonical JSON encoding of the document, so the file can be reformatted without breaking it, while any change to a value does.

## Who uses it

Every Knight install. `knight scope keygen` makes a fresh pair from the operating system's random source. No two installs share a key, and Knight ships no built-in key.

## How Knight verifies it

`src/knight/scope.py`, `approval.py` and `batch.py` check the signature with the operator's public key, then check the document against its schema and its bound fields. Only then does the harness set `signature_verified`. A value for that flag written in the file is always discarded first.

## Phishing resistant

No, and it is not multi-factor authentication (MFA) at all. A key file proves that someone holds the file. It says nothing about which person, or whether a person was there. So it never counts as the human factor in [decision 0015](../decisions/0015-pluggable-signers.md); see [the phishing resistance column](README.md#phishing-resistance) for how each method is classed.

## Modes and default

All modes. In solo mode it can be the only signer. Once a scope lists passkey approvers, `approval_signers` defaults to `[webauthn]`, which means a passkey signature is required beside the key file's signature. With `[webauthn, ed25519]` the key file alone may approve; see [passkeys.md](../passkeys.md).

## What leaves the machine

Nothing. The private key never leaves the file, and the public key is used locally.

## What it stops, and what it does not

- It stops a hand-edited scope or approval: any change breaks the signature.
- It stops replay of a real approval, together with the approval's nonce and short expiry.
- It does not stop anyone who copies the file. Whoever holds it can sign any approval the gate accepts. That is the gap passkeys and the other signers close.
- It does not prove a person was present. A script running as the operator can sign.

## Key strength

Ed25519 keys are all the same strength (about 128 bits of security). Signatures are deterministic, so signing needs no fresh random number each time, which removes the class of failure where a repeated random number in ECDSA leaks the private key.

## Sources

Checked 2026-10-15.

- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA).
- `src/knight/scope.py`, `src/knight/approval.py`, `src/knight/batch.py` in this repository.
