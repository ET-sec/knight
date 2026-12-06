# Key file (signer pair)

Status: built. Every install has one. Part of [decision 0008](../decisions/0008-no-master-override.md) (per-install keys) and the base that [decision 0013](../decisions/0013-passkey-approvals.md) adds passkeys to.

Acronyms: Edwards-curve Digital Signature Algorithm (EdDSA), Elliptic Curve Digital Signature Algorithm (ECDSA), Request for Comments (RFC), JavaScript Object Notation (JSON), Secure Shell (SSH), multi-factor authentication (MFA), module lattice digital signature algorithm (ML-DSA), Privacy-Enhanced Mail (PEM).

## What it is

The signer pair in one file under `$KNIGHT_HOME`, readable by its owner only from its first byte: an Ed25519 private key, then an ML-DSA-65 private key, two PEM blocks and nothing else. The public key file holds the two public keys in the same order. `scope.private_pair` and `scope.public_pair` read a file whole or refuse it, and a file that holds the Ed25519 key alone, as keygen wrote it before the pair, is refused with the command that upgrades it: `knight scope keygen --upgrade` keeps that Ed25519 key as the pair's Ed25519 half and adds a new ML-DSA-65 key. On a host with an anchor, the upgrade keeps only an Ed25519 key the anchor already pins: any other is refused before anything is made, with the key files unchanged, so an upgrade never turns a key the owner did not pin into a pair. The upgrade prints the pair's fingerprint beside the kept Ed25519 key's, so the owner can see which pinned key the new pair grew from and pin the pair before it signs. The anchor pins the pair's fingerprint, `pair-sha256:` over both public keys. Every operator signature is the pair's format 2 document: both halves sign, and it verifies only when both do. What Knight signed before the pair is read as history with the pair's own Ed25519 half: the audit chain entries before an engagement's `signer_pair` entry, and the scope signature a plan recorded before the pair, under `knight plan --check`. `knight scope keygen --upgrade` writes that `signer_pair` entry in each open engagement, so each engagement's history ends where its key file became a pair. That entry says history true, and the upgrade writes it into every audit chain file in the home that verifies and is not closed, whoever wrote it: it vouches for what each one holds, and prints a line naming each engagement it marked. Read that list before the pair signs anything. A name on it that is not one of your engagements is a chain someone else put in the home: close it with `knight engagement close` before signing if you hold its scope, and otherwise never start an engagement under that id, since its Ed25519 entries count as history there. The bundle's own signature is still made with the Ed25519 half alone for now.

The Ed25519 half is an Ed25519 private key. Ed25519 is EdDSA on the curve Curve25519; the name comes from the Edwards curve form and the prime 2^255 minus 19 that the curve's arithmetic uses. It is standardized in RFC 8032 and is the same algorithm behind `ssh-ed25519` SSH keys, Signal and Tor.

The key signs three kinds of document: the scope, each per-call approval, and each plan batch. The signature covers a canonical JSON encoding of the document, so the file can be reformatted without breaking it, while any change to a value does.

## Who uses it

Every Knight install. `knight scope keygen` makes a fresh pair from the operating system's random source. No two installs share a key, and Knight ships no built-in key.

## How Knight verifies it

`src/knight/scope.py`, `approval.py` and `batch.py` check the signature with the operator's public key, then check the document against its schema and its bound fields. Only then does the harness set `signature_verified`. A value for that flag written in the file is always discarded first.

## Phishing resistant

No, and it is not multi-factor authentication (MFA) at all. A key file proves that someone holds the file. It says nothing about which person, or whether a person was there. So it never counts as the human factor in [decision 0015](../decisions/0015-pluggable-signers.md); see [the phishing resistance column](README.md#phishing-resistance) for how each method is classed.

## Modes and default

All modes. In solo mode it can be the only signer. Once a scope lists passkey approvers, `approval_signers` defaults to `[webauthn]`, which means a passkey signature is required beside the key file's signature. With `[webauthn, pair]` the key file alone may approve; see [passkeys.md](../passkeys.md).

## What leaves the machine

Nothing. The private key never leaves the file, and the public key is used locally.

## What it stops, and what it does not

- It stops a hand-edited scope or approval: any change breaks the signature.
- It stops replay of a real approval, together with the approval's nonce and short expiry.
- It does not stop anyone who copies the file. Whoever holds it can sign any approval the gate accepts. That is the gap passkeys and the other signers close.
- It does not prove a person was present. A script running as the operator can sign.

## Key strength

Ed25519 keys are all the same strength (about 128 bits of security). Signatures are deterministic, so signing needs no fresh random number each time, which removes the class of failure where a repeated random number in ECDSA leaks the private key. The ML-DSA-65 half signs at random, so the same document signed twice gives two different ML-DSA-65 halves; Knight never keys a replay check or an identity on a signature document or its hash: an approval's nonce and the crash entry a continue answers refuse a replay.

## Sources

Checked 2026-10-15.

- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA).
- `src/knight/scope.py`, `src/knight/approval.py`, `src/knight/batch.py` in this repository.
