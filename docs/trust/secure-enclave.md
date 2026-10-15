# Secure Enclave keys on macOS

Status: not planned (considered). Owner decision on 2026-10-15, recorded in [decision 0015](../decisions/0015-pluggable-signers.md).

Acronyms: Secure Shell (SSH), Elliptic Curve Digital Signature Algorithm (ECDSA), Web Authentication (WebAuthn), Cybersecurity and Infrastructure Security Agency (CISA), National Institute of Standards and Technology (NIST), RSA (Rivest, Shamir and Adleman, the algorithm's authors), Fast Identity Online 2 (FIDO2).

## What it is

Every recent Mac has a Secure Enclave, a separate processor that can hold a key that never leaves it and never syncs to iCloud. Apps such as Secretive (MIT license) keep SSH keys there and ask for Touch ID or an Apple Watch before each use. The Secure Enclave only supports 256-bit elliptic curve keys (ECDSA on P-256), so RSA is not possible there.

## Why it is not planned

macOS only, and Touch ID is already reachable through [passkeys](passkeys.md). The difference is that a Touch ID passkey through iCloud Keychain is synced, while a Secure Enclave key is device-bound. A Mac user who needs device-bound approval can use a FIDO2 security key as a passkey today.

## Phishing resistant

No by default. A raw Secure Enclave key is not named by CISA or NIST as phishing resistant, and any program running as the user can ask it to sign once Touch ID is given.

## What would bring it back

Demand from Mac-only teams that need device-bound approval without a security key. The design would be a signer that talks to Secretive's agent or to Apple's CryptoKit directly, under the plug-in shape in [decision 0015](../decisions/0015-pluggable-signers.md).

## Sources

Checked 2026-10-15.

- Secretive README and FAQ ("The Mac's Secure Enclave only supports 256-bit EC keys"; keys cannot be exported): https://github.com/maxgoedjen/secretive
