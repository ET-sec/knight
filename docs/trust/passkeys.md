# Passkeys (WebAuthn)

Status: built, [decision 0013](../decisions/0013-passkey-approvals.md). The full guide to setting one up is [passkeys.md](../passkeys.md); this page places passkeys beside the other options.

Acronyms: Web Authentication (WebAuthn), Fast Identity Online 2 (FIDO2), Universal Serial Bus (USB), backup eligible (BE), multi-factor authentication (MFA), authenticator assurance level (AAL), National Institute of Standards and Technology (NIST), Cybersecurity and Infrastructure Security Agency (CISA), Office of Management and Budget (OMB), Elliptic Curve Digital Signature Algorithm (ECDSA), RSA (Rivest, Shamir and Adleman, the algorithm's authors), Secure Hash Algorithm 256 (SHA-256), personal identification number (PIN), identifier (ID).

## What it is

A passkey is a key pair kept inside an authenticator: a security key, Windows Hello's chip, or a phone or laptop's secure hardware. The private key never leaves it, and each signature needs a touch and, with user verification, a fingerprint, face or PIN on that device. Knight asks the passkey to sign the SHA-256 hash of the exact scope, approval or plan batch.

## Who uses it

Almost everyone now: Touch ID and iCloud Keychain on Apple devices, Windows Hello, Google Password Manager, and FIDO2 security keys such as YubiKeys. Major sites use the same standard for sign-in.

## How Knight verifies it

Offline, with the `cryptography` library only, in `src/knight/passkey.py`: the signature over the authenticator data and the exact client data, the challenge equal to the document hash, the origin `http://localhost`, the relying party, user presence and user verification. Knight reaches the authenticator through python-fido2 for USB keys and Windows Hello, and through a one-time page on localhost for Touch ID and browsers. Details are in [passkeys.md](../passkeys.md).

## Phishing resistant

Yes. CISA and OMB M-22-09 both name WebAuthn as phishing resistant, and NIST SP 800-63B-4 counts it as phishing resistant because the signature is bound to the site it was made for. Synced passkeys (iCloud Keychain, Google Password Manager) are phishing resistant but can be copied to other devices, so NIST allows them up to AAL2 only. Device-bound passkeys (a security key, Windows Hello) keep a non-exportable key and meet the AAL3 key rule. In Knight the signature is also bound to the exact document, so a signature made for one approval cannot be used for another. One limit applies inside Knight: the relying party is `localhost` on the operator's own machine, so the origin binding keeps a remote website from collecting a usable signature, while a program already running as the operator could still ask the authenticator for a touch. That is the local malware limit in decision 0013, and the summary shown before every touch is what tells the person what they are signing.

## Modes and default

| Mode | Default |
|------|---------|
| Solo | Optional, recommended, synced allowed |
| Team | Optional, recommended; the team may require it and require device-bound |
| Enterprise | Required and device-bound; an administrator may relax it, and the change is recorded in the audit chain |

## What leaves the machine

Nothing. Knight stores the public key, credential ID, authenticator model and attestation result locally. On the USB path a security key's PIN is typed into Knight's prompt and passed to the key, never stored or logged.

## What it stops, and what it does not

- It stops a copied key file from approving alone, once a scope lists passkey approvers.
- It does not say who the person is. User verification shows the authenticator checked a fingerprint, face or PIN.
- It does not prove the person read the document. The summary shown before the touch is the only defense against signing the wrong thing.
- It does not stop malware running as the operator from changing Knight itself; see [decision 0013](../decisions/0013-passkey-approvals.md#consequences).

## Key strength

ECDSA on the P-256 curve, RSA of at least 2048 bits with exponent 65537, and Ed25519 with the small-order public keys refused. Any other algorithm is refused, with the reason.

## Sources

Checked 2026-10-15.

- W3C Web Authentication Level 3.
- CISA, "Implementing Phishing-Resistant MFA", October 2022.
- OMB M-22-09, January 2022.
- NIST SP 800-63B-4, August 2025, sections on phishing resistance and syncable authenticators.
- [Decision 0013](../decisions/0013-passkey-approvals.md) and its sources.
