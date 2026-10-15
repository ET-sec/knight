# OpenSSH security keys

Status: not planned (considered). Owner decision on 2026-10-15, recorded in [decision 0015](../decisions/0015-pluggable-signers.md): passkeys and WebAuthn security keys, YubiKeys included, already cover hardware-backed approval. The findings below are kept for reference.

Acronyms: Secure Shell (SSH), Fast Identity Online (FIDO), Universal 2nd Factor (U2F), Elliptic Curve Digital Signature Algorithm (ECDSA), personal identification number (PIN), Web Authentication (WebAuthn), multi-factor authentication (MFA), Cybersecurity and Infrastructure Security Agency (CISA), Office of Management and Budget (OMB), National Institute of Standards and Technology (NIST), authenticator assurance level (AAL), RSA (Rivest, Shamir and Adleman, the algorithm's authors).

## What it is

OpenSSH 8.2 (February 2020) added two key types, `ecdsa-sk` and `ed25519-sk`, whose private key lives on a FIDO security key. OpenSSH 8.1 (October 2019) added `ssh-keygen -Y sign` and `-Y verify`, which sign any file under a namespace string. OpenSSH 8.4 (September 2020) added the `verify-required` option, which asks the key for its PIN as well as a touch. Had it been built, Knight would have asked `ssh-keygen -Y sign -n knight-approval` to sign the document hash with such a key.

## Who uses it

Engineers who already sign git commits or reach servers with a security key, and teams that standardized on OpenSSH tooling.

## How Knight would have verified it

With `ssh-keygen -Y verify` against the public key recorded in the signed scope, the same way Knight already verifies the client's optional co-signature in the owner's proof. The namespace must be `knight-approval` (or `knight-scope` for scopes), and the user presence flag must be set; with `verify-required` the user verification flag too.

## Phishing resistant

No by default, after checking the sources. The key sits on the same FIDO hardware a passkey uses and cannot be copied off it. But CISA and OMB M-22-09 name WebAuthn and smart cards, and neither names SSH signatures. NIST SP 800-63B-4 counts a protocol as phishing resistant when it binds the output to the channel or to a verified name of the verifier. In SSH login the signature covers the session, so login has channel binding. A file signature from `ssh-keygen -Y sign` binds only to the namespace string and the FIDO application string (usually `ssh:`), both of which any program can choose. So any program running as the operator could ask the key to sign a different document under the same labels, and the key shows nothing to the person but a blinking light. So it would not have met the enterprise phishing-resistant default.

## Why it is not planned

The same FIDO security key used as a passkey already gives Knight a hardware-backed, phishing-resistant approval through WebAuthn, which Knight verifies today. A second path through `ssh-keygen` would add another signature format for weaker assurance, since its file signatures bind only to labels any program can choose. It would come back only if a user needs approvals signed with an existing SSH key and cannot use a passkey.

## What leaves the machine

Nothing.

## What it stops, and what it does not

- It stops copying the key: the private part never leaves the token.
- With `verify-required`, each signature needs the token's PIN as well as a touch.
- It does not show the person what they are signing. The summary Knight prints before the touch is the only defense against signing the wrong thing.
- It does not stop a program running as the operator from asking for a touch.

## Key strength

`ed25519-sk` (Ed25519, small-order public keys refused) and `ecdsa-sk` (ECDSA on P-256). OpenSSH defines no RSA security key type.

## Sources

Checked 2026-10-15.

- OpenSSH 8.1 release notes (signatures with `ssh-keygen`): https://www.openssh.org/txt/release-8.1
- OpenSSH 8.2 release notes (FIDO/U2F, `ecdsa-sk` and `ed25519-sk`): https://www.openssh.org/txt/release-8.2
- OpenSSH 8.4 release notes (`verify-required`): https://www.openssh.org/txt/release-8.4
- OpenSSH PROTOCOL.u2f (application string, user presence) and PROTOCOL.sshsig (namespace): https://github.com/openssh/openssh-portable
- CISA, "Implementing Phishing-Resistant MFA", October 2022; OMB M-22-09; NIST SP 800-63B-4, August 2025.
