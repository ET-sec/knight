# 0015: What signs becomes a plug-in, with a phishing-resistant rule for exploit approvals in enterprise mode

Status: proposed, 2026-10-15. Design only: nothing in this record is built. The key file and passkey signers it generalizes are built ([decision 0013](0013-passkey-approvals.md)).

Acronyms: architecture decision record (ADR), Secure Hash Algorithm 256 (SHA-256), Web Authentication (WebAuthn), Fast Identity Online 2 (FIDO2), multi-factor authentication (MFA), key management service (KMS), hardware security module (HSM), Amazon Web Services (AWS), identity provider (IdP), OpenID Connect (OIDC), Client Initiated Backchannel Authentication (CIBA), Trusted Platform Module (TPM), Secure Shell (SSH), Personal Identity Verification (PIV), Common Access Card (CAC), Public-Key Cryptography Standards (PKCS), Cybersecurity and Infrastructure Security Agency (CISA), Office of Management and Budget (OMB), National Institute of Standards and Technology (NIST), authenticator assurance level (AAL), JSON Web Key Set (JWKS), JavaScript Object Notation (JSON), RSA (Rivest, Shamir and Adleman, the algorithm's authors), Elliptic Curve Digital Signature Algorithm (ECDSA).

## Context

Knight signs three kinds of document: the scope, per-call approvals and plan batches. Today two signer kinds exist, the Ed25519 key file and passkeys ([decision 0013](0013-passkey-approvals.md)), and the scope's `approval_signers` names which kinds an approval may carry. Organizations already run their own signing and approval tools, and many will want Knight to use them: a cloud KMS or an HSM for the organization's key, a push to a phone through their IdP, a key bound to the laptop's TPM, or the SSH security keys their engineers already carry.

Two facts shape the design:

- **The gate never checks signatures.** The harness verifies a document and only then sets `signature_verified`; the gate reads that flag and the bound fields. A new signer kind therefore changes the harness and leaves `policy/gate.rego` alone.
- **Methods differ in what they prove.** A key file or a key service proves someone holds a key or an account. A passkey proves a person touched a specific authenticator. A push proves the IdP believes the person approved. Federal guidance ranks these: CISA's phishing-resistant MFA guidance names FIDO with WebAuthn and smart cards tied to a public key infrastructure, and calls push with number matching an interim step; OMB M-22-09 requires phishing-resistant MFA for federal staff and names PIV and WebAuthn; NIST SP 800-63B-4 says out-of-band and one-time code authenticators shall not be considered phishing resistant, and its highest level (AAL3) needs a phishing-resistant authenticator with a non-exportable key, which rules out synced passkeys there.

The user-facing explanation of every option is in [docs/trust](../trust/README.md).

## Decision

0. **A signer changes what signs, never how often Knight asks.** The rule from [decision 0013](0013-passkey-approvals.md) item 0 holds for every kind: how often a person is asked stays with the autonomy level, plan batches and never-auto lifts.

1. **Signer kinds are plug-ins.** A signer kind is a module that does two things: produce a signature over given bytes, and verify a stored signature against an enrolled public identity. The kinds this record covers are `ed25519` (built), `webauthn` (built), `kms` (Vault Transit, OpenBao Transit, AWS KMS, Azure Key Vault Managed HSM, Google Cloud KMS, PKCS #11 HSMs), `push` (an IdP over OIDC CIBA), `tpm` and `ssh-sk`.

2. **The signed scope names which kinds may sign which document.** `approval_signers` grows into a table with one entry per document type (`scope`, `approval`, `batch`), each listing the kinds allowed and how many signatures of which kinds are required. A scope that names no table keeps today's behavior. Enrolled identities (public keys, key IDs, IdP issuer and pinned signing keys) live in the signed scope and the approvers pin, as passkeys do today, and changing them follows the pin rules of decision 0013.

3. **Every signer binds to the same bytes.** Each kind signs, or carries a verifiable claim over, the SHA-256 of the document's canonical bytes. The document keeps its nonce, expiry and bound fields, so a signature carries no authority of its own and a replayed signature is a replayed approval the nonce ledger refuses.

4. **Verification is offline, or a recorded proof that cannot be replayed.** Key-based kinds (`ed25519`, `webauthn`, `kms`, `tpm`, `ssh-sk`) verify offline against the enrolled public key; the key service's own answer is never trusted alone. `push` verifies the IdP's signed ID token against the IdP's signing keys pinned at enrollment, checks issuer, audience, expiry, subject and a claim bound to the request, and records the token and request ID in the audit chain. Each IdP path ships only after a test shows a token issued for one approval cannot be used for another, since how much of the request an IdP binds into its token differs and is unverified.

5. **The gate stays signer-agnostic.** The harness sets `signature_verified` and records `approval_basis` and the signer kinds used. The gate's only new input is which phishing-resistance class the verified signatures reached, so it can enforce item 7 without knowing how any of them was made.

6. **Refusals name the exact reason.** A key below the strength floor, an unlisted kind, an expired token or a service that did not answer each refuses with its own message, for example "RSA key has 1024 bits; at least 2048 are required". Strength floor for every key kind: RSA at least 2048 bits with exponent 65537, ECDSA on P-256, Ed25519 with small-order public keys refused.

7. **Phishing resistance is a property the scope can require.** Each kind carries a fixed class: `webauthn` is phishing resistant (device-bound or synced recorded separately); `push` is not, even with number matching; `ed25519` and `kms` are not MFA and never count as the human factor; `tpm` and `ssh-sk` are hardware-bound and not counted as phishing resistant by default (see [tpm.md](../trust/tpm.md) and [ssh-security-keys.md](../trust/ssh-security-keys.md) for why).
   - **Enterprise mode:** exploit and capture approvals and every never-auto effect require a phishing-resistant, device-bound method by default, which today means a device-bound passkey or a FIDO2 security key used as one. Push may approve lower-risk work or act as an added factor beside a phishing-resistant signature. An administrator may relax this, and the relaxation is recorded in the audit chain like the other enterprise settings in decision 0013's Built section.
   - **Team mode:** the same rule is offered as a setting, off by default.
   - **Solo mode:** unchanged.

8. **Push rules.** `push` is available only in team and enterprise mode and is off until an administrator turns it on. When on, it requires number matching (or a typed code) on the phone, and the push shows the approval summary through CIBA's `binding_message`, sized to the IdP's limit, with the first characters of the approval's hash for the person to compare. The administrator decides whether push alone may approve never-auto effects (it may not by default, per item 7) or whether a hardware-bound signature is also needed.

9. **Key service rules.** `kms` is available only in team and enterprise mode, off by default. Its best use is the organization's scope-signing key and the control plane's keys. For exploit and capture approvals it is always paired with a human factor (a passkey or a push), because a key service proves only that a permitted caller asked; it says nothing about whether a person approved.

10. **Nothing leaves the machine in solo mode.** Kinds that send data anywhere (`kms`, `push`) are team and enterprise only, off by default, and say at setup exactly what they send: for `kms`, the document hash and key ID to the key service; for `push`, the approver's identity hint and the approval summary to the IdP.

11. **Build order:** `kms` (Vault and OpenBao Transit first, then AWS KMS, Azure Key Vault Managed HSM and Google Cloud KMS, then PKCS #11), then `push` through CIBA, then `tpm`, then `ssh-sk`. Each kind ships with a software stand-in that makes real signatures for tests, the way the passkey work has a software authenticator, and a live test against the real service or device that stays opt-in.

## Alternatives considered

**PIV and CAC smart cards.** Phishing resistant by CISA and OMB, and common in government. Why not planned: owner decision on 2026-10-15. FIDO2 security keys used as device-bound passkeys already give phishing-resistant hardware approval, which OMB M-22-09 accepts beside PIV, and a card path would add a PKCS #11 or smart card stack, certificate chains and revocation for the same assurance. See [smart-cards.md](../trust/smart-cards.md).

**Secure Enclave keys on macOS.** Device-bound Touch ID without a security key. Why not planned: owner decision on 2026-10-15. macOS only, and Touch ID is already reachable through passkeys; a Mac user who needs device-bound approval can use a FIDO2 security key. See [secure-enclave.md](../trust/secure-enclave.md).

**Sigstore keyless signing.** Why not: Fulcio puts the signer's identity in a certificate recorded in Rekor, a public log, which would publish who approved a test and when. A private deployment is the only form that could fit, and nobody has asked for it. See [sigstore.md](../trust/sigstore.md).

**One-time codes.** Why not: NIST SP 800-63B-4 does not count them as phishing resistant, and a code proves nothing about the document being approved.

**Let the gate understand each signer.** Why not: every new kind would change the policy and its tests, and a bug in one signer's parsing would sit inside the component that decides everything. Keeping verification in the harness and the class in one field keeps the gate small.

**Treat push with number matching as phishing resistant.** Why not: NIST and CISA both say it is not, and calling it so would let a phished approver approve exploit work in enterprise mode.

## Consequences

- An organization can bring its own key service or IdP without changing the gate or Knight's own keys.
- Enterprise exploit approvals carry a phishing-resistant signature by default, matching what federal guidance asks of federal systems; Knight claims no conformance with any regime ([standards.md](../standards.md)).
- `kms` and `push` add network dependencies in team and enterprise mode. When the service is down, approvals that need it refuse with the reason.
- `push` shifts trust to the IdP. A compromised IdP can approve anything push is allowed to approve, which is why item 7 keeps it off exploit work by default.
- Each kind adds a verifier, a software stand-in for tests and an enrollment path, held to the same bar as decision 0013 (tests for every refusal, mutation testing, attacks tried on purpose).
- `approval_signers` changes shape, so scopes written before this record need a migration note; a scope with the old list keeps working.

## Owner decisions, 2026-10-15

1. Push approval is an option in team and enterprise mode, off by default, with number matching required and the approval summary shown in the push.
2. Vault Transit, cloud KMS and HSMs are options for team and enterprise mode, for the organization's key and the control plane, always paired with a human factor for exploit approvals.
3. Build Vault Transit and cloud KMS, identity provider push, TPM-backed keys and OpenSSH security keys, in that order. Do not plan PIV and CAC smart cards or Secure Enclave keys; keep a page for each marked considered, not planned.
4. Classify every approval method as phishing resistant or not against CISA's guidance, OMB M-22-09 and NIST SP 800-63B-4. In enterprise mode, exploit and capture approvals and every never-auto effect require a phishing-resistant method by default (a device-bound passkey or security key); push approves only lower-risk work or acts as an added factor unless the administrator relaxes it, and the relaxation is recorded in the audit chain. Team mode offers the same rule as a setting. Solo mode is unchanged.

## Open questions for the owner

1. Which work counts as "lower-risk" for push in enterprise mode: recon and scan only, or also analysis and verify? The proposal is every class below exploit and capture.
2. Whether `ssh-sk` signatures with `verify-required` should count as phishing resistant in enterprise mode. The sources do not name them; the proposal is no until a user brings evidence.
3. Whether team mode's phishing-resistant setting should default on once a team enrolls any passkey.
4. Whether to accept OpenBao and Vault side by side or pick one as the tested reference.
5. Whether a push path that cannot bind the full approval hash into the IdP's signed token (if a supported IdP turns out to lack it) is acceptable as an added factor only.

## Notes

Sources checked on 2026-10-15:

- CISA, "Implementing Phishing-Resistant MFA" and "Implementing Number Matching in MFA Applications", October 2022.
- OMB M-22-09, "Moving the U.S. Government Toward Zero Trust Cybersecurity Principles", January 2022.
- NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management, August 2025 (phishing resistance, AAL3, syncable authenticators).
- OpenID Connect Client-Initiated Backchannel Authentication Flow, Core 1.0.
- Keycloak Server Administration Guide (CIBA); Okta "Transactional verification using CIBA" (custom authenticator, poll only, `binding_message`); Auth0 CIBA with Guardian push; Duo Auth API (`pushinfo`, no CIBA found); Microsoft Entra number matching (no CIBA found).
- HashiCorp Vault Transit API; AWS KMS key spec reference; Azure Key Vault key types and Managed HSM; Google Cloud KMS algorithms (Ed25519 software only); OASIS PKCS #11 version 3.1.
- TCG PC Client Platform TPM Profile for TPM 2.0; Microsoft CNG key storage providers; tpm2-pkcs11.
- OpenSSH 8.1, 8.2 and 8.4 release notes; OpenSSH PROTOCOL.u2f and PROTOCOL.sshsig.
- FIPS 201-3 and NIST SP 800-73 (PIV); Secretive README and FAQ; Sigstore "Privacy in Sigstore".

Each page in [docs/trust](../trust/README.md) carries the links for its own facts.
