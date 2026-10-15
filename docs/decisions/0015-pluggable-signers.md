# 0015: What signs becomes a plug-in, with a phishing-resistant rule for exploit approvals in enterprise mode

Status: accepted, 2026-10-15. Design only: nothing in this record is built. The key file and passkey signers it generalizes are built ([decision 0013](0013-passkey-approvals.md)).

Acronyms: architecture decision record (ADR), Secure Hash Algorithm 256 (SHA-256), Web Authentication (WebAuthn), Fast Identity Online (FIDO), Fast Identity Online 2 (FIDO2), multi-factor authentication (MFA), key management service (KMS), hardware security module (HSM), Amazon Web Services (AWS), identity provider (IdP), OpenID Connect (OIDC), Client Initiated Backchannel Authentication (CIBA), Trusted Platform Module (TPM), Secure Shell (SSH), Personal Identity Verification (PIV), Common Access Card (CAC), Public-Key Cryptography Standards (PKCS), Cybersecurity and Infrastructure Security Agency (CISA), Office of Management and Budget (OMB), National Institute of Standards and Technology (NIST), authenticator assurance level (AAL), JSON Web Key Set (JWKS), JavaScript Object Notation (JSON), RSA (Rivest, Shamir and Adleman, the algorithm's authors), Elliptic Curve Digital Signature Algorithm (ECDSA), application programming interface (API), identifier (ID), software development kit (SDK), Mozilla Public License (MPL), Organization for the Advancement of Structured Information Standards (OASIS), Trusted Computing Group (TCG), Cryptography API: Next Generation (CNG), Federal Information Processing Standards (FIPS).

## Context

Knight signs three kinds of document: the scope, per-call approvals and plan batches. Today two signer kinds exist, the Ed25519 key file and passkeys ([decision 0013](0013-passkey-approvals.md)), and the scope's `approval_signers` names which kinds an approval may carry. Organizations already run their own signing and approval tools, and many will want Knight to use them: a cloud KMS or an HSM for the organization's key, a key service such as Vault or OpenBao, a push to a phone through their IdP, or a key bound to the laptop's TPM.

Two facts shape the design:

- **The gate never checks signatures.** The harness verifies a document and only then sets `signature_verified`; the gate reads that flag and the bound fields. A new signer kind therefore changes the harness and leaves `policy/gate.rego` alone.
- **Methods differ in what they prove.** A key file or a key service proves someone holds a key or an account. A passkey proves a person touched a specific authenticator. A push proves the IdP believes the person approved. Federal guidance ranks these: CISA's phishing-resistant MFA guidance names FIDO with WebAuthn and smart cards tied to a public key infrastructure, and ranks push with number matching as an interim step; OMB M-22-09 requires phishing-resistant MFA for federal staff and names PIV and WebAuthn; NIST SP 800-63B-4 says authenticators that involve manual entry of an output, such as out-of-band and one-time code authenticators, shall not be considered phishing resistant, and its highest level (AAL3) needs a phishing-resistant authenticator with a non-exportable key, which rules out synced passkeys there.

The user-facing explanation of every option is in [docs/trust](../trust/README.md).

## Decision

0. **A signer changes what signs. How often Knight asks stays with the autonomy level.** The rule from [decision 0013](0013-passkey-approvals.md) item 0 holds for every kind: how often a person is asked stays with the autonomy level, plan batches and never-auto lifts.

1. **Signer kinds are plug-ins.** A signer kind is a module that does two things: produce a signature over given bytes, and verify a stored signature against an enrolled public identity. The kinds this record plans are `ed25519` (built), `webauthn` (built), `transit` (HashiCorp Vault and OpenBao, which share the Transit API), `kms` (AWS KMS, Azure Key Vault Managed HSM, Google Cloud KMS, PKCS #11 HSMs) and `tpm`. A `push` kind (an IdP over OIDC CIBA) is on hold; see item 8.

2. **The signed scope names which kinds may sign which document.** `approval_signers` grows into a table with one entry per document type (`scope`, `approval`, `batch`), each listing the kinds allowed and how many signatures of which kinds are required. A scope that names no table keeps today's behavior. Enrolled identities (public keys, key IDs, IdP issuer and pinned signing keys) live in the signed scope and the approvers pin, as passkeys do today, and changing them follows the pin rules of decision 0013.

3. **Every signer binds to the same bytes.** The `ed25519` key file signs the document's canonical bytes themselves, as `scope.py`, `approval.py` and `batch.py` do today. Every other kind signs, or carries a verifiable claim over, the SHA-256 of those canonical bytes. The document keeps its nonce, expiry and bound fields, so a signature carries no authority of its own and a replayed signature is a replayed approval the nonce ledger refuses.

4. **Verification is offline, or a recorded proof that cannot be replayed.** Key-based kinds (`ed25519`, `webauthn`, `transit`, `kms`, `tpm`) verify offline against the enrolled public key; the key service's own answer is never trusted alone. If push is ever taken off hold, it would verify the IdP's signed ID token against the IdP's signing keys pinned at enrollment, check issuer, audience, expiry, subject and a claim bound to the request, and record the token and request ID in the audit chain. Each IdP path ships only after a test shows a token issued for one approval cannot be used for another, since how much of the request an IdP binds into its token differs and is unverified.

5. **The gate stays signer-agnostic.** The harness sets `signature_verified` and records `approval_basis` and the signer kinds used. The gate's only new input is which phishing-resistance class the verified signatures reached, so it can enforce item 7 without knowing how any of them was made.

6. **Refusals name the exact reason.** A key below the strength floor, an unlisted kind, an expired token or a service that did not answer each refuses with its own message, for example "RSA key has 1024 bits; at least 2048 are required". Strength floor for every key kind: RSA at least 2048 bits with exponent 65537, ECDSA on P-256, Ed25519 with small-order public keys refused.

7. **Phishing resistance is a property the scope can require.** Each kind carries a fixed class: `webauthn` is phishing resistant (device-bound or synced recorded separately); `push` (on hold) is not, even with number matching; `ed25519`, `transit` and `kms` are not MFA and never count as the human factor; `tpm` is hardware-bound and not counted as phishing resistant (see [tpm.md](../trust/tpm.md) for why).
   - **Enterprise mode:** exploit and capture approvals and every never-auto effect require a phishing-resistant, device-bound method by default, which today means a device-bound passkey or a FIDO2 security key used as one. TPM signatures do not satisfy this default. An administrator may relax it, and the relaxation is recorded in the audit chain like the other enterprise settings in decision 0013's Built section.
   - **Team mode:** the same rule is offered as an explicit setting, off by default. Enrolling a passkey does not turn it on.
   - **Solo mode:** unchanged.

8. **Push approval is on hold.** It is not planned for build. The vendor check on 2026-10-15 found no CIBA support in Microsoft Entra ID or Duo, CIBA in Okta only through a custom app built on the Okta Devices SDK, and no provider that confirmed binding its signed token to one exact approval. [push-approval.md](../trust/push-approval.md) keeps the findings. If it is ever taken off hold, the earlier design stands as the starting point: team and enterprise only, off by default, number matching required, the approval summary shown on the phone, never the only approval for exploit, capture or never-auto work in enterprise mode, and a test proving a token for one approval cannot be used for another before any provider ships.

9. **Key service rules.** `transit` and `kms` are available only in team and enterprise mode, off by default. One `transit` signer covers both HashiCorp Vault and OpenBao, and continuous integration tests it against both images. Its best use is the organization's scope-signing key and the control plane's keys. For exploit and capture approvals it is always paired with a human factor (a passkey), because a key service proves only that a permitted caller asked; it says nothing about whether a person approved.

10. **Nothing leaves the machine in solo mode.** Kinds that send data anywhere (`transit`, `kms`) are team and enterprise only, off by default, and say at setup exactly what they send: the document hash and key ID to the key service.

11. **Build order:** `transit` (Vault and OpenBao) and `kms` (AWS KMS, Azure Key Vault Managed HSM and Google Cloud KMS, then PKCS #11), then `tpm`. Each kind ships with a software stand-in that makes real signatures for tests, the way the passkey work has a software authenticator, and a live test against the real service or device that stays opt-in.

## Alternatives considered

**PIV and CAC smart cards.** Phishing resistant by CISA and OMB, and common in government. Why not planned: owner decision on 2026-10-15. FIDO2 security keys used as device-bound passkeys already give phishing-resistant hardware approval, which OMB M-22-09 accepts beside PIV, and a card path would add a PKCS #11 or smart card stack, certificate chains and revocation for the same assurance. See [smart-cards.md](../trust/smart-cards.md).

**Secure Enclave keys on macOS.** Device-bound Touch ID without a security key. Why not planned: owner decision on 2026-10-15. macOS only, and Touch ID is already reachable through passkeys; a Mac user who needs device-bound approval can use a FIDO2 security key. See [secure-enclave.md](../trust/secure-enclave.md).

**Sigstore keyless signing.** Why not: Fulcio puts the signer's identity in a certificate recorded in Rekor, a public log, which would publish who approved a test and when. A private deployment is the only form that could fit, and nobody has asked for it. See [sigstore.md](../trust/sigstore.md).

**OpenSSH security keys (`ed25519-sk` and `ecdsa-sk` signatures from `ssh-keygen -Y sign`).** Why not planned: owner decision on 2026-10-15. Passkeys and WebAuthn security keys, YubiKeys included, already cover hardware-backed approval, and a file signature from `ssh-keygen` binds only to labels any program can choose, so it would not meet the enterprise phishing-resistant default anyway. See [ssh-security-keys.md](../trust/ssh-security-keys.md).

**One-time codes.** Why not: NIST SP 800-63B-4 does not count them as phishing resistant, and a code proves nothing about the document being approved.

**Let the gate understand each signer.** Why not: every new kind would change the policy and its tests, and a bug in one signer's parsing would sit inside the component that decides everything. Keeping verification in the harness and the class in one field keeps the gate small.

**Treat push with number matching as phishing resistant.** Why not: NIST and CISA both say it is not, and calling it so would let a phished approver approve exploit work in enterprise mode.

## Consequences

- An organization can bring its own key service or IdP without changing the gate or Knight's own keys.
- Enterprise exploit approvals carry a phishing-resistant signature by default, matching what federal guidance asks of federal systems; Knight claims no conformance with any regime ([standards.md](../standards.md)).
- `transit` and `kms` add network dependencies in team and enterprise mode. When the service is down, approvals that need it refuse with the reason.
- With push on hold, an approver in team or enterprise mode approves at a machine with a passkey; there is no approve-from-phone path yet.
- Each kind adds a verifier, a software stand-in for tests and an enrollment path, held to the same bar as decision 0013 (tests for every refusal, mutation testing, attacks tried on purpose).
- `approval_signers` changes shape, so scopes written before this record need a migration note; a scope with the old list keeps working.

## Owner decisions, 2026-10-15

1. Push approval was first accepted as a team and enterprise option, then put on hold the same day after the vendor check (item 8). It is not in the build order.
2. Vault Transit, OpenBao Transit, cloud KMS and HSMs are options for team and enterprise mode, for the organization's key and the control plane, always paired with a passkey for exploit approvals. The owner asked to keep Vault unless notable organizations use OpenBao. They do: NVIDIA (NVIDIA Cloud Functions), SAP's ApeiroRA sovereign cloud reference, Broadcom (the Secret Store service in VMware Cloud Foundation 9.0 vSphere Supervisor), GitLab (the engine behind its native secrets manager) and Fermilab; OpenBao is stewarded by the Open Source Security Foundation under the Linux Foundation and licensed MPL 2.0. Since both share the Transit API, one `transit` signer covers both, and continuous integration tests against both images.
3. Build order: Vault and OpenBao Transit and cloud KMS, then TPM-backed keys. PIV and CAC smart cards and Secure Enclave keys are not planned; each keeps a page marked considered, not planned.
4. Every approval method is classed as phishing resistant or not against CISA's guidance, OMB M-22-09 and NIST SP 800-63B-4. In enterprise mode, exploit and capture approvals and every never-auto effect require a phishing-resistant, device-bound method by default (a device-bound passkey or security key); an administrator may relax this, and the relaxation is recorded in the audit chain. Team mode offers the same rule as a setting. Solo mode is unchanged.
5. Team mode does not turn the phishing-resistant rule on when a passkey is enrolled. It stays an explicit team setting.
6. SSH security keys were first kept as planned and not phishing resistant by default, then dropped the same day: they are no longer planned, because passkeys and WebAuthn security keys, YubiKeys included, already cover hardware-backed approval. [ssh-security-keys.md](../trust/ssh-security-keys.md) is kept, marked considered, not planned.

## Open questions

1. Which work push could approve alone: moot while push is on hold.
2. SSH security keys: moot, no longer planned (owner decision 6).
3. Team mode default: decided (owner decision 5).
4. Vault or OpenBao: decided, both through one signer (owner decision 2).
5. A push path that cannot bind the full approval hash: moot while push is on hold.

## Notes

Sources checked on 2026-10-15:

- CISA, "Implementing Phishing-Resistant MFA" and "Implementing Number Matching in MFA Applications", October 2022.
- OMB M-22-09, "Moving the U.S. Government Toward Zero Trust Cybersecurity Principles", January 2022.
- NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management, August 2025 (phishing resistance, AAL3, syncable authenticators).
- OpenID Connect Client-Initiated Backchannel Authentication Flow, Core 1.0.
- OpenBao adopters: TechTarget on NVIDIA's adoption; Broadcom TechDocs, Secret Store service with vSphere Supervisor (VCF 9.0); GitLab Secrets Manager page; openbao.org ecosystem page; iTWire on NVIDIA, SAP and GitLab.
- Keycloak Server Administration Guide (CIBA); Okta "Transactional verification using CIBA" (custom authenticator, poll only, `binding_message`); Auth0 CIBA with Guardian push; Duo Auth API (`pushinfo`, no CIBA found); Microsoft Entra number matching (no CIBA found).
- HashiCorp Vault Transit API; AWS KMS key spec reference; Azure Key Vault key types and Managed HSM; Google Cloud KMS algorithms (Ed25519 software only); OASIS PKCS #11 version 3.1.
- TCG PC Client Platform TPM Profile for TPM 2.0; Microsoft CNG key storage providers; tpm2-pkcs11.
- OpenSSH 8.1, 8.2 and 8.4 release notes; OpenSSH PROTOCOL.u2f and PROTOCOL.sshsig.
- FIPS 201-3 and NIST SP 800-73 (PIV); Secretive README and FAQ; Sigstore "Privacy in Sigstore".

Each page in [docs/trust](../trust/README.md) carries the links for its own facts.
