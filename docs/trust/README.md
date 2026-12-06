# Trust: who approves, who is signed in, and whether the owner agreed

Status: partly built. The key file and passkeys sign today, and the owner's proof checks a target's owner today. Every other method on these pages is a design in [decision 0015](../decisions/0015-pluggable-signers.md), accepted and not yet built, or a method considered and not planned. Each page says which.

Acronyms: multi-factor authentication (MFA), Web Authentication (WebAuthn), Personal Identity Verification (PIV), Common Access Card (CAC), Trusted Platform Module (TPM), key management service (KMS), hardware security module (HSM), identity provider (IdP), OpenID Connect (OIDC), Client Initiated Backchannel Authentication (CIBA), Security Assertion Markup Language (SAML), mutual Transport Layer Security (mTLS), Domain Name System (DNS), text record (TXT), Registration Data Access Protocol (RDAP), Secure Hash Algorithm 1 (SHA-1), architecture decision record (ADR), Amazon Web Services (AWS), Public-Key Cryptography Standards (PKCS), Secure Shell (SSH), personal identification number (PIN), Fast Identity Online 2 (FIDO2).

Before Knight runs anything against a target, it needs an answer to three questions. Different organizations answer them with different tools, so these pages describe every option Knight supports or plans to support, what each one proves, and what it does not.

| # | Question | What answers it | Pages |
|---|----------|-----------------|-------|
| 1 | **Who may approve this work, and did they sign this exact document?** | An approval signer: a key file, a passkey, a key service or a hardware-bound key | [Approval signers](#1-approval-signers) |
| 2 | **Who is the person or machine asking?** | Sign-in for team and enterprise mode: single sign-on and short-lived machine certificates | [operator-sign-in.md](operator-sign-in.md) |
| 3 | **Did the target's owner agree to this test?** | The owner's proof: a DNS record, a file on the owner's web server, a proof for each address a call reaches, an optional co-signature, a contact check | [The owner's proof](#3-the-owners-proof) |

The first two are about the tester's side. The third is about the client's side. Today Knight checks questions 1 and 3; question 2 applies in team and enterprise mode, which are designed and not built yet. See [scope.md](../scope.md) for which authorization mode needs which owner's proof.

## How the pieces fit

The policy gate never checks a signature, a token or a DNS record itself. The harness checks them, and only after a check passes does it set a flag such as `signature_verified` or write a proof such as `authorization.domain_proofs`. Any value for those fields written in a file is thrown away first. The gate reads the flags and the bound fields and nothing else. So adding a new way to sign changes the harness and leaves the gate's rules alone, which is the point of [decision 0015](../decisions/0015-pluggable-signers.md).

Every signer covers the same document. The key file signs the document's canonical bytes themselves; passkeys and every other kind sign, or carry a claim over, the SHA-256 (Secure Hash Algorithm 256) hash of those bytes. The approval itself carries its nonce, expiry and the exact call it is for, so a signature is only ever as strong as the document it covers, and a replayed signature is a replayed approval that the nonce ledger refuses.

## 1. Approval signers

| Method | Plain words | Status | Modes | Phishing resistant | Leaves the machine |
|--------|-------------|--------|-------|--------------------|--------------------|
| [Key file](key-file.md) | The signer pair, an Ed25519 key and a module lattice digital signature algorithm (ML-DSA) key, in a file under `$KNIGHT_HOME` | Built | All | No; not MFA | Nothing |
| [Passkeys](passkeys.md) | Touch ID, Windows Hello or a security key signs | Built | All; required and device-bound in enterprise | Yes | Nothing |
| [Key services and HSMs](kms-and-hsm.md) | HashiCorp Vault or OpenBao Transit, AWS KMS, Azure Managed HSM, Google Cloud KMS or a PKCS #11 HSM holds the key | Planned, first in line | Team, enterprise | No; not MFA | The hash being signed, sent to the key service |
| [Push approval](push-approval.md) | The approver taps approve on their phone through the company's IdP | On hold | None while on hold | No, even with number matching | Would send the approval summary and the approver's identity to the IdP |
| [TPM keys](tpm.md) | The laptop's built-in security chip holds the key | Planned, second | All | No by default | Nothing |
| [SSH security keys](ssh-security-keys.md) | An `ed25519-sk` or `ecdsa-sk` key on a hardware token | Not planned (considered) | None | No by default | Not applicable |
| [Smart cards](smart-cards.md) | A PIV or CAC card in a reader, with a PIN | Not planned (considered) | None | Yes | Not applicable |
| [Secure Enclave keys](secure-enclave.md) | A Mac's Secure Enclave holds a key that never syncs | Not planned (considered) | None | No by default | Not applicable |
| [Sigstore keyless](sigstore.md) | A short-lived certificate tied to a sign-in, logged publicly | Rejected | None | Depends on the sign-in | The signer's identity, to a public log |
| One-time codes | A six digit code from an app or a text message | Not supported | None | No | Not applicable |

Solo mode keeps one promise on every method: nothing about the user leaves the machine. A method that sends anything anywhere is available only in team or enterprise mode, is off until an administrator turns it on, and says what it sends when it is turned on.

### Phishing resistance

The column above follows three public sources, each checked on 2026-10-15:

- **The Cybersecurity and Infrastructure Security Agency (CISA)** calls phishing-resistant MFA the gold standard and names two kinds: Fast Identity Online (FIDO) with WebAuthn, and smart cards tied to a public key infrastructure (PKI). It treats one-time codes and push with number matching as the best options for an organization that cannot yet use phishing-resistant MFA, and calls number matching an interim step.
- **The Office of Management and Budget (OMB) memorandum M-22-09** requires phishing-resistant MFA for federal staff, contractors and partners, and names PIV and WebAuthn as the approaches.
- **The National Institute of Standards and Technology (NIST) SP 800-63B-4** (final, August 2025) defines phishing resistance as an authentication protocol that keeps its output from reaching an impostor without relying on the person's vigilance, through channel binding or verifier name binding. It says authenticators that involve manual entry of an output, naming out-of-band and one-time code authenticators, shall not be considered phishing resistant. A push to a phone is an out-of-band authenticator. Its highest level, authenticator assurance level 3 (AAL3), needs a phishing-resistant authenticator with a non-exportable key, so synced passkeys reach AAL2 at most.

Two more rules follow from what each method proves:

- **A key file and a key service are not MFA.** They prove that someone holds a file or an account allowed to use a key. They never prove a person approved, so they never count as the human factor.
- **"No by default"** marks hardware-bound keys that none of the three sources names, where any program on the machine could ask the key to sign under a label it chooses. Knight does not count them as phishing resistant unless [decision 0015](../decisions/0015-pluggable-signers.md) is later changed with evidence.

[Decision 0015](../decisions/0015-pluggable-signers.md) turns this column into a rule: in enterprise mode, exploit and capture approvals and every never-auto effect need a phishing-resistant method (a device-bound passkey or a security key) unless an administrator relaxes it, and the relaxation is recorded in the audit chain.

### Choosing a signer

| If you are | A good fit |
|------------|-----------|
| One tester on a laptop | The key file plus a passkey ([passkeys.md](../passkeys.md)) |
| A government or defense contractor | Device-bound passkeys on FIDO2 security keys, which the same federal rules name as phishing resistant ([smart-cards.md](smart-cards.md) says why Knight plans no card reader path) |
| A team that runs Knight on shared machines | Passkeys for people, Vault, OpenBao or a cloud key service for the organization's scope-signing key |
| An enterprise with Okta, Duo or Microsoft Entra | Device-bound passkeys or security keys for approvals; push approval is on hold ([push-approval.md](push-approval.md) says why) |
| A Mac-only team that wants device-bound approvals | A FIDO2 security key; Touch ID passkeys are synced through iCloud Keychain |

## 2. Who the operator is

Solo mode has one operator on one machine and no sign-in. Team and enterprise mode add sign-in through the organization's identity provider and short-lived certificates for every machine. See [operator-sign-in.md](operator-sign-in.md).

## 3. The owner's proof

| Method | Plain words | Status | Required |
|--------|-------------|--------|----------|
| [DNS record](owner-dns-record.md) | The owner adds one TXT record that names this exact scope | Built | Yes in `letter` mode, and in `internal` mode outside the free ranges, for each domain target, unless the next row is used; opens every class in a zone validated from the root, recon and scan only in an unsigned zone or one held through SHA-1 |
| [File on the owner's web server](owner-well-known-file.md) | The owner uploads a small text file to one host | Built | Instead of the DNS record, for one named host; opens recon and scan only |
| [Public address proof](owner-address-proof.md) | A record in the address's reverse DNS zone, or the file served from the address | Built | Yes in `letter` mode, and in `internal` mode outside the free ranges, for each public address a call reaches, bare or behind a hostname |
| [Co-signature](owner-co-signature.md) | The owner signs the scope with their own SSH key | Built | Never; recommended for technical clients |
| [Attested addresses](owner-attested-addresses.md) | The operator's statement that the letter names a private range's owner; on a public range, a registry match kept as supporting evidence only | Built | Yes in `letter` mode for each private, loopback, link local or carrier shared address a call reaches |
| [Contact check](owner-contact-check.md) | Knight reads the owner's `security.txt` and prints a message to send | Built | Never; recorded when found |

How each one is checked, re-checked and revoked is in [scope.md](../scope.md) and [decision 0014](../decisions/0014-proof-of-authorization.md). Authority to approve a test stays a human check: a named officer signs the letter, and someone calls the client back on a number it publishes and records the call with `knight authorize callback`, which letter mode requires ([scope.md](../scope.md#the-owners-proof)).

## Related documents

- [passkeys.md](../passkeys.md): setting up and using passkeys today.
- [decision 0013](../decisions/0013-passkey-approvals.md), [decision 0014](../decisions/0014-proof-of-authorization.md) and [decision 0015](../decisions/0015-pluggable-signers.md).
- [team-mode.md](../team-mode.md): the team mode design, including sign-in and machine identity.
- [concepts/identity-and-access.md](../concepts/identity-and-access.md): authentication and authorization from the ground up.

## Sources

Checked 2026-10-15.

- CISA, "Implementing Phishing-Resistant MFA" fact sheet, October 2022: https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf
- CISA, "Implementing Number Matching in MFA Applications" fact sheet, October 2022: https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf
- OMB M-22-09, "Moving the U.S. Government Toward Zero Trust Cybersecurity Principles", January 2022: https://www.whitehouse.gov/wp-content/uploads/2022/01/M-22-09.pdf
- NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management, August 2025, sections on phishing resistance, AAL3 and syncable authenticators: https://pages.nist.gov/800-63-4/sp800-63b.html
