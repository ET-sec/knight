# 0013: Approvals signed with a passkey, device-bound by default

Status: proposed, 2026-10-14. Design only: no passkey enrollment, signing or verification is built. The owner decisions at the end must be settled before it is accepted.

Acronyms: Web Authentication (WebAuthn), Fast Identity Online 2 (FIDO2), Client to Authenticator Protocol (CTAP), CBOR Object Signing and Encryption (COSE), relying party (RP), user presence (UP), user verification (UV), backup eligible (BE), backup state (BS), Authenticator Attestation Globally Unique Identifier (AAGUID), Universal Serial Bus (USB), JavaScript Object Notation (JSON), Secure Hash Algorithm 256 (SHA-256), Elliptic Curve Digital Signature Algorithm with P-256 and SHA-256 (ES256), RSA signature with SHA-256 (RS256), Edwards-curve Digital Signature Algorithm (EdDSA), personal identification number (PIN), Trusted Platform Module (TPM), continuous integration (CI), architecture decision record (ADR).

## Context

Today the operator signs scopes, per-call approvals and plan batches with an ed25519 private key in a file under `$KNIGHT_HOME` (`src/knight/scope.py`, `src/knight/approval.py`, `src/knight/batch.py`). The file is readable by its owner only, and that is its whole defense. Anything that runs as the operator, or anyone who copies the file off a stolen laptop, can sign an exploit class approval that the gate accepts. The approval's nonce and short expiry limit replay of a real approval; they do nothing against a forged one.

[Architecture section 23](../architecture.md#23-one-repo-two-modes) and [decision 0006](0006-solo-and-team-modes.md) already promise a "local passkey" in solo mode and WebAuthn approvals in team mode, without saying how either works. The M2 row of the [roadmap](../roadmap.md) lists device-bound passkey signing for approvals as not built. This record says how it works.

What a passkey gives that a key file does not: the private key lives in an authenticator (a security key, a TPM, or a phone or laptop's secure hardware) and never leaves it, and each signature needs a touch and, with UV, a fingerprint, face or PIN on that device.

Facts this record relies on, checked on 2026-10-14 (sources in the notes):

- A WebAuthn assertion is a signature over `authenticatorData || SHA-256(clientDataJSON)`. The relying party picks the challenge, and the challenge is carried inside clientDataJSON, so a challenge equal to the SHA-256 of a document binds the signature to that document.
- The flags byte in authenticatorData carries UP, UV, BE and BS. BE set means the credential can sync to other devices.
- Apple iCloud Keychain and Google Password Manager passkeys are synced, and Apple returns no attestation for consumer passkeys. Windows Hello passkeys are kept on the device. Hardware security keys are device-bound, and a YubiKey's attestation chains to Yubico's root.
- Authenticators sign with ES256 almost everywhere, RS256 on some Windows Hello keys, and EdDSA on YubiKey firmware 5.2 and later.
- `python-fido2` (Yubico) reaches USB security keys on macOS, Windows and Linux, and reaches Windows Hello and security keys through `webauthn.dll` on Windows. It has no client for the macOS platform authenticator: Touch ID passkeys need a code-signed app with Apple entitlements, or a browser.
- A page served on `http://localhost` is a secure context, so a browser runs WebAuthn there with the relying party ID `localhost`.

## Decision

1. **A second signer kind, never a replacement.** Every signed document (approval, plan batch) carries a `signature` object with a `kind`. `ed25519` is today's signature over the canonical JSON. `webauthn` is a passkey assertion. The ed25519 key stays for the lab, for CI and for machines with no authenticator. Scope signing stays ed25519 in this record.

2. **The scope decides who may approve, and with what.** The signed scope gains `approvers`: a list of enrolled credentials, each with a name, credential ID, COSE public key, algorithm, relying party ID and AAGUID, plus `approval_signers: [webauthn]` or `[webauthn, ed25519]`. Because the scope is signed, adding a credential takes a new scope signature. The harness refuses an approval or batch signed by a credential the scope does not list, or by a kind the scope does not allow. A scope with no `approvers` keeps today's behavior, and `knight doctor` warns about it.

   The approver list cannot rest on the ed25519 signature alone, or a copied key file could sign a scope that lists the attacker's own credential. So the first enrollment pins the approvers in `$KNIGHT_HOME/approvers.pin` for the engagement, and from then on a scope whose `approvers` differ from the pin must also carry a passkey assertion, over the scope's canonical bytes, from an approver already pinned. Removing the last approver takes the same assertion. Losing every authenticator is covered in item 9.

3. **What is signed.** The challenge is `SHA-256(canonical_bytes(document))`, the same canonical bytes the ed25519 signature covers today. The approval keeps its nonce, expiry and bound fields, so the assertion carries no authority of its own: a replayed assertion is a replayed approval, and the nonce ledger already refuses that.

4. **What verify checks**, offline, from the stored assertion (authenticatorData, the exact clientDataJSON bytes, the signature) and the credential in the signed scope:
   - the signature, with ES256, RS256 or EdDSA (COSE -8 and -19 treated as one); any other algorithm is refused
   - clientDataJSON `type` is `webauthn.get` and `challenge` equals the document hash
   - `origin` is `http://localhost` on some port, and `crossOrigin` is absent or false
   - the relying party ID hash in authenticatorData equals SHA-256 of the credential's relying party ID
   - UP and UV are both set
   - the signature counter is recorded; a counter that does not increase is logged as a warning, never a refusal, because synced passkeys report zero

   Only after all of these does verify set `signature_verified`, exactly as the ed25519 path does today.

5. **How Knight reaches each authenticator.** `knight approve` and `knight approve --plan` print the document summary in the terminal first, then:
   - USB security key, any platform: `python-fido2` (2.2.0 or later, which fixes a Windows DLL search path flaw) over CTAP2.
   - Windows Hello: `python-fido2`'s Windows client, through `webauthn.dll`.
   - Touch ID on macOS, and any authenticator a browser can reach: Knight serves one page on `localhost` with a one-time path, opens the default browser, and the page asks for the assertion and posts it back. The page is a relay only. The challenge is computed and the assertion verified in the command, so a process that takes the port can block an approval but cannot get a different document accepted.

6. **Device-bound by default.** Enrollment (`knight approver add`) refuses a credential with BE set unless the operator passes `--allow-synced`, and the scope records `synced: true` for that credential. Every approval record names the credential and whether it was synced. In practice this means a security key or Windows Hello is device-bound out of the box, while Touch ID through a browser usually creates an iCloud Keychain passkey, which is synced. A device-bound Touch ID key needs either a native helper app or a non-WebAuthn Secure Enclave key; both are listed below as later options.

7. **Attestation is recorded, and required only on request.** When an authenticator returns attestation (a YubiKey's packed attestation), enrollment checks the chain against the vendor root and stores the AAGUID. A scope may set `require_attestation: true`, which team mode is expected to use. Solo mode does not require it, because Apple passkeys return none.

8. **The audit chain keeps the evidence.** Each spent approval's audit entry gains the credential ID, the signer kind, the synced flag and the SHA-256 of the full signature object, so the threat model row "signature and nonce in the audit chain" can move from built for the nonce to built.

9. **No override.** Losing every enrolled authenticator means starting a new engagement ID with a new pin and a newly signed scope ([decision 0008](0008-no-master-override.md)). There is no recovery code that approves anything, and the old engagement stays locked.

## Alternatives considered

**Keep the key file only.** Why not: the threat it leaves open, a copied key that signs any approval, is the one this record exists to close.

**OpenSSH security key signatures (`ed25519-sk`, `ssh-keygen -Y sign`).** Why not as the main path: hardware keys only, so no Touch ID and no Windows Hello, and a second signature format to verify. It remains a possible signer kind later, since the verification is simple.

**A Secure Enclave key on macOS (for example through Secretive).** Why not now: device-bound and gated by Touch ID, but macOS only, P-256 SSH keys rather than WebAuthn, and no attestation. A good candidate for a third signer kind if device-bound Touch ID matters more than one format.

**A signed native helper app for Touch ID.** Why not now: it needs Apple developer signing, notarization and entitlements, and a maintained native component, for one platform. The localhost browser page covers Touch ID today, synced.

**Require attestation everywhere.** Why not: Apple passkeys return none, so every Mac user would need a security key, and Yubico itself calls attestation requirements an invasive policy. It stays a scope option.

## Consequences

- A copied key file no longer forges exploit class approvals for an engagement that pins passkey approvers, and it cannot add its own approver to that engagement's scope.
- Limit: malware running as the operator on the operator's machine can change Knight's own code or delete the pin file, and nothing in this record stops that. Passkeys make each approval need a person at the authenticator; the integrity of the installed Knight package is a separate problem. Passkeys protect most where approvals travel between machines, as in team mode, where the control plane verifies them.
- The verifier gains COSE key parsing and three signature algorithms. `cryptography` already provides the primitives; `python-fido2` becomes a dependency of the approve commands only, never of the gate or the harness's verify path.
- The localhost page brings a browser into the approval path. Browser extensions can tamper with WebAuthn calls (a published 2025 attack), which is one more reason the command verifies the result and shows the document in the terminal.
- What a passkey proves has limits worth stating in the docs: UV says the authenticator checked a fingerprint, face or PIN. It does not say who the person is, and it does not prove they read the document. The approval summary in the terminal and on the page is the only defense against signing the wrong thing.
- Tests need a software authenticator that produces real assertions (ES256, RS256 and EdDSA, with and without BE and UV) so verify is tested without hardware. A live test with a real security key stays manual.

## Owner decisions needed before acceptance

1. Device-bound by default with `--allow-synced` as the escape hatch, or synced allowed by default with a warning. Device-bound by default means Touch ID on a Mac works only with `--allow-synced` until a helper app or Secure Enclave signer exists.
2. Whether new scopes from `knight scope init` require `webauthn` approvers for exploit and capture work, or keep allowing the key file until the passkey path has been used on a real engagement.
3. Whether the whole scope signature moves to a passkey in the same build, beyond the approver list change this record already requires, or in a following record.

## Notes

- Sources checked on 2026-10-14: W3C WebAuthn Level 3 (Recommendation, 25 August 2026), sections 6.1 and 7.2; FIDO Alliance passkey types; Apple WWDC23 "Deploy passkeys at work" (attestation only on managed devices); Yubico WebAuthn developer guide (algorithms by firmware) and attestation guidance; RFC 9864 (COSE Ed25519 as -19); python-fido2 2.2.1 release notes and source (no macOS platform client); Yubico security advisory YSA-2026-01 (CVE-2026-40947, fixed in python-fido2 2.2.0); W3C WebAuthn issue 1204 (localhost as a secure context); SquareX "Passkeys Pwned" (browser extensions, 2025); SpecterOps "Pass-the-Passkey" (August 2026, assertion replay from logs).
