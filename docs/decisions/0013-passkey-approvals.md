# 0013: Passkeys for scopes and approvals: optional and recommended in solo and team mode, device-bound and required in enterprise mode

Status: accepted and built, 2026-10-14. How to use it is in [passkeys.md](../passkeys.md). Built with the differences and additions listed under "Built" at the end. Knight stays private until every milestone is built and tested, so these defaults ship together in the first public release.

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

0. **A passkey changes what signs, never how often Knight asks.** How often a person is asked stays where it is today: the scope's autonomy level (`ask`, `standing`, `autonomous`), signed plan batches that cover every planned call with one signature, and never-auto effects the scope may lift by name. The user tunes all of these. One touch can approve a whole plan, and under `standing` or `autonomous` planned calls need no touch at all. Knight must never turn into a prompt for every step: the owner nearly stopped using it when it asked that often.

1. **Two signatures once a passkey is enrolled.** Every signed document (scope, approval, plan batch) carries the ed25519 signature it carries today and, once a passkey is enrolled, a passkey assertion over the same canonical bytes. Verify checks both, so a forger needs the key file and the person at the authenticator.

   **Setup.** `knight init` always generates a fresh ed25519 key pair from the operating system's random source, written readable by its owner only; no two installs share a key. Then:
   - **Solo mode: the passkey is optional and recommended.** Setup explains in two lines what a passkey adds and asks whether to set one up (a synced passkey such as Touch ID through iCloud Keychain). The default answer is yes, and no is a full answer: Knight works with the key file alone, nothing is degraded, and setup does not ask again. `knight doctor` mentions once that a passkey is available; `knight approver add` turns it on at any time.
   - **Team mode: the same offer as solo.** Each member is asked, with yes as the default, and Knight works without it. Team mode already needs a second approver for exploit class steps, so one member's copied key file cannot push a step through alone. The team may turn on a passkey requirement, and device-bound if it wants, with one setting recorded in the audit chain.
   - **Enterprise mode: a device-bound passkey is required** for every approver (a security key or Windows Hello). An administrator may relax that policy, and the change is recorded in the audit chain.

   **Nothing leaves the machine.** Enrolling a passkey stores only its public key and credential ID in the local scope. The fingerprint, face or PIN never leaves the authenticator, Knight never sees it, and Knight sends no enrollment data anywhere. Setup says this in plain words, because a user who thinks the tool is collecting them will not turn it on.

2. **The scope decides who may approve, and with what.** The signed scope gains `approvers`: a list of enrolled credentials, each with a name, credential ID, COSE public key, algorithm, relying party ID and AAGUID, plus `approval_signers: [webauthn]` or `[webauthn, ed25519]`. Because the scope is signed, adding a credential takes a new scope signature. The harness refuses an approval or batch signed by a credential the scope does not list, or by a kind the scope does not allow. A scope with no `approvers` keeps today's behavior. In solo and team mode the user or team chooses `approval_signers`, and the key file stays allowed, so the lab and machines with no authenticator keep working. In enterprise mode exploit and capture approvals need `webauthn`.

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

6. **Synced in solo and team mode, device-bound in enterprise mode, by default.** A solo or team user who accepts the passkey gets a synced one, recorded as `synced: true` in the scope, and may choose a device-bound one instead with `knight approver add --device-bound`. Enterprise setup refuses any credential with BE set, so approvers use a security key or Windows Hello; an administrator setting may allow synced passkeys, recorded in the audit chain. Every approval record and audit entry names the credential and says whether it was synced, so a reviewer always sees which kind was used. A device-bound Touch ID key would need a native helper app or a non-WebAuthn Secure Enclave key; both are listed below as later options.

7. **Attestation is recorded, and required only on request.** When an authenticator returns attestation (a YubiKey's packed attestation), enrollment checks the chain against the vendor root and stores the AAGUID. A scope may set `require_attestation: true`, which team mode is expected to use. Solo mode does not require it, because Apple passkeys return none.

8. **The audit chain keeps the evidence.** Each spent approval's audit entry gains the credential ID, the signer kind, the synced flag and the SHA-256 of the full signature object, so the threat model row "signature and nonce in the audit chain" can move from built for the nonce to built.

9. **No override.** Losing every enrolled authenticator means starting a new engagement ID with a new pin and a newly signed scope ([decision 0008](0008-no-master-override.md)). There is no recovery code that approves anything, and the old engagement stays locked.

10. **The scope gets the passkey assertion too.** Without it, a copied key file could widen an engagement's targets, and free recon calls need no approval. Signing a scope takes one touch per engagement, and none per task. The first scope of an engagement is signed with the key file and the first passkey assertion together, which writes the pin.

## Alternatives considered

**Keep the key file only.** Why not: the threat it leaves open, a copied key that signs any approval, is the one this record exists to close.

**OpenSSH security key signatures (`ed25519-sk`, `ssh-keygen -Y sign`).** Why not as the main path: hardware keys only, so no Touch ID and no Windows Hello, and a second signature format to verify. It remains a possible signer kind later, since the verification is simple.

**A Secure Enclave key on macOS (for example through Secretive).** Why not now: device-bound and gated by Touch ID, but macOS only, P-256 SSH keys rather than WebAuthn, and no attestation. A good candidate for a third signer kind if device-bound Touch ID matters more than one format.

**A signed native helper app for Touch ID.** Why not now: it needs Apple developer signing, notarization and entitlements, and a maintained native component, for one platform. The localhost browser page covers Touch ID today, synced.

**Require attestation everywhere.** Why not: Apple passkeys return none, so every Mac user would need a security key, and Yubico itself calls attestation requirements an invasive policy. It stays a scope option.

## Consequences

- For a user with a passkey, a copied key file no longer forges approvals or scopes for an engagement that pins passkey approvers: every signature also needs the person at the authenticator, and the file cannot add its own approver or widen the targets.
- A solo or team user who declines the passkey keeps today's protection: the key file alone, plus the second approver in team mode. The docs say plainly what that leaves open.
- Limit: malware running as the operator on the operator's machine can change Knight's own code or delete the pin file, and nothing in this record stops that. Passkeys make each approval need a person at the authenticator; the integrity of the installed Knight package is a separate problem. Passkeys protect most where approvals travel between machines, as in team mode, where the control plane verifies them.
- The verifier gains COSE key parsing and three signature algorithms. `cryptography` already provides the primitives; `python-fido2` becomes a dependency of the approve commands only, never of the gate or the harness's verify path.
- The localhost page brings a browser into the approval path. Browser extensions can tamper with WebAuthn calls (a published 2025 attack), which is one more reason the command verifies the result and shows the document in the terminal.
- What a passkey proves has limits worth stating in the docs: UV says the authenticator checked a fingerprint, face or PIN. It does not say who the person is, and it does not prove they read the document. The approval summary in the terminal and on the page is the only defense against signing the wrong thing.
- Tests need a software authenticator that produces real assertions (ES256, RS256 and EdDSA, with and without BE and UV) so verify is tested without hardware. A live test with a real security key stays manual.

## Owner decisions, 2026-10-14

1. Solo and team mode never require a passkey. Setup recommends one, asks permission, and Knight works fully without it; a team may turn the requirement on. Once enrolled, scopes, approvals and plan batches carry both signatures.
2. Setup generates a fresh random key file for every install. Solo and team passkeys are synced by default. Enterprise passkeys are device-bound and required, a policy an administrator may relax.
3. Setup states that nothing about the user leaves the machine: only a public key is stored, locally.
4. Passkeys never add prompts. The user sets how often Knight asks through the autonomy level, batches and never-auto lifts.
5. Everything is built and tested before the public release, so these defaults ship together.

## Notes

- Sources checked on 2026-10-14: W3C WebAuthn Level 3 (Recommendation, 25 August 2026), sections 6.1 and 7.2; FIDO Alliance passkey types; Apple WWDC23 "Deploy passkeys at work" (attestation only on managed devices); Yubico WebAuthn developer guide (algorithms by firmware) and attestation guidance; RFC 9864 (COSE Ed25519 as -19); python-fido2 2.2.1 release notes and source (no macOS platform client); Yubico security advisory YSA-2026-01 (CVE-2026-40947, fixed in python-fido2 2.2.0); W3C WebAuthn issue 1204 (localhost as a secure context); SquareX "Passkeys Pwned" (browser extensions, 2025); SpecterOps "Pass-the-Passkey" (August 2026, assertion replay from logs).
- Note, 2026-10-26: lifting a halt follows the same signer policy as an approval. `knight resume` signs a statement with the operator's key, and when the scope lists approvers its `approval_signers` decide whether a passkey signature is needed beside it (`--no-passkey` works only where `ed25519` is listed). The statement names the halt entry it lifts by sequence number and hash, so an assertion made for one halt cannot lift the next. The `resume` entry records the signer with the SHA-256 of the whole signature object, never the assertion itself, and lands in the audit chain before the halt file is removed. A chain that does not verify refuses the resume, and the recovery is a new engagement id. A halt itself still needs no signature.
- Note, 2026-10-29: a correction to the setup list and the consequences above, which say team mode already needs a second approver for exploit class steps. No edition needs one today: the gate's `signed` rule in `policy/gate.rego` accepts one approval whose `signed_by` is the scope's single operator, the two person rule is designed and not built (the editions plan's ES11, [team-mode.md](../team-mode.md)), and `mode = "team"` refuses to start (decision 0011, note of 2026-10-29). So a copied key file can sign approvals alone unless the scope lists passkey approvers, in solo and in the team design alike. The decision stands and the text above stays as written.
- Note, 2026-10-29: cutting a torn last line off an audit chain follows the same signer policy. `knight audit repair` signs a statement with the operator's key naming the entry the fragment follows and the fragment's length and SHA-256 hash, and when the scope lists approvers its `approval_signers` decide whether a passkey signature is needed beside it (`--no-passkey` works only where `ed25519` is listed). Since the statement names the head and the fragment, an assertion made for one torn tail cannot cut another. The `chain_repair` entry records the signer with the SHA-256 of the whole signature object, never the assertion itself. The repair is never automatic and never part of an ordinary write; the passkey settings in force are recorded right after the `chain_repair` entry, since the torn chain takes no record before it.
- Note, 2026-10-30: approvals now bind more than the arguments. A per-call approval, each item of a batch (now `knight-batch-approval/2`) and each standing entry in the scope also bind `exec_sha256`, the hash of the profile file, the catalog entry, the images, the isolation, the network mode, the limits and the capabilities of the call ([decision 0021](0021-approval-2.md)). The passkey assertion is over the same canonical bytes as the ed25519 signature, so it covers the hash too, and nothing in this record's signing or verify changes. An approval or batch signed before slice 3.4 names no hash and is refused; sign it again.
- Note, 2026-10-30: releasing a legal hold and closing an engagement follow the same signer policy as a resume ([decision 0033](0033-legal-hold-close-and-backups.md)). `knight engagement hold release` and `knight engagement close` each sign a statement with the operator's key, and with a passkey when the scope's `approval_signers` ask for one.

## Built, 2026-10-14

Built in `src/knight/passkey.py` (verification with `cryptography` only, a strict CBOR reader for COSE keys and authenticator data, the pin, the setup modes), `src/knight/relay.py` (the localhost page), `src/knight/authenticator.py` (python-fido2 for USB keys and Windows Hello, the page for everything else) and `knight approver add` and `knight approver list`. How to use it is in [passkeys.md](../passkeys.md). Differences from the text above, and additions that proved necessary:

1. **No `knight init` yet.** The setup offer lives in `knight approver add`, which explains what a passkey adds and what Knight keeps, and in one `knight doctor` line. Running the command is the yes.
2. **Settings.** The mode is read from `mode` in `$KNIGHT_HOME/knight.toml`, as decision 0011 says, with a `[passkeys]` table (`required`, `device_bound`). Enterprise mode and its relaxations (`allow_synced`, `allow_key_file`, and a list of allowed approver credential IDs) come only from an administrator's file the operator cannot write, `/etc/knight/knight.toml` owned by root on Linux and macOS; on Windows, `%ProgramData%\Knight\knight.toml`, whose ownership Knight cannot check. The settings in force are recorded in the audit chain at every scope verify and approval spend where passkeys are in play, again whenever they change. An earlier draft's `--allow-synced` flag on enrollment is not built.
3. **`approval_signers` defaults to `[webauthn]`** once a scope lists approvers, so a copied key file cannot approve on its own (the first consequence above). `[webauthn, ed25519]`, or enterprise `allow_key_file`, lets the key file alone approve.
4. **The PIN.** Item 1 says the PIN never leaves the authenticator. On the `usb` path a security key's PIN is typed into Knight's prompt and passed to the key, never stored or logged; fingerprints and faces never reach Knight.
5. **What is kept.** Besides the public key and credential ID, the scope keeps each passkey's AAGUID and attestation result, the pin file keeps the approvers and the hash of the latest passkey-signed scope, `$KNIGHT_HOME/passkey-counters.json` keeps counters, and the audit chain keeps signers and settings, all on the machine.
6. **The pin holds the latest scope.** The pin records the SHA-256 of the latest scope a passkey signed, so an older signed scope put back on disk is refused. This stops an older scope put back by someone who can write the scope's folder but not `$KNIGHT_HOME`. Anyone who can also write `$KNIGHT_HOME` can put the old pin back with it, in enterprise mode with an administrator's approver list too; that is the local malware limit in decision 0013's consequences, and no file the operator can write closes it. Changing the approver list also needs `--change-approvers`, only a pinned passkey that stays on the list may sign the change, a pinned credential ID can never take a different key, and the pin's moves and drops are recorded in the audit chain; and the summary shown before the touch names every field that grants authority and every approver added or removed. Two approvers may not share a name. Engagement IDs are compared without case, and a new engagement beside pinned ones is warned about and recorded.
7. **Device-bound is checked against the authenticator.** Every signature's backup eligible flag must match the scope's `synced` record, so device-bound in enterprise mode does not rest on what the scope says.
8. **Windows Hello for device-bound passkeys.** Enrollment no longer filters to cross-platform authenticators, which shut out Windows Hello; it hints a security key and relies on the backup eligible flag.
9. **Counters** are checked when an approval is spent; scope verify does not read them.
10. **Attestation** is checked for the `packed` format only (self attestation and certificate chains under the WebAuthn section 8.2.1 rules) against vendor roots the operator installs in `$KNIGHT_HOME/attestation-roots/`. Knight bundles no roots, and other formats are recorded but never trusted.
11. **The localhost page** holds both 127.0.0.1 and [::1] on one port (exclusively on Windows, untested on a real Windows host), takes only the first answer that verifies, accepts a browser refusal only with a second token written inside the page, and says on the page when Knight did not take its answer. After enrollment it shows the new passkey's ID prefix, and `knight approver add` asks the person to compare it with the one in the terminal. Under WSL the browser method warns that Windows' own localhost is not held.

A real security key, Windows Hello and Touch ID are to be checked by hand before release; the browser path is proven with Chrome's virtual authenticator in an opt-in test (`KNIGHT_BROWSER_TESTS=1`).
