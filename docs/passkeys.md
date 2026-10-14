# Passkeys

Status: built and tested, 2026-10-14 ([decision 0013](decisions/0013-passkey-approvals.md)). Verification, the approver pin, the setup modes, the localhost page and the python-fido2 paths are covered by `tests/test_passkey.py`, `tests/test_passkey_signing.py` and `tests/test_authenticator.py`, with a software authenticator that makes real signatures. `tests/test_passkey_browser.py` runs the page in a real Chromium with Chrome's virtual authenticator (`KNIGHT_BROWSER_TESTS=1`). A real security key, Windows Hello and Touch ID are checked by hand.

Acronyms used in this file: Web Authentication (WebAuthn), Fast Identity Online 2 (FIDO2), Client to Authenticator Protocol (CTAP), CBOR Object Signing and Encryption (COSE), Concise Binary Object Representation (CBOR), personal identification number (PIN), Trusted Platform Module (TPM), Universal Serial Bus (USB), Authenticator Attestation Globally Unique Identifier (AAGUID), identifier (ID), Secure Hash Algorithm 256 (SHA-256), Elliptic Curve Digital Signature Algorithm with P-256 and SHA-256 (ES256), RSA signature with SHA-256 (RS256), Edwards-curve Digital Signature Algorithm (EdDSA), Tom's Obvious Minimal Language (TOML), JavaScript Object Notation (JSON).

## What a passkey adds

Every scope, approval and plan batch is signed with the ed25519 key file `knight scope keygen` makes. Anything that runs as you, or anyone who copies that file, can sign with it. A passkey is a second signature from a key that never leaves its authenticator (a security key, Windows Hello's TPM, or a Mac's or phone's secure hardware) and needs a touch and your fingerprint, face or PIN for each signature. Once an engagement lists a passkey, a copied key file alone can no longer sign its scope, approve its calls or add its own passkey.

A passkey changes what signs, never how often Knight asks. How often you are asked stays where it was: the scope's autonomy level, plan batches that approve every planned call with one signature, and the never-auto effects the scope lifts by name ([scope.md](scope.md#autonomy-and-never-auto-effects)). One touch approves a whole plan.

Nothing about you leaves your machine. Knight stores the passkey's public key and credential ID in your scope file, and nothing else. Your fingerprint, face or PIN stays on your device, Knight never sees it, and Knight sends no enrollment data anywhere.

## Setting one up

```bash
knight approver add scope.yaml --key operator.key --name "work laptop"
knight approver list scope.yaml
```

`knight approver add` creates the passkey (one touch), writes it under `approvers` in the scope, and signs the scope again with the key file and the new passkey (a second touch). The first signing pins the engagement's approvers. If the signing fails, the scope file goes back to what it was.

It is optional in solo and team mode, and Knight works fully without it: a scope with no `approvers` keeps the key file alone, exactly as before. `knight doctor` says whether any engagement uses one. Knight has no `knight init` yet, so the offer lives in these two places.

How Knight reaches the passkey (`--authenticator`, default `auto`):

| Method | Reaches | Needs |
|--------|---------|-------|
| `browser` | Touch ID on a Mac, and anything your browser can reach (phone, security key) | A browser. Knight serves one page on `localhost` and opens it |
| `usb` | A security key on macOS, Windows or Linux, over CTAP2 | `pip install 'knightsec[passkey]'` (python-fido2 2.2.0 or later) |
| `windows` | Windows Hello and security keys, through `webauthn.dll` | The same extra, on Windows |

`auto` picks Windows Hello on Windows, a plugged-in security key when one answers, and the browser otherwise.

The page is a relay. Knight prints what you are signing in the terminal first, the page shows the same summary, and the command checks the answer itself, so a program that grabs the page's port can block a signature but cannot get a different document accepted. The page listens on 127.0.0.1 at a random one-time path, accepts only requests addressed to its own `localhost` address and origin, takes one answer and stops. It waits 180<!--fact:passkey_page_seconds--> seconds, and nothing is signed if no answer comes.

## Synced or device-bound

A synced passkey (iCloud Keychain, Google Password Manager) can copy itself to your other devices. A device-bound one (a security key, Windows Hello) cannot. The authenticator reports which it is, and the scope records it as `synced`.

| Mode | Default |
|------|---------|
| Solo, team | Optional. Synced is fine; `--device-bound` refuses a synced passkey |
| Enterprise | Required on every scope, device-bound only, and approvals need the passkey |

The mode and its settings live in `$KNIGHT_HOME/knight.toml` ([decision 0011](decisions/0011-editions-one-package-three-modes.md)):

```toml
mode = "team"          # solo (the default when the file is missing), team or enterprise

[passkeys]
required = true        # team or solo: every scope must list a passkey
device_bound = true    # refuse synced passkeys
# Enterprise only, set by an administrator:
# allow_synced = true     # accept synced passkeys
# allow_key_file = true   # let approval_signers include ed25519
```

`knight approver add` records the mode and these settings in the engagement's audit chain each time it enrolls a passkey, so a reviewer can see what was in force.

## The scope fields

| Field | Use |
|-------|-----|
| `approvers` | The passkeys that may sign: name, credential ID, COSE public key, algorithm, relying party ID (`localhost`), AAGUID, `synced`, and the attestation result |
| `approval_signers` | `[webauthn]`, the default once approvers are listed, needs a passkey signature on every approval and batch beside the key file's. `[webauthn, ed25519]` also accepts the key file alone, for a machine with no authenticator (`knight approve --no-passkey`). It must include `webauthn` |
| `require_attestation` | Accept only passkeys whose authenticator proved its model with an attestation certificate that chains to a vendor root you put in `$KNIGHT_HOME/attestation-roots/`. Knight bundles no roots. Apple passkeys return no attestation, so this effectively means a security key |

The scope's passkey signature is kept beside it as `<scope>.passkey.json`, next to `<scope>.sig`. Approvals and batches carry theirs under `passkey`. Each covers the same canonical bytes the ed25519 signature covers: the challenge is their SHA-256.

## The pin

The approver list is signed, but a copied key file could sign a scope that lists the attacker's own passkey. So the first scope signed (or first verified) with approvers pins them in `$KNIGHT_HOME/approvers.pin` for its engagement. From then on:

- a scope verifies only with a passkey signature from a pinned approver, and only while its approvers match the pin;
- `knight scope sign` takes a pinned approver's signature to change the list, then moves the pin;
- removing the last approver takes the same signature, and drops the pin.

There is no override ([decision 0008](decisions/0008-no-master-override.md)). Losing every enrolled authenticator means a new engagement ID with a new scope. A damaged pin file is refused, never guessed around.

## What verify checks

For every passkey signature, offline and with no network: the algorithm is ES256, RS256 or EdDSA; the signature covers the authenticator data and the hash of the exact client data the authenticator signed; the client data says `webauthn.get` and carries this document's hash as its challenge; the origin is `http://localhost` on some port and not a cross-origin frame; the relying party is `localhost`; the authenticator saw you (user presence) and checked your fingerprint, face or PIN (user verification); the credential is listed in the scope. The signature counter is recorded, and one that does not go up is written into the audit chain as a warning, never a refusal, because synced passkeys always report zero.

Each spent approval's `approval_spent` audit entry names the signer: the kind (`webauthn` or `ed25519`), the credential, whether it was synced, the counter, and the SHA-256 of the whole signature object.

## What a passkey does not prove

- User verification says the authenticator checked a fingerprint, face or PIN. It does not say who the person is, and it does not prove they read the summary. The summary in the terminal and on the page is the only defense against signing the wrong thing.
- Malware running as you can change Knight's own code or delete the pin file. Passkeys make each signature need a person at the authenticator; the integrity of the installed package is a separate problem.
- A browser extension can tamper with WebAuthn calls on the page. Knight checks the result against the document it computed, which limits that to blocking a signature.
