# Passkeys

A passkey is a second signature that needs your touch: a security key, Touch ID, Windows Hello or a phone ([decision 0013](decisions/0013-passkey-approvals.md)). Verification, the approver pin, the setup modes, the localhost page and the python-fido2 paths are covered by `tests/test_passkey.py`, `tests/test_passkey_signing.py` and `tests/test_authenticator.py`, with a software authenticator that makes real signatures. `tests/test_passkey_browser.py` runs the page in a real Chromium with Chrome's virtual authenticator (`KNIGHT_BROWSER_TESTS=1`). A real security key, Windows Hello and Touch ID are to be checked by hand before release; no such check is recorded yet.

## What a passkey adds

Every scope, approval and plan batch is signed with the key file `knight scope keygen` makes, which holds the operator's signer pair: an Ed25519 key and a module lattice digital signature algorithm (ML-DSA) key, and both sign each document. Anything that runs as you, or anyone who copies that file, can sign with it. A passkey is a second signature from a key that never leaves its authenticator (a security key, Windows Hello's Trusted Platform Module (TPM), or a Mac's or phone's secure hardware) and needs a touch and your fingerprint, face or personal identification number (PIN) for each signature.

Once an engagement lists a passkey, a copied key file alone can no longer sign its scope or add its own passkey. It can no longer approve calls, lift a halt (`knight resume`), continue after a crash (`knight continue`), lift the pause of a run id (`knight audit acknowledge`), cut a torn last line off the audit chain (`knight audit repair`) or record a phone callback (`knight authorize callback`) either, with one exception you choose on purpose: a scope that sets `approval_signers: [webauthn, pair]`, where the key file alone still approves, resumes, continues after a crash, acknowledges, repairs and records a callback. The enterprise design adds a second, the administrator's `allow_key_file`, which applies to no install until enterprise is built ([Settings](#settings)). A lifted halt, an acknowledged pause, a released legal hold and a continue after a crash keep the passkey's own answer in the audit chain, and every reader checks it again against the scope in force, so an entry written with the key file alone answers nothing. One written before Knight kept that answer reads the same where the scope asks for a passkey: a halt that was lifted, a pause that was acknowledged, a hold that was released or a crash that was continued then stands again, and is answered once more with the same command. Until then no call of a halted engagement starts, and the refusal names the halt. A resume from before it named the halt it lifts counts no more either, under any scope. A phone callback record is held to the passkey only while `knight authorize callback` writes it: Knight reads a record in the audit chain by its key file signature alone, so a process that holds the key file and can append to the chain can still add one signed with the key file alone. Checking the passkey when the record is read is not built yet ([known-gaps.md](engineering/known-gaps.md)).

The root-owned anchor, `/etc/knight/anchor.toml`, changes this for approvals and plan batches ([what runs today](what-runs-today.md#install-and-daily-use)). Once it is installed with its admin mode off, every approval and plan batch needs a passkey signature from a passkey the anchor lists, whatever `approval_signers` says, so `knight approve --no-passkey` is refused and a scope with no `approvers` cannot be approved at all. `knight anchor init --admin` turns on the owner's admin mode, which waives that requirement and records each call that ran under it in the audit chain. Resuming, acknowledging and repairing follow the scope as above.

A passkey changes what signs. How often you are asked stays where it was: the scope's autonomy level, plan batches that approve every planned call with one signature, and the never-auto effects the scope lifts by name ([scope.md](scope.md#autonomy-and-never-auto-effects)). One touch approves a whole plan.

## What Knight keeps, and where

Nothing about you leaves this machine: Knight sends no enrollment data anywhere, and verification needs no network. What it keeps, all on this machine:

| What | Where |
|------|-------|
| Each passkey's name, credential ID, CBOR Object Signing and Encryption (COSE) public key, algorithm, relying party ID, AAGUID (the authenticator model's identifier), `synced` flag and attestation result (format, whether it chained to a vendor root, and the certificate issuer when there is one) | `approvers` in your scope file |
| The pinned approvers' name, credential ID, public key, algorithm, relying party ID and `synced` flag, and the Secure Hash Algorithm 256 (SHA-256) of the latest scope a passkey signed | `$KNIGHT_HOME/approvers.pin` |
| The last signature counter seen per credential | `$KNIGHT_HOME/passkey-counters.json` |
| Each spend's signer (kind, credential ID, synced flag, counter, a counter warning, a hash of the signature), each enrollment, and the passkey settings in force | The engagement's audit chain under `$KNIGHT_HOME/audit/` |

Your fingerprint and face stay on your device and never reach Knight. On the `usb` path a security key may ask for its PIN: you type it into Knight's prompt, Knight passes it straight to the key, and never stores or logs it. On the `browser` and `windows` paths the PIN goes to the browser or to Windows, and Knight does not see it.

## Setting one up

```bash
knight approver add scope.yaml --key operator.key --name "work laptop"
knight approver list scope.yaml
```

`knight approver add` creates the passkey (one touch), shows its model (AAGUID), whether it can sync and the first characters of its credential ID, and asks whether that is the passkey you just created (`--yes` skips the question, except on a host with an anchor, where you answer it yourself). Then it writes it under `approvers` in the scope and signs the scope again with the key file and the new passkey (a second touch). On a host with an anchor it stops before signing: only the passkeys the anchor lists approve, so it prints the `knight anchor init` command that adds this one, and the `knight scope sign` command to run once root has installed it. The first signing pins the engagement's approvers. If the signing fails, or you press Ctrl-C, the scope file goes back to what it was.

The question is there because whoever answers the page first creates the passkey. With the browser method the page shows the first characters of the new passkey's ID: the terminal asks you to compare them with its own. If they differ, or the page says Knight did not take its answer, someone else answered first: say no.

When the scope already lists approvers, the file is written out again to add one, which drops its YAML comments; the command says so when that happens.

It is optional in solo, the one edition that runs, until the anchor is installed: a scope with no `approvers` keeps the key file alone, exactly as before. Once the anchor is installed with its admin mode off, approvals and plan batches need one (see above). `knight doctor` says whether any engagement uses one. Knight has no `knight init` yet, so the offer lives in these two places.

How Knight reaches the passkey (`--authenticator`, default `auto`):

| Method | Reaches | Needs |
|--------|---------|-------|
| `browser` | Touch ID on a Mac, and anything your browser can reach (phone, security key) | A browser. Knight serves one page on `localhost` and opens it |
| `usb` | A security key on macOS, Windows or Linux, over CTAP2 | `pip install 'knightsec[passkey]'` (python-fido2 2.2.0 or later) |
| `windows` | Windows Hello and security keys, through `webauthn.dll` | The same extra, on Windows |

`auto` picks Windows Hello on Windows, a plugged-in security key when one answers, and the browser otherwise. Knight reads python-fido2's version from its package record before importing it, because an older version loads libraries unsafely on Windows as it is imported.

The page is a relay. Knight prints what you are signing in the terminal first, the page shows the same summary, and the command checks the answer itself, so a program that grabs the page's port can block a signature but cannot get a different document accepted. Control characters and text direction overrides in the summary are shown escaped, so a crafted target name cannot rewrite the line you read. The page holds both loopback addresses, 127.0.0.1 and [::1], on one port, because `localhost` means both and browsers try [::1] first; a program that held the other one could otherwise answer in Knight's place. On Windows both sockets are bound exclusively, so no other program can share the port; that path is untested on a real Windows host. Under WSL the browser runs on Windows and reaches the page through Windows' own `localhost`, which Knight does not hold, so the browser method warns there; prefer `--authenticator usb`. The page answers only at a random one-time path, accepts only requests addressed to its own `localhost` origin, takes the first answer that verifies against its own challenge, and stops. A refusal from the browser (you cancelled, or the authenticator said no) ends the wait with nothing signed, and it is accepted only with a second token written inside the page. It waits 180<!--fact:passkey_page_seconds--> seconds, and nothing is signed if no answer comes.

On Linux the browser is opened by `xdg-open` with the page address, so the one-time path shows in the process list, which other local users can read. Knowing it lets someone load the page, and never sign for it. For `knight approver add` it would let them race a passkey of their own, which is what the question after enrollment catches.

## Synced or device-bound

A synced passkey (iCloud Keychain, Google Password Manager) can copy itself to your other devices. A device-bound one (a security key, Windows Hello) cannot. The authenticator reports which it is in every signature (its backup eligible flag), and the scope records it as `synced`. Verify refuses a signature whose flag disagrees with the scope, so a scope cannot call a synced passkey device-bound.

| Mode | Default |
|------|---------|
| Solo | Optional. Synced is fine; `--device-bound` refuses a synced passkey. Enrollment offers a security key first and accepts Windows Hello too |
| Team | Design only: the same defaults as solo are planned. Not built; `mode = "team"` refuses to start |
| Enterprise | Design only: required on every scope, device-bound only, and approvals need the passkey. Not built; `mode = "enterprise"` refuses to start |

## Settings

The operator's settings live in `$KNIGHT_HOME/knight.toml` ([decision 0011](decisions/0011-editions-one-package-three-modes.md)):

```toml
mode = "solo"          # the default when the file is missing; the only edition built

[passkeys]
required = true        # every scope must list a passkey
device_bound = true    # refuse synced passkeys
```

Only solo is built. The `mode` line may also say `team` or `enterprise`, the editions [decision 0011](decisions/0011-editions-one-package-three-modes.md) designs, but since 2026-10-29 either value refuses to start: every command but `knight halt` and `knight doctor` stops with `refuse: <file>: mode 'team' is not built in this version of Knight`, every reader of the settings raises the same refusal, and doctor's passkeys row shows it as a failure (`src/knight/mode.py`). Before that date a team line ran solo behavior while doctor said OK, and an enterprise line applied the passkey rules alone (required and device-bound) while every other enterprise control had no code. `knight halt` never reads the settings, so a bad or unbuilt mode line cannot keep the kill switch from landing.

The same file holds `[docker] context`, the Docker context the lanes run on ([architecture.md](architecture.md#24-container-privileges)). The operator can write that file, and so can anything running as the operator. An administrator's file the operator cannot write therefore exists as well: `/etc/knight/knight.toml` on Linux and macOS, which Knight reads only when it and its folder are owned by root and writable by no one else. The root-owned anchor, `/etc/knight/anchor.toml`, is held to a stricter check: a regular file and not a link, and it and every folder above it, followed to where each really is, owned by root and writable by no group and no one else (`src/knight/anchor.py`). On Windows the file is `%ProgramData%\Knight\knight.toml`, and Knight cannot check its ownership, so protecting it is left to the folder's access rules.

```toml
# /etc/knight/knight.toml, owned by root
mode = "solo"

[passkeys]
required = true
approvers = ["credential-id-1", "credential-id-2"]   # only these passkeys may approve or sign scopes

[internal]
ranges = ["198.51.100.0/24"]   # internal mode reaches these with no owner's proof, beside the private ranges
cloud_subjects = ["github:example-org"]   # the cloud subjects the cloud-audit lane may read in internal mode
```

In solo mode the administrator's file sets a floor the operator may only tighten: `required` and `device_bound` from either file apply, and `approvers` is read from the administrator's file alone. The enterprise rules (required on every scope, device-bound only, `allow_synced` and `allow_key_file` to relax them, and an administrator's file the operator's file cannot override) are designed and tested through the settings object, and apply to no install until enterprise is built.

The `[internal] ranges` list names the IPv4 ranges, each a /22<!--fact:admin_min_prefix--> or smaller, and the IPv6 ranges, each /48<!--fact:admin_min_prefix_v6--> to /128 inside global unicast space (`2000::/3`) or unique local space (`fc00::/7`) and written in its shortest lower case spelling, that `internal` mode reaches with no owner's proof beside the private ranges ([scope.md](scope.md#the-owners-proof), [decision 0030](decisions/0030-authority-and-policy.md#internal-mode-and-the-never-connect-list)). It is read from the administrator's file alone, under the same ownership check. An IPv4 range wider than a /22<!--fact:admin_min_prefix-->, an IPv6 range wider than /48<!--fact:admin_min_prefix_v6--> or outside those two spaces, a range written another way or with host bits set, and one that overlaps the never-connect list or loopback are refused, and so is the whole list with them: internal mode then reaches the private ranges only, and `knight doctor` warns with the reason. Each time the list changes, and the first time, the engagement's audit chain gets (`internal_ranges`) how many ranges it holds, a hash under the engagement's own key and only the ranges the scope's own address targets meet, a list refused whole as the empty list in force. `knight doctor` shows the list in force on its internal ranges row.

The `[internal] cloud_subjects` list names the cloud subjects the `cloud-audit` lane may read in `internal` mode, each `provider:id` with `github` the one provider ([scope.md](scope.md#cloud-subjects)). It is read from the administrator's file alone, under the same ownership check, ids compared in lower case. An entry of another form refuses the whole list, and a file that cannot be trusted gives none: `knight scope sign` then refuses every `cloud_subjects` row, and the gate every cloud-audit call. `knight scope verify` checks the rows' form alone, so a subject that leaves the list stops new calls, never the finished work's report. Unlike the ranges, the list is not yet recorded in the audit chain; each call's start entry names its subject.

Every `knight scope verify` and every approval spend records the settings in force in the engagement's audit chain when passkeys are in play: `passkey_policy` the first time, and `passkey_policy_changed`, with the hash of the previous record, whenever they differ from the last one recorded. Each also says `answers_carry_policy`: from that entry on, every yes and no on a finding carries the signer policy it was held to, so a rejection after it that carries none hides nothing and is named (`audit.old_no`). An engagement whose note an older Knight wrote gets no new one for that once a call has finished there; its next changed setting brings it. Before any finished call it has no answer to lose, so the next `knight scope verify` writes one.

## The scope fields

| Field | Use |
|-------|-----|
| `approvers` | The passkeys that may sign, as listed under "What Knight keeps". Two approvers may not share a name |
| `approval_signers` | `[webauthn]`, the default once approvers are listed, needs a passkey signature on every approval, batch, resume, continue after a crash, pause acknowledgement, chain repair and phone callback record beside the key file's. `[webauthn, pair]` also accepts the key file alone, for a machine with no authenticator (`knight approve --no-passkey`, `knight resume --no-passkey`, `knight continue --no-passkey`, `knight audit acknowledge --no-passkey`, `knight audit repair --no-passkey`, `knight authorize callback --no-passkey`). It must include `webauthn`. On a host with an anchor and admin mode off, approvals and plan batches need the passkey even when `pair` is listed |
| `require_attestation` | Accept only passkeys whose authenticator proved its model with an attestation certificate that chains to a vendor root you put in `$KNIGHT_HOME/attestation-roots/`. Knight bundles no roots and checks only the `packed` format. Apple passkeys return no attestation, so this effectively means a security key |

The scope's passkey signature is kept beside it as `<scope>.passkey.json`, next to `<scope>.sig`. Approvals and batches carry theirs under `passkey`. Each covers the same canonical bytes the key file's signature covers: the challenge is their SHA-256.

Before every passkey touch for a scope, the summary names its targets, window and approvers (with credential ID prefixes), and every field that grants authority: approval signers, attestation, autonomy level and the never-auto effects it lifts, standing approvals, each with the first 12 characters of its `exec_sha256`, and capture segments, and, when the scope lists them, the targets under `disguise_accepted` that accept a disguised crawl. It also names what the scope keeps out of reach, `excluded` and `flagged_decoys`, which every scope holds; and, when the scope holds them, what it opens to a model: each AI endpoint and MCP server with every key of its row (an endpoint's `provider_risk_accepted` among them), each objective and canary, and every limit, sorted by key; beside a campaign block the limits part holds only those the campaign part does not print. It names the `resolved` addresses of the excluded and decoy names, the `osint` block key by key (`third_party_lookups` among them), the model policy with its hosted providers, the web daemon and the starting `halted` switch, each when the scope holds it. The fields it leaves out are `scope.SUMMARY_LEAVES_OUT`, each one that grants nothing a call may do. Every value the scope wrote that is not one of Knight's own words, such as `ask` or `letter`, a whole number or a yes or no switch shows between single quotes, with every quote, backslash and character outside printable ASCII written as its escape, so no name, operator or other text can pass for a part of the summary; the approver names it prints from the engagement's pin are quoted the same way. `knight scope sign` also refuses a scope where any of its own values the summary prints holds a semicolon followed by a space, the two characters it puts between its parts.

## Continue after a crash

When `knightd` restarts and finds a call the dead `knightd` had taken, leased or started, or one whose call has a `call_started` entry, it writes a `sched` crash entry to the engagement's audit chain, and a `knight continue` typed at the terminal alone is refused `passkey_required`, naming that crash entry and `knightd`'s epoch. The command prints the refusal and the full command to run:

```
knight continue ENGAGEMENT --scope SCOPE --pub PUB --key KEY
```

That command, after the typed yes, signs a statement naming the engagement, the operator, the crash entry and the epoch with the key file, and asks a passkey to sign the same bytes when the scope lists approvers, under the same `approval_signers` rule as `knight resume`. `--authenticator` picks how the passkey is reached, and `--no-passkey` signs with the key file alone where the scope's `approval_signers` include `pair`. A scope with no approvers takes the key file alone. The command records the passkey settings in force and notes the signature counter, as an approval spend does; `knightd` checks the signature and the passkey again before it writes the continue entry, which names the signer and the crash entry it answers and keeps the signed statement, the key file's signature and the passkey's answer. `knightd` counts a crash as answered only when the scope the continue names verifies with the operator's public key and names the engagement, that signature verifies with that key, the passkey's answer verifies when that scope asks for one, and the statement names that crash, so a later `knight continue` of the engagement passes `--scope SCOPE --pub PUB` too; without them, `knightd` asks for a signed continue again. A continue entry written before Knight kept the statement answers no crash, and the next continue after that crash is signed anew. The bundle checker holds every such entry to its signature, so a bundle whose chain holds an older one fails. A restart that found only queued calls, after a clean stop or a kill, writes no crash entry, and its continue takes the typed yes alone, unless an earlier crash entry still has no signed continue after it; then the signed continue naming that entry is needed.

## The pin

The approver list is signed, but a copied key file could sign a scope that lists the attacker's own passkey. So the first scope signed (or first verified) with approvers pins them in `$KNIGHT_HOME/approvers.pin` for its engagement, with the SHA-256 of that scope. From then on:

- a scope verifies only with a passkey signature from a pinned approver, only while its approvers match the pin, and only if it is the latest scope a passkey signed, so an older copy put back on disk is refused;
- `knight scope sign` takes a pinned approver's signature and records the new scope as the latest;
- changing the approver list also takes `knight scope sign --change-approvers`, and the summary names each passkey added and removed; the pin then moves to the new list;
- a person's yes or no on a finding counts only while the scope lists their passkey, so taking one off ends their answers: the summary says how many (`LAPSES`, counted from the audit chain), also of the key file's own when the first passkey takes its place, and a listed person says them again. A no from before statements carried a signer policy does not end so: it goes on hiding its finding, and the summary counts it apart (`STAYS`). A change of `approval_signers` alone can end answers too, and the summary counts none of those;
- only a pinned passkey that stays on the new list may sign a change, so a passkey cannot sign its own removal; removing the last approver is signed by any pinned passkey, takes the same flag, and drops the pin;
- a pinned credential ID can never take a different key: a real authenticator never changes the key behind an ID, so a scope that tries is refused and named as `REPLACES KEY`;
- every move and drop of the pin is recorded in the engagement's audit chain.

This stops an older scope put back by someone who can write the scope's folder but not `$KNIGHT_HOME`. Anyone who can also write `$KNIGHT_HOME` can put the old pin back with it, in the enterprise design with an administrator's approver list too; that is the local malware limit in decision 0013's consequences, and no file the operator can write closes it.

On a host with the root-owned anchor, the approver list has a second holder the operator cannot write: a passkey approves, and a scope that lists it verifies, only when the anchor lists its credential ID with the same public key. Putting an old pin back then brings back no passkey the anchor does not list, and adding an approver takes a new anchor installed by root before the scope is signed again.

Engagement IDs are compared without case, because on macOS and Windows `LAB-001` and `lab-001` name the same files. An ID that differs from an existing engagement's only by case is refused.

A new engagement ID starts with no pin. That is how you recover from losing every enrolled authenticator: there is no override ([decision 0008](decisions/0008-no-master-override.md)), so you start a new engagement ID with a new scope. It is also the way around a pin with a copied key file, so it is never silent: when other engagements on this machine are pinned and this one starts without a pin, whether through `knight scope verify` or `knight scope sign`, Knight records it once in the engagement's audit chain and warns once, when it records it. The chain says how many other engagements are pinned and never which, since a [bundle](bundle.md) hands the chain to the client; the warning on the terminal names them. In the enterprise design, with an administrator's approver list, a new engagement's scope must still be signed by a listed passkey. A damaged pin file is refused; Knight does not guess around it.

## What verify checks

For every passkey signature, offline and with no network:

- the algorithm is Elliptic Curve Digital Signature Algorithm with P-256 and SHA-256 (ES256), RS256 (a modulus of 2048 bits or more, exponent 65537) or Edwards-curve Digital Signature Algorithm (EdDSA), and an EdDSA key is not one of the small-order points that let a constant signature verify over any message;
- the signature covers the authenticator data and the hash of the exact client data the authenticator signed;
- the client data says `webauthn.get` and carries this document's hash as its challenge;
- the origin is `http://localhost`, with or without a port, and `crossOrigin` is absent or exactly false;
- the relying party is `localhost`;
- the authenticator saw you (user presence) and checked your fingerprint, face or PIN (user verification);
- the backup flags are consistent and agree with the recorded `synced` flag;
- the credential is listed in the scope (or pinned) and, with an administrator's approver list, on that list.

The Concise Binary Object Representation (CBOR) inside a passkey is read strictly: one encoding per value, and no booleans standing in for numbers.

A packed attestation certificate must be version 3, have the subject organizational unit (OU) `Authenticator Attestation`, not be a certificate authority, be inside its validity window, carry a key that fits the signature algorithm, and name the same authenticator model if it names one. Every certificate above it must be a certificate authority (with certificate signing allowed when it says how it may be used, and its path length limit respected) inside its validity window. A certificate that breaks in any part Knight reads is a refusal.

The signature counter is checked when an approval is spent; scope verify does not read it. A counter that did not go up is written as a warning into the signer of the spend, in the call's commit entry (`call_started`, its `spend`), and the spend goes ahead, because synced passkeys always report zero.

## What a passkey does not prove

- User verification says the authenticator checked a fingerprint, face or PIN. It does not say who the person is, and it does not prove they read the summary. The summary in the terminal and on the page is the only defense against signing the wrong thing.
- Malware running as you can change Knight's own code, delete the pin file, or rewrite `$KNIGHT_HOME/knight.toml`. Passkeys make each signature need a person at the authenticator; the integrity of the installed package is a separate problem, and in the enterprise design only the administrator's file holds the rules against it.
- A browser extension can tamper with WebAuthn calls on the page. Knight checks the result against the document it computed, which limits that to blocking a signature.
