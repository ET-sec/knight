# 0033: A legal hold set by the audit chain, a signed close that shreds an engagement's evidence, and backups kept out

Status: proposed, 2026-10-30. Built in slice 2.1: the legal hold and its signed release (`src/knight/audit.py` `legal_hold` and `release_hold`, `knight engagement hold release`), `knight engagement close` (`src/knight/close.py`), and the doctor rows for custody, backups and unsealed engagements (`src/knight/doctor.py`). This record covers only what slice 2.1 builds; the research reserved the number for loot, retention and backups as a whole, and the rest of that (retention minimums, the auditor's escrow key, the final anchored checkpoint, the restore epoch, loot handles outside the harness) is left for later records. The key design is [decision 0022](0022-evidence-sealed-per-engagement.md).

Acronyms: architecture decision record (ADR), open source intelligence (OSINT), continuous integration (CI).

## Context

[Decision 0022](0022-evidence-sealed-per-engagement.md) seals each engagement's evidence to a key of its own, so destroying that key shreds the evidence. That makes a shred one way, and so it needs rules: when it may run, what stops it, what it deletes, and what it can never reach. `docs/research/07-editions-and-security.md` ("Data and keys") asks that a shred refuse under any legal hold, set automatically by an out-of-scope refusal or an incident, and that the chain keep targets, decisions and signers through audit retention, so a shred cannot erase evidence of misuse. `docs/research/06-build-review.md` makes `engagement_closed` a fact and terminal: it stales every plan, halts the engagement and makes the key store refuse a new key. Copies a backup made are out of any command's reach, so the store has to stay out of backups in the first place.

## Decision

1. **The chain sets a legal hold.** An `injection_suspected` pause, a `lane_stopped` entry (a lane stopped at a decoy), an `authorization_revoked` entry, a `credential_revoke` entry, and a `call` or `osint_query` refused with failure class `target_caused` each set a hold (`audit.legal_hold`). The chain is the only record of a hold, so deleting a file lifts nothing. Lab engagements will often be held; that is expected.
2. **Only a signed release lifts it.** `knight engagement hold release` appends `legal_hold_released`, signed with the operator's key, and with a passkey when the scope's `approval_signers` ask for one, as for a resume ([decision 0013](0013-passkey-approvals.md)). Its statement names the engagement, the oldest trigger still standing, the newest one standing when it is signed, and a reason; it lifts both and every trigger between them. A trigger written after it sets a new hold, and a trigger that lands while the release is being signed refuses it. The entry is in `NO_FACT`, so it leaves plans current.
3. **No minimum retention.** Only a hold delays close. The `engagement_closed` entry records its time, so a retention rule added later can be checked against it. A hold that comes from outside Knight, such as notice of a dispute, is kept by not closing the engagement.
4. **Close has preconditions.** `knight engagement close` is refused unless the engagement is halted, its verified chain holds no open call start and no open claim, no legal hold stands, its records were sealed (`knight evidence migrate`), and its key is kept under a custody kind that can destroy it. The operator signs a statement naming the chain head, with a passkey when the scope's `approval_signers` ask for one. The checks are made again under the chain's lock before the entry is written.
5. **`engagement_closed` comes first, then the purge.** The entry is a fact, so every plan made before it is stale. It records the head, the custody kind, the purge rows, what close cannot reach, the signature and the shred status. Then a `closed/<engagement>` marker beside the halt files keeps the engagement halted with no halt file, and the purge rows run in order: the wrapped root first, so nothing on this disk opens what is sealed even if a later row is cut short; then the writer card, the sealed store, the loot store, and a printed step for knight-re, which close does not recreate. A close cut short is finished by running it again, which signs nothing.
6. **Closed is for good.** After the entry a call's commit and a claim are refused, a resume is refused, and the key store makes no key. Deleting the marker reopens nothing, since the entry stays. Reopening needs a new engagement id.
7. **The shred status says what it reached.** It is `complete`, or `partial` with the span an `evidence_migrated` entry names, since plaintext written before the migration may survive in copies made then.
8. **What close cannot reach is said on every close**: Time Machine backups made before the store was excluded, or made at all when tmutil refused the exclusion (item 10), local snapshots of the disk, agent client transcripts that quoted tool output, findings or loot, and anything exported by hand. Rendered reports under `reports/<engagement>/` are the operator's deliverable; close leaves them and names the folder.
9. **The chain is kept.** It still names every target, decision and signer after the shred, with the plaintext hash of every piece of evidence. That is the accountability record, by design.
10. **Backups are kept out, and doctor checks.** Making an engagement's key excludes the sealed store, and the file custody key encryption key when its file exists, from Time Machine (`tmutil addexclusion`), whether the first run makes the key under file custody or `knight evidence migrate` makes it; the migration excludes them again. An exclusion tmutil refuses is recorded in the `evidence_key` entry as `not_excluded`, and close names those backups as a step by hand. The store's folder name keeps Spotlight out. `knight doctor` reports the custody kind (a warning for file custody), whether Time Machine copies the store or that key, whether a local snapshot predates a migration, and which engagements are not yet sealed. Off macOS it says it cannot tell whether a backup copies the store.

## Alternatives considered

**A hold flag the operator sets and clears.** The operator could forget to set it, and a file can be deleted. Holds come from the chain's own entries, and only a signed entry clears one.

**Delete first, then write the entry.** A crash between them would leave an engagement half purged with nothing saying so. The entry first, with the root destroyed as the first row, means a cut-short close is visible and finished by running it again.

**Purge the rendered reports at close.** A report is signed and meant to leave the machine; deleting the local copy would not reach the copies sent. Close names the folder and leaves it to the operator.

**A minimum retention period now.** No figure has been set, and a default would be a guess. The close time in the chain lets a later rule be checked.

## Consequences

- An engagement with any `target_caused` refusal in its chain needs a signed release before it can close, which on the lab is most engagements.
- Close prints what it cannot reach, and the operator deletes those copies by hand.
- A retention rule, the auditor's escrow key and a final anchored checkpoint can be added as new preconditions and rows without changing the order of the purge.
- Slice 2.3 adds its rows (payload store, queue rows, logs) to the purge list.
