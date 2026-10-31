# 0021: Approval/2: approvals, batches, standing entries and plan candidates bind exec_sha256, one hash over what a call runs

Status: proposed, 2026-10-30. Items 1 to 7 are built in slice 3.4, pull request 1. Pull request 2 of the slice adds an expiry to each standing entry with the engagement window's end as its ceiling, the `max_output_mb` catalog key in place of the output cap constant, a file of golden hashes for every current profile, and `artifact_proofs` on the scope's list of harness-only fields, and amends this record before it is accepted.

Acronyms: architecture decision record (ADR), Secure Hash Algorithm 256 (SHA-256), JavaScript Object Notation (JSON), open source intelligence (OSINT), Open Policy Agent (OPA).

## Context

Until this record, a per-call approval bound the call's engagement, run, lane, tool, profile, target and `args_sha256`, the hash of the command line the profile builds. A batch approval bound the same per item, a standing approval in the scope matched lane, tool, profile and target, and a plan's claim compared a planned call with its candidate in lane, tool, profile, target and inputs. None of them covered the rest of what decides what a call does: the profile's memory, process and `/tmp` limits, the capabilities it adds, the image it runs, the egress guard's image, and the catalog entry's class, status and never-auto effects. An edit to any of those after the operator signed left the signature valid, so the operator approved one thing and Knight could run another.

The build review ([06-build-review.md](../research/06-build-review.md), the ADR 0021 row) reserved this record for one hash over all of it, bound wherever a signature or a plan names a call.

## Decision

1. **One hash, `exec_sha256`** (`src/knight/binding.py`). It is the SHA-256 of a mapping with `format: knight-exec/1`, encoded as sorted-key compact JSON in UTF-8, the encoding `approval.canonical_bytes` uses. The mapping holds the profile file's exact bytes, comments included; the catalog entry as it bears on the call's profile (class, status, lanes, `isolation_min`, `capabilities_allowed`, whether the profile is one-port, the tool's and the profile's never-auto effects, an OSINT source's egress port); the tool's image and the guard's image, each a digest pin or `build:<folder>@<SHA-256 of every file in the folder>`, read with no build and no Docker daemon; for a profile with no resolve step of its own, the scout lane's nmap profile bytes and its image, since a lab name the call targets is looked up with that list scan in that image, and the lookup runs the profile read once for the hash; the isolation class; the network mode's kind and, for a one-port profile, its port, never the address; the limits the container runs with (memory, processes, processors, `/tmp`, and the output cap, today the 64 MiB constant `container.MAX_OUTPUT`); and the capabilities. Freshness and provenance keys (`last_reviewed`, `notes`, `license`, `upstream`, `origin`, `wrapper`, `code`, `planned_profiles`, `grandfathered`) are left out, so a review bump leaves the hash alone.

2. **Only the harness sets it.** `run._execute` computes it after the argument hash and before both the dry run's return and the gate, and the run record carries it. A caller's `exec_sha256`, `isolation`, `network_mode`, `effective_class` and `artifact_proofs` are dropped first (`run.EXEC_FIELDS`), and `knight gate check` drops and sets the same fields, so the gate never judges a value the caller chose. A call the hash cannot read is refused before the gate. OSINT calls need no approval and carry no hash.

3. **Per-call approvals bind it.** `exec_sha256` joins `approval.BOUND` and `approval.REQUIRED`, so the signature covers it and verify compares it with the call. The gate's `signed` rule needs it non-empty and equal to the call's. `knight approve --call` fills it from a dry run of the call and refuses a call file whose value differs. Since the hash comes from that dry run, `knight approve --call` also refuses a call the harness would refuse to run: a grandfathered tool, and a profile with no file.

4. **Batches are `knight-batch-approval/2`.** Each item binds the `exec_sha256` a dry run of its call sets, and each expanded per-call approval carries it. Format 1 is refused with "sign the plan again with knight approve --plan".

5. **Candidates and claims.** `plan.make` records the hash of each candidate's call by job key as a recorded input, covered by the plan hash, and each candidate row carries it. The claim compares a planned call with its candidate in `decision.COMPARED` (lane, tool, profile, target, inputs and `exec_sha256`). The call's hash is the one the harness has just computed, so the claim is a recompute: an edit since planning refuses the call with "plan again", as a claim refusal that neither the run credential nor the injection pause counts ([decision 0039](0039-failure-classes.md)). It is asked before the call's approval or batch item is compared, so a planned call signed or batched before the edit gets the same refusal. `plan.preflight` asks the gate with the candidate's hash, so a candidate a standing entry covers is not listed as waiting for a signature.

6. **Standing entries bind it.** Each standing entry in the signed scope names the `exec_sha256` of what it covers (64 lower-case hexadecimal characters, required by the scope schema) and may name a `subject_kind`, `host` by default. The gate's `standing_ok` matches both. A scope with an entry that names no hash is refused for every call at every autonomy level until each entry lists it and the scope is signed again (`standing_unbound`). `knight tools list` prints an `exec_sha256` line, and `--json` an `exec_sha256` key, for each runnable profile of a tool off the catalog's grandfather list and outside the osint lane; a profile that cannot hash without inputs gets no hash and a line saying why. No exploit class or capture class profile has a file yet, so no standing entry can name a printed hash until one does. A scope lists one entry per lane, tool, profile and hash, as many as it needs.

7. **Nothing migrates.** An approval signed before this record names no hash and the gate refuses it; it lived 30 minutes at most. A format 1 batch, a scope with a standing entry without a hash, and a plan recorded before candidates carried hashes are refused, each with the step that replaces it: sign again, re-sign the scope, plan again.

## Alternatives considered

**Bind the image id a build produces.** Why not: the id exists only after a build, which today comes after the gate says yes, and it differs between daemons. Hashing the folder Knight builds from, or the digest pin, names the image before any build. Slice 3.3 records the image id in the run record after the build.

**Bind each member as its own approval field.** Why not: every new member would change the approval format, the gate rule and the scope schema again. One hash with a `format` member changes once, and a later shape never hashes to the same value.

**Hash the parsed profile instead of its bytes.** Why not: it would let a comment-only edit keep approvals, at the cost of normalization code in a security module and a second reading that could disagree with the one the harness runs. The owner accepted that a comment-only edit ends approvals.

**Ignore a standing entry with no hash instead of refusing the scope.** Why not: the entry would be dead without anyone being told, and an operator would read a scope that covers less than it says.

**Migrate old approvals, batches and plans.** Why not: an approval lives 30 minutes at most and a batch the same, so there is little to keep, and a migration would sign for the operator a hash they never saw.

**Key the candidates' hashes by lane, tool and profile.** Why not: a one-port profile's hash holds its port, so one profile can have several hashes. The job key is unique and fixes everything that bears on the hash.

## Consequences

- An edit to a profile, the catalog entry as it bears on the call, the images, the limits or the capabilities after signing refuses the call; the operator signs again, plans again or re-signs the scope. A comment-only edit to a profile file does the same, since the file's exact bytes are hashed.
- A `last_reviewed` bump, or any other freshness or provenance key, leaves every hash and every approval as it was.
- The hash is per machine. It holds the isolation class and network mode kind, which the harness picks from the host once slice 3.3 adds them, and the build folders of this checkout. A scope used on two hosts needs one standing entry per hash, and a plan's recorded hashes are those of the machine that made it; `plan check` replays them from the record.
- The hash covers what Knight can name before a build. What a build fetches while it runs, the image id it produces, the Docker engine and runtime, Knight's own code and the OPA binary are outside it ([LIMITATIONS.md](../../LIMITATIONS.md)).
- The client's record of standing approvals, which slice 3A designs, leaves `exec_sha256` out of what it binds, so an image edit will never need a new record from the client.
- A passkey assertion covers the same canonical bytes as the ed25519 signature, so it covers the hash too ([decision 0013](0013-passkey-approvals.md), note of 2026-10-30). Nothing in how either is signed or verified changes.
- Scopes with standing entries need re-signing. The example scope and the injection suite's scope list none, so neither needed a new signature.

## Owner decisions, 2026-10-30

1. The standing entry expiry moves to pull request 2 of the slice, with the window's end as its ceiling.
2. A scope with a standing entry that names no hash is refused until it is re-signed.
3. One standing entry per host is accepted where the hash differs between hosts.
4. A comment-only profile edit ends approvals, and approvals from before this record are refused.
5. The client's record binds no `exec_sha256` and no expiry.

## Notes

- Note, 2026-10-31: slice 3.3 pull request 1 settled where the isolation class and the network mode kind in `exec_sha256` come from, which the third consequence above left to the harness. The class is the profile's own `isolation` key (`runc` when it names none), hashed as the profile gave it (`binding.py`). The network mode kind is fixed at `guarded` (`binding.NETWORK_MODE`), because every tool container the run loop starts is behind a guard. Neither is picked from the host, so the hash differs between hosts only through the build folders of the checkout. The one-standing-entry-per-host decision above stands for that reason.
