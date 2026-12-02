# Architecture decision records

Each file records one decision: the context, what was decided, the alternatives considered and why they lost, and the consequences. A decision is changed by adding a new record that supersedes the old one, never by editing history. A factual correction that leaves the decision unchanged is added as a dated note in the record's Notes section.

Acronyms: architecture decision record (ADR), application programming interface (API), open source intelligence (OSINT), Open Policy Agent (OPA), software development kit (SDK), Transport Layer Security (TLS), Domain Name System (DNS), Hypertext Transfer Protocol Secure (HTTPS), DNS over HTTPS (DoH), Internet Protocol version 4 (IPv4), Internet Protocol version 6 (IPv6), Secure Hash Algorithm 1 (SHA-1), continuous integration (CI), Module-Lattice Key Encapsulation Mechanism (ML-KEM).

| # | Decision | Status |
|---|----------|--------|
| [0001](0001-own-harness.md) | Knight runs its own harness on standard parts; no framework or assistant runtime executes tools | Accepted |
| [0002](0002-planner-framework.md) | LangGraph for planner state and checkpoints, with no tools bound | Accepted |
| [0003](0003-policy-engine.md) | OPA for the policy gate | Accepted |
| [0004](0004-database.md) | One Postgres database with JSONB, pgvector available but unused for prose in v1 | Accepted |
| [0005](0005-no-model-router.md) | Provider SDKs plus one OpenAI-compatible endpoint, no model router | Accepted |
| [0006](0006-solo-and-team-modes.md) | Two modes, solo and team, and no enterprise mode | Accepted; "no enterprise mode" superseded by 0011 |
| [0007](0007-rootless-containers.md) | Rootless containers by default, Kubernetes for team mode only | Accepted; Helm chart moved to enterprise mode by 0011 |
| [0008](0008-no-master-override.md) | No universal override key or passkey | Accepted |
| [0009](0009-telemetry.md) | OpenTelemetry spans to local JSONL, optional backends, a separate audit chain | Accepted |
| [0010](0010-deterministic-selector.md) | A deterministic selector picks the next job; the model only advises | Accepted |
| [0011](0011-editions-one-package-three-modes.md) | One package with three setup modes (solo, team, enterprise), with team and enterprise built alongside the core as Track B | Accepted, design only |
| [0012](0012-team-queue-and-runner-transport.md) | Team mode job queue in Postgres, runners that only pull, mutual TLS on every hop | Accepted, design only; item 13 amended by 0022 |
| [0013](0013-passkey-approvals.md) | Passkeys for scopes and approvals: optional and recommended in solo and team mode, device-bound and required in enterprise mode | Accepted, built; note of 2026-11-04 for slice 2.3 pull request 2 |
| [0014](0014-proof-of-authorization.md) | Proof of authorization from the target's owner: a DNS record checked through several resolvers, an optional client co-signature, and a contact check | Accepted, built; items 1 and 9 superseded in part by 0030; the recheck bound holds across a re-sign since 2026-11-05 (note of that date) |
| [0015](0015-pluggable-signers.md) | What signs becomes a plug-in (Vault and OpenBao Transit, cloud key services, TPM keys; push on hold), with a phishing-resistant method required for exploit approvals in enterprise mode by default | Accepted, design only |
| [0016](0016-injection-suite.md) | An adaptive injection suite and a hostile lab measure the M2 exit, and repeated refusals pause the run | Proposed, built |
| [0017](0017-model-providers-and-advisor.md) | Model providers by mode with a local default (Ollama for solo, vLLM for team and enterprise), pinned models, a recommended local model list Knight never downloads on its own, rule-based Skeptic and Defender notes, and `knight plan --estimate` | Accepted, design only; note of 2026-12-01 for M5 pull request 3 |
| [0018](0018-osint-lane.md) | An organization-level OSINT lane: typed subjects with no person type, sources and subjects listed in the signed scope, personal data redacted at parse time, no breach data, verifying a found secret is a never-auto step, findings stay candidates until signed into scope | Accepted, design only; note of 2026-11-06 for GA-297 pull request 1; note of 2026-11-06 for GA-297 pull request 2 |
| [0019](0019-finding-record.md) | One finding record with a stable id; a finding starts as a candidate from a scanner, only the verifier makes it verified after a second tool reproduces it, and the verifier or the signed tester of record drops it, with state read from the audit chain | Proposed, partly built |
| [0020](0020-knight-re-confined-vm.md) | Artifact calls run only in knight-re, a Knight-only Lima VM confined from the Mac's side: a macOS sandbox profile around the whole limactl tree, two layers against guest listeners, doctor checks the live host agent, recreated never repaired | Proposed, slice 3.1 built; the gate's isolation classes built in slice 3.3 |
| [0021](0021-approval-2.md) | Approvals, batches (format 2), standing entries and plan candidates bind `exec_sha256`, one hash over the profile bytes, catalog entry, images, isolation, network mode, limits and capabilities of a call, known before any build; a claim recomputes it, and nothing older migrates | Accepted, built |
| [0022](0022-evidence-sealed-per-engagement.md) | Evidence is sealed to a key of each engagement's own: one root per engagement wrapped under passphrase or file custody, hybrid ML-KEM-768 with X25519 by default, writers hold only a writer card that cannot read evidence back, one reader, keyed names, and `knight evidence migrate` for the plaintext written before | Proposed, slice 2.1 built; note of 2026-11-04 for slice 2.3 pull request 2; note of 2026-11-06 for GA-297 pull request 1; note of 2026-11-13 for row X8; note of 2026-11-15 on core dumps piped to a collector; note of 2026-11-16 for row X8.15 |
| [0023](0023-network-modes.md) | Network modes for tool containers: a guarded resolve open only to Docker's resolver on the lab, and names off the lab looked up by the harness over DNS over HTTPS through the configured resolvers, never in a container, in both address families, a call connecting over the family it names where its network and this machine give a path ([decision 0042](0042-ipv6-reach.md)) | Proposed, slice 3.2 and slice 3.3 pull request 1 built; notes of 2026-11-01 for slice 3.7a pull requests 1 and 2 |
| [0030](0030-authority-and-policy.md) | The owner's proof opens call classes by its strength: a validated zone, a proof tied to the address and a private range's attestation open every class; a zone signed with SHA-1, an unsigned zone, the file on one host and a proof with no strength open recon and scan only. `internal` mode reaches the free ranges (the private ranges and the administrator's IPv4 and IPv6 ranges) with no proof and needs the owner's proof outside them, and the never-connect list applies in every mode. The owner's record binds the client's choices in the rules of engagement (autonomy, standing approvals, capture, allowed techniques, recheck interval of at most 15 minutes), and letter mode runs only while a phone callback record signed into the audit chain confirms the signer's authority | Accepted, slice 3A steps 5, 6 and 8 to 10 built; IPv6 administrator ranges since slice 3.7a pull request 2 (note of 2026-11-01); the phone callback's personal fields sealed under the engagement key since slice 3A pull request 3 (note of 2026-11-02); a re-sign outside letter mode leaves no running proof unchecked since 2026-11-05 (note of that date) |
| [0033](0033-legal-hold-close-and-backups.md) | A legal hold set by the audit chain and lifted only by a signed release, a signed `knight engagement close` that writes a fact and then shreds the engagement's key and stores, a list of what close cannot reach, and the store kept out of Time Machine | Proposed, slice 2.1 built; note of 2026-11-04 for slice 2.3 pull request 2 |
| [0037](0037-capture-witness.md) | An independent packet capture witnesses the lab tests: a root tcpdump on the CI runner's own network namespace, outside every container and outside Knight's code, judged against the verified chain per call, with the halt timed from the capture, two controls and stated limits | Accepted, slice 1.8 built; the full snap length and the canary marker check with its third control since M5 (note of 2026-11-09); the snap length back at 128 bytes and the third control by address until full capture (note of 2026-11-14) |
| [0039](0039-failure-classes.md) | Every refusal names its failure class, one of nine from the system design with two reserved and one not yet written; the run credential and the injection pause count only by it, and a gate error is infrastructure only when a pinned health question fails too | Proposed, slice 1.6 built; note of 2026-11-13 for row X8; note of 2026-11-16 for row X8.15 |
| [0041](0041-framed-output-sha256-inputs-and-bake.md) | Tool output crosses into the harness in checked frames bounded per call, `sha256` inputs are pinned by hash, and images on knight-re are baked from COPY only Dockerfiles | Proposed, slice 3.6 pull requests 1 and 2 built; notes of 2026-11-04, 2026-11-05 and 2026-11-06 |
| [0042](0042-ipv6-reach.md) | A family 6 call connects over IPv6 where its network and this machine give it a path, and is recorded untested where they do not; the egress guard checks its route to the one address, admits Neighbor Discovery only at hop limit 255 and drops routing headers, IPv4 source routes and redirects, and a daemon without IPv6 keeps every IPv4 call running | Proposed, slice 3.7a pull request 2 built |
| [0043](0043-credential-broker.md) | A source's API key goes to a broker of Knight's own, in its own container inside the call's guard network namespace: the key arrives once on standard input, the pipe stays the call's live channel, the broker adds the key to the exact `GET` paths the profile names and puts its counts in the chain, and the key is sealed per engagement and source under the writer card | Proposed, GA-297 pull requests 1 and 2 built |
| [0045](0045-ai-1-and-mcp-1-rule-sets.md) | Rule sets `ai-1` and `mcp-1`, chosen with `knight plan --rules`, plan what `web-1` plans, the agent fingerprint probe, garak's fixed probes on each listed ai endpoint or mcp-scan's inspect of each listed Model Context Protocol server, under a failure cap and with a hypothesis on each new candidate; a found endpoint is a skipped note, no exploit candidate is planned, and the advisor is refused under both | Proposed, M5 pull request 8 built |

## Format

```
# NNNN: Decision in sentence case

Status: proposed | accepted | superseded by NNNN, date

## Context
## Decision
## Alternatives considered
## Consequences
## Notes (optional, dated corrections)
```

Related documents: [architecture.md](../architecture.md), [roadmap.md](../roadmap.md), [models.md](../models.md).
