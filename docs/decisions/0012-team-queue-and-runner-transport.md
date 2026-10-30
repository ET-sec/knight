# 0012: Team mode job queue in Postgres, runners that only pull, and mutual TLS on every hop

Status: accepted, 2026-10-14. Design only: no team mode queue, runner, transport or watcher is built. The open questions at the end are things to verify, and none of them is a claim.

Acronyms: Transport Layer Security (TLS), mutual Transport Layer Security (mTLS), elliptic curve Diffie-Hellman ephemeral (ECDHE), Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM), Secure Hash Algorithm (SHA), Hypertext Transfer Protocol Secure (HTTPS), Secure Production Identity Framework for Everyone (SPIFFE), SPIFFE Runtime Environment (SPIRE), SPIFFE Verifiable Identity Document (SVID), Open Policy Agent (OPA), identifier (ID), pull request (PR), application programming interface (API).

## Context

[Decision 0011](0011-editions-one-package-three-modes.md) starts team mode now as Track B. Team mode puts the control plane and the runners on separate machines, which opens questions solo mode never faced: how jobs reach runners, how runners prove who they are, how traffic between Knight's parts is protected, and what an attacker gets by taking over the part that hands out jobs.

Some of this is already settled. [Architecture section 8](../architecture.md#job-queue-and-caching) says runners pull from a Postgres table with `SELECT ... FOR UPDATE SKIP LOCKED` and that Redis is not used. [Section 19](../architecture.md#how-knights-own-parts-talk) says runners reach the control plane by HTTPS long polling over mTLS and never accept inbound connections. In solo mode, `knight run --calls` already starts calls in plan rank order from an in-process priority queue, and a decoy stops its lane at once (built and tested). This record fixes the rest for team mode, from the owner's direction of 2026-10-14.

## Decision

### Queue

1. **Postgres is the queue.** Jobs are rows in a `jobs` table in the same database as the audit chain. A claim is one transaction: select the next queued job with `FOR UPDATE SKIP LOCKED`, mark it claimed with the runner's identity and a lease expiry, commit. Each job goes to exactly one runner, and the queue survives a restart. No Redis and no message broker; one is added only if a measured load test shows Postgres polling as the bottleneck.
2. **Claims follow plan rank.** The claim query orders by the plan's `rank` (1 first), then unranked jobs in the order they were queued, then the job ID, the same order the solo runner uses. With several runners, two jobs can be claimed in the same instant, so rank decides the order jobs start and says nothing about the order they finish.
3. **Stop signals come before rank.** A lane stop (from a decoy, a halt or a failed check) marks the lane stopped in the database. The claim query skips jobs in a stopped lane, those jobs are refused with the reason, and runners holding a job in that lane are told to stop it on their next poll. A halt stops every lane.
4. **The queue is bounded and refuses.** Each engagement has a cap on queued jobs. A job that would go past the cap is refused at enqueue time, with the reason written to the audit chain. The queue never drops a job silently. Per-target and per-engagement rate limits stay where they are today, in the gate inputs and the egress layer.
5. **Leases expire.** A runner that dies stops renewing its lease. When the lease runs out, the job goes back to queued and passes through the gate again before any runner starts it. A job is never marked done without a finished entry in the audit chain.

### Runners

6. **Runners only pull.** A runner opens every connection itself and listens on no port. It asks the control plane for work over HTTPS with mTLS, and the control plane runs the claim query for it. Runners hold no database credentials.
7. **Runners prove who they are with short-lived certificates.** Each runner and each lane run gets a SPIFFE ID from SPIRE, carried in an X.509 SVID that expires in minutes. No shared secrets or long-lived API keys between Knight's parts.
8. **The runner asks the gate itself.** Before it starts a tool, the runner's harness verifies the scope signature and asks the gate about that exact call, with its own clock, the same way solo mode does today. It never trusts an "allowed" flag from the control plane.

### Transport

9. **Every hop is TLS 1.3 with mutual authentication.** That covers runner to control plane, control plane to Postgres, every component to Vault, Keycloak and the SPIRE server, and remote lanes to their tool servers. TLS 1.2 and earlier are refused.
10. **Forward secrecy on every connection.** Key exchange is ephemeral, so a stolen long-term key cannot decrypt recorded traffic. The X25519 group (ECDHE over Curve25519) is the baseline.
11. **Post-quantum hybrid key exchange is required.** Each endpoint offers the hybrid group X25519MLKEM768 first, which combines X25519 with ML-KEM-768, so recorded traffic stays protected if either part is later broken. The group each hop negotiates is logged. A hop that can only do X25519 is listed as an open question until it is fixed, and it does not count as meeting this record.
12. **Hashes.** SHA-256 and SHA-384 in certificate signatures and the TLS 1.3 cipher suites are sufficient. SHA-3 is not required.
13. **Data at rest uses envelope encryption.** Each engagement gets its own data key, which encrypts evidence and loot. Vault's transit engine wraps the data key in team mode, and the operating system keychain wraps it in solo mode. Destroying the wrapped key at the end of retention makes the engagement's data unreadable (crypto shredding). Transport encryption and encryption at rest are both required; neither stands in for the other.

### What a compromised dispatcher can do

The dispatcher is the control plane code that hands out jobs. If an attacker takes it over, the design limits them to reordering, delaying or dropping work that was already approved.

| An attacker holding the dispatcher tries to | What stops it |
|---------------------------------------------|---------------|
| Send a runner a call the scope does not allow | The runner's harness verifies the scope signature and asks the gate on every call (point 8) |
| Start an exploit step nobody approved | Exploit-class steps need an approval signed by a person; the dispatcher holds no signing key, and nonces are single use |
| Reach a host other than the approved one | Each tool room has its own firewall, opened only to the address the gate approved for that call |
| Replay a finished job | Job IDs and approval nonces are spent once; a replayed call is refused and recorded |
| Hide what it did | An independent watcher, running under its own identity with read access only, compares the audit chain with the approved plan. A call that is missing from the plan, or approved work that never ran before the window closed, raises an alert, and the watcher can halt the engagement |

Reordering and dropping remain possible. The watcher makes them visible after the fact and cannot prevent them.

## Alternatives considered

**Redis or a message broker for the queue.** Why not: a second stateful system to secure, back up and keep consistent with the audit chain, for a workload of a few decisions per second ([architecture section 18](../architecture.md#18-scale)). Postgres already gives transactions, so a claim and its audit entry commit together. A broker comes back only if a load test measures the need.

**Pushing jobs to runners.** Why not: every runner would need an open inbound port, which is one more thing to attack on a machine that sits next to the targets.

**Runners that query Postgres directly.** Why not: every runner would hold database credentials, and one stolen runner could read or change every engagement's rows. Going through the control plane keeps the database reachable from one place.

**TLS 1.2 kept for older clients.** Why not: TLS 1.2 allows key exchange without forward secrecy and a longer list of weak options to configure away. Every part is under Knight's control, so there is no old client to support.

**X25519 alone, no post-quantum hybrid.** Why not: Knight traffic carries client evidence and loot, and an attacker who records it today could decrypt it later if X25519 falls. The hybrid group adds a little over 2 kilobytes to each handshake (an ML-KEM-768 public key one way and a ciphertext the other) and keeps X25519 as one of its two parts.

**SHA-3.** Why not: SHA-256 and SHA-384 have no known practical weakness for these uses, and every TLS 1.3 library supports them.

## Consequences

- The gate runs on every runner in team mode, so each runner needs OPA, the policy bundle and the signed scope. The policy hash goes in every run record, as in solo mode.
- The watcher is a new component with its own identity, kept apart from the control plane so one compromise does not reach both.
- A runner's clock matters to the gate. Runners need time synchronization, and the gate refuses work when a runner's clock drifts past a limit set in config.
- Any capacity figure for team mode waits for a measured load test.
- Track B on the test instance starts with the open questions below. Each one is answered by a test or a recorded check before the matching part is built.

## Open questions

These are to verify. None is claimed.

1. **arm64 images.** Whether arm64 builds exist, at pinnable digests, for every image Track B needs on the test instance: Postgres 16, HashiCorp Vault, Keycloak, the SPIRE server and agent, OPA, the egress proxy, and each tool image (nmap first). Any image without one has to be built and signed by Knight or replaced.
2. **Hybrid group support in the Postgres path.** Which Postgres server builds and which client libraries (libpq under psycopg, and any pure Python driver considered) can negotiate X25519MLKEM768 on arm64, which TLS library version each links, and whether both ends expose a setting to require it.
3. **Hybrid group support elsewhere.** The same check for Vault, Keycloak (Java runtime), SPIRE (Go runtime), the egress proxy and the runner's HTTPS client.
4. **Claim throughput.** How many runners one Postgres instance on the test instance serves before claims slow down, from a load test.
5. **Lease length.** How long a lease lasts, and how a job that reached a target before its runner died is handled, so a lease expiry never runs a scan twice against a fragile target without a record of the first attempt.
6. **Where the watcher runs** so that a compromise of the control plane host does not also reach it.
7. **The queue cap.** The default size, and how the refusal shows up for the operator.

## Notes

- 2026-10-30: item 13 is amended by [decision 0022](0022-evidence-sealed-per-engagement.md). In solo mode the engagement's root is wrapped under passphrase or file custody instead of the operating system keychain, and writers hold a public key that cannot read evidence back instead of the data key. Team mode keeps Vault's transit engine in its design; it is not built.
