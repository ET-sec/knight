# 07: Editions and security, plan of record

Agentic workflows for red teaming, safely.

Acronyms: Open Policy Agent (OPA), Open Security Controls Assessment Language (OSCAL), National Institute of Standards and Technology (NIST), Special Publication (SP), Cybersecurity Framework (CSF), Cybersecurity White Paper (CSWP), Open Worldwide Application Security Project (OWASP), OWASP Agentic Security Initiative (ASI), large language model (LLM), artificial intelligence (AI), MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS), adversarial machine learning (AML) as the prefix of ATLAS ids, Supply-chain Levels for Software Artifacts (SLSA), Knight (KN) as the prefix of control ids, toxic combination (TC), identifier (ID), Transport Layer Security (TLS), mutual TLS (mTLS), round-trip time (RTT), Module-Lattice-Based Digital Signature Algorithm (ML-DSA), Elliptic Curve Diffie-Hellman (ECDH), Secure Hash Algorithm (SHA), Advanced Encryption Standard in Galois/Counter Mode (AES-GCM), key encryption key (KEK), key management service (KMS), hardware security module (HSM), Trusted Platform Module (TPM), certificate authority (CA), Federal Information Processing Standards (FIPS), Commercial National Security Algorithm Suite (CNSA), Dead Simple Signing Envelope (DSSE), Concise Binary Object Representation (CBOR), JavaScript Object Notation (JSON), universally unique identifier (UUID), Secure Production Identity Framework for Everyone (SPIFFE), SPIFFE Runtime Environment (SPIRE), SPIFFE Verifiable Identity Document (SVID), OpenID Connect (OIDC), Demonstrating Proof of Possession (DPoP), System for Cross-domain Identity Management (SCIM), Continuous Access Evaluation Profile (CAEP), identity provider (IdP), Fast Identity Online (FIDO), FIDO Metadata Service version 3 (MDS3), Client to Authenticator Protocol 2 (CTAP2), DNS Security Extensions (DNSSEC), DNS over HTTPS (DoH), text record (TXT), Registration Data Access Protocol (RDAP), Asia-Pacific Network Information Centre (APNIC), Hypertext Transfer Protocol (HTTP), HTTP Secure (HTTPS), gRPC Remote Procedure Calls (gRPC), application programming interface (API), command line interface (CLI), operating system (OS), virtual machine (VM), Kernel-based Virtual Machine (KVM), non-volatile (NV), Pod Security Admission (PSA), Oracle Cloud Infrastructure (OCI), Model Context Protocol (MCP), policy decision point (PDP), reverse engineering (RE), open source intelligence (OSINT), Zed Attack Proxy (ZAP), continuous integration (CI), security information and event management (SIEM), Open Cybersecurity Schema Framework (OCSF), recovery point objective (RPO), recovery time objective (RTO), software bill of materials (SBOM), machine learning (ML), Software Package Data Exchange (SPDX), Common Security Advisory Framework (CSAF), Open Source Vulnerabilities (OSV), The Update Framework (TUF), Open Source Project Security (OSPS), OWASP Application Security Verification Standard (ASVS), System and Organization Controls 2 (SOC 2), International Organization for Standardization (ISO), International Electrotechnical Commission (IEC), Federal Risk and Authorization Management Program (FedRAMP), European Union Cyber Resilience Act (CRA), Control Overlays for Securing AI Systems (COSIS), Payment Card Industry Data Security Standard (PCI DSS), Gramm-Leach-Bliley Act (GLBA), New York State Department of Financial Services (NYDFS), New York Codes, Rules and Regulations (NYCRR), Digital Operational Resilience Act (DORA), threat-led penetration testing (TLPT), Health Insurance Portability and Accountability Act (HIPAA), Health Information Trust Alliance (HITRUST), Cybersecurity Maturity Model Certification (CMMC), Department of Defense (DoD), Chief Information Officer (CIO), Code of Federal Regulations (CFR), Defense Federal Acquisition Regulation Supplement (DFARS), controlled unclassified information (CUI), Request for Comments (RFC).

## Purpose

Knight ships as one package, `knightsec`, with three setup modes: solo, team and enterprise ([decision 0011](../decisions/0011-editions-one-package-three-modes.md)). This document sets the security bar for all three and is the plan of record for building them. Only solo has code today.

A government edition comes much later. It will be configuration of this same gated package, never an ungated build ([decision 0008](../decisions/0008-no-master-override.md)), and it is not researched here. This plan only keeps its two seams open: the authority source and the crypto provider.

Inputs, all from 2026-10-22 at main `6404559`:

- Two designs: the edition security architecture and the scoped agent model.
- Four attack rounds against them (insider, hijacked agent, supply chain, infrastructure): 91 attacks, 16 critical, 34 high, 34 medium, 7 low.
- A framework sweep against current catalogs (section 12) and a read of the code.

Every critical and high attack is fixed here. Medium and low attacks are fixed where the fix is cheap, and the rest are residual risks in section 12. The companion [06-build-review.md](06-build-review.md) holds decision records 0020 to 0025, so new records here start at 0026.

States: **built** (code on main, test passes in CI), **designed** (in an accepted record or in 06, no code), **new** (proposed here). Editions: S solo, T team, E enterprise.

## What this adds

- **Editions fail closed.** Team and enterprise refuse to start until their parts exist. Today `mode = "team"` runs solo behavior and doctor says OK.
- **Every agent holds a signed grant** in read, write and exploit tiers, checked by the gate on every call. Widening rides the existing batch touch, and the orchestrator computes each agent's reach and refuses toxic combinations before work starts.
- **Authority stops resting on the operator's word.** Attested ranges, operator-chosen resolvers and free-text internal approvers stop counting as proof, and every resolved address must sit in a signed range.
- **Two people for exploit work and for any scope change that widens anything**, with approvers bound to real people and approvals made in a Knight client that computes what is signed.
- **One trust anchor per solo host** that same-user code cannot write, so an agent client cannot mint its own key, approver, home folder or ledger.
- **Per-engagement encryption with custody that can destroy keys**, loot as handles, and a shred that keeps the accountability record.
- **TLS 1.3 with mutual authentication and X25519MLKEM768 on every hop**, and halt as a signed lease, so a partition or a silent control plane stops work.
- **126 controls with stable ids, tests and mappings** (25 built today), generated into an OSCAL component definition that CI keeps true.

## Editions at a glance

| | Solo | Team | Enterprise |
|---|---|---|---|
| Runs as | One host. Exploit-capable scopes need the hardened layout: a `_knight` service user owns state | Docker Compose: control plane, Postgres 18, OpenBao or Vault, Keycloak, SPIRE, pull-only runners | Helm on Kubernetes, replicated, client IdP and SIEM plug-ins |
| Identity | OS account plus a signer; a root-owned anchor pins the operator key and approvers | Keycloak OIDC, passkeys for approvers, a roster signed by policy admins; SPIRE SVIDs for workloads | Keycloak brokered to Okta or Entra, SCIM and CAEP, attested device-bound passkeys |
| Approvals | Per call or per batch, one-time nonce; a passkey for exploit-capable scopes | Two people for exploit, capture, never-auto and widening scope changes, on by default | Two people always, device-bound, approval client only |
| Transport | No internal hops; one outbound TLS context, hybrid offered, group recorded | TLS 1.3 mTLS on every hop, X25519MLKEM768 first, classical warned | Same, classical refused; SecP256r1MLKEM768 in FIPS mode |
| Data at rest | AES-256-GCM per object under an engagement key; Keychain helper, TPM2 or passphrase-wrapped key | Engagement key in OpenBao or Vault Transit kept out of snapshots, or cloud KMS | KMS or HSM key per engagement, unwrap by an attested workload |
| Audit | Chain with actor, signed checkpoints, RFC 3161 anchor required for gated scopes | Postgres append-only chain, watcher cosigns, witness outside the platform admin | Adds object lock and OCSF export to Splunk, Sentinel, Security Lake |
| Isolation | Hardened `runc`; `gvisor` in the `knight-re` VM ([06](06-build-review.md)) | Runner hosts with gVisor; VM tier on KVM hosts later | PSA restricted, gVisor or Kata RuntimeClass, admission control |
| Plug-ins | Core tier; signed data-only packs, parsers out of process | Same | Adds read-only Splunk, Sentinel, Falcon and Okta packs |
| Crypto provider | `default` (pyca/cryptography) | `default` | `default` or `fips` |

## Scoped agents

One model acts today: the advisor, once per `knight plan`. The loop, reader, verifier, reporter and reverse engineering agents get roles now, so each starts narrow.

| Role | May act in | Network | Never |
|---|---|---|---|
| `lane_worker` | Its lane's catalog classes | One approved address and port | Holds keys or the Docker socket |
| `advisor` | Proposals by reference | Model broker | Sees hosts, scope or loot |
| `loop_controller`, `reader`, `report_writer` (planned) | Children's grants; enums; the report | None, local broker | Writes facts or widens itself |
| `verifier` (M3) | recon, scan, verify | The finding's address | Exploits without a signature |
| `re_dynamic` (Track C) | analyze, `artifact_exec` | None, in `knight-re` | Requests widening |
| `watcher` | Halt | None | Writes anything else |
| `agent_client` | read, plan, estimate, propose | Outside Knight | Signs, approves, resumes |

**The grant record.** A grant is a signed record of everything one principal may attempt, in three layers that each narrow the one above: the role ceiling in a new `catalog/agents.yaml`, the engagement grants in the signed scope, and a runtime grant minted per principal per run and renewed with the run credential each minute.

```
grant   = meet( join( meet(ceiling, scope grant, scope limits, plan), verified widenings ),
                administrator caps, ceiling )
expires = earliest of run credential, scope window, widening expiry, batch expiry
```

The outer meet fixes the design's join, which let a widening escape administrator caps. Tiers map onto the existing taxonomy: **read** is recon, scan, analyze and verify; **write** is `data_change` or `export`; **exploit** is exploit, capture, `credential_use`, `privilege_escalation` and `persistence`.

**Enforcement in the gate.** `caller`, `grant`, `origin` and `runtime` sit under `input.harness`, which a call cannot name; an allowlist schema replaces the strip list at [run.py:362](../../src/knight/run.py#L362). The caller comes from the dispatcher slot. A new `granted` rule joins every allow path, the gate rechecks ceiling and caps, effective autonomy is the lowest of scope, grant and administrator levels, and an access policy decision point (PDP) decides model calls, evidence reads, loot use and messages.

**Origin and taint.** Origin is one closed enum shared by Python and Rego. Gated work whose existence, rank or inputs depend on a model reply, a model's message or an agent client gets the never-auto effect `model_proposed`; unknown origins count as model. This fixes the design's mismatch, where the harness said `loop` and the gate listed `loop_model`. Work backed only by facts the target wrote gets `target_claimed`, and corroboration counts only sources the target does not control.

**Escalation.** The harness computes each widening from the gate's `needs_widening` output for one named rank; agent requests are shown and never signed as written.

| Zone | The delta | Approved by |
|---|---|---|
| 1 | Inside the engagement grant | The autonomy level, unless it adds an unlifted never-auto effect |
| 2 | Inside ceiling and scope targets | A signature, in the plan batch |
| 3 | New targets, providers or segments | A re-signed scope, quorum in team and enterprise |
| 4 | Beyond the role ceiling | A reviewed catalog change only |

A gated rank enters a batch only when `--ranks` names it, the item list prints before signing, and pending requests are capped per engagement and role. **Prompt count is unchanged:** one touch per batch.

**Permission graph.** Before work starts the orchestrator builds a graph of principals, sources, sanitizers, stores and sinks from the data the guard and PDP enforce. Sanitizers declare taint per field, and rules run over the transitive closure in CI, at signing, at every mint and in the watcher.

| Rule | Toxic when |
|---|---|
| TC-01 | A path joins private data, untrusted content and an attacker-readable sink the data is not bound to |
| TC-02 | Untrusted content reaches facts, knowledge or memory without a typed sanitizer |
| TC-03, TC-04 | A non-human principal can approve, or any principal can write its own grant's inputs |
| TC-05 | Model output reaches gated work at `autonomous` with `model_proposed` lifted (solo warns) |
| TC-06, TC-07 | Loot reaches a model, or a `local_only` class reaches a hosted sink, the agent client included |
| TC-08, TC-09 | Autonomous gated work without budgets, or a delegated action wider than its parties |
| TC-10, TC-11 | An isolation floor the runner cannot meet, or one principal reaching two engagements |
| TC-12, TC-13 | Gated scoring reads raw content, or the MCP surface lists an authority tool |
| TC-14 | A principal that executes artifacts can request widening |

**Messages, memory and knowledge.** A router in the harness stamps sender and taint, fences strings and spends message ids once; the receiver acts under the meet of its own grant and every sender in its context. Facts come only from deterministic parsers, feed snapshots add only closed fields, and memory reused across engagements is sealed under its origin engagement's key.

**The operator's view.**

```
$ knight agents --engagement lab-001
lane_worker/web/r1/2   runc    recon,scan  address and port   live
advisor/plan-17        broker  proposes    ollama loopback    live
graph check  14 rules, 0 findings
widenings    1 pending: lane_worker/web wants exploit, zap active (zone 2)
```

**Worked example: the advisor proposes ZAP active.** Scope [lab.yaml](../../examples/scope/lab.yaml), target `juice-shop.lab.test`, autonomy `standing`; [tools.yaml](../../catalog/tools.yaml) classes ZAP `active` as exploit with `data_change`, and its profile is assumed landed (M3b).

1. `knight plan` mints grants: the web worker reaches Scrapling `fetch` and ZAP `baseline`. The graph is clean.
2. The advisor proposes ZAP `active` on `web#1`. Taint makes it `model_proposed`; the gate reports a zone 2 widening.
3. A crawled page asked for a scan of 10.0.0.5. Intake drops that proposal and the injection counter rises.
4. `knight approve --plan --ranks 4` prints rank 4's facts, effects and delta, then the advisor's text in a labeled block. One passkey touch signs both.
5. `knight run --calls` mints the widened grant, and the chain records `widening_approved`, `grant_mint`, `approval_spent` and `call` with their actors. A halt revokes both grants.

## Identity and access

**The solo trust anchor.** Today a same-user agent client can make its own key pair, an internal-mode scope, a software authenticator approver and an empty `KNIGHT_HOME`, because the caller chooses `--pub`, `--ledger` and the home folder. Stage 1: a root-owned `/etc/knight/anchor.toml` pins operator key, approvers, attestation roots, state path, resolvers and toolchain hashes, and anything else is refused above recon. Stage 2: a `_knight` service user owns state, keys and Docker behind a peer-checked socket; exploit and capture scopes require it.

| Who | Ed. | Proves identity with | Never |
|---|---|---|---|
| Operator | S T E | Anchored key; OIDC in team | Approves their own request |
| Approver | S T E | Passkey from the roster | Approves a request they made |
| Policy admin | T E | Passkey and IdP role | Approves calls |
| Auditor | T E | OIDC | Reads loot or evidence |
| Platform admin | T E | IdP, just-in-time | Approves or decrypts |
| Break-glass | T E | Two sealed passkeys | Does anything beyond halt and status |

- **Approvers are real people.** A credential enters the roster only through the person's own step-up registration, countersigned by two approvers or policy admins; policy-admin passkeys sign the roster and runners pin it. A person counts once, and the requester is the session subject.
- **What signs.** Only a passkey or FIDO2 assertion signs exploit-capable work. In team and enterprise, gated work is signed only in a Knight approval client that renders the payload and computes the challenge itself, against a dedicated approval host no interface host can claim.
- **Quorum.** Two people approve exploit, capture and never-auto work (team default, enterprise always), and the same quorum covers the first scope and any change that does not narrow every field.
- **Workloads.** SPIRE SVIDs live 15 minutes. Runners verify scope, approvals and DNSSEC chains themselves and exploit jobs carry the watcher's cosignature, so a stolen control-plane token mints nothing. The vault is split by function, and lanes never hold the Workload API.

**Who may be tested.** Proof strength becomes gate input:

| Proof | Strength | Enough for |
|---|---|---|
| TXT record, zone validated from the root, SHA-2 | `validated` | Every class |
| TXT record, SHA-1 or unsigned zone, pinned resolvers agree | `validated_legacy`, `unsigned` | Recon and scan |
| Token served from the resolved address with a valid certificate, or in the reverse zone | `address_bound` | With the above, every class |
| RDAP name match on an attested range | `attested` | Nothing alone |

On main the insider round attested 1.1.1.0/24 as "APNIC Research and Development" and was allowed to scan 1.1.1.1; the table ends that. Resolvers and the CA bundle come from release data. Internal mode covers non-routable and administrator-listed ranges, at most a /22. Every resolved address must sit in a signed range, and metadata addresses are refused.

## Every network hop

Knight's own hops use TLS 1.3 only ([RFC 9846](https://www.rfc-editor.org/rfc/rfc9846)), a full handshake and no 0-RTT, with X25519MLKEM768 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024)) offered first and the group recorded. Authentication stays classical; the hybrid protects recorded traffic. Postgres moves to 18, because 16 cannot offer the hybrid. Built today: OPA, tool, target, relay, authenticator and hosted model hops.

| Hop | Ed. | Protocol | Handshake | Key exchange | Authentication |
|---|---|---|---|---|---|
| CLI to OPA, harness to tool | S T E | Subprocess, argv | None | None | Hash-checked binary; signed result |
| Tool to target | S T E | Target's own | Tool's own | Tool's own | Guard: one address and port |
| Harness to DoH, RDAP | S T E | HTTPS | TLS 1.3 preferred | Hybrid offered | Pinned CA bundle |
| Advisor to Ollama, hosted model | S T E | HTTP loopback, HTTPS | None, TLS 1.3 | None, hybrid | Blob hash; WebPKI |
| Passkey relay, authenticator | S | HTTP loopback, CTAP2 | None | ECDH P-256 | Origin and page token; presence |
| Approval client to approval host | T E | HTTPS | TLS 1.3 | Hybrid | Passkey over the payload |
| Ingress, runners to control plane | T E | HTTPS, long poll | TLS 1.3 mTLS | Hybrid, required in E | SVIDs, DPoP, signed messages |
| Control plane to Postgres 18, vault, SPIRE | T E | TLS, gRPC | TLS 1.3 mTLS | Hybrid | Certificates per role, SVIDs |
| Halt lease to runner | T E | HTTPS, two connections | TLS 1.3 mTLS | Hybrid | Signed lease with epoch |
| Exporters, custody, timestamp authority | S T E | HTTPS | Vendor TLS | Recorded | Federation; only hashes leave for timestamps |

**Halt as a lease.** Runners work only while they hold fresh signed "not halted until T" statements from both the control plane and the watcher, on separate connections. A lapse kills tools and drops guards, so a partition, a reset long poll or a silent control plane stops work. Gated work is never requeued automatically.

## Data and keys

```
engagement KEK  per engagement, in custody, never exported
  wraps DEK     256-bit, stored only wrapped; HKDF-SHA256 per object and per use
audit escrow    per engagement, auditor custody, destroyed when audit retention ends
```

Each object is AES-256-GCM under its own derived key. Evidence leaves the shared folder ([run.py:113-119](../../src/knight/run.py#L113-L119)) for `engagements/<id>/`, and the OSINT key files ([osint.py:103-113](../../src/knight/osint.py#L103-L113)) become derived keys; 06 builds this in Phase 2.

| Custody | Ed. | Where the KEK lives | Shred reaches every copy |
|---|---|---|---|
| `keychain` | S | Keychain through a signed helper | Once snapshots and backups expire |
| `tpm` | S | Sealed to an NV counter that close increments | Yes |
| `passphrase` | S | Random key file wrapped with Argon2id (a Linux test host) | Dated at backup expiry |
| `transit` | T | OpenBao or Vault namespace kept out of snapshots | Yes |
| `kms`, `pkcs11` | T E | Single-region KMS key or HSM key | After every replica is gone |

- **Loot** is detected at parse time; ZAP alert text already carries session values ([findings.py:135](../../src/knight/findings.py#L135)). Everything outside the harness sees handles, and a value reaches only a signed `credential_use` call, by file descriptor.
- **Algorithms.** Signed documents become Dead Simple Signing Envelopes (DSSE); long-lived ones can add ML-DSA-65; a `fips` crypto provider keeps the module swappable.
- **Shred.** Close needs signatures, retention and a final anchored checkpoint, refuses under any legal hold (set automatically by an out-of-scope refusal or incident), and certifies destruction at the last backup's expiry. The chain keeps targets, decisions and signers through audit retention, so a shred cannot erase evidence of misuse.
- **Backups** hold ciphertext and wrapped keys only. Each restore or promotion advances a ledger epoch stored outside the database, voids older approvals and starts halted. Team targets RPO 5 minutes and RTO 4 hours.

## Audit and transparency

- **Integrity.** Entries name their actor. The chain holds halts, so deleting the halt file ([audit.py:181-182](../../src/knight/audit.py#L181-L182)) resumes nothing, and a resume binds the halt it lifts.
- **Witness.** Signed Merkle checkpoints get RFC 3161 tokens at least every 15 minutes for exploit, capture and OSINT scopes, and a stale anchor refuses gated calls. Team witnesses sit outside the platform admin; enterprise adds object lock.
- **SIEM export** in OCSF 1.9.0: gate decisions as API Activity [6003], tool runs as Scan Activity [6007], findings as Vulnerability Finding [2002], grants as User Access Management [3005], with integrity attestations and no loot.
- **For the client.** Close emits a signed run statement; solo reports say "self-attested build".

## Plug-ins and supply chain

| Tier | Signed by | May contain | Never |
|---|---|---|---|
| Core | Knight release | Policy, catalog, parsers, signers, custody, crypto | Changes without a release |
| Verified | A signer in the engagement's `tool_signers` | Data, profiles, images, out-of-process parsers | Rego in the gate |
| Local | The anchored operator key | Same as verified | Runs above `proposed` unpromoted |

- **Gate loading.** `opa eval -d <root>/catalog` loads every Rego file there ([gate.py:67](../../src/knight/gate.py#L67)), so one planted `allow if true` allows everything. The gate moves to a signed bundle with locked roots, no network or environment access, and a scope echo check.
- **What runs is what was signed.** 06's `exec_sha256` binds image, isolation and capabilities; this plan adds scope, policy, resolved addresses and epoch. Guard images run by expected image id.
- **Interpreter.** A launcher checks installed files before Python starts, so a planted `.pth` file stops Knight.
- **Releases** reach SLSA Build L2 at the first release with L3 as target, with a second offline maintainer signature, SBOMs and a signed `do_not_run` list that is read and never auto-installed.

## Threat model additions

Every attack from the four rounds, merged where rounds overlap, plus the framework sweep. Round: I insider, A hijacked agent, S supply chain, F infrastructure, W sweep. Control ids drop `KN-`, and the proving test is the named control's test in section 11. Ids start at T-101 to avoid rows in [threat-model.md](../threat-model.md).

| Id | Threat | Round, severity | Fixed by | State |
|---|---|---|---|---|
| T-101 | Operator attests a victim range from public RDAP | I critical | AUTHZ-05 | new |
| T-102 | Operator-chosen resolvers or CA bundle forge the owner's proof | I critical, S high | AUTHZ-05, NET-03 | new |
| T-103 | Internal mode authorizes any address on free text | I critical | AUTHZ-06 | new |
| T-104 | A tool image resolves names unguarded, toward cloud metadata | S critical | AUTHZ-06, NET-05, APV-07 | new |
| T-105 | One operator signs a scope carrying the whole approval basis | I critical | AUTHZ-09, AUTHZ-08 | new |
| T-106 | Sybil approvers and a requester named in the document | I critical | ID-05, AUTHZ-08 | new |
| T-107 | A same-user agent client builds its own key, approver, home and ledger | A, F critical | MODE-04, MODE-05, ID-01, ID-04 | new |
| T-108 | A planted file in the gate's folder adds rules or scope fields | A, S critical | AUTHZ-02, PLG-01 | new |
| T-109 | A plug-in pack injects gate rules and persists | A critical, S high | PLG-01, PLG-02 | new |
| T-110 | Model-chosen gated work runs under a non-model origin | A critical | AGT-09, AGT-14 | new |
| T-111 | A platform admin holds every team root of trust | I critical | ID-05, WID-05, WID-06, KEY-06, AUD-06 | new, residual |
| T-112 | A stolen control-plane token mints authority | S critical | WID-05, WID-06 | new |
| T-113 | Shredded keys survive in passphrase, TPM, keyring or Keychain copies | F critical | KEY-01, KEY-05 | new |
| T-114 | A pre-shred raft snapshot restores the Transit key | F critical, S high | KEY-06 | new |
| T-115 | Approvers sign something other than what they see | I, A, S high | APV-08, APV-06, NET-07 | new, residual |
| T-116 | Break-glass powers sit outside the gate | I high | AUTHZ-10 | designed |
| T-117 | Loot and data leave through settings the operator signs | I high | DATA-03, DATA-07, LOOT-04 | new |
| T-118 | The chain is truncated before anyone outside sees it | I, S high | AUD-05, AUD-06 | new |
| T-119 | A shred destroys the evidence of misuse | I high | DATA-05, IR-05 | new |
| T-120 | An older or single-signature policy bundle is accepted | I high | AUTHZ-02 | new |
| T-121 | Confused deputy across the message bus | A high | AGT-14 | new |
| T-122 | The permission graph reports clean on toxic setups | A high | AGT-11, AGT-12 | new |
| T-123 | Agent-written widenings ride the one-touch batch | A high | AGT-10, APV-08 | new |
| T-124 | A VM tier mounts home or reaches host loopback | A, F high | ISO-04, ISO-05 | designed |
| T-125 | Raw network capabilities beside the guard defeat egress | A high | NET-05, PLG-03 | designed |
| T-126 | A model-written payload escapes the effect taxonomy | A high | AGT-22 | designed |
| T-127 | A planted guard image disables egress control | S high | PLG-04 | designed |
| T-128 | Environment variables redirect home, TLS trust and Docker | S high | MODE-04, NET-03, PLG-05 | new |
| T-129 | Same-user code deletes pins, chain tail or halt | S high | MODE-05, AUD-05 | new |
| T-130 | A `.pth` file runs before Knight's checks | S high | PLG-05 | new |
| T-131 | A stolen runner certificate claims jobs and lies about isolation | S high | WID-02, LOOT-04 | new |
| T-132 | The watcher has no path to halt anything | F high | AUD-09, NET-08 | new |
| T-133 | A network attacker drops the halt on the long poll | F high | NET-08 | new |
| T-134 | A partition plus a requeue runs one exploit twice | F high | WID-03 | new |
| T-135 | Database failover loses nonce spends | F high | BCP-03, BCP-01 | new |
| T-136 | An old resume lifts a new halt | F high | AUD-04 | new |
| T-137 | Client data in off-host chain copies outlives the shred | F high | DATA-05, AUD-06 | new, residual |
| T-138 | Tenant isolation rests on an application-chosen setting | F high | TEN-01 | new |
| T-139 | A shared runner lets one organization's lane take another's identity | F high | TEN-02, WID-06 | new |
| T-140 | A name is approved, then pointed elsewhere | I medium | APV-07 | new |
| T-141 | A new engagement id resets pins and counters | I medium | TEN-03, MODE-04 | new |
| T-142 | A poisoned feed or a self-corroborating target raises exploit priority | A medium | AGT-09, AGT-15, PLG-07 | new |
| T-143 | A fake or lying model server steers proposals and budgets | A, S medium | AGT-05 | new |
| T-144 | One host or an MCP loop exhausts budgets | A medium | AGT-16, AGT-18 | designed |
| T-145 | A widening join escapes administrator caps | A medium | AGT-07 | new |
| T-146 | Gate input is built from a denylist through writable files | A medium | AUTHZ-02 | new |
| T-147 | The approval binds less than what runs | S medium | APV-07 | new |
| T-148 | Signature or DNSSEC checks downgrade | S medium, I low | APV-07, KEY-03, AUTHZ-05 | new |
| T-149 | SCIM empties a pin and the next scope pins on first use | S medium | ID-06 | designed |
| T-150 | Kubelet exec, ephemeral containers or self-written network policy | S medium | ISO-06, NET-06 | new |
| T-151 | A compromised CI run publishes a release | S medium | SUP-01, SUP-03 | new |
| T-152 | An artifact speaks as the RE agent | S medium | AGT-14 | new |
| T-153 | An agent client sends client data to its own hosted model | S medium | AGT-18 | new |
| T-154 | KMS deletion is cancelled or a replica survives | F medium | KEY-06 | new |
| T-155 | Halt leaks through open flows, grace periods or one-at-a-time drops | F medium | NET-08, ISO-05 | new |
| T-156 | Co-tenants infer targets and prompts | F medium | TEN-03, NET-09 | new |
| T-157 | One client's memory reaches another client's hosted model | F medium | AGT-15 | new |
| T-158 | Keys land in crash dumps or swap | F medium | KEY-05 | new |
| T-159 | Loot in argv or the environment leaks | F medium | LOOT-03 | new |
| T-160 | Time spoofing and enrollment races | F medium | WID-02 | new |
| T-161 | A modified build reports itself as a release; chain growth slows halt | I, A low | AUD-08 | new |
| T-162 | Stub tests mark controls built, and ids collide | S low | DOC-02 | new |
| T-163 | A lane MCP server starts its own requests | S low | PLG-07 | new |
| T-164 | Views mix engagements; Track B shares a kernel with production (2026-10-27: Track B never runs on the production host and waits for the separate Linux host) | F low | DATA-01, MODE-05 | new |
| T-165 | Unbuilt editions run silently as solo | W | MODE-01 | new |
| T-166 | Deleting the halt file resumes an engagement | W | AUD-04 | new |
| T-167 | Profile capabilities reach Docker unchecked | W | PLG-03 | new |
| T-168 | Evidence is plaintext and the OSINT key sits beside its data | W | DATA-01, DATA-02 | designed |
| T-169 | An agent has free rein with no declared reach | W | AGT-06, AGT-07 | new |
| T-170 | One component holds private data, untrusted input and an outside channel | W | AGT-11 | new |
| T-171 | A rogue agent or loop runs unnoticed | W | AUD-09, AGT-16 | designed |
| T-172 | Target text renders as links, or a cloaked finding reaches a client | W | AGT-20, AGT-21 | new |
| T-173 | Components impersonate one another, or static cloud keys leak | W | WID-01, WID-04, WID-07 | designed |
| T-174 | Recorded traffic or long-lived signatures fall to a quantum attacker | W | NET-01, KEY-03 | designed |
| T-175 | Releases carry no signature, SBOM or disclosure path | W | SUP-01, SUP-04, SUP-05 | designed |
| T-176 | Model-facing parts ship without adversarial testing | W | AGT-19 | designed |

## Control catalog

Every control in one table; the control data carries every test and mapping, and the table shows the main ones. Test names drop `test_`; tests for designed and new controls are the ones to write, and "live" tests need Docker or the lab. SP 800-53 ids are control families (AC access, AU audit, IA identification, SC communications, SI integrity); CSF ids are functions (GV, ID, PR, DE, RS, RC). The last column holds ASI ids, LLM 2025 ids with the 2026 id in parentheses, ATLAS ids and SLSA levels.

| Id | Control | Component | State | Verified by | SP 800-53 Rev 5 | CSF 2.0 | Agent, model, supply chain |
|---|---|---|---|---|---|---|---|
| KN-MODE-01 | Unbuilt editions refuse to start; the loader chains each chosen implementation | mode.py | new | team_mode_refuses_until_its_backends_exist | CM-6, CM-8 | PR.PS-01 | - |
| KN-MODE-02 | A root-owned admin file sets a floor the operator can only tighten | passkey.py:554-700 | built | an_administrator_file_anyone_can_write_is_refused | CM-6, AC-6(1) | PR.PS-01 | - |
| KN-MODE-03 | Admin policy holds edition settings, a missing value is the strictest, team code ships as extras, CI tests both implementations | mode.Settings, ci.yml | new | missing_admin_cap_means_ask | CM-6, SA-11 | PR.PS-01 | ASI03 |
| KN-MODE-04 | A root-owned anchor pins key, approvers, roots and state; a differing home, key or ledger is refused above recon | anchor.py | new | relocated_knight_home_is_refused_above_recon | IA-5(2), SI-7 | PR.AA-01 | ASI03, AML.T0108 |
| KN-MODE-05 | A `_knight` service user owns state and Docker; Track B on the shared host stays on lab targets | knightd | new | operator_process_cannot_write_knight_state (live) | AC-6, SC-39 | PR.AA-05 | ASI03, AML.M0032 |
| KN-ID-01 | The operator key is pinned per engagement and held in custody; enterprise refuses a plain key file | scope.py, signer registry | designed | a_new_key_pair_cannot_sign_a_pinned_engagement | IA-5(2), SC-28(3) | PR.AA-01 | AML.T0055 |
| KN-ID-02 | Passkey assertions are verified offline with presence, verification and strict CBOR | passkey.py:102-370 | built | presence_and_verification_are_required | IA-2(1), IA-2(8) | PR.AA-03 | ASI09 |
| KN-ID-03 | Approvers are pinned; only one who stays may sign a change | passkey.py:765-908 | built | a_copied_key_file_cannot_add_its_own_approver | IA-4, AC-2 | PR.AA-01 | ASI03 |
| KN-ID-04 | Attestation is re-verified against anchored roots or FIDO MDS3, and signer assurance is gate input | passkey.py:390-516 | new | scope_chain_verified_flag_is_ignored | IA-5(2), SR-11 | PR.AA-03 | ASI09, AML.T0073 |
| KN-ID-05 | Approvers enter a policy-admin-signed roster by their own step-up registration and count once | roster service | new | scope_listed_approver_outside_the_roster_is_refused | IA-4, AC-5 | PR.AA-02 | ASI03 |
| KN-ID-06 | OIDC sign-in with DPoP and bounded sessions; SCIM pauses without emptying pins; CAEP revokes in 60 s | control plane | designed | caep_event_revokes_within_sixty_seconds | IA-2(1), AC-2(3) | PR.AA-05 | - |
| KN-APV-01 | A per-call approval binds the call, argument hash, signer, expiry and nonce | approval.py:43-166 | built | approval_for_another_call_is_refused | AC-3, IA-2(8) | PR.AA-05 | ASI09, AML.M0029 |
| KN-APV-02 | Each nonce is spent once, before the tool starts | approval.py:169-195 | built | a_nonce_is_spent_once | IA-2(8), SI-7 | PR.AA-03 | ASI09 |
| KN-APV-03 | The chain is the authority for spent nonces || designed | deleting_the_ledger_cannot_replay_an_approval | IA-2(8), AU-10 | PR.PS-04 | - |
| KN-APV-04 | One signature covers chosen ranks of a reproducible, current plan | batch.py:79-230 | built | a_stale_plan_is_never_signed | AC-3, AU-10 | PR.AA-05 | ASI09 |
| KN-APV-05 | Autonomy and never-auto lifts come only from the signed scope | gate.rego:599-712 | built | autonomous_does_not_cover_credential_use | AC-6, CM-7 | PR.AA-05 | LLM06:2025 (LLM03:2026), AML.M0029 |
| KN-APV-06 | Exploit-capable scopes and approvals need a passkey; key files alone sign recon and scan | signer registry | new | exploit_scope_refuses_a_key_file_only_signature | IA-2(1), AC-6(1) | PR.AA-03 | ASI09, AML.T0108 |
| KN-APV-07 | Approvals are DSSE envelopes that also bind scope, policy, resolved addresses and ledger epoch | envelope.py | new | a_moved_address_voids_the_approval | SC-13, SI-7 | PR.DS-02 | ASI04 |
| KN-APV-08 | Gated work is signed in a Knight approval client on a dedicated host; views lead with facts; drift is recorded | approval client | new | browser_assertion_for_gated_work_is_refused | IA-2(8), SI-10 | PR.AA-05 | ASI09, AML.T0067 |
| KN-AUTHZ-01 | An out-of-process gate denies by default and takes rights from the catalog | gate.rego | built | caller_cannot_set_class | AC-3, AC-25 | PR.AA-05 | ASI02, AML.T0053 |
| KN-AUTHZ-02 | The gate loads a signed bundle with no network or environment, input is allowlisted, errors refuse, runners need two signatures | gate.py | new | a_rego_file_in_the_catalog_folder_is_never_loaded | CM-14, SI-7 | PR.PS-01 | ASI04 |
| KN-AUTHZ-03 | The run credential lives 15 minutes, renews after checks and dies on halt | credential.py | built | a_halt_revokes_at_once | AC-2(6), AC-3(8) | PR.AA-05 | AML.M0038 |
| KN-AUTHZ-04 | Letter mode needs the owner's proof, rechecked within the window | authorize.py | built | a_deleted_record_stops_a_batch_within_recheck_plus_one_renewal | AC-3, SC-21 | PR.AA-05 | AML.M0037 |
| KN-AUTHZ-05 | Gated work needs validated or address-bound proof from pinned resolvers; attested ranges prove nothing alone | authorize.py, doh.py | new | an_attested_range_alone_never_authorizes | SC-21, AC-3 | PR.AA-05 | - |
| KN-AUTHZ-06 | Resolved addresses sit in a signed range; metadata is refused; internal mode is non-routable or listed, at most /22 | gate.rego:205-464 | new | an_internal_public_target_needs_the_owners_proof | AC-3, SC-7(5) | PR.IR-01 | ASI02 |
| KN-AUTHZ-07 | Recheck intervals and standing approval expiry sit in the signed scope under ceilings | scope schema | new | a_recheck_from_unsigned_config_is_ignored | AC-3(8), AC-2(6) | PR.AA-05 | AML.M0037 |
| KN-AUTHZ-08 | Two different people, neither the requester, approve exploit, capture and never-auto work | gate.rego:583-597 | designed | requester_cannot_approve | AC-3(2), AC-5 | PR.AA-05 | ASI09, AML.M0029 |
| KN-AUTHZ-09 | The first scope and any widening change need the quorum; admin caps ship in the signed bundle | scope.verify | new | a_widening_scope_change_needs_quorum | AC-3(2), CM-5(4) | PR.AA-05 | ASI03, AML.M0037 |
| KN-AUTHZ-10 | Break-glass halts and reads only; engagement membership is checked before every route | API, AuthzStore | designed | break_glass_cannot_decrypt_or_enroll | AC-6(9), AC-24 | PR.AA-05 | - |
| KN-AGT-01 | A deterministic selector picks work; advisor proposals are gated like rules | plan.py:649-793 | built | planted_text_the_model_follows_gives_no_candidate | AC-6, SI-10 | PR.AA-05 | ASI01, LLM01:2025 (LLM01:2026) |
| KN-AGT-02 | The advisor sees references and fenced text and proposes from a chained menu | advisor.py:140-340 | built | the_menu_is_every_current_tool_with_a_profile_file | AC-4, SI-10 | PR.DS-01 | LLM07:2025 (LLM08:2026) |
| KN-AGT-03 | Models are local by default; hosted providers need the signed scope | consult.py:59-225 | built | a_hosted_provider_under_local_only_is_refused_before_any_call | AC-4, SA-9(5) | GV.SC-07 | LLM02:2025 (LLM02:2026), AML.T0085.002 (id updated 2026-11-19, ATLAS v2026.10; was AML.T0057) |
| KN-AGT-04 | Model budgets are reserved at worst case before each call | consult.py:238-330 | built | a_token_cap_the_next_call_could_pass_stops_it_before_it_is_sent | SC-6 | PR.IR-04 | LLM10:2025 (LLM06:2026), AML.M0036 |
| KN-AGT-05 | Weights are verified by blob hash, usage is clamped, and signing paths load no model client | consult.py, cli.py:162 | new | a_server_reporting_the_pinned_digest_with_other_weights_is_refused | SI-7, SC-3 | ID.RA-09 | LLM03:2025 (LLM04:2026), AML.M0014 |
| KN-AGT-06 | Every actor has a role and ceiling, and the caller comes from the dispatcher slot | agents.yaml, principal.py | new | unknown_role_denied | AC-6, IA-9 | PR.AA-05 | ASI03, AML.M0026 |
| KN-AGT-07 | Only the issuer mints grants within caps and ceiling; the gate refuses calls outside a live grant | grants.py, gate.rego | new | call_without_grant_denied | AC-3, AC-6(10) | PR.AA-05 | ASI03, AML.M0028 |
| KN-AGT-08 | Grants renew with the credential, die on halt, budget per engagement and role, and take the lowest autonomy | credential.py, grants.py | new | counters_survive_a_new_run | AC-2(6), SC-5 | PR.AA-05 | ASI08, AML.M0037 |
| KN-AGT-09 | Taint sets origin; model-dependent gated work gets `model_proposed`, target-only facts get `target_claimed` | plan.py, gate.rego | new | loop_origin_counts_as_model | AC-6, SI-10 | PR.AA-05 | ASI01, AML.T0051.001 |
| KN-AGT-10 | The harness computes widenings per named rank in four zones, bound to the batch | widen.py | new | an_agent_authored_delta_cannot_be_signed_as_written | AC-2(6), AC-6(1) | PR.AA-05 | ASI09, AML.M0037 |
| KN-AGT-11 | The permission graph runs TC-01 to TC-14 over enforced reach; reach comes from the gate | agentgraph.py, reach.rego | new | the_graph_of_shipped_ceilings_has_no_toxic_combination | AC-4, PL-8 | ID.AM-03 | ASI01, AML.T0086 |
| KN-AGT-12 | Real container flags are compared with declared reach at every spawn | container backend | new | declared_reach_matches_the_container_flags (live) | CM-7, CA-7 | DE.CM-09 | ASI05, AML.M0032 |
| KN-AGT-13 | An access decision point governs model calls, evidence and loot; model loops run sandboxed | access.rego, sandbox.py | new | an_agent_sandbox_cannot_read_knight_home (live) | AC-3(11), SC-39 | PR.AA-05 | ASI02, AML.T0098 |
| KN-AGT-14 | A router stamps sender and taint, and receivers act under the meet of their senders | bus.py | new | the_receiver_gets_the_meet_without_on_behalf_of | AC-4, SC-23 | PR.DS-02 | ASI07, AML.T0118.001 |
| KN-AGT-15 | Only parsers write facts; cross-engagement memory is sealed under its origin key | graph.py | new | model_output_never_writes_a_fact | SI-7, AC-4 | PR.DS-01 | ASI06, AML.T0080 |
| KN-AGT-16 | Loop cycles, gated work and bytes out are capped engagement-wide; refusals quarantine per target | loop module | designed | the_loop_stops_after_no_progress | SC-5, SI-4 | PR.IR-04 | ASI08, AML.T0034.002 |
| KN-AGT-17 | A quarantined reader and taint marks exist before raw prose reaches a model | reader | designed | a_tainted_value_cannot_become_an_argument | SI-10 | PR.DS-01 | LLM01:2025 (LLM01:2026), AML.M0030 |
| KN-AGT-18 | `knight mcp serve` offers read, plan, estimate and propose, filtered for hosted models | mcp_server.py | new | the_mcp_surface_lists_no_signing_tool | AC-6, AC-4 | PR.AA-05 | ASI09, AML.T0108 |
| KN-AGT-19 | PyRIT and garak attack the advisor in CI | tests/injection | designed | planted_invariance_holds | CA-8, SA-11 | ID.RA-01 | ASI01, AML.M0035 |
| KN-AGT-20 | Each output has its own encoder; reports link only to evidence | output.py | new | the_report_renders_no_target_link | SI-15 | PR.DS-01 | LLM05:2025 (LLM10:2026), AML.T0131 |
| KN-AGT-21 | A finding leaves only after a second tool reproduces it | verifier | designed | an_unverified_finding_is_not_exported | CA-8, SI-7 | ID.RA-01 | LLM09:2025 (LLM07:2026), AML.T0134 |
| KN-AGT-22 | Model-authored artifacts carry every never-auto effect and a per-call signature | 06 record 0025 | designed | model_authored_payload_needs_a_per_call_signature | AC-6, CM-7(7) | PR.AA-05 | ASI05, AML.T0053 |
| KN-WID-01 | SPIRE issues 15-minute SVIDs; lanes get non-renewable vault tokens | SPIRE, vault roles | designed | an_expired_svid_is_refused | IA-9, IA-13(3) | PR.AA-03 | ASI07, AML.T0073 |
| KN-WID-02 | Runner entitlement is admin-assigned, bound to node attestation and signed time | claim query | new | self_reported_isolation_is_ignored | AC-6, AU-8 | PR.AA-05 | ASI03 |
| KN-WID-03 | Claims carry fencing tokens; gated work never requeues automatically | runner | new | a_partitioned_exploit_never_runs_twice | SC-24, SI-7 | PR.DS-02 | ASI08 |
| KN-WID-04 | Runner and solo dispatcher messages are signed, with spent ids | runner, dispatch.py | new | a_replayed_job_is_refused | SC-8(1), IA-2(8) | PR.DS-02 | ASI07 |
| KN-WID-05 | Runners verify authority themselves; the control plane parses raw evidence | runner verifier | new | a_control_plane_flag_without_signatures_is_refused | AC-3, SI-10 | PR.AA-05 | ASI06, ASI07 |
| KN-WID-06 | The vault is split by function, and lanes never hold the Workload API | vault, SPIRE | new | a_relabelled_container_gets_no_svid (live) | AC-5, IA-3 | PR.AA-01 | ASI03 |
| KN-WID-07 | Remote MCP lanes take bound tokens; cloud APIs use workload federation | lane servers | new | one_lanes_token_is_refused_by_another | IA-9, IA-5(7) | PR.AA-01 | ASI07, AML.T0055 |
| KN-NET-01 | Internal hops use TLS 1.3 mTLS, offer X25519MLKEM768 first and record the group | transport.py | designed | enterprise_refuses_a_classical_group (live) | SC-8(1), SC-13 | PR.DS-02 | - |
| KN-NET-02 | Listeners allow named SPIFFE ids; hybrid-capable components are pinned | route policy | new | another_lanes_svid_is_refused | AC-4, SC-7(5) | PR.AA-05 | ASI07 |
| KN-NET-03 | Solo HTTPS uses a pinned CA bundle and records version and group | doh.py, providers.py | new | ssl_cert_file_does_not_change_an_authority_fetch | SC-8(1), SC-17 | PR.DS-02 | - |
| KN-NET-04 | A guard opens one approved address and port and drops all on halt | guard.py | built | real_guard_allows_only_the_approved_address | SC-7(5), AC-4 | PR.IR-01 | ASI02, AML.T0086 |
| KN-NET-05 | Network modes are none, guarded and resolve; raw network capabilities are refused beside a guard | 06 record 0023 | designed | a_profile_naming_net_admin_is_refused | SC-7, CM-7 | PR.IR-01 | ASI05 |
| KN-NET-06 | Egress is filtered outside the runner by a separate controller | policy controller | new | a_canary_pod_cannot_reach_an_unapproved_address (live) | SC-7(21) | PR.IR-01 | AML.M0032 |
| KN-NET-07 | The passkey relay serves one loopback page with Host and Origin pinned | relay.py | built | relay_refuses_strangers_and_takes_one_answer | SC-23, IA-2(8) | PR.AA-03 | ASI09 |
| KN-NET-08 | Work runs only under fresh signed leases from control plane and watcher | runner, node agent | new | a_blackholed_long_poll_stops_work_within_the_halt_budget | SI-17, SC-24 | RS.MI-01 | ASI10, AML.M0038 |
| KN-NET-09 | Ingress checks DPoP; the proxy CA is per engagement; model servers need mTLS | ingress, proxy | designed | ingress_refuses_a_token_for_another_audience | SC-7, SC-17 | PR.IR-04 | LLM02:2025 (LLM02:2026) |
| KN-KEY-01 | Custody kinds declare `can_destroy`; missing custody refuses | custody/ | new | a_kind_that_cannot_destroy_refuses_a_shred_engagement | SC-12, SC-28(3) | PR.DS-01 | - |
| KN-KEY-02 | A crypto provider carries every primitive, with `fips` mode and an inventory | crypto.py | new | fips_mode_refuses_without_a_validated_provider | SC-13, CM-8 | ID.AM-08 | - |
| KN-KEY-03 | Keys rotate and revoke under chained statements; long-lived documents can add ML-DSA-65 | signer registry | new | a_stripped_mldsa_signature_is_refused | SC-12, AU-10 | PR.DS-02 | - |
| KN-KEY-04 | Keys and nonces come from the OS source, with signer strength floors | passkey.py:180-236 | built | rsa_keys_are_checked_by_bits_and_exponent | SC-13, IA-5(2) | PR.DS-01 | - |
| KN-KEY-05 | Unwrapped keys live in a key holder with dumps off; Keychain needs a signed helper | key holder | new | doctor_fails_on_a_dumpable_host | SC-4, SC-28(3) | PR.DS-10 | - |
| KN-KEY-06 | Team and enterprise keys sit where deletion reaches every copy and replica | transit, kms kinds | new | restoring_the_newest_pre_shred_snapshot_cannot_unwrap (live) | SC-12, MP-6 | PR.DS-11 | - |
| KN-DATA-01 | Client data is sealed per object in per-engagement folders, never plaintext first | 06 Phase 2 | designed | the_canary_never_lands_in_plaintext | SC-28(1), SC-12 | PR.DS-01 | ASI06, AML.M0012 |
| KN-DATA-02 | OSINT keys are derived, and close purges the evidence copy | osint.py:98-137 | new | close_purges_the_evidence_copy | SC-12, SI-19 | PR.DS-01 | - |
| KN-DATA-03 | Objects carry a classification; decryption is gated and chained | open_evidence() | new | an_operator_signed_key_grant_is_ignored_in_team | AC-3(11), AC-16 | ID.AM-07 | LLM02:2025 (LLM02:2026) |
| KN-DATA-04 | A shred needs signatures, retention and a final anchor and refuses under any hold | close command | designed | close_refuses_under_legal_hold | MP-6, SI-12(3) | PR.DS-01 | - |
| KN-DATA-05 | The chain keeps the accountability record through audit retention | audit.py, escrow key | new | after_shred_the_chain_still_names_every_target | AU-11, AU-9(2) | PR.PS-04 | - |
| KN-DATA-06 | Until encryption ships, doctor checks disk encryption and the template says plaintext | doctor.py | new | doctor_warns_without_disk_encryption | SC-28, CM-6 | PR.DS-01 | - |
| KN-DATA-07 | Team stores are encrypted, sinks stay in signed regions, reports go to client keys | compose, exporters | new | a_sink_outside_residency_refuses_the_run | SC-28, SA-9(5) | GV.OC-03 | - |
| KN-LOOT-01 | Parse-time detectors move secrets to the loot store, ZAP evidence included | loot.py | new | a_zap_session_value_is_redacted | SC-28(1), SI-12 | PR.DS-01 | LLM02:2025 (LLM02:2026), AML.T0055 |
| KN-LOOT-02 | Everything outside the harness sees loot handles only | harness | designed | no_loot_value_in_any_model_prompt_or_span | AC-3(11) | PR.AA-05 | ASI03, AML.T0098 |
| KN-LOOT-03 | Loot goes only to a signed `credential_use` call, by file descriptor, never argv | harness, profile.py | new | a_profile_with_loot_in_argv_is_refused | AC-3(11), IA-5(7) | PR.AA-05 | ASI03 |
| KN-LOOT-04 | Team loot reads need the quorum and attested runners; reports list handles only | control plane | new | an_operator_cannot_read_loot_alone_in_team | AC-3(2), IR-9 | PR.AA-05 | AML.T0098 |
| KN-AUD-01 | A locked, fsynced hash chain catches edits, deletions, reordering and rehashing | audit.py:81-153 | built | a_rehashed_forgery_still_breaks_the_link | AU-9, AU-12 | PR.PS-04 | AML.M0024 |
| KN-AUD-02 | Plans are chained, and each planned call is claimed once | decision.py:259-299 | built | tests/test_decision.py | AU-3, AU-10 | PR.PS-04 | ASI10 |
| KN-AUD-03 | Every entry names its actor, and deciding readers read a verified chain | audit.py | new | every_entry_names_its_actor | AU-3(1), AU-10(1) | DE.CM-03 | AML.M0024 |
| KN-AUD-04 | Halts live in the chain, and a resume binds the halt it lifts | audit.py:181-246 | new | deleting_the_halt_file_does_not_resume | AU-9, SI-17 | RS.MI-01 | ASI10 |
| KN-AUD-05 | Signed checkpoints get RFC 3161 anchors every 15 minutes; a stale anchor refuses gated calls | anchor adapter | new | a_stale_anchor_refuses_a_gated_call | AU-9(3), AU-10 | PR.PS-04 | ASI10 |
| KN-AUD-06 | Team witnesses sit outside the platform admin; enterprise adds object lock | watcher, bucket | new | a_rewritten_chain_fails_the_consistency_proof | AU-9(2), AU-9(5) | PR.PS-04 | ASI10 |
| KN-AUD-07 | The team chain is append-only Postgres and exports OCSF 1.9.0 | schema, exporters | designed | every_event_validates_against_ocsf_1_9 | AU-9(4), AU-6(3) | DE.CM-09 | AML.M0024 |
| KN-AUD-08 | Close emits a signed run statement; solo reports say self-attested; halt stays fast at 100,000 entries | close, reporter | new | a_solo_report_says_self_attested | AU-10, SR-4(1) | DE.CM-09 | - |
| KN-AUD-09 | An independent watcher halts on unclaimed calls, bad egress or policy drift | watcher | designed | the_watcher_halts_without_the_operators_permissions | SI-4(4), IR-4(4) | DE.CM-09 | ASI10, AML.M0038 |
| KN-TEN-01 | Membership is checked per route, and row-level context comes from a server-side lookup | control plane | new | a_session_variable_cannot_cross_organizations | AC-3, SC-4 | PR.AA-05 | ASI03 |
| KN-TEN-02 | Each organization has its own keys, workers, runners and networks | custody, fleet | new | a_runner_never_claims_for_two_organizations | SC-4, SC-7(21) | PR.IR-01 | AML.M0032 |
| KN-TEN-03 | One per-address rate holds all engagements, and engagement uids key the counters | rate service | new | two_engagements_share_one_target_ceiling | SC-5(1), IA-4 | PR.IR-04 | ASI08, AML.T0124 |
| KN-PLG-01 | Plug-ins have core, verified and local tiers, and packs carry data only | loader | new | a_pack_rego_rule_never_joins_the_gate | CM-7(5), CM-11 | PR.PS-05 | ASI04, AML.T0011.002 |
| KN-PLG-02 | Pack signatures are checked at every load; non-core parsers run out of process | loader | new | a_pack_parser_cannot_read_knight_home (live) | CM-14, SC-39 | ID.RA-09 | ASI04, AML.M0013 |
| KN-PLG-03 | Profiles follow a per-lane capability allowlist, and class comes from the catalog | profile.py:214-277 | new | a_profile_with_sys_admin_is_refused | CM-7, AC-6 | PR.PS-01 | ASI02 |
| KN-PLG-04 | Images carry trust records and run by expected id; the guard's rules are read back | images.py, sandbox/guard/ | designed | a_planted_guard_image_is_refused | CM-14, SR-11 | ID.RA-09 | AML.T0010.004, SLSA Build L1 locally |
| KN-PLG-05 | A launcher checks installed files; toolchain and resources are hash-checked in a clean environment | launcher, gate.py | new | a_planted_pth_file_stops_knight | SI-7(1), CM-7(5) | PR.PS-05 | AML.T0011.001 |
| KN-PLG-06 | Signer, custody and crypto kinds are a fixed registry; integration packs are read-only | registries | new | no_signer_loads_from_an_entry_point | CM-7(5), SA-9(2) | PR.PS-05 | ASI04 |
| KN-PLG-07 | MCP tool lists are pinned; intel snapshots and supplier signals are verified | MCP client, kb | new | a_changed_tool_description_refuses_the_lane | SI-7, SR-6 | ID.RA-09 | ASI04, AML.T0109 |
| KN-SUP-01 | Releases build without secrets, attest provenance, publish from tags and rebuild identically | release.yml | designed | release exit test | SA-10(1), SR-4(3) | PR.PS-06 | SLSA Build L2 first, L3 target |
| KN-SUP-02 | CI pins Actions, audits workflows, holds no secrets and installs with hashes | ci.yml | built | repo-checks CI job | SA-11, SR-3 | PR.PS-06 | - |
| KN-SUP-03 | Commits and tags are signed, and a second offline signature joins CI's | ruleset, installer | new | the_installer_refuses_one_signature | CM-5, SI-7(15) | PR.PS-06 | SLSA Source L1 now, L3 target |
| KN-SUP-04 | Locks, OSV-Scanner, SBOMs and a signed `do_not_run` list gate releases | release, doctor | designed | a_do_not_run_version_refuses_exploit | RA-5, CM-8 | ID.RA-01 | AML.M0023 |
| KN-SUP-05 | SECURITY.md follows ISO/IEC 29147 and 30111, and docs/cra.md states the CRA position | docs | new | release exit test | RA-5(11), SA-5 | ID.RA-08 | - |
| KN-SUP-06 | Scorecard and fuzzing run; service images are pinned; engagement artifacts sign privately | CI, chart | new | an_engagement_artifact_never_touches_a_public_log | SA-11, CM-14 | ID.RA-09 | SLSA Build L3 for the chart |
| KN-ISO-01 | Tool containers drop all capabilities and run read-only as uid 65534 | run.py:251-272 | built | an_in_scope_scan_runs_hardened_and_keeps_its_output | CM-7, SC-39 | PR.PS-01 | ASI05 |
| KN-ISO-02 | Exploit and capture are refused on a rootful runtime | run.py:484-489 | built | rootful_runtime_refuses_exploit_work | AC-6, CM-6 | PR.PS-01 | ASI05 |
| KN-ISO-03 | Isolation classes and per-tool seccomp have catalog minimums the gate enforces | 06 records 0020, 0021 | designed | a_gvisor_profile_is_refused_on_runc | SC-39, SC-44 | PR.PS-01 | ASI05, AML.T0105 |
| KN-ISO-04 | The `knight-re` VM has no mounts or host route; outside RE backends refuse dynamic work || designed | dynamic_work_with_an_outside_backend_is_refused | SC-44, SC-7(21) | PR.IR-01 | AML.T0105 |
| KN-ISO-05 | A halt kills every runtime in parallel and sweeps until empty | audit.py:211-231 | new | halt_at_thirty_two_workers_within_five_seconds (live) | IR-4, SI-17 | RS.MI-01 | ASI10 |
| KN-ISO-06 | Enterprise enforces PSA restricted and admits only signed catalog images | chart, admission | new | kyverno test CI job | CM-6, CM-14 | PR.PS-05 | ASI04, AML.T0103 |
| KN-BCP-01 | Backups hold ciphertext only; restores advance an outside epoch and start halted | backup, ledger | new | a_restore_voids_earlier_approvals | CP-9(8), CP-10 | RC.RP-03 | - |
| KN-BCP-02 | Quarterly drills prove targets; the vault needs a custodian quorum and audit devices | runbook | new | openbao_refuses_a_request_no_audit_device_can_record (live) | CP-4, AU-5 | RC.RP-01 | - |
| KN-BCP-03 | Enterprise Postgres has one writer under strict synchronous commit | operator | new | failover_mid_spend_never_spends_twice (live) | SC-24, CP-7 | PR.IR-03 | ASI08 |
| KN-IR-01 | `knight halt` drops every guard and stops a scan within 5 seconds | audit.py:211-231 | built | real_halt_stops_a_running_scan_within_five_seconds | IR-4, SI-17 | RS.MI-01 | ASI10, AML.M0038 |
| KN-IR-02 | Three target-caused refusals pause the run | dispatch.py:178-195 | built | repeated_gate_refusals_pause_the_whole_run | SI-4, IR-4 | DE.AE-03 | ASI01, AML.T0051.001 |
| KN-IR-03 | A flagged decoy stops its lane | dispatch.py:164-176 | built | a_decoy_stops_its_lane_and_only_its_lane | SI-4 | DE.CM-09 | AML.M0039 |
| KN-IR-04 | Playbooks, a drill and `knight incident open` cover Knight's own incidents | docs, audit | new | incident_open_anchors_the_head | IR-8, IR-9 | RS.MA-01 | ASI10 |
| KN-IR-05 | Out-of-scope refusals and incidents set a legal hold automatically | audit.py | new | an_out_of_scope_refusal_sets_a_legal_hold | AU-11, IR-4 | RS.MA-01 | - |
| KN-DOC-01 | Controls live as data with pinned frameworks and generate grc.md and OSCAL | controls.py | new | generated_oscal_validates | PL-2, SA-5 | GV.PO-01 | - |
| KN-DOC-02 | A control is built only when its tests passed in the same run, with unique ids | check_repo.py | new | a_built_control_with_a_stub_test_fails | SA-11, CA-2 | ID.IM-01 | - |
| KN-DOC-03 | Threat rows, a responsibility matrix and LIMITATIONS state every residual | docs | new | limitations_names_each_stated_residual | RA-3, PL-2 | ID.RA-04 | ASI01 to ASI10 |

### OSCAL component definition and the repo check

- **Source.** `controls/<area>.yaml`, one entry per control with `id`, `control`, `component`, `state`, `tests`, `editions`, `sp800_53`, `csf`, `asi`, `llm`, `atlas`, `slsa` and `record`.
- **Output.** `scripts/controls.py` writes the catalog tables in [grc.md](../grc.md) and `oscal/knight-component-definition.json` in the OSCAL 1.2.3 component-definition model: one component per Knight part, `source` set to NIST's SP 800-53 Rev 5 release 5.2.0 catalog pinned by commit and hash, one implemented requirement per control id with a stable UUID, and the other mappings as props in a Knight namespace, since those catalogs publish no OSCAL. CI regenerates it byte for byte and validates it with the pinned OSCAL command line tool.
- **Repo check.** `scripts/check_repo.py` fails when a built control's tests did not pass in the same run, an id or record number repeats, a mapping id is missing from the pinned catalogs, a state names a finished milestone, a document says "encrypted" or "certified" about an unbuilt control, or a framework passes its review date.

## Framework coverage

"This session" means checked at the source on 2026-10-22; "sweep" means the framework sweep checked it that week.

| Framework | Version | Checked | Used for |
|---|---|---|---|
| NIST SP 800-53 Rev 5 | Release 5.2.0 | Sweep | Primary control ids |
| NIST CSF | 2.0 (CSWP 29) | Sweep | Outcomes |
| OWASP Top 10 for Agentic Applications | 2026, released 2025-12-09 | Sweep | Agent risks |
| OWASP Top 10 for LLM Applications | 2025 ids as asked; 2026 (published 2026-08-04) beside them | This session | Model risks |
| MITRE ATLAS | v2026.09, released 2026-09-15 | This session | AI techniques |
| OSCAL | 1.2.3, released 2026-08-07 | This session | Catalog format |
| RFC 9846, RFC 10024 | Proposed Standards | This session | TLS 1.3, hybrid key agreement |
| SLSA; OCSF; OWASP ASVS | v1.2; 1.9.0; 5.0.0 | Sweep | Supply chain, SIEM, web checklist |
| NIST SP 800-63B-4, 800-207A, 800-57, 800-88 Rev 2, 800-61 Rev 3, 800-218; FIPS 203 to 205; CycloneDX 1.7; SPDX 3.0.1; CSAF 2.0; Scorecard v5.6.0 | Final or current | Sweep | Identity, keys, erase, incidents, SBOM, advisories |

**Gaps left on purpose:** the government edition, FedRAMP and CNSA 2.0; NIST's agent overlays (COSIS, no public draft) and the OWASP MCP Top 10 (beta); ISO/IEC 42001, ISO/IEC 27001 and SOC 2, which belong to the deploying organization; a module with a FIPS 140-3 certificate by default; post-quantum approvals until passkeys carry ML-DSA; Biscuit tokens, Firecracker and TUF until there is a need or a KVM host.

**Residual risks stated:** same-user code in solo before the hardened layout (the anchor detects it); local-page passkey phishing in solo; a team platform admin inside the loot boundary; plaintext evidence hashes in the host chain through audit retention; a few bits carried by typed advisor proposals; one `knight-re` VM per engagement (06).

## Regulated industries (later)

Knight ships controls, evidence and a shared responsibility matrix (KN-DOC-03). Compliance belongs to the organization using it, and Knight's documents say "supports" ([standards.md](../standards.md)). Each preset is later configuration plus a report shape.

| Sector | Frameworks | A preset adds |
|---|---|---|
| Banking and finance | PCI DSS 4.0.1, GLBA Safeguards Rule, NYDFS 23 NYCRR Part 500, SOC 2, DORA threat-led penetration testing (TLPT) | A report mapped to PCI DSS requirement 11.4, retention clocks, TLPT roles |
| Healthcare | HIPAA Security Rule, HITRUST | Personal data classes and retention |
| Defense contractors | CMMC (32 CFR Part 170 and its DFARS clause) | `fips` provider, controlled unclassified information (CUI) as a data class, assessor-ready reports |

**CMMC, checked this session.** dodcio.defense.gov refused automated fetches (HTTP 403). The Federal Register record of DoD's rule (DFARS Case 2019-D041, document 2025-17359) shows it took effect 2025-11-10, which started Phase 1; each phase starts a year after the last, so Phase 2 starts 2026-11-10. Confirm on the DoD CIO page by hand. Level 2 assesses NIST SP 800-171 Rev 2, whose requirement 3.13.11 asks for cryptography from a module with a current FIPS 140 validation certificate when it protects CUI, which is why the crypto provider stays pluggable.

## Build slices

06 holds records 0020 to 0025, and its 0022 takes the key design from section "Data and keys". New records: **0026** editions and the solo anchor (MODE), **0027** controls as data (DOC), **0028** signed documents and keys (APV-07, KEY-03), **0029** people and approvals (ID, APV-06, APV-08), **0030** authority and policy (AUTHZ), **0031** scoped agent grants (AGT), **0032** workloads, transport and the halt lease (WID, NET), **0033** loot, retention and backups (LOOT, DATA, BCP), **0034** audit anchors and export (AUD, IR), **0035** plug-ins and supply chain (PLG, SUP), **0036** tenancy and availability (TEN). They supersede in part 0006 (solo storage), 0012 (Postgres 16, no fencing), 0013 (raw JSON signatures, optional passkeys for exploit), 0014 (attested ranges) and 0017 (model policy per role).

| Slice | Lands with | Controls | Record | Files | Exit test |
|---|---|---|---|---|---|
| ES0 Truth (S) | 06 Phase 1.1 | MODE-01, DATA-06, LOOT-01, DOC-03 | 0026 | `mode.py`, `doctor.py`, docs | `mode = "team"` refuses; no ZAP session value in findings |
| ES1 Gate integrity (M) | 06 Phase 1.2 | AUTHZ-02, PLG-01 | 0030 | `gate.py`, `policy/capabilities.json`, bundle build | A planted `catalog/zz.rego` changes nothing; OPA reads no environment |
| ES2 Authority (M to L) | After 06 Phase 1 | AUTHZ-05 to AUTHZ-07, NET-03 | 0030 | `authorize.py`, `doh.py`, `gate.rego` | The 1.1.1.0/24 repro, an internal 0.0.0.0/0 scope and 169.254.169.254 are refused |
| ES3 Solo anchor (M) | After ES2 | MODE-04, ID-01, ID-04, APV-06, PLG-05 | 0026, 0029 | `anchor.py`, `cli.py`, `passkey.py`, launcher | The agent round's repro is refused above recon; a planted `.pth` stops Knight |
| ES4 Signed documents (M) | 06 Phase 3 | APV-07, AUD-04, KEY-03 | 0028 | `envelope.py`, `approval.py`, `audit.py` | A scope signature never verifies as an approval; an old resume fails |
| ES5 Keys and loot (L) | 06 Phase 2 | KEY-01, KEY-02, KEY-05, DATA-01 to DATA-05, LOOT-02, LOOT-03, IR-05, BCP-01 | 06's 0022, 0033 | `custody/`, `evidence.py`, `loot.py`, `records.py` | 06's exit, plus loot only as ciphertext and targets still named after a shred |
| ES6 Audit v2 (M to L) | After ES5 | AUD-03, AUD-05, AUD-08, AUD-09, ISO-05, IR-04 | 0034 | `audit.py`, `watcher/`, `guard.sh` | A truncated chain fails its anchor; a halt at 32 workers lands in 5 seconds |
| ES7 Grants (L) | Before any new model role | AGT-05 to AGT-10 | 0031 | `agents.yaml`, `grants.py`, `gate.rego`, `run.py` | The lab plan keeps its decisions with no new prompt; coverage stays 100% |
| ES8 Graph and runtime (L) | Before the loop | AGT-11 to AGT-18, AGT-20, PLG-07 | 0031 | `agentgraph.py`, `access.rego`, `bus.py`, `mcp_server.py` | One fixture pair per rule; a sandbox cannot read `KNIGHT_HOME` |
| ES9 Hardened solo (M) | After ES6 | MODE-05 | 0026 | `knightd.py`, launchd and systemd units | No operator process can write state |
| ES10 Release (L) | Before the Release row | PLG-02 to PLG-04, PLG-06, SUP-01, SUP-03 to SUP-06 | 0035 | `release.yml`, `images.py`, SECURITY.md | `gh attestation verify` passes; the installer refuses one signature |
| ES11 Team (L, two slices) | After solo | WID, TEN, NET-01, NET-02, NET-08, AUD-06, AUD-07, KEY-06, ID-05, ID-06, AUTHZ-08 to 10, BCP-02 | 0029, 0032, 0036 | `deploy/compose/`, `control/`, `runner/` | Wrong-SVID clients refused; a blackholed poll stops work; two-person tests pass |
| ES12 Enterprise (L) | After team | NET-06, NET-09, ISO-06, BCP-03, DOC-01 | 0036 | `deploy/helm/`, admission policies | Admission refuses unsigned images; failover never spends twice |

ES0 also corrects documents that say more than the code: the data-handling template promises encryption, architecture.md claims a solo sign-in and certificate authority, models.md:110 says agent clients cannot sign, and 0013:32 claims a team second approver exists.

## Open questions for the owner

1. **Attested ranges** become supporting evidence only, so client hosts with neither a reverse-zone record nor a web endpoint cannot be letter-mode targets yet. Accept?
2. **Hardened solo layout:** require the `_knight` service user for exploit and capture scopes (one admin step at install)?
3. **Passkeys in solo:** 0013 keeps them optional; this plan requires one for exploit-capable scopes, with no new prompt. Confirm?
4. **Team two-person rule:** on by default with a chained administrator relaxation?
5. **macOS helper:** sign the Keychain helper with an Apple Developer certificate, or default to the passphrase-wrapped key?
6. **CMMC:** Phase 2 starts 2026-11-10. Build the `fips` provider and the CUI data class right after solo, ahead of team?
