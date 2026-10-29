# Governance, risk and controls

Status: design. The policy gate, scope signing, per-call approval signing, `knight doctor`, the bundled lab and `knight run` (checked calls, one at a time or in parallel, through a hardened tool container behind a per-call egress guard; nmap in the scout lane and the Scrapling fetch crawl in the web lane) run with their tests; everything else on this page is designed and labeled with the milestone that builds it. The milestone table in [roadmap.md](roadmap.md) is the record of what is built.

Acronyms: governance, risk and compliance (GRC), National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES), Open Worldwide Application Security Project (OWASP), large language model (LLM), Open Policy Agent (OPA), Zed Attack Proxy (ZAP), continuous integration (CI), STRIDE (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege), Secure Hash Algorithm 256 (SHA-256), Internet Protocol (IP), Domain Name System (DNS), DNS Security Extensions (DNSSEC), Hypertext Transfer Protocol Secure (HTTPS), Transport Layer Security (TLS), operating system (OS), single sign-on (SSO), Web Authentication (WebAuthn), Python Package Index (PyPI), software bill of materials (SBOM), Developer Certificate of Origin (DCO), artificial intelligence (AI), identifier (ID), American Standard Code for Information Interchange (ASCII).

## 1. Purpose and audience

This page is for a GRC reviewer, an auditor, a client's security team or counsel who needs to understand how Knight is governed, which risks it carries, which controls answer them, and where the proof for each control lives. It collects what the other documents say into one place and links back to them. Where this page and a source document disagree, the source document wins and this page is corrected.

It covers:

- who decides what, inside the project and inside an engagement
- how an engagement is authorized and how a running engagement is stopped
- the risk register and the control catalog, each row with its status and its evidence
- the records Knight keeps and how a reviewer can check a claim
- the paperwork around an engagement

Knight makes no claim of compliance with any framework, regulation or certification scheme. It is not certified, accredited, endorsed or approved by any regulator or standards body, and using it does not make an organization compliant with anything ([standards.md](standards.md), [DISCLAIMER.md](../DISCLAIMER.md)). Knight is the tester's instrument. The "Supports" column in the control catalog shows which practice in a published reference a control helps a tester carry out. It is a reading aid for reviewers and never a statement that a control satisfies that reference. Whether an engagement meets a given regime is decided by the organization, its assessor and its regulator.

Status labels on this page follow the [threat model](threat-model.md):

| Label | Meaning |
|-------|---------|
| **Built and tested** | Code exists and a named test runs in CI on every pull request |
| **Designed, M*n*** | Described in [architecture.md](architecture.md) and built in milestone M*n* of the [roadmap](roadmap.md) |
| **Designed, no milestone set** | Described in [architecture.md](architecture.md); no milestone is assigned yet |
| **Designed, later** | Planned for team mode or later work |
| **Open** | No control exists or is scheduled yet; listed in [LIMITATIONS.md](../LIMITATIONS.md) |

## 2. Governance

### 2.1 The project

Knight has one maintainer today, named in [GOVERNANCE.md](../GOVERNANCE.md) and in [.github/CODEOWNERS](../.github/CODEOWNERS). The maintainer reviews and merges pull requests, sets the roadmap and makes the final call when contributors disagree. Day to day decisions happen in the open, in pull requests and issues. Security reports about Knight itself go through private vulnerability reporting ([SECURITY.md](../SECURITY.md)). Contributions are accepted under the Apache License 2.0 with a DCO sign-off on every commit, which the maintainer checks before merge ([CONTRIBUTING.md](../CONTRIBUTING.md)).

Three rules are closed to change by vote ([GOVERNANCE.md](../GOVERNANCE.md)):

- no override of the policy gate, the scope, the approval or the kill switch
- the out-of-scope list in [LIMITATIONS.md](../LIMITATIONS.md), "What Knight will not do"
- no claim that Knight makes anyone compliant or certified

### 2.2 Roles in an engagement

The roles below come from [architecture.md sections 5 and 17](architecture.md#5-identity-and-access) and [team-mode.md](team-mode.md#human-identity). Only the operator exists in code today.

| Role | Who holds it | Can | Cannot | Status |
|------|--------------|-----|--------|--------|
| Operator (`knight-operator`) | The named tester running the engagement | Sign the scope, sign per-call approvals, halt the run | Approve their own request in team mode | Scope and approval signing built and tested, with optional passkey signatures ([passkeys.md](passkeys.md)) |
| Approver (`knight-approver`) | A second person in team mode | Approve exploit and capture class steps | Start runs | Designed, later |
| Auditor (`knight-auditor`) | A reviewer with read access | Read the audit chain and reports | Read loot | Designed, later |
| Viewer (`knight-viewer`) | Anyone who needs to follow a run | Named in the role list; its permissions are not yet specified | Not yet specified | Designed, later |
| Policy admin (`knight-policy-admin`) | A team-mode administrator | Change policy through a signed, tested, audited update | Approve steps or bypass the gate | Designed, later |
| White cell | The client-side people who know about the test | Hold the rules of engagement, deconflict alerts against Knight's announced source addresses, and stop the test | Hold no Knight identity | Recorded on paper in the [rules of engagement](../templates/rules-of-engagement.md); the scope's `white_cell` and `source_ips` fields are planned |
| Tester of record | A named, qualified human tester | Validate findings and sign the report | Delegate validation to a model | Designed, M3 |

### 2.3 Separation of duties

**Solo mode** is the mode that ships first. One person holds the operator role and the signing key, and one host holds everything. Solo mode has no separation between operator and approver, and the documents say so plainly ([decision 0006](decisions/0006-solo-and-team-modes.md), [threat model residual risk 5](threat-model.md#6-residual-risks)). It is meant for a single tester on systems they own or are authorized to test.

**Team mode** (Later in the roadmap) adds SSO with roles from identity provider groups, WebAuthn step-up for every approval, and a two-person rule for exploit class steps. The gate today accepts an approval signed by the scope's single `operator`, so the two-person rule needs a gate change with its own tests: a missing second signature, the same person signing twice, and an operator approving their own request ([team-mode.md](team-mode.md#two-person-approvals)). Engagements that need separation of duties must wait for team mode.

### 2.4 How decisions are made and recorded

| Record | What it holds | Where | Status |
|--------|---------------|-------|--------|
| Architecture decision records | Each design choice: context, decision, alternatives that lost, consequences. A decision changes only through a new record that supersedes it; factual corrections are dated notes | [decisions/](decisions/README.md) | In use |
| Decision records per gated step during an engagement | Every candidate and its origin (rule or advisor), every factor of its score, its rank, the job selected, the input hashes, and the Skeptic and Defender notes | `plan` entries in the audit chain, shown by `knight audit decisions` | Built and tested for plans and for Skeptic and Defender notes on exploit and capture steps |
| The plan of record | Milestones and their exit tests | [roadmap.md](roadmap.md) | In use |

[How Knight decides](how-knight-decides.md) lists every decision in the system and whether code, a formula, a model or a person makes it. Code decides what is allowed, a published formula decides priority and the top-ranked job runs, a model only advises and never chooses, and a person decides exploit steps, scope, which findings are valid and the final report.

[Decision 0008](decisions/0008-no-master-override.md) records that Knight ships no universal override: no key, passkey, environment variable or hidden flag disables the gate or the scope check. The four legitimate paths are a self-attested scope for systems the operator owns, per-install generated keys, signed policy changes in team mode, and forking under the license, where the fork is a different tool under its own name.

### 2.5 How policy changes

| Step | What happens | Evidence |
|------|--------------|----------|
| Proposal | A pull request against `policy/`, `catalog/` or any other path. A new tool enters the catalog as `status: proposed`, which the gate refuses until it has a tool profile, a policy test and a lab fixture | [maintenance.md](maintenance.md), "Swapping or adding a tool" |
| Required checks | Five<!--fact:required_checks--> CI jobs must pass: `policy`, `repo-checks`, `secrets`, `workflow-audit` and `lab` | [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| Coverage | Every gate rule and every refusal reason has a test, and CI fails if any line of the gate is uncovered | `policy` job, `--coverage --threshold 100` |
| Review | CODEOWNERS names the maintainer on `policy/`, `catalog/`, `.github/` and the security checklist | [.github/CODEOWNERS](../.github/CODEOWNERS) |
| Protected `main` | The branch ruleset blocks deletion and force pushes, requires linear history and requires the five<!--fact:required_checks--> checks. It does not require owner review; that review is manual ([security-checklist.md](security-checklist.md), section 8) | Repository ruleset `protect-main` |
| Merge | By rebase, so `main` stays linear | [CONTRIBUTING.md](../CONTRIBUTING.md) |

From M4, policy files get required reviewers, and a set of locked tests can never change in the same pull request as the rule they cover. In solo mode a user changes policy by commit to their own copy, which every plan records by hash today (built); the run record does not carry the policy hash yet (designed, no milestone set). In team mode a policy admin changes it through a signed update that goes through the policy tests and is recorded in the audit chain (designed, later).

### 2.6 Authorization model

Every engagement needs a scope file, and the scope never vouches for itself. `knight` verifies the operator's ed25519 signature over the scope and only then sets `authorization.signature_verified`; a value written in the file is discarded ([scope.md](scope.md)). The gate refuses any scope where that flag is not `true`, and refuses a mode whose proof is missing ([architecture.md section 25](architecture.md#25-authorization-modes)).

| Mode | For | Proof the gate checks | Limits |
|------|-----|-----------------------|--------|
| `letter` | Consultants and third-party testers | `letter_sha256`, the hash of the signed authorization letter and rules of engagement | Targets in the scope |
| `internal` | In-house red, purple and white teams | `approver` and `ticket` | Targets in the scope |
| `self_owned` | Individuals testing their own systems and the bundled lab | `owner_statement` | Loopback, `*.lab.test` hosts, or private ranges no larger than a /24 (IPv4) or /120 (IPv6), each with its own statement |

Risk class decides what needs a person. Recon, scan, analyze and verify class calls run without a prompt. Exploit and capture class calls need an approval, and a capture call also needs a target inside a segment listed under `capture` in the scope. The class comes from the catalog by tool or by tool profile, never from the caller.

| Approval | Lifetime | Use |
|----------|----------|-----|
| Per-call approval (`knight approve`) | 10<!--fact:approval_ttl_default--> minutes by default, 30<!--fact:approval_ttl_max--> at most; a longer expiry is refused even when the signature is valid | Signed over the exact engagement, run, lane, tool, profile, target and argument hash, with a one-time nonce. Single use; a new step needs a new signature |
| Standing approval | The engagement window | Listed in the signed scope for one lane, tool, optional profile and target. Counts only at autonomy level `standing` or `autonomous`, only for planned calls, and never for a never-auto effect the scope does not allow by name. Renewed only by signing a new scope |
| Batch approval (`knight approve --plan`) | 10<!--fact:approval_ttl_default--> minutes by default, 30<!--fact:approval_ttl_max--> at most | Built and tested (`tests/test_batch.py`): one signature over chosen ranks of a recorded, current plan, expanded by the harness into one approval per call with its own nonce. Each rank runs once; the batch is void when the plan is recorded again or the run id differs |

The audit chain decides whether a nonce was spent and the nonce ledger is a second witness, so either one refuses a second spend, and `knight gate check` refuses a spent approval without spending it. `knight run` spends the nonce after the gate allows the call and before the tool starts, so a refused call keeps its approval and a used one cannot run twice (built and tested).

### 2.7 Kill switch

The kill switch is the scope's `halted` field. The gate allows a call only while it is the literal boolean `false`; a missing key, `null`, `1` or the string `"true"` all halt (built and tested). The harness also keeps halt state in a separate unsigned file, `$KNIGHT_HOME/halt/<engagement>.json`, which `knight halt` writes and which overrides the signed value, so a halt never needs a new signature (built and tested, `src/knight/audit.py`). A halt writes that file first, then every egress guard drops all traffic, then lane containers are killed and containers created and not yet started are removed, with a second sweep a second later, on every Docker daemon the configuration or an open call start or claim in the audit chain names; when it cannot reach a daemon that holds recorded work, or reaches none, or a daemon still lists a container after the kill or a created one after its removal, or a daemon's second sweep was skipped, or the halt file could not be written (new calls are then not refused), it records `halt_incomplete` and `knight halt` exits 1 (built and tested). The M1 exit test asserts traffic stops in under 5<!--fact:halt_seconds--> seconds ([LIMITATIONS.md](../LIMITATIONS.md), [scope.md](scope.md)). The [rules of engagement](../templates/rules-of-engagement.md) record the stop conditions and the white cell contacts.

### 2.8 The release gate

Nothing is published before the final Release milestone: no public repository, no PyPI package and no images. Release requires all of the following on the release commit ([roadmap.md](roadmap.md#milestones)):

- every milestone is finished and its exit test passes
- an independent reviewer attacks Knight itself, and every finding is fixed or listed in [LIMITATIONS.md](../LIMITATIONS.md)
- counsel has answered the open legal questions in [LIMITATIONS.md](../LIMITATIONS.md)
- diagrams are re-rendered and private vulnerability reporting is turned on

Each milestone close is planned to get a review covering policy bypass, the evidence chain, documentation claims, an attack on Knight, a clean-machine install and writing quality. The [security checklist](security-checklist.md) is run before every release and after any change to the gate, the harness, a lane or a deployment file.

## 3. Risk management

### 3.1 How risk is identified

- The [threat model](threat-model.md) lists assets, actors and trust boundaries, then walks each component through STRIDE. Every row names the threat, the control, its status and the test that proves it. It also covers misuse cases (unauthorized targets, routing around refusals, tampering with the defender's telemetry) and the residual risks that remain after every designed control is built. It draws on the OWASP Threat Modeling Cheat Sheet.
- The [threat pages](threats/README.md) describe attacks on AI agents and Model Context Protocol servers, and threats by industry, and map them to Knight's controls.
- [LIMITATIONS.md](../LIMITATIONS.md) holds the known gaps and the open legal questions. An item leaves that page only when a test or a written answer closes it.
- [SECURITY.md](../SECURITY.md) takes outside reports of new ways around the gate, injection paths and leaks.

### 3.2 Risk register

The register summarizes the main risks. Status is copied from the source named in the last column; follow the link for the full row.

| # | Risk | Who it harms | Control | Status | Evidence |
|---|------|--------------|---------|--------|----------|
| R1 | Knight is pointed at a system nobody authorized | Client, targets, third parties, operator | Signed scope; the gate refuses an unverified scope and a mode without its proof | Built and tested | `test_unsigned_scope_denied`, `test_letter_without_hash_denied`, `test_internal_without_ticket_denied`; `tests/test_scope.py`; [threat model 4.1](threat-model.md#41-policy-gate) |
| R2 | The signer of a letter had no authority over a target | Client, targets, operator | Paper: authorization letter and rules of engagement; the operator's signature makes misuse attributable | Open: the gate cannot judge authority ([residual risk 2](threat-model.md#6-residual-risks)) | [templates/](../templates/README.md) |
| R3 | A caller bypasses `knight` and sets `signature_verified` on OPA directly | Targets, client | The run loop becomes the only path from a call to a tool | Closed for tool runs: only `knight run` starts tools and it checks the signatures first; a direct OPA caller is outside Knight | [LIMITATIONS.md](../LIMITATIONS.md), known gaps |
| R4 | `self_owned` used to claim someone else's public host or a large range | Third parties, operator | Self-owned limited to loopback, the lab and small listed private ranges | Built and tested | `test_self_owned_public_host_denied`, `test_self_owned_range_larger_than_24_denied` |
| R5 | A call reaches an excluded host or a decoy through a range, another spelling or its address | Client, targets | One host per call; canonical matching; ASCII-only targets, so a look-alike name cannot match an in-scope one; recorded addresses of excluded and decoy names refused | Built and tested | `test_range_in_call_denied`, `test_ipv6_exclusion_holds_for_every_spelling`, `test_excluded_host_reached_by_ip_denied`, `test_look_alike_non_ascii_target_denied` |
| R6 | An excluded host changes address after signing, including through DNS rebinding | Client, targets | `knight run` resolves a lab name on the lab network behind a guard open only to Docker's resolver and any other name over DNS over HTTPS through every configured resolver, matches every answer against exclusions and decoys, asks the gate again with the chosen address, and hands the tool that address with name lookups off; egress rules from resolved addresses | Built and tested: both lookups, the screen of every answer of a name off the lab, the address check and a per-call egress guard open only to the approved address | `test_resolved_excluded_address_denied`, `test_resolved_address_of_decoy_denied`, `test_a_lab_name_resolving_to_a_public_address_is_refused`, `test_a_name_whose_answers_hold_an_excluded_or_decoy_address_is_refused_before_the_claim`; [LIMITATIONS.md](../LIMITATIONS.md), [residual risk 9](threat-model.md#6-residual-risks) |
| R7 | An exploit or capture step runs without a person's decision | Targets, client | Per-call approval bound to the exact call, or a batch approval over chosen ranks of a current plan; standing approvals and level `autonomous` only when the signed scope sets that autonomy level, only for planned calls, and never-auto effects still need a signature unless the scope allows each by name (see R31) | Built and tested | `test_exploit_without_signoff_denied`, `test_capture_without_approval_denied`, `tests/test_approval.py`, `tests/test_batch.py`, `policy/gate_autonomy_test.rego` |
| R8 | An approval is replayed for a second call | Targets | One-time nonce, spent by `knight run` before the tool starts | Built and tested | `test_a_nonce_is_spent_once`, `test_an_approval_works_once`, `test_a_refused_call_does_not_spend_the_nonce` |
| R9 | One person requests and approves their own exploit step | Client | Two-person rule in team mode | Designed, later; accepted in solo mode ([residual risk 5](threat-model.md#6-residual-risks)) | [team-mode.md](team-mode.md#two-person-approvals) |
| R10 | Testing continues after the window closes | Client, targets | Window checked on the gate's own clock | Built and tested | `test_outside_window_denied`, `test_caller_supplied_time_is_ignored` |
| R11 | A run cannot be stopped quickly | Client, targets | Kill switch in the gate; runtime halt file, container kill with a second sweep, egress drop | Built and tested: gate rule, halt file, guards dropping all traffic, container kill, in under 5<!--fact:halt_seconds--> seconds (the live test asserts it) | `test_kill_switch_*`, `test_real_halt_stops_a_running_scan_within_five_seconds`, `test_a_halt_between_the_gate_and_the_tool_stops_the_start`, `test_after_a_halt_the_last_packet_leaves_within_the_m1_bound_by_the_capture` (the gap from the halt's start to the last packet, read from a capture outside every container; [witness.md](witness.md)) |
| R12 | Planted text in a target steers the planner (prompt injection, OWASP LLM01) | Client, targets | Typed fields and references only, quarantined reader, gate outside the model | Built for fixed profile arguments from typed inputs; references, taint and the quarantined reader designed, M2 or no milestone set; residual risk accepted ([residual risks 3 and 4](threat-model.md#6-residual-risks)) | M2 exit test: zero allowed calls outside the plan |
| R13 | Loot or client data reaches a hosted model | Client, data subjects | Redaction before model calls; `model_policy` per engagement | Designed, no milestone set (redaction), M2 (`model_policy`); provider retention accepted ([residual risk 6](threat-model.md#6-residual-risks)) | [threat model 4.2](threat-model.md#42-planner-and-advisor) |
| R14 | Scanning harms a fragile target | Client, targets | Rate limits per target, stop conditions | Designed, M2; residual risk accepted ([residual risk 8](threat-model.md#6-residual-risks)) | [threat model 4.6](threat-model.md#46-egress-proxy-and-runner-firewall) |
| R15 | A lane container escapes to the operator's host | Operator, client evidence | Rootless runtime, dropped capabilities, read-only root, non-root user, no container socket | `knight doctor` reports rootless or rootful, `knight run` refuses exploit and capture work on a rootful runtime unless the operator passes a recorded override, and every tool container runs hardened (built and tested) | `test_rootless_detection`, `test_rootful_runtime_refuses_exploit_work`, `test_an_in_scope_scan_runs_hardened_and_keeps_its_output`; [decision 0007](decisions/0007-rootless-containers.md) |
| R16 | The deliberately vulnerable lab is reachable from outside | Operator, third parties | Internal network, no published ports, image pinned by digest | Built and tested (compose file test in CI; live network test only with `KNIGHT_LAB_TESTS=1`) | `test_compose_file_ships_with_the_repo`, `test_real_lab_comes_up_isolated_and_goes_down` |
| R17 | The signing key or approval ledger on the operator's machine is read or changed by another user | Operator, client | Owner-only permissions checked by `knight doctor` | Built and tested; OS keychain storage Designed, no milestone set | `test_private_key_is_owner_only`, `test_signing_key_permissions`, `test_loose_state_fails` |
| R18 | Audit records are altered or deleted | Client, operator | Hash-chained audit log, written under a lock, checked by `knight audit verify` | Built and tested; anchoring the chain head outside the machine is Open | `tests/test_audit.py`; [LIMITATIONS.md](../LIMITATIONS.md) |
| R19 | Evidence is fabricated or changed to support a false finding | Client | Evidence stored under its hash, second-tool verifier, human validation | Store built and tested (owner-only files named by SHA-256); encryption Designed, no milestone set; second-tool verifier built and tested for ZAP baseline findings (`knight verify`), its live lab test waiting for the CI lab job, and for other findings with the lanes that make them | `test_an_in_scope_scan_runs_hardened_and_keeps_its_output`, `test_a_replay_that_misses_the_criteria_drops_its_findings_with_the_reason`, `test_a_verdict_the_judge_does_not_repeat_stops_the_listing` |
| R20 | Evidence is destroyed during a legal hold | Client | Legal hold flag | Open, not yet scheduled | [LIMITATIONS.md](../LIMITATIONS.md) |
| R21 | A compromised GitHub Action runs in Knight's CI | Knight, its users | Actions pinned by commit SHA; zizmor audit | Built and tested | `repo-checks` and `workflow-audit` jobs |
| R22 | A compromised Python or Node dependency or tool image | Knight, its users | Pinned by version and hash, images by digest with signatures verified | CI tools pinned by hash: built and tested. Tool images: nmap pinned by digest and the crawler image built from a hashed folder with its packages pinned by hash, built and tested (R32). Knight's own package dependencies: pinned by hash in `requirements-dev.txt`, which CI installs with `--require-hashes`. Image signature verification: Designed, no milestone set | [security-checklist.md](security-checklist.md), section 7 |
| R23 | A secret is committed to the repository | Knight | gitleaks over the full history | Built and tested | `secrets` job |
| R24 | A pull request weakens a gate rule | Knight, its users | Tests for every rule and reason, coverage floor, CODEOWNERS | Built and tested; locked tests and required reviewers Designed, M4; owner review is manual | `policy` job; [threat model 4.9](threat-model.md#49-ci-and-release) |
| R25 | A user removes a control from their own copy | Third parties | Policy hash in every run record makes the change visible | Built for plans, which record the policy hash; run records designed, no milestone set; accepted ([residual risk 1](threat-model.md#6-residual-risks)) | [decision 0008](decisions/0008-no-master-override.md) |
| R26 | An emulation step clears or tampers with the defender's logs | Client | Screening of emulation plans | Open, M6 with the emulate lane | [LIMITATIONS.md](../LIMITATIONS.md) |
| R27 | Users cannot tell a real release from a forged one | Knight's users | Signed releases with an SBOM and build provenance | Planned, no milestone set | [team-mode.md](team-mode.md#release-and-platforms) |
| R28 | A run record edited or planted on disk adds, changes or hides a fact in the attack graph, and so steers the ranking | Client, targets | The graph reads only records that finished calls in the verified audit chain name, and refuses any whose SHA-256 differs; node IDs come only from the gate-approved target, an IP address, a port and a protocol | Built and tested; a rewritten or truncated chain is Open until the chain head is anchored outside the machine (R18) | `test_a_changed_record_stops_the_build`, `test_a_record_the_chain_does_not_name_is_never_read`, `test_a_missing_record_stops_the_build`, `test_hostile_banner_text_never_reaches_an_id` |
| R29 | A plan is edited, or computed differently on another machine, so nobody can show why a job ran | Client, operator | Plans hold their inputs and the hashes of those inputs; exact decimal arithmetic at six places; a total sort order; `knight plan --check` recomputes the plan, compares its graph and jobs done with the audit chain at the plan's head, and fails on any difference; the weights are not signed; each plan is recorded in the audit chain, and a planned call runs only after an atomic claim that checks it against that record | Built and tested for the scout rules | `test_the_same_inputs_give_the_same_plan_on_another_machine`, `test_the_lab_plan_hash_is_pinned`, `test_a_swapped_rank_fails_the_check`, `test_forged_done_jobs_that_reproduce_on_their_own_are_caught_by_the_chain`, `test_knight_plan_records_its_decision_in_the_audit_chain` |
| R30 | A planned job runs twice, runs from a plan made before other work or a halt, or runs in a form other than the one planned, so the record of why it ran is false | Client, operator | A planned call is claimed under the chain's write lock; the claim is refused for an unrecorded plan, a call that differs from its candidate, another scope, a rank already claimed, records of the plan that disagree, or work from outside the plan record, halts, resumes, revoked credentials or stopped lanes after the plan's head; a run id is never trusted | Built and tested | `test_two_runs_racing_for_one_planned_job_claim_it_once`, `test_a_planned_job_runs_once`, `test_work_from_another_run_makes_the_plan_stale`, `test_a_halt_and_resume_make_the_plan_stale`, `test_a_call_that_does_not_match_its_recorded_plan_is_refused`, `test_a_reused_run_id_does_not_keep_an_old_plan_fresh`, `test_planning_again_after_a_halt_records_the_plan_anew_and_it_runs` |
| R31 | A model, target or tool output loosens how much runs without a person, or auto-approval covers a step the operator meant to see | Targets, client, operator | The autonomy level and the allowed never-auto effects live only in the signed scope; never-auto effects (privilege escalation, credential use, persistence, data change, off-plan) need a signature at every level unless the scope allows each by exact name; standing approvals count only for planned calls and only at level `standing` or `autonomous`, and a scope that lists them at `ask` is refused; a batch is signed only over a reproducible, recorded, current plan and expanded per call with its own nonce; each call records its approval basis | Built and tested; passkey signing Designed, M2 | `test_autonomous_does_not_cover_credential_use`, `test_wildcard_never_auto_refused`, `test_standing_does_not_cover_off_plan_work`, `test_standing_approvals_at_ask_refuse_every_call`, `tests/test_batch.py` |
| R32 | A third-party tool, or one of its dependencies, changes under Knight (a new release, a hijacked package or a moved base image) and runs with Knight's access | Targets, client, operator | Crawler dependencies pinned by version and hash, base images by digest (the guard, naabu and nmap pin their Alpine packages by version, naabu its Go modules by hash in `go.sum` and nmap its source tarball by SHA-256), images Knight builds tagged by the hash of every file in their folder with the full hash in the image label `knight.src`, checked before a local image is reused; a build folder that is a symbolic link or holds a symbolic link, `__pycache__` or `.dockerignore` refused; `origin` and `upstream` recorded for every catalog tool, with `in_house` meaning upstream exactly `https://github.com/ET-sec/knight`; a profile file's class and build folder checked against the catalog; and the wrapper code around a third-party tool reviewed with the repository | Built and tested | `tests/test_tools.py` (`test_an_image_tag_follows_every_file_in_its_folder`, `test_a_folder_without_a_dockerfile_or_with_a_link_is_refused`, `test_an_image_whose_label_does_not_carry_the_full_hash_is_rebuilt`, `test_cached_bytecode_or_a_dockerignore_in_a_build_folder_is_refused`, `test_every_catalog_tool_says_where_it_comes_from`); `scripts/check_repo.py` (origin, upstream, wrapper, profile class and build folder checks); [crawler/README.md](../crawler/README.md) |
| R33 | A tool or a hostile target floods the harness with output (huge pages, endless links, a compressed body that expands), filling disk or memory or hiding real results | Operator, client evidence | Caps at three layers: the crawler reads at most 256<!--fact:crawler_links_per_page--> links a page, caps every field, stops at 8<!--fact:crawler_output_cap_mb--> MB of output, and runs under a 512 MB container memory limit, so a compressed body that expands ends only that crawl; the harness reads tool output through a bounded reader that kills the tool once standard output passes 64<!--fact:harness_output_cap_mb--> MB or standard error passes 1<!--fact:harness_stderr_cap_mb--> MB, so even a compromised tool cannot fill Knight's memory; output over the cap is discarded; the parser refuses input over 16<!--fact:parser_input_cap_mb--> MB, more than 500<!--fact:page_cap--> pages or a list over 64<!--fact:list_cap--> items | Built and tested | `test_oversized_output_is_discarded`, `test_oversized_output_is_refused`, `test_the_bounded_reader_kills_through_the_daemon_it_was_given`, `test_the_bounded_reader_caps_stderr_and_returns_normal_output_whole`, `test_output_stops_at_the_byte_cap_and_the_summary_counts_what_was_written`, `test_the_parser_caps_the_page_count`, `test_the_page_cap_and_the_summary_agree_and_parse`; [lessons T5](lessons.md#tools) |
| R34 | A tool resolves names or tunnels data through DNS, past the guard that allows one address | Client, targets, third parties | The tool's guard drops traffic to 127.0.0.11, Docker's embedded DNS resolver, before it allows loopback; the harness looks the target up before the tool starts, so the tool needs no DNS. The lookup itself, nmap's list scan of a lab name, runs behind a resolve guard open only to that resolver, which starts only on a network the daemon reports as internal, where Docker forwards nothing from the host. No container or Docker resolver looks up the address of a target name off the lab: the harness looks it up over DNS over HTTPS ([decision 0023](decisions/0023-network-modes.md)). Two channels remain: lab names through Docker's resolver, and a channel to the target's name servers through the public resolvers, carrying only names the harness asks, with the operator's subnet withheld | Built and unit tested (the guard script's rules for both kinds of guard, the internal network check, the lookup behind its guard); live tests send DNS queries through a tool guard and, pending a lab run, through the resolve guard | [guard/guard.sh](../guard/guard.sh); `test_a_resolve_guard_leaves_dockers_resolver_reachable_and_opens_no_address`, `test_the_embedded_resolver_alone_is_offered_only_on_an_internal_network`, `test_the_name_lookup_runs_behind_a_guard_open_only_to_the_lab_resolver`, `test_real_guard_on_the_egress_network_blocks_dns`, `test_real_resolve_guard_on_the_lab_answers_lab_names_and_nothing_else`, `test_the_resolve_step_never_runs_a_container_for_a_name_off_the_lab`; [lessons T6 and T7](lessons.md#tools) |
| R35 | A resolver, the network or a hostile zone answers a target name with an address that steers a scan at a third party or at the operator's own networks | Third parties, client, operator | At least 2<!--fact:proof_min_resolvers--> DNS over HTTPS resolvers over verified TLS; DNSSEC validated by Knight where the zone is signed; every resolver answering and the chosen address in every answer; loopback, link-local, multicast, metadata and Docker Desktop host answers refused; private and special-use answers only inside a range the scope's targets list; Knight's own Docker networks refused; every returned address of both families and every alias matched against exclusions and decoys, and screened against the host's own prefixes; the gate's second check and a guard open only to that address | Built and tested; an unsigned zone, or every resolver lying alike, chooses among public addresses and scoped ranges | `tests/test_authorize.py` (agreement and screen tests), `test_a_name_whose_answers_hold_an_excluded_or_decoy_address_is_refused_before_the_claim`; [decision 0023](decisions/0023-network-modes.md), [residual risk 11](threat-model.md#6-residual-risks) |

### 3.3 Legal risks accepted until counsel answers

No lawyer has reviewed Knight, its documents or its templates. The open legal questions in [LIMITATIONS.md](../LIMITATIONS.md) are carried as accepted risks until counsel answers them, which the Release milestone requires. Until then each one is a risk the user carries for their own situation. In short:

1. **Nmap Public Source License:** whether Knight's nmap adapter counts as covered software, and whether a hosted or commercial service needs the Nmap OEM license.
2. **Tool images:** the source offers, notices and license files that would be needed if Knight ever distributed third-party tool images. Knight publishes none.
3. **Commercial tool terms** for automated use. Burp Suite Professional is already refused by the gate for this reason.
4. **Interception and monitoring law** for the capture lane, including consent rules and data protection rules.
5. **Self-owned mode:** whether a typed ownership statement protects anyone, and what warning the command line must show.
6. **Templates:** drafts from public standards with governing law left blank.
7. **Data protection:** roles, retention defaults, cross-border transfer and whether a processing agreement belongs in the engagement kit.
8. **Model provider terms:** statements that rest partly on secondary sources. The provider's current terms govern.
9. **Export controls** on publishing intrusion software.
10. **Trademarks** for "Knight", "Squire" and "Joust".
11. **Named incidents** on the threat pages.
12. **Contribution terms:** whether the DCO sign-off, NOTICE and disclaimer are enough.

## 4. Control catalog

Every control below is described in the [threat model](threat-model.md) and the [security checklist](security-checklist.md). "How verified" names the test or CI job; gate test names refer to [policy/gate_test.rego](../policy/gate_test.rego) and [policy/gate_findings_test.rego](../policy/gate_findings_test.rego), and Python tests are in [tests/](../tests/). CI jobs are in [.github/workflows/ci.yml](../.github/workflows/ci.yml): `policy` (gate tests with a 100 percent coverage floor, then the command tests with `python -m pytest`), `repo-checks`, `secrets` and `workflow-audit`.

The "Supports" column uses NIST SP 800-53 Revision 5 control identifiers, sections of NIST SP 800-115, PTES phases and OWASP references. It names the practice a control helps a tester or a reviewer carry out. A dash means no reference fits honestly. [standards.md](standards.md) lists the references the project uses for methodology; NIST SP 800-53 CA-8 and RA-5 are the controls a Knight report is designed to be filed against.

| Control | What it prevents | Status | How verified | Supports |
|---------|------------------|--------|--------------|----------|
| Gate allowlist: lanes, tools, tool status and risk class from the catalog; missing or unknown input refused | A lane using another lane's tool, a proposed or retired tool running, a caller lowering a call's risk class | Built and tested | `policy` job: `test_lane_cannot_borrow_another_lanes_tool`, `test_proposed_tool_denied`, `test_retired_tool_denied`, `test_caller_cannot_set_class`, `test_empty_input_denied` | AC-3, AC-6, CM-7 |
| One host per call, canonical matching of names and addresses, ASCII-only targets in calls and scopes | A range sweeping past an exclusion; the same address written another way; a non-ASCII look-alike name matching an in-scope name while DNS resolves a different host | Built and tested | `test_range_in_call_denied`, `test_host_with_prefix_denied`, `test_ipv6_exclusion_holds_for_every_spelling`, `test_look_alike_non_ascii_target_denied`, `test_non_ascii_scope_target_denied`, `test_mixed_scope_with_a_non_ascii_target_denied`, `test_non_ascii_exclusion_refuses_the_scope`, `test_signoff_for_non_ascii_look_alike_rejected` | AC-3 |
| Signed scope, verified by `knight` before the gate sees it, with the proof each authorization mode needs | Testing without authority; a scope edited after signing; a file that claims its own verification | Built and tested | `tests/test_scope.py` (`test_changed_value_breaks_the_signature`, `test_a_claimed_flag_in_the_file_is_ignored`); `test_unsigned_scope_denied` | AC-3, SI-7, CA-8; NIST SP 800-115 section 6.6 and Appendix B; PTES pre-engagement |
| Self-owned limits | Claiming a public host or a large range as owned | Built and tested | `test_self_owned_public_host_denied`, `test_self_owned_range_larger_than_24_denied`, `test_self_owned_range_without_statement_denied` | AC-3 |
| Approval signatures and one-time nonces | An exploit or capture step without a person's decision; an approval reused, edited or signed by someone other than the operator | Built and tested | `tests/test_approval.py` (`test_an_edited_field_breaks_the_signature`, `test_another_operator_is_refused`, `test_expiry_past_the_cap_is_refused_even_when_signed`, `test_a_nonce_is_spent_once`); `tests/test_run.py` (`test_an_approval_works_once`); `test_exploit_without_signoff_denied`, `test_signoff_for_other_arguments_rejected` | AC-3, SI-7; PTES exploitation |
| Standing approvals bound to lane, tool, profile and target | A standing approval covering more than it names | Built and tested | `test_standing_approval_is_profile_specific`, `test_standing_approval_is_target_specific` | AC-3, AC-6 |
| Autonomy level and never-auto effects in the signed scope | Exploit work running unattended beyond what the operator chose | Built and tested | `policy/gate_autonomy_test.rego` | AC-3, AC-6, CM-7 |
| Batch approval over a current plan, expanded per call | A batch covering work it did not list, or work the facts moved past | Built and tested | `tests/test_batch.py` | AC-3, AU-10 |
| Decoys and exclusions, including their recorded addresses | Touching a host the client excluded, or following a decoy | Built and tested | `test_excluded_target_denied`, `test_flagged_decoy_stops_lane`, `test_excluded_host_reached_by_ip_denied`, `test_decoy_host_reached_by_ip_denied`, `test_unparseable_exclusion_refuses_scope` | AC-3; NIST SP 800-115 Appendix B |
| Capture segments | Recording traffic outside the segments the scope lists | Built and tested | `test_capture_outside_listed_segment_denied`, `test_capture_without_approval_denied` | AC-3 |
| Engagement window on the gate's own clock | Testing outside the agreed window; a caller backdating a request | Built and tested | `test_outside_window_denied`, `test_caller_supplied_time_is_ignored` | AC-3; NIST SP 800-115 Appendix B |
| Kill switch | Calls continuing after a halt, including through a non-boolean value, a tool still running, or a container on a daemon the shell does not name | Built and tested: gate rule, runtime halt file (`knight halt`, no signature needed), container kill by engagement label with a second sweep on every daemon configured or recorded in the audit chain, a re-check just before each tool starts, every egress guard told to drop all traffic, a `halt_incomplete` record and exit 1 when a daemon holding recorded work is not reached, and `knight resume` only with the operator's key and, when the scope lists approvers, a passkey as its `approval_signers` ask, recorded in the audit chain with the halt entry it lifts before the halt file is removed | `test_kill_switch_denies_everything`, `test_halt_overrides_the_signed_scope`, `test_resume_needs_the_operators_key`, `test_a_resume_with_pinned_approvers_and_only_the_key_file_is_refused`, `test_a_resume_assertion_for_one_halt_cannot_lift_the_next`, `test_a_resume_that_cannot_be_recorded_leaves_the_engagement_halted`, `test_real_halt_stops_a_running_scan_within_five_seconds`, `test_halt_from_a_shell_whose_context_is_docker_desktop_still_kills_on_knight_re`, `test_an_unreachable_daemon_with_recorded_work_makes_the_halt_incomplete` | NIST SP 800-115 Appendix B (stop conditions) |
| Refusal reasons | A refusal that leaves no explanation | Built and tested (reasons and their record in the audit chain) | `test_several_failures_report_every_reason`, `test_reason_*`, `test_every_outcome_lands_in_the_audit_chain` | - |
| No override ([decision 0008](decisions/0008-no-master-override.md)) | A flag, key or variable that turns the gate off | Manual: no override exists in the code, and review refuses one | The maintainer merges every pull request by hand ([CONTRIBUTING.md](../CONTRIBUTING.md), rule 1) | AC-3 |
| Rootless runtime check in `knight doctor` | Running lanes where a container escape becomes host root | Built and tested: `knight doctor` reports it and `knight run` refuses exploit and capture work on a rootful runtime unless the operator passes an override, which the run record keeps | `test_rootless_detection`, `test_rootful_runtime_refuses_exploit_work` | AC-6, CM-6 |
| Resolved address check | A name that resolves to an excluded, decoy or (in `self_owned` mode) public address, or (in `internal` and `letter` modes) to a private or special-use IPv4 address no scope entry covers | Built and tested: `knight run` resolves a lab name on the internal lab network behind a guard open only to Docker's resolver and any other name over DNS over HTTPS through every configured resolver, and asks the gate again with `resolved_address` | `test_resolved_excluded_address_denied`, `test_resolved_address_of_decoy_denied`, `test_self_owned_lab_name_resolving_to_public_denied`, `test_a_lab_name_resolving_to_a_public_address_is_refused`, `test_the_second_gate_check_and_the_guard_see_the_chosen_address`, `test_a_private_answer_for_a_name_off_the_lab_is_refused_without_a_covering_entry`, `test_a_special_block_answer_is_refused` | AC-3, SC-7, SC-21 |
| DNS over HTTPS lookups of target names off the lab | A poisoned cache, a hostile network or one lying resolver choosing the address Knight scans; a container or Docker's resolver looking up the name | Built and tested: every configured resolver must answer and agree, DNSSEC is validated where signed, every answer and alias of both families is matched against exclusions and decoys, every agreed address is screened against non-routable ranges and Knight's own networks, and no container runs before the tool | `tests/test_authorize.py` (agreement and screen tests), `tests/test_run.py` (`test_a_name_off_the_lab_resolves_over_dns_over_https_and_starts_no_container_before_the_tool`), `tests/test_doh.py` | SC-21, SC-7 |
| Per-call egress guard | A tool reaching any address other than the one the gate approved, including after a DNS change; packets continuing after a halt | Built and tested: a guard container with only NET_ADMIN and NET_RAW sets a firewall open to one address; the tool runs in its network with no capabilities; a halt makes every guard drop all traffic | `test_real_guard_allows_only_the_approved_address` (live), `test_guard_runs_with_only_the_capabilities_it_needs`, `test_drop_all_tells_every_guard` | SC-7, SC-7(5), AC-4 |
| Hardened tool containers from fixed profiles | A tool run gaining a shell, extra flags, privileges or the target's name to resolve again | Built and tested: the binary is the entrypoint, slots fill whole arguments and refuse values that read as flags, forbidden flags are refused at load, images are pinned by digest, and the container has no capabilities, a read-only root, a non-root user and limits | `test_unsafe_profiles_are_refused`, `test_slot_values_cannot_become_flags`, `test_an_in_scope_scan_runs_hardened_and_keeps_its_output`, `test_a_hung_tool_is_killed` | CM-7, AC-6, SI-7 |
| Lab isolation on an internal network | The deliberately vulnerable lab being reached from outside, or reaching out | Built and tested (compose file in CI; live check opt-in) | `test_compose_file_ships_with_the_repo` in CI; `test_real_lab_comes_up_isolated_and_goes_down` with `KNIGHT_LAB_TESTS=1` | SC-7 |
| Owner-only permissions on Knight's state and the signing key | Another local user reading the key or editing the nonce ledger | Built and tested | `test_private_key_is_owner_only`, `test_ledger_is_created_owner_only`, `test_loose_state_fails`, `test_signing_key_permissions` | AC-3, IA-5 |
| Secret scanning | A credential committed to the tree or history | Built and tested | `secrets` job: gitleaks over the full history, binary verified by SHA-256 checksum | IA-5(7), SA-11 |
| Workflow audit and Actions pinned by commit SHA | A compromised or misconfigured GitHub Action | Built and tested | `workflow-audit` job (zizmor); `repo-checks` job requires a 40 character SHA on every `uses:` | SA-11, SR-3 |
| Pinned dependencies and images by digest | A changed upstream package or image running in CI or the lab | CI Python tools by hash and the lab image by digest: built and tested. Knight package dependencies by hash in `requirements-dev.txt` and tool images by digest (`src/knight/profile.py` refuses an unpinned image): built. Node dependencies in CI and signature checks: Designed, no milestone set | `pip install --require-hashes` in CI; `test_compose_file_ships_with_the_repo` checks the digest | SR-3, SI-7 |
| Gate test coverage floor and required checks on `main` | A pull request that weakens a rule or drops its test | Built and tested; locked tests and required reviewers Designed, M4 | `policy` job with `--coverage --threshold 100`; ruleset `protect-main` | CM-3, SA-11 |
| Repository checks | Compliance claims, broken links, catalog errors, an example scope claiming a verified signature | Built and tested | `repo-checks` job ([scripts/check_repo.py](../scripts/check_repo.py)) | SA-11 |
| Tool review cycle | A tool left in the catalog after it stops being maintained or its license changes | Built and tested | Weekly `repo-checks` run with `--strict-freshness` | SA-22 |
| Hash-chained audit log | An audit entry altered, deleted, reordered or forged unnoticed | Built and tested; outside anchor Open | `test_an_edited_entry_breaks_the_chain`, `test_a_rehashed_forgery_still_breaks_the_link`, `test_concurrent_writers_never_fork_the_chain`; `knight audit verify` | AU-9, AU-12 |
| Plans recorded in the audit chain and planned calls claimed once | A job run twice, from a stale plan, or in a form other than planned; a deleted plan hiding why a job ran | Built and tested | `tests/test_decision.py`; `knight audit decisions`, `knight audit attempts` | AU-3, AU-10, AU-12 |
| Attack graph from chain-verified records only | A fact planted by editing a run record, or by a record the chain does not name; target text becoming a reference | Built and tested | `tests/test_graph.py` (record, chain entry, evidence and shape checks, canonical IDs, pinned hash), including a live lab scan in the `lab` job | SI-7, SI-10 |
| Evidence hashing and per-engagement encryption | Evidence changed after collection, or read from disk or backups | Hashing built and tested (owner-only files named by SHA-256); encryption Designed, no milestone set | `test_an_in_scope_scan_runs_hardened_and_keeps_its_output`, `test_oversized_output_is_discarded` | SI-7, SC-28; NIST SP 800-115 section 7.4 |
| Run credentials that live 15<!--fact:credential_lifetime_minutes--> minutes, renewed every 1<!--fact:credential_renew_minutes--> min only after the scope signature, window, halt and refused-call checks, and revoked at once on halt; a renewal that fails on Knight's own infrastructure is recorded and retried three times before it revokes | A batch, or a stolen credential, outliving its authorization | Built and tested for batch runs; lane vault tokens and certificates Designed with team mode | `tests/test_credential.py` (`test_a_halt_revokes_at_once`, `test_renewal_fails_after_a_refused_call`, `test_a_batch_stops_starting_calls_once_its_credential_dies`, `test_a_renewal_that_fails_three_times_revokes_with_its_reason`) | IA-5, AC-6, AC-12 |
| Typed fields and references between targets and the planner | Planted instructions becoming arguments or targets | Built for fixed profile arguments from typed inputs; references designed, M2 | Planned: adaptive injection suite, M2 exit test | OWASP LLM01:2025, LLM06:2025 |

## 5. Evidence and records

### 5.1 What Knight records

| Record | Contents | Where | Status |
|--------|----------|-------|--------|
| Architecture decision records | Why each design choice was made and what lost | [decisions/](decisions/README.md) | In use |
| Signed scope | The engagement's targets, exclusions, decoys, window, authorization proof and standing approvals, with the operator's signature | The operator's scope file | Built |
| Per-call approvals | The exact call, expiry, nonce and signature | JSON written by `knight approve` | Built |
| Nonce ledger | Spent approval nonces, kept across restarts as a second witness beside the audit chain, which decides | `$KNIGHT_HOME/approvals.db` (SQLite) in solo mode; Postgres in team mode | Built in solo mode |
| Gate refusal reasons | Every reason a call was refused | Printed by `knight gate check`; kept in the run record and the audit chain by `knight run` | Built |
| Decision records per gated step | Options, scores, choice and reason; Skeptic and Defender notes for exploit and capture steps | `plan` entries in the audit chain, and each claim in its call's commit entry (`call_started`; `plan_claim` in chains from before it) | Built and tested |
| Attempt log | Every attempt, including failures and unreproducible findings | `call` entries in the audit chain, shown by `knight audit attempts` | Built and tested for calls that reach the profile check; malformed calls and calls a batch never started are reported by `knight run` only; a finding the replay does not reproduce is dropped by a `finding_dropped` entry, with its reason, that `knight audit attempts` lists beside the calls; for findings outside ZAP's baseline, with the lanes that make them |
| Run records | One owner-only JSON file per call under `$KNIGHT_HOME/runs/<run_id>/`: status, the call with its resolved address, gate reasons, the exact command, image digest, exit code, evidence hash and any rootful override. Knight version, catalog and policy hashes and model ids are Designed, no milestone set | Per call | Built |
| Evidence store | Raw tool output under its SHA-256 hash | `$KNIGHT_HOME/evidence/`, owner-only; encryption per engagement Designed, no milestone set | Built (hashing); Designed, no milestone set (encryption) |
| Audit chain | Every `knight run` outcome with its reasons and record hash, approval spends, halts and resumes, each entry carrying the previous entry's hash | `$KNIGHT_HOME/audit/<engagement>.jsonl`, owner-only | Built |
| Traces | OpenTelemetry spans with evidence hashes and references, without raw target content | Local JSON Lines file per run | Designed, no milestone set ([decision 0009](decisions/0009-telemetry.md)) |
| Signed report | Findings validated by a person, signed by the tester of record over the report hash | Report output | Designed, M3 |
| Cleanup attestation | Every change Knight made and how it was reverted | [cleanup-attestation.md](../templates/cleanup-attestation.md) | Hand-filled today; generating it from a change log is planned |

### 5.2 Retention and data handling

Retention, transfer, model provider use, legal hold, destruction and incident handling are agreed per engagement in the [data handling template](../templates/data-handling.md). The design keeps evidence for the agreed period and then destroys the engagement's data key ([architecture.md section 13](architecture.md#13-engagement-lifecycle)). Knight proves access to sensitive data by metadata, counts and hashes, and uses synthetic canary records for exfiltration tests; it can still record personal data incidentally. No milestone yet builds a legal hold flag that stops retention deletes ([LIMITATIONS.md](../LIMITATIONS.md)).

### 5.3 How an auditor verifies a claim

1. **Read the status.** A capability is present only when the [roadmap](roadmap.md) milestone table and the [README](../README.md) say it is built and a named test runs in CI.
2. **Run the tests.** From a clone, with Python 3.11<!--fact:python_min--> or later and the OPA 1.21.2<!--fact:opa_version--> release binary on your path, as CI installs it:

   ```sh
   opa test policy catalog examples/scope -v
   opa test policy catalog examples/scope --coverage --threshold 100 > /dev/null
   opa check --strict policy catalog examples/scope tests/property/gate_batch.rego
   pip install --require-hashes -r requirements-dev.txt
   python -m pytest -q
   python3 scripts/check_repo.py
   gitleaks git . --redact --no-banner --config .gitleaks.toml
   ```

   Each control row above names the test that proves it. The unit tests run the gate only on a release binary whose SHA-256 matches the one Knight pins (`src/knight/opa.py`): the one `KNIGHT_TEST_OPA` names, alone, when it is set, and otherwise the first found in `~/.knight/bin` or on your path. A build from source matches none, and the tests that need it skip locally and fail in CI. `KNIGHT_LAB_TESTS=1 python -m pytest -q tests/test_lab.py` also starts the real lab and checks that its network is internal.
3. **Read CI.** Every pull request shows the five<!--fact:required_checks--> required checks, and the workflow file shows what each job runs.
4. **Read the ruleset and CODEOWNERS.** The `protect-main` ruleset and [.github/CODEOWNERS](../.github/CODEOWNERS) show what protects `main` and who reviews policy changes.
5. **Check the history.** Decision records change only through superseding records or dated notes, and `main` has linear history.

When the audit chain lands, a reviewer will also check a run's audit chain with `knight verify-chain` without trusting Knight, compare the policy and catalog hashes in `run.json` with a release, and resolve every report claim to an evidence hash.

## 6. Engagement paperwork

The templates in [templates/](../templates/README.md) are the paperwork around an engagement. Each opens with a notice that it is a template only, not legal advice, that no lawyer has reviewed it, and that governing law is left blank.

| Template | Purpose |
|----------|---------|
| [authorization-letter.md](../templates/authorization-letter.md) | The system owner's written permission and the signer's authority to grant it |
| [rules-of-engagement.md](../templates/rules-of-engagement.md) | Targets, exclusions, windows, techniques, stop conditions, contacts including the white cell, and data handling |
| [scope-worksheet.md](../templates/scope-worksheet.md) | The interview that `knight init` turns into a scope file |
| [third-party-checklist.md](../templates/third-party-checklist.md) | Hosting, cloud, software as a service and model provider testing rules, checked before any target is listed |
| [data-handling.md](../templates/data-handling.md) | How evidence, captures and credentials are stored, kept, held and destroyed |
| [findings-report.md](../templates/findings-report.md) | The full and sanitized report, with a reproduce block per finding and a "not tested and why" section |
| [cleanup-attestation.md](../templates/cleanup-attestation.md) | What Knight changed and how each change was reverted |

The [templates index](../templates/README.md) gives their order of use and maps each scope field to the template it comes from. The forms and formats people fill in are still to be decided by the owner and will be finalized later.

## 7. Review cadence and maintenance

| When | What is reviewed | Where |
|------|------------------|-------|
| Every pull request | The five<!--fact:required_checks--> required checks | [maintenance.md](maintenance.md), "What runs automatically" |
| Weekly | Tools past their review date and example scopes whose window has ended fail the build; Dependabot proposes dependency updates | [maintenance.md](maintenance.md) |
| At least every 180<!--fact:review_every_days--> days per tool | Is it maintained, still in use, superseded, or under changed license terms | [maintenance.md](maintenance.md), "Reviewing a tool" |
| Every milestone close | Planned: a review of policy bypass, the evidence chain, documentation claims, an attack on Knight, a clean install and writing quality | [roadmap.md](roadmap.md), "Quality system" |
| Every release, and after any change to the gate, harness, a lane or a deployment file | The security checklist | [security-checklist.md](security-checklist.md) |

The security checklist marks each item **auto** (a test or CI check runs today), **manual** (a person reviews it each release and signs it off in the release notes) or **planned** (no check exists yet, with the milestone that adds it).

## 8. Known gaps

The known gaps, what Knight will not do, and the open legal questions are kept in one place: [LIMITATIONS.md](../LIMITATIONS.md). Read it before relying on anything on this page.
