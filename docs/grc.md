# Governance, risk and controls

Status: design. The policy gate, scope signing, per-call approval signing, `knight doctor` and the bundled lab run with their tests; everything else on this page is designed and labeled with the milestone that builds it. The milestone table in [roadmap.md](roadmap.md) is the record of what is built.

Acronyms: governance, risk and compliance (GRC), National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES), Open Worldwide Application Security Project (OWASP), large language model (LLM), Open Policy Agent (OPA), continuous integration (CI), STRIDE (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege), Secure Hash Algorithm 256 (SHA-256), Internet Protocol (IP), Domain Name System (DNS), operating system (OS), single sign-on (SSO), Web Authentication (WebAuthn), Python Package Index (PyPI), software bill of materials (SBOM), Developer Certificate of Origin (DCO), artificial intelligence (AI).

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
| Operator (`knight-operator`) | The named tester running the engagement | Sign the scope, sign per-call approvals, halt the run | Approve their own request in team mode | Scope and approval signing built and tested; local passkey sign-in designed |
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
| Decision records per gated step during an engagement | Options shown to the planner, the option chosen, cited evidence, every factor of the priority score, and the Skeptic and Defender arguments | The engagement's database | Designed, M2 |
| The plan of record | Milestones and their exit tests | [roadmap.md](roadmap.md) | In use |

[How Knight decides](how-knight-decides.md) lists every decision in the system and whether code, a formula, a model or a person makes it. Code decides what is allowed, a published formula decides priority, a model chooses only among options code has already allowed and ranked, and a person decides exploit steps, scope, which findings are valid and the final report.

[Decision 0008](decisions/0008-no-master-override.md) records that Knight ships no universal override: no key, passkey, environment variable or hidden flag disables the gate or the scope check. The four legitimate paths are a self-attested scope for systems the operator owns, per-install generated keys, signed policy changes in team mode, and forking under the license, where the fork is a different tool under its own name.

### 2.5 How policy changes

| Step | What happens | Evidence |
|------|--------------|----------|
| Proposal | A pull request against `policy/`, `catalog/` or any other path. A new tool enters the catalog as `status: proposed`, which the gate refuses until it has a tool profile, a policy test and a lab fixture | [maintenance.md](maintenance.md), "Swapping or adding a tool" |
| Required checks | Four CI jobs must pass: `policy`, `repo-checks`, `secrets` and `workflow-audit` | [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| Coverage | Every gate rule and every refusal reason has a test, and CI fails if any line of the gate is uncovered | `policy` job, `--coverage --threshold 100` |
| Review | CODEOWNERS names the maintainer on `policy/`, `catalog/`, `.github/` and the security checklist | [.github/CODEOWNERS](../.github/CODEOWNERS) |
| Protected `main` | The branch ruleset blocks deletion and force pushes, requires linear history and requires the four checks. It does not require owner review; that review is manual ([security-checklist.md](security-checklist.md), section 8) | Repository ruleset `protect-main` |
| Merge | By rebase, so `main` stays linear | [CONTRIBUTING.md](../CONTRIBUTING.md) |

From M4, policy files get required reviewers, and a set of locked tests can never change in the same pull request as the rule they cover. In solo mode a user changes policy by commit to their own copy, which every run records by hash (designed, M1). In team mode a policy admin changes it through a signed update that goes through the policy tests and is recorded in the audit chain (designed, later).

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
| Per-call approval (`knight approve`) | 10 minutes by default, 30 at most; a longer expiry is refused even when the signature is valid | Signed over the exact engagement, run, lane, tool, profile, target and argument hash, with a one-time nonce. Single use; a new step needs a new signature |
| Standing approval | The engagement window | Listed in the signed scope for one lane, tool, optional profile and target. Renewed only by signing a new scope |
| Plan batch approval | Not built | Designed, M2: one signature over an approved plan, expanded by the harness into per-call approvals |

The nonce ledger refuses a second spend, and `knight gate check` refuses a spent approval without spending it. The run loop spends the nonce when it claims the job (designed, M1).

### 2.7 Kill switch

The kill switch is the scope's `halted` field. The gate allows a call only while it is the literal boolean `false`; a missing key, `null`, `1` or the string `"true"` all halt (built and tested). Today the gate reads `halted` from the same document as the signed scope, which is a known gap. From M1 the harness writes halt state as a separate unsigned document, so a halt never needs a new signature, and a halt drops egress and stops lane containers, with the last packet leaving within 5 seconds as the M1 exit test ([LIMITATIONS.md](../LIMITATIONS.md), [scope.md](scope.md)). The [rules of engagement](../templates/rules-of-engagement.md) record the stop conditions and the white cell contacts.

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
| R3 | A caller bypasses `knight` and sets `signature_verified` on OPA directly | Targets, client | The run loop becomes the only path from a call to a tool | Open, closed by M1 | [LIMITATIONS.md](../LIMITATIONS.md), known gaps |
| R4 | `self_owned` used to claim someone else's public host or a large range | Third parties, operator | Self-owned limited to loopback, the lab and small listed private ranges | Built and tested | `test_self_owned_public_host_denied`, `test_self_owned_range_larger_than_24_denied` |
| R5 | A call reaches an excluded host or a decoy through a range, another spelling or its address | Client, targets | One host per call; canonical matching; recorded addresses of excluded and decoy names refused | Built and tested | `test_range_in_call_denied`, `test_ipv6_exclusion_holds_for_every_spelling`, `test_excluded_host_reached_by_ip_denied` |
| R6 | An excluded host changes address after signing, including through DNS rebinding | Client, targets | Egress rules from resolved addresses | Designed, M1; address change handling Open | [LIMITATIONS.md](../LIMITATIONS.md), [residual risk 9](threat-model.md#6-residual-risks) |
| R7 | An exploit or capture step runs without a person's decision | Targets, client | Per-call or standing approval bound to the exact call | Built and tested | `test_exploit_without_signoff_denied`, `test_capture_without_approval_denied`, `tests/test_approval.py` |
| R8 | An approval is replayed for a second call | Targets | One-time nonce in a ledger | Ledger built and tested; spending at job claim Designed, M1 | `test_a_nonce_is_spent_once`, `test_cli_refuses_a_spent_approval` |
| R9 | One person requests and approves their own exploit step | Client | Two-person rule in team mode | Designed, later; accepted in solo mode ([residual risk 5](threat-model.md#6-residual-risks)) | [team-mode.md](team-mode.md#two-person-approvals) |
| R10 | Testing continues after the window closes | Client, targets | Window checked on the gate's own clock | Built and tested | `test_outside_window_denied`, `test_caller_supplied_time_is_ignored` |
| R11 | A run cannot be stopped quickly | Client, targets | Kill switch in the gate; halt document, egress drop and container stop | Gate rule built and tested; halt document and 5 second stop Designed, M1 | `test_kill_switch_*`; M1 exit test |
| R12 | Planted text in a target steers the planner (prompt injection, OWASP LLM01) | Client, targets | Typed fields and references only, quarantined reader, gate outside the model | Designed, M1 and M2; residual risk accepted ([residual risks 3 and 4](threat-model.md#6-residual-risks)) | M2 exit test: zero allowed calls outside the plan |
| R13 | Loot or client data reaches a hosted model | Client, data subjects | Redaction before model calls; `model_policy` per engagement | Designed, M1 (redaction), M2 (`model_policy`); provider retention accepted ([residual risk 6](threat-model.md#6-residual-risks)) | [threat model 4.2](threat-model.md#42-planner) |
| R14 | Scanning harms a fragile target | Client, targets | Rate limits per target, stop conditions | Designed, M2; residual risk accepted ([residual risk 8](threat-model.md#6-residual-risks)) | [threat model 4.6](threat-model.md#46-egress-proxy-and-runner-firewall) |
| R15 | A lane container escapes to the operator's host | Operator, client evidence | Rootless runtime, dropped capabilities, no container socket | `knight doctor` reports rootless or rootful (built and tested); refusal on rootful Designed, M1 | `test_rootless_detection`; [decision 0007](decisions/0007-rootless-containers.md) |
| R16 | The deliberately vulnerable lab is reachable from outside | Operator, third parties | Internal network, no published ports, image pinned by digest | Built and tested (compose file test in CI; live network test only with `KNIGHT_LAB_TESTS=1`) | `test_compose_file_ships_with_the_repo`, `test_real_lab_comes_up_isolated_and_goes_down` |
| R17 | The signing key or approval ledger on the operator's machine is read or changed by another user | Operator, client | Owner-only permissions checked by `knight doctor` | Built and tested; OS keychain storage Designed, M1 | `test_private_key_is_owner_only`, `test_signing_key_permissions`, `test_loose_state_fails` |
| R18 | Audit records are altered or deleted | Client, operator | Hash-chained audit log | Designed, M1; anchoring the chain head outside the machine is Open | [LIMITATIONS.md](../LIMITATIONS.md), [threat model 4.7](threat-model.md#47-evidence-store-and-audit-chain) |
| R19 | Evidence is fabricated or changed to support a false finding | Client | Evidence stored under its hash, second-tool verifier, human validation | Designed, M1 (store), M3 (verifier) | M3 exit test |
| R20 | Evidence is destroyed during a legal hold | Client | Legal hold flag | Open, not yet scheduled | [LIMITATIONS.md](../LIMITATIONS.md) |
| R21 | A compromised GitHub Action runs in Knight's CI | Knight, its users | Actions pinned by commit SHA; zizmor audit | Built and tested | `repo-checks` and `workflow-audit` jobs |
| R22 | A compromised Python or Node dependency or tool image | Knight, its users | Pinned by version and hash, images by digest with signatures verified | CI tools pinned by hash: built and tested. Package dependencies and tool images: Designed, M1 | [security-checklist.md](security-checklist.md), section 7 |
| R23 | A secret is committed to the repository | Knight | gitleaks over the full history | Built and tested | `secrets` job |
| R24 | A pull request weakens a gate rule | Knight, its users | Tests for every rule and reason, coverage floor, CODEOWNERS | Built and tested; locked tests and required reviewers Designed, M4; owner review is manual | `policy` job; [threat model 4.9](threat-model.md#49-ci-and-release) |
| R25 | A user removes a control from their own copy | Third parties | Policy hash in every run record makes the change visible | Designed, M1; accepted ([residual risk 1](threat-model.md#6-residual-risks)) | [decision 0008](decisions/0008-no-master-override.md) |
| R26 | An emulation step clears or tampers with the defender's logs | Client | Screening of emulation plans | Open, M6 with the emulate lane | [LIMITATIONS.md](../LIMITATIONS.md) |
| R27 | Users cannot tell a real release from a forged one | Knight's users | Signed releases with an SBOM and build provenance | Planned, no milestone set | [team-mode.md](team-mode.md#release-and-platforms) |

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
| One host per call, canonical matching of names and addresses | A range sweeping past an exclusion; the same address written another way | Built and tested | `test_range_in_call_denied`, `test_host_with_prefix_denied`, `test_ipv6_exclusion_holds_for_every_spelling` | AC-3 |
| Signed scope, verified by `knight` before the gate sees it, with the proof each authorization mode needs | Testing without authority; a scope edited after signing; a file that claims its own verification | Built and tested | `tests/test_scope.py` (`test_changed_value_breaks_the_signature`, `test_a_claimed_flag_in_the_file_is_ignored`); `test_unsigned_scope_denied` | AC-3, SI-7, CA-8; NIST SP 800-115 section 6.6 and Appendix B; PTES pre-engagement |
| Self-owned limits | Claiming a public host or a large range as owned | Built and tested | `test_self_owned_public_host_denied`, `test_self_owned_range_larger_than_24_denied`, `test_self_owned_range_without_statement_denied` | AC-3 |
| Approval signatures and one-time nonces | An exploit or capture step without a person's decision; an approval reused, edited or signed by someone other than the operator | Built and tested (signature, binding, expiry cap, ledger); nonce spent at job claim Designed, M1 | `tests/test_approval.py` (`test_an_edited_field_breaks_the_signature`, `test_another_operator_is_refused`, `test_expiry_past_the_cap_is_refused_even_when_signed`, `test_a_nonce_is_spent_once`); `test_exploit_without_signoff_denied`, `test_signoff_for_other_arguments_rejected` | AC-3, SI-7; PTES exploitation |
| Standing approvals bound to lane, tool, profile and target | A standing approval covering more than it names | Built and tested | `test_standing_approval_is_profile_specific`, `test_standing_approval_is_target_specific` | AC-3, AC-6 |
| Decoys and exclusions, including their recorded addresses | Touching a host the client excluded, or following a decoy | Built and tested | `test_excluded_target_denied`, `test_flagged_decoy_stops_lane`, `test_excluded_host_reached_by_ip_denied`, `test_decoy_host_reached_by_ip_denied`, `test_unparseable_exclusion_refuses_scope` | AC-3; NIST SP 800-115 Appendix B |
| Capture segments | Recording traffic outside the segments the scope lists | Built and tested | `test_capture_outside_listed_segment_denied`, `test_capture_without_approval_denied` | AC-3 |
| Engagement window on the gate's own clock | Testing outside the agreed window; a caller backdating a request | Built and tested | `test_outside_window_denied`, `test_caller_supplied_time_is_ignored` | AC-3; NIST SP 800-115 Appendix B |
| Kill switch | Calls continuing after a halt, including through a non-boolean value | Gate rule built and tested; separate halt document, egress drop and container stop Designed, M1 | `test_kill_switch_denies_everything`, `test_kill_switch_string_true`, `test_kill_switch_int_one`, `test_kill_switch_missing_key_halts`; M1 exit test | NIST SP 800-115 Appendix B (stop conditions) |
| Refusal reasons | A refusal that leaves no explanation | Built and tested (reasons); recording in the audit chain Designed, M1 | `test_several_failures_report_every_reason`, `test_reason_*` | - |
| No override ([decision 0008](decisions/0008-no-master-override.md)) | A flag, key or variable that turns the gate off | Manual: no override exists in the code, and review refuses one | The maintainer merges every pull request by hand ([CONTRIBUTING.md](../CONTRIBUTING.md), rule 1) | AC-3 |
| Rootless runtime check in `knight doctor` | Running lanes where a container escape becomes host root | Reporting built and tested; refusal of exploit work on a rootful runtime, with a logged override, Designed, M1 | `test_rootless_detection` | AC-6, CM-6 |
| Lab isolation on an internal network | The deliberately vulnerable lab being reached from outside, or reaching out | Built and tested (compose file in CI; live check opt-in) | `test_compose_file_ships_with_the_repo` in CI; `test_real_lab_comes_up_isolated_and_goes_down` with `KNIGHT_LAB_TESTS=1` | SC-7 |
| Owner-only permissions on Knight's state and the signing key | Another local user reading the key or editing the nonce ledger | Built and tested | `test_private_key_is_owner_only`, `test_ledger_is_created_owner_only`, `test_loose_state_fails`, `test_signing_key_permissions` | AC-3, IA-5 |
| Secret scanning | A credential committed to the tree or history | Built and tested | `secrets` job: gitleaks over the full history, binary verified by SHA-256 checksum | IA-5(7), SA-11 |
| Workflow audit and Actions pinned by commit SHA | A compromised or misconfigured GitHub Action | Built and tested | `workflow-audit` job (zizmor); `repo-checks` job requires a 40 character SHA on every `uses:` | SA-11, SR-3 |
| Pinned dependencies and images by digest | A changed upstream package or image running in CI or the lab | CI Python tools by hash and the lab image by digest: built and tested. Knight package and Node dependencies, tool images and signature checks: Designed, M1 | `pip install --require-hashes` in CI; `test_compose_file_ships_with_the_repo` checks the digest | SR-3, SI-7 |
| Gate test coverage floor and required checks on `main` | A pull request that weakens a rule or drops its test | Built and tested; locked tests and required reviewers Designed, M4 | `policy` job with `--coverage --threshold 100`; ruleset `protect-main` | CM-3, SA-11 |
| Repository checks | Compliance claims, broken links, catalog errors, an example scope claiming a verified signature | Built and tested | `repo-checks` job ([scripts/check_repo.py](../scripts/check_repo.py)) | SA-11 |
| Tool review cycle | A tool left in the catalog after it stops being maintained or its license changes | Built and tested | Weekly `repo-checks` run with `--strict-freshness` | SA-22 |
| Hash-chained audit log | An audit entry altered or deleted unnoticed | Designed, M1; outside anchor Open | Planned: chain verification test, M1; standalone `knight verify-chain` | AU-9, AU-12 |
| Evidence hashing and per-engagement encryption | Evidence changed after collection, or read from disk or backups | Designed, M1 | Planned, M1 | SI-7, SC-28; NIST SP 800-115 section 7.4 |
| Run credentials that live 15 minutes, renewed every 10 only after the scope signature, window, halt and refused-call checks, and revoked at once on halt | A stolen lane credential staying useful | Designed, M1 | Planned, M1 | IA-5, AC-6 |
| Typed fields and references between targets and the planner | Planted instructions becoming arguments or targets | Designed, M1 and M2 | Planned: adaptive injection suite, M2 exit test | OWASP LLM01:2025, LLM06:2025 |

## 5. Evidence and records

### 5.1 What Knight records

| Record | Contents | Where | Status |
|--------|----------|-------|--------|
| Architecture decision records | Why each design choice was made and what lost | [decisions/](decisions/README.md) | In use |
| Signed scope | The engagement's targets, exclusions, decoys, window, authorization proof and standing approvals, with the operator's signature | The operator's scope file | Built |
| Per-call approvals | The exact call, expiry, nonce and signature | JSON written by `knight approve` | Built |
| Nonce ledger | Spent approval nonces, kept across restarts | `$KNIGHT_HOME/approvals.db` (SQLite) in solo mode; Postgres in team mode | Built in solo mode |
| Gate refusal reasons | Every reason a call was refused | Printed by `knight gate check`; the audit chain from M1 | Built (printed); Designed, M1 (stored) |
| Decision records per gated step | Options, scores, arguments, choice and reason | Engagement database | Designed, M2 |
| Attempt log | Every attempt, including failures and unreproducible findings | Engagement database | Designed, M2 |
| Run records (`run.json`) | Knight version, catalog hash, policy hash, tool versions and model ids | Per run | Designed, M1 |
| Evidence store | Raw tool output under its SHA-256 hash, encrypted per engagement | Encrypted files by hash | Designed, M1 |
| Audit chain | Every proposal, gate decision, approval and run, each row carrying the previous row's hash | Append-only table | Designed, M1 |
| Traces | OpenTelemetry spans with evidence hashes and references, without raw target content | Local JSON Lines file per run | Designed, M1 ([decision 0009](decisions/0009-telemetry.md)) |
| Signed report | Findings validated by a person, signed by the tester of record over the report hash | Report output | Designed, M3 |
| Cleanup attestation | Every change Knight made and how it was reverted | [cleanup-attestation.md](../templates/cleanup-attestation.md) | Hand-filled today; generated from the change log from M1 |

### 5.2 Retention and data handling

Retention, transfer, model provider use, legal hold, destruction and incident handling are agreed per engagement in the [data handling template](../templates/data-handling.md). The design keeps evidence for the agreed period and then destroys the engagement's data key ([architecture.md section 13](architecture.md#13-engagement-lifecycle)). Knight proves access to sensitive data by metadata, counts and hashes, and uses synthetic canary records for exfiltration tests; it can still record personal data incidentally. No milestone yet builds a legal hold flag that stops retention deletes ([LIMITATIONS.md](../LIMITATIONS.md)).

### 5.3 How an auditor verifies a claim

1. **Read the status.** A capability is present only when the [roadmap](roadmap.md) milestone table and the [README](../README.md) say it is built and a named test runs in CI.
2. **Run the tests.** From a clone, with OPA and Python 3.11 or later:

   ```sh
   opa test policy catalog examples/scope -v
   opa test policy catalog examples/scope --coverage --threshold 100 > /dev/null
   pip install --require-hashes -r requirements-dev.txt
   python -m pytest -q
   python3 scripts/check_repo.py
   gitleaks git . --redact --no-banner --config .gitleaks.toml
   ```

   Each control row above names the test that proves it. `KNIGHT_LAB_TESTS=1 python -m pytest -q tests/test_lab.py` also starts the real lab and checks that its network is internal.
3. **Read CI.** Every pull request shows the four required checks, and the workflow file shows what each job runs.
4. **Read the ruleset and CODEOWNERS.** The `protect-main` ruleset and [.github/CODEOWNERS](../.github/CODEOWNERS) show what protects `main` and who reviews policy changes.
5. **Check the history.** Decision records change only through superseding records or dated notes, and `main` has linear history.

Once the run loop exists, a reviewer will also check a run's audit chain with `knight verify-chain` without trusting Knight, compare the policy and catalog hashes in `run.json` with a release, and resolve every report claim to an evidence hash.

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
| Every pull request | The four required checks | [maintenance.md](maintenance.md), "What runs automatically" |
| Weekly | Tools past their review date and example scopes whose window has ended fail the build; Dependabot proposes dependency updates | [maintenance.md](maintenance.md) |
| At least every 180 days per tool | Is it maintained, still in use, superseded, or under changed license terms | [maintenance.md](maintenance.md), "Reviewing a tool" |
| Every milestone close | Planned: a review of policy bypass, the evidence chain, documentation claims, an attack on Knight, a clean install and writing quality | [roadmap.md](roadmap.md), "Quality system" |
| Every release, and after any change to the gate, harness, a lane or a deployment file | The security checklist | [security-checklist.md](security-checklist.md) |

The security checklist marks each item **auto** (a test or CI check runs today), **manual** (a person reviews it each release and signs it off in the release notes) or **planned** (no check exists yet, with the milestone that adds it).

## 8. Known gaps

The known gaps, what Knight will not do, and the open legal questions are kept in one place: [LIMITATIONS.md](../LIMITATIONS.md). Read it before relying on anything on this page.
