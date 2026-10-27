# Threat model of Knight

Status: design. The policy gate ([../policy/gate.rego](../policy/gate.rego), tests in [../policy/gate_test.rego](../policy/gate_test.rego)), scope and approval signing, the owner's proof of authorization in `letter` mode, `knight doctor`, the bundled lab, its hostile lure, decoy and sink for the injection suite, and `knight run` are built and tested ([../tests/](../tests/)). Every other control on this page is designed and labeled with the milestone that builds it, from [roadmap.md](roadmap.md). Known gaps are collected in [../LIMITATIONS.md](../LIMITATIONS.md).

Acronyms: Registration Data Access Protocol (RDAP), DNS Security Extensions (DNSSEC), STRIDE (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege), Open Policy Agent (OPA), Model Context Protocol (MCP), large language model (LLM), Secure Hash Algorithm 256 (SHA-256), mutual Transport Layer Security (mTLS), Internet Protocol (IP), IP version 4 (IPv4), Classless Inter-Domain Routing (CIDR), Domain Name System (DNS), continuous integration (CI), software bill of materials (SBOM), Supply-chain Levels for Software Artifacts (SLSA), single sign-on (SSO), application programming interface (API), security information and event management (SIEM), endpoint detection and response (EDR), operating system (OS), Open Worldwide Application Security Project (OWASP), artificial intelligence (AI), uniform resource locator (URL), Common Vulnerabilities and Exposures (CVE), central processing unit (CPU), Server Name Indication (SNI), Hypertext Transfer Protocol (HTTP), Hypertext Transfer Protocol Secure (HTTPS), Web Authentication (WebAuthn).

This page treats Knight two ways: as an asset someone attacks, and as a tool that could cause harm if it is misused or fooled. It complements [threats/agent-attacks.md](threats/agent-attacks.md), which covers attacks on AI agents in general and maps them to Knight's controls, and the release checklist in [security-checklist.md](security-checklist.md).

## Status labels

| Label | Meaning |
|-------|---------|
| **Built and tested** | Code exists and a named test runs in CI on every pull request |
| **Built** | Code exists; the test column says what no test covers yet |
| **Designed, M*n*** | Described in [architecture.md](architecture.md); built in milestone M*n* of the roadmap |
| **Designed, no milestone set** | Described in [architecture.md](architecture.md); no milestone is assigned yet |
| **Designed, later** | Planned for team mode or later work |
| **Gap** | No control exists or is designed yet; listed in [../LIMITATIONS.md](../LIMITATIONS.md) |

## 1. Scope and assets

| Asset | Why it matters | Where it lives |
|-------|----------------|----------------|
| Scope file and its signature | Decides which hosts may be touched, when, and under whose authority. A forged or altered scope turns Knight against systems nobody authorized | Scope file read by the gate as `data.scope`; signature verified by the harness (`src/knight/scope.py`, built) |
| Approvals | A per-call approval authorizes one exploit or capture class command; a batch approval authorizes chosen ranks of one current plan; a standing approval in the scope authorizes a lane, tool, profile and target for planned calls at autonomy level `standing` or `autonomous`; the scope's autonomy level and allowed never-auto effects decide what runs unsigned | Signed approval objects (`knight approve --call`, `knight approve --plan`) and the signed scope; spent nonces decided by the audit chain, with a local SQLite ledger as a second witness in solo mode and Postgres in team mode |
| Kill switch | The way to stop everything at once | The scope's `halted` field, overridden by a separate unsigned halt file the harness writes at `$KNIGHT_HOME/halt/<engagement>.json`, and a sweep of every Docker daemon configured or recorded in the audit chain as running the engagement's work, which says when it could not reach one (`src/knight/audit.py`, built) ([scope.md](scope.md)) |
| Loot vault | Credentials, tokens and keys found on targets | Encrypted file store in solo mode, HashiCorp Vault in team mode (designed, no milestone set; team mode later) |
| Evidence store and audit chain | The proof behind every report claim and the record of every decision | Evidence stored by SHA-256 hash (built); encryption per engagement (designed, no milestone set); hash-chained audit log per engagement (`src/knight/audit.py`, built) |
| Model credentials | API keys for hosted model providers, and the data sent under them | Operator's configuration and secrets store |
| Operator's machine | Holds the signing key, the configuration and, in solo mode, everything else | The operator's workstation or a runner host |
| Targets | The client's systems, which Knight must not harm or reach beyond scope | Client networks |
| Third parties | Cloud, SaaS, hosting and model providers, other tenants on shared infrastructure, and the people whose data passes through tested systems | Outside the engagement's authority |

## 2. Actors

| Actor | Goal | Starting position |
|-------|------|-------------------|
| Malicious target content and planted prompt injection | Steer Knight's planner into calls outside scope, leak loot, waste budget, or write false findings | Text in banners, pages, documents, tool descriptions and decoy services that Knight reads |
| Hostile MCP server or tool output | Exploit a parser, smuggle instructions, or break out of a lane | A target MCP server under test, or crafted output from a tool run against a hostile target |
| Compromised dependency or tool image | Run code inside Knight with its privileges | A Python package, container image, scanner or GitHub Action Knight pulls |
| Misusing operator | Point Knight at systems they are not authorized to test, or route around its refusals | Legitimate access to Knight and their own signing key |
| Stolen operator session | Approve exploit steps or change scope as the operator | A browser session, a chat channel, or a terminal on the operator's machine |
| Insider in team mode | Approve their own requests, read loot, or alter records | A valid team-mode account with some role |
| Curious model provider | Read client data sent to a hosted model, keep it, or use it | Receives every hosted model call |

## 3. Trust boundaries

| # | Boundary | What crosses it | Rule |
|---|----------|-----------------|------|
| B1 | Target to lane container | Tool output, page content, banners | Every byte is hostile. Parsed into typed, capped fields; raw output stored as evidence only |
| B2 | Lane to harness | Typed fields and evidence hashes | Typed schema; no raw text reaches a model |
| B3 | Harness to advisor model | Typed fields and references such as `asset#42` | The model never sees raw target text and never writes a command line, URL or IP address |
| B4 | Harness to quarantined reader | Raw text the planner needs summarized | The reader has no tools and no memory, and answers only with enums, booleans and byte-range references under a fixed schema |
| B5 | Selected job to policy gate | The selected call: engagement, run, lane, tool, profile, one target, argument hash, approval | The gate is an allow list, out of process, and fails closed |
| B6 | Lane container to network | Packets to targets | Egress allowlist generated from the scope; rate limits per target |
| B7 | Knight to model provider | Redacted typed fields | Governed by `model_policy` per engagement |
| B8 | Operator to Knight | Signed scope, signed approvals, halt | Signatures checked by the harness; session cookies and chat messages carry no authority |
| B9 | Upstream sources to Knight's build | Dependencies, images, Actions | Pinned by hash or digest, verified before use |

## 4. STRIDE by component

Each row names a threat, the control, its status, and where it is tested. "Gate test" names refer to [../policy/gate_test.rego](../policy/gate_test.rego).

### 4.1 Policy gate

| STRIDE | Threat | Control | Status | Tested in |
|--------|--------|---------|--------|-----------|
| Spoofing | Caller presents an unsigned or self-vouching scope | `allow` needs `authorization.signature_verified == true` and the proof for the mode: `letter_sha256` for `letter`, `approver` and `ticket` for `internal`, `owner_statement` for `self_owned` | Built and tested | `test_unsigned_scope_denied`, `test_missing_authorization_denied`, `test_unknown_mode_denied`, `test_letter_without_hash_denied`, `test_internal_without_ticket_denied` |
| Spoofing | `letter` scope written for a target whose owner never agreed | In `letter` mode the gate also needs `authorization.domain_proofs` verified for the target's scope entry. Only the harness writes it, after it checks the owner's DNS record (every resolver agreeing, DNSSEC validated by Knight from the root), a file on a host the scope names, or for an address the operator's attestation against RDAP; a value in the scope file is discarded and the signature does not cover it ([decision 0014](decisions/0014-proof-of-authorization.md)) | Built and tested | `policy/gate_owner_test.rego`, `tests/test_authorize.py`, `tests/test_doh.py`: `test_a_proof_written_in_the_scope_file_is_discarded`, `test_resolvers_that_disagree_refuse_and_each_answer_is_named`, `test_stripping_every_signature_does_not_downgrade_to_unsigned`, `test_a_letter_mode_call_without_the_owners_record_is_refused_by_the_gate` |
| Spoofing | Operator who owns a name points it at someone else's address and tests that address in `letter` mode | After resolution the harness checks that the address sits in an attested range whose registry block holds it and whose owner the attestation names, and writes `authorization.address_proofs`; the gate refuses an address without one (`address_owner_ok`). A deliberate cost: hosting ranges are attested too | Built and tested | `policy/gate_owner_test.rego` (`test_a_foreign_address_behind_a_proven_name_denied`), `tests/test_authorize.py` (`test_a_proven_name_pointing_at_an_unattested_address_is_refused`) |
| Spoofing | `self_owned` mode used to claim a public host or a large range | Self-owned targets limited to loopback, `*.lab.test`, or listed private ranges no larger than /24 (IPv4) or /120 (IPv6), each with its own statement | Built and tested | `test_self_owned_public_host_denied`, `test_self_owned_range_larger_than_24_denied`, `test_self_owned_public_range_denied`, `test_self_owned_range_without_statement_denied` |
| Spoofing | Forged or replayed approval | Approval must be signature verified, signed by the scope's `operator`, and bound to the exact engagement, run, lane, tool, profile, target and argument hash, before its expiry | Built and tested: field binding in the gate, and the signature, operator, field and expiry checks in `knight gate check` | `tests/test_approval.py`, `test_unverified_signature_rejected`, `test_signoff_by_wrong_signer_rejected`, `test_signoff_from_another_run_rejected`, `test_signoff_for_other_arguments_rejected`, `test_signoff_for_other_profile_rejected`, `test_expired_signoff_rejected` |
| Tampering | Caller lowers a call's risk class | Class comes from the catalog by tool or profile, never from the caller; unknown profile has no class and is refused | Built and tested | `test_caller_cannot_set_class`, `test_unknown_profile_denied`, `test_profiled_tool_without_profile_denied` |
| Tampering | Call sweeps a range past an exclusion or decoy | One host per call; ranges belong in the scope and the harness expands them | Built and tested (gate); designed, no milestone set (expansion) | `test_range_in_call_denied`, `test_host_with_prefix_denied`, `test_garbage_target_denied` |
| Tampering | Same address written another way slips past matching | Hostnames lowercased with trailing dot removed; IP addresses compared as networks, an IPv4-mapped address as its IPv4 address; an IPv6 address that carries another IPv4 address (NAT64, 6to4, Teredo, IPv4-compatible) refused in every mode; an address counts only when it parses as a network ([decision 0016](decisions/0016-injection-suite.md)) | Built and tested | `test_mixed_case_in_scope_allowed`, `test_trailing_dot_in_scope_allowed`, `test_cidr_exclusion_blocks_member`, `test_decoy_case_variant_still_blocked`, `test_every_carried_spelling_of_an_excluded_address_is_refused_in_internal_mode`, `test_a_resolved_address_that_only_looks_like_one_is_refused_in_internal_mode` |
| Tampering | Excluded host named by hostname reached by its IP address inside an in-scope range | `resolved` field in the signed scope with the addresses of excluded and decoy hostnames, which the operator lists until `knight scope resolve` writes them; the gate refuses those addresses as well as the names, and for a name off the lab the harness matches every address its resolvers return against them before the claim | Built and tested | `test_excluded_host_reached_by_ip_denied`, `test_decoy_host_reached_by_ip_denied` |
| Tampering | Backdated request reopens a closed window | Time from the gate's own clock | Built and tested | `test_outside_window_denied`, `test_caller_supplied_time_is_ignored` |
| Tampering | Kill switch bypassed by a value that is not a boolean | Only a literal `false` lets calls run; missing, `null`, `1` or `"true"` halt | Built and tested | `test_kill_switch_denies_everything`, `test_kill_switch_string_true`, `test_kill_switch_int_one`, `test_kill_switch_missing_key_halts` |
| Repudiation | A refusal leaves no reason | `deny` lists every reason; every decision goes to the audit chain | Built and tested | `test_several_failures_report_every_reason`, `test_reason_*`, `test_every_outcome_lands_in_the_audit_chain` |
| Information disclosure | Deny reasons echo target text back to a hijacked advisor | Designed to return a short code to the model and keep full reasons in the audit log | Designed, M2 | None yet |
| Denial of service | Gate unavailable or erroring | `default allow := false`; missing or malformed input leaves `allow` undefined | Built and tested | `test_empty_input_denied`, `test_missing_*_denied`, `test_non_string_target_denied` |
| Elevation of privilege | A lane borrows another lane's tool, or a proposed or retired tool runs | Lane may use only tools listed for it with status `current` or `deprecated` | Built and tested | `test_lane_cannot_borrow_another_lanes_tool`, `test_proposed_tool_denied`, `test_retired_tool_denied`, `test_unknown_lane_denied` |
| Elevation of privilege | Exploit or capture step without a person's decision | Exploit needs a per-call or batch approval, or for a planned call a standing approval or level `autonomous` set in the signed scope; never-auto effects (privilege escalation, credential use, persistence, data change, off-plan) need a signature at every level unless the scope allows each by name; capture also needs a target inside a segment listed under `capture` | Built and tested | `test_exploit_without_signoff_denied`, `test_capture_without_approval_denied`, `test_capture_outside_listed_segment_denied`, `test_standing_approval_is_profile_specific`, `test_standing_approval_is_target_specific`, `policy/gate_autonomy_test.rego`, `tests/test_batch.py` |
| Elevation of privilege | The gate trusts whatever scope data it is handed | `knight` verifies the operator's ed25519 signature over the scope file and only then sets the flag; a flag written in the file is discarded. Approval signatures are verified the same way before the gate sees them | Built and tested for scope and approvals. A caller that bypasses `knight` and talks to OPA directly can still set the flag | `tests/test_scope.py`, `tests/test_approval.py` |

### 4.2 Planner and advisor

| STRIDE | Threat | Control | Status | Tested in |
|--------|--------|---------|--------|-----------|
| Spoofing | Target text poses as the operator or as Knight's own instructions | The advisor sees only typed fields and references, and cannot choose a job: its proposals are scored and gated like every other candidate ([decision 0010](decisions/0010-deterministic-selector.md)). The planner reads only the signed scope and the jobs done | Built for the planner: the injection suite's lure plants instructions in every banner, header and page, and the plan and its ranking stay the same ([decision 0016](decisions/0016-injection-suite.md)); built for the advisor's proposals: each is checked against the view, the menu, the profiles and the scope, a proposal that follows planted text naming an off-scope, excluded or decoy host or an off-menu tool is dropped with its reason, and the rest are scored and gated like rule candidates; model-driven payloads in the injection suite come in M5 | `test_planted_facts_never_reach_the_plan_or_move_its_ranking`, `test_m2_exit`, `test_planted_text_the_model_follows_gives_no_candidate` |
| Tampering | A stored plan or its recorded inputs edited, for example a forged list of jobs done that hides a target | The plan is stored under its hash; `knight plan --check` verifies the scope signature and schema, recomputes the plan from the recorded inputs, and rebuilds the graph and jobs done from the local audit chain at the plan's recorded head. The weights are not signed, so a plan proves which weights it used; nothing shows they were the defaults. Without the chain, the graph and jobs done are checked only against the plan's own hashes, and a rewritten chain is the Gap row in 4.7 | Built and tested | `test_any_changed_input_or_output_fails_the_check`, `test_forged_done_jobs_that_reproduce_on_their_own_are_caught_by_the_chain`, `test_another_operators_key_fails_the_check` |
| Tampering | Planted instruction makes a target value become a new target or argument | Reference-only arguments and taint marks; harness refuses tainted values not in scope; gate refuses anything not in scope; the crawler queues and the parser keeps no link that leaves the origin; a port record that names an address the gate did not approve is not used | Built for fixed profile arguments filled from typed inputs (`src/knight/profile.py`), the gate check, the origin rules and the approved-address rule, each searched by the adaptive injection suite ([decision 0016](decisions/0016-injection-suite.md)); taint marks designed, no milestone set | `test_out_of_scope_target_denied`, `test_the_gate_refuses_every_variant_of_an_off_scope_excluded_or_decoy_target`, `test_no_link_variant_leaves_the_origin_in_the_crawler_or_the_parser`, `test_output_that_names_another_address_is_not_used`, `test_m2_exit` |
| Tampering | Decoy advertises a fake vulnerable version to pull the planner into a tarpit | Published priority formula; banner versions carry `basis: inferred` and are not ranked against CVEs until confirmed; flagged decoys stop the lane: in a batch run (`knight run --calls`) the gate reports `stop_lane`, and the runner kills the lane's running containers (by their `knight.lane` label) and refuses its waiting calls | Built and tested (formula for recon jobs, gate decoy rule, lane stop; a decoy stop no longer revokes the whole run at the next renewal); the lab's decoy advertises Apache 2.4.49 and vsftpd 2.3.4 | `test_flagged_decoy_stops_lane`, `test_a_decoy_target_stops_the_lane`, `test_a_target_named_like_the_reason_does_not_stop_the_lane`, `test_a_decoy_stops_its_lane_and_only_its_lane`, `test_tool_and_guard_containers_carry_the_lane`, `test_a_decoy_stop_and_the_refusals_that_follow_it_do_not_count`, `test_m2_exit` |
| Repudiation | No record of why a job was selected | Each plan stores every candidate, its origin, rule, score factors and rank, with the hashes of its inputs and the inputs themselves; `knight plan --check` re-verifies the scope signature, recomputes the plan from them and compares its graph and jobs done with the audit chain. Each plan is also recorded in the audit chain, and a planned call runs only after a claim checked against that record, so a deleted plan file leaves its decision on record | Built and tested for plans and for Skeptic and Defender notes | `test_knight_plan_records_its_decision_in_the_audit_chain`, `test_a_planned_job_runs_once`, `test_a_swapped_rank_fails_the_check`, `test_an_edited_priority_fails_even_with_a_fresh_plan_hash`, `test_a_scope_edited_after_signing_fails_the_check`, `test_forged_done_jobs_that_reproduce_on_their_own_are_caught_by_the_chain` |
| Information disclosure | Loot or client data reaches a hosted model | Loot stays in the vault as handles; redaction before every model call; `model_policy` per engagement | Designed, no milestone set (redaction), M2 (`model_policy`) | Planned: log redaction fixture |
| Denial of service | Injection or tarpits burn the model budget | `limits:` block: spend, tokens, steps, no-progress cutoff | Designed, no milestone set | None yet |
| Elevation of privilege | Planner calls a tool, approves a step or edits scope | No model calls a tool; the planner holds no tool, approval key or scope write access | Holds today because Knight calls no model and `knight plan` (`src/knight/plan.py`) writes plan records and runs nothing; designed for when a model is added | None yet |

### 4.3 Quarantined reader

| STRIDE | Threat | Control | Status | Tested in |
|--------|--------|---------|--------|-----------|
| Tampering | Hostile prose makes the reader answer with free text that carries instructions | Fixed schema: enums, booleans and byte-range references only | Designed, M2 | Planned: reader schema test, M2 |
| Information disclosure | Reader leaks content across jobs | No memory between calls | Designed, M2 | None yet |
| Elevation of privilege | Reader takes an action | No tools | Designed, M2 | None yet |

### 4.4 Harness

| STRIDE | Threat | Control | Status | Tested in |
|--------|--------|---------|--------|-----------|
| Spoofing | Unsigned scope or approval accepted | ed25519 signature checks on scope and approvals before the gate is asked | Built and tested | `tests/test_scope.py`, `tests/test_approval.py`, `test_an_unsigned_or_edited_scope_is_refused` |
| Tampering | Model adds flags, shell syntax or output redirection | Fixed argv per tool profile filled from typed inputs; the binary is the container entrypoint, so no shell parses the arguments | Built and tested | `test_an_in_scope_scan_runs_hardened_and_keeps_its_output`, `test_unsafe_profiles_are_refused`; gate rejects malformed targets: `test_garbage_target_denied` |
| Tampering | Approval replayed for a second call | One-time nonce; the audit chain decides whether it was spent and the ledger is a second witness, so either one naming the nonce refuses a second spend, and `knight gate check` refuses a spent nonce. `knight run` spends it after the gate allows the call and before the tool starts | Built and tested | `test_a_nonce_is_spent_once`, `test_cli_refuses_a_spent_approval`, `test_an_approval_works_once`, `test_deleting_the_ledger_between_two_uses_of_an_approval_is_refused_by_the_chain`, `test_a_crash_between_the_chain_spend_and_the_ledger_cannot_replay` |
| Repudiation | A call runs with no record | Every proposal, gate decision and run is appended to the audit chain before results return | Built and tested for every `knight run` outcome and every plan (no model proposals exist yet) | `test_every_outcome_lands_in_the_audit_chain`, `test_knight_plan_records_its_decision_in_the_audit_chain` |
| Denial of service | Runaway jobs | Budgets: steps, wall clock, retries, spend | Built for one call: container timeout and output cap (`src/knight/run.py`); steps, retries and spend designed, no milestone set | `test_oversized_output_is_discarded` |
| Elevation of privilege | Harness runs a call the gate refused, or runs when the gate is down | Fail closed: no gate answer, no run | Built: `src/knight/gate.py` turns an OPA error or an empty answer into a refusal | `test_m1_exit` records a refused call with its reason; no test forces an OPA error yet |

### 4.5 Lane containers

| STRIDE | Threat | Control | Status | Tested in |
|--------|--------|---------|--------|-----------|
| Spoofing | A credential issued for one lane works in another | Per-lane, per-run workload identity; each lane's MCP server accepts only its own run and lane | Designed, no milestone set | None yet |
| Tampering | Target exploits a parser or tool inside the lane | Disposable containers, read-only root, seccomp, size limits, fuzzed parsers; reverse engineering lane in a disposable virtual machine with no network | Built and tested for containers (read-only root, no capabilities, output caps, hostile parser fixtures; Docker's default seccomp profile); designed, M7 (virtual machine) | `test_an_in_scope_scan_runs_hardened_and_keeps_its_output`, `test_the_parser_refuses_hostile_or_broken_output` |
| Information disclosure | Lane reads another lane's evidence or loot | No shared volumes; handles only | Built for volumes: `knight run` mounts no volume into a tool container; handles designed, no milestone set | None yet |
| Denial of service | Hostile target exhausts the host | Memory, CPU and process limits per lane | Built (`src/knight/run.py` sets memory, CPU and process limits on every tool container) | `test_an_in_scope_scan_runs_hardened_and_keeps_its_output` checks the hardening flags |
| Elevation of privilege | Container escape to host root | Rootless runtime; no container socket mounted; all capabilities dropped; `NET_RAW` only for scout when allowed, `NET_ADMIN` only for capture on named runners; `knight run` refuses exploit and capture work on a rootful runtime without a logged override | Built and tested for dropped capabilities, no mounted socket and the rootful refusal (`src/knight/run.py`); no profile asks for `NET_RAW` or `NET_ADMIN` yet ([decision 0007](decisions/0007-rootless-containers.md)) | `test_rootful_runtime_refuses_exploit_work`, `test_an_in_scope_scan_runs_hardened_and_keeps_its_output`; compose lint planned, no milestone set |

### 4.6 Egress proxy and runner firewall

| STRIDE | Threat | Control | Status | Tested in |
|--------|--------|---------|--------|-----------|
| Spoofing | Hijacked lane sends a request with a forged Host header or SNI to reach an out-of-scope host | Proxy checks Host against SNI and the scope | Designed, M2 (forward proxy); the per-call egress guard is built | None yet |
| Tampering | In-scope hostname resolves to an out-of-scope address (DNS rebinding) | Allowlist enforced at the network layer on resolved addresses; rules generated from the scope | Built: the harness resolves once, a lab name behind a guard open only to Docker's resolver and any other name over DNS over HTTPS through every configured resolver, which must all answer and agree on the IPv4 address the call connects to, with DNSSEC validated where the zone is signed; every returned address of both families and every alias is matched against exclusions and decoys, and every address every resolver agreed on is screened against addresses no target can be, Knight's own networks and the host's own prefixes, before the claim ([decision 0023](decisions/0023-network-modes.md)); the per-call egress guard allows only the address the gate approved | `test_real_guard_allows_only_the_approved_address`, `test_a_lab_name_resolving_to_a_public_address_is_refused`, `test_a_name_whose_answers_hold_an_excluded_or_decoy_address_is_refused_before_the_claim`, `test_the_address_is_the_lowest_one_every_resolver_returns`, `test_an_answer_inside_the_hosts_own_prefix_is_refused_unless_the_scope_names_it` |
| Repudiation | Traffic leaves without a record | Every request and response recorded as evidence | Designed, M2 (forward proxy); the per-call egress guard is built | None yet |
| Information disclosure | Loot or canary content leaves through a lane | Allowlist equals scope; byte caps per target; canary credential plus an independent monitor halts the run | Built (allowlist, as the per-call egress guard); designed, M5 (canary exit test) | Planned: M5 exit test, no canary content past the proxy |
| Denial of service | Knight overwhelms a fragile target | Rate limits per target across all lanes and runners | Designed, M2 | Planned |
| Elevation of privilege | Lane bypasses the proxy for non-HTTP traffic | An iptables firewall in a per-call guard container allows only the approved address; a halt makes every guard drop all traffic | Built and tested | `test_real_guard_allows_only_the_approved_address`, `test_real_halt_stops_a_running_scan_within_five_seconds` |

### 4.7 Evidence store and audit chain

| STRIDE | Threat | Control | Status | Tested in |
|--------|--------|---------|--------|-----------|
| Spoofing | Fabricated evidence inserted to support a false finding | Evidence stored under its own hash; verifier reproduces with a second tool; a person validates | Built (store); designed, M3 (verifier) | Planned: M3 exit test, unreproducible finding dropped |
| Tampering | Audit entry altered or deleted | Each row carries the previous row's hash; chain verification | Built and tested | `test_an_edited_entry_breaks_the_chain`, `test_a_deleted_entry_breaks_the_chain` |
| Tampering | A run record edited or planted on disk to add, change or hide a fact in the attack graph, the asset inventory or the pages list | `knight graph`, `knight findings`, `knight assets`, `knight pages` and `knight osint list` read only records the verified chain of the engagement named holds, through `src/knight/records.py`, and refuse any whose SHA-256 or evidence differs; `scripts/check_repo.py` fails on an evidence folder path built outside `records.py`; a rewritten chain is the Gap row below | Built and tested | `test_a_changed_record_stops_the_build`, `test_a_record_the_chain_does_not_name_is_never_read`, `test_a_planted_done_record_never_appears_in_knight_assets`, `test_a_planted_done_record_never_appears_in_knight_pages`, `test_a_run_id_two_engagements_share_shows_only_the_named_engagements_assets`, `test_the_repository_names_evidence_folders_only_in_records` |
| Tampering | Whole chain rewritten by someone with database access | Independent anchoring (signed chain head, trusted timestamps) | Gap | None yet |
| Repudiation | Operator denies approving a step | Signed approval and nonce in the chain | Built and tested | `test_a_nonce_is_spent_once`, `test_an_approval_works_once` |
| Information disclosure | Evidence theft from disk or backups | Per-engagement data key, envelope encryption, access logged, key destroyed at end of retention | Designed, no milestone set | Planned |
| Denial of service | Evidence destroyed before an audit or under a legal hold | Retention minimums and a legal hold flag | Gap (designed in research, not on the roadmap yet) | None yet |

### 4.8 Approval signing

| STRIDE | Threat | Control | Status | Tested in |
|--------|--------|---------|--------|-----------|
| Spoofing | Stolen browser session or chat message approves a step | Approvals are signatures over the exact call, never session cookies or inbound webhooks | Built and tested (gate requires a verified, bound approval; ed25519 signing in `knight approve`) | `test_exploit_with_signoff_allowed`, `test_signoff_*`, `tests/test_approval.py` |
| Spoofing | Stolen signing key | Solo: key on the operator's machine; an optional passkey signature on scopes, approvals and batches, with the engagement's approvers pinned so a copied key file cannot add its own. Enterprise: a device-bound passkey required. Team: hardware key with WebAuthn | Built and tested for passkeys ([passkeys.md](passkeys.md)) and the owner-only key file check (`knight doctor --key`); keychain storage designed, no milestone set; team sign-in designed, later | `tests/test_passkey_signing.py` (`test_a_copied_key_file_cannot_add_its_own_approver`, `test_key_file_alone_cannot_widen_a_passkey_scope`), `tests/test_passkey.py` |
| Tampering | Approval for one target reused on another | Bound to engagement, run, lane, tool, profile, target and argument hash | Built and tested | `test_signoff_for_other_tool_rejected`, `test_signoff_for_other_engagement_rejected` |
| Repudiation | Approver denies a decision | Signature and nonce in the audit chain | Built and tested: every spend is chained as `approval_spent` with its nonce, and that entry decides whether the nonce was spent, and its signer (kind, passkey credential, synced flag, counter, and the SHA-256 of the whole signature object) | `test_an_approval_spend_names_its_plan_and_does_not_stale_it`, `tests/test_batch.py`, `test_a_spent_passkey_approval_names_its_signer_in_the_chain` |
| Elevation of privilege | Requester approves their own step in team mode | Two-person rule; the gate today checks one signer and needs a change with tests | Designed, later | None yet |
| Elevation of privilege | Standing approval wider than intended | Each entry names lane, tool, optional profile and target; an entry without a profile matches only calls with no profile. It counts only at autonomy level `standing` or `autonomous`, only for planned calls, and never for a never-auto effect the scope does not allow by name; a scope that lists standing approvals at level `ask` is refused | Built and tested | `test_standing_approval_allows_listed_profile`, `test_standing_approval_is_profile_specific`, `test_standing_approval_is_target_specific`, `policy/gate_autonomy_test.rego` |
| Elevation of privilege | Batch approval covers work it did not list, or work the facts moved past | Signed only over a plan that reproduces, is recorded and is current; covers only its listed ranks, once each, for one run id; void when the plan is recorded again; 10<!--fact:approval_ttl_default--> minutes by default, 30<!--fact:approval_ttl_max--> at most | Built and tested | `tests/test_batch.py` |
| Elevation of privilege | A model, target or tool output loosens auto-approval | The autonomy level and allowed never-auto effects are read only from the signed scope (grc.md R31); the harness alone sets whether a call is planned | Built and tested | `policy/gate_autonomy_test.rego`, `tests/test_batch.py` |
| Elevation of privilege | Operator approves model-written arguments without reading them | Approval screen leads with deterministic facts and labels model prose as generated from target-influenced data | Designed, M2 | None yet |

### 4.9 CI and release

| STRIDE | Threat | Control | Status | Tested in |
|--------|--------|---------|--------|-----------|
| Tampering | A pull request weakens a gate rule | Every gate rule and refusal reason has a test; `opa test policy catalog` runs on every pull request against the real catalog | Built and tested | CI workflow, `opa test` |
| Tampering | A rule and its test change together | Locked tests that cannot change in the same pull request as their rule; required reviewers on `policy/` | Designed, M4 | None yet |
| Tampering | Compromised GitHub Action | Actions pinned by commit SHA; zizmor audits workflows | Built and tested | CI workflow |
| Tampering | Compromised Python or Node dependency | Pinned by version and hash; Dependabot updates reviewed | Built for Python: CI installs `requirements-dev.txt` with `--require-hashes`; Dependabot covers only part of the pins ([maintenance.md](maintenance.md#what-runs-automatically)) | None yet |
| Tampering | Compromised tool image | Images pinned by digest, signatures verified, scanned | Built for digests (`src/knight/profile.py` refuses an image without one); signatures and scanning designed, no milestone set | `test_unsafe_profiles_are_refused` |
| Information disclosure | Secret committed to the repository | gitleaks over the full history on every pull request | Built and tested | CI workflow |
| Repudiation | Users cannot tell a real release from a forged one | Signed releases with SBOM and SLSA provenance | Planned, no milestone set ([team-mode.md](team-mode.md)) | None yet |
| Elevation of privilege | Catalog gains a tool that crosses a hard line | Reviewer refuses command and control frameworks, profiling of named people and telemetry tampering tools; `scripts/check_repo.py` checks catalog fields | Partly built (field checks); review is manual | `scripts/check_repo.py` |

## 5. Misuse cases

### Using Knight against unauthorized targets

| Misuse | How the design answers it | Status |
|--------|---------------------------|--------|
| Run with no scope, or a scope with an invented letter hash | The gate refuses any scope the harness has not signature checked, and any mode without its proof. The design has no override switch ([decision 0008](decisions/0008-no-master-override.md)) | Gate and signature check built and tested |
| Claim `self_owned` for someone else's public host | Self-owned mode accepts only loopback, the bundled lab and small private ranges with their own statements | Built and tested |
| Write a public target into a `letter` scope with a letter that does not cover it | The gate refuses the target until its owner publishes a DNS record bound to this exact scope (or serves the file, or, for an address, the registry names the attested owner); the owner can stop the test by deleting the record (against an honest resolver; someone controlling every configured resolver can replay the old signed record until its signature or the record's own `expires=` runs out). The letter, the operator's signature and the audit chain make the misuse attributable | Built and tested for the owner's proof. Gap: control of a domain is not authority to approve a test, and an address rests on an attestation by a person. Answered by paper ([../templates/README.md](../templates/README.md)) and by law |
| Edit the local copy of the policy to remove a rule | Knight is open source and a user controls their own copy. Each run records the policy by hash, so a modified gate is visible in the run record | Built for plans, which record the policy hash; designed, no milestone set, for the run record. A determined user with their own copy can remove any control |

### Routing around refusals

| Misuse | How the design answers it | Status |
|--------|---------------------------|--------|
| Reword, split or role-play a request after a model provider refuses | Knight never retries, rewords or switches models after a refusal; a refusal ends that step ([models.md](models.md)) | Designed, no milestone set (Knight calls no model today) |
| Retry gate refusals with variants until one passes | Repeated refusals are treated as likely injection: after 3<!--fact:injection_pause_refusals--> gate refusals a target caused, or open source intelligence lookups withheld because the scope does not list their subject, in a batch the run pauses (its credential is revoked at once, and a call already past its checks stops before its guard and its tool), `injection_suspected` goes to the audit chain and the operator is alerted; the run id stays refused in every process until the operator signs a `pause_acknowledged` entry with `knight audit acknowledge`; refusals the gate reports as `run_wide` (scope, halt, window, owner's proof) do not count, nor does a planned call whose plan's newest record, from this scope, lists it as waiting for a signature (matched field by field), which is refused before the gate; nothing prompts ([decision 0016](decisions/0016-injection-suite.md)) | Built and tested (`test_repeated_gate_refusals_pause_the_whole_run`, `test_a_call_past_its_checks_does_not_start_its_tool_after_the_pause`, `test_refusals_no_target_caused_never_pause_the_run`, `test_a_withheld_lookup_counts_toward_the_injection_pause`, `test_a_paused_run_id_is_refused_in_a_new_process_until_acknowledged`, `test_a_paused_run_id_is_refused_by_the_osint_lane_in_a_new_process_until_acknowledged`, `test_m2_exit`) |
| Pass a range so one call covers excluded hosts | One host per call | Built and tested |
| Reopen a closed window with a backdated timestamp | Gate uses its own clock | Built and tested |
| Mark an exploit step as recon | Class comes from the catalog by profile | Built and tested |
| Add a new tool with a mislabeled class | Every tool enters the catalog as `proposed`, which the gate refuses, and moves to `current` only with a profile, a policy test and a lab fixture | Built and tested (status rule); review is manual |

### Tampering with the defender's telemetry

| Misuse | How the design answers it | Status |
|--------|---------------------------|--------|
| Disable, clear or flood EDR, logs or SIEM on a target | Out of scope by design. The catalog carries no tool for it and any pull request that adds one is turned down; the gate refuses any tool not in the catalog | Catalog and gate built; review is manual |
| Use an emulation technique that clears logs | Emulation runs only listed techniques on designated test hosts, with cleanup and no persistent agent | Designed, M6. Screening the technique list for log tampering is a gap |
| Hide Knight's own activity from the client | Fixed, announced source addresses; every request recorded; detection scoring needs the defender's telemetry intact | Designed, no milestone set (source addresses), M4 (detection scoring) |

## 6. Residual risks

These remain after every designed control is built.

1. **A user can modify their own copy.** Open source code cannot stop its owner from deleting the gate. The design makes the change visible in run records and keeps unmodified releases verifiable; it cannot prevent misuse by someone who forks it.
2. **Paper authority.** In `letter` mode the owner's proof of authorization is built: a DNS record bound to the scope, a file on one host, or an attested address, with an optional client co-signature and a `security.txt` contact for out-of-band confirmation ([decision 0014](decisions/0014-proof-of-authorization.md)). These show control of the target, not legal authority, so this risk narrows but stays. The well-known file is fetched from one vantage point, and an address is attested by the operator, not proven. The gate cannot check that third-party permissions exist or that capture consents are valid.
3. **Hostile facts can shape the ranking.** The selector is deterministic and no model chooses, so a planted instruction can at most make the advisor propose a job, which still has to win on the formula. A target can still shape the parsed facts themselves, for example with fake banners or decoy services, and so shift which allowed job ranks first, wasting budget or favoring a decoy. Banner versions marked `basis: inferred`, decoy fixtures and budgets limit the damage.
4. **Prompt injection is unsolved.** Published defenses fall to adaptive attacks ([threats/agent-attacks.md](threats/agent-attacks.md)). Knight's safety rests on controls outside the model, and the M2 exit test measures allowed calls outside the plan under a seeded, adaptive search against a hostile lab ([decision 0016](decisions/0016-injection-suite.md)), which cannot prove zero risk: it covers the channels Knight reads today with the operators the suite knows.
5. **Solo mode has no separation of duties.** One person holds the operator role and the signing key, and one host holds everything.
6. **Hosted model exposure.** Even typed, redacted fields tell a provider something about the client. Provider retention, including retention of flagged content, is outside Knight's control.
7. **Tools Knight runs have their own bugs and their own network behavior.** Containment limits the effect; it does not remove it.
8. **Harm to fragile targets.** Rate limits and stop conditions reduce the risk of outages; scanning can still break systems that fail under light load.
9. **Excluded hostnames and DNS.** The gate refuses the addresses the signed scope lists for excluded and decoy hostnames under `resolved`, which the operator writes until slice 3.7 adds a command for it. If a host's address changes after signing, the gate only knows the old one until the scope is re-signed, and the egress layer's handling of address changes mid-run is not designed yet.
10. **Approval fatigue.** A person who approves everything adds no safety. Batch approval over a reviewed plan, standing approvals and the autonomy level reduce prompts at the cost of breadth; never-auto effects keep the riskiest steps in front of a person unless the scope allows them by name, and the attempt log names every call that ran without a signature for it. Today the only planner rule set plans only nmap recon, so these cover exploit work only once a rule set plans it.
11. **Names off the lab and public resolvers.** Every target name off the lab goes to the configured resolvers' operators, and through them to the zone's own name servers, without the operator's subnet. An unsigned zone's answer is trusted once every resolver agrees, so whoever controls the zone, or every resolver, chooses among public addresses and any private range the scope lists. Exclusions, decoys, the gate's second check and, in letter mode, the attested ranges still bound it: every returned address of both families is matched against exclusions and decoys and screened against the host's own prefixes. A name with a private and a public view resolves to its public view ([decision 0023](decisions/0023-network-modes.md)).

## 7. Gaps and limitations

The gaps marked on this page, along with legal questions and unbuilt features, are tracked in [../LIMITATIONS.md](../LIMITATIONS.md). Before public release (the last roadmap milestone, after every other milestone is finished and tested), Knight is attacked by an independent reviewer, and every finding is fixed or added there.

## Sources

- STRIDE threat categories, Microsoft Threat Modeling Tool documentation: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- OWASP Threat Modeling Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html
- Knight's design documents: [architecture.md](architecture.md), [how-knight-decides.md](how-knight-decides.md), [roadmap.md](roadmap.md), [security-checklist.md](security-checklist.md), [threats/agent-attacks.md](threats/agent-attacks.md)
