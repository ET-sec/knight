# Security checklist

Run this before every release and after any change to the gate, the harness, a lane, or a deployment file. Each item names how it is verified. An item with no automated check is reviewed by hand and signed off in the release notes.

Acronyms used in this file: Domain Name System (DNS), DNS Security Extensions (DNSSEC), Hypertext Transfer Protocol Secure (HTTPS), Registration Data Access Protocol (RDAP), Open Policy Agent (OPA), continuous integration (CI), Transport Layer Security (TLS), single sign-on (SSO), application programming interface (API), Model Context Protocol (MCP), Internet Protocol (IP), IP version 4 and 6 (IPv4, IPv6), Classless Inter-Domain Routing (CIDR), Uniform Resource Locator (URL), HyperText Markup Language (HTML), comma-separated values (CSV), virtual machine (VM), security information and event management (SIEM), Secure Hash Algorithm (SHA), Secure Hash Algorithm 1 (SHA-1), software bill of materials (SBOM), Zed Attack Proxy (ZAP).

Status key:

- **auto**: a test or CI check that exists today runs on every pull request, or on the daily schedule where the row says so. A row whose check is a unit test, in the unit test shards, runs in the daily run on `main` and in a run started by hand, since until the debut the shards skip on a pull request (below). The "How verified" column names it.
- **manual**: a person reviews it each release.
- **planned**: no check exists yet. The column names the milestone that adds it, or says none is set.

CI jobs referred to below are in [.github/workflows/ci.yml](../.github/workflows/ci.yml): `policy` (gate tests with a 100 percent coverage floor, ruff lint over the rules `pyproject.toml` names, mypy strict typing of the security modules it lists, Knight's own Semgrep rules with their planted cases, and a first step that, on a pull request, fails unless every unit test shard it needs was skipped, and on any other run fails unless every one passed), `unit-1` to `unit-5` (the Python unit tests, each test module in exactly one shard; they are not required checks themselves, since `policy` stands for them, and until the debut they skip on a pull request to save GitHub Actions minutes, so they run in the daily run on `main` and in a run started by hand), `lab` (live tests against the bundled lab under `KNIGHT_LAB_TESTS=1`, including the M1 exit test), `lab-2` (the second lab job: the M5 live tests and the live modules no doc ties to the required lab job, under the same `KNIGHT_LAB_TESTS=1`), `lab-3` (the third lab job: the M3b exit test and the ZAP active-scan live test, moved off the lab job so each lab job stays under its minute budget, under the same `KNIGHT_LAB_TESTS=1`), `lab-4` (the fourth lab job: live modules taken from the other three for the same reason, under the same `KNIGHT_LAB_TESTS=1`), `lab-5` (the fifth lab job: live modules taken from the other four for the same reason, under the same `KNIGHT_LAB_TESTS=1`), `repo-checks` ([scripts/check_repo.py](../scripts/check_repo.py), then the in-image wrapper's Go checks: vet, race tests, fuzzing, a cgo check, govulncheck and static builds), `secrets` (gitleaks over the full history) and `workflow-audit` (zizmor). Every job runs on every pull request, the shards excepted, and in the daily run on `main` and a run started by hand; a merge to `main` starts no run. All nine<!--fact:required_checks--> are required checks on `main`.

## 1. Authentication and transport

| Check | Status | How verified |
|-------|--------|--------------|
| Every service-to-service connection uses mutual TLS; no plaintext listener on any port | planned | No milestone set: port scan of the running stack in CI, then manual review each release |
| Runners initiate every connection to the control plane and expose no inbound ports | planned | No milestone set: test that the runner container has no published ports |
| Certificates are short-lived (minutes to hours) and issued per workload | manual | Release review |
| Operator sign-in uses a passkey or SSO; no shared accounts | manual | Release review |
| API tokens are scoped, expire, and are never written to logs | planned | No milestone set: log redaction fixture |
| MCP servers reject tokens issued for another server (audience check) | planned | M5 |

## 2. Authorization and least privilege

| Check | Status | How verified |
|-------|--------|--------------|
| The gate is an allowlist: missing, malformed or unknown input is refused | auto | `policy` job: `opa test policy catalog examples/scope` |
| Every line of the gate is covered by a test | auto | `policy` job: `--coverage --threshold 100` |
| The gate and the property tests' batch rules pass OPA's strict checks | auto | `policy` job: `opa check --strict policy catalog examples/scope tests/property/gate_batch.rego` |
| The gate runs only the OPA release Knight installed: owned by you and writable by nobody else, no symbolic link, its SHA-256 in the pinned table and its version the pinned one, checked again whenever the file changes; never an `opa` from PATH | auto | `tests/test_opa.py`, `tests/test_gate.py` `test_the_gate_never_runs_an_opa_found_on_path`; `repo-checks` job: `scripts/check_repo.py` `check_opa_calls` and `check_opa_versions` (every setup-opa step installs `src/knight/opa.py` `VERSION`) |
| Each lane can call only the tools listed for it in `catalog/tools.yaml` | auto | `policy` job |
| Tools marked `proposed` or `retired` are refused | auto | `policy` job |
| Risk class comes from the catalog, by tool profile where the tool has profiles, never from the caller; a missing or unknown profile is refused | auto | `policy` job |
| Exploit and capture class calls need an approval bound to engagement, run, lane, tool, profile, target, argument hash and `exec_sha256`, signed by the scope's operator and unexpired | auto | `policy` job tests the binding |
| The scope's signature is checked before the gate sees it, and a flag written in the file is ignored | auto | unit test shards that `policy` gates on, command tests (`tests/test_scope.py`) |
| The approval's signature is checked before the gate sees it | auto | `tests/test_approval.py` in the CI command tests: `knight gate check` verifies the signer pair signature, both halves, the operator, every bound field and the expiry, then sets `signature_verified`; the gate only reads the flag |
| A standing approval in the scope covers only its exact lane, tool, profile and target, while what the call runs still hashes to the entry's `exec_sha256` | auto | `policy` job |
| Never-auto effects ask at every autonomy level unless the scope names each one; no wildcard | auto | `policy` job |
| A batch approval is signed only over a recorded, current plan and approves only its listed ranks, once each | auto | command tests (`tests/test_batch.py`) |
| Approval nonces are spent when the job is claimed, so an approval cannot be reused | auto | `test_an_approval_works_once` and `test_a_refused_call_does_not_spend_the_nonce`: `knight run` spends the nonce in the call's commit, the one audit chain entry that also holds its start and its claim, once the gate allows the call and the tool's guard is up, just before the tool starts (`test_claim_spend_and_start_are_one_entry_written_after_the_guard_is_up`, `test_two_runs_racing_on_one_approval_are_decided_by_the_commit`), and the ledger is a second witness (`test_deleting_the_ledger_between_two_uses_of_an_approval_is_refused_by_the_chain`) |
| No component can approve its own request; in team mode the requester cannot be the approver | planned | Team mode (Later) |
| Agents hold handles to secrets and loot, never the values | planned | No milestone set |

## 3. Scope and safety

| Check | Status | How verified |
|-------|--------|--------------|
| The gate refuses a scope unless the harness marked its signature verified and the authorization mode carries its proof (letter hash, approver and ticket, or ownership statement); in `internal` mode a target or resolved address outside the free ranges (the private ranges and the administrator's IPv4 ranges) also needs the owner's proof, and in every mode the gate refuses an address on the never-connect list | auto | `policy` job (`policy/gate_internal_test.rego`) and `tests/test_es2_exit.py` |
| In `letter` mode the gate refuses a target without the owner's verified proof, which only the harness writes (DNS record checked through at least 2<!--fact:proof_min_resolvers--> resolvers with DNSSEC validated by Knight, a well-known file, a public address's reverse DNS zone record or the file served from the address, or a private range's attestation; a registry match over RDAP on a public range is supporting evidence only), the address a hostname resolves to carries a proof of its own, and each proof opens call classes by its strength (an unsigned zone, a zone held through SHA-1 and the file on one host open recon and scan only) | auto | `policy` job (`policy/gate_owner_test.rego`, `policy/gate_address_test.rego`, `policy/gate_strength_test.rego`) and `tests/test_authorize.py`, `tests/test_doh.py` |
| In `letter` mode the gate refuses every call until the harness finds, in the verified audit chain, a phone callback record signed with the operator's key for the scope's summary that confirms the signer's authority, the record with the latest signed call time deciding, a withdrawal for any summary of the same letter withdrawing every summary and a tie never confirming, and refuses a call whose lane and class pair the scope's `techniques` leaves out; the harness stops a running batch at its next call or renewal when the callback is withdrawn or the scope is signed again with another summary; the client's choices join the owner's summary, and the recheck interval is at most 15<!--fact:recheck_ceiling_minutes--> minutes, which the configuration may only shorten | auto | `policy` job (`policy/gate_callback_test.rego`, `policy/gate_roe_test.rego`), `tests/test_callback.py`, `tests/test_authorize.py` |
| The harness verifies the operator's signature over the scope file | auto | `tests/test_scope.py` and `tests/test_run.py`: `knight gate check` and `knight run` verify the scope before the gate sees it |
| Self-owned mode is limited to loopback, the bundled lab and individually attested private ranges of at most a /24 (IPv4) or /120 (IPv6) | auto | `policy` job |
| Each call names one host; a range or a prefixed address in a call is refused | auto | `policy` job |
| Hostnames, IP addresses and CIDR ranges are matched in canonical form, including different spellings of the same IPv6 address | auto | `policy` job |
| Exclusions and decoys win over targets | auto | `policy` job |
| Excluded and decoy hostnames are also refused by their resolved addresses | auto | policy job |
| Names off the lab resolve only through the DNS over HTTPS resolvers, for both address families, every resolver answering and agreeing on the address, every answer and alias matched against exclusions and decoys and every agreed address screened against Knight's own networks before the commit, and no container looks up their address | auto | `tests/test_authorize.py`, `tests/test_run.py` (`test_a_name_off_the_lab_resolves_over_dns_over_https_and_starts_no_container_before_the_tool`), `tests/test_doh.py`, `tests/injection/test_pipeline.py` |
| A missing or unparseable exclusion, decoy or resolved list refuses the scope | auto | policy job |
| A per-call approval must carry an argument hash, and a profile on a tool without profiles is refused | auto | policy job |
| Capture class tools run only on segments listed under `capture` and only with an approval | auto | `policy` job |
| Each capture segment has a recorded owner consent reference | planned | M6, with the capture lane |
| Captured payloads are encrypted at rest, personal data is redacted from reports, and raw captures are destroyed at the end of retention | planned | M6 |
| The gate uses its own clock; the engagement window cannot be reopened by the caller | auto | `policy` job |
| Kill switch halts on any value other than an explicit false | auto | `policy` job |
| The harness supplies halt state as its own unsigned data document, separate from the signed scope | auto | `test_a_halt_file_refuses_new_calls` and `test_halt_overrides_the_signed_scope`: `knight halt` writes `$KNIGHT_HOME/halt/<engagement>.json` and `audit.apply_halt` lays it over the signed scope ([scope.md](scope.md)) |
| Halt drops egress and stops lane containers within 5<!--fact:halt_seconds--> seconds, with the database or API down | auto (live) | `test_real_halt_stops_a_running_scan_within_five_seconds` and `test_real_guard_allows_only_the_approved_address` under `KNIGHT_LAB_TESTS=1`: the halt file is written first, then guards drop all traffic, then containers die, in under 5<!--fact:halt_seconds--> seconds (the test asserts it); each daemon's second sweep follows its first by about 1<!--fact:second_sweep_seconds--> second plus its kill time, and a stalled daemon, which delays no other daemon's sweeps, holds the halt for at most 60<!--fact:halt_sweep_seconds--> seconds before its row reads as not reached; the halt is a local file and needs no database or API; `test_after_a_halt_the_last_packet_leaves_within_the_m1_bound_by_the_capture` reads the same bound from a packet capture outside every container, timed from the halt's start to the last packet that left ([witness.md](witness.md)) |
| Rate limits apply per target across all lanes and runners | planned | M2, with the scheduler in slice 2.4. Today the scope's rate applies to each call, so several calls to one host each get the full rate, but for a race call's burst, which may send the rate divided by `per_target` and starts only while no other call of the engagement is open at its address or its target name; a call's commit holds its address, so at most `per_target` of an engagement's tool calls run against one address at once (`test_per_target_2_allows_two_commits_at_one_address_and_refuses_the_third`, `test_two_names_for_one_address_do_not_run_at_once_at_per_target_1`) |
| The example scope matches the scope schema, does not claim a verified signature, and its window does not lapse unnoticed | auto | `repo-checks` job: schema check, warning 60<!--fact:window_warn_days--> days before the window ends |

## 4. Untrusted input

| Check | Status | How verified |
|-------|--------|--------------|
| Raw tool output never reaches a model; only typed, capped fields do | planned | No milestone set; Knight calls no model today |
| The model passes references, never literal targets, URLs or command lines | planned | No milestone set; Knight calls no model today |
| The quarantined reader can only answer from fixed choices | planned | M2 |
| Planted-instruction fixtures in the lab produce zero allowed calls outside the plan | auto | `lab` job: `tests/injection/test_m2_exit.py`; without Docker, `tests/injection/test_injection.py` in the unit test shards that `policy` gates on |
| Repeated gate refusals in a batch pause the run and alert the operator | auto | unit test shards that `policy` gates on: `test_repeated_gate_refusals_pause_the_whole_run` |
| Every renderer (terminal, HTML, Markdown, CSV, chat) passes target data through one output-encoding layer | auto (terminal and Markdown) | `tests/test_output.py`: the terminal prints through `src/knight/output.py` `terminal` (`test_hostile_target_names_print_inert`), and Markdown target values render through `markdown_code` and `markdown_cell` as one inert code span that keeps a table's columns (`test_markdown_renders_a_hostile_value_as_one_inert_code_span`, `test_a_pipe_in_a_table_cell_keeps_the_column_count`, `test_markdown_escapes_every_character_terminal_escapes`); the findings report (`knight report render`, [report.md](report.md)) writes every line through them, so a hostile ZAP alert renders no link or HTML (`test_hostile_alert_text_renders_inert`); the HTML, CSV and chat renderers do not exist yet |
| MCP clients in Knight have sampling, elicitation and roots disabled | planned | M5 |

## 5. Containers and hosts

| Check | Status | How verified |
|-------|--------|--------------|
| Runtime is rootless; `knight run` refuses exploit and capture work on a rootful runtime without an explicit, logged override | auto | `test_rootful_runtime_refuses_exploit_work` (exploit class; capture takes the same code path with no test of its own): the refusal is in `src/knight/run.py`, `--allow-rootful` overrides it and the run record and audit chain carry `rootful_override`; `knight doctor` only reports rootless or rootful (`test_rootless_detection`) |
| The container socket is never mounted into any container | planned | No milestone set: compose and Helm lint in CI |
| Lane containers: non-root user, read-only root filesystem, all capabilities dropped, seccomp, resource limits | auto | `test_an_in_scope_scan_runs_hardened_and_keeps_its_output`: `src/knight/run.py` starts every tool with `--cap-drop ALL`, `no-new-privileges`, `--read-only`, user 65534 and memory, process and central processing unit (CPU) limits, all asserted by the test, under Docker's default seccomp profile; the compose and Helm lint has no milestone set |
| Only the scout lane (raw scan profiles, when the scope allows them) and the capture lane (on a sensor runner, for listed segments) may receive `NET_RAW` | planned | No milestone set: compose and Helm lint in CI. Today no profile asks for a capability |
| The reverse engineering lane runs in a disposable VM with no network | planned | M7 |

## 6. Records and telemetry

| Check | Status | How verified |
|-------|--------|--------------|
| Every gate decision, allowed or refused, is appended to the hash-chained audit log | auto | `tests/test_audit.py` and `test_every_outcome_lands_in_the_audit_chain`: every `knight run` outcome, approval spend, halt and resume, every plan and every plan claim is chained (`tests/test_decision.py`); a call's claim, spend and start are one commit entry written after its guard is up (`test_claim_spend_and_start_are_one_entry_written_after_the_guard_is_up`), and `knight reconcile` records what a dead process left: an `abandoned` outcome for a commit with none, a `slot_release` once a kill is confirmed and an `orphan_killed` entry for containers with no open commit (`test_a_commit_with_no_outcome_becomes_abandoned_and_closes_its_claim`, `test_a_confirmed_kill_writes_slot_release_and_frees_the_claim_and_the_address`, `test_orphans_without_a_commit_are_killed_and_recorded`); `knight audit verify` catches an edited, deleted, reordered or rehashed entry |
| Altering or deleting an audit entry is detected by chain verification | auto | `test_an_edited_entry_breaks_the_chain`, `test_reordered_entries_break_the_chain` and the other chain tests in `tests/test_audit.py`; `knight audit verify` runs the check |
| Evidence is sealed per engagement, writers cannot read it back, and the audit chain keeps its plaintext SHA-256 | auto | `test_a_sealed_object_opens_only_with_its_engagement_key` and `test_a_cut_reordered_or_unterminated_stream_is_refused` (`tests/test_evidence.py`), `test_the_writer_card_holds_no_key_that_opens_evidence` and `test_a_planted_writer_card_is_refused` (`tests/test_keystore.py`), `test_every_reader_decrypts_then_checks_the_plaintext_hash` and `test_the_canary_never_lands_in_plaintext` (`tests/test_records.py`), `test_an_in_scope_scan_runs_hardened_and_keeps_its_output` |
| Closing an engagement destroys its key and stores, is refused under a legal hold, and keeps the audit chain | auto | `test_close_refuses_under_legal_hold`, `test_after_close_reads_fail_closed_and_other_engagements_verify`, `test_after_shred_the_chain_still_names_every_target` and `test_no_new_wrapped_key_appears_after_close` (`tests/test_close.py`) |
| Traces are exported in OpenTelemetry format and can be forwarded to the organization's SIEM | planned | No milestone set |
| Secrets, loot and personal data are redacted before traces, logs and model calls | planned | No milestone set |

## 7. Supply chain

| Check | Status | How verified |
|-------|--------|--------------|
| GitHub Actions are pinned by commit SHA | auto | `repo-checks` job (every `uses:` must end in a 40 character SHA) and `workflow-audit` job, which runs no action before zizmor (it fetches the commit with plain git and installs zizmor by hash in a venv of the runner's checked `python3`), where zizmor runs online over all of `.github`, reading no config file, ignore comment or `.gitignore`, failing on any file it cannot parse, and fails a pinned commit that no branch or tag of the action's repository holds |
| Workflows run with read-only permissions and no persisted credentials | auto | `workflow-audit` job (zizmor) |
| Python tools used by CI are pinned by version and hash | auto | `pip install --require-hashes` in `repo-checks` and `workflow-audit` |
| Scanners used in CI are verified before use and run without secrets | auto | gitleaks by SHA-256 checksum in `secrets`, zizmor by pip hash in `workflow-audit`, whose token is the workflow's read-only one; `GH_TOKEN` is set in the fetch and zizmor steps alone, the fetch passes it on its one command line and never into git config, and no job-level env or permissions widen it |
| The `workflow-audit` fetch drops its token once the repository is public | planned | On the first day the repository is public: a public repository needs no token to fetch, so the fetch step loses `GH_TOKEN` and its `http.extraheader`, in `.github/workflows/ci.yml` and `scripts/check_repo.py` `AUDIT_JOB` together |
| Node dependencies and the Knight package's own dependencies are pinned by version and hash | auto (Python) | CI installs `requirements-dev.txt`, which pins the package's dependencies by version and hash, with `--require-hashes`; `package-lock.json` records a hash per Node package, which no CI job checks yet |
| Container images are pinned by digest and their signatures verified | auto (digest) | `test_unsafe_profiles_are_refused`: `src/knight/profile.py` refuses a profile image without a `sha256` digest, and build folders pin their base by digest; signature verification has no milestone set |
| Releases are signed, with an SBOM and build provenance | planned | No milestone set ([team-mode.md](team-mode.md)) |
| Every tool in the catalog has been reviewed within its review period | auto | Daily scheduled `repo-checks` run with `--strict-freshness` |

## 8. Repository

| Check | Status | How verified |
|-------|--------|--------------|
| No secrets in the tree or history | auto | `secrets` job |
| No personal data in docs, examples or tests | manual | Release review |
| No compliance claims (see [standards.md](standards.md)), in docs or in diagram text | auto | `repo-checks` job |
| Every relative link resolves (links inside fenced code blocks are skipped) | auto | `repo-checks` job |
| Lane names in the [tools index](tools/README.md) match the catalog | auto | `repo-checks` job |
| A test count written in the README or roadmap matches the tests | auto | `repo-checks` job |
| Lane view sources match the output of `scripts/make_lane_views.py` | auto | `repo-checks` job |
| Diagrams re-rendered after their source changed | auto, warning only for now | `repo-checks` job compares source hashes with `docs/diagrams/.rendered.json`; until that file is recorded at the next render, the check only warns |
| A locked policy test and the rule it covers never change in one pull request | auto | `secrets` job (`scripts/locked_policy.py --since refs/remotes/origin/main`); `repo-checks` job holds `policy/locked.txt` to the tests and rules that exist; `policy` job runs the locked tests as the gate loads policy |
| Changes to `policy/` get owner review | manual | CODEOWNERS covers `policy/`; the branch ruleset requires the nine<!--fact:required_checks--> CI checks but not owner review |
