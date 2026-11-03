# Knight in continuous integration

Status: built as `knight ci` and `knight report sarif`, tested by the unit suite (`tests/test_ci.py`, `tests/test_sarif.py`) on a fake container backend and a stand-in for the root-owned anchor. No live test runs `knight ci` on a real runner yet. The code is `src/knight/ci.py` and `src/knight/sarif.py`, whose module docstrings hold the full rules. The decision record for continuous integration mode waits for its number from the maintainer.

Acronyms: continuous integration (CI), Static Analysis Results Interchange Format (SARIF), Secure Hash Algorithm 256 (SHA-256), Zed Attack Proxy (ZAP), Common Weakness Enumeration (CWE), JavaScript Object Notation (JSON), Uniform Resource Identifier (URI), American Standard Code for Information Interchange (ASCII), open source intelligence (OSINT), Public-Key Cryptography Standards (PKCS), Privacy-Enhanced Mail (PEM), Distinguished Encoding Rules (DER), elliptic curve (EC), Rivest-Shamir-Adleman (RSA), Digital Signature Algorithm (DSA), 8-bit Unicode Transformation Format (UTF-8), kibibyte (KiB), application programming interface (API).

`knight ci` is one unattended run for a CI job. It verifies a scope signed offline with the public key the anchor pins, runs recon and scan jobs against the scope's targets with no approval, replays the candidates they find through `knight verify`, writes the [findings report](report.md)'s model as a SARIF 2.1.0<!--fact:sarif_version--> file, and exits with a code the job can read. It reuses the paths `knight run --calls` and `knight verify` take (`dispatch.execute_many`, `verifier.verify`) and has no run loop of its own. `knight report sarif` writes the same SARIF document from an engagement's audit chain outside a CI job.

## The commands

```sh
knight ci --scope <signed scope> --pub <operator public key> --calls <calls file> --sarif <file> [--fail-on critical|high|medium|low|informational] [--run-id ID] [--notes <notes file>] [--diff <file>] [--passphrase-fd N]
```

- `--scope` is the scope file, signed offline. The runner holds no private key ([what it refuses](#what-it-refuses-before-any-call)).
- `--pub` is the operator's public key, the one the anchor pins; `scope.verify` refuses any other.
- `--calls` is the jobs file: a JSON array, one JSON object, or JSON Lines with one job per line. A job names `lane`, `tool`, `profile`, `target` and `inputs`, and may name `focus` ([the diff](#the-pull-request-diff)). Any other key refuses the run, so a job carries no approval, plan, engagement or run id; `knight ci` fills the engagement from the verified scope and the run id from `--run-id`.
- `--sarif` is the file to write. Its folder is made owner only when missing, and a folder another user owns, or one other users can write, is refused. A path inside the Knight home is refused too, since the job uploads the file and the home holds the sealed store and the audit chain.
- `--fail-on` is the lowest ZAP risk of a verified finding that exits 2. It defaults to high<!--fact:ci_fail_on_default-->.
- `--run-id` is the run id of the calls; the replays run under it with `.verify` appended. The default is `ci-` and 12 random hexadecimal digits.
- `--notes` is a tester's notes file to build the report model with. Without it `knight ci` uses its own fixed notes (`ci.NOTES`). The SARIF file holds nothing from either.
- `--diff` is the pull request's list of changed paths, as `git diff --name-only -z --no-renames` writes it ([the diff](#the-pull-request-diff)).

```sh
knight report sarif <engagement> --scope <signed scope> --pub <operator public key> --notes <notes file> --out <file> [--at SEQ] [--passphrase-fd N]
```

It builds the full report model at the chain's head, or at entry `--at`, and writes the SARIF document owner only through the same writer as `knight ci` (`ci.write`), which refuses a path inside the Knight home and a folder another user owns or other users can write, for both commands. It appends nothing to the audit chain. It exits 0 when the file is written and 2 when it refuses, as `knight report render` does. Tests: `test_knight_report_sarif_writes_the_document_owner_only`, `test_knight_report_sarif_never_writes_into_the_knight_home`, `test_ci_write_refuses_a_folder_another_user_owns`.

## Exit codes

| Code | When |
|------|------|
| 0 | No verified finding reaches `--fail-on`, and nothing below went wrong |
| 2 | A verified finding's ZAP risk is at or above `--fail-on`, and nothing below went wrong |
| 1 | Any error: a refusal before any call, a usage error, a halted call, a paused run, a call refused or failed for an infrastructure failure class (`failure.INFRASTRUCTURE`), a verdict that could not be recorded, a halted engagement, or an error raised anywhere in the run |

1 wins over 2: a run that reached `--fail-on` and also met an error exits 1. A call the gate refuses for its own reasons, or a tool that fails, is coverage the SARIF file reports and does not change the code, with one exception: once the gate has refused 3<!--fact:injection_pause_refusals--> calls of one run for failure class `target_caused`, the dispatcher pauses the run as likely injection (`dispatch.PAUSE_AFTER_REFUSALS`), writes `injection_suspected` to the audit chain and refuses the rest of its calls, and the paused run exits 1. When a call was halted, the run paused or an infrastructure failure came up, the replays are skipped. A refusal before any call writes no SARIF file; a run that builds the document writes it whatever the code.

Ctrl+C, SIGTERM and SIGHUP all end `knight ci` the same way: the `knight` command turns the two signals into the interrupt Ctrl+C raises (`cli._unwind_on_signals`), the job's key, once made, is shredded on the way out, and the command then ends with the interrupt itself, which a shell reports as 130, rather than with one of the three codes; Python prints the interrupt's traceback on stderr, which names the signal and the code it stopped in. When the shred itself fails, its refusal replaces the interrupt: the command names what was left on stderr and exits 1.

Only the findings the SARIF file holds as `fail` results set the code, at the risk ZAP gave them. A candidate, an inconclusive finding and the tester's own severity from a notes file never count. ZAP's risk goes no higher than high, so with ZAP as the only scanner `--fail-on critical` never exits 2.

Tests: `test_knight_ci_exits_2_when_a_finding_reaches_fail_on`, `test_knight_ci_exits_0_when_no_finding_reaches_fail_on`, `test_a_verified_high_finding_exits_2_at_high_and_0_at_critical`, `test_a_tool_that_fails_is_coverage_and_exits_0`, `test_three_gate_refusals_pause_a_ci_run_and_exit_1`, `test_an_infrastructure_refusal_exits_1_and_skips_the_replays`, `test_an_error_exits_1_over_a_finding_that_reaches_fail_on`, `test_a_shred_that_fails_exits_1_and_still_drops_the_keys_in_memory`, `test_a_usage_error_exits_1`.

## The job log

`knight ci` prints to stdout the jobs the diff left out and the diff entries it ignored, then one line per call: its number among the jobs run, counting from 1, its status, lane and tool, the scope target as signed (`?` for any other), its failure class and its reason code (`ci.result_line`). Then come the replay counts, the SARIF file's path and SHA-256, the highest verified finding against `--fail-on` with the exit code, and the line saying the key was shredded. On stderr, a `problem:` line is fixed text with the failure class and a count (`ci.problems`). A `refuse:` line holds Knight's own message for its own refusal (`CiError`), and only the type name of any other exception. Knight's own message is fixed text, except that a refusal of the calls file quotes Knight's own profile and binding error text about that file, which can name a value the file holds; a notes file that cannot be read or does not match the notes schema is refused in fixed text naming the file. An exception raised once the calls had started (`ci.AfterCalls`) adds that the audit chain and the run records hold what happened; one raised before any call says so instead, since they hold nothing of it. A call's reasons and the text of an exception raised after a call never reach these lines, since they can quote what a lookup or a tool returned, a cloud metadata address among them, and a job log is read by more people than the evidence; they stay in the audit chain and the sealed run records. Tests: `test_the_job_log_carries_no_reason_or_exception_text`, `test_a_refusal_before_any_call_never_points_to_the_audit_chain`, `test_each_call_line_carries_its_number_among_the_jobs_run_from_1`, `test_no_evidence_body_reaches_sarif_or_the_log`.

## What it refuses before any call

These run in this order. Each prints its cause on stderr and exits 1, before the scope is read, so a refusal makes no call, writes no audit chain entry and no SARIF file.

1. **The SARIF path.** A path in the Knight home (`ci.artifact_refusal`). Each folder from the file's own up to the root, as given and with links followed, is compared with the home as a file (`anchor.same_path`), so a link, a `..` or the home spelled in another case on a volume that ignores case all count as the home. `ci.write` asks again before and after it makes the folder, for `knight report sarif` too. Tests: `test_ci_refuses_a_sarif_path_anywhere_in_the_knight_home`, `test_ci_refuses_a_sarif_path_a_link_or_a_dot_dot_puts_in_the_knight_home`, `test_knight_report_sarif_never_writes_into_the_knight_home`.
2. **The anchor.** No anchor installed, or an anchor with admin mode on. Admin mode is read from the root-owned anchor alone (`Anchor.admin`): no environment variable and no line in the operator's `knight.toml` turns it on or off. Install the job's anchor without `--admin`. Tests: `test_ci_refuses_with_no_anchor_installed_and_makes_no_key`, `test_ci_refuses_when_the_anchor_admin_mode_is_on`.
3. **A private key this user can read** (`ci.readable_keys`). It checks:
   - every regular file directly in the scope file's folder, in the `--pub` file's folder and in the Knight home that holds a private key in any encoding: a PEM private key header of any kind in its first 64 KiB, which covers PKCS #8 encrypted or not, the OpenSSH form and the traditional EC, RSA and DSA forms; or, in a file of 64 KiB or less, a DER private key that loads with no password or asks for one (PKCS #8 encrypted under a password), an OpenSSH private key that loads with no password, or exactly 32 bytes that, read as a raw Ed25519 private key, derive a public key the anchor pins or the one in `--pub`. So the private half of the key pair `knight scope keygen` writes is found beside the public key under any name and in any of these encodings: PKCS #8 PEM, encrypted or not; PKCS #8 DER, encrypted or not; the OpenSSH form; and its 32 raw bytes;
   - `$KNIGHT_HOME/kek.file`, the file custody key that unwraps every engagement root kept under file custody;
   - each `$KNIGHT_HOME/osint/<engagement>/raw.key`, the raw reply key of the layout before sealing.

   A public key, a wrapped root, a writer card and any other 32 byte file that derives no such public key do not refuse, since none signs and none opens evidence without another key, and neither does a key file this user cannot read. A file is parsed as a key only to tell what it holds; nothing is signed with it. Tests: `test_ci_refuses_a_readable_private_key_on_the_runner`, `test_ci_refuses_a_private_key_in_any_encoding`, `test_a_public_key_and_a_private_key_this_user_cannot_read_are_no_refusal`, `test_a_wrapped_root_a_writer_card_and_other_32_byte_files_are_no_refusal`, `test_ci_refuses_the_raw_bytes_of_a_second_key_the_anchor_pins`.
4. **The GitHub Actions event** (`ci.event_refusal`). It reads `GITHUB_EVENT_NAME` and the payload file `GITHUB_EVENT_PATH` names, and nothing from the network. It runs only under an allowlist of event names (`ci.ALLOWED_EVENTS`):
   - `push`, `schedule`, `workflow_dispatch` and `merge_group`;
   - `pull_request`, `pull_request_review` and `pull_request_review_comment`, once the payload shows the pull request's head repository is its base repository;
   - `workflow_run`, once the payload shows the run's head repository is the repository it runs in.

   It refuses:
   - every other event name, whatever its payload says: `pull_request_target`, `issue_comment` (a comment on a pull request among them), `repository_dispatch`, `check_run`, `check_suite`, `discussion_comment`, `deployment_status`, and any name GitHub adds later. These run in the base repository's context, with its secrets, for a change that can come from a fork;
   - an empty event name;
   - for an allowed event, no `GITHUB_EVENT_PATH`, or a payload that cannot be read or is not a JSON object;
   - a pull request event whose payload holds no pull request, or names no head and base repositories;
   - a pull request from a fork, under any allowed event whose payload holds one: its head repository is gone, has another full name than the base, or differs from it in its fork flag;
   - a `workflow_run` event whose payload holds no workflow run, and a `workflow_run` event, or any allowed event whose payload holds a workflow run, whose head repository is not the repository it runs in.

   A branch of a repository that is itself a fork has the same head and base, and runs. None of these values adds a target or lets a call through. With the anchor and the CI runner marker, they also decide one thing outside `knight ci`: whether `knight tools install --accept-lock` may consent to the tool lock without a terminal ([below](#consent-to-install-the-tools-in-ci-mode)). With no `GITHUB_EVENT_NAME` the job is not a GitHub Actions job: no event is read and none of these checks applies. Tests: `test_ci_runs_only_under_an_allowlisted_event`, `test_ci_refuses_a_pull_request_target_event`, `test_ci_refuses_a_fork_event`, `test_ci_refuses_an_event_payload_it_cannot_read`, `test_the_event_checks_do_not_apply_outside_github_actions_and_pass_a_same_repository_event`.

Then `scope.verify` checks the scope's signature with the public key and refuses a key the anchor does not pin. A scope in letter mode is refused next, before any key, chain entry, call or file is made. The job's own key is kept under file custody, which `keystore.create` refuses for a letter mode scope, since the key that unwraps it would sit on the same disk as the store; so `knight ci` runs only a scope that is not in letter mode. Test: `test_ci_refuses_a_letter_mode_scope_before_anything_is_made`.

`ci.check` then reads every job. A job's target must be one of the scope's `targets` entries, as written there; its class must be recon or scan, with no never-auto effect, outside the osint lane. Its lane, tool, catalog profile and inputs must be ones the run loop takes, asked with the run loop's own profile code, so a job the run loop would refuse as coverage refuses the run here instead. Verify class calls run only through the verifier, which builds them from the chain. One job that fails any check refuses the whole run before any call, whatever the diff would leave out. The gate passes a recon or scan call with no never-auto effect without an approval, so the run passes no approval and has no approval path, no exploit class call and no never-auto effect. Tests: `test_knight_ci_runs_only_recon_scan_and_verify_classes`, `test_a_job_the_run_loop_would_refuse_refuses_the_whole_run`, `test_knight_ci_takes_targets_only_from_the_signed_scope`.

## The pull request diff

`--diff` names a file of changed paths that the job writes from its own checkout:

```sh
git diff --name-only -z --no-renames <base commit> HEAD > changed-paths
```

The GitHub Actions event payload holds no list of changed files, and asking the GitHub application programming interface (API) for one needs the network and a token, so the job makes the file itself. With `-z` git ends each path with a NUL byte and quotes none, and `knight ci` reads a file that holds a NUL that way, skipping empty entries. With `--no-renames` a renamed file is listed under its old path and its new one, so a job whose focus covers either runs; without it git lists only the new path. A file with no NUL is read one path per line, blank lines skipped, and a line git wrote in C quotes (`core.quotePath`, for a path holding a byte outside printable ASCII, a double quote or a backslash) is unquoted before it is matched (`ci.read_diff`). A quoted line that is not in git's C quoting, or a file that is not UTF-8, refuses the run. Tests: `test_the_diff_reads_the_paths_git_quotes_and_a_nul_separated_file`, `test_a_quoted_diff_line_outside_git_s_c_quoting_is_refused`.

A job may name `focus`, a list of repository path patterns matched with `fnmatch`, where `*` matches a slash too. With a diff, a job runs when a changed path matches one of its patterns and is left out when none does. A job with no `focus` always runs. An empty diff, or none, runs every job. The diff can only leave jobs out: an entry is compared with focus patterns and never read as a target, host or address, so nothing in it adds a target or a call. An entry that selects no job is ignored, and the job log names it (the first 20, then a count). Tests: `test_a_diff_target_not_in_the_signed_scope_is_never_scanned`, `test_the_diff_can_narrow_focus_to_a_scope_route`.

## The job's evidence key

Once every job passes its checks, `knight ci` refuses a Knight home that already holds a key encryption key, or where the engagement already has an evidence key or is closed (`ci.key_refusal`, which refuses a key encryption key this user cannot read too; tests: `test_ci_refuses_a_home_where_the_engagement_already_has_a_key`, `test_ci_refuses_a_home_that_holds_a_key_encryption_key_it_cannot_read`). It then makes the engagement's evidence key under file custody with `keystore.create`, whatever `knight.toml` names, and seals everything the run writes to it.

When the job ends, on a clean exit, exit 2, an error, an exception, Ctrl+C, SIGTERM or SIGHUP, `ci.shred` deletes the key encryption key, then the wrapped root through `Custody.destroy` as `knight engagement close` does, then the writer card, and drops every key the process holds. What the job sealed then opens nowhere, so its evidence never leaves the job. When a step fails, the others are still tried and every key in memory is still dropped; stderr names the files left, the job log never says the key was shredded, and the command exits 1, after an interrupt too ([exit codes](#exit-codes)). A SIGKILL or a power loss runs no Python, so it leaves the key on disk ([LIMITATIONS.md](../LIMITATIONS.md)); the next `knight ci` in that home then refuses to start, since it finds the key encryption key. A signal the process that started `knight` set to be ignored stays ignored, as `nohup` means it to. Tests: `test_the_ephemeral_evidence_key_is_shredded_at_job_end`, `test_a_shred_that_fails_exits_1_and_still_drops_the_keys_in_memory`, `test_no_evidence_body_reaches_sarif_or_the_log`.

So each job takes a Knight home of its own: one `knight ci` per Knight home per engagement. The home is the state folder the job's anchor pins.

## What the SARIF file holds

`sarif.document` builds one SARIF 2.1.0<!--fact:sarif_version--> document from the full report model `report.build` made from the audit chain at one head, under the verified scope that model was built with. It reads the finding records at the same head and changes nothing: no chain entry, no record, no Markdown report. The driver is named Knight, with its version and the repository as its information URI. The run's properties name the head, by number and hash, and the scope's SHA-256.

| Result | From | Kind and level |
|--------|------|----------------|
| A verified finding | Each finding section 4 of the report lists | `fail`, at a level by ZAP's risk: high is `error`, medium `warning`, low and informational `note` |
| An inconclusive candidate | Each candidate section 6 lists whose latest verdict is `finding_replay_inconclusive` | `open`, level `none`: a finding that needs review |
| A coverage gap | Each fact line of section 7, "Not tested and why": a scope target no call finished on, a refused, failed, halted or abandoned call, an unfinished OSINT query | `open`, level `none` |
| A planned skip | The latest plan's skipped list in section 7 | `notApplicable`, level `none` |
| A by-design area | Each row of the fixed by-design table | `notApplicable`, level `none` |

Left out: dropped findings, candidates whose latest verdict is anything other than inconclusive, and the tester's own section 7 rows, which are prose from the notes file and rest on no chain entry.

- **Rule ids.** A finding's rule id is Knight's own, `knight/web/zap_baseline/<ZAP plugin id>`, from the finding's integer `standards.zap_plugin_id`. The CWE is a rule property and a cross reference to the CWE taxonomy, never the id. A coverage result's rule id is `knight/coverage/<name>`. No title, scanner text or model text reaches a rule id, a rule or a message; every message is Knight's fixed text and the standard ids. Test: `test_the_rule_id_is_knight_own_and_never_a_title`.
- **Fingerprints.** Each finding result carries two SHA-256 values under `partialFingerprints`. `knight/primary/v1` covers the rule id, ZAP's alert reference and the place (target, scheme, port, method, the path the location shows and the parameter name), with no engagement, so the same weakness at the same place matches across runs and engagements. `knight/class/v1` covers the rule id and the place without the parameter or the alert reference, for grouping. Both take the path as the location shows it (`sarif._path`), so what a target wrote after the cut moves neither. A coverage result's primary fingerprint holds fixed identifiers only: its rule, the scope entry that covers its place or the constant `unnamed` when none does, the Knight names on its line (lane, tool, profile, failure class, the failure word, the OSINT source and subject kind), the line's status word without the chain entry a planner line cites, and the reason codes (`run.Result.reason_code`) of the chain entries its claim names. No reason text and no raw target, subject or skip text reaches it, hashed or not, since a hash of a short free text is reversed by guessing; so two gaps that differ only in their reason text, or only in a target the scope does not name, share a primary ([LIMITATIONS.md](../LIMITATIONS.md)). Its class fingerprint covers the rule and the scope target it names. A by-design row's primary covers the rule and the area. Tests: `test_the_primary_fingerprint_is_stable_across_runs_and_engagements`, `test_each_fingerprint_input_moves_the_fingerprint_it_should`, `test_a_coverage_fingerprint_holds_fixed_identifiers_and_no_free_text`, `test_the_planner_skip_and_osint_status_fingerprints`.
- **Locations.** A finding result's location is its target with its scheme, port and the finding's own path, the one ZAP's crawl reported. A scope target must cover the target, and no excluded entry or flagged decoy may, or the document is refused. The path is cut before any query (`?`), fragment (`#`) or path parameter (`;`), and back to the slash before a segment that holds a loot placeholder (`{loot:...}`); every character outside the URI's safe set (`sarif.URI_SAFE`) is percent encoded, square brackets included, and so is a percent sign that starts no encoded octet; an encoded octet keeps its place with upper case hex digits. The rest of the path is kept as the crawl found it, so a value carried in a path segment, such as a reset token in `/reset/<token>`, reaches the SARIF file unless Knight's secret detectors moved it to the loot store ([LIMITATIONS.md](../LIMITATIONS.md)). A coverage result names the scope entry that covers its target, and no place when none does. Tests: `test_a_location_path_stops_before_a_query_fragment_path_parameter_or_loot_handle`, `test_each_path_stop_and_each_unsafe_character`, `test_a_finding_on_a_target_the_scope_does_not_name_raises_and_a_decoy_gets_no_location`.
- **Properties.** A finding result holds the record and evidence SHA-256 values it rests on and the verdict result. A coverage result holds the chain entries (number and hash) and SHA-256 values its section 7 claim names, or the by-design table's SHA-256.

What a result never holds: an evidence excerpt, an attack, a title, a gate, failure or verdict reason, a loot handle, a secret Knight's detectors found, or a host or address no scope target covers. SARIF is metadata and hashes only; the evidence stays in the sealed store. The document is made from the full model only, since the sanitized tier's handles name no place; `sarif.document` refuses a sanitized model, a scope whose signature was not verified and a scope other than the one the model was built under. Tests: `test_a_verified_finding_is_one_fail_result_at_a_level_by_severity`, `test_an_inconclusive_candidate_is_an_open_result`, `test_the_coverage_gaps_become_coverage_results_from_chain_entries`, `test_a_result_carries_no_evidence_body_secret_or_address_beyond_the_scope_target`, `test_document_refuses_a_sanitized_model_an_unverified_scope_and_another_scope`, `test_the_tool_name_is_knight_and_no_strix_name_appears`.

The tests check the document against the official SARIF 2.1.0<!--fact:sarif_version--> JSON schema, vendored unchanged with its license under `tests/fixtures/sarif/`, with a full JSON Schema validator, a development dependency only. The schema allows free text and any address, so the redaction check runs over the validated document too. `knight ci` itself does not validate the file at run time. Tests: `test_the_emitted_sarif_validates_against_the_official_2_1_0_schema`, `test_the_vendored_schema_carries_its_license`, `test_knight_ci_writes_a_sarif_file_that_validates`.

## What a job provides

- A runner where the job can install the root-owned anchor, pinning the operator's public key and a fresh state folder, with admin mode off. `knight anchor init --pub <public key> --state <folder> --print-only` prints the install command without asking for a terminal.
- That folder as `KNIGHT_HOME`, holding no key encryption key and no key for the engagement.
- The signed scope, in a mode other than letter mode: `knight ci` refuses a letter mode scope right after it verifies, before anything is made ([what it refuses](#what-it-refuses-before-any-call)).
- The public key, and no private key anywhere `knight ci` looks.
- The calls file, and for a pull request the diff file `git diff --name-only -z --no-renames` writes.
- A SARIF path outside the Knight home. Uploading the file, and keeping or discarding the Knight home after the job, are the job's own steps; `knight ci` uploads nothing.

## Consent to install the tools in CI mode

`knight tools install --accept-lock <sha256>` consents to the tool lock without a terminal, and only in CI mode. Knight detects CI mode as `knight ci` detects the job it runs in (`src/knight/ci.py` `mode_refusal`): the process runs in a GitHub Actions job, which names its event in `GITHUB_EVENT_NAME`; the event is one `knight ci` runs under and comes from no fork; the root-owned anchor is installed with admin mode off; and the CI runner marker `/etc/knight/ci-runner` sits beside the anchor, held to the anchor's checks (a regular file, no symbolic link, owned by root and writable by no group and no one else, as are the folders above it). The CI job writes the marker as root, for example `sudo install -m 0644 -o root -g root /dev/null /etc/knight/ci-runner`, before Knight runs; nobody writes it on any other machine, since the event's values and an anchor with admin mode off can be found on the owner's own machine. The value must be the current lock hash exactly, so a stale hash, a prefix or a hash in another case refuses. A process that made a run credential is refused, so the run loop can never consent this way. The consent goes into the tools chain with `"how": "flag"`, and the install then fetches, verifies and builds only what the locks name. The event's values come from the job's environment, so whoever controls the workflow, or any process running as the user on a machine with the marker and an anchor with admin mode off, can set them; [LIMITATIONS.md](../LIMITATIONS.md) has the row. Tests: `tests/test_supply_consent.py`. A process that made a run credential runs the run loop and never takes the flag; only an operator command does. Outside CI mode the operator types yes at a terminal.

## What CI mode never does

- Signs anything, or loads a private key to use it. It reads key files only to find a private key and refuse; a file it parses as a key, to tell what the file holds, is never used.
- Takes a target from anywhere but the signed scope, or lets the diff add one.
- Runs an exploit class call, an approval, a never-auto effect or an osint lane call.
- Reads admin mode from the environment, or any environment variable that steers authorization. The GitHub Actions event lets no call through and adds no target: it can refuse a job, and, with the anchor and the CI runner marker, it enables one thing, `knight tools install --accept-lock`.
- Writes an evidence body, an excerpt, an attack, a loot handle or a secret Knight's detectors found to the SARIF file or the job log, or a call's reasons or the text of an exception raised after a call to a result, problem or refusal line of the job log. A refusal of the calls file before any call quotes Knight's own profile and binding error text about that file ([the job log](#the-job-log)).
- Uploads evidence, or leaves the job's evidence key behind on any exit Python can catch, unless a delete fails, which stderr names and which exits 1.
- Runs inside GitHub Actions under an event outside its allowlist, `pull_request_target` and `issue_comment` among them, or for a fork's pull request or workflow run.

## Not built yet

- `knight ci` runs a third-party tool only once `knight tools install --accept-lock` has installed it in the job's Knight home. ZAP's trust row pins no identity yet, so ZAP installs exempt by name, held to the image digest its build folder pins ([LIMITATIONS.md](../LIMITATIONS.md)); until the job's install has run, a ZAP job refuses as `tool_not_installed`.
- SARIF for logged-in logic findings, with logical locations for endpoint-only findings, waits for GA-306. Today every finding result comes from ZAP's baseline scan.
- A verdict resting on more than one replay entry waits for slice 6.2. Today each finding result cites the one replay its verdict names.
- A dropped finding as a SARIF `pass` result, and a CWE taxonomy object in the document, are not built.

The gaps that stay after these are rows in [LIMITATIONS.md](../LIMITATIONS.md).
