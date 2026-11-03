# Knight in continuous integration

Status: built as `knight ci` and `knight report sarif`, tested by the unit suite (`tests/test_ci.py`, `tests/test_sarif.py`) on a fake container backend and a stand-in for the root-owned anchor. No live test runs `knight ci` on a real runner yet. The code is `src/knight/ci.py` and `src/knight/sarif.py`, whose module docstrings hold the full rules. The decision record for continuous integration mode waits for its number from the maintainer.

Acronyms: continuous integration (CI), Static Analysis Results Interchange Format (SARIF), Secure Hash Algorithm 256 (SHA-256), Zed Attack Proxy (ZAP), Common Weakness Enumeration (CWE), JavaScript Object Notation (JSON), Uniform Resource Identifier (URI), open source intelligence (OSINT), Public-Key Cryptography Standards (PKCS), Privacy-Enhanced Mail (PEM), kibibyte (KiB).

`knight ci` is one unattended run for a CI job. It verifies a scope signed offline with the public key the anchor pins, runs recon and scan jobs against the scope's targets with no approval, replays the candidates they find through `knight verify`, writes the [findings report](report.md)'s model as a SARIF 2.1.0<!--fact:sarif_version--> file, and exits with a code the job can read. It reuses the paths `knight run --calls` and `knight verify` take (`dispatch.execute_many`, `verifier.verify`) and has no run loop of its own. `knight report sarif` writes the same SARIF document from an engagement's audit chain outside a CI job.

## The commands

```sh
knight ci --scope <signed scope> --pub <operator public key> --calls <calls file> --sarif <file> [--fail-on critical|high|medium|low|informational] [--run-id ID] [--notes <notes file>] [--diff <file>] [--passphrase-fd N]
```

- `--scope` is the scope file, signed offline. The runner holds no private key ([what it refuses](#what-it-refuses-before-any-call)).
- `--pub` is the operator's public key, the one the anchor pins; `scope.verify` refuses any other.
- `--calls` is the jobs file: a JSON array, one JSON object, or JSON Lines with one job per line. A job names `lane`, `tool`, `profile`, `target` and `inputs`, and may name `focus` ([the diff](#the-pull-request-diff)). Any other key refuses the run, so a job carries no approval, plan, engagement or run id; `knight ci` fills the engagement from the verified scope and the run id from `--run-id`.
- `--sarif` is the file to write. Its folder is made owner only when missing, and a folder other users can write is refused. A folder inside the Knight home is refused too, since the job uploads the file and the home holds the sealed store and the audit chain.
- `--fail-on` is the lowest ZAP risk of a verified finding that exits 2. It defaults to high<!--fact:ci_fail_on_default-->.
- `--run-id` is the run id of the calls; the replays run under it with `.verify` appended. The default is `ci-` and 12 random hexadecimal digits.
- `--notes` is a tester's notes file to build the report model with. Without it `knight ci` uses its own fixed notes (`ci.NOTES`). The SARIF file holds nothing from either.
- `--diff` is the pull request's list of changed paths.

```sh
knight report sarif <engagement> --scope <signed scope> --pub <operator public key> --notes <notes file> --out <file> [--at SEQ] [--passphrase-fd N]
```

It builds the full report model at the chain's head, or at entry `--at`, and writes the SARIF document owner only through the same writer as `knight ci` (`ci.write`). It appends nothing to the audit chain. It exits 0 when the file is written and 2 when it refuses, as `knight report render` does. Test: `test_knight_report_sarif_writes_the_document_owner_only`.

## Exit codes

| Code | When |
|------|------|
| 0 | No verified finding reaches `--fail-on`, and nothing below went wrong |
| 2 | A verified finding's ZAP risk is at or above `--fail-on`, and nothing below went wrong |
| 1 | Any error: a refusal before any call, a usage error, a halted call, a paused run, a call refused or failed for an infrastructure failure class (`failure.INFRASTRUCTURE`), a verdict that could not be recorded, a halted engagement, or an error raised anywhere in the run |

1 wins over 2: a run that reached `--fail-on` and also met an error exits 1. A call the gate refuses for its own reasons, or a tool that fails, is coverage the SARIF file reports and does not change the code. When a call was halted, the run paused or an infrastructure failure came up, the replays are skipped. A refusal before any call writes no SARIF file; a run that builds the document writes it whatever the code. An interrupt (Ctrl+C, and the termination and hangup signals the `knight` command turns into one) ends the command with the interrupt rather than one of the three codes, after the job's key is shredded.

Only the findings the SARIF file holds as `fail` results set the code, at the risk ZAP gave them. A candidate, an inconclusive finding and the tester's own severity from a notes file never count. ZAP's risk goes no higher than high, so with ZAP as the only scanner `--fail-on critical` never exits 2.

Tests: `test_knight_ci_exits_2_when_a_finding_reaches_fail_on`, `test_knight_ci_exits_0_when_no_finding_reaches_fail_on`, `test_a_tool_that_fails_is_coverage_and_exits_0`, `test_an_infrastructure_refusal_exits_1_and_skips_the_replays`, `test_a_usage_error_exits_1`.

## What it refuses before any call

These run in this order. Each prints its cause and exits 1, before the scope is read, so a refusal makes no call, writes no audit chain entry and no SARIF file.

1. **The SARIF path.** A path whose folder is the Knight home or lies inside it (`ci.artifact_refusal`).
2. **The anchor.** No anchor installed, or an anchor with admin mode on. Admin mode is read from the root-owned anchor alone (`Anchor.admin`): no environment variable and no line in the operator's `knight.toml` turns it on or off. Install the job's anchor without `--admin`. Test: `test_ci_refuses_when_the_anchor_admin_mode_is_on`.
3. **A private key this user can read** (`ci.readable_keys`). It checks:
   - every regular file directly in the scope file's folder, in the `--pub` file's folder and in the Knight home whose first 64 KiB hold the header of an unencrypted PKCS #8 PEM private key, the form `knight scope keygen` writes, so the private half of the key pair is found beside the public key under any name;
   - `$KNIGHT_HOME/kek.file`, the file custody key that unwraps every engagement root kept under file custody;
   - each `$KNIGHT_HOME/osint/<engagement>/raw.key`, the raw reply key of the layout before sealing.

   A public key, a wrapped root and a writer card do not refuse, since none signs and none opens evidence without another key, and neither does a key file this user cannot read. Tests: `test_ci_refuses_a_readable_private_key_on_the_runner`, `test_a_public_key_and_a_private_key_this_user_cannot_read_are_no_refusal`.
4. **The GitHub Actions event** (`ci.event_refusal`). It reads `GITHUB_EVENT_NAME` and the payload file `GITHUB_EVENT_PATH` names, and nothing from the network. It refuses:
   - a `pull_request_target` event, whatever its payload says;
   - an empty event name;
   - no `GITHUB_EVENT_PATH`, or a payload that cannot be read or is not a JSON object;
   - a pull request event whose payload holds no pull request, or names no head and base repositories;
   - a pull request from a fork: its head repository is gone, has another full name than the base, or differs from it in its fork flag;
   - a `workflow_run` event whose head repository is not the repository it runs in.

   A branch of a repository that is itself a fork has the same head and base, and runs. Each value read here can only refuse; none adds a target or lets a call through. With no `GITHUB_EVENT_NAME` the job is not a GitHub Actions job: no event is read and none of these checks applies. Tests: `test_ci_refuses_a_pull_request_target_event`, `test_ci_refuses_a_fork_event`, `test_ci_refuses_an_event_payload_it_cannot_read`, `test_the_event_checks_do_not_apply_outside_github_actions_and_pass_a_same_repository_event`.

Then `scope.verify` checks the scope's signature with the public key and refuses a key the anchor does not pin, and `ci.check` reads every job. A job's target must be one of the scope's `targets` entries, as written there; its class must be recon or scan, with no never-auto effect, outside the osint lane. Verify class calls run only through the verifier, which builds them from the chain. One job that fails any check refuses the whole run before any call. The gate passes a recon or scan call with no never-auto effect without an approval, so the run has no approval path, no exploit class call and no never-auto effect. Tests: `test_knight_ci_runs_only_recon_scan_and_verify_classes`, `test_knight_ci_takes_targets_only_from_the_signed_scope`.

## The pull request diff

`--diff` names a file of changed paths, one per line, as `git diff --name-only` writes them from the job's own checkout. The GitHub Actions event payload holds no list of changed files, and asking the GitHub API for one needs the network and a token, so the job makes the file itself.

A job may name `focus`, a list of repository path patterns matched with `fnmatch`, where `*` matches a slash too. With a diff, a job runs when a changed path matches one of its patterns and is left out when none does. A job with no `focus` always runs. An empty diff, or none, runs every job. The diff can only leave jobs out: an entry is compared with focus patterns and never read as a target, host or address, so nothing in it adds a target or a call. An entry that selects no job is ignored, and the job log names it (the first 20, then a count). Tests: `test_a_diff_target_not_in_the_signed_scope_is_never_scanned`, `test_the_diff_can_narrow_focus_to_a_scope_route`.

## The job's evidence key

Once every job passes its checks, `knight ci` refuses a Knight home that already holds a key encryption key, or where the engagement already has an evidence key or is closed (`ci.key_refusal`). It then makes the engagement's evidence key under file custody with `keystore.create`, whatever `knight.toml` names, and seals everything the run writes to it.

When the job ends, on a clean exit, exit 2, an error, an exception, Ctrl+C, or a termination or hangup signal, `ci.shred` deletes the key encryption key, then the wrapped root through `Custody.destroy` as `knight engagement close` does, then the writer card, and drops every key the process holds. What the job sealed then opens nowhere, so its evidence never leaves the job. A SIGKILL or a power loss runs no Python, so it leaves the key on disk ([LIMITATIONS.md](../LIMITATIONS.md)); the next `knight ci` in that home then refuses to start, since it finds the key encryption key. A signal the process that started `knight` set to be ignored stays ignored, as `nohup` means it to. Tests: `test_the_ephemeral_evidence_key_is_shredded_at_job_end`, `test_no_evidence_body_reaches_sarif_or_the_log`.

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
- **Fingerprints.** Each finding result carries two SHA-256 values under `partialFingerprints`. `knight/primary/v1` covers the rule id, ZAP's alert reference and the place (target, scheme, port, method, path and parameter name), with no engagement, so the same weakness at the same place matches across runs and engagements. `knight/class/v1` covers the rule id and the place without the parameter, for grouping. A coverage result's fingerprints cover its rule, the scope target it names and the Knight names on its line (lane, tool, profile, failure class), never free text. Test: `test_the_primary_fingerprint_is_stable_across_runs_and_engagements`.
- **Locations.** A finding result's location is its target with its scheme, port and path. A scope target must cover the target, and no excluded entry or flagged decoy may, or the document is refused. The path stops before any query, fragment, path parameter or loot handle. A coverage result names the scope entry that covers its target, and no place when none does.
- **Properties.** A finding result holds the record and evidence SHA-256 values it rests on and the verdict result. A coverage result holds the chain entries (number and hash) and SHA-256 values its section 7 claim names, or the by-design table's SHA-256.

What a result never holds: an evidence excerpt, an attack, a title, a gate, failure or verdict reason, a loot handle, a secret, or a host, address or path the scope did not name. SARIF is metadata and hashes only; the evidence stays in the sealed store. The document is made from the full model only, since the sanitized tier's handles name no place. Tests: `test_a_verified_finding_is_one_fail_result_at_a_level_by_severity`, `test_an_inconclusive_candidate_is_an_open_result`, `test_the_coverage_gaps_become_coverage_results_from_chain_entries`, `test_a_result_carries_no_evidence_body_secret_or_address_beyond_the_scope_target`, `test_the_tool_name_is_knight_and_no_strix_name_appears`.

The tests check the document against the official SARIF 2.1.0<!--fact:sarif_version--> JSON schema, vendored unchanged with its license under `tests/fixtures/sarif/`, with a full JSON Schema validator, a development dependency only. The schema allows free text and any address, so the redaction check runs over the validated document too. `knight ci` itself does not validate the file at run time. Tests: `test_the_emitted_sarif_validates_against_the_official_2_1_0_schema`, `test_the_vendored_schema_carries_its_license`, `test_knight_ci_writes_a_sarif_file_that_validates`.

## What a job provides

- A runner where the job can install the root-owned anchor, pinning the operator's public key and a fresh state folder, with admin mode off. `knight anchor init --pub <public key> --state <folder> --print-only` prints the install command without asking for a terminal.
- That folder as `KNIGHT_HOME`, holding no key encryption key and no key for the engagement.
- The signed scope and the public key, and no private key anywhere `knight ci` looks.
- The calls file, and the diff file for a pull request.
- A SARIF path outside the Knight home. Uploading the file, and keeping or discarding the Knight home after the job, are the job's own steps; `knight ci` uploads nothing.

## What CI mode never does

- Signs anything, or reads a private key.
- Takes a target from anywhere but the signed scope, or lets the diff add one.
- Runs an exploit class call, an approval, a never-auto effect or an osint lane call.
- Reads admin mode from the environment, or any environment variable that steers authorization. The GitHub Actions event can only refuse.
- Writes an evidence body, an excerpt, an attack, a loot handle or a secret to the SARIF file or the job log.
- Uploads evidence, or leaves the job's evidence key behind on any exit Python can catch.
- Runs under a `pull_request_target` event or for a fork's pull request, inside GitHub Actions.

## Not built yet

- The repository's tool lock in CI waits for gap GA-305a. Until then `knight ci` runs the tools as `knight run` does on `main`, from the built-in profiles and the image digests pinned on `main`.
- SARIF for logged-in logic findings, with logical locations for endpoint-only findings, waits for GA-306. Today every finding result comes from ZAP's baseline scan.
- A verdict resting on more than one replay entry waits for slice 6.2. Today each finding result cites the one replay its verdict names.
- A dropped finding as a SARIF `pass` result, and a CWE taxonomy object in the document, are not built.

The gaps that stay after these are rows in [LIMITATIONS.md](../LIMITATIONS.md).
