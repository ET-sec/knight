# Keeping Knight current

Tool versions and standards change. This page explains where every changeable fact lives, how it is checked, and how to swap a tool without breaking least privilege or the audit trail.

Acronyms used in this file: Domain Name System (DNS), Registration Data Access Protocol (RDAP), Hypertext Transfer Protocol Secure (HTTPS), Open Policy Agent (OPA), HyperText Markup Language (HTML), YAML Ain't Markup Language (YAML), Tom's Obvious Minimal Language (TOML), continuous integration (CI), MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), Known Exploited Vulnerabilities (KEV), Exploit Prediction Scoring System (EPSS), National Vulnerability Database (NVD), JavaScript Object Notation (JSON), Portable Network Graphics (PNG), Portable Document Format (PDF), Secure Hash Algorithm 256 (SHA-256), Hypertext Transfer Protocol (HTTP), Model Context Protocol (MCP).

## Where facts live

Anything that changes over time is stored once, as data, and everything else reads from it.

| Fact | Single source | Read by |
|------|---------------|---------|
| Tools, their lanes, risk class (per profile where a tool has profiles), status, origin, upstream, wrapper, license, last review date | `catalog/tools.yaml` | The policy gate; `knight tools list`; the repo checker, which also checks the lane names in `docs/tools/README.md` against it and that every current or deprecated tool has a profile file in each of its lanes and one per catalog profile, unless it is grandfathered or the profile is planned |
| How each tool runs: image or build folder, binary, typed inputs, argument templates, parser | `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles | The harness (`src/knight/profile.py`) |
| Images Knight builds itself | One folder per image at the top of the repository (`crawler/`, `guard/`, `naabu/`, `nmap/`, `osint/`, `zap/`), each with a Dockerfile that pins its base by digest. `crawler/` has a lock file with hashes, `naabu/` pins its Go modules by hash in `go.sum`, `nmap/` pins its source tarball by SHA-256, and `guard/`, `naabu/` and `nmap/` install Alpine packages by exact version | `src/knight/images.py`, which tags each image by a hash over every file in its folder and stores the full hash in the image label `knight.src` |
| Scope file format | [scope.md](scope.md) and `schemas/scope.schema.json` | The repo checker, which validates every example scope and the injection suite's scope against the schema |
| What an engagement may touch | `examples/scope/lab.yaml` for the lab, and each user's own scope | The policy tests (`opa test policy catalog examples/scope` loads the example at `data.scope`); the harness at runtime |
| Policy rules | `policy/gate.rego` | The harness, through OPA |
| Model choices per role | `knight.toml` (planned: no model table exists yet) | The harness, once models are configured |
| Knowledge base source versions (ATT&CK, KEV, EPSS, NVD) | `catalog/sources.yaml` (from M2) | The knowledge base loader |
| Data the owner's proof reads: the Public Suffix List, the DNS root trust anchors, the RDAP bootstrap files, the resolvers Knight ships and the Mozilla root certificates its HTTPS requests trust | `config/authorization/`, each file's source, version, date and SHA-256 in `config/authorization/sources.toml`, and the same SHA-256 in `PINNED` in `src/knight/trust.py` | `src/knight/authorize.py` and `src/knight/doh.py`, which refuse a file that differs from its pin; the trust row of `knight doctor`; the repo checker fails on a hash mismatch, an unlisted file or a pin that differs from `sources.toml` |
| DNS over HTTPS resolvers for the owner's proof and for target names off the lab, and how long a run reuses an owner's answer (`recheck_minutes`) | `[authorization]` in `config/knight.toml`, whose resolvers must be ones `config/authorization/resolvers.toml` lists | `src/knight/authorize.py`; the resolvers row of `knight doctor`, in the lanes role, checks the list, the root trust anchors and the Public Suffix List without a query |
| Lane views | `scripts/make_lane_views.py` | Writes `docs/diagrams/src/1*-lane-*.html`; the repo checker fails if those files differ from its output |
| Diagrams | `docs/diagrams/src/*.html` and `style.css` | `npm run diagrams` renders PNG and PDF; `python scripts/check_repo.py --record-renders` then records the SHA-256 of each source in `docs/diagrams/.rendered.json` |

The rule: if a value appears in two places, one of them is generated from or checked against the other.

## Facts in the docs

Numbers and versions the docs repeat (approval lifetimes, output caps, required checks, pinned versions, catalog counts) are registered in `facts.yaml` at the top of the repository. Each entry names the one place its value lives: a constant in code, a key in a YAML or TOML file, a pattern in a file, or a count taken from the repository. Every copy in the docs carries an invisible marker right after the value, written as an HTML comment that holds `fact:` followed by the fact's name (see the top of `facts.yaml` for an example).

- `python scripts/facts.py --check` fails when a marked copy disagrees with its source, when a marker names no fact, names the wrong fact, is malformed, or sits where it would show (a fenced block, inline code, an HTML tag), when a copy in code or config listed under `copies` disagrees, and when a fact's `untagged` pattern finds a copy with no marker. The repo checker runs it on every pull request and in the pre-commit hook.
- `python scripts/facts.py --write` rewrites every marked copy and the index below from the sources. Change the code, run it once, and every doc follows.
- `python scripts/facts.py --tag` adds a marker after every unmarked copy the patterns find and changes no value; a copy it marks that disagrees then shows up in `--check`. It refuses a spot where two facts' patterns match. Read the diff before committing it.
- `python scripts/facts.py --ruleset` compares the jobs in `ci.yml` with the required checks of the `protect-main` ruleset on GitHub. Every job in `ci.yml` is either a required check or one of the unit test shards the `policy` job needs, and the `required_checks` fact counts only the required jobs, so run it after adding or removing a job; it needs `gh` because the ruleset lives outside the repository. The shards are not required checks of their own: `policy` runs with `if: always()`, since GitHub counts a check skipped because a job it needs failed as passed, and on any event but a pull request its first step fails unless each shard's result is exactly success and, from the count of tests each shard publishes, the shards ran at least the floor in `scripts/ci-floor.toml` between them. On a pull request, where until the debut each shard skips to save GitHub Actions minutes, the step fails unless each shard's result is exactly skipped. `--check`, and so the repo checker, fails when that condition or that step is missing, either branch of the step differs from the text it builds, leaves out a shard or carries another floor than the file (`gate_errors`). After adding tests, change the floor number in `scripts/ci-floor.toml` and on the floor line of the policy step in `ci.yml` to the new total less about 1 percent, then run `--check`; the step it prints on a mismatch is the reference, not text to paste. A pull request may lower the floor by at most 2 percent of main's, and a larger cut lands in steps ([the workflow guard](#the-workflow-guard)).

To add a fact, give it a source in `facts.yaml`, add an `untagged` pattern narrow enough to find only real copies, and run `--tag`. Dated history (`docs/research/`, `docs/decisions/` and `docs/lessons.md`) is not scanned: it keeps the values that were true at the time and carries no markers.

A slice pull request adds its own entry to `merged_slices` at the top of `facts.yaml`, in its own branch, so the entry merges with the work: `"N.M pull request K"`, or `"N.M"` in place of the slice's pull request entries when it is the slice's last pull request. The entry has to come with the work, because the rule below can only fire on that pull request's own docs and comments once the list names it; an entry added after the merge leaves them unchecked and costs one more CI run. The repo checker refuses a comment in `src/` or a current doc that speaks of a listed slice or pull request as still to come, such as "until slice N.M", "slice N.M adds" or the "Slice N.M:" cell of a `LIMITATIONS.md` row, so rewrite it to say what the code does now. A bare slice whose pull requests merged in part is refused too: name the pull request the work waits for. Dated history is not read here either.

<!-- facts:index:start -->
| Fact | Value | Lives in |
|---|---|---|
| `approval_ttl_default` | 10 | `src/knight/approval.py` `TTL_DEFAULT_MINUTES` |
| `approval_ttl_max` | 30 | `src/knight/approval.py` `TTL_MAX_MINUTES` |
| `credential_lifetime_minutes` | 15 | `src/knight/credential.py` `LIFETIME` |
| `credential_renew_minutes` | 1 | `src/knight/credential.py` `RENEW_EVERY` |
| `injection_pause_refusals` | 3 | `src/knight/dispatch.py` `PAUSE_AFTER_REFUSALS` |
| `passkey_page_seconds` | 180 | `src/knight/relay.py` `TIMEOUT_SECONDS` |
| `proof_recheck_minutes` | 5 | `config/knight.toml` `authorization.recheck_minutes` |
| `recheck_ceiling_minutes` | 15 | `src/knight/authorize.py` `RECHECK_CEILING_MINUTES` |
| `attest_min_prefix_v4` | 16 | `src/knight/authorize.py` `ATTEST_MIN_PREFIX_V4` |
| `attest_min_prefix_v6` | 48 | `src/knight/authorize.py` `ATTEST_MIN_PREFIX_V6` |
| `proof_min_resolvers` | 2 | `src/knight/authorize.py` `MIN_RESOLVERS` |
| `reverse_zone_prefix_v4` | 24 | `src/knight/authorize.py` `REVERSE_PARENT_V4` |
| `reverse_zone_prefix_v6` | 48 | `src/knight/authorize.py` `REVERSE_PARENT_V6` |
| `admin_min_prefix` | 22 | `src/knight/ranges.py` `ADMIN_MIN_PREFIX` |
| `admin_min_prefix_v6` | 48 | `src/knight/ranges.py` `ADMIN_MIN_PREFIX_V6` |
| `target_lookup_seconds` | 60 | `src/knight/authorize.py` `RESOLVE_SECONDS` |
| `cname_hop_limit` | 8 | `src/knight/doh.py` `MAX_ALIASES` |
| `doh_request_deadline_seconds` | 20 | `src/knight/doh.py` `DEADLINE_SECONDS` |
| `harness_output_cap_mb` | 64 | `src/knight/container.py` `MAX_OUTPUT` |
| `harness_stderr_cap_mb` | 1 | `src/knight/container.py` `MAX_STDERR` |
| `parser_input_cap_mb` | 16 | `src/knight/parse.py` `MAX_INPUT` |
| `field_cap` | 256 | `src/knight/parse.py` `MAX_FIELD` |
| `list_cap` | 64 | `src/knight/parse.py` `MAX_ITEMS` |
| `page_cap` | 500 | `src/knight/parse.py` `MAX_PAGES` |
| `max_pages_default` | 50 | `profiles/web/scrapling.fetch.yaml` `inputs.max_pages.default` |
| `max_pages_min` | 5 | `profiles/web/scrapling.fetch.yaml` `inputs.max_pages.min` |
| `default_rate` | 50 | `src/knight/profile.py` `DEFAULT_RATE` |
| `rate_max` | 10000 | `src/knight/run.py` |
| `workers_max` | 32 | `src/knight/dispatch.py` `MAX_WORKERS` |
| `rank_max` | 1000000 | `src/knight/decision.py` `MAX_RANK` |
| `tier_max` | 1000 | `src/knight/rules/web_1.py` `TIER_MAX` |
| `halt_seconds` | 5 | `tests/test_m1_exit.py` |
| `second_sweep_seconds` | 1 | `src/knight/audit.py` `SECOND_SWEEP_SECONDS` |
| `halt_sweep_seconds` | 60 | `src/knight/audit.py` `SWEEP_SECONDS` |
| `halt_ps_cap_kib` | 64 | `src/knight/daemons.py` `MAX_PS` |
| `halt_kill_ids` | 256 | `src/knight/daemons.py` `MAX_IDS` |
| `halt_kill_rounds` | 4 | `src/knight/daemons.py` `ROUNDS` |
| `halt_drop_seconds` | 5 | `src/knight/guard.py` `DROP_SECONDS` |
| `halt_drop_workers` | 16 | `src/knight/guard.py` `DROP_WORKERS` |
| `call_budget_seconds` | 180 | `src/knight/commit.py` `CALL_BUDGET_SECONDS` |
| `tool_grace_seconds` | 30 | `src/knight/commit.py` `TOOL_GRACE_SECONDS` |
| `guard_margin_seconds` | 120 | `src/knight/commit.py` `GUARD_GRACE_SECONDS` |
| `broker_port` | 9480 | `broker/serve.py` `PORT` |
| `release_margin_minutes` | five | `src/knight/reconcile.py` `RELEASE_MARGIN_SECONDS` |
| `queue_cap_default` | 1000 | `src/knight/admission.py` `QUEUE_CAP` |
| `queue_cap_max` | 10000 | `src/knight/admission.py` `QUEUE_CAP_MAX` |
| `approval_margin_seconds` | 60 | `src/knight/admission.py` `APPROVAL_MARGIN_SECONDS` |
| `sched_p3_quantum` | 9 | `src/knight/decide.py` `P3_QUANTUM` |
| `sched_p4_quantum` | 1 | `src/knight/decide.py` `P4_QUANTUM` |
| `deadman_ping_seconds` | 60 | `src/knight/deadman.py` `PING_SECONDS` |
| `deadman_timeout_seconds` | 5 | `src/knight/deadman.py` `TIMEOUT_SECONDS` |
| `deadman_retry_seconds` | 10 | `src/knight/deadman.py` `RETRY_SECONDS` |
| `heartbeat_seconds` | 5 | `src/knight/knightd.py` `HEARTBEAT_SECONDS` |
| `heartbeat_event_seconds` | 60 | `src/knight/knightd.py` `HEARTBEAT_EVENT_SECONDS` |
| `event_export_seconds` | 5 | `src/knight/knightd.py` `EXPORT_SECONDS` |
| `event_settle_seconds` | 2 | `src/knight/eventlog.py` `SETTLE_SECONDS` |
| `event_log_mib` | 8 | `src/knight/eventlog.py` `MAX_FILE_BYTES` |
| `event_fields` | nine | `src/knight/events.py` `FIELDS` |
| `status_watch_seconds` | 2 | `src/knight/cli.py` `WATCH_SECONDS` |
| `status_watch_least` | 1 | `src/knight/cli.py` `WATCH_LEAST` |
| `status_watch_most` | 3600 | `src/knight/cli.py` `WATCH_MOST` |
| `doctor_stale_heartbeats` | 3 | `src/knight/doctor.py` `STALE_HEARTBEATS` |
| `crawler_output_cap_mb` | 8 | `crawler/crawl.py` `MAX_OUTPUT` |
| `crawler_links_per_page` | 256 | `crawler/crawl.py` `MAX_LINKS` |
| `crawler_rate_cap` | 10 | `crawler/crawl.py` |
| `crawler_memory_mb` | 512 | `profiles/web/scrapling.fetch.yaml` |
| `crawler_pids` | 128 | `profiles/web/scrapling.fetch.yaml` `pids` |
| `crawler_timeout_minutes` | 15 | `profiles/web/scrapling.fetch.yaml` `timeout_seconds` |
| `zap_spider_minutes_max` | 10 | `profiles/web/zap.baseline.yaml` `inputs.spider_minutes.max` |
| `zap_depth_max` | 10 | `profiles/web/zap.baseline.yaml` `inputs.max_depth.max` |
| `zap_rate_cap` | 10 | `zap/baseline.py` `MAX_RATE` |
| `zap_timeout_minutes` | 25 | `profiles/web/zap.baseline.yaml` `timeout_seconds` |
| `zap_tmp_mb` | 512 | `profiles/web/zap.baseline.yaml` `tmp_mb` |
| `zap_alert_cap` | 5000 | `src/knight/parse.py` `MAX_ALERTS` |
| `zap_path_cap` | 1024 | `src/knight/parse.py` `MAX_URL` |
| `replay_sends` | three | `src/knight/verify/web.py` `SENDS` |
| `replay_body_cap_mib` | 1 | `replay/replay.py` `MAX_BODY` |
| `replay_send_seconds` | 20 | `replay/replay.py` `DEADLINE_SECONDS` |
| `scrapling_version` | 0.4.15 | `crawler/requirements.in` |
| `sarif_version` | 2.1.0 | `src/knight/sarif.py` `VERSION` |
| `ci_fail_on_default` | high | `src/knight/ci.py` `DEFAULT_FAIL_ON` |
| `nmap_version` | 7.993 | `profiles/scout/nmap.yaml` `version` |
| `naabu_version` | 2.7.0 | `profiles/scout/naabu.yaml` `version` |
| `scout_nmap_member_mib` | 16 | `profiles/scout/nmap.yaml` `output.*.max_bytes` |
| `scout_naabu_member_mib` | 1 | `profiles/scout/naabu.yaml` `output.*.max_bytes` |
| `heartbeat_interval_seconds` | 1 | `src/knight/wire.py` `INTERVAL_SECONDS` |
| `loss_window_seconds` | 10 | `src/knight/wire.py` `LOSS_WINDOW_SECONDS` |
| `zap_addons` | eleven | `zap/harden.py` `ADDONS` |
| `juice_shop_version` | 20.3.0 | `lab/compose.yaml` |
| `opa_version` | 1.22.0 | `src/knight/opa.py` `VERSION` |
| `gitleaks_version` | 8.30.1 | `.github/workflows/ci.yml` |
| `python_min` | 3.11 | `pyproject.toml` |
| `package_version` | 0.0.1 | `pyproject.toml` `project.version` |
| `dependabot_cooldown_days` | 7 | `.github/dependabot.yml` `updates.*.cooldown.default-days` |
| `scan_max_days` | 14 | `src/knight/images.py` `SCAN_MAX_DAYS` |
| `review_every_days` | 180 | `catalog/tools.yaml` `catalog.review_every_days` |
| `window_warn_days` | 60 | `scripts/check_repo.py` `WINDOW_WARN_DAYS` |
| `policy_tests` | 538 | count of policy_tests |
| `required_checks` | six | count of required_ci_jobs |
| `catalog_tools` | 43 | count of catalog_tools |
| `catalog_current` | 19 | count of catalog_status:current |
| `catalog_proposed` | 24 | count of catalog_status:proposed |
| `catalog_grandfathered` | nine | count of catalog_grandfathered |
| `catalog_lanes` | 12 | count of catalog_lanes |
| `catalog_in_house` | 8 | count of catalog_origin:in_house |
| `trust_root_tools` | 5 | count of trust_root_tools |
| `tool_profiles` | ten | count of profiles |
<!-- facts:index:end -->

## What runs automatically

Every job below is in `.github/workflows/ci.yml`, except the daily tool freshness check, which is in `.github/workflows/tool-freshness.yml` ([tool-freshness.md](tool-freshness.md)), the image architecture check, which is in `.github/workflows/image-arch.yml`, and the workflow guard, which is in `.github/workflows/workflow-guard.yml` ([below](#the-workflow-guard)). `ci.yml` runs on every pull request, once a day on `main` and when a person starts it by hand (`workflow_dispatch`); a merge to `main` starts no run. Every row marked "Every pull request" runs in the daily run and a run by hand too. A run by hand is for `main` only: started on a pull request's branch, it runs that branch's own `ci.yml` on the head commit and posts the required checks there, and the workflow guard does not yet tell that run from the pull request's own ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)).

| When | Check | Job |
|------|-------|-----|
| Every pull request | Policy tests against the real catalog and the example scope | `policy` |
| Every pull request | Every line of the gate covered by a test (`--coverage --threshold 100`) | `policy` |
| Every pull request | The gate and the property tests' batch rules pass `opa check --strict` | `policy` |
| Every pull request | Ruff lint over the rules `pyproject.toml` names, and mypy strict typing of the modules it lists ([Quality gates](#quality-gates)) | `policy` |
| Every pull request | Knight's own Semgrep rules catch their planted cases, then find nothing in the tree ([Quality gates](#quality-gates)) | `policy` |
| Every pull request | Every command line in the `quickstart` and `quickstart-ci` blocks of [quickstart.md](quickstart.md) equals one of a committed list of forms, `FORMS` in `scripts/check_quickstart.py`: each form is a line of the guide as written, with single spaces, and a slot, where a form has one, takes letters, digits, dot, underscore, slash and hyphen alone. The guide breaks lines with a line feed alone, and holds printable ASCII alone, in prose as in its blocks. A line that equals a form is read again as a second layer: a knight command is one Knight's own parser takes, a `knight run` with exactly one of `--call` and `--calls`; only a `quickstart-ci` block pipes `knight anchor init --print-only` into bash, with no `--admin`, `--state` or `--group`; no line names a target, host or address but the bundled lab's; and the lab scope's targets are exactly the lab. The script a CI job runs, `scripts/quickstart.py --ci`, holds no pip. It equals the committed file `tests/fixtures/quickstart/ci-script.sh` byte for byte, so a change to what CI runs shows in review as that file's own diff. Each form of `quickstart-ci` blocks alone names the one `quickstart` form it may replace, and a `quickstart-ci` block stands in only for the `quickstart` block just before it, when that block's lines are the forms its own lines name, in order. The check parses each command and runs none (`scripts/check_quickstart.py`) | `policy` |
| Every pull request | The locked tests of `policy/locked.txt` run as the gate loads policy: the files `src/knight/gate.py` names in `RULE_FILES` and the test files alone, an empty environment, and checked-out files equal to their committed copies (`scripts/locked_policy.py --runtime-view`) | `policy` |
| Daily on `main`, and by hand | Python unit tests (`python -m pytest -q -n auto --dist worksteal --durations=30`), split across three shard jobs by a list of test modules in `ci.yml`; the repo checker fails on a module in no shard or in two (`check_shards`), and `policy` fails unless every shard passed and between them they ran at least the floor of tests in `scripts/ci-floor.toml`. Until the debut each shard skips on a pull request to save GitHub Actions minutes, and there `policy` fails unless every shard was skipped; the unit tests of a pull request run on the developer's machine ([LIMITATIONS.md](../LIMITATIONS.md)) | `unit-1`, `unit-2`, `unit-3`, through `policy` |
| Every pull request | Live tests against the bundled lab, including the M1 exit test (`KNIGHT_LAB_TESTS=1`). Each live test runs under an engagement id of its own, since a halt or a lane stop kills every container of its engagement on the whole Docker host; a session that runs them holds an exclusive lock at `/tmp/knight-lab-tests-<uid>.lock`, one fixed path whatever `TMPDIR` says, so two sessions on one machine take turns; and the test that takes the lab down runs last and skips while another run's tools are attached (`tests/livelab.py`). The job also runs a root packet capture on the runner's own network namespace around the live tests, the capture witness of [witness.md](witness.md), and its stop step fails the job when the capture dropped a packet. After the live tests and the gVisor runtime tests, the job runs the commands of [quickstart.md](quickstart.md) as `scripts/quickstart.py --ci` prints them, from a fresh Knight home, and fails unless the scan prints `done` and `knight audit verify` prints an intact chain; it skips that step on a pull request from a fork, since CI mode refuses a fork's change | `lab` |
| Every pull request | Writing rules, compliance claims in docs and diagram text, broken links outside code blocks, catalog fields, lane names, test counts, scope schema, every test module with a `KNIGHT_LAB_TESTS` marker on exactly one lab job's live test list and no non-live module on any lab job's list (`scripts/livemods.py`), stale renders, Actions pinned by commit SHA, images and release binaries pinned, every `pip install` in a workflow or Dockerfile hashed, every container start in `src/knight` carries `--log-driver none`, no evidence folder path is built outside `src/knight/records.py`, no tracked `src/knight` module other than `src/knight/opa.py` calls `which("opa")` or builds an argument list whose first item is the literal `"opa"` (`check_opa_calls`), and every setup-opa step in a workflow installs that module's `VERSION`, `.github/workflows/workflow-guard.yml` is `GUARD_WORKFLOW` byte for byte and no other workflow runs on `pull_request_target`, `workflow_run`, `issue_comment`, `check_run`, `check_suite` or `status` (`check_workflow_guard`), no tracked name under `src/` sits outside `src/knight/`, a submodule or a symbolic link included, and no tracked entry stands in for the folder `src/` or `src/knight/` itself, compared without case, since with `src` on the import path Python finds anything else there ahead of the standard library and every dependency (`check_src_layout`), and no tracked file stands in for a module's reviewed source: no `.pyc` or `.pyo` file, no `__pycache__` folder, no `.so` or `.pyd` extension module, and no package folder, symbolic link or submodule beside a `.py` module of the same name, anywhere, since Python imports the package such a folder, link or submodule checkout holds in place of the module; under `src/` no symbolic link, no submodule and no `.pyi` stub; in the repository root, `tests/` and `scripts/`, which Python searches before `src/`, no `knight` module, package, symbolic link or submodule; and no two names that a file system ignoring case and Unicode form, the default on a Mac, holds as one (`check_shadowing`), and `policy/locked.txt` names tests and rules that exist and the policy files hold none of the Rego or data file shapes `scripts/locked_policy.py` refuses (`check_locked_policy`, which reads the checkout and follows a symbolic link; the refusal of a symbolic link, a submodule, a file mode, a file over the size limit and too many files is in `git_snapshot`, which reads the commit, so those limits hold in the `--since` step of `secrets` and the `--runtime-view` step of `policy`); it reads only files git tracks (`scripts/tracked.py`). The same job checks the in-image wrapper (`wrapper/`) on the Go release it pins: go vet, race tests with every golden frame and control vector, a fuzz run of the frame codec and of the control reader, a `go list` check that no file uses cgo, govulncheck and static builds for linux amd64 and arm64 | `repo-checks` (`scripts/check_repo.py` and the Go steps) |
| Every pull request | Secrets in the full git history | `secrets` (gitleaks) |
| Every pull request | No pull request changes a locked policy test and the rule it covers together, or edits `policy/locked.txt` beside other files under `policy/`, compared with the merge base (`scripts/locked_policy.py --since refs/remotes/origin/main`, the remote branch named in full, since the job's checkout fetches every tag and git reads a tag named `origin/main` before the remote branch; the script refuses a reference that names more than one ref; the limits are in [LIMITATIONS.md](../LIMITATIONS.md#known-gaps)) | `secrets` |
| Every pull request | Workflow security audit of a copy of `.github` without `workflow-guard.yml`, which `repo-checks` holds byte for byte instead | `workflow-audit` (zizmor) |
| Every pull request | The pull request's workflows, and the files the workflow rules read, held to main's copy of the rules: GitHub runs this workflow from main (`pull_request_target`), it writes every file of the pull request's merge commit out as data, and main's `scripts/audit_workflows.py` and main's zizmor, offline, judge them; nothing from the pull request runs | `workflow-guard` (`.github/workflows/workflow-guard.yml`) |
| Weekly | Update pull requests, each after a 7<!--fact:dependabot_cooldown_days--> day cooldown and never merged automatically, with every update of one entry of `.github/dependabot.yml` grouped into one pull request, so each entry opens at most one a week (the docker entry one for all its folders), for the pinned GitHub Actions, the Python packages in `scripts/requirements.txt`, `scripts/requirements-semgrep.txt`, `crawler/requirements.txt` and `requirements-dev.txt`, the Node packages in `package.json`, the Go modules in `naabu/go.sum` and `wrapper/go.mod` (which lists none today), the base images in the Dockerfiles of `crawler/`, `guard/`, `lab/counter/`, `lab/lure/`, `naabu/`, `nmap/`, `osint/` and `zap/`, and the Juice Shop image in `lab/compose.yaml`. The Alpine packages that `guard/`, `naabu/` and `nmap/` install by exact revision are not a format Dependabot reads; the daily freshness check reports each revision the Alpine package index has dropped | Dependabot (`.github/dependabot.yml`) |
| Daily | Tools and bundled authorization data past their review date, and example scopes and the injection suite's scope (`tests/injection/data/scope.yaml`) whose window has ended, fail the build and need a review commit | `repo-checks` on the schedule, with `--strict-freshness` |
| Daily | Every pinned image and release binary compared with upstream (versions behind and days behind), and each image Knight builds, plus each pinned image that runs as it is, scanned with Grype for fixable Critical and High vulnerabilities, in one issue titled "Tool freshness" that the workflow opens, updates and closes ([tool-freshness.md](tool-freshness.md)); when a newer OPA release is out, the issue opens with the heading "OPA is behind" ([below](#opa-is-behind)) | `tool-freshness` workflow |
| Daily, and by hand | Every pinned image `scripts/pins.py` finds is read at its pinned digest from its public registry, and the run fails on any image not published for both linux/amd64 and linux/arm64 (`scripts/check_images_arch.py`). It reads the network, so it runs outside the required checks of `ci.yml` and starts on no pull request; its token holds `contents: read` alone. A branch that changes a file a pin comes from gets a run by hand (`gh workflow run image-arch.yml --ref <branch>`), and the pull request links the run | `check` job of the `image-arch` workflow (`.github/workflows/image-arch.yml`) |
| By hand | The upstream image pins in `profiles/` (nmap, naabu), which Dependabot cannot read: the freshness issue says when they are behind, and a maintainer opens the pull request | Maintainer |
| By hand | The owner's proof and the lookup of target names off the lab against public DNS: `KNIGHT_LIVE_DNS=1 python -m pytest tests/test_doh_live.py`, after changing the resolvers, refreshing the root trust anchors or updating dnspython | Maintainer |
| Each milestone close, by hand (`workflow_dispatch`) | The unit tests of every shard `ci.yml` lists, on Windows x64 (`windows-latest`) and Windows arm64 (`windows-11-arm`), each shard's JUnit report kept as an artifact of the run | `milestone-windows` workflow (`.github/workflows/milestone-windows.yml`) |
| Each release | METRICS.md regenerated from the lab golden run, per model | Release workflow (Release milestone) |

### The workflow guard

`repo-checks` runs the `scripts/check_repo.py` a pull request brings, so a pull request that edits `ci.yml` and the checker together would pass its own check. GitHub runs a `pull_request_target` workflow from the file on main, so `workflow-guard` holds every pull request to the rules main has: it fetches main's commit with plain git, checks it out and builds its venv, then fetches the pull request's merge commit, trying six times 10 seconds apart until GitHub has made a merge commit of the head commit the event names (a pull request with conflicts has none, and fails there), so the last step has main's script and its Python even when the merge commit cannot be fetched. It writes each file of the merge commit into a folder with `git ls-tree` and `git cat-file blob`, refusing a symbolic link or a submodule, and runs main's `scripts/audit_workflows.py --commit` and main's pinned zizmor on that folder. It runs on `opened`, `synchronize`, `reopened` and `edited`, so moving a pull request to another base branch runs it again. Its header comment says why nothing from the pull request runs, why zizmor does not read the file itself, and why its token holds `checks: read`, `actions: read`, `pull-requests: read` and `statuses: read`.

The ruleset matches a required check by name, so a check of that name from another workflow or an app, or a commit status of that name, could stand in for the real one. The guard's last step, main's `scripts/guard_checks.py`, closes that at run time. It lets a grace window of 120 seconds pass from the creation of its own run, lists the check runs and the workflow runs on the pull request's head commit, and maps each check run to its workflow run. A check run named `policy`, `lab`, `repo-checks`, `secrets`, `workflow-audit` or any other required check of `ci.yml` collides unless a run of `ci.yml` posted it; a `workflow-guard` check collides unless a run of `workflow-guard.yml` on `pull_request_target` posted it; a check from no workflow run comes from an app and collides too. The run must also be for pull requests into main alone: a second pull request of the same head commit into another branch runs that branch's `ci.yml`, or its copy of the guard, on the head commit, so every base in the run's `pull_requests` list must be `main`. For a head in a fork GitHub lists no pull request on the run, and the guard lists the open pull requests whose head is the commit instead: the run stands only when there is at least one and each targets `main`. An open pull request of the head commit into another branch fails the guard by itself, and so does a commit status on the head commit whose context is a required check's name, since the ruleset takes it for that check. With no collision the guard passes, about 3 minutes after it starts. On a collision it waits until every colliding check and run has completed, so its own failure is the latest `workflow-guard` result, then fails and names each one; the job may run for 360 minutes for that. Every step before that one stops after 10 minutes. A newer event of the same pull request cancels a guard still running on it, through a concurrency group per pull request with `cancel-in-progress: true`, so a collider that never completes holds one runner, never one for each push; a cancelled guard leaves the `workflow-guard` check unsatisfied, since cancelled is never success, and the newer run decides. It waits for colliders alone, never for every run on the commit. The step runs after a failed step too (`if: !cancelled()`): it still looks once the grace window is over, waits for any collider still running, and otherwise fails at once, saying an earlier step failed. A run that starts after the guard has decided, such as a re-run of a fake by a user with write access, is not seen; LIMITATIONS.md records it.

Because the guard judges with main's copy, the order of changes matters: a rule change lands on main before the workflow change that needs it; the guard judges every PR with main's rules. The shard template takes the OPA version from the pull request's `src/knight/opa.py` and the Python version from its `scripts/requirements.txt` header, so a version bump needs no change on main first. A change to `workflow-guard.yml` itself fails the guard until main holds it. A structural change to a template `scripts/check_repo.py` holds, such as `SHARD_SETUP` or `AUDIT_JOB`, takes three pull requests, each merged before the next: the first widens the rule to accept both the old shape and the new one, the second changes `ci.yml` to the new shape, and the third narrows the rule to the new shape alone. The templates are exact so that this is rare by design; there is no owner bypass, and no pull request merges with `--admin`.

The floor in a pull request's `scripts/ci-floor.toml` may be at most 2 percent below main's, and a raise always passes. 2 percent is about 160 tests at today's floor, room for removing tests as ordinary work, while dropping a shard, a large module or a filter that deselects many tests cuts far more. A larger cut lands in steps of at most 2 percent, each on main before the next.

The diagram render check warns instead of failing until `docs/diagrams/.rendered.json` is first recorded. The example scope's window warns 60<!--fact:window_warn_days--> days before it ends.

## Quality gates

The `policy` job checks Knight's own Python code with three tools once its first step has passed: the unit test shards it needs passed, or on a pull request were all skipped. Each reads what it checks from a file in the repository, so a change to a gate is a reviewed change like any other.

- **Ruff** (`ruff check .`) checks the rules `[tool.ruff.lint] select` in `pyproject.toml` names, at the version `requirements-dev.txt` pins. `scripts/check_repo.py` fails when `select` is missing or leaves out any of E4, E7, E9, F, B and PLW1510; a broader code such as `E` or `ALL` covers them. It also fails on `ignore`, `extend-ignore`, `exclude` or `include`, on an `extend-exclude` other than Semgrep's planted cases in `scripts/semgrep/knight.py`, and on a per-file ignore outside `tests/`.
- **mypy** holds the modules `[tool.mypy] files` lists to strict typing. Each security module in `scripts/check_repo.py` `SECURITY_MODULES` joins that list in the commit that adds it, either by name or through a folder entry such as `src/knight` that mypy checks every module under, and the repo check fails while one that exists is left out, or when `strict` or `follow_imports = "silent"` is dropped. It also fails on `exclude`, `ignore_errors` or `disable_error_code`, on a flag that undoes what `strict` turns on, such as `disallow_untyped_defs = false`, and on an `[[tool.mypy.overrides]]` entry that reaches a security module.
- **Semgrep** runs Knight's own rules, `scripts/semgrep/knight.yml`, over the Python files in the checkout except two sets: `tests/`, which Semgrep's built-in ignore list leaves out (the list also names `test/`, `build/`, `dist/`, `vendor/`, `node_modules/` and `.venv/`, among others), and the planted cases in `scripts/semgrep/`, which the step excludes. Today that is the Python files under `src/`, `scripts/`, `broker/`, `crawler/`, `evals/`, `lab/`, `osint/`, `replay/` and `zap/`, and `setup.py`. CI's checkout holds only the files git tracks; a local run also reads any untracked file git does not ignore. The rules: no subprocess through a shell, no `os.system` or `os.popen`, no `eval` or `exec`, no loader that can run code (pickle, marshal, shelve, an unsafe YAML load), no archive extracted without the data filter, no `tempfile.mktemp`, no unverified Transport Layer Security (TLS) in `src/` and `scripts/`, no `docker logs` command built in `src/knight/`, since every container Knight starts for a call keeps no log, and a timeout other than `None` on every subprocess in `src/knight/`, whether `subprocess` is imported whole or by name. Each rule has a planted case it must catch and one it must leave alone in `scripts/semgrep/knight.py`; `semgrep --test` checks them, the scan leaves that folder out and runs with `--disable-nosem`, so an inline `# nosem` comment cannot silence a rule, and `tests/test_semgrep.py` fails on a rule without both. A rule that runs past Semgrep's time limit on a file is skipped there and the scan still exits 0, so the step writes the scan's JSON with `--json-output` and `scripts/semgrep_clean.py` fails it on any error, a timeout among them, or any result; `tests/test_semgrep_timeout.py` runs the step against a rule that times out. A `.semgrepignore` file in any folder takes the files it lists out of the scan, which still exits 0, so `scripts/check_repo.py` refuses a tracked one, matched by name without case, and the step fails before its scan when `find` sees one outside `.git/`, tracked or not; `tests/test_semgrepignore.py` runs the step with one planted, and runs it on the real tree to check that it reads exactly these files, and it checks that the list above names the same folders. Semgrep installs into an environment of its own from `scripts/requirements-semgrep.txt`, pinned by version and hash and compiled with the command in its header. Its scan test in `tests/test_semgrep.py` runs the Semgrep that `KNIGHT_SEMGREP` names, or the one on the path; without either it skips, and under CI it fails.

Every `pip install` in a workflow `run:` or a Dockerfile `RUN` installs with `--require-hashes -r FILE`, and every requirement line in that file carries a `--hash=sha256:`. `scripts/pins.py` `pip_installs` finds each one, including a pip install with global options before `install`, such as `pip -q install`, and one inside the string a `sh -c` or `bash -c` runs, and `scripts/check_repo.py` fails on one that does not. In a Dockerfile, the requirements file must come from a `COPY` earlier in the same stage, and a relative path on either side is read from the `WORKDIR` in force, as Docker reads it.

## Reviewing a tool

Every tool is reviewed at least every 180<!--fact:review_every_days--> days (`review_every_days` in the catalog). A review answers four questions and records the answer in the pull request:

1. Is it maintained? Last release date, open security advisories, maintainer activity.
2. Is it still what practitioners use? Recent conference talks, vendor-neutral surveys, community activity.
3. Has a better option appeared? Free and paid.
4. Did its license or terms change in a way that affects automated use?

If the answers hold, update `last_reviewed`. If not, mark it `deprecated` with a note and open an issue for the replacement.

## Swapping or adding a tool

1. Add or change the entry in `catalog/tools.yaml`: lanes, class, status, origin, license, upstream, review date, and `profiles` when the tool has modes with different risk. A new tool enters as `status: proposed`, which the gate refuses. `current` means the gate may allow the tool; `knight run` also needs a profile file in each of its lanes (step 2), and the repo checker fails a current or deprecated tool without one. Today ten<!--fact:tool_profiles--> profile files exist, for nmap, naabu, the Scrapling fetch crawl, the ZAP baseline scan, the replay request and the crtsh, rdap, mail_posture, censys and shodan lookups. The nine<!--fact:catalog_grandfathered--> current tools with none carry a `grandfathered` milestone, `knight run` refuses them, and no tool may join that list.
2. Add a tool profile: the fixed argument templates, the parser that turns output into typed fields, and the evidence schema. The model never writes arguments, so the profile defines everything the tool can be asked to do. A tool with catalog `profiles` has one profile file per catalog profile, and each file names the catalog profile it serves. "Attaching a tool" below walks through every file with a worked example.
3. Add policy tests that prove the tool runs only in its lanes and that every exploit or capture class profile needs an approval. The coverage floor fails the build if a new gate rule has no test.
4. Add a lab fixture that the tool must find, so the golden run covers it.
5. Update the lane page in `docs/tools/`. The repo checker warns if a catalog tool is missing from the docs, and fails if a lane in the tools index is not in the catalog.
6. To retire the old tool, set `status: retired`. The gate refuses it from that commit on, and older runs remain reproducible because each run records the tool versions it used.

A new tool inherits least privilege from its lane, every call goes through the gate, and every result lands in the audit log and the trace export. Knight does not accept a tool that needs to bypass the gate or its lane.

## Attaching a tool

This is the full path from nothing to a tool the harness runs. The worked example is Scrapling, attached to the web lane as `web/scrapling/fetch` ([web.md](tools/web.md#scrapling)). Every file named here is in the repository.

Files you will touch:

- `catalog/tools.yaml`
- `profiles/<lane>/<tool>.<profile>.yaml`, one per catalog profile
- a build folder at the top of the repository, or a pinned upstream image
- `src/knight/parse.py`
- `src/knight/parsers.py`
- `tests/injection/corpus/<family>.yaml`
- `policy/gate_test.rego`
- a test file, such as `tests/test_tools.py`
- a CI lab job (`lab`, or `lab-2` for an M5 live module) in `.github/workflows/ci.yml`
- the lane page in `docs/tools/`

1. **Catalog entry.** Add the tool to `catalog/tools.yaml`.
   - Fields: lanes, class, status, license, upstream and `last_reviewed`.
   - Origin: `third_party` for someone else's tool, with `upstream` naming its repository, or `in_house` for a tool written for Knight, with `upstream` pointing at this repository.
   - Isolation: an optional `isolation_min` (`runc`, `gvisor` or `vm`) is the weakest class a profile of the tool may name; leave it out unless the tool needs more than `runc`, because a profile naming `gvisor` is refused today whenever it has a network. An osint source and nmap, whose list scan looks lab names up for other tools, take `runc` only, so leave `isolation_min` out of their entries.
   - Output cap: an optional `max_output_mb`, a whole number of mebibytes (MiB) from 1 to the harness cap, `container.MAX_OUTPUT`, is the most standard output Knight keeps of a call to the tool; leave it out to take the harness cap. `exec_sha256` records it (`src/knight/binding.py` `max_output_mb`), so a change ends the tool's approvals, and a value outside that range refuses every call to the tool. The container keeps no more standard output than the key: a call that writes more fails as `output_cap` with nothing stored.
   - Wrapper: if Knight wraps a third-party tool in its own code, name that folder under `wrapper`. An `in_house` tool whose image Knight builds names its folder under `code` instead (the osint sources name `osint/`).
   - Open source intelligence (OSINT) sources: a source in the `osint` lane carries an `osint` map with `subject_kinds`, `endpoints`, `offline`, `rate`, `sees` and `parser`, the registered OSINT parser that reads its replies, the same one its profile names ([tools/osint.md](tools/osint.md)).
   - Profiles: give each mode with its own risk one line under `profiles`.
   - Never-auto tags: tag never-auto effects under `never_auto` or `profile_never_auto` (privilege escalation, credential use, persistence, data change).
   - What the repo checker refuses: an unknown origin, an `in_house` tool whose `upstream` is not exactly `https://github.com/ET-sec/knight` (or a `third_party` tool whose upstream is), a wrapper around a third-party tool that names no existing folder, a `code` folder of an `in_house` tool that names no existing folder, a profile file whose `class` differs from the catalog's class for its catalog profile, a profile file whose `build` folder is neither the tool's wrapper folder nor its code folder, a current or deprecated tool with no profile file in one of its lanes unless it carries `grandfathered`, a `grandfathered` tool that is not in `scripts/check_repo.py` `GRANDFATHER_CEILING`, is not current or deprecated, or names a milestone outside `MILESTONES`, a profile file whose tool or lane the catalog does not list, a profile that adds `NET_ADMIN`, `NET_RAW`, `SYS_ADMIN` or `ALL` in any spelling Docker accepts (`net_admin` and `CAP_NET_ADMIN` included) or a capability outside its tool's `capabilities_allowed`, a `capabilities_allowed` that names one of those four, an `isolation_min` outside `runc`, `gvisor` and `vm`, an `isolation_min` other than `runc` on an osint source or on nmap, a `max_output_mb` outside the whole numbers from 1 to the harness cap, a class other than `runc` in nmap's scout profile file, and an osint source whose `osint` map is incomplete, takes a kind outside the seven, lists no endpoint while asking an outside service, is not `recon` class, or names a `parser` that is not a registered OSINT parser or differs from its profile's.

   Scrapling's entry:

   ```yaml
   scrapling:
     lanes: [web]
     class: recon
     status: current
     origin: third_party
     wrapper: crawler/
     license: BSD-3-Clause
     upstream: https://github.com/D4Vinci/Scrapling
     profiles:
       fetch: recon
     last_reviewed: 2026-10-14
     notes: Knight runs Scrapling's HTTP fetcher and spider inside its own crawler image (crawler/crawl.py), one host per job, no browser, no proxy rotation and no MCP server. Browser and stealth profiles are planned; what stays out is listed in docs/red-armory.md
   ```

   The `fetch` profile changes nothing on the target, so it carries no never-auto tag.

2. **Profile file.** Write one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, with `catalog_profile` set to that profile name. The harness loads the file for the profile the call names and refuses the call if `catalog_profile` disagrees, so the command that runs is the one the gate classed. Once a current tool has any profile file in a lane, the repo checker requires a file for every one of its catalog profiles in that lane, except a profile the catalog lists under `planned_profiles`, which must have none until it is built (ZAP's `active` profile is classed `exploit` for the gate and has no file, so `knight run` refuses it). A tool with no catalog profiles keeps one file, `profiles/<lane>/<tool>.yaml`. In the file:
   - `inputs` declares every value a call may pass, each with a type: `enum` (with `values`), `port` (a whole number from 1 to 65535), `int` (with whole-number `min` and `max`) or `port_list` (a list of distinct ports, with a whole-number `max_items`; the mode whose template names it needs at least one port and every other mode takes none). An undeclared input, a wrong type or a value out of range is refused before anything runs.
   - `mode_input` names the enum input whose value picks the argument template from `argv_by_profile`; its values must match the template names exactly. It defaults to `port_profile`, the name nmap uses.
   - Templates use whole-argument slots only: `{resolved_ip}`, `{target}`, `{limits.requests_per_second_per_target}` and `{inputs.<name>}` for a declared input. List flags that must never appear under `forbidden_flags`; a flag is refused in its `-flag` and `--flag` spellings alike. The check reads whole arguments, so a template spells each flag as its own argument (`-sV`, never a combined `-sCV` or an attached `-oN/tmp/x`); a reviewer refuses a template that does not.
   - `resolve_argv` is optional and serves lab names only. Without it the harness resolves a lab name with the scout lane's nmap list scan (`-sL -n`, behind a guard open only to Docker's resolver, and only on Docker Engine 26 or later); a name off the lab is looked up over DNS over HTTPS and no container looks up its address.
   - `family_args` is optional and names what a call over Internet Protocol version 6 (IPv6), address family 6, adds right after the binary in every template and in `resolve_argv`: `{"6": ["-6"]}` for nmap, which reads an IPv6 address only under `-6`, and `{"6": []}` for naabu, which reads both families by default. Each entry is a fixed string, never a slot, and never a flag on `forbidden_flags`. A profile without it serves only family 4. A family 6 call's `args_sha256` hashes its command line after a fixed family marker, so a signed approval or a batch item for one family never covers a call of the other, while a standing entry, which carries no `args_sha256`, covers whichever family its target matches within the scope's `address_families`; a family 4 call hashes the bytes it always did.
   - `estimate` says what `knight plan --estimate` counts ([decision 0017](decisions/0017-model-providers-and-advisor.md)). Give exactly one of `requests_at_least`, a whole number per mode for a tool whose request count has a floor (nmap's `top100` sends at least 100 connection attempts), or for a mode that scans a `port_list` input the name of that input, whose length is the floor (nmap's `listed` mode), or `requests_at_most`, the name of an `int` input that caps the requests (Scrapling's `max_pages`). `more_when` is optional text naming what can add requests, and `bytes_out_per_request_max` is optional and allowed only with `requests_at_most`, since only a cap on requests times a cap on each request bounds the total. A profile without `estimate` is refused.
   - `timeout_seconds` is how long the harness lets the tool run before it kills the container, a whole number of seconds (default 1800). The estimate caps each job's wall time with it.
   - `egress_port` names the typed `port` input of a profile that reaches one port of the target (ZAP's `baseline`, Scrapling's `fetch`). Every argument template must pass that input. The harness reads the port from it, hands it to the gate as `egress_port` and opens the egress guard on that TCP port only; the catalog lists the profile under `single_port`, the gate refuses a call to it without the port and refuses `egress_port` on any other call, and the repo checker fails when the file and the catalog disagree. Scanners that need many ports (nmap, naabu) leave it out and reach the whole approved address.
   - `tmp_mb` is the size of the in-memory `/tmp`, the tool's only writable place, mounted `noexec`, in whole megabytes from 1 to 1024 (default 16). It counts against `memory`. ZAP asks for 512 for its home folder and session database; the root filesystem stays read-only.
   - `isolation` is optional: `runc` (the default), `gvisor` or `vm`, the class the call runs under. The gate refuses a class below the catalog entry's `isolation_min`, and the harness refuses `vm` as unavailable, and `gvisor` unless the daemon registers a sound `runsc` runtime and the call has no network, which a guarded profile never has. A profile in the osint lane that names a class other than `runc` is refused at load, since that lane runs every source under `runc`. Leave it out for every profile today. It is part of `exec_sha256`, so naming a class other than `runc` ends every approval of the profile.
   - `cleanup` is optional text saying how the step is undone. The Skeptic notes an exploit or capture step whose profile has none, and the Defender calls a step reversible when its profile has one and it carries no data change or persistence effect.

   [profiles/web/scrapling.fetch.yaml](../profiles/web/scrapling.fetch.yaml) takes `scheme` (enum `http` or `https`, the mode input), `port` and `max_pages` (int, 5 to 500, so the four discovery files and the home page always fit), has no `resolve_argv`, and declares `estimate: {requests_at_most: max_pages}`, because every request, the seeds included, counts against `max_pages` and a blocked request is never retried.

3. **Image.**
   - Pick one: a profile names exactly one of `image` or `build`. `image` is an upstream image pinned by `sha256` digest. `build` names one folder at the top of this repository holding a Dockerfile.
   - What `build` does: Knight builds the folder and tags it `knight-<folder>:<first 16 hexadecimal characters of a hash over every file in the folder>`, so any change to the Dockerfile, a script or the lock file gives a new tag. The full hash goes in the image label `knight.src`. Before reusing a local image under that tag, Knight reads the label and rebuilds unless it carries the full hash, so a short-tag collision or an image someone tagged by hand never runs. The folder should pin its base image by digest and its packages by version and hash; `crawler/` does both, `naabu/` and `nmap/` build their tool from source pinned by hash (Go modules in `go.sum`, the nmap tarball by SHA-256), and `guard/`, `naabu/` and `nmap/` pin Alpine packages by version, which Alpine cannot serve by hash. How to raise the naabu and nmap pins is in [tools/scout.md](tools/scout.md#built-images-and-their-pins).
   - What is refused: a folder without a Dockerfile, a folder that is itself a symbolic link, a folder holding a symbolic link, and a folder holding `__pycache__` or `.dockerignore`, because Docker would read files the hash leaves out. Delete cached bytecode before a build.
   - Scrapling builds from [crawler/](../crawler/README.md): the base is `python:3.12-slim-trixie` by digest, `requirements.txt` pins `scrapling[fetchers]==0.4.15` and every dependency with hashes and is installed with `--require-hashes`, then pip (the command and the package) and every shell (`sh`, `bash`, `dash`, `rbash`) are removed, and the image runs as user 65534. `scrapling[fetchers]` brings the playwright and patchright Python packages and their Node.js drivers, but no browser binaries.
   - Upgrading a release: change the version in `requirements.in`. In `crawler/`, with the existing `requirements.txt` in place as the `-o` file, run the command that wrote it, `uv pip compile --universal --python-version 3.12 --generate-hashes requirements.in -o requirements.txt`, so uv keeps every pin it can. Never pass `--upgrade` and never compile from scratch: either one drops the existing pins, so packages the release does not touch can move too. Check every pin that changed against the 7<!--fact:dependabot_cooldown_days--> day cooldown: the Python Package Index must show it uploaded at least that long ago, unless the owner approved it early. Never pass a blanket `--exclude-newer`, which moves back every pin uploaded after its date, approved early pins included; when a cutoff is needed, pass `--exclude-newer-package <name>=<date>` only for a pin the owner approved early, dated after its upload. Check on the Python Package Index that every hash line the compile added belongs to the pinned version. Then, from the top of the repository, run `python scripts/facts.py --write`, update the `scrapling[fetchers]` version in the bullet above by hand, since facts.py checks that copy but does not rewrite it, and run `python scripts/check_repo.py`. Review the upstream changes, then run the crawler tests and the live lab test.

4. **Parser.** Add a function to `src/knight/parse.py`, register it in `PARSERS`, and say in `RECORD_FIELD` which run record field holds its records. A new field also needs its own branch in `src/knight/run.py` `_execute` and an entry in `run.ROUTED_FIELDS`, in the same commit. `scripts/check_repo.py` `check_parsers` fails a tool parser whose field is in neither `ROUTED_FIELDS` nor `REFUSED_FIELDS`, a field in both, and a table entry no tool parser uses; a field with no branch fails the call as `unrouted_field`. In the registry, `src/knight/parsers.py`, declare in `FIELDS` every field its records hold, with its kind and cap: a record with a field the declaration does not name, or a value that breaks it, fails the call as Knight's own fault. Give it an injection corpus family under `tests/injection/corpus/` and name it in `_FAMILIES`; `scripts/check_repo.py` fails a registered parser that names no family, or names one whose file under `tests/injection/corpus/` is not tracked, and it allows no exception. A profile naming a parser the registry does not hold fails at load, and so does one naming a parser of the other kind: a profile under `profiles/osint/` names an OSINT parser, and every other profile a tool parser. An OSINT parser is a function in `src/knight/osint_parse.py` that takes the reply, the subject and the redactor; it goes in the registry's `_OSINT` list, which gives it kind `osint`, with its fact kinds and keys declared in `OSINT_FACTS` and its counts in `OSINT_COUNTS`, which `check_facts` holds each result to, and with its family, and its source's `osint` map in the catalog names it under `parser`. The parser treats the whole output as hostile: it takes fields by name, types and caps each one, and refuses anything else. `scrapling_crawl_v1` reads JSON Lines, refuses a page path that is not an absolute printable path with one leading slash and no backslash, keeps a `location`, form action or script only when it stays on the origin (no scheme, no host), refuses a missing summary or one whose page count is not an integer or disagrees, and writes its records to `pages`, which `knight pages <engagement> <run_id>` shows from the records the audit chain vouches for. `zap_json_v1` reads ZAP's traditional JSON report, one record per alert instance, never reads ZAP's HTML fields, percent-encodes each path into printable ASCII, refuses a URL that is not plain HTTP or HTTPS, and writes its records to `alerts`, which `knight findings <engagement>` turns into candidate findings ([decision 0019](decisions/0019-finding-record.md)).

5. **Gate test.** Add tests to `policy/gate_test.rego` for the allowed call, a call with no profile, a profile the catalog does not list, and the tool in a lane it does not serve. Scrapling's four are `test_scrapling_fetch_is_recon_and_runs`, `test_scrapling_needs_a_profile`, `test_scrapling_has_no_stealth_profile_yet` and `test_scrapling_stays_in_the_web_lane`. Run `opa test policy catalog examples/scope`.

6. **Unit and live lab tests.** Unit tests cover the typed inputs, unsafe profiles, the image tag, the parser on a clean fixture and on hostile ones, and a call through the run loop with Docker faked. A live test runs the real tool against the lab with `KNIGHT_LAB_TESTS=1`. Scrapling's are in `tests/test_tools.py`; its live test crawls Juice Shop and must find the exposed `/ftp` folder.
   - **Add the test file to a CI lab job** (`lab`, or `lab-2` for an M5 live module) in `.github/workflows/ci.yml`, so the live test runs in CI. The repo checker fails while a module with a `KNIGHT_LAB_TESTS` marker is on no lab job's list, or on two.
   - A new live module still goes on one lab job's list, the `KNIGHT_LAB_TESTS` step, which runs between that job's capture witness start and stop steps, so the capture records it ([witness.md](witness.md)); nothing else in the workflow changes for it. The gVisor runtime tests (`tests/test_runsc.py`, under `KNIGHT_RUNSC_TESTS=1`) and the quickstart step, which runs the commands of [quickstart.md](quickstart.md), run after the stop step, so the capture records neither of them nor the quickstart's scan.
   - Record its minutes in [`scripts/lab-minutes.toml`](../scripts/lab-minutes.toml): add the module's row to the job's `[<job>.modules]` table, a projection at first; after the job's next lab run, read the per-module `knight-shard seconds` lines and the install (the top `--durations` setup line) from the CI log and replace the projection with the measured seconds in a fix commit. The file is a record for a person to read; the limit that binds a job's wall clock is its own `timeout-minutes` (45 minutes), which GitHub enforces by stopping the job. `scripts/check_repo.py` `check_lab_minutes` reads the record, never a clock, flagging `setup_seconds + install_seconds + sum(modules)` over the 40 minute line as an error and over 36 as a warning, advisory marks to rebalance before the real timeout bites.

7. **Build and check.** `knight tools build` builds the egress guard and every build folder of a current tool that holds no `tool.lock`, so the first call does not wait for a build. A third-party tool's folder, one that holds a `tool.lock`, is built only by `knight tools install`: it shows the consent screen, records the answer in the tools chain, fetches each artifact the lock names from the official source, verifies it against the trust root in `config/supply/trust.yaml`, builds the image and records the id the daemon gives it in the manifest under `$KNIGHT_HOME/tools/`; `knight tools build` prints each such folder as not built here. A call still builds or finds the guard's image and the image of a folder of Knight's own after the gate allows the call by name and before any claim or approval spend, so a refused call never builds anything. A third-party tool's call builds and pulls nothing: before any image is built it asks the daemon for the id under the tool's tag and runs only on the image the manifest holds, refusing as `tool_not_installed` (class `operator`) when there is no manifest, no row for the folder, or no image under the row's tag on the daemon (after a prune or a Docker reset), `tool_state_untrusted` (class `policy`, counted) when the manifest, the machine lock or an install record exists and Knight cannot trust it, and `image_id_moved` when an image is there with another id, an image with no Knight label planted under the tag included. `knight tools scan` scans Knight's own images and each third-party image under the tag the manifest recorded, and prints `<folder>: not scanned: <reason>` for a third-party folder that is not installed. Then `knight tools list` (or `--json`) shows each catalog tool with its status, origin, upstream, wrapper and the profiles the harness can load; Scrapling shows `runs as: web/scrapling/fetch`. Under it comes an `exec_sha256` line for each runnable profile of a tool off the grandfather list and outside the osint lane, the hash a standing approval names (`exec_sha256` key in `--json`); a profile that cannot hash without inputs prints the reason in place of a hash. A change to a profile file, a catalog key the hash holds, `guard/` or a build folder moves the `exec_sha256` values in `tests/fixtures/binding/exec_sha256.json`, which `tests/test_binding.py` `test_golden_hashes_for_every_profile` compares: when the change is meant, write the JSON the failing test prints to that file in the same commit, and name the keys that moved in the commit message. A new profile file needs a row there too (`test_every_profile_file_has_a_golden_row`).

8. **Document.** Describe the tool on its lane page in `docs/tools/`, then run `python scripts/check_repo.py`.

## The in-image wrapper's Go

The in-image wrapper ([wrapper/](../wrapper/README.md)) is Knight's only Go program, built into nmap's and naabu's images, and naabu is the only tool built from Go source here. [Decision 0041](decisions/0041-framed-output-sha256-inputs-and-bake.md), item 9, carves out that much Go and no more.

### Adding a Go module

`python scripts/check_repo.py` (`check_go_sources`) fails a tracked `.go` file outside the folders `GO_FOLDERS` names, `wrapper/` and `naabu/`, a `go.mod` anywhere but at the top of one of them, a `require` or `toolchain` line in `wrapper/go.mod`, and a wrapper source with `import "C"` in any form. So a new Go module, or a requirement in the wrapper's, widens decision 0041's carve out: ask the owner first, and record the change as a note on that decision before any code. Once approved, the same commit:

1. Adds the folder to `GO_FOLDERS` in `scripts/check_repo.py`, with a test in `tests/test_check_repo_go.py` beside the ones for the two folders it holds.
2. Adds a Dependabot `gomod` entry for the folder to `.github/dependabot.yml`, weekly and with the cooldown the other entries carry, so its requirements get raise proposals.
3. Adds its vet and test steps to `.github/workflows/ci.yml`, beside the wrapper's, under `GOTOOLCHAIN=local`.
4. Checks that `.github/CODEOWNERS` names an owner for the folder, as it does for `wrapper/`.

### Refreshing the builder digest

One `golang` builder image, pinned by digest, builds both naabu and the wrapper. It is named on four `FROM` lines: the first line of `naabu/Dockerfile`, which builds naabu, and the `wrapper` stage of `naabu/Dockerfile`, of `nmap/Dockerfile` and of `tests/live/images/wrapper-probe/Dockerfile`, the lab job's test image. Dependabot proposes the raise for the two tool folders and never for the probe.

1. Put the new digest, and the new tag beside it, on all four lines in one commit; `tests/test_images.py` fails while the probe's wrapper stage or base differs from nmap's and naabu's.
2. When the Go release changes, raise `go-version` of the `actions/setup-go` step in `.github/workflows/ci.yml` and the release check after it, and for a new minor release the `go` line of `wrapper/go.mod`.
3. The edit moves both folders' hashes, so their tags and the `exec_sha256` of every call built from them or resolved through nmap move with them: run `tests/test_binding.py`, record `tests/fixtures/binding/exec_sha256.json` again from what it prints, and name the moved keys in the commit.
4. On each machine, run `knight tools install` for nmap and naabu, which builds the new images once you consent, and then `knight tools scan`, so `knight doctor` stops warning about images with no scan record. The live lab tests (`KNIGHT_LAB_TESTS=1`) build the probe again and run the wrapper under Knight's real flags.

## Running the guard by hand

Knight starts every egress guard with `--rm` and `--log-driver none`, and learns it is ready only from the exit code of `guard.sh ready`. So when a guard exits before its firewall is ready, the call fails with "egress guard exited before its firewall was ready", and neither the container nor anything it printed is left to read. To see why, run the guard image yourself in the foreground, where its output goes to your terminal:

```sh
docker image ls knight-guard
docker run --rm --name knight-guard-by-hand --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \
  --security-opt no-new-privileges:true --read-only --tmpfs /run:rw,noexec,nosuid,size=1m \
  --network knight-egress knight-guard:<tag> 192.0.2.10
```

- Take the tag from the first command. `knight tools build` builds the guard image, tagged with the first 16 hexadecimal characters of a hash over `guard/`, so the tag changes with any change to that folder.
- Give the guard the arguments the failed call gave it: the approved address, then the port for a one-port profile or an osint source (`192.0.2.10 443`). A name lookup's guard takes `resolve 127.0.0.11` and runs on `--network knight-lab`.
- `guard.sh` writes a refusal to standard error and exits 2 before it sets any rule. Given an IPv6 address, such as `2001:db8::10`, it exits 3 when there is no usable IPv6 route to it: `ip -6 route get` finds no route, or the route names no source address or a link-local one in fe80::/10. It checks this after its drop policies and before any accept rule, so the guard never becomes ready, and `knight run` reports it as an egress guard that exited before its firewall was ready. Once every rule is in place it writes its ready file, prints `ready` and waits. From a second shell, `docker exec knight-guard-by-hand /bin/sh /usr/local/bin/guard.sh ready` exits 0 once the guard is ready and 1 before, the same probe Knight runs. Stop the guard from a second shell with `docker rm -f knight-guard-by-hand`. Ctrl-C does not stop it: the guard ends by running `sleep` as the container's first process, which ignores the interrupt, so the container keeps running and keeps its name, and the next run of the same command fails until it is removed.
- Run it on the daemon Knight uses for the lanes: the docker context that `[docker] context` names in `$KNIGHT_HOME/knight.toml`, or without that table your shell's current context. No guard runs on knight-re, so never run one there by hand.

## OPA is behind

OPA is the gate's judge and moves only with a Knight release, by hand: no Dependabot entry and no tool lock covers it. When the daily tool freshness check finds a newer stable OPA release than `VERSION` in `src/knight/opa.py`, the "Tool freshness" issue opens with the heading "OPA is behind: Knight pins OPA X and its latest release is Y". Open the bump pull request yourself: the new `VERSION` and its `SHA256` table from the release's `.sha256` files, and the setup-opa version in `.github/workflows/ci.yml`, which `scripts/check_repo.py` holds equal to `VERSION`. Run `opa test policy catalog examples/scope` with the new binary, and let the lab tests in CI and a human review pass before it merges ([tool-freshness.md](tool-freshness.md#opa-is-behind)).

## Versioning

- Knight follows semantic versioning. A change to the scope file format, the policy input, or the report schema is a major version. A scope format change updates [scope.md](scope.md), the schema, the example and the gate tests in one pull request.
- The catalog and the knowledge base sources are versioned with the code, so a given Knight release always means the same tools at the same versions.
- A plan records a policy hash (`gate_preflight.policy_sha256`, copied into the plan's decision record) over the gate's rule files, the catalog and every profile file under `profiles/`. A run records none yet: recording the Knight version, catalog hash, policy hash, tool versions and model ids for every run is designed, with no milestone set (see the threat model row on editing the local copy of the policy).
- Dates in prose are allowed only where a claim was checked against an outside source (a Status line or a "checked on" note). Design text carries no dates; the milestone table in [roadmap.md](roadmap.md) is the record of what runs.
