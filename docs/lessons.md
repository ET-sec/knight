# Build lessons

Status: living record, newest entries first within each section. Started 2026-10-14 and back-filled from the commits of 2026-10-13.

Acronyms: Open Policy Agent (OPA), American Standard Code for Information Interchange (ASCII), Domain Name System (DNS), Internationalized Domain Names in Applications (IDNA), Internet Protocol (IP), Internet Protocol version 4 and 6 (IPv4, IPv6), identifier (ID), pull request (PR), time of check to time of use (TOCTOU), JavaScript Object Notation (JSON), YAML Ain't Markup Language (YAML), architecture decision record (ADR), Request for Comments (RFC), Hypertext Transfer Protocol (HTTP).

This page explains why Knight looks the way it does. Each entry is a problem found while building it, what it could have caused, how it was fixed, and the principle it taught. The principles come first, because most of the odd-looking details in the code trace back to one of them.

## How problems are found

Build steps since the attack graph get this review before they merge (earlier steps had a five-reviewer pass):

1. A test fails, in the unit tests or against the practice lab. An attack is tried on purpose, such as a forged record or a look-alike name. A sentence on a page is held against the code. And in mutation testing a guard is broken on purpose, to see whether a test notices.
2. Every finding is fixed, then a second, smaller round (two reviewers) reviews the fixes. Fixes introduce their own bugs often enough that this round is not optional (see entry G4).
3. A security problem outside the step's scope gets a pull request of its own with its own tests, so a gate change is never buried inside a feature.

## Principles

| # | Principle | Why | Where it shows |
|---|-----------|-----|----------------|
| P1 | **Fail closed.** If something cannot be checked, nothing runs or nothing is built. | A safety tool that silently continues on bad input is worse than one that stops, because nobody notices. | The gate's default `allow := false`; `knight graph` raising instead of skipping a bad record |
| P2 | **Code decides; a model only advises.** | Model output is not reproducible, and planted text in a target can steer a model. A formula and a fixed tie-break give the same plan every time and can be recomputed by hand. | [ADR 0010](decisions/0010-deterministic-selector.md), [how-knight-decides.md](how-knight-decides.md) |
| P3 | **Trust only what the audit chain vouches for.** | Files on disk can be edited. A record counts only if the chain names it and its hash still matches. | `graph.py` reads and verifies the chain first, then reads only the records the chain names |
| P4 | **IDs are built from trusted inputs only.** | Anything a target writes (banners, product names) can carry instructions or collide with other names. IDs use the gate-approved target, a parsed IP address, a port number and a protocol from a fixed list. | `service:juice-shop.lab.test@172.18.0.2:3000/tcp` |
| P5 | **Canonicalize the way the gate does, in one place.** | If two parts of the system disagree on whether two spellings are the same host, one of them can be fooled. | `canonical_target` in `graph.py`, `canonical` in `gate.rego` |
| P6 | **Check what you use, from one read.** | Reading a file twice (once to check, once to use) leaves a gap where it can change in between, the TOCTOU pattern. | `audit.verified_entries` verifies the same text the graph builds from |
| P7 | **Allow and deny must agree.** | The gate computes `allow` as a list of required conditions and `deny` as a separate list of reasons. If one condition is in `deny` but not in `allow`, a call can be allowed while a refusal reason is still printed. | `scope_targets_ascii` sits in both |
| P8 | **Every guard has a test that fails without it.** | A guard nobody tests can be deleted in a refactor and nothing turns red. Mutation testing finds these. | `tests/test_graph.py`, the gate's 100% coverage floor |
| P9 | **Docs claim only what is built and tested.** | An overclaim in a security document is a false statement to whoever reads it. | "Built and tested" stands only beside a named test |
| P10 | **Authority is short-lived.** | A stolen approval or credential should expire before it is useful. | Approvals live 10 minutes (30 at most); run credentials 15 minutes, renewed every 10 after checks |

## Issue log

### Gate

**G4. A fix that failed open (2026-10-13, caught before merge).** The first version of the ASCII fix (G3) made scope entries match only when they were ASCII. That was right for targets, but an `excluded` or `flagged_decoys` entry written with a non-ASCII letter then matched nothing, so the exclusion silently stopped working and the call was allowed. The fix: a non-ASCII entry in any of those lists fails `valid_entry`, which refuses the whole scope. Principle P1. Lesson: when a fix makes a match stricter, check every list that uses the match. Stricter matching on an allow list is safe, and on a deny list it is fail-open. Tests: `test_non_ascii_exclusion_refuses_the_scope`, `test_non_ascii_decoy_refuses_the_scope`.

**G3. A look-alike name passed the gate (2026-10-13).** The gate lower-cases targets with OPA's `lower()`. Some non-ASCII letters lower-case to plain ASCII: the Turkish dotted capital I (U+0130) becomes `i`, and the Kelvin sign (U+212A) becomes `k`. So a call to `juİce-shop` matched the in-scope name `juice-shop`, while DNS would look up the name's internationalized (IDNA) form, a different host. The fix: targets in calls, scopes and signed approvals must be ASCII; an internationalized name is written in its `xn--` form. Principle P5. Tests: `test_look_alike_non_ascii_target_denied`, `test_signoff_for_non_ascii_look_alike_rejected`.

**G2. Allowed with a refusal reason (2026-10-13).** With `targets: ["juice-shop", "juİce-shop"]`, the ASCII entry matched, so `allow` was true, while `deny` still listed the non-ASCII entry. The fix: `scope_targets_ascii` is now a condition of `allow` as well as a reason in `deny`. Principle P7. Test: `test_mixed_scope_with_a_non_ascii_target_denied`.

**G1. An out-of-scope call refused by DNS, not by the gate (2026-10-13).** Found while testing for real in M1: an out-of-scope name failed DNS resolution before the gate saw it, so the refusal did not say it was out of scope. A refusal with the wrong reason misleads the operator and hides which control worked. The run loop now asks the gate by name before any lookup, and the M1 exit test checks that the reason "is not in scope" lands in the audit chain (`tests/test_m1_exit.py`).

### Selector

**S17. The claim did not bind the profile (2026-10-14, batch approval and autonomy).** A planned call could name a profile its plan never chose, and the claim still accepted it, because it compared only lane, tool, target and inputs. The profile decides the gate's risk class and never-auto effects, so once a multi-profile tool is plannable, a planned harmless profile could be swapped for an exploit one and run unsigned at the autonomous level. The claim now compares the profile too, and the attempt log records it. The plan preflight also asked the gate about candidates as unplanned, which would refuse every exploit candidate under standing or autonomous and push operators to allow `off_plan` everywhere. Lesson: when a new rule reads a field, every check upstream that vouches for the call must bind that field. Tests: `test_a_planned_call_may_not_swap_its_profile`, `test_preflight_asks_the_gate_about_candidates_as_planned`.

**S16. A flag only the harness may set (2026-10-14, batch approval and autonomy).** Standing approvals and the autonomous level must not cover exploit work no plan chose, so the gate needs to know whether a call is planned. The plan reference itself stays out of the gate. The harness sets `planned: true` only for a call that names a plan, discards any value a caller wrote, and the claim before the tool starts refuses a call that differs from its plan. Same pattern as `signature_verified` (G1): the gate trusts a fact only the harness writes, and the harness strips it from input first. Test: `test_only_the_harness_marks_a_call_planned`.

**S15. A run id proves nothing (2026-10-14, decision records).** The first claim design let work from "this same run" pass without making a plan stale, and recognized that work by its run id. The operator picks run ids freely, so reusing one run id kept an old plan fresh after the facts had changed, and a job could run twice from two plans. Planning again on unchanged facts also gives the same plan hash, so the first design checked claims against the old record and refused them forever. Claims now bind to the newest plan record. What is exempt from staleness is that record's own claims, calls and approval spends, refused calls that name the plan, and credential issues and renewals, none of which change a fact. The fix had opened its own gap (entry G4's pattern again): a plan made while a claimed job was still running proposed that job again under a new record. `knight plan` now waits until every claim is finished or a halt closes it. Lesson, as in P4: an identifier someone else chooses is data. Tests: `test_a_reused_run_id_does_not_keep_an_old_plan_fresh`, `test_planning_again_after_a_halt_records_the_plan_anew_and_it_runs`, `test_planning_while_a_claimed_job_runs_is_refused_until_it_finishes_or_a_halt`.

**S14. A local name hid a module (2026-10-14, decision records).** The run loop kept the gate's answer in a variable named `decision`, and importing the new `decision` module made every call fail with an unbound name before the gate was asked. Tests caught it at once, because every run path is tested. The gate's answer is now `verdict`. Lesson: a failure that stops everything is the kind of bug to prefer, and P8 is why it surfaced in seconds.

**S13. A plan file was the only record of a decision (2026-10-14, decision records).** A plan lived only as a file under `$KNIGHT_HOME/plans`, so deleting it left no trace of why a job ran, and nothing tied a call to the plan it came from. Plans are now recorded in the audit chain, and a planned call runs only after a claim the chain accepts. Two design choices matter here. First, the claim and its checks happen inside one write lock, because a check made before taking the lock lets two runs both pass it and both run the job, the TOCTOU pattern from P6. Second, recording a plan does not make older plans stale, because it changes no fact; without that rule, every plan would be stale the moment it was recorded. Principles P3 and P6. Tests: `test_two_runs_racing_for_one_planned_job_claim_it_once`, `test_planning_twice_is_fine_because_a_plan_record_changes_nothing`.

**S11. One copy of the rules is the authority (2026-10-14).** After S8 the planner still kept its own copy of the gate's rules. A test tied the copies together, but only on the cases someone thought to write. `knight plan` now asks the real gate about every candidate before it writes a plan, and stops with the gate's reasons on any refusal. The copy stays, because the ranking must be reproducible with no gate and no clock. Principle P5. Tests: `test_a_gate_that_refuses_a_candidate_stops_planning`, `test_the_preflight_asks_with_the_candidate_exactly`.

**S10. A stale plan now fails the check (2026-10-14, owner).** The first stale check printed a note and returned success. The owner's rule: something flagged gets evaluated, never caught and continued, because a stale plan can re-run work that already failed or was refused. `--check` now exits 3 on a stale plan and lists every audit chain entry written since, so the reason is on screen. Test: `test_a_stale_plan_reproduces_and_says_it_is_stale`.

**S12. A stop signal read from text a target could write (2026-10-14).** The first lane stop matched the gate's reason text, "is flagged as a decoy, lane stops". Gate reasons quote the target, so a target named with those words stopped a lane that met no decoy, and wrote a false `lane_stopped` entry. The gate now returns a separate `stop_lane` value and the runner reads only that. Calls already waiting when a lane stopped could still start, too; each call now checks its lane after it gets its target's slot and again right before its tool starts. Lesson, as in P4: anything a target can write is data, never a control signal. Tests: `test_a_target_named_like_the_reason_does_not_stop_the_lane`, `test_a_reason_that_only_reads_like_a_decoy_does_not_stop_the_lane`, `test_a_call_waiting_for_its_target_slot_does_not_start_after_its_lane_stops`.

**S9. First in, first out ignored urgency (2026-10-14, owner).** The selector ranked jobs, but `knight run --calls` started them in file order. Calls now carry their rank and start highest priority first. A honeynet or decoy interrupts the queue: the lane stops, its containers die and its waiting calls are refused, because even the front of a queue waits behind running work. A worker that cannot write the audit chain stops every worker, and each unanswered call is refused with the reason, never dropped. Tests: `test_calls_start_in_rank_order_and_unranked_calls_last`, `test_a_decoy_stops_its_lane_and_only_its_lane`, `test_a_worker_that_dies_leaves_no_call_unanswered`.

**S8. Two rule sets that had to agree (2026-10-14, second round).** The planner and the gate each decide what is in scope, and they disagreed in five places: a `resolved` key written as a range, a `resolved` key spelled differently from its exclusion, an exclusion entry the gate cannot read (which makes the gate refuse the whole scope), and targets such as `a_b.example` the gate never accepts as one host. Each failed safe, because the gate refuses at run time, but a plan that cannot run is a plan nobody can trust. The planner now copies the gate's patterns, and one test runs the real gate beside the planner on every tricky case. Lesson: when two components enforce the same rule, test them against each other, not each against your idea of the rule. Test: `test_the_planner_proposes_a_target_exactly_when_the_gate_allows_it`.

**S7. A true answer that read as current (2026-10-14, second round).** An old plan still reproduces from its own inputs, so `--check` said it matched the chain while the jobs it proposed had already run. The check now counts the chain entries newer than the plan's head and prints `stale`. A plan made before any call now reads the chain too, so a broken chain fails it. Tests: `test_a_stale_plan_reproduces_and_says_it_is_stale`, `test_a_plan_made_before_any_call_still_reads_the_chain`.

**S6. A plan that agreed with itself but not with the facts (2026-10-14).** The first `knight plan --check` re-hashed the plan's recorded inputs and recomputed the ranking. With two forged "jobs done" entries for one target and the plan recomputed, the check passed: the target had silently dropped out. The plan now records the audit chain entry it was built up to, and `--check` rebuilds the graph and the jobs done from the chain at that entry. Lesson: a hash only proves that something matches itself; something outside the plan has to vouch for the inputs. Principle P3. Tests: `test_forged_done_jobs_that_reproduce_on_their_own_are_caught_by_the_chain`, `test_cli_check_fails_on_a_forged_done_list`.

**S5. The planner proposed a host the gate would refuse (2026-10-14).** The gate refuses the addresses recorded under `resolved` for an excluded name, and reads an IPv4-mapped IPv6 range as holding IPv4 addresses. The planner did neither, so its top job could be one the gate always refuses, and a loop that runs only the top job would stall. The planner now matches exclusions exactly as the gate does. Principle P5. Tests: `test_an_address_recorded_for_an_excluded_name_is_not_proposed`, `test_an_ipv4_mapped_range_holds_ipv4_targets_as_the_gate_reads_it`.

**S4. Determinism that a timestamp would have broken (2026-10-14).** The first fix for S6 put the chain head and the scope signature into the plan hash. The chain head's hash covers a timestamp and the signature changes with every key, so the same decision got a different hash on every machine. Both now sit beside the plan, outside its hash, and the file name carries a hash of the recorded inputs so a second plan with the same decision but different recorded inputs is stored beside the first instead of being refused. Lesson, as in A9: decide what a hash is meant to prove before choosing what goes in it.

**S3. Weights that quietly became zero or crashed (2026-10-14).** An exploration weight of 0.0000001 passed validation and rounded to zero in every score; a tier of 1e22 overflowed the decimal precision and crashed. Weights now have at most six decimal places, tiers are capped at 1000, and scores use one fixed decimal context so no caller's settings can change them.

**S2. Exact decimals for every score (2026-10-14, by design).** Binary floating point can round differently between platforms and libraries, so the same formula could reorder two jobs on another machine. Weights are read as decimal text, each factor is rounded to six places before multiplying, and the product is rounded half to even. Anyone can recompute a priority by hand from the printed factors. Test: `test_every_factor_is_printed_and_recomputes_by_hand`.

**S1. Guards nobody tested, again (2026-10-14).** Mutation testing made 89 changes to the selector and the graph's jobs-done list; 21 survived, 18 of them real gaps: tier order, weight bounds, cost as a tie-break, a cost key with an extra part, range host bits, an asset with no target, a missing recorded input. Each now has a test. The three equivalent mutations sit on the origin tie-break, which only matters once the advisor exists. Principle P8.

### Attack graph

**A9. A hash that changed with the clock (2026-10-13).** The graph's hash covered evidence hashes, and nmap writes a timestamp into its output. Two scans with identical findings therefore gave different hashes. Both behaviours are useful, so the graph has two: `sha256` (facts plus evidence, what the selector records) and `facts_sha256` (facts only, the same across scan times). The lab fixture's `facts_sha256` is pinned in a test, so any change to the graph's shape is deliberate.

**A8. Guards nobody tested (2026-10-13).** Mutation testing broke 30 guards in the first round and 21 of those changes went unnoticed by the tests; a second round broke 49 guards in the hardened code and 9 went unnoticed. Examples: removing the check that an asset's target matches the call, removing the run ID cross-check, keeping evidence in arrival order instead of sorted. Each now has a test. Principle P8.

**A7. Malformed records crashed (2026-10-13).** A record whose body was a list, an asset without an address, or deeply nested JSON raised a Python traceback with exit code 1, the same code as "no facts". A script could not tell broken from empty. Every bad shape now raises a clear refusal with exit code 2. Principle P1.

**A6. A path out of the runs folder (2026-10-13).** The run ID from a chain entry was cleaned with a character substitution that kept `.` and `..`, so a forged entry with run ID `..` read a file outside `runs/`. The graph now applies the same rule as `knight run`: letters, digits, dot, dash and underscore, and never `.` or `..`.

**A5. The chain was read twice (2026-10-13).** The graph verified the chain, then read it again to build. Anything appended between the two reads was used unchecked. `audit.verified_entries` now checks and returns one read. Principle P6.

**A4. Evidence was cited but not checked (2026-10-13).** The graph checked that an evidence hash looked like a hash, not that the file existed or still matched. It now re-hashes every evidence file it cites, and checks that each chain entry's target and evidence hash agree with its record.

**A3. One address could hide another (2026-10-13).** Services were keyed by name and port. If `api.lab.test` resolved to one address with port 443 open and later to another with 443 closed, the graph kept one service, closed, and the open port disappeared. The address is now part of the service ID, which is why IDs look like `service:<target>@<address>:<port>/<protocol>`.

**A2. One machine, two nodes (2026-10-13, two rounds).** The gate treats `juice-shop.lab.test` and `JUICE-SHOP.lab.test.` as the same target, but the graph did not, so one machine became two nodes and the hash changed. More spellings turned up later: `::ffff:127.0.0.1` (an IPv4 address written as IPv6) and IPv6 zone suffixes such as `fe80::1%eth0`, which also let free text into an ID. The graph now uses the gate's canonical form, unmaps IPv4-mapped addresses, refuses zones, and refuses non-ASCII names. Principles P4 and P5.

**A1. A claim stronger than the code (2026-10-13).** The first draft said editing any file under `$KNIGHT_HOME` could not change the graph. The audit chain lives in that same folder and is not signed, so someone who can write there can append a matching entry. The docs now say that editing or planting a run record alone cannot change a fact, and name the open gap: anchoring the chain head outside the machine. Principle P9.

### Run loop, approvals and state (M1)

**R5. Approvals lived too long (2026-10-13).** Approvals defaulted to 15 minutes with a 24 hour cap, far longer than the gap between signing and the job claim. They now default to 10 minutes, 30 at most; signing refuses a longer lifetime and verify refuses a longer expiry even with a valid signature. Test: `test_expiry_past_the_cap_is_refused_even_when_signed`. Principle P10.

**R4. Two runs could spend one approval (2026-10-13).** Two runs starting at once could both use the same one-time approval. Now exactly one runs and the other is refused and recorded. Test: `test_two_runs_racing_on_one_approval_run_once`.

**R3. Concurrent writers lost audit entries (2026-10-13).** Two writers creating the same state folder at once could fail, and an entry was lost. Folder creation now tolerates another writer, and the chain is appended under an exclusive lock. Test: `test_concurrent_writers_never_fork_the_chain`.

**R2. State readable by other users (2026-10-13).** The runs folder was created readable by other local users. Every state folder is now created owner-only, the approval ledger file is created owner-only, and `knight doctor` checks the state folder and the ledger.

**R1. An unquoted date crashed signing (2026-10-13).** YAML reads an unquoted timestamp as a date object, which canonical JSON cannot encode, so signing crashed. Signing now refuses it and says to quote the value. Lesson: hand-written YAML can change a value's type without warning, so check types before signing or hashing. Test: `test_an_unquoted_window_time_is_refused`.

### Tools

**T3. Every refusal treated as a block (2026-10-14, Scrapling fetch, live lab test).** The first crawler counted a 403 as the site blocking it, so Scrapling's backoff waited about a minute before each retry. In the lab, every file that answered 403 cost about a minute, so the crawl spent most of its time waiting on pages that had already answered. A 401, 403 or 404 is an answer about the page, and recording it is the point of the crawl. Now only 429 and 503 count as the site pushing back; the crawler retries that page once, with the delay capped at 5 seconds, or two request intervals when the scope's rate is slower, and moves on. Lesson: decide which answers mean "slow down" from what the site says, and treat every other status as a finding. The crawler script has no unit test of its own; the live lab test (`test_real_crawl_of_the_lab_finds_the_exposed_ftp_folder`) is the check.

**T2. A disguise that broke the fetch (2026-10-14, Scrapling fetch, live lab test).** Scrapling's fetcher copies a Chrome browser's network fingerprint by default. Against the lab over plain HTTP that got empty replies, so the first crawl recorded nothing. Disguise was also the wrong default for this profile: traffic that looks like a browser is harder for the client to match to their own logs, which the Joust needs. Disguise belongs to the planned `stealth` profile, at exploit class. The `fetch` profile now turns impersonation and disguised headers off and sends the User-Agent `knight-crawler (authorized security test)`. Lesson: a library's defaults are the author's use case; for each one, ask whether it fits an authorized test, and put anything that hides Knight behind its own profile and class.

**T1. A profile format shaped like its first tool (2026-10-14, before Scrapling).** The profile format had grown around nmap: the mode input was always `port_profile`, every profile had to carry an nmap style `resolve_argv`, the only image source was a digest, and the harness loaded one file per lane and tool, so a tool with several catalog profiles could not keep a file for each. Adding a second tool on top of that would have meant bending it to look like nmap. The format was generalized first: typed inputs (`enum`, `port`, `int` with bounds), `{inputs.<name>}` slots, `mode_input`, an optional resolve step that falls back to the scout lane's nmap list scan, `build` folders tagged by a hash of their files, and one file per catalog profile whose `catalog_profile` the harness checks against the call. nmap's profile still loads unchanged. Lesson: when the second tool arrives, generalize the format before writing that tool, so the second tool tests the new format. Tests: `test_the_scrapling_profile_fills_typed_inputs`, `test_inputs_are_checked_against_their_types`, `test_a_profile_file_must_be_for_the_catalog_profile_asked_for`, `test_unsafe_generic_profiles_are_refused`.

### Repository

**S1. A public IP address in a test (2026-10-13, M1, caught before commit).** The pre-commit secret scan flagged a public IP address in a test. Tests now use private and documentation ranges (RFC 1918, RFC 5737) and lab names only, and the `public-ipv4` rule in `.gitleaks.toml` enforces it.

## Why things look the way they do

- **Why do service IDs carry an `@address`?** Entry A3. Without it, one address could hide another.
- **Why are there two graph hashes?** Entry A9. One proves the exact inputs, the other compares facts across scans.
- **Why must targets be ASCII?** Entries G3 and A2. Lower-casing turns some non-ASCII letters into ASCII ones, which lets a look-alike match an in-scope name.
- **Why does the gate have both `allow` and `deny`?** `allow` is a short list of conditions that must all hold, which is easy to audit. `deny` lists every reason a call failed, for the operator. Entry G2 is why they must agree.
- **Why is the model only an advisor?** Principle P2 and ADR 0010.
- **Why will the advisor see `asset#N` and not the IDs?** In the design (ADR 0010), the harness maps references to IDs, so the model never receives a hostname a target supplied. The advisor is not built yet.
- **Why do priorities print as text like `0.333334`?** Entry S2. Exact decimals at six places, so a ranking is the same on every machine and recomputes by hand.
- **Why does a plan file name carry two hashes?** Entry S4. The first is the decision, the second the recorded inputs behind it.
- **Why does `knight plan --check` look at the audit chain?** Entry S6. A plan can agree with itself and still rest on forged facts. Entry S7 is why it also says when a plan is stale.
- **Why does a planned call write a `plan_claim` entry before it runs?** Entry S13. The claim is the one atomic step that says this job, from this plan, runs once, in this run.
- **Why does `plan.py` copy regular expressions from `gate.rego`?** Entry S8. The planner must propose exactly what the gate allows, and a test runs both on the same cases.
- **Why does the crawler say who it is in its User-Agent?** Entry T2. The client must be able to match Knight's traffic to their own logs; disguise is a separate, approved profile.
- **Why does the graph refuse instead of skipping a bad record?** Principle P1 and entry A7. A skipped record silently changes the plan.

## Open items

- The audit chain is not signed or anchored outside the machine, so someone who can rewrite it can still plant facts (threat model 4.7, Gap).
- Diagrams are re-rendered at release, not per change.
- Planner weights are not signed, so a plan proves which weights it used; nothing shows they were the defaults.
- `knight plan` asks the gate about each candidate before recording it, and the gate refuses exploit and capture work that has no approval yet. A plan can therefore never hold exploit work at level `ask` or `standing`, so a batch cannot cover it until the preflight learns to accept a candidate that only lacks an approval. This must land with the first rule that plans exploit work.
- Calls a batch never started (their lane stopped first) are reported by `knight run` and are not chain entries.
