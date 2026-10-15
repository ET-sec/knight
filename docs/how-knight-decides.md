# How Knight decides

Status: partly built. The policy gate, signed scopes and approvals, `knight run`, the parsers, the audit chain, the attack graph, the selector (`knight plan`, with the formula for recon jobs and the first candidate rules) and decision records for plans run today; see [Built today](#built-today). The Skeptic and Defender notes are built as fixed checks for exploit and capture steps. Finding scores from vulnerability data, the advisor, the verifier and the reporter arrive in milestones M2 and M3 ([roadmap.md](roadmap.md)). The selector is deterministic by owner decision ([decision 0010](decisions/0010-deterministic-selector.md)).

Acronyms: Common Vulnerabilities and Exposures (CVE), Common Vulnerability Scoring System (CVSS), Exploit Prediction Scoring System (EPSS), Known Exploited Vulnerabilities (KEV), Cybersecurity and Infrastructure Security Agency (CISA), Common Weakness Enumeration (CWE), Secure Shell (SSH), Open Policy Agent (OPA), YAML Ain't Markup Language (YAML), uniform resource locator (URL), Internet Protocol (IP), Hypertext Transfer Protocol (HTTP), Secure Hash Algorithm 256 (SHA-256).

Every choice Knight makes falls into one of three kinds: rules in code, scores from a formula, and judgment from a person. A model can suggest and summarize, and it never chooses. This page lists which is which, so a reviewer can tell exactly where a model has influence and where it has none.

## The short version

- **Code decides what is allowed.** The policy gate, the harness and the stop conditions are deterministic by design. The same input always gives the same answer, and no model can change it.
- **A formula decides priority, and the top of the ranking runs next.** Jobs are ranked by a published scoring formula whose weights live in config and are printed in every decision record. The selector takes the top-ranked job, and ties break in a fixed order. The same inputs always give the same plan.
- **A model only advises.** The advisor can propose extra candidate jobs, the quarantined reader turns prose into typed fields, and the Skeptic and Defender roles write notes. A proposed job goes through the same formula and the same gate as every other job, and runs only if it ranks first. Every model call is recorded with its inputs and output.
- **A person decides anything with real consequence:** exploit steps, scope, which findings are valid, and the final report.

## Who decides what

| Decision | Decided by | Deterministic | Where to check it |
|----------|-----------|---------------|-------------------|
| Is this call allowed? | Policy gate | Yes | `policy/gate.rego`, the reason in the audit log |
| Which tools a lane may use | The catalog, read by the gate | Yes | `lanes` in `catalog/tools.yaml` |
| How risky a call is | The catalog, by tool or by tool profile, never by the caller | Yes | `class` or `profiles` in `catalog/tools.yaml`, exposed as `call_class` in the gate |
| The exact command line | Tool profile template filled from typed references | Yes | The profile YAML and the argument hash |
| Priority of each finding | Scoring formula | Yes | The score breakdown in the decision record |
| Which jobs are candidates | Candidate rules in code, from the attack graph, plus at most a few typed proposals from the advisor | Rules yes; advisor proposals are recorded | The decision record lists every candidate and where it came from |
| Which job runs next | The selector: the top-ranked candidate, ties broken in a fixed order | Yes | The decision record: every candidate, its score and its rank (the tie-break order is fixed and published here) |
| Skeptic and Defender notes | Fixed checks in code ([decision 0017](decisions/0017-model-providers-and-advisor.md) point 8) | No, advisory only | The decision record |
| Whether an exploit or capture step runs | The operator: a signature over the exact call or over a plan batch, or the autonomy level and standing approvals signed into the scope; never-auto effects need a signature unless the scope allows them by name | Human | The signed approval and its nonce, or the scope's `autonomy` and `standing_approvals`; each call records its `approval_basis` |
| Whether a finding is reproduced | Verifier with a second tool against fixed criteria per finding type | Yes | The verifier's evidence record |
| Whether a finding goes in the report | A human reviewer | Human | `human_validated` with reviewer identity |
| When a job or run stops | Harness limits and stop conditions | Yes | `limits:` in the scope, the stop reason in the audit log |
| Joust verdict per step | Matching alerts to step markers | Yes | `joust.json` |

## The priority formula

```
priority = reach x impact x likelihood x confidence
```

| Factor | Source | Range |
|--------|--------|-------|
| reach | Asset value tier from the scope (`crown_jewel` 3, `standard` 2, `low` 1), divided by one plus the number of graph hops to the nearest crown jewel | 0 to 3 |
| impact | CVSS base score divided by 10; for findings without a CVE, the CVSS 4.0 base score Knight computes from the observed vector, divided by 10 | 0 to 1 |
| likelihood | 1.0 if confirmed exploitable in this engagement or listed as exploited (CISA KEV or VulnCheck KEV); 0.7 if a public exploit, a reviewed Metasploit module or a nuclei template exists; otherwise the larger of the EPSS probability and 0.1. Findings with no CVE use a default for their CWE class (0.6 for high-severity classes), printed in the decision record | 0.1 to 1 |
| confidence | observed 1.0, derived 0.8, inferred 0.5 (for example a version read from a banner), unknown 0.3 | 0.3 to 1 |

A job takes the priority of the finding it works on. A job on an asset with no finding yet (recon and enumeration) takes the asset's reach times the exploration weight from `knight.toml`, with likelihood and confidence at their defaults. The tier values, the exploration weight and the recon likelihood and confidence are in `knight.toml` today. The finding values above (the confidence per basis, the 0.7 likelihood, the 0.1 floor and the CWE defaults) are design values: no code holds them yet, and they arrive with finding scores. The decision record prints every factor, so anyone can recompute a ranking by hand.

EPSS estimates whether exploitation of a CVE is observed anywhere on the internet in the next 30 days. It says nothing about whether this instance, in this engagement, can be exploited, and new CVEs start low, which is why the floor is 0.1 and a known public exploit lifts likelihood to 0.7. A version read only from a banner is not ranked against CVEs at all until a check confirms it, because Debian, Ubuntu and Red Hat backport fixes without changing the version string.

A worked example: a chat endpoint that can reach client documents (crown jewel, one hop: reach 1.5), a prompt injection weakness rated high (impact 0.8), no CVE so likelihood uses the CWE default (0.6), observed directly (confidence 1.0). Priority = 1.5 x 0.8 x 0.6 x 1.0 = 0.72. An SSH server on a standard asset two hops from the nearest crown jewel (reach 2 / 3 = 0.67), CVSS 9.8 (0.98), EPSS 0.1% so the floor applies (0.1), confirmed by a version check (confidence 0.8). Priority = 0.67 x 0.98 x 0.1 x 0.8 = 0.053. The chat endpoint goes first, and the record shows why.

## The selector

The selector is plain code. Given the same inputs it returns the same ranked plan on every machine.

**Candidates.** Candidate rules in code turn facts in the attack graph into jobs. Each job is typed: lane, tool, profile and one target reference. For example, an open HTTP service on an in-scope asset yields a web lane baseline job, and a confirmed product version with a known CVE yields a verifier check job. The rules are versioned with Knight, so a reviewer can read why each candidate exists.

**Ranking.** Every candidate is scored by the priority formula. Scores are computed at fixed precision (six decimal places), so floating point differences between machines cannot reorder the list. The selector sorts by:

1. Priority, highest first
2. Estimated cost, lowest first
3. Origin: candidates from rules before candidates from the advisor
4. The job key (lane, tool, profile, target reference) in plain text order

The fourth key is unique, so the order is total and no two runs can break a tie differently.

**Selection.** The top job goes to the gate. If the gate refuses it, the refusal is recorded and the next job is tried. A refusal never feeds back into the score.

**What counts as the same inputs.** The plan record stores each input or its hash: the signed scope, the attack graph (built only from parsed tool output, each fact tied to an evidence hash), the knowledge base snapshot (CVE, CVSS, EPSS and KEV data as of a recorded date; no rule in `scout-1` reads it yet, so the plan records none), the weights in `knight.toml` and the advisor's recorded proposals. The candidate rule version is a field of the hashed plan. `knight plan --check` recomputes the plan from those inputs and fails if a single rank differs. Knowledge base data changes daily, so a plan is reproduced against its recorded snapshot, not today's feed.

**The advisor's limits.** Each round the advisor may propose at most a few jobs (a design value of 5; the advisor is not built, so no code holds the cap yet). A proposal must name a lane, tool and profile from the catalog and a target reference that already exists in the graph, or it is dropped. The advisor cannot set any factor of the formula: a proposed job is scored from the same graph facts as every other job. It runs only if it ranks first, and a tie with a rule candidate goes to the rule candidate.

**No model required.** With `advisor = "off"` Knight plans with rules and the formula alone, and every plan is reproducible from its inputs with no recordings. With the advisor on, its proposals are recorded, so replaying a run with the recorded proposals gives the same plan.

**What this gives up.** A formula only finds paths its rules describe. An advisor that could choose might spot a creative chain the rules rank low. The advisor can still propose that chain, and it runs if the facts score it highest. If it does not, the operator sees it in the decision record and can add a rule or run it by hand with a signed approval.

**Why not set the model's temperature to 0.** Temperature 0 makes a model more repeatable, not deterministic: the same prompt can still give different output across runs, hardware and model versions. Determinism comes from taking the model out of the choice.

## Built today

`knight plan <engagement> --scope <file> --pub <key>` runs the selector ([src/knight/plan.py](../src/knight/plan.py)). It verifies the scope's signature, builds the attack graph from chain-verified records, applies the candidate rules, scores every candidate, sorts them and stores the plan under its SHA-256 in `$KNIGHT_HOME/plans/<engagement>/`. It runs nothing: the top job still goes through `knight run` and the gate.

- **Rules `scout-2`.** naabu sweeps for open ports and nmap identifies the services on the ports a sweep found, and on nothing else. `scout.first-look` proposes a top 100 port naabu sweep for every single in-scope target that no sweep by either tool has reached yet. `scout.wider-ports` proposes a top 1000 port sweep once only the top 100 has run. `scout.identify-services` proposes an nmap service scan of exactly the open TCP ports that no nmap scan has reported on and no finished service scan named, at most 1000 per scan; the rest wait for the next plan. A port counts as reported on once nmap gave it a basis for its service, and the graph keeps that basis when a later sweep finds the port open again. A finished sweep by naabu or nmap counts even when it found nothing, so it is not proposed again; refused and failed calls do not count. Ranges are skipped until a host discovery rule exists, and targets the scope excludes or flags as decoys are skipped with the reason. A scope the gate would refuse whole, such as an exclusion entry the gate cannot read, is refused here too, and a target the gate never accepts as one host (`a_b.example`, a name with two trailing dots) is skipped. Exclusions match the way the gate reads them: by spelling, by a range holding the target's address (an IPv4-mapped IPv6 range holds IPv4 addresses), and by the addresses recorded under `resolved` for an excluded or decoy name. The gate stays the authority: a hostname whose address falls in an excluded range is refused when it runs, because only the run resolves it.
- **Scores.** These are recon jobs, so priority = reach x exploration weight x recon likelihood x recon confidence. Reach is the tier from the scope's `assets` list (`standard` when a target is not listed, the highest tier when two entries match) divided by one plus the hops to a crown jewel: 0 for a crown jewel itself, otherwise `unreached_hops` from the weights, because the graph has no host to host edges yet. Finding scores from CVSS, EPSS and KEV need the knowledge base, so the plan records `knowledge_base: null` until then.
- **Precision.** The weights in [config/knight.toml](../config/knight.toml) are read as exact decimals with at most six decimal places; binary floating point is refused, and tiers are capped at 1000<!--fact:tier_max-->. Scores use one fixed decimal context, so no caller's settings can change them. Each factor is rounded to six places before it is multiplied and the product is rounded again, half to even, so a priority recomputes by hand from the printed factors. A job with no cost in the weights is refused rather than given a guessed cost.
- **Inputs.** The plan records the SHA-256 of the signed scope bytes, the graph, the list of jobs already done, the weights and the advisor's proposals (an empty list while the advisor is off), and stores the inputs themselves beside the hashes. It also records the scope signature and the audit chain entry the graph was built up to (`chain_head`). Those two are left out of the plan hash because they differ between keys and machines while the decision does not; the file name carries a hash of the recorded inputs, the plan is written through open folder handles that never follow a symbolic link, and an existing file is read only if it is a regular file, so a second plan with the same decision but different recorded inputs is stored beside the first instead of being refused.
- **The gate is asked first.** Before a plan is written, `knight plan` asks the real gate about every candidate. The ranking uses the planner's copy of the gate's rules, which keeps it reproducible with no gate and no clock; asking the gate itself catches any drift between the two copies. One refusal stops planning with the gate's reasons, with one exception: when the gate reports `needs_signature`, every check it makes before the address is resolved passed except the approval, so the candidate is planned and its rank listed under `needs_signature` in `gate_preflight` and in the decision record, since nobody signs before a plan exists (`knight approve --plan` signs them in one batch). The plan records the hash of the policy and catalog that approved it (`gate_preflight`, outside the plan hash).
- **Running a plan.** `knight plan --calls-out <file> --run-id <id>` also writes the candidates as calls carrying their rank and their plan hash, and `knight run --calls <file>` starts them in that order and claims each one against its recorded plan (below).
- **`knight plan --check <plan> --pub <key>`** works in two steps.
  - It re-verifies the scope signature and the scope schema, re-hashes the recorded inputs and recomputes the plan from them, with no network. Any difference fails it: a hash, the selected job, the skipped list, or a single rank, and the message names the fields that differ. The same inputs give the same plan hash on any machine; a test pins the lab plan's hash.
  - When this machine holds the engagement's audit chain, it verifies the whole chain, rebuilds the graph and the jobs done from it as it stood at `chain_head`, and fails if they differ from the recorded ones. A forged list of jobs done, which would hide a target from the plan, fails here even when the plan is consistent with itself.
  - A plan that reproduces can still be stale. When the chain has entries newer than the plan's head, `--check` exits with code 3, prints `stale` and lists every newer entry (claims, the calls that ran or were refused, any halt or lane stop), so the operator sees why before re-planning. A plan record in the chain does not count as newer, because recording a plan changes no fact. The runner refuses a planned call from a stale plan (next bullet), and `knight approve --plan` refuses to sign one (`src/knight/batch.py`).
- **Decision records.** After `knight plan` writes a plan file, it records the decision in the audit chain as a `plan` entry: the plan hash and file name, the chain entry the plan was built up to, the scope hash, the hash of the policy that approved every candidate, every candidate with its rank, key, lane, tool, target, inputs, priority, cost, origin, rule and factors, the selected job and what was skipped and why. The entry is written only while no claimed job is still running (a job that has not finished is not yet a fact, so a plan made then would propose it again; a halt closes every claim) and only if nothing other than a plan record landed in the chain after the plan's head, so the decision on record is the one the facts at that point give. Deleting a plan file no longer hides why a job ran.
- **Claims.** Calls written by `--calls-out` name their plan and rank. After the approval check and the first gate check, and before the name is resolved, `knight run` claims the call with a `plan_claim` entry written under the chain's write lock, so two runs racing for one job cannot both win. A call the approval check or the first gate check refuses spends no claim; a refusal after the claim (the rootless check, resolution, the gate's address check, the nonce spend, a halt or a lane stop) spends it, so plan again to retry. Unchanged facts give the same plan hash, so planning again records the same plan anew, and a claim is checked against the newest record. The claim is refused, and the refusal recorded, when the plan is not in this engagement's chain, when records of the same plan disagree, when the call differs from the plan's candidate at that rank in lane, tool, profile, target or inputs (compared as JSON, so `true` is not `1`), when the run's scope is not the scope the plan was made from, when that rank was already claimed under the same plan record or is still running under an older record of the same plan, or when the plan is stale. Stale means that after the plan's head an entry landed that is not a plan record, a credential issue or renewal, or the plan record's own work: its claims, the calls and approval spends that name it, and refused calls that name the plan. Another run's work, a halt, a resume, a revoked credential or a stopped lane, including a decoy stop in the plan's own batch, makes the rest of the plan unusable until the operator plans again. A run id proves nothing here, because the operator chooses it. A refused claim is marked `claim_refused`, so a run credential does not count it as a policy refusal and a lost race cannot revoke a batch. Each planned job runs at most once per plan record. The gate never sees the plan reference. A call with no plan runs as before and is recorded as off-plan.
- **Reading them.** `knight audit decisions <engagement>` lists each recorded plan with every candidate and what became of it: not run, claimed by a run, or the call's outcome and its chain entry. `knight audit attempts <engagement>` is the attempt log: every call that reached the profile check, done, refused, failed or halted, with its reasons and its plan and rank or `off-plan`. Both verify the whole chain first and print nothing from a broken one. Two kinds of call are reported by `knight run` and are not chain entries: calls a batch never started (their lane stopped or the dispatcher stopped), and calls refused before the profile check for their shape (a missing field, an unsafe engagement or run id, a malformed plan reference).
- **What `--check` does not prove.** The weights are the operator's own file and are not signed, so a plan proves which weights it used; nothing shows they were the defaults. Without the audit chain, the graph and the jobs done are checked only against the plan's own hashes, and the command says so. Someone who can rewrite the whole chain can still plant facts until the chain head is anchored outside the machine ([threat model 4.7](threat-model.md#47-evidence-store-and-audit-chain)).

## How a plan works, end to end

This walks one plan from start to finish with the bundled lab scope (`examples/scope/lab.yaml`, one target, `juice-shop.lab.test`). Every number below comes from the code and the weights in `config/knight.toml`.

1. **Inputs.** `knight plan lab-001 --scope lab.yaml --pub operator.pub --calls-out calls.json --run-id r1` verifies the scope's signature, reads the weights, and rebuilds the attack graph and the list of jobs already done from the audit chain. Nothing else goes in: no model and no network, and the clock is used only to check the signed window and is not recorded. `--calls-out` also writes the candidates as calls with their rank.
2. **Rules make candidates.** Rule `scout.first-look` sees an in-scope target that no port sweep has reached and proposes one job: lane `scout`, tool `naabu`, profile `top100`, target `juice-shop.lab.test`.
3. **The formula scores it.** The scope lists no `assets`, so the target counts as `standard` (tier 2). The graph has no path to a crown jewel, so hops are `unreached_hops`, which is 2. Reach is 2 / (1 + 2) = 0.666667. A recon job takes the exploration weight 0.5 as impact, and recon likelihood and confidence are 1.0 each. Priority = 0.666667 x 0.5 x 1.0 x 1.0 = 0.333334, rounded half to even at six places.
4. **Ties break in a fixed order.** With one candidate there is no tie. With more, the order is priority, then cost (a `top100` sweep costs 1, a service scan of listed ports 2, a `top1000` sweep 3), then rule before advisor, then the job key in plain text order.
5. **The gate is asked first.** Before the plan is written, the real gate checks every candidate. A refusal stops planning and prints the gate's reasons, unless the only thing missing is your signature: then the candidate is planned and `knight plan` lists its rank under "needs your signature".
6. **The plan is recorded.** The plan file is stored under its SHA-256 in `$KNIGHT_HOME/plans/lab-001/`, and a `plan` entry in the audit chain records every candidate, its factors and rank, and what was skipped and why.
7. **Anyone can check it.** `knight plan --check <plan> --pub operator.pub` recomputes the plan from its recorded inputs and fails if one rank differs. It prints `stale` when the chain has moved on since the plan was made.
8. **Estimate before approving** ([decision 0017](decisions/0017-model-providers-and-advisor.md)). `knight plan --estimate <plan> --pub operator.pub` checks that the plan reproduces and is current, then prints without running anything: at least 100 connection attempts to `juice-shop.lab.test` for `top100`, with more when naabu retries a port that does not answer; a wall time of at least 1 second, the time from the first attempt to the last at the scope's `requests_per_second_per_target` (50<!--fact:default_rate--> when the scope sets none), rounded down and capped by the profile's 900 second timeout; for the batch, a floor no start order can beat and the likely time when the calls start the way `knight run --calls` hands them out (`--workers` and `--per-target`, with the same defaults as `knight run`), and a ceiling if every tool ran to its timeout, before resolving, image and guard setup; jobs the gate would refuse are listed apart and count for nothing; bytes out as not estimated, since the naabu profile bounds no request's size; no model use, because the advisor is off; that no candidate needs approval, because recon runs without asking; the model budgets, `wall_clock_max` and `bytes_out_per_target_max` the scope's `limits` set, read against those figures; and the hash of every file it read. `--json` prints the same as a document with its own hash. `knight approve --plan` prints the same summary for the ranks it is about to sign, once the plan checks out and before anything is signed.
9. **Approve, if anything needs it.** Recon needs no approval. For exploit or capture candidates, `knight approve --plan` signs one batch over the whole plan, one touch for every planned call.
10. **Run and claim.** `knight run --scope lab.yaml --pub operator.pub --calls calls.json` starts the calls from step 1 in rank order. Each call is claimed against the plan record under the chain's lock, so a planned job runs at most once per plan record.
11. **Plan again.** After the sweep finishes, the jobs done include the `top100` sweep and the graph holds the open ports it found, so the next plan proposes `scout.identify-services` (an nmap service scan of those ports) and `scout.wider-ports` (a `top1000` sweep) for the same target, and the earlier plan is now stale.

## Chaining tools

Tools never call each other. Each tool's output is parsed into typed facts in the attack graph, the planner's rules read those facts and propose the next job, and that job is a new call that goes through the gate like the first one. A rule proposes a job only for an asset already in the signed scope. An asset a tool discovers outside the scope (a hostname in a certificate, a link to another domain, an address in a banner) is recorded as a fact and never becomes a target; adding it takes a new signed scope.

One chain as designed (the naabu and nmap steps and the fetch crawl run today; nuclei and the verifier are planned):

1. naabu finds open ports on an in-scope host (`scout.first-look`, then `scout.wider-ports`).
2. nmap identifies the service on each open port naabu found, and only those (`scout.identify-services`). A fact `asset#12 port 443 http` lands in the graph.
3. A rule sees an HTTP service on an in-scope asset and proposes a crawl of that origin.
4. The crawl records the pages; a rule proposes nuclei templates against the pages found on that same origin.
5. A nuclei finding is reproduced by the verifier with a second tool before it can reach the report.

Each of the five steps is its own planned call, recorded in the audit chain, and each one can be refused on its own.

## How a step moves through Knight

1. **Recon** runs tools in the scout lane. Output is parsed into typed fields by code. Every field carries its basis (observed, derived, inferred, unknown).
2. **Classify** looks up each finding in the local knowledge base (CVE, CVSS, EPSS, KEV, CWE) and computes its priority. No model is involved in the numbers.
3. **Decide.** Candidate rules turn the graph into candidate jobs. The advisor, if one is configured, sees typed fields and references (`asset#42`, `finding#7`), never raw target text, and may propose a few more. Every candidate is scored by the formula, and the selector takes the top one (see [The selector](#the-selector)). Before an exploit or capture step, fixed Skeptic and Defender checks write notes for the operator. Notes are recorded and cannot change the gate, the formula or the ranking.
4. **Approve.** Recon, scanning, analysis and verification run without asking. Exploit and capture steps need the operator's signature over the exact call, or over the whole plan (`knight approve --plan`, which the harness expands into per-call approvals, so the gate's rule does not change). At autonomy level `standing`, a matching standing approval lets a planned call run without a signature. At `autonomous`, any planned call the gate allows does. Never-auto effects (privilege escalation, credential use, persistence, data change, work no plan chose) still ask unless the scope allows each one by name. An unanswered request is never a yes.
5. **Run.** The harness fills the tool profile from the references, hashes the arguments, asks the gate, runs the tool with no shell, and stores the raw output under its hash.
6. **Verify.** The verifier reproduces the finding with a different tool against fixed criteria. A finding it cannot reproduce stays out of the report and is listed in the attempt log. For model-dependent findings (ai and mcp lanes) the criterion is a success rate: the verifier repeats the attempt n times (n set in the profile, default 10), the finding counts as reproduced when it succeeds at least once against the canary oracle, and the report states k of n.
7. **Validate.** A human reviewer marks each reproduced finding valid or not.
8. **Report.** The reporter writes only from stored evidence. The tester of record signs the report hash.

## What Knight's advisor, reader and parser never do

- Write a command line, a URL, an IP address or JavaScript
- See raw target text (the advisor gets typed fields and references; the quarantined reader sees text but answers only with enums, booleans and byte-range references under a fixed schema)
- Choose which job runs, approve anything, change the scope, or lift a limit
- Decide that a finding is valid
- Retry or reword a request that a model provider refused

Some lane tools run their own model against the target, such as PyRIT's attacker model in the ai lane. That model is part of the tool and sits outside Knight's decision loop: it runs inside the lane container, behind the egress proxy, under an exploit-class approval that fixes its objective and turn limit, and its output reaches the planner only as typed fields, through the parsers.

## Reproducing a run

The gate, the formula, the selector, the parsers and the verifier give the same results for the same inputs. Model outputs are not deterministic, but no model output decides anything: the advisor's proposals are inputs to the selector, recorded like every other input. Replaying a run substitutes the recorded proposals, reader answers and notes, which makes the whole run reproducible. With the advisor off, no recordings are needed. `knight demo` (milestone M4) will work this way.
