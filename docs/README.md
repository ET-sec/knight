# Knight documentation

Status: partly built. The policy gate, scope and approval signing, batch approvals, `knight doctor`, the bundled lab, `knight run` for the nmap scout profile, the Scrapling fetch crawl and the ZAP baseline scan in the web lane, candidate findings (`knight findings`), the audit chain and halt, the attack graph and the selector (`knight plan`) run today, and the rest is design; the milestone table in the [roadmap](roadmap.md) is the record of what is built.

## Read in this order

| If you have | Read |
|-------------|------|
| A first lab scan to run | The [quickstart](quickstart.md): install, sign the lab scope, install the anchor and the tools, then scan the bundled lab and read the results |
| 5 minutes | [How Knight decides](how-knight-decides.md), then the policy gate rows of the [threat model](threat-model.md), where each row names the test that proves it |
| 30 minutes | The [diagrams](diagrams/README.md) 01 to 04, [architecture](architecture.md) sections 1 to 4, then the [decision records](decisions/README.md) |
| A lane in mind | The [tool page](tools/README.md) for that lane, then the [threat pages](threats/README.md) for the attacks it tests |
| A scope to write | The [scope file specification](scope.md) and the [example scope](../examples/scope/lab.yaml) |
| A model to choose | [Choosing a model](models.md), before a first run |
| A change to make | The [security checklist](security-checklist.md) and [maintenance](maintenance.md) |
| Wondering why something is built the way it is | [Build lessons](lessons.md): every problem found so far, its fix and the principle behind it |
| Curious what Knight chose not to wire in, and why | [The Red Armory](red-armory.md): proxy rotation, out-of-scope stealth, the Scrapling MCP server and other shelved capabilities |
| A governance or audit review | The [GRC overview](grc.md), then [LIMITATIONS.md](../LIMITATIONS.md) |
| A layer that is new to you | The [concepts primer](concepts/README.md), in the order its index gives |
| A choice of how approvals are signed in your organization | The [trust pages](trust/README.md), then [decision 0015](decisions/0015-pluggable-signers.md) |

## All documents

| Document | Contents |
|----------|----------|
| [quickstart.md](quickstart.md) | From install to the first scan of the bundled lab: every command in order, the anchor's sudo step, the tools install, a dry run before the scan, a read of the results, and the forms a continuous integration job runs in place of three steps |
| [roadmap.md](roadmap.md) | Milestones, exit tests, quality system, engagement kit |
| [how-knight-decides.md](how-knight-decides.md) | Which decisions are code, formula, model or person; the priority formula |
| [architecture.md](architecture.md) | Components, trust layers, scope and authorization, approvals, lanes, data, telemetry |
| [team-mode.md](team-mode.md) | The team-mode design: single sign-on, workload identity, Vault, Kubernetes |
| [threat-model.md](threat-model.md) | STRIDE by component, misuse cases and residual risks; each control labeled built and tested, or designed with its milestone |
| [scope.md](scope.md) | Every field of the scope file, which ones the gate reads today, and which are planned |
| [SAFETY.md](SAFETY.md) | What each profile Knight can run does to a target, its never-auto effects and default rate, and what each --dry-run shows before a run |
| [passkeys.md](passkeys.md) | Optional passkey signatures on scopes, approvals and plan batches: setup, synced or device-bound, the pin, and what a passkey does not prove |
| [trust/](trust/README.md) | Every way to approve, sign in and prove the target's owner agreed: what each method proves, whether it is phishing resistant, what leaves the machine, and which are built or planned |
| [osint.md](osint.md) | Design for the organization-level open source intelligence (OSINT) lane, and what is built: sources, terms, hard lines on personal data, and how findings stay candidates until signed into scope |
| [report.md](report.md) | The findings report: `knight report render`, `lint` and `sign`, the full and sanitized tiers, what lint checks, the tester's notes file, the Static Analysis Results Interchange Format (SARIF) export, and the HyperText Markup Language (HTML) and Portable Document Format (PDF) formats named but not built |
| [bundle.md](bundle.md) | The engagement bundle: `knight bundle export` and `knight bundle witness`, what a bundle holds, how its reader checks it with the stand-alone checker, and what that checker cannot check |
| [ci.md](ci.md) | `knight ci` and `knight report sarif`: the run a continuous integration (CI) job makes under a signed scope, its exit codes, what it refuses before any call, the pull request diff, the job's evidence key, and what the SARIF file holds and never holds |
| [decisions/](decisions/README.md) | Why each major choice was made and what lost |
| [security-checklist.md](security-checklist.md) | Every security property, how it is verified, and from which milestone |
| [standards.md](standards.md) | Standards Knight supports and claims it never makes |
| [data-handling.md](data-handling.md) | For a client's security lead: what Knight keeps in six classes, how each is protected and how long it lives, what leaves the tester's machine, what close leaves, and the gaps marked "Not yet" |
| [grc.md](grc.md) | Governance, risk register and control catalog for a governance, risk and compliance (GRC) reviewer, with each control's status and evidence |
| [models.md](models.md) | Choosing a model per role; provider policies and refusals |
| [tools/](tools/README.md) | One page per lane: tools, paid alternatives, risk class, swapping |
| [threats/](threats/README.md) | Threats by industry, MCP compromise, attacks on AI agents |
| [concepts/](concepts/README.md) | Primers on networking, web, identity, artificial intelligence (AI), Model Context Protocol (MCP) and red team methodology |
| [maintenance.md](maintenance.md) | Where facts live, tool reviews, versioning |
| [tool-freshness.md](tool-freshness.md) | How stale pins and known vulnerabilities in pinned tools are found, and how an update reaches `main` with no automatic merge |
| [joust.md](joust.md) | The Joust: what each verdict means, how a pull of a sensor's alerts judges a step, and what the lab's Falco can and cannot see |
| [witness.md](witness.md) | The capture witness: an independent measurement of what crossed the lab's wire in the continuous integration (CI) lab job, judged against the audit chain; its three assertions, CI steps, controls, limits and how to read a failure |
| [events.md](events.md) | The event logs `knightd` writes: where they are, the one schema, the heartbeat, the audit export and why no event is evidence |
| [data-status.md](data-status.md) | `knight data status`: per engagement and per data class, how much Knight keeps on this machine and where, read by stat alone |
| [diagrams/](diagrams/README.md) | Rendered views of the system, harness, decisions and each lane |
| [lessons.md](lessons.md) | Problems found while building Knight, the principle each one taught, and why the code looks the way it does |
| [glossary.md](glossary.md) | Knight's own terms: lane, Joust, Squire, harness, gate |
| [credits.md](credits.md) | The tools, images, libraries and lists Knight stands on, each with its maker, license and link |
| [research/](research/) | The market, threat, regulatory and agent-security research behind the design (reports 01 to 05 and the synthesis) |

## Repository files

| File | Contents |
|------|----------|
| [LICENSE](../LICENSE) and [NOTICE](../NOTICE) | Apache License 2.0 and the copyright notice |
| [DISCLAIMER.md](../DISCLAIMER.md) | Authorized use only, no warranty, not legal advice |
| [LIMITATIONS.md](../LIMITATIONS.md) | What Knight does not do, known gaps, and open legal questions |
| [SECURITY.md](../SECURITY.md) | How to report a vulnerability in Knight |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | How to contribute, with the Developer Certificate of Origin sign-off |
| [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | Expected behavior in the project |
| [GOVERNANCE.md](../GOVERNANCE.md) | Who decides, and how |
