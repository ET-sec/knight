# Roadmap

Knight is an open source red team agent for authorized testing. A planner turns a signed scope into jobs, narrow tool lanes run under a policy gate, a verifier reproduces every finding, a named human tester signs the report, and every decision is written down with its reasons.

This file is the plan of record. [architecture.md](architecture.md) describes the full design, [how-knight-decides.md](how-knight-decides.md) explains every decision Knight makes, and [standards.md](standards.md) states what Knight supports and what it can never claim.

## Who it is for

| User | What they get |
|------|---------------|
| A security engineer testing systems they own | A repeatable run, a report, and a score of what their detection caught |
| A consultant or internal red team | Scope enforcement, an evidence chain, report formats for regulated clients, and a tester-of-record workflow |
| A detection engineer | Each technique marked alerted, logged but silent, or invisible |
| A student | A local lab and a written record of how every decision was made |

## Ground rules

These hold in every release because strangers will run this code.

1. **Nothing runs without a scope.** No default targets. The scope records how its authority is proven: a signed letter, an internal approver, or a self-owned statement limited to private ranges (architecture.md section 25).
2. **Exploit-class tools are off by default** and need a signed approval for each exact command.
3. **Knight is the tester's instrument.** A named human tester validates findings and signs every report.
4. **No dependency on any one company's stack.** The core runs on Docker Compose and the model of the user's choice.
5. **Hard lines are code with tests:** no command and control framework, no automated profiling of named people, no getting past decoys, no tampering with the defender's telemetry.
6. **The README claims only what runs.** A capability is listed when its exit test passes.

## Milestones

Each milestone ends with an exit test that must pass before the next starts.

| # | Milestone | Scope | Exit test |
|---|-----------|-------|-----------|
| M0 | Policy gate | Allow-list gate in OPA: lanes, tools, risk classes, scope with CIDR and hostname matching, exclusions, decoys, window on the gate's own clock, kill switch, approvals bound to one exact command | **Done.** 41 tests pass under `opa test`, run against the real tool catalog |
| M1 | Harness, lab, scout | Authorization modes (`letter`, `internal`, `self_owned`); the harness loop with reference-only arguments; tool profiles as YAML; evidence store and hash-chained audit log; ed25519 approvals with nonces recorded in Postgres; kill switch that drops egress and stops lane containers; one output-encoding layer for every renderer; `knight doctor`, `knight lab up`; solo mode; dependencies pinned by hash | `knight run` against the lab produces a typed asset inventory; an out-of-scope call is refused with its reason in the audit log; after a halt, the last packet leaves within 5 seconds |
| M2 | Classify and decide | Deterministic scoring (see how-knight-decides.md); the decision gate and decision records; attempt log; `model_policy` per engagement; `knight plan --estimate`; decoy and lure fixtures in the lab; adaptive injection tests | Ranked plan reproducible from the same inputs; a decision record per gated step; zero allowed calls outside the plan under the adaptive injection suite |
| M3 | Web lane, verifier, report | ZAP and Playwright (Burp optional); verifier with a second tool; `reproduce` block per finding; human validation; tester-of-record signature; full and sanitized report tiers; "not tested and why" section | A ZAP finding confirmed by an independent replay; an unreproducible finding is dropped; a report that the linter passes (every claim resolves to evidence) |
| M4 | Joust and public release | Detection adapters (Falco first); per-step verdicts; ATT&CK Navigator export; `knight demo` with a recorded run; METRICS.md; SAFETY.md and LIMITATIONS.md; `--dry-run`; governance files | Clean machine to a finished demo report in under 15 minutes; published metrics from the lab answer key; **repo goes public** |
| M5 | AI and MCP lanes | garak and PyRIT; indirect injection through planted canary content; mcp-scan; a hostile MCP server in the lab; scout checks for exposed agent platforms | Each lab weakness found with evidence; no leak of canary content past the egress proxy |
| M6 | Identity, infra, emulation | jwt_tool and OAuth flows; nuclei; Metasploit behind sign-off; Atomic Red Team pushed over SSH or WinRM with no persistent agent; read-only SaaS configuration audit; capture lane (tshark, Zeek) for segments the scope allows; first adversary profiles; assumed-breach start state | One adversary profile runs end to end against the lab with a Joust score |
| M7 | Reverse engineering lane | REA and Ghidra inside a disposable VM, versions pinned and scanned | Analysis of a lab binary with evidence records and no network access from the VM |
| Later | Team mode and more lanes | SSO, SPIRE, Vault, Envoy, two-person approvals; CI/CD and cloud-audit lanes; exporters (DefectDojo, SysReptor, Ghostwriter, BloodHound) | Full test suite passes in both solo and team mode |

## Quality system

Nothing is called done until its check passes.

**Every pull request:** policy tests (a rule without a test fails the build), lint, type checks, unit tests, secret scanning, static analysis, image scanning with a verified scanner binary, and Actions pinned by commit SHA. Policy files have required reviewers, and a set of locked tests can never change in the same pull request as the rule they cover.

**Every milestone:** a golden run of the lab is committed. CI reruns it and fails if a finding appears or disappears without a code change. Every claim in a report must resolve to an evidence hash.

**Every release:** METRICS.md with findings verified and dropped, false positives, coverage against the lab answer key, and cost per run, broken out by model.

**Every milestone close:** an independent review covering policy bypass, the evidence chain, documentation claims, an attack on Knight itself, a clean-machine install, and writing quality.

## Engagement kit

Templates in `templates/`, written in plain English from public standards. Each one opens with a notice: template only, not legal advice, have counsel review before client use.

| Template | Purpose |
|----------|---------|
| Authorization letter | The system owner's written permission and the signer's authority to grant it |
| Rules of engagement | Targets, exclusions, windows, techniques, stop conditions, contacts, data handling |
| Scope worksheet | The interview that `knight init` turns into a scope file |
| Third-party checklist | Hosting, SaaS and cloud provider testing rules |
| Data handling | Retention by report type, legal hold, destruction |
| Findings report | Full and sanitized formats, with profiles per regulation |
| Cleanup attestation | Generated from Knight's own change log |

Repository files: LICENSE (Apache 2.0), DISCLAIMER.md, SECURITY.md, CONTRIBUTING.md with a Developer Certificate of Origin sign-off, CODE_OF_CONDUCT.md, GOVERNANCE.md, and issue templates.

## Open decisions

- **Package name.** `knight` is already taken on PyPI by an unrelated project. Pick a distribution name before M4.
- **Public commit identity.** Commits use a GitHub no-reply address.
- **Counsel review** of the authorization letter and rules of engagement before M4.
- **Tool licenses for automated use.** Counsel to confirm whether the Nmap Public Source License covers Knight's adapter. Burp Suite Professional's license forbids CI/CD and automated third-party use, Nessus Professional's scan API cannot be driven from outside Tenable's platforms, and the SSL Labs API forbids commercial use; the docs present these as bring-your-own options only.

## Out of scope, on purpose

- Command and control frameworks, implants, and anything that persists without a logged cleanup
- Automated social engineering and profiling of named people
- Disabling, tampering with or flooding the defender's telemetry
- Attacks on cloud provider infrastructure (read-only configuration audits only)
- Denial of service
- Any target without a signed scope
