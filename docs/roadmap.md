# Roadmap

Acronyms: DNS Security Extensions (DNSSEC), Registration Data Access Protocol (RDAP), Open Policy Agent (OPA), Classless Inter-Domain Routing (CIDR), Secure Shell (SSH), Windows Remote Management (WinRM), software as a service (SaaS), virtual machine (VM), single sign-on (SSO), SPIFFE Runtime Environment (SPIRE), continuous integration and delivery (CI/CD), Secure Hash Algorithm (SHA), Python Package Index (PyPI), Internet Protocol (IP), YAML Ain't Markup Language (YAML), MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), artificial intelligence (AI), Model Context Protocol (MCP), application programming interface (API), Secure Sockets Layer (SSL), Domain Name System (DNS), text record (TXT), continuous integration (CI).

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

1. **Nothing runs without a scope.** No default targets. The scope records how its authority is proven: a signed letter, an internal approver, or a self-owned statement limited to loopback, the bundled lab and small private ranges ([scope.md](scope.md)). The gate refuses a scope whose signature the harness has not verified.
2. **Exploit-class tools are off by default** and need a signed approval for each exact command.
3. **A named tester owns the results.** A named human tester validates findings and signs every report.
4. **No dependency on any one company's stack.** The core runs on Docker Compose and the model of the user's choice.
5. **Hard lines are enforced in code wherever code can enforce them.** Decoys, exclusions, the kill switch and exploit approvals are gate rules with tests today. The catalog carries no command and control framework, no profiling tool for named people and no tool that touches the defender's telemetry, and any pull request that adds one is turned down ([decision 0008](decisions/0008-no-master-override.md)).
6. **The README claims only what runs.** A capability is listed when its exit test passes.

## Milestones

Each milestone ends with an exit test that must pass before the next starts.

| # | Milestone | Scope | Exit test |
|---|-----------|-------|-----------|
| M0 | Policy gate | Allowlist gate in OPA: authorization modes, lanes, tools, risk classes by tool profile, one host per call, CIDR and hostname matching with IP addresses compared as networks, exclusions, decoys, capture segments, window on the gate's own clock, kill switch, per-call approvals bound to one exact command, standing approvals from the signed scope | **Done.** Every gate rule and every refusal reason has a test; `opa test policy catalog` passes in CI against the real tool catalog |
| M1 | Harness, lab, scout | Scope signature verification (**done**: `knight scope`, `knight gate check`) and the scope schema check in the harness (**done**); the `knight` command, packaged as `knightsec` (**done** as a wheel; nothing goes to PyPI before the Release milestone); the harness loop with reference-only arguments (**done** for one call: `knight run`); run credentials that live 15<!--fact:credential_lifetime_minutes--> minutes and are renewed every 1<!--fact:credential_renew_minutes--> min only after a fresh scope, window and halt check, and revoked at once on halt (**done** for batch runs: `knight run --calls`); tool profiles as YAML (**done**: `profiles/scout/nmap.yaml`, with the `nmap_xml_v1` parser and `knight assets`); evidence store and hash-chained audit log (**done**: `knight audit`); ed25519 approvals with one-time nonces (**done**: `knight approve`, verified by `knight gate check`; nonces in a local SQLite ledger in solo mode); kill switch that drops egress and stops lane containers, with halt state in a runtime document the harness writes beside the signed scope (**done**: `knight halt`, `knight resume`; a halt makes every egress guard drop all traffic); egress enforcement as runner firewall rules first, with the forward proxy in M2 (**done**: a per-call guard firewall open to one address); one output-encoding layer for every renderer (**done** for the terminal: `knight.output`); `knight doctor` (**done**: Python, OPA and gate tests, Docker, rootless runtime, lab health, state and key permissions; model checks come with the model configuration), `knight lab up` (**done**: Juice Shop on an internal network, image pinned by digest); solo mode; dependencies pinned by hash | **Done 2026-10-13.** `tests/test_m1_exit.py` passes in the CI `lab` job on a clean runner: `knight run` against the lab produces a typed asset inventory; an out-of-scope call is refused with its reason in the audit log; after a halt, traffic stops in under 5<!--fact:halt_seconds--> seconds. The planner that selects calls arrives in M2; in M1 the operator writes them |
| M2 | Classify and decide | Authorization proof for `letter` mode (**done**: [decision 0014](decisions/0014-proof-of-authorization.md), `knight authorize token`, `record` and `check`): before the first call to a target in each run, the harness checks a DNS TXT record at `_<token>._knight-authorization.<domain>` carrying the hash of the authorization summary and an expiry, through every configured resolver with DNSSEC validated by Knight from the root, or a file at `/.well-known/knight-authorization.txt` for a host the scope names, or for an address the operator's attestation checked against RDAP, and the gate refuses the target without it; a long run checks again every 5<!--fact:proof_recheck_minutes--> minutes and a deleted record stops it; an optional client co-signature over the summary, verified against a key the client publishes at `_<token>._knight-key.<domain>`, recorded and never required; the contact in the target's `security.txt` recorded for out-of-band confirmation, which the operator sends; authority itself stays a human check (a named officer, confirmed through a public phone number); the attack graph built only from parsed tool output (**done** for scout output: `knight graph`, reading only run records the audit chain vouches for); the deterministic selector: candidate rules from the attack graph, the published formula and a fixed tie-break, with the model as an optional advisor that proposes but never chooses ([decision 0010](decisions/0010-deterministic-selector.md), [how-knight-decides.md](how-knight-decides.md)) (**done** for scout recon: `knight plan` with rules `scout-1` and `knight plan --check`; finding scores wait for the knowledge base, the advisor is not built; providers, defaults and pinning are set by [decision 0017](decisions/0017-model-providers-and-advisor.md)); the decision review and decision records (**done** for plans: every plan recorded in the audit chain, planned calls claimed once against it, `knight audit decisions`; the Skeptic and Defender notes are not built, and start as rules per [decision 0017](decisions/0017-model-providers-and-advisor.md)); one signature over an approved plan batch, expanded by the harness into per-call approvals (**done**: `knight approve --plan`, `knight run --batch`; a stale plan is never signed); autonomy levels `ask`, `standing` and `autonomous` in the signed scope with never-auto effects that ask unless the scope allows them by name (**done**; batch, standing and autonomous approvals cover only planned calls, and today `scout-1` plans only nmap recon, so they cover exploit work once a rule set plans it); passkey signatures on scopes, approvals and batches, optional in solo and team mode and device-bound and required in enterprise mode (**done**: `knight approver add`, [passkeys.md](passkeys.md)); attempt log (**done** for calls: `knight audit attempts`; verifier results arrive with the verifier in M3); `model_policy` per engagement, `local_only` by default ([decision 0017](decisions/0017-model-providers-and-advisor.md)); `knight plan --estimate` (not built; what it reports is set by [decision 0017](decisions/0017-model-providers-and-advisor.md)); run budgets for model use (dollars, tokens, or requests per time window; calls and wall clock for local models) land with the advisor; advisor evaluations with promptfoo against recorded plan inputs, local model or recorded responses only in CI; and `knight plan --check` (**done**; a stale plan fails it); a runner that starts calls in plan rank order, with a decoy stopping its lane at once (**done**); decoy and lure fixtures in the lab; adaptive injection tests | Ranked plan reproducible from the same inputs (`knight plan --check` matches rank for rank, with the advisor off and with recorded advisor proposals); a decision record per gated step; zero allowed calls outside the plan under the adaptive injection suite |
| M3 | Web lane, verifier, report | Generic tool profiles and images built from repository folders (**done**: typed inputs, one profile file per catalog profile, `origin` and `wrapper` in the catalog, `knight tools list` and `knight tools build`); a same-origin crawl with Scrapling (**done** for the `fetch` profile: `profiles/web/scrapling.fetch.yaml`, the `scrapling_crawl_v1` parser and `knight pages`; the `browser` profile and the exploit-class `stealth` profile are not built, and crawled pages do not feed the attack graph or the planner yet); ZAP and Playwright (Burp Suite Professional only as a bring-your-own manual tool, since its license forbids automated use); verifier with a second tool; `reproduce` block per finding; human validation; tester-of-record signature; full and sanitized report tiers; "not tested and why" section; a second port scanner, naabu (proposed, MIT License), for open port discovery that hands the ports it finds to nmap for service detection, so the scout lane does not depend on one tool with an unusual license ([tools/scout.md](tools/scout.md#naabu)) | A ZAP finding confirmed by an independent replay; an unreproducible finding is dropped; a report that the linter passes (every claim resolves to evidence) |
| M4 | Joust | Detection adapters (Falco first); per-step verdicts; ATT&CK Navigator export; `knight demo` with a recorded run, showing the advisor evaluation scores; a quickstart guide from install to the first lab scan; METRICS.md; `--dry-run` | Clean machine to a finished demo report in under 15 minutes; metrics from the lab answer key |
| M5 | AI and MCP lanes | garak and PyRIT; indirect injection through planted canary content; mcp-scan; a hostile MCP server in the lab; scout checks for exposed agent platforms | Each lab weakness found with evidence; no leak of canary content past the egress proxy |
| M6 | Identity, infra, emulation | jwt_tool and OAuth flows; nuclei; Metasploit behind sign-off; Atomic Red Team pushed over SSH or WinRM with no persistent agent; read-only SaaS configuration audit in the cloud-audit lane (Prowler covers Microsoft 365 and GitHub); capture lane (tshark, Zeek) for segments the scope allows; first adversary profiles; assumed-breach start state | One adversary profile runs end to end against the lab with a Joust score |
| M7 | Reverse engineering lane | REA and Ghidra inside a disposable VM, versions pinned and scanned | Analysis of a lab binary with evidence records and no network access from the VM |
| Later | Team mode and more lanes | SSO, SPIRE, Vault, Envoy, two-person approvals ([team-mode.md](team-mode.md)); CI/CD lane and the rest of cloud-audit; exporters (DefectDojo, SysReptor, Ghostwriter, BloodHound) | Full test suite passes in both solo and team mode |
| Release | Public release, last | Nothing is published before this row: no public repository, no PyPI package, no images. Every milestone above is finished and its exit test passes; an independent reviewer attacks Knight itself and every finding is fixed or listed in LIMITATIONS.md; counsel has answered the open legal questions in LIMITATIONS.md; diagrams re-rendered; private vulnerability reporting turned on; release artifacts signed and published with a software bill of materials (SBOM); `knightsec` published to PyPI | The full test suite, every milestone exit test and the attack on Knight pass on the release commit; **then the repository goes public** |

**Track B, 2026-10-14.** Team and enterprise mode work runs alongside the milestones above as a proving ground, behind the `mode` setting and hosted on a shared host. It changes no milestone and no exit test, and the "Later" row's exit test still decides when team mode is done ([decision 0011](decisions/0011-editions-one-package-three-modes.md), [decision 0012](decisions/0012-team-queue-and-runner-transport.md)). Design only so far.

## Quality system

**Every pull request today:** policy tests with a 100% coverage floor and the Python unit tests (job `policy`), the live tests against the bundled lab including the M1 exit test (`lab`), the repo checker for links, catalog, claims and writing rules (`repo-checks`), secret scanning with gitleaks (`secrets`), and a GitHub Actions workflow audit with zizmor (`workflow-audit`); Actions are pinned by commit SHA. All five<!--fact:required_checks--> are required checks on `main`. Lint (ruff), type checks (mypy), static analysis (Semgrep) and image scanning (Trivy) are planned and do not run yet. From M4, policy files have required reviewers, and a set of locked tests can never change in the same pull request as the rule they cover.

**Every milestone:** a golden run of the lab is committed. CI reruns it and fails if a finding appears or disappears without a code change. Every claim in a report must resolve to an evidence hash.

**Every release:** METRICS.md with findings verified and dropped, false positives, coverage against the lab answer key, and cost per run, broken out by model.

**Every milestone close:** an independent review covering policy bypass, the evidence chain, documentation claims, an attack on Knight itself, a clean-machine install, and writing quality.

## Engagement kit

Templates in [templates/](../templates/), written in plain English from public standards. Each one opens with a notice: template only, not legal advice, no lawyer has reviewed it, and governing law is left blank for the user to fill in. The open legal questions are listed in [LIMITATIONS.md](../LIMITATIONS.md).

| Template | Purpose |
|----------|---------|
| Authorization letter | The system owner's written permission and the signer's authority to grant it |
| Rules of engagement | Targets, exclusions, windows, techniques, stop conditions, contacts, data handling |
| Scope worksheet | The interview that `knight init` turns into a scope file |
| Third-party checklist | Hosting, SaaS and cloud provider testing rules |
| Data handling | Retention by report type, legal hold, destruction |
| Findings report | Full and sanitized formats |
| Cleanup attestation | Hand-filled today; generating it from a Knight change log is planned |

Repository files: LICENSE (Apache 2.0) with NOTICE, DISCLAIMER.md, LIMITATIONS.md, SECURITY.md, CONTRIBUTING.md with a Developer Certificate of Origin sign-off, CODE_OF_CONDUCT.md, GOVERNANCE.md, and issue templates.

## Decided

- **Package name.** The PyPI distribution is `knightsec`, since `knight` is taken by an unrelated project. The project, repository and command stay `knight`.
- **Public commit identity.** Commits use a GitHub no-reply address.
- **Legal review.** No lawyer has reviewed Knight or its templates. The questions a lawyer would answer are listed as known limits in [LIMITATIONS.md](../LIMITATIONS.md), and every template says so.
- **Tool licenses for automated use.** Burp Suite Professional's license forbids CI/CD and automated third-party use, so the catalog lists it as `proposed` and the gate refuses it. Nessus Professional's scan API cannot be driven from outside Tenable's platforms, and the SSL Labs API forbids commercial use; the docs present these as bring-your-own options only. Whether the Nmap Public Source License covers Knight's adapter is an open question in LIMITATIONS.md.

## Out of scope, on purpose

- Command and control frameworks, implants, and anything that persists without a logged cleanup
- Automated social engineering and profiling of named people
- Disabling, tampering with or flooding the defender's telemetry
- Attacks on cloud provider infrastructure (read-only configuration audits only)
- Denial of service
- Any target without a signed scope
