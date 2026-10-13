# Knight market research: autonomous pentest and adversary emulation, October 2026

Researched 2026-10-13. Every factual claim carries a source number that points to the Sources list at the end. Anything marked UNVERIFIED came from a single third-party page or could not be confirmed from a primary source. GitHub star counts and last-push dates were pulled from the GitHub API on 2026-10-13 [S1].

Terms used below: large language model (LLM), Model Context Protocol (MCP), breach and attack simulation (BAS), adversarial exposure validation (AEV), continuous threat exposure management (CTEM), endpoint detection and response (EDR, the defender product), security information and event management (SIEM), MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), Static Analysis Results Interchange Format (SARIF), Open Policy Agent (OPA).

## Summary

- **The market split into two camps that are now merging.** Autonomous pentest products (XBOW, Horizon3.ai NodeZero, Pentera, RunSybil) prove exploitable risk; BAS products (AttackIQ, SafeBreach, Cymulate, Picus) prove whether controls block or detect known techniques. In 2026 both camps shipped agentic layers and MCP servers: Pentera 8 and an MCP server [S10][S11], Cymulate an MCP server and Claude plugin [S20], Picus Swarm [S22], SafeBreach Helm [S18], NodeZero MCP [S6].
- **Verified-only findings are table stakes.** XBOW separates "creative AI discovers" from deterministic validators [S4]; Shannon reports nothing without a working exploit [S29]; Strix ships a proof of concept with every finding [S31]. Buyers want a near-zero false positive rate in the delivered report [S35], and the Stanford ARTEMIS study measured 18% invalid findings from the best agent on a live 8,000-host network [S36][S35].
- **Buyer trust in full autonomy fell.** Cobalt's 2026 survey of 455 practitioners: support for fully automated testing dropped from 29% to 9%, 47% prefer a hybrid where humans validate AI, and 78% saw critical false negatives from automated tools [S37][S38]. Knight's operator-as-judge design fits where the market is going.
- **Open source agents are web-first, source-aware and benchmarked.** Strix (68,268 stars) and Shannon (48,820 stars) lead on attention [S1]; Shannon claims 96.15% on a source-aware run of the 104-app XBOW validation benchmark [S30] and PentestGPT 86.5% on the same set [S27]. None of the open source agents reviewed scores the defender's detections the way BAS products do.
- **Open source offensive agents carry a real misuse record.** Threat actors used HexStrike AI against Citrix NetScaler within a week of disclosure [S33], and Villager drew about 11,000 PyPI downloads with Cobalt Strike-style abuse concerns [S34]. CAI, the most cited open research framework, was archived on 2026-08-28 [S25][S26]. Safety enforced in code is a credibility requirement for any new open source entrant.

## Products table

### Commercial

| Product | What it does | Deployment | Safety controls | Reporting | Pricing (public?) | Weaknesses and complaints |
|---|---|---|---|---|---|---|
| XBOW | Autonomous web app and API pentest; swarms of agents with a separate validator layer [S4] | SaaS, self-service, results in about 5 business days [S2] | Scope enforced at network level, a safety checker vets every action before it runs ("if an action can't be verified as safe, it doesn't run"), bounded action sequences per target [S4] | Human expert reviews every result before delivery [S2]; over 1,060 HackerOne submissions, humans reviewed for compliance only [S4] | Launch post says from $4,000 per test [S2]; per-test tiers retired mid-July 2026, now quote-only usage pricing (UNVERIFIED, third party) [S3] | Web and API only [S4]; pricing moved from list price to quote (UNVERIFIED) [S3] |
| Horizon3.ai NodeZero | Assumed-breach pentest across internal, external, cloud, Kubernetes and Active Directory; chains real attacks; fix verification [S5] | External and cloud tests are SaaS; internal tests need a self-hosted Docker or Podman host [S6] | Exclusion lists by IP or subnet; attack configuration toggles for modules that could disrupt targets [S7]; graduated "GET-only" read-only production modes (vendor claim via third party, UNVERIFIED) [S8]; claims 310,000 tests with no disruption (UNVERIFIED) [S8] | 1-click verify for internal fixes; Tripwires decoys alert to Splunk and Sentinel; EDR effectiveness test reports blocked, alerted or missed [S6] | AWS Marketplace tiers reported at $15,000 to $42,500 per year (UNVERIFIED, third-party summary of the listing) [S5] | Self-hosted host called a "friction point" by reviewers; web app pentest still early access in July 2026; cost-yield concerns at scale [S6] |
| Pentera | Automated security validation with real exploitation in production; Pentera 8 (March 2026) adds natural language control; AI web app testing beta July 2026, general availability Q4 2026 [S10][S12] | Platform covering network, cloud, external and web [S12] | "Customer-defined scope and guardrails", complete audit trail [S12] | Validated findings with exploit evidence and remediation guidance [S12]; proven attack chains [S19] | Quote only [S19] | Real exploitation needs change management and blast-radius planning; highest operational risk of the BAS group [S19] |
| RunSybil | Agentic black-box pentest focused on cloud-native: IAM, container escape, CI/CD secrets, lateral movement [S13] | Cloud platform [S14] | Not published; third-party profile says it validates "without a human in the loop" (UNVERIFIED) [S15] | Exploit-validated findings; claims 90% fewer false positives (vendor claim) [S14] | Not public. Raised $40M in March 2026 [S16] | Little public product documentation found |
| PortSwigger Burp AI and Burp AT | Burp AI (March 2025): Repeater assist, Explore Issue, Explainer, AI false-positive reduction for access control, AI login recording [S9]. Burp AT (public beta, release 2026.7): testers delegate tasks to agents that use Burp tools [S17] | Desktop, Burp Suite Professional [S9][S17] | Scope, tool access and approval rules enforced in Burp's tooling layer, "architecturally separate from the model"; each action can be automatic, require approval, or be blocked [S17] | Every agent request recorded in the Burp project [S17] | Burp AI uses credits; 10,000 free credits worth $5 at launch [S9]. Burp AT pricing not published [S17] | Human-led by design, so it is an assistant, not an autonomous run [S9] |
| AttackIQ | ATT&CK-based adversary emulation and BAS; agentic CTEM layer [S21] | Flex is agentless and on demand; Enterprise uses persistent agents [S19][S21] | "Production-safe" emulations (vendor claim) [S21] | ATT&CK-mapped results [S19] | Only BAS vendor with public prices: free tier, pay-as-you-go from $300, $4,995 per month unlimited [S21][S19] | Flex is Windows-only and a content subset of Enterprise [S19] |
| SafeBreach | BAS (Validate) plus attack path emulation (Propagate); Helm AI agent; 1.8 million customer simulations in 2025 [S18] | Deployed simulators across environments [S19] | Simulations, not live exploits [S19] | Annual State of the Breach report; attack path models [S18] | Quote only [S19] | Built for daily operation; overkill without a dedicated owner [S19] |
| Cymulate | AEV and BAS; Vero AI; Cowork, Claude plugin and MCP server announced August 2026 [S20] | SaaS, modular [S19] | Simulated techniques, low operational risk [S19] | Mitigation guidance tied to control changes [S19] | Quote only; each vector adds cost [S19][S39] | "Module sprawl"; high pricing; reviewers cite EDR issues and thin reporting [S19][S39] |
| Picus Security | BAS plus autonomous exposure validation via Picus Swarm (July 2026); AI Threat Builder turns a CVE, threat report or actor name into an ATT&CK-mapped simulation [S22][S23] | Agent-based [S19] | Simulation-focused [S19] | Four calls per exposure (patch, mitigate, monitor, accept with evidence); vendor-specific detection and prevention signatures [S23] | Quote only [S19] | Value depends on a detection engineer acting on the tuning output [S19] |
| Newer entrants | Terra Security ($30M Series A, Fortune 100 customers) [S40]; Novee ($51.5M, out of stealth) [S41]; Hadrian (about $40M, October 2026) [S42]; MindFort and Aikido AI pentest [S43] | SaaS (UNVERIFIED for each) | Not reviewed in depth | Not reviewed in depth | Not public | Not reviewed in depth |

### Open source

| Project | What it does | Stars and activity (2026-10-13) [S1] | Deployment | Safety controls | Reporting | Notes and weaknesses |
|---|---|---|---|---|---|---|
| Strix (usestrix/strix) | Multi-agent web and code pentest with Caido proxy, Playwright browser, Python exploit sandbox, auto-fix [S31] | 68,268 stars, Apache-2.0, pushed 2026-10-12 | Local Docker plus own LLM key; also Strix Cloud and Enterprise [S31] | Agents run in a sandbox with a user-defined scope; written-permission warning; budgets and diff scope in CLI [S31][S32] | Proof of concept and repro steps per finding; non-interactive CI mode exits non-zero on findings [S31] | A tester's quick scan used 5.7M input tokens (about $17), got their API key suspended, and over 1,300 of 1,350 requests were 404s with zero findings [S44] |
| Shannon (KeygraphHQ/shannon) | Source-aware web and API pentester: reads code, then runs real exploits [S29] | 48,820 stars, AGPL-3.0, pushed 2026-10-08 | `npx` or CI, Docker with ephemeral workspaces, bring your own model key [S29] | Explicit warning: do not run against production; it can create users and mutate state [S29] | "No exploit, no report"; PDF, Markdown, JSON, SARIF 2.1.0 [S29] | White-box only; needs source code [S30]. 96.15% on source-aware XBOW benchmark (vendor claim) [S30]. Pro is $50 per developer per month [S29] |
| PentAGI (vxcontrol/pentagi) | Multi-agent autonomous pentest; 20+ tools including nmap, Metasploit, sqlmap in a Docker sandbox [S28] | 27,529 stars, MIT, pushed 2026-10-09 | Self-hosted Docker Compose; 10+ LLM providers plus Ollama and vLLM [S28] | Docker isolation; README does not describe per-call scope enforcement or human approval [S28] | Markdown and PDF flow reports; JSON export not supported; Langfuse and Grafana observability; Neo4j knowledge graph via Graphiti [S28] | Stores successful approaches in PostgreSQL with pgvector for later runs [S28]. Heavy stack (Neo4j, ClickHouse, Redis, MinIO for observability) [S28] |
| PentestGPT (GreyDGL/PentestGPT) | v1.0 agentic pipeline: asset discovery, vuln identification, report [S27] | 15,926 stars, MIT, pushed 2026-07-14 | Docker bundling Claude Code or Codex; legacy mode supports many providers and Ollama [S27] | "Authorized security testing only" statement; anonymous telemetry on by default, opt-out flag [S27] | Report stage in pipeline [S27] | 86.5% on 104 XBOW benchmarks (December 2025), authors note it is a historical result [S27] |
| HexStrike AI (0x4m4/hexstrike-ai) | MCP server exposing 150+ security tools to any MCP client [S45] | 12,736 stars, MIT, pushed 2026-08-03 | Local Python MCP server on a localhost port [S45] | Written authorization guidance only; README suggests adding authentication for production deployments [S45] | Visual dashboards and vulnerability cards [S45] | Abused by threat actors against Citrix NetScaler within a week of disclosure [S33] |
| CAI (aliasrobotics/cai) | Framework for offensive and defensive security agents, 300+ models via LiteLLM [S26] | 9,842 stars, archived 2026-08-28 | Library and CLI [S26] | Human-in-the-loop handoffs; four-layer prompt injection guardrails [S26] | Phoenix tracing [S26] | Archived as a research artifact; successor is a commercial product (CSI) [S25][S26]. Its own paper showed pentest agents can be hijacked by prompt injection in target responses [S46] |
| Apache Caldera (formerly MITRE Caldera) | ATT&CK-based adversary emulation with agents and plugins [S24] | 7,418 stars, Apache-2.0, pushed 2026-10-12 | Self-hosted server plus agents [S24] | Operator-defined adversary profiles (not LLM-driven) [S24] | Plugin-based reporting [S24] | Moved to the Apache Incubator in May 2026 [S47] |
| Nebula (berylliumsec/nebula) | AI pentest assistant: recon, notes, terminals, findings in one project [S48] | 1,126 stars, BSD-2-Clause, pushed 2026-10-13 | Linux desktop app (APT, DEB, AppImage) [S48] | Operator-set scope, approvals and budgets; host mode needs acknowledgement [S48] | Hashed artifacts, execution provenance, evidence linked to findings, exportable engagement bundles [S48] | Assistant model, not a full autonomous run [S48] |
| hackingBuddyGPT | Research baseline: LLM agents in about 50 lines [S1] | 1,268 stars, MIT, pushed 2026-10-01 | Local | Research grade | Minimal | Useful as a baseline, not a product |
| Atomic Red Team, CTID Adversary Emulation Library | Technique tests and emulation plans Knight's knowledge base already lists [S1] | 12,660 and 2,172 stars; the CTID library last pushed 2025-05-28 | Content, not agents | n/a | n/a | Library activity on CTID has slowed [S1] |
| Villager (Cyberspike) | Kali plus DeepSeek automation, Kali containers [S34] | Not on GitHub; about 11,000 PyPI downloads [S34] | PyPI package | None documented | n/a | Reported in use for attacks in the wild [S34] |

## Gaps in Knight

Ranked by how much each one blocks adoption by Knight's four named users (roadmap.md section 1).

1. **No endpoint technique execution, so the Joust has little for a detection engineer to score.** BAS products and Caldera run ATT&CK techniques on hosts and report blocked, alerted or missed [S19][S24]; NodeZero runs an EDR effectiveness test [S6]. Knight's lanes are network, web, identity, AI, MCP and RE. Most of what a SIEM or EDR rule fires on (execution, persistence, credential access on a host) never happens, so `joust.json` scores mostly scanner noise.
   *Change:* add an `endpoint` lane that runs selected Atomic Red Team tests through a one-shot, pull-based executor the operator installs on an in-scope host. It takes one signed job, runs it, runs the test's cleanup, and exits. It has no beacon and no persistence, so it stays inside the C2 hard line. Alternatively, add a Caldera adapter that imports Caldera operation results into the Joust. *Touches:* architecture.md section 10 (Lanes), section 16 (Non-goals: state that a one-shot executor is not C2), roadmap.md section 14 (Out of scope), roadmap.md section 10 (add to M4 exit test).

2. **No authenticated, multi-role web testing and no real browser.** XBOW maps auth flows [S4], Burp AI records login sequences [S9], Strix drives Playwright [S31]. Business logic and access control are where buyers say automation fails [S43][S38]. Knight's web lane is ZAP, Burp for verification, and schemathesis, with no notion of test accounts.
   *Change:* add `accounts:` to the scope file (one entry per role, credentials held in the vault as handles), a Playwright profile in the web lane, and an access-control differential check: replay each role's requests as every other role and flag responses that should differ but do not. *Touches:* architecture.md section 10, roadmap.md section 4 steps 1 and 4, `scope/*.yaml` schema, roadmap.md section 10 M3.

3. **No source-aware mode.** Shannon's benchmark lead comes from reading code first [S30]; Strix and PentestGPT also take repos [S31][S27]. A security engineer testing their own stack usually has the source.
   *Change:* allow an optional read-only `source:` entry in scope. A code lane runs Semgrep (already in Knight's CI) and feeds candidate sinks to the planner as `basis: inferred`, which the web lane must still exploit and the verifier must still reproduce. *Touches:* architecture.md section 10 (new `code` lane), roadmap.md section 4 step 2 (Classify), roadmap.md section 11 basis rules.

4. **Evaluation uses the wrong yardstick for comparison.** The market compares on the 104-app XBOW validation benchmark [S27][S30]. Knight plans Cybench and AutoPenBench only. Buyers also care about false positive rate, false negatives and cost [S35][S37][S44].
   *Change:* add the XBOW validation benchmarks to release evaluation and publish four numbers per release: solve rate, invalid finding rate after verification, findings marked `unknown` for coverage, and model cost per run. *Touches:* architecture.md section 14 (Evaluation), roadmap.md section 12 (Runs).

5. **No pre-run cost estimate or hard model spend cap in scope.** Cost surprises are a top complaint against open source agents [S44]. Knight's harness has a budget check (architecture.md section 3) but the scope file sets no dollar limit and `run.json` records no spend.
   *Change:* add `budget.model_usd_max` and `budget.steps_max` to scope, a `knight plan --estimate` dry run that prints expected model calls and cost, and actual spend per lane in `run.json` and the report. *Touches:* architecture.md section 3, roadmap.md section 8, `policy/gate.rego` (refuse when spend exceeds cap).

6. **No named production safety tiers.** NodeZero sells graduated read-only to exploit modes [S8][S7]; Pentera's main buyer friction is change control for live exploitation [S19]. Knight has "exploit class off by default" plus back-off, but no tier a change board can approve in one line.
   *Change:* add `safety_profile: passive | safe_active | exploit` to scope, map every tool profile to a minimum tier, and have the gate refuse calls above the scope's tier. Put the tier in the authorization letter template. *Touches:* roadmap.md section 2 rule 2, architecture.md section 3 (gate step), `templates/rules-of-engagement.md`, `policy/gate.rego`.

7. **No CI mode and no ticketing export.** Strix and Shannon run in GitHub Actions with SARIF and exit codes [S31][S29]; Shannon Pro and NodeZero integrate with Jira [S29][S6]. Knight exports SARIF but has no pipeline entry point.
   *Change:* `knight run --ci` limited to `passive` and `safe_active` tiers, scoped to a diff or a named staging target, non-interactive, exit code on confirmed findings. Add a DefectDojo or Jira exporter through the existing exporter plug-in pattern. *Touches:* architecture.md section 13 (Engagement lifecycle), section 15 (Extensibility), roadmap.md section 9 (`cli.py` commands).

8. **No threat-intel-to-plan workflow.** Picus turns an actor name or report into a runnable simulation in minutes [S23]; NodeZero ships N-day exploits within hours [S5]. Knight mirrors ATT&CK, CTID plans and Atomic Red Team but has no "emulate this actor" entry point, which is what "threat-informed" means to a buyer.
   *Change:* add `knight plan --emulate <ATT&CK group id | CTID plan>`: the planner maps the group's techniques to available lanes, lists the techniques it cannot cover as `unknown`, and builds the plan through the normal decision gate. *Touches:* roadmap.md section 4 step 2, architecture.md section 9 (Knowledge base).

9. **Knight is not callable by other agents.** Pentera, Cymulate and NodeZero now expose MCP servers so a security operations agent can drive them [S11][S20][S6]. Knight's lanes are MCP servers internally, but Knight itself is not.
   *Change:* an operator-facing Knight MCP server with read tools (runs, findings, Joust score) and a `request_plan` tool. Approvals stay WebAuthn-signed outside MCP, so an agent can ask but never approve. *Touches:* architecture.md section 15, section 17 (policy enforcement points).

10. **First-run weight.** NodeZero's self-hosted host draws "friction" complaints [S6]; PentAGI's full stack pulls in Neo4j, ClickHouse, Redis and MinIO [S28]. Knight's design lists Postgres, OPA, Vault, SPIRE, Keycloak, Envoy, nftables and Langfuse.
   *Change:* make single-operator mode one `docker compose up` with Postgres, OPA and the vault's built-in PKI only, everything else opt-in, and add "clean machine to first scout inventory in under 15 minutes" to the M1 exit test. *Touches:* architecture.md section 17 (Single-operator mode), roadmap.md section 10 (M1).

11. **Acronym collision.** Knight uses "EDR" for Engagement Decision Record. Detection engineers read EDR as endpoint detection and response every day, and the Joust reports on EDR products.
    *Change:* rename to "decision record" (file `records/decision.schema.json`). *Touches:* roadmap.md sections 4 and 5, `records/edr.schema.json`.

## Differentiators

Stated as differences in provenance and design among the products reviewed above, not as firsts.

- **Detection scoring inside an open source offensive agent.** BAS vendors score blocked, alerted or missed, but they are closed and, apart from AttackIQ, quote-only [S19]. The open source agents reviewed (Strix, Shannon, PentAGI, PentestGPT, HexStrike) report vulnerabilities and do not score the defender [S31][S29][S28][S27][S45]. Caldera scores detections but is not an LLM agent with a verifier [S24]. Knight's Joust, with bring-your-own detection adapters, joins the two.
- **A scored Defender prediction.** Knight's Defender role predicts which alerts a step should trigger and is graded against what fired. No product reviewed publishes a forecast-then-score loop for its own reasoning; this is a design choice that turns each run into calibration data.
- **The operator judges, and the reasoning is written down.** Burp AT has approval rules [S17] and Nebula has approvals [S48], but Knight records the case for, the case against, and the predicted detections per decision. This matches the 47% hybrid preference in Cobalt's survey [S37].
- **Policy in code with tests, out of process.** Burp AT and XBOW enforce scope outside the model [S17][S4], both closed. Among open source projects, Strix and Nebula document scope controls [S31][S48]; PentAGI and HexStrike document authorization only in prose [S28][S45]. Knight's OPA gate with `conftest` tests, signed per-target approvals, and a kill switch with no model in the path is auditable by anyone.
- **Defense against the target attacking the agent.** CAI's own research showed pentest agents hijacked through prompt injection [S46], and CAI is now archived [S25]. Knight's typed parsing, quarantined reader, taint tracking, per-lane egress allowlist and canary credential are layered so each holds if the one above fails.
- **Evidence chain with basis labels and honest coverage.** Nebula also hashes artifacts and records provenance [S48], so hashing alone is shared. Knight adds `observed / derived / inferred / unknown` on every finding and reports partial coverage as `unknown`, which speaks to the 78% false negative complaint [S37] rather than only the false positive one.
- **Engagement kit and cleanup attestation.** Authorization letter, rules of engagement and a generated cleanup attestation linked to the scope hash. No open source agent reviewed ships these.
- **License.** Apache 2.0 versus Shannon's AGPL-3.0 [S1], which matters to consultancies embedding the tool.

### Complaints Knight could fix

| Complaint | Evidence | Knight feature that answers it |
|---|---|---|
| Invalid findings in AI reports | 18% invalid from best agent in ARTEMIS [S36][S35] | Verifier must reproduce with a second tool; unreproduced findings stay out |
| Missed critical issues | 78% saw critical false negatives [S37] | `unknown` basis for partial coverage instead of "not vulnerable" |
| Unpredictable model cost | $17 quick scan, key suspended [S44] | Budget check, plus gap 5 above |
| Opaque pricing and module sprawl | Quote-only pricing for most BAS and AEV vendors [S19] | Open source, no license tiers |
| Change control burden for live exploitation | Pentera operational risk [S19] | Exploit class off by default, signed per-target approvals, announced source IPs, plus gap 6 |
| Distrust of full autonomy | 9% support full automation [S37] | Operator is always the judge |
| Open source agents used by criminals | HexStrike and Villager cases [S33][S34] | Scope file required, hard lines enforced in the gate and covered by tests |

## Sources

- [S1] GitHub REST API, `repos/{owner}/{repo}` for each project, queried 2026-10-13. Repos: https://github.com/usestrix/strix, https://github.com/KeygraphHQ/shannon, https://github.com/vxcontrol/pentagi, https://github.com/GreyDGL/PentestGPT, https://github.com/0x4m4/hexstrike-ai, https://github.com/aliasrobotics/cai, https://github.com/apache/caldera, https://github.com/berylliumsec/nebula, https://github.com/ipa-lab/hackingBuddyGPT, https://github.com/redcanaryco/atomic-red-team, https://github.com/center-for-threat-informed-defense/adversary_emulation_library
- [S2] XBOW, "XBOW Launches Pentest on Demand": https://xbow.com/news/announcing-xbow-pentest-on-demand-for-security-at-machine-speed
- [S3] CodeAnt, "XBOW Pricing 2026" (third party): https://codeant.ai/blogs/xbow-pricing
- [S4] XBOW, "We Ran 1,060 Autonomous Attacks" (2026-03-02): https://xbow.com/blog/we-ran-1060-autonomous-attacks
- [S5] CodeAnt, "NodeZero Pricing 2026" (third party): https://codeant.ai/blogs/nodezero-pricing
- [S6] CodeAnt, "NodeZero Features: Full Breakdown" (third party, 2026): https://codeant.ai/blogs/nodezero-features
- [S7] Horizon3.ai docs, Attack Configuration: https://docs.horizon3ai.com/portal/features/attack_config/
- [S8] Escape, "Horizon3.ai alternatives in 2026" (third party quoting Horizon3 claims): https://escape.tech/blog/horizon3-alternatives/
- [S9] PortSwigger, AI features (Burp AI) documentation: https://portswigger.net/burp/documentation/desktop/burp-ai
- [S10] Pentera, "Pentera Launches AI Agent for Offensive Security" (Pentera 8): https://pentera.io/press-release/pentera-introduces-adversarial-ai-agent-for-offensive-security-practitioners/
- [S11] Pentera, MCP server press release: https://pentera.io/press-release/pentera-mcp-server-ai-secops-offensive-security-validation/
- [S12] Pentera, AI-native web app pentesting (2026-07-29): https://pentera.io/press-release/pentera-ai-web-app-pentesting/
- [S13] Strobes, "Best AI Pentesting Tools 2026" (third party): https://strobes.co/blog/best-ai-pentesting-tools/
- [S14] AppSecSanta, "RunSybil Review 2026" (third party): https://appsecsanta.com/runsybil
- [S15] API Evangelist RunSybil profile (third party): https://github.com/api-evangelist/runsybil
- [S16] Fortune, RunSybil $40M (2026-03-18): https://fortune.com/2026/03/18/exclusive-ai-cybersecurity-startup-runsybil-founded-by-openais-first-security-hire-raises-40-million-led-by-khosla-ventures/
- [S17] Help Net Security, "PortSwigger introduces Burp AT" (2026-07-30): https://www.helpnetsecurity.com/2026/07/30/portswigger-burp-at/
- [S18] SafeBreach, 2026 State of the Breach report: https://www.businesswire.com/news/home/20260114110227/en/SafeBreach-2026-State-of-the-Breach-Report-Reveals-Never-Before-Seen-Insights-about-Enterprise-Risk-Resilience
- [S19] Deepak Gupta, "Top 5 BAS Tools for 2026" (September 2026, third party): https://guptadeepak.com/tools/top-5-breach-attack-simulation-tools-2026/
- [S20] Cymulate, MCP Server and Claude Plugin (2026-08-27): https://cymulate.com/blog/mcp-server-and-claude-plugin/
- [S21] AttackIQ Flex: https://www.attackiq.com/products/flex/
- [S22] Picus, Autonomous Exposure Validation launch (2026-07-07): https://www.globenewswire.com/news-release/2026/07/07/3323290/0/en/picus-security-launches-autonomous-exposure-validation-platform-for-the-post-mythos-era.html
- [S23] Picus, G2 Summer 2026 blog: https://www.picussecurity.com/resource/blog/picus-number-one-breach-attack-simulation-g2-summer-2026
- [S24] Apache Caldera: https://caldera.apache.org/
- [S25] CAI archive notice (search summary of repo README): https://github.com/aliasrobotics/cai
- [S26] CAI repository README: https://github.com/aliasrobotics/cai
- [S27] PentestGPT README: https://github.com/GreyDGL/PentestGPT
- [S28] PentAGI README: https://github.com/vxcontrol/pentagi
- [S29] Shannon README: https://github.com/KeygraphHQ/shannon
- [S30] Shannon benchmark claim (mirror of README) and overview: https://github.com/IgorOffline/KeygraphHQ-shannon and https://mintlify.wiki/KeygraphHQ/shannon/introduction
- [S31] Strix README: https://github.com/usestrix/strix
- [S32] Strix product page: https://www.strix.ai/ai-pentest-agent
- [S33] The Hacker News, "Threat Actors Weaponize HexStrike AI" (September 2025): https://thehackernews.com/2025/09/threat-actors-weaponize-hexstrike-ai-to.html
- [S34] The Hacker News, "Villager Pen Testing Tool Hits 11,000 PyPI Downloads" (September 2025): https://thehackernews.com/2025/09/ai-powered-villager-pen-testing-tool.html
- [S35] Stingrai, "AI Pentest False Positive Rate: 2026 Reference Table" (third party): https://www.stingrai.io/blog/acceptable-false-positive-rate-autonomous-pentest-2026
- [S36] ARTEMIS study, arXiv 2512.09882: https://arxiv.org/abs/2512.09882
- [S37] Infosecurity Magazine on Cobalt Pulse 2026: https://www.infosecurity-magazine.com/news/trust-ai-vulnerability-scanning/
- [S38] Business Wire, Cobalt 78% false negatives (2026-06-25): https://www.businesswire.com/news/home/20260625230212/en/78-of-Security-Teams-Experience-Critical-False-Negatives-From-Automated-Scanning-Tools-as-AI-Struggles-to-Detect-and-Resolve-Vulnerabilities
- [S39] TechTarget, "Pros and cons of BAS tools": https://www.techtarget.com/searchsecurity/tip/Pros-and-cons-of-breach-and-attack-simulation-tools
- [S40] SecurityWeek, Terra Security $30M: https://www.securityweek.com/terra-security-raises-30-million-for-ai-penetration-testing-platform/
- [S41] BankInfoSecurity, Novee $51.5M: https://www.bankinfosecurity.com/penetration-testing-startup-novee-exits-stealth-515m-a-30547
- [S42] EU-Startups, Hadrian funding (October 2026): https://www.eu-startups.com/2026/10/london-amsterdam-based-hadrian-raises-e35-68-million-to-scale-its-agentic-ai-offensive-security-platform/
- [S43] AppSecSanta, "AI Pentesting Agents 2026" (April 2026) and CM Alliance list: https://appsecsanta.com/research/ai-pentesting-agents-2026 and https://www.cm-alliance.com/cybersecurity-blog/5-top-ai-penetration-testing-companies-in-2026
- [S44] Protego, "Strix AI Pentester: An Honest Review" (2026-07-06, updated 2026-10-11): https://protego.me/blog/strix-ai-pentester-honest-review
- [S45] HexStrike AI README: https://github.com/0x4m4/hexstrike-ai
- [S46] Mayoral-Vilches and Rynning, "Cybersecurity AI: Hacking the AI Hackers via Prompt Injection", arXiv 2508.21669: https://arxiv.org/abs/2508.21669
- [S47] MITRE, "MITRE Contributes Caldera to the Apache Incubator": https://www.mitre.org/news-insights/news-release/mitre-contributes-caldera-apache-incubator-expand-open-cybersecurity
- [S48] Nebula README: https://github.com/berylliumsec/nebula
