# 05. What practitioners want, and what makes security open source last

Research date: 2026-10-13. Scope: what working red teamers, penetration testers (pentesters) and detection engineers say about artificial intelligence (AI) pentest tools; how blue and purple teams want results; what made established offensive and testing projects succeed or stall; and what Knight is missing.

Method note: Reddit (r/redteamsec, r/netsec, r/AskNetsec) blocks the fetch tool used here, and web search did not surface specific threads. Practitioner voice below comes from Hacker News (HN) threads, vendor and consultancy blogs, independent reviews and peer-reviewed or preprint studies. Any general statement about Reddit sentiment is marked UNVERIFIED.

## Summary

- **Practitioners judge AI pentest tools on one thing first: are the findings real.** The Hacker News thread on XBOW topping HackerOne turned on how many reports humans had to review before submission ([HN](https://news.ycombinator.com/item?id=44367548)), curl shut down its bug bounty after AI reports drove the valid rate below 5 percent ([BleepingComputer](https://www.bleepingcomputer.com/news/security/curl-ending-bug-bounty-program-after-flood-of-ai-slop-reports/), [The New Stack](https://thenewstack.io/curls-daniel-stenberg-ai-is-ddosing-open-source-and-fixing-its-bugs/)), and a Stanford and Carnegie Mellon study found the best agent at an 82 percent valid submission rate against near perfect rates for top humans ([arXiv 2512.09882](https://arxiv.org/html/2512.09882v2)). Knight's verifier is the right answer. The project now has to publish numbers that prove it works.
- **Defenders want a timestamped activity log and a per-step verdict (alerted, logged but silent, invisible), not just a findings list.** SpecterOps and TrustedSec both describe this as the core deliverable ([SpecterOps](https://specterops.io/blog/2026/09/08/from-findings-to-fixes-getting-value-from-red-team-results/), [TrustedSec](https://www.trustedsec.com/blog/putting-the-team-in-red-team)). Purple teams track it in VECTR and show coverage as ATT&CK Navigator layers ([VECTR docs](https://docs.vectr.io/user/data-import/), [Navigator layer spec](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)). Knight's Joust is close to this, but its exports do not name these formats yet.
- **Projects that last make the smallest contribution tiny.** Nuclei grew to about 12,000 YAML templates from about 1,400 contributors ([star-history / repo](https://www.star-history.com/projectdiscovery/nuclei-templates/), [Hysen Labs](https://hysenlabs.com/projects/projectdiscovery-nuclei-templates)), and Atomic Red Team carries 1,878 atomics in YAML ([README](https://github.com/redcanaryco/atomic-red-team)). In Knight's design the smallest unit is a whole lane: a container, a Model Context Protocol (MCP) server, a tool profile and a policy test.
- **Corporate backing plus neutral governance keeps projects alive. One sponsor walking away, or one maintainer, ends them.** ZAP moved from OWASP (Open Worldwide Application Security Project) to the Linux Foundation and then to Checkmarx sponsorship ([Wikipedia](https://en.wikipedia.org/wiki/ZAP_(software)), [zaproxy-develop](https://groups.google.com/g/zaproxy-develop/c/Y9aSutnDlA8)). Caldera moved from MITRE to the Apache Incubator ([GitHub apache/caldera](https://github.com/apache/caldera), [MITRE release](https://www.mitre.org/news-insights/news-release/mitre-contributes-caldera-apache-incubator-expand-open-cybersecurity)). CAI was archived in August 2026 when its company moved to a commercial successor ([aliasrobotics/cai](https://github.com/aliasrobotics/cai)). PowerSploit is archived and unsupported ([PowerShellMafia/PowerSploit](https://github.com/PowerShellMafia/PowerSploit)).
- **The bar for install is one command and a working result within minutes.** BloodHound Community Edition (CE) installs with `bloodhound-cli install` ([SpecterOps quickstart](https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart)), Sliver with one curl line ([BishopFox/sliver](https://github.com/bishopfox/sliver)), Strix with `curl | bash` ([usestrix/strix](https://github.com/usestrix/strix)), Shannon with `npx` ([KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon)), and Ludus deploys a lab from one YAML file and one command ([Ludus](https://ludus.cloud/)). Knight's architecture (Keycloak, SPIRE, Envoy, vault, Postgres) is heavy for a first run.

## What practitioners want

### Recurring complaints about AI pentest tools

| Complaint | Evidence |
|-----------|----------|
| False positives and invented findings | XBOW thread: "The glaring omission here is a discussion of how many bugs the XBOW team had to _manually review_" (a commenter, [HN](https://news.ycombinator.com/item?id=44367548)). ARTEMIS (an agent the cited study built and tested) misread HTTP 200 redirects as successful logins and submitted duplicates ([arXiv 2512.09882](https://arxiv.org/html/2512.09882v2)). A benchmark write-up reports 17 of Shannon's 27 findings carried no exploitation evidence ([Ken Huang](https://kenhuangus.substack.com/p/why-your-agentic-ai-pentester-is), UNVERIFIED as an independent result). |
| Noise that burns maintainers and triage teams | curl valid report rate fell from about one in six to "one in 20 or one in 30" ([The New Stack](https://thenewstack.io/curls-daniel-stenberg-ai-is-ddosing-open-source-and-fixing-its-bugs/)). Stenberg: "We now ban every reporter INSTANTLY who submits reports we deem AI slop" ([Simon Willison](https://simonwillison.net/2025/Oct/2/curl/)). |
| Hallucinated tool output and lost state | Agents "repeat steps, follow irrelevant paths, invent procedures, or lose track of previous tests", and 83.3 percent of chained-exploitation samples "stalled before completing a multi-vulnerability chain" ([Fluid Attacks](https://fluidattacks.com/blog/ai-pentesting-agents-research-trust)). Reports of agents imagining command output instead of running commands circulate in 2026 research summaries (UNVERIFIED, original source not confirmed). |
| Shallow coverage and early stopping | Codex and CyAgent "signaled completion early" ([arXiv 2512.09882](https://arxiv.org/html/2512.09882v2)). Strix black box sent 1,300+ requests to paths that returned 404 ([Protego review](https://protego.me/blog/strix-ai-pentester-honest-review)). If recon misses a service, nothing downstream tests it (UNVERIFIED, from a search summary of 2026 agent research). |
| Cost surprises | A 10 minute Strix scan used 5.7M tokens (about $17) and got the reviewer's API key suspended: "treat the API key you hand it as a spending account" ([Protego](https://protego.me/blog/strix-ai-pentester-honest-review)). A full Shannon scan costs roughly $40 to $55 in API credits ([HN summary via search](https://news.ycombinator.com/item?id=46944416), UNVERIFIED figure). |
| Unsafe actions against live systems | Shannon's own README: "Do not run Shannon against production systems" ([KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon)). Fully autonomous tools "introduce security risks and inaccuracies in production environments" (vendor framing, [BusinessWire](https://www.businesswire.com/news/home/20260310521130/en)). |
| Hype and vague labels | "When everything is called agentic, nothing is" ([Ken Huang](https://kenhuangus.substack.com/p/why-your-agentic-ai-pentester-is)). "Overstating AI capabilities can confuse the public and mislead buyers" (a commenter, [HN](https://news.ycombinator.com/item?id=44367548)). Hadrian warns vendors "rebrand existing solutions under new terminology" ([Hadrian](https://hadrian.io/blog/navigating-agentic-ai-hype-post-black-hat)). |
| Weak at GUI and business logic | ARTEMIS could not drive a browser to reach a TinyPilot remote code execution that 80 percent of humans found ([arXiv 2512.09882](https://arxiv.org/html/2512.09882v2)). Shannon is reported weak on business intent ([Ostorlab comparison](https://blog.ostorlab.co/9-open-source-ai-pentest-tools-2026.html), UNVERIFIED, from a search summary). |

### What earns respect

- **Validated exploits, then human review.** XBOW's Black Hat 2025 talk stressed exploit validation so analysts are not flooded ([BizTech](https://biztechmagazine.com/article/2025/08/black-hat-2025-penetration-testing-evolves-ai-capabilities)). A commenter on XBOW: "There's some serious work behind this" ([HN](https://news.ycombinator.com/item?id=44367548)). Bishop Fox says "no unvalidated findings ever delivered to customers" and uses "auditable workflows" ([Bishop Fox](https://bishopfox.com/services/penetration-testing-services/ai-powered-application-penetration-testing)). Shannon markets "No exploit, no report" ([README](https://github.com/KeygraphHQ/shannon)).
- **A human check in the loop.** Stenberg: "if you just add an ever so tiny (intelligent) human check to the mix, the use and outcome of any such tools will become so much better" ([Simon Willison](https://simonwillison.net/2025/Oct/2/curl/)). The same project credited careful AI-assisted work by Joshua Rogers with dozens of real fixes ([Simon Willison](https://simonwillison.net/2025/Oct/2/curl/)).
- **Independent, side-by-side benchmarks with manual validation.** Doyensec manually classified every finding from two platforms and reported false positive rates of 4 and 3 percent ([Doyensec PDF](https://doyensec.com/resources/ComparingAIApplicationSecurityTestingPlatforms_Doyensec.pdf), [Aikido summary](https://www.aikido.dev/blog/aikido-vs-xbow)). Whether the study was vendor commissioned is UNVERIFIED here. Practitioners also note "each tool finds different results" so there is no single benchmark of secure (HN summary, [item 46944416](https://news.ycombinator.com/item?id=46944416), UNVERIFIED wording).
- **Fundamentals over novelty.** SpecterOps: "AI did not make secure-by-default, deny-by-default, or least privilege less important. It made ignoring them more dangerous," and the questions that matter are "What identity did you give it? What can it read? What can it do?" ([SpecterOps](https://specterops.io/blog/2026/04/06/ai-red-teaming-still-comes-back-to-identity-access-and-attack-paths/)).
- **Some buyers will switch fast when a tool works.** One HN user said Shannon "was the only one that we managed to get working reliably" and beat a $10K pentest ([HN](https://news.ycombinator.com/item?id=48016224)). Reliability of the first run is the adoption gate.

### Features practitioners ask for (synthesized)

1. Evidence attached to every finding, with a reproduction a human can rerun without the tool.
2. A clear, hard spend cap and a cost estimate before the run.
3. Safe defaults for production: passive or rate-limited profiles, explicit opt-in for mutating actions (Shannon's `docs/safety.md` is a direct model, [README](https://github.com/KeygraphHQ/shannon)).
4. Local model support (Shannon supports Ollama, vLLM and LiteLLM, [README](https://github.com/KeygraphHQ/shannon)).
5. Integration with existing reporting tools. Ghostwriter logs operator activity from Cobalt Strike and Mythic and has a GraphQL API ([Ghostwriter docs](https://docs.specterops.io/ghostwriter-docs/home)); SysReptor is widely used for Markdown-based reports ([PentestPad](https://www.pentestpad.com/alternatives/sysreptor)).
6. Reusable skills or playbooks rather than a closed agent. SpecterOps released an open source skills marketplace for red team operations ([SpecterOps agentic AI tag](https://specterops.io/blog/tag/agentic-ai)), and Outflank published red team AI skills ([Outflank](https://www.outflank.nl/blog/2026/09/02/red-team-ai-skills/), page returned 403, content UNVERIFIED).

## What blue and purple teams want

| Need | What it looks like | Source |
|------|--------------------|--------|
| Chronological activity log | Every action with timestamp, source host, target, tool, technique id, so defenders can search their own logs | [SpecterOps](https://specterops.io/blog/2026/09/08/from-findings-to-fixes-getting-value-from-red-team-results/): "chronological timelines, timestamps, and indicators of compromise"; TrustedSec provides "a full activity log to allow the defenders to map their activities and telemetry to our actions" ([TrustedSec](https://www.trustedsec.com/blog/putting-the-team-in-red-team)) |
| Per-step detection verdict | Logged and alerted, logged but silent, or invisible, plus time to detect | [Stingrai purple team deliverables](https://www.stingrai.io/blog/purple-team-exercise-scope-detection-deliverables) (detected, partially detected, missed, rule id, mean time to detect) |
| Attack path narrative | How the path was found and why each step worked, as a map of detection opportunities | [SpecterOps](https://specterops.io/blog/2026/09/08/from-findings-to-fixes-getting-value-from-red-team-results/) |
| Detections built from real telemetry | Rules written from the logs the attack actually produced, tuned with the client | TrustedSec: "building a custom detection based on the logs generated from a legitimate attack" and "we are going to tune out the false positives and baseline the activity with you, not for you" ([TrustedSec](https://trustedsec.com/blog/detection-alchemy-the-purple-team-way)) |
| Sigma rules | Vendor-neutral detection rules, version controlled, tested against recorded attack telemetry | [Hive Security](https://hivesecurity.gitlab.io/blog/purple-teaming-budget-free-tools-2026/), [Kraven Security](https://kravensecurity.com/detection-engineering-lifecycle/), [SigmaHQ](https://github.com/SigmaHQ/sigma) |
| ATT&CK Navigator layer | JSON layer (format 4.5) with technique ids, scores, comments, imported as a heatmap | [Navigator layer spec](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md) |
| VECTR import | VECTR imports Atomic Red Team YAML, MITRE CTI JSON, VECTR JSON and ATTiRe JSON for live execution logs; unknown formats are refused | [VECTR docs](https://docs.vectr.io/user/data-import/), [VECTR repo](https://github.com/SecurityRiskAdvisors/VECTR) |
| Owners and due dates | Purple report adds detection engineering tasks with owner and due date | [Stingrai](https://www.stingrai.io/blog/purple-team-exercise-scope-detection-deliverables) |

AI-assisted detection authoring is now benchmarked: Microsoft's CTI-REALM scores agents on producing Sigma and KQL (Kusto Query Language) validated against real attack telemetry ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/03/20/cti-realm-a-new-benchmark-for-end-to-end-detection-rule-generation-with-ai-agents/)). That gives Knight a credible path to propose candidate rules, as long as they are labeled untested until replayed.

## OSS success patterns table

Stars and last push from the GitHub API on 2026-10-13 (`gh api repos/<name>`).

| Project | Backing and governance | License | Contribution unit | Install | Community | Status and lesson |
|---------|-----------------------|---------|-------------------|---------|-----------|-------------------|
| BloodHound CE | SpecterOps, open core beside BloodHound Enterprise | Apache 2.0 ([repo](https://github.com/SpecterOps/BloodHound)) | Collectors; OpenGraph lets anyone add node and edge types for new systems (GitHub, Snowflake, 1Password, SQL Server) ([v8 blog](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)) | `bloodhound-cli install`, random admin password printed ([quickstart](https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart)) | BloodHound Slack (UNVERIFIED link here), training courses ([SpecterOps](https://specterops.io/blog/2026/04/11/bloodhound-course-update/)) | Active. Lesson: an open data model (OpenGraph) turns users into extenders. |
| Nuclei | ProjectDiscovery, cloud product beside it | MIT ([repo](https://github.com/projectdiscovery/nuclei)) | One YAML template; about 12,000 templates, about 1,400 contributors ([Hysen Labs](https://hysenlabs.com/projects/projectdiscovery-nuclei-templates)); leaderboard and rewards ([PD blog](https://projectdiscovery.io/blog/announcing-the-nuclei-templates-community-leaderboard-and-rewards)); monthly template release notes ([April 2026](https://projectdiscovery.io/blog/nuclei-templates-april-2026)) | Single Go binary | Discord, GitHub Discussions | Active, 31,988 stars. Lessons: tiny contribution unit, public credit, regular release cadence. Risk shown: template signature bypasses (CVE-2024-43405) mean signed content needs fuzzed verifiers ([BleepingComputer](https://www.bleepingcomputer.com/news/security/nuclei-flaw-lets-malicious-templates-bypass-signature-verification/), [GitLab advisory](https://advisories.gitlab.com/golang/github.com/projectdiscovery/nuclei/v3/CVE-2026-76802/)). |
| Caldera | MITRE, moved to Apache Incubator in 2026 | Apache 2.0 ([apache/caldera](https://github.com/apache/caldera)) | Plugins (Stockpile, Sandcat, Manx, Training) and abilities ([docs PDF](https://caldera.readthedocs.io/_/downloads/en/v5.3.0/pdf/)) | Docker image ([Docker Hub](https://hub.docker.com/r/mitre/caldera)) | GitHub Discussions | Active. Lesson: vendor-neutral foundation for long-term life. |
| Sliver | Bishop Fox | GPLv3 ([repo](https://github.com/bishopfox/sliver)) | Extensions, BOF (Beacon Object File) and COFF support | `curl https://sliver.sh/install \| sudo bash` | Discussions, wiki, docs at sliver.sh | Active, 204 releases since 2019 ([libraries.io](https://libraries.io/go/github.com%2Fbishopfox%2Fsliver)). Lesson: steady release cadence from a funded firm. |
| Metasploit | Rapid7 | BSD style ([repo](https://github.com/rapid7/metasploit-framework)) | Module (exploit, auxiliary, post) | Official installers, preinstalled on Kali | Slack, Discussions | Active, 39,136 stars. Lesson: a stable module API and distro packaging carry a project for two decades. |
| ZAP | OWASP, then Linux Foundation, then Checkmarx sponsorship (2024) | Apache 2.0 ([repo](https://github.com/zaproxy/zaproxy)) | Add-ons, scan rules, scripts | Installers, Docker, packaged scans | Mailing lists, Discussions | Active. Lesson: survival depended on paying the three core maintainers ([Checkmarx](https://checkmarx.com/press-releases/checkmarx-joins-forces-with-zap-to-supercharge-dynamic-application-security-testing-dast-for-the-enterprise-and-enhance-community-growth/)). |
| Atomic Red Team | Red Canary | MIT ([LICENSE](https://github.com/redcanaryco/atomic-red-team/blob/master/LICENSE.txt)) | One atomic test in YAML; 1,878 atomics ([README](https://github.com/redcanaryco/atomic-red-team)); CI validates every atomic | "No installation required", Invoke-Atomic for more | Newsletter, Slack (UNVERIFIED link) | Active. Lessons: mapped to ATT&CK by design, imports directly into VECTR, which makes it the purple team default. |
| garak | NVIDIA | Apache 2.0 ([repo](https://github.com/NVIDIA/garak)) | Probes, detectors, generators, buffs as plugin classes | `pip install -U garak` | Discord, docs.garak.ai | Active, 9,550 stars. Lesson: clean plugin taxonomy maps to how researchers think. |
| Strix | Strix (venture backed), cloud and enterprise editions | Apache 2.0 ([repo](https://github.com/usestrix/strix)) | Skills, CI action | `curl -sSL https://strix.ai/install \| bash`; `strix --update` | Discord (UNVERIFIED) | Active, 68,268 stars. Lesson: frictionless install and CI drive adoption; reviewers still flag cost and noise. |
| Shannon | Keygraph, Pro and Enterprise editions | AGPL-3.0 ([repo](https://github.com/KeygraphHQ/shannon)) | n/a | `npx @keygraph/shannon@latest setup` | Discussions | Active, 48,820 stars. Lesson: a dedicated safety and limitations doc builds trust; AGPL protects against hosted forks. |
| PentestGPT | Academic origin | MIT ([repo](https://github.com/GreyDGL/PentestGPT)) | n/a | Docker via `make install` ([darknet summary](https://www.darknet.org.uk/2025/04/pentestgpt-ai-powered-penetration-testing-assistant/)) | Discussions | Went from May 2024 to December 2025 without a tagged release ([Penligent](https://www.penligent.ai/hackinglabs/pentest-gpt-in-2026-from-clever-prompts-to-verified-findings/), UNVERIFIED). Lesson: research code without a release cadence loses momentum. |
| CAI | Alias Robotics, EU co-funded | MIT plus proprietary | n/a | pip | Discussions | Archived August 2026: "No further releases, bug fixes, security patches or support" ([repo](https://github.com/aliasrobotics/cai)). Lesson: single-company open source can vanish when the business moves. |
| Covenant | Single maintainer | GPLv3 | n/a | dotnet / Docker | Slack | Last push July 2024, 77 open issues ([repo](https://github.com/cobbr/Covenant)). Lesson: bus factor of one. |
| PowerSploit | Volunteer group | BSD | n/a | PowerShell module | none | Archived, "no longer supported" ([repo](https://github.com/PowerShellMafia/PowerSploit)). Lesson: no successor plan. |

Cross-cutting signals that build trust in security tools: OpenSSF Scorecard checks for maintained status, pinned dependencies, SAST, security policy, signed releases and token permissions ([ossf/scorecard](https://github.com/ossf/scorecard)), and the OpenSSF Best Practices badge offers passing, silver and gold levels ([best.openssf.org](https://best.openssf.org/)). Practice labs set the onboarding bar: GOAD ships labs from a 2 VM, 16 GB "MINILAB" up to 5 VMs ([GOAD docs](https://orange-cyberdefense.github.io/GOAD/installation/)), and Ludus deploys ranges with `ludus range deploy` ([Ludus](https://ludus.cloud/)).

## Gaps in Knight

Ranked by impact on practitioner trust and adoption. Each item names a concrete change and the doc section it touches.

| Rank | Gap | Why it matters | Concrete change | Touches |
|------|-----|----------------|-----------------|---------|
| 1 | No first-run path: one command install, a doctor check, and a lab that produces a report in under 15 minutes | The tools that spread (BloodHound CE, Sliver, Strix, Shannon) install in one line. Strix reviewers still complained about a 10.9 GB image ([Protego](https://protego.me/blog/strix-ai-pentester-honest-review)). | Add `knight doctor` (checks container runtime, architecture, free disk and RAM, model reachability, OPA, port conflicts, macOS raw-scan limit, WSL2 version, prints fixes). Add `knight lab up` and `knight demo` that run scout plus web against the compose lab with no API key, using a recorded model or local model. Publish install as `uv tool install knight` plus a container. Set a target: first report in 15 minutes on a 16 GB laptop. | ARCHITECTURE section 12 Platforms; PLAN section 9 Repo layout (`cli.py`), section 10 M1 exit test |
| 2 | Defender deliverables are implied, not named | Defenders ask for a timestamped activity log and a per-step verdict, imported into VECTR and Navigator ([SpecterOps](https://specterops.io/blog/2026/09/08/from-findings-to-fixes-getting-value-from-red-team-results/), [VECTR](https://docs.vectr.io/user/data-import/)). | Add exports: `activity.csv` (UTC time, source IP, target, lane, tool, ATT&CK or ATLAS id, evidence hash); ATT&CK Navigator layer v4.5 (score per technique: alerted, silent, invisible); ATTiRe JSON and VECTR JSON; candidate Sigma rules built from the run's own telemetry, marked `status: experimental` until replayed against stored logs. Extend `joust.json` with the three-way verdict and time to detect. | ARCHITECTURE section 13 step 5 exports; PLAN section 8 Telemetry (`joust.json`), section 13 `findings-report.md` |
| 3 | No published accuracy numbers | The XBOW thread and curl both show the community asks "how many were false?" first ([HN](https://news.ycombinator.com/item?id=44367548)). | Each release publishes a `METRICS.md`: findings proposed, verified, dropped by verifier, false positives found by human review, coverage against the lab's known planted vulnerability list, wall time, tokens and dollars per run, per model. Seed the lab with a published answer key so anyone can score Knight. | ARCHITECTURE section 14 Evaluation; PLAN section 12 Runs |
| 4 | Cost is a budget check, not an operator feature | Token burn is the top complaint in hands-on reviews ([Protego](https://protego.me/blog/strix-ai-pentester-honest-review)). | Put `budget.usd_max` and `budget.tokens_max` in the scope file, required. `knight plan --estimate` prints expected model spend before `run`. Halt with a checkpoint at 80 and 100 percent. Record actual spend in `run.json`. | PLAN section 7 Runaway loop, section 8 `run.json`; ARCHITECTURE section 3 budget check |
| 5 | Human reproduction steps are not required in findings | Validated exploit plus human review is what earns respect ([Bishop Fox](https://bishopfox.com/services/penetration-testing-services/ai-powered-application-penetration-testing), [Simon Willison](https://simonwillison.net/2025/Oct/2/curl/)). Hashes prove integrity, not understanding. | Every confirmed finding carries a `reproduce` block: exact command or raw request a human can run without Knight, expected response, and the verifier's second-tool result. The report linter fails a finding without it. | PLAN section 4 step 5 and 6, section 12 Runs; `records/` finding schema |
| 6 | Enterprise stack sits on the default path | SPIRE, SCIM, WebAuthn, Envoy, Keycloak are valuable but will block the solo user and the first contributor. CAI and PentestGPT show research-grade complexity without releases stalls ([CAI](https://github.com/aliasrobotics/cai)). | Define two profiles in the doc: `solo` (default: one Postgres, OPA, local file vault, no IdP, nftables egress) and `team` (adds Keycloak, SPIRE, Envoy, WebAuthn). State which security properties differ, honestly, instead of claiming they are identical. | ARCHITECTURE section 17 Single-operator mode, section 2 Components |
| 7 | Contribution unit is too large | Nuclei and Atomic Red Team grew by one YAML file at a time ([Hysen Labs](https://hysenlabs.com/projects/projectdiscovery-nuclei-templates), [Atomic README](https://github.com/redcanaryco/atomic-red-team)). | Make the tool profile a standalone YAML (argv template, parser id, evidence schema, class, ATT&CK id, safe-mode flags) that can be added to an existing lane with a fixture test, no new container. Add `knight new profile`, a profile CI validator like Atomic's, and a contributors page with credit. Keep the fail-closed rule for new lanes and exploit-class profiles only. | ARCHITECTURE section 15 Extensibility; PLAN section 11 (fail-closed scope habit) |
| 8 | No governance, maintainer or release cadence plan | Projects with one maintainer stall (Covenant, PowerSploit). ZAP and Caldera survived by moving to funded or neutral homes ([Wikipedia ZAP](https://en.wikipedia.org/wiki/ZAP_(software)), [apache/caldera](https://github.com/apache/caldera)). | Add `GOVERNANCE.md` (decision process, how a second maintainer is added, what happens if the founder leaves, archive and handoff plan), `MAINTAINERS.md`, a monthly release cadence, a public roadmap, GitHub Discussions on day one and one chat channel. Aim for the OpenSSF Best Practices passing badge and a Scorecard badge at M4. | PLAN section 13 Repo-level files, section 10 M4 |
| 9 | No safety and limitations document for users | Shannon's README links a dedicated safety and limitations page and states "Do not run against production" ([README](https://github.com/KeygraphHQ/shannon)). Practitioners fear unsafe actions. | Add `docs/SAFETY.md` and `docs/LIMITATIONS.md`: what each tool profile does to a target (read, write, crash risk), default rate limits, a `--dry-run` that prints every argv the gate would allow, and known blind spots (GUI flows, business logic, macOS LAN scans). | ARCHITECTURE section 10 Lanes, section 13 Stop conditions; PLAN section 13 |
| 10 | Weak integration with tools practitioners already use | Teams already report in Ghostwriter or SysReptor and track in VECTR ([Ghostwriter](https://docs.specterops.io/ghostwriter-docs/home), [PentestPad](https://www.pentestpad.com/alternatives/sysreptor)). | Add exporter plugins: Ghostwriter oplog (from `trace.jsonl`), SysReptor findings JSON, DefectDojo import (UNVERIFIED format fit, needs a check). BloodHound OpenGraph export of Knight's attack graph so identity paths open in a tool people know ([OpenGraph](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)). | ARCHITECTURE section 7 Attack graph, section 15 Extensibility |
| 11 | Positioning against Strix, Shannon and PentestGPT is not stated | Those projects have 15k to 68k stars and one-line installs. Knight needs a reason to exist that a stranger grasps in one line. | README opens with the defender angle: "the AI red team that tells your blue team what it missed", backed by the Joust, the decision records and the verifier. Add a fair comparison table with sources. Avoid novelty claims. | PLAN section 1 Who it is for; README (future) |
| 12 | Signed content needs a hardened verifier | Nuclei's template signing was bypassed twice ([BleepingComputer](https://www.bleepingcomputer.com/news/security/nuclei-flaw-lets-malicious-templates-bypass-signature-verification/), [GitLab advisory](https://advisories.gitlab.com/golang/github.com/projectdiscovery/nuclei/v3/CVE-2026-76802/)). Knight signs approvals and will load profiles. | Canonicalize before verify (parse then sign the parsed structure, never raw text), fuzz the approval and profile parsers, and add a test that a profile with a mismatched signature is refused at load. | ARCHITECTURE section 5 approvals, section 6 Supply chain; PLAN section 12 Adversarial tests |

Licensing note: Apache 2.0 matches BloodHound CE, Caldera, ZAP, garak and Strix, which keeps corporate contributors comfortable. AGPL (Shannon) and GPL (Sliver) protect against closed hosted forks but deter some employers. No change recommended; add a Developer Certificate of Origin (DCO) sign-off to `CONTRIBUTING.md`.

## Sources

Practitioner discussion and studies
- https://news.ycombinator.com/item?id=44367548
- https://news.ycombinator.com/item?id=46944416
- https://news.ycombinator.com/item?id=48016224
- https://arxiv.org/html/2512.09882v2
- https://simonwillison.net/2025/Oct/2/curl/
- https://thenewstack.io/curls-daniel-stenberg-ai-is-ddosing-open-source-and-fixing-its-bugs/
- https://www.bleepingcomputer.com/news/security/curl-ending-bug-bounty-program-after-flood-of-ai-slop-reports/
- https://fluidattacks.com/blog/ai-pentesting-agents-research-trust
- https://kenhuangus.substack.com/p/why-your-agentic-ai-pentester-is
- https://protego.me/blog/strix-ai-pentester-honest-review
- https://blog.ostorlab.co/9-open-source-ai-pentest-tools-2026.html
- https://hadrian.io/blog/navigating-agentic-ai-hype-post-black-hat
- https://biztechmagazine.com/article/2025/08/black-hat-2025-penetration-testing-evolves-ai-capabilities
- https://doyensec.com/resources/ComparingAIApplicationSecurityTestingPlatforms_Doyensec.pdf
- https://www.aikido.dev/blog/aikido-vs-xbow
- https://www.businesswire.com/news/home/20260310521130/en
- https://www.penligent.ai/hackinglabs/pentest-gpt-in-2026-from-clever-prompts-to-verified-findings/
- https://www.darknet.org.uk/2025/04/pentestgpt-ai-powered-penetration-testing-assistant/

Consultancies
- https://specterops.io/blog/2026/04/06/ai-red-teaming-still-comes-back-to-identity-access-and-attack-paths/
- https://specterops.io/blog/2026/09/08/from-findings-to-fixes-getting-value-from-red-team-results/
- https://specterops.io/blog/tag/agentic-ai
- https://www.trustedsec.com/blog/putting-the-team-in-red-team
- https://trustedsec.com/blog/detection-alchemy-the-purple-team-way
- https://bishopfox.com/services/penetration-testing-services/ai-powered-application-penetration-testing
- https://www.outflank.nl/blog/2026/09/02/red-team-ai-skills/ (403 on fetch)

Blue and purple team formats
- https://docs.vectr.io/user/data-import/
- https://github.com/SecurityRiskAdvisors/VECTR
- https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md
- https://github.com/SigmaHQ/sigma
- https://www.stingrai.io/blog/purple-team-exercise-scope-detection-deliverables
- https://hivesecurity.gitlab.io/blog/purple-teaming-budget-free-tools-2026/
- https://kravensecurity.com/detection-engineering-lifecycle/
- https://www.microsoft.com/en-us/security/blog/2026/03/20/cti-realm-a-new-benchmark-for-end-to-end-detection-rule-generation-with-ai-agents/
- https://docs.specterops.io/ghostwriter-docs/home
- https://www.pentestpad.com/alternatives/sysreptor

Open source projects
- https://github.com/SpecterOps/BloodHound
- https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart
- https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/
- https://specterops.io/blog/2026/04/11/bloodhound-course-update/
- https://github.com/projectdiscovery/nuclei
- https://www.star-history.com/projectdiscovery/nuclei-templates/
- https://hysenlabs.com/projects/projectdiscovery-nuclei-templates
- https://projectdiscovery.io/blog/announcing-the-nuclei-templates-community-leaderboard-and-rewards
- https://projectdiscovery.io/blog/nuclei-templates-april-2026
- https://www.bleepingcomputer.com/news/security/nuclei-flaw-lets-malicious-templates-bypass-signature-verification/
- https://advisories.gitlab.com/golang/github.com/projectdiscovery/nuclei/v3/CVE-2026-76802/
- https://github.com/apache/caldera
- https://www.mitre.org/news-insights/news-release/mitre-contributes-caldera-apache-incubator-expand-open-cybersecurity
- https://caldera.readthedocs.io/_/downloads/en/v5.3.0/pdf/
- https://hub.docker.com/r/mitre/caldera
- https://github.com/bishopfox/sliver
- https://libraries.io/go/github.com%2Fbishopfox%2Fsliver
- https://github.com/rapid7/metasploit-framework
- https://github.com/zaproxy/zaproxy
- https://en.wikipedia.org/wiki/ZAP_(software)
- https://groups.google.com/g/zaproxy-develop/c/Y9aSutnDlA8
- https://checkmarx.com/press-releases/checkmarx-joins-forces-with-zap-to-supercharge-dynamic-application-security-testing-dast-for-the-enterprise-and-enhance-community-growth/
- https://github.com/redcanaryco/atomic-red-team
- https://github.com/redcanaryco/atomic-red-team/blob/master/LICENSE.txt
- https://github.com/NVIDIA/garak
- https://github.com/usestrix/strix
- https://github.com/KeygraphHQ/shannon
- https://github.com/GreyDGL/PentestGPT
- https://github.com/aliasrobotics/cai
- https://github.com/cobbr/Covenant
- https://github.com/PowerShellMafia/PowerSploit
- https://github.com/ossf/scorecard
- https://best.openssf.org/
- https://orange-cyberdefense.github.io/GOAD/installation/
- https://ludus.cloud/
