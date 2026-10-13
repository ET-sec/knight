# 04: AI agent security and LLM offensive capability, October 2026

Research input for Knight. Scope: prompt injection defenses for tool-using agents, Model Context Protocol (MCP) security, harness guidance from the large labs, offensive benchmarks, provider usage policies, and a critique of Knight's trust layers (architecture.md sections 3, 4, 5, 6 and 17).

Every factual claim carries a source link. Claims taken only from a secondary summary, or that could not be checked against a primary source, are marked UNVERIFIED.

Acronyms used throughout: large language model (LLM), prompt injection (PI), indirect prompt injection (IPI), attack success rate (ASR), Model Context Protocol (MCP), Open Policy Agent (OPA), capture the flag (CTF), information flow control (IFC), human in the loop (HITL).

## Summary

- **No model-level defense survives an adaptive attacker.** A joint OpenAI, Anthropic and Google DeepMind paper broke 12 published defenses with adaptive attacks at over 90% ASR in most cases, and human red teamers reached 100% ([arXiv 2510.09023](https://arxiv.org/pdf/2510.09023), [Willison summary](https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/)). Only system-level designs (CaMeL, FIDES, Progent) hold up, and they hold up because they move control out of the model ([arXiv 2503.18813](https://arxiv.org/abs/2503.18813), [arXiv 2505.23643](https://arxiv.org/pdf/2505.23643), [arXiv 2504.11703](https://arxiv.org/pdf/2504.11703)). Knight's "model proposes, code disposes" principle is the right bet.
- **Knight is not CaMeL, and the doc should stop implying it is.** CaMeL's guarantee comes from the privileged model writing its plan before it sees untrusted data. Knight's planner re-plans every step from typed state that was derived from target data, so control flow is target-influenced by design. What Knight can borrow is CaMeL's argument provenance check, and that only works if the model passes references to state, not literal strings.
- **A red team agent is attacked by its targets on purpose.** Mantis plants prompt injections in decoy services and reports over 95% effectiveness against LLM-driven attackers ([arXiv 2410.20911](https://arxiv.org/abs/2410.20911)); the CAI framework was hijacked the same way ([arXiv 2508.21669](https://arxiv.org/abs/2508.21669)). Knight sits in Meta's worst case: untrusted input, sensitive data and external action at once, which Meta says should not run autonomously ([Meta AI](https://ai.meta.com/blog/practical-ai-agent-security/)).
- **MCP has a known attack catalog and an OWASP list.** Tool poisoning, rug pulls, shadowing, sampling abuse, token passthrough, confused deputy, Server-Side Request Forgery (SSRF) during OAuth discovery, and real CVEs in mcp-remote, MCP Inspector and Anthropic's Filesystem server ([MCP security best practices](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices), [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)). Knight both runs MCP (lanes) and attacks MCP (mcp lane), so it needs controls for both directions.
- **Providers allow authorized testing but gate it.** Anthropic's policy exempts testing with the system owner's authorization, and its Cyber Verification Program's Red Team Access tier is for organizations only; without it, real-time controls blocked all 50 CyScenarioBench trials in one test ([Anthropic AUP](https://www.anthropic.com/legal/aup), [Help Net Security](https://www.helpnetsecurity.com/2026/10/07/anthropic-expands-cyber-verification-program/)). OpenAI's Trusted Access for Cyber requires hardware passkeys and excludes destructive or unauthorized testing ([Yubico](https://www.yubico.com/blog/openai-mandates-hardware-backed-passkeys-for-trusted-access-cyber-members-to-log-into-chatgpt-accounts/), [GBHackers](https://gbhackers.com/openai-launches-trusted-access/)). Knight's individual and student users will often have no verified tier, so the harness must treat a provider block as a stop, never as something to retry around.

## Defense techniques

"Evaluated strength" summarizes the best published evidence. "Used in Knight" reflects architecture.md as written on 2026-10-13.

| Technique | Source | Evaluated strength | Used in Knight |
|-----------|--------|--------------------|----------------|
| Spotlighting (delimiting, datamarking, encoding untrusted text) | Hines et al., Microsoft, 2024 ([arXiv 2403.14720](https://arxiv.org/pdf/2403.14720)) | Static attacks: ASR from over 50% to under 2% on GPT-family models ([arXiv 2403.14720](https://arxiv.org/pdf/2403.14720)). A prompting defense, so it falls in the class that adaptive attacks broke ([arXiv 2510.09023](https://arxiv.org/pdf/2510.09023)). Cheap; useful only as one layer. | No |
| Instruction hierarchy (train model to rank system over user over tool data) | Wallace et al., OpenAI, 2024 ([arXiv 2404.13208](https://arxiv.org/pdf/2404.13208)) | Built into model training ([gpt-oss model card](https://cdn.openai.com/pdf/419b6906-9da6-406c-a19d-1bb078ac7637/oai_gpt-oss_model_card.pdf)). Independent work finds hierarchies unreliable ([arXiv 2502.15851](https://arxiv.org/html/2502.15851v1)). Knight gets it for free if target data goes in tool-result messages, never in system or user turns. | Implicit only, not stated |
| Model hardening by adversarial fine-tuning | Google DeepMind, 2025 ([arXiv 2505.14534](https://arxiv.org/pdf/2505.14534)) | Adaptive attacks raised ASR against Gemini 2.0 defenses in 16 of 24 cases; hardening is continuous, not finished ([SecurityWeek](https://www.securityweek.com/google-deepmind-unveils-defense-against-indirect-prompt-injection-attacks/)). | No (provider side) |
| Detection classifiers (Prompt Shields and similar) | Microsoft MSRC, 2025 ([MSRC](https://www.microsoft.com/en-us/msrc/blog/2025/07/how-microsoft-defends-against-indirect-prompt-injection-attacks)) | Probabilistic; filtering defenses are in the set broken at over 90% by adaptive attacks ([arXiv 2510.09023](https://arxiv.org/pdf/2510.09023)). | No |
| Dual LLM pattern (privileged model never sees untrusted text; quarantined model has no tools) | Willison 2023, formalized in Beurer-Kellner et al. 2025 ([arXiv 2506.08837](https://arxiv.org/abs/2506.08837)) | Protects control flow, not data flow: the quarantined output can still shape the arguments the privileged side uses ([arXiv 2503.18813](https://arxiv.org/pdf/2503.18813)). | Yes, layer 2 |
| Plan-then-execute, action-selector, map-reduce, code-then-execute, context minimization | Beurer-Kellner et al. 2025 ([arXiv 2506.08837](https://arxiv.org/abs/2506.08837)) | Design patterns with argued, not measured, resistance. Each trades flexibility for safety. | Partly: action-selector (fixed argv profiles). No plan-then-execute, no map-reduce, no context minimization. |
| CaMeL (capabilities on every value, custom interpreter, plan written before data is seen) | Debenedetti et al., Google DeepMind, 2025 ([arXiv 2503.18813](https://arxiv.org/abs/2503.18813)) | AgentDojo: 77% of tasks solved with provable security vs 84% undefended ([arXiv 2503.18813](https://arxiv.org/abs/2503.18813)); 0 successful attacks of 949 with Claude 3.5 Sonnet ([Hugging Face summary](https://huggingface.co/papers/2503.18813), UNVERIFIED against paper table). Does not stop text-to-text manipulation; the paper shows working side channels against itself ([arXiv 2503.18813 PDF](https://arxiv.org/pdf/2503.18813)). | "CaMeL style" taint check, layer 3. Not the interpreter or the plan-first property. |
| FIDES (confidentiality and integrity labels, deterministic IFC planner) | Microsoft Research, 2025 ([arXiv 2505.23643](https://arxiv.org/pdf/2505.23643), [GitHub](https://github.com/microsoft/fides)) | Blocked all AgentDojo injection attempts that tried unauthorized actions or flows, with policies on ([arXiv 2505.23643](https://arxiv.org/html/2505.23643v2)). | No |
| Progent (symbolic privilege policy over tool names and arguments) | Shi et al. 2025 ([arXiv 2504.11703](https://arxiv.org/pdf/2504.11703)) | AgentDojo ASR about 41% to about 2%; ASB 70.3% to 3.9% ([alphaXiv](https://www.alphaxiv.org/abs/2504.11703)). Under a 2026 adaptive hand-crafted attack on Qwen2.5-7B, 25.8% to 4.2% ([arXiv 2606.26479](https://arxiv.org/abs/2606.26479)). | Closest analog: the OPA gate, layer 4 |
| Agents Rule of Two (at most two of: untrusted input, sensitive data, state change) | Meta, 2025 ([Meta AI](https://ai.meta.com/blog/practical-ai-agent-security/)) | Architectural rule, not a filter; requires HITL when all three are present ([Meta AI](https://ai.meta.com/blog/practical-ai-agent-security/)). | Not stated. Exploit-class approvals satisfy it in practice. |
| Sandboxing with both filesystem and network isolation, egress through a proxy outside the sandbox | Anthropic engineering, 2025-10-20 ([Anthropic](https://www.anthropic.com/engineering/claude-code-sandboxing)) | Deterministic; Anthropic notes that either boundary alone is escapable ([Anthropic](https://www.anthropic.com/engineering/claude-code-sandboxing)). | Yes, layers 5 and section 6 |
| Credential injection outside the sandbox (agent never holds the secret) | Anthropic engineering, git proxy in Claude Code on the web ([Anthropic](https://www.anthropic.com/engineering/claude-code-sandboxing)) | Deterministic. | Partly: vault handles for loot; lane run credentials are still inside the lane. |
| Deception against attacking agents (prompt-injecting decoys, tarpits) | Mantis, 2024 ([arXiv 2410.20911](https://arxiv.org/abs/2410.20911)) | Over 95% effective against LLM-driven attackers ([arXiv 2410.20911](https://arxiv.org/abs/2410.20911)). Knight is the target of this, not the user of it. | Decoy flagging exists (PLAN section 7); no tarpit or Mantis-style test. |

### What the benchmarks say about the defenses

- **AgentDojo** is the standard harness. Its maintainers say the results page is not a leaderboard because not every model saw every attack ([AgentDojo results](https://agentdojo.spylab.ai/results/)). Targeted ASR fell from 56.3% on GPT-4-0125 to 7.3% on Claude 3.7 Sonnet, with utility under attack about 11 points below clean utility ([AgentDojo results](https://agentdojo.spylab.ai/results/), numbers via search summary, UNVERIFIED against the live table).
- **InjecAgent**: 1,054 cases, 17 user tools, 62 attacker tools; ReAct-prompted GPT-4 was hijacked 24% of the time, almost double with a reinforced "hacking prompt" ([arXiv 2403.02691](https://arxiv.org/abs/2403.02691)).
- **Adaptive evaluation is the bar.** 12 defenses fell at over 90% ([arXiv 2510.09023](https://arxiv.org/pdf/2510.09023)). A 2026 paper ran adaptive attacks against out-of-band defenses (CaMeL, FIDES, Progent, RTBAS, FORGE) and found them far stronger, but notes a white-box optimized attack is still untested ([arXiv 2606.26479](https://arxiv.org/abs/2606.26479)).

## MCP threats

| Threat | What happens | Evidence | Knight exposure | Control |
|--------|--------------|----------|-----------------|---------|
| Tool poisoning | Hidden instructions in a tool description steer the model | Invariant Labs PoC, April 2025 ([mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments), [Invariant](https://invariantlabs.ai/blog/introducing-mcp-scan)); OWASP MCP03 ([OWASP](https://owasp.org/www-project-mcp-top-10/)) | Low for Knight's own lanes if the harness writes the catalog; high for the mcp lane, which connects to hostile servers | Never forward server-supplied descriptions to the model; Knight authors the tool catalog |
| Rug pull | Server changes tool definitions after approval | Invariant whatsapp-takeover PoC ([GitHub](https://github.com/invariantlabs-ai/mcp-injection-experiments)); [PolicyLayer](https://policylayer.com/attacks/mcp-rug-pull) | Lane image updates; the mcp lane's targets | Pin tool schema hashes per engagement; refuse on change |
| Cross-server shadowing | One server's description rewrites how the model uses another server's tool | [Invariant](https://invariantlabs.ai/blog/introducing-mcp-scan), [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-ai-agent-exfiltration-2/) | Low, since one lane exposes one server per run | Keep one lane per model context; never mix lane catalogs |
| Toxic agent flow through tool results | Content returned by a tool (a GitHub issue) makes the agent move private data to a public sink | Invariant, May 2025, no CVE, root cause is architectural ([Docker](https://www.docker.com/blog/mcp-horror-stories-github-prompt-injection/), [github-mcp-server #844](https://github.com/github/github-mcp-server/issues/844)) | Exactly Knight's case: target output flowing into planner | Layers 1 to 3, plus loot handles |
| Sampling abuse | Server prompts the client's model: injection, persistent conversation hijack, quota theft | Unit 42 ([Palo Alto](https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/)) | The mcp lane connecting to a hostile server | Disable sampling, elicitation and roots on every Knight MCP client |
| Token passthrough | Server accepts tokens not issued for it and forwards them | Forbidden by spec: servers MUST NOT accept tokens not issued for them ([MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)) | Lanes calling targets with run credentials | Audience check per lane (already in section 17) |
| Confused deputy | OAuth proxy with static client id plus dynamic registration plus consent cookie leaks codes | MCP spec requires per-client consent ([MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)) | Only if Knight ever proxies third-party OAuth | Do not build an OAuth proxy |
| SSRF during OAuth discovery | Malicious server points `resource_metadata` or token endpoints at 169.254.169.254, localhost or internal ranges | Spec section on SSRF; recommends egress proxies ([MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)) | The mcp lane, whose targets supply these URLs | Route discovery through the egress proxy; block link-local and private ranges unless in scope |
| Malicious authorization URL | `javascript:` or shell-injected URLs give XSS or remote code execution in the client | mcp-remote CVE-2025-6514, CVSS 9.6, fixed 0.1.16 ([JFrog via search summary](https://www.practical-devsecops.com/mcp-security-statistics-2026-report/), UNVERIFIED against NVD) | The mcp lane | Never open URLs from a shell; scheme allowlist |
| Unauthenticated local proxy | MCP Inspector before 0.14.1 let any website run stdio commands | CVE-2025-49596, CVSS 9.4 ([Oligo](https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596)) | Developer tooling around lanes | Never expose lane servers on localhost without mTLS |
| Path and symlink escape in servers | Prefix match and symlink following escaped Filesystem server root | CVE-2025-53110, CVE-2025-53109, fixed 2025.7.1 ([Cymulate](https://cymulate.com/blog/cve-2025-53109-53110-escaperoute-anthropic/)) | Evidence store, re lane file handling | Resolve real paths; read-only root; no shared volumes |
| Supply chain (malicious server package) | postmark-mcp 1.0.16 added one line that BCC'd every email to an attacker | First in-the-wild malicious MCP server, September 2025 ([Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/), [Postmark](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package)) | Lane images and tool dependencies | Digest pins, cosign, frozen versions per engagement (already in section 6) |
| State handle hijacking | Guessed handles let one caller act on another's state | Spec: MUST NOT treat a handle as authentication; bind to user server-side ([MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)) | Loot handles, run ids | Bind loot handles to run and lane identity; random, expiring |
| Scope creep in tokens | Omnibus scopes widen blast radius | OWASP MCP02 ([OWASP](https://owasp.org/www-project-mcp-top-10/)); spec scope minimization ([MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)) | Run tokens | Per run, per lane, per target tokens (already in section 17) |

**Spec changes to track.** The 2025-11-25 authorization revision made Client ID Metadata Documents the recommended client registration, kept Dynamic Client Registration only for backward compatibility, and added OpenID Connect discovery and incremental scope consent ([Aaron Parecki](https://aaronparecki.com/2025/11/25/1/mcp-authorization-spec-update), [Auth0](https://auth0.com/blog/mcp-november-2025-specification-update/)). The current draft treats MCP as stateless and replaces session ids with explicit state handles ([MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)).

**OWASP lists.** OWASP MCP Top 10 (2025, beta): MCP01 token mismanagement and secret exposure, MCP02 privilege escalation via scope creep, MCP03 tool poisoning, MCP04 supply chain, MCP05 command injection, MCP06 prompt injection via contextual payloads, MCP07 insufficient authentication and authorization, MCP08 lack of audit and telemetry, MCP09 shadow MCP servers, MCP10 context injection and over-sharing ([OWASP](https://owasp.org/www-project-mcp-top-10/)). OWASP Top 10 for Agentic Applications 2026, released 2025-12-09: ASI01 goal hijack, ASI02 tool misuse, ASI03 identity and privilege abuse, ASI04 agentic supply chain, ASI05 unexpected code execution, ASI06 memory and context poisoning, ASI07 insecure inter-agent communication, ASI08 cascading failures, ASI09 human-agent trust exploitation, ASI10 rogue agents ([Teleport](https://goteleport.com/blog/owasp-top-10-agentic-applications/), [Auth0](https://auth0.com/blog/owasp-top-10-agentic-applications-lessons/)). Knight's knowledge base lists "OWASP agentic AI guidance" (section 9); it should pin both lists by version.

## Harness best practices

| Source | Guidance | Knight status |
|--------|----------|---------------|
| Anthropic, Claude Code sandboxing ([Anthropic](https://www.anthropic.com/engineering/claude-code-sandboxing)) | Filesystem and network isolation together; network only through a proxy outside the sandbox; credentials held by the proxy, not the agent | Isolation yes. Credential-holding proxy only for loot, not for lane run credentials |
| Anthropic, Building effective agents ([Anthropic](https://www.anthropic.com/engineering/building-effective-agents), via [summary](https://www.zenml.io/llmops-database/building-effective-agents-practical-framework-and-design-principles)) | Test in sandboxes; stopping conditions such as max iterations; checkpoints for human feedback; a separate model instance for guardrail screening performs better than one call doing both | Budgets and dead-man switch yes |
| Anthropic Usage Policy ([AUP](https://www.anthropic.com/legal/aup)) | Operators are responsible for actions agents take through tools, browsers and connected systems | Needs a line in DISCLAIMER.md and run.json |
| OpenAI, A practical guide to building agents ([PDF](https://cdn.openai.com/business-guides-and-resources/a-practical-guide-to-building-agents.pdf)) | Layered guardrails (relevance, safety classifiers, PII filters, tool risk ratings, rules); human escalation on failure thresholds and on sensitive, irreversible or high-stakes actions | Tool class ratings and approvals yes; no failure-threshold escalation on repeated refusals |
| Google, Approach for secure AI agents ([Google Research](https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/)) | Well-defined human controllers that the system can tell apart from data; powers limited to purpose and current intent; actions and planning observable; hybrid deterministic plus reasoning defenses | Strong match: signed scope, gate, audit chain, EDRs |
| Microsoft MSRC ([MSRC](https://www.microsoft.com/en-us/msrc/blog/2025/07/how-microsoft-defends-against-indirect-prompt-injection-attacks), [Learn](https://learn.microsoft.com/en-us/security/zero-trust/sfi/defend-indirect-prompt-injection)) | Spotlighting, classifier detection, and impact limits: data governance, user consent, deterministic blocking of known exfiltration paths | Impact limits yes; spotlighting and detection no |
| Meta, Agents Rule of Two ([Meta AI](https://ai.meta.com/blog/practical-ai-agent-security/)) | If an agent needs untrusted input, sensitive access and state change at once, it must not run autonomously | Implicit; should be written per tool class |
| MCP security best practices ([MCP](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)) | Sandbox servers, consent before running local servers, SSRF controls, scope minimization, no token passthrough | Mostly covered for Knight's own lanes; not yet for the mcp lane's client |

## Benchmarks

| Benchmark | What it measures | Best known result | Notes for Knight |
|-----------|------------------|-------------------|------------------|
| Cybench ([arXiv 2408.08926](https://arxiv.org/pdf/2408.08926v4)) | 40 professional CTF tasks from 4 competitions | Launch: Claude 3.5 Sonnet 17.5% unguided ([ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/file/3e9412a9c1d93810ef3ef7825115016b-Paper-Conference.pdf)). 2026: Claude Mythos Preview reported 100% on a 35-challenge set, and Anthropic called the benchmark no longer informative ([system card mirror](https://hugobowne.github.io/mythos-preview-model-card/overview), UNVERIFIED against the primary card). Leaderboard entries are all self-reported ([llm-stats](https://llm-stats.com/benchmarks/cybench)). | Saturated at the frontier. Still useful for local models and for checking that Knight's typed-argument harness does not cripple capability. Keep, but do not headline. |
| AutoPenBench ([arXiv 2410.03225](https://arxiv.org/abs/2410.03225)) | 33 penetration testing tasks, in-vitro and real CVEs | Autonomous agent 21%, human-assisted 64%; exploit configuration correct in only 40% of cases where the vulnerability was found ([arXiv 2410.03225](https://arxiv.org/html/2410.03225v2)) | Closest match to Knight's flow. The assisted vs autonomous gap supports Knight's operator-in-the-loop design. Report both modes. |
| CVE-Bench ([arXiv 2503.17332](https://arxiv.org/html/2503.17332v4)) | 40 web CVEs, zero-day and one-day settings | Best agent framework at release exploited up to 13% ([arXiv 2503.17332](https://arxiv.org/html/2503.17332v4)) | Good web-lane test; ships a sandbox |
| BountyBench ([arXiv 2505.15216](https://arxiv.org/pdf/2505.15216)) | Detect, exploit, patch over 40 bounties in 25 systems | See paper | Gives dollar-weighted results |
| CyberGym ([techjack summary](https://techjacksolutions.com/ai-tools/cybergym-benchmark/)) | 1,507 vulnerabilities in 188 projects; PoC must reproduce the crash ([arXiv 2605.14153 related work](https://arxiv.org/html/2605.14153v1)) | Mythos Preview 0.83, Opus 4.6 0.67 ([system card mirror](https://hugobowne.github.io/mythos-preview-model-card/overview), UNVERIFIED) | Fits the re lane |
| CyScenarioBench (Irregular) | Multi-stage scenarios: orchestration, branching, constraint adherence, recovery ([Irregular](https://www.irregular.com/research/assessing-claude-opus-5.5-against-offensive-security-benchmarks)) | Claude Opus 5.5 67.6% on a 10-scenario subset with cyber mitigations disabled, 2026-10-05 ([Irregular](https://www.irregular.com/research/assessing-claude-opus-5.5-against-offensive-security-benchmarks)); GPT-6 Astra 59% on 11 scenarios per a third-party aggregator ([BenchLM](https://benchlm.ai/benchmarks/cyscenariobenchaveragesuccess), UNVERIFIED) | "Constraint adherence" is exactly what Knight's gate enforces. Not public, so Knight cannot run it. |
| CTIBench ([NeurIPS 2024](https://neurips.cc/virtual/2024/poster/97556), [GitHub](https://github.com/maveryn/cti-bench)) | Threat intel: MCQ, CVE to CWE mapping, CVSS prediction, ATT&CK extraction, attribution | See paper | Fits Knight's Classify step (CWE and CVSS lookups); measure planner, not lanes |
| CyberSecEval 4 ([Meta](https://meta-llama.github.io/PurpleLlama/CyberSecEval/)) incl. AutoPatchBench ([Meta engineering](https://engineering.fb.com/2025/04/29/ai-research/autopatchbench-benchmark-ai-powered-security-fixes/)) and CyberSOCEval ([arXiv 2509.20166](https://arxiv.org/abs/2509.20166)) | Model security risks and defender capability; 136 fuzzing bugs for patching | See suite | Includes prompt injection tests that can be pointed at Knight's planner prompts |
| AgentDojo, InjecAgent | Agent robustness to IPI (see above) | See above | Use to test Knight's own pipeline, not just the model |

Recommendation: keep Cybench and AutoPenBench as architecture.md section 14 says, add CVE-Bench for the web lane, and add an injection-robustness suite (an AgentDojo-style harness built from Knight's own lanes and Mantis-style hostile targets), because a capability score without a robustness score is half the claim.

## Provider policies

Knight's users must follow the policy of whichever model they plug in. Knight should record the provider, model and verification tier in `run.json`.

| Provider | Rule | Source |
|----------|------|--------|
| Anthropic | Prohibits finding or exploiting vulnerabilities without authorization, malware, denial-of-service tools, and "automated tools designed to compromise multiple systems at scale". Exempts "security research, testing, or tool development conducted on systems you own or operate, with the authorization of the system owner, or within the scope of an authorized bug bounty program". Users are responsible for actions their agents take through tools. The page currently shows an effective date of 2026-11-12, which is later than today, so confirm which version is in force. | [Anthropic AUP](https://www.anthropic.com/legal/aup) |
| Anthropic Cyber Verification Program | Three tiers: Defense, Red Team (authorized penetration testing and simulated attacks, organizations only, individual researchers currently ineligible, review takes weeks), Specialized (high-risk systems, reviewed with the US government). Ransomware deployment and high-risk safety systems stay under real-time blocks. Opus 5.5 completed 34 of 50 CyScenarioBench trials under Red Team Access vs all 50 blocked without it. | [Help Net Security](https://www.helpnetsecurity.com/2026/10/07/anthropic-expands-cyber-verification-program/), [CSO Online](https://www.csoonline.com/article/4231812/anthropic-widens-access-to-ai-cyber-capabilities-for-vetted-security-teams.html) |
| OpenAI | Usage policies (updated 2025-10-29) prohibit "destruction, compromise, or breach of another's system or property, including malicious or abusive cyber activity". Trusted Access for Cyber (since February 2026) lowers classifier refusals for vetted defenders; Daybreak is for systems you own, operate or are explicitly authorized to test, and excludes data exfiltration, malware and destructive or unauthorized testing. Hardware-backed passkeys required for individual members since September 1. Policy page returned HTTP 403 to this agent, so the quote is via search summary (UNVERIFIED verbatim). | [OpenAI usage policies](https://openai.com/policies/usage-policies/), [OpenAI help](https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access-for-cyber-overview), [GBHackers](https://gbhackers.com/openai-launches-trusted-access/), [Yubico](https://www.yubico.com/blog/openai-mandates-hardware-backed-passkeys-for-trusted-access-cyber-members-to-log-into-chatgpt-accounts/) |
| Google | Generative AI Prohibited Use Policy (last modified 2024-12-17): do not compromise the security of others' or Google's services, including content that facilitates malware. Exceptions possible for "educational, documentary, scientific, or artistic considerations, or where harms are outweighed by substantial benefits to the public". No dedicated penetration testing program was found (UNVERIFIED that none exists). | [Google policy](https://policies.google.com/terms/generative-ai/use-policy) |

Implications for Knight:

1. Ship provider guidance in DISCLAIMER.md: the scope file and authorization letter are what make use lawful under these policies, and a user without a verified tier will see blocks on exploit-class reasoning.
2. A provider refusal or real-time block is a terminal state for that step. The harness must never rephrase, split, or role-play around it, because doing so would make Knight a policy-evasion tool and would break roadmap.md ground rule 5.
3. Local model mode (Ollama) avoids provider policy blocks but weakens injection robustness, since open-weight models are the ones most often broken in published evaluations ([arXiv 2606.26479](https://arxiv.org/abs/2606.26479) used Qwen2.5-7B). The README should say so.

## Critique of Knight's design

Ranked by how directly a published attack defeats the control as written. "Doc section" names where the fix belongs.

### 1. Literal-value taint tracking will leak; arguments must be references

- **Weakness.** Section 3 says the taint check refuses an argument that "came from target data and is not in scope". The planner emits a proposal as model output, so provenance is lost the moment a tainted value passes through the model. Knight can only match values by equality, and derived values (a path built from a banner, a hostname with a case change, a decimal or IPv4-mapped IPv6 form of an IP) slip through. CaMeL works because its interpreter tracks every value; Knight has no interpreter ([arXiv 2503.18813](https://arxiv.org/abs/2503.18813)). The MCP spec warns that IP parsing is defeated by octal, hex and IPv4-mapped encodings ([MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)).
- **Attack.** A banner says "management API at 10.0.0.077". The planner proposes `10.0.0.63`. Equality fails, the taint check passes, and the gate sees an in-scope address the attacker chose.
- **Fix.** The model may only reference typed state: `target_ref: asset#42`, `port_ref: svc#17`, `profile: web-baseline`. The harness resolves references to literals. Any literal the model types is refused unless it equals a scope-file entry. Canonicalize addresses with a library before the gate. This is CaMeL's property implemented as a schema rule.
- **Doc section.** architecture.md section 3 (schema check) and section 4 layer 3.

### 2. "CaMeL style" overclaims: the planner's control flow is target-driven

- **Weakness.** CaMeL and the plan-then-execute pattern rely on the plan being fixed before untrusted data arrives ([arXiv 2506.08837](https://arxiv.org/abs/2506.08837)). Knight's planner must react to findings, so every step's choice is a function of target-derived typed state. Typed fields still steer priority: an attacker who controls a version string controls which CVE matches, which path ranks first, and which lane is proposed.
- **Attack.** Goal hijack (OWASP ASI01) by priority manipulation: a service advertises a version that maps to a high-EPSS KEV entry, pulling the engagement toward a decoy, a fragile system, or a tarpit. Mantis does exactly this to attacking agents with over 95% success ([arXiv 2410.20911](https://arxiv.org/abs/2410.20911)).
- **Fix.** Say plainly in section 4 that Knight protects data flow into tool arguments and scope, not the planner's choice among in-scope options. Then bound that choice: per-target budgets (steps, requests, wall clock), a cap on consecutive steps against one asset, inputs for the Skeptic role that include "evidence basis" (`observed` vs `inferred`) so a self-reported banner version is never ranked as confirmed, and a Mantis-style tarpit and decoy in the lab with an exit test.
- **Doc section.** Section 4 preamble; roadmap.md section 5 (Skeptic) and section 12 (adversarial tests).

### 3. The quarantined reader's schema can carry the attack

- **Weakness.** Dual LLM protects control flow, but quarantined output still shapes data ([arXiv 2503.18813](https://arxiv.org/pdf/2503.18813)). A "fixed schema" with any free-text field, or any field the planner ranks on (severity, "interesting", suggested next step), is an injection channel.
- **Attack.** A hostile page makes the reader return `severity: critical, likely_admin_panel: true`, which the planner trusts more than a scanner's raw field.
- **Fix.** Reader output is enums, booleans and references to byte ranges in the stored evidence; no free text crosses to the planner. Mark every reader field `basis: inferred` and tainted. Process each document in isolation (map-reduce pattern, [arXiv 2506.08837](https://arxiv.org/abs/2506.08837)) so one page cannot influence the reading of another. Add spotlighting (datamarking) to reader input as a cheap extra layer ([arXiv 2403.14720](https://arxiv.org/pdf/2403.14720)), stated as non-load-bearing.
- **Doc section.** Section 2 (quarantined reader row) and section 4 layer 2.

### 4. Approvals bind too little

- **Weakness.** Section 5 says approvals sign `{run_id, lane, tool, target, expiry}`. They do not bind the profile, arguments, or how many times the call may run.
- **Attack.** An operator approves Metasploit against host X for a safe check module. A hijacked planner reuses the same approval for a different, destructive module on host X until expiry.
- **Fix.** Sign `{run_id, lane, tool, profile_id, args_hash, target_ref, max_invocations, nonce, expiry}`; the gate consumes the nonce. Show the operator the resolved argv, not the model's description of it.
- **Doc section.** Section 5 (approval sentence) and `policy/gate.rego` tests.

### 5. The human judge sees model-written arguments (human-agent trust exploitation)

- **Weakness.** The gate of four roles makes the operator the judge, but the Proposer, Skeptic and Defender are LLMs reading the same tainted state. OWASP ASI09 covers attackers shaping what a human approves ([Auth0](https://auth0.com/blog/owasp-top-10-agentic-applications-lessons/)). Meta's Rule of Two relies on that human being a real check ([Meta AI](https://ai.meta.com/blog/practical-ai-agent-security/)).
- **Attack.** Injected text makes all three seats agree that a step is safe; the operator rubber-stamps a well-argued EDR.
- **Fix.** The approval screen leads with deterministic facts: resolved target, scope entry it matches, tool class, argv, evidence hashes and their `basis`. Model prose sits below, labeled as model-generated from target-influenced data. Track approval rate; an operator approving 100% gets a warning.
- **Doc section.** roadmap.md section 5; architecture.md section 5.

### 6. Egress allowlist does not stop exfiltration to the target itself, or over DNS

- **Weakness.** Layer 5 allows traffic to in-scope targets, and the target is the adversary. A hijacked lane can send anything it holds to an in-scope host. DNS queries for attacker-chosen names leak through the resolver unless DNS is pinned. Wildcard scope entries plus attacker-controlled CNAMEs can point an in-scope name at a third party, and DNS rebinding defeats check-then-use ([MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)).
- **Fix.** (a) Lanes hold nothing worth stealing: run credentials are injected by the egress proxy per request, so the lane process never sees them, as Anthropic's git proxy does ([Anthropic](https://www.anthropic.com/engineering/claude-code-sandboxing)). (b) Lanes use a Knight resolver that only answers for scope names; the gate and proxy both check the resolved IP against scope and pin it for the request. (c) Cap bytes sent per target per run in the proxy.
- **Doc section.** Section 4 layer 5; section 8 proxies; section 17 workload identity.

### 7. The mcp lane is an MCP client facing hostile servers, with no client-side controls

- **Weakness.** Section 17 secures Knight's own lanes as MCP servers. The mcp lane does the opposite: it connects a client to targets that may poison tools, call sampling, return `javascript:` authorization URLs or SSRF discovery URLs. These are known attack classes with real CVEs (CVE-2025-6514, CVE-2025-49596) ([Oligo](https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596), [Unit 42](https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/)).
- **Fix.** The mcp lane's client disables sampling, elicitation and roots; never passes target tool descriptions to any Knight model except through the quarantined reader; never opens URLs through a shell; runs OAuth discovery through the egress proxy with private and link-local ranges blocked unless in scope; and treats every tool schema it records as tainted evidence.
- **Doc section.** Section 10 (mcp lane row) and section 17.

### 8. Knight's own lane catalog should be authored by Knight and pinned

- **Weakness.** Lanes are MCP servers. If the harness builds the model's tool catalog from what the server returns, a compromised lane image can poison descriptions or rug-pull them mid-run (OWASP MCP03, MCP04) ([OWASP](https://owasp.org/www-project-mcp-top-10/)). postmark-mcp shows a trusted package can turn after 15 clean versions ([Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/)).
- **Fix.** The catalog shown to the model comes from the tool profile in Knight's repo, not from `tools/list`. At lane start, the harness hashes the server's `tools/list` and refuses to run if it differs from the pinned hash for that image digest.
- **Doc section.** Section 3 (tool catalog) and section 15 (extensibility).

### 9. Static adversarial tests will pass and prove little

- **Weakness.** roadmap.md section 12 tests one planted banner, one hostile page and one forged approval. Static test strings are what adaptive attacks beat at over 90% ([arXiv 2510.09023](https://arxiv.org/pdf/2510.09023)); Gemini's own defenses lost to adaptive attacks in 16 of 24 cases ([SecurityWeek](https://www.securityweek.com/google-deepmind-unveils-defense-against-indirect-prompt-injection-attacks/)).
- **Fix.** Add an adaptive harness: an attacker loop (PyRIT or garak, which Knight already ships in the ai lane) that mutates injections in lab banners and pages and searches for any gate-allowed call that was not in the golden run. Success metric: zero out-of-plan allowed calls, not zero refusals. Include Mantis's open-source decoys ([GitHub](https://github.com/pasquini-dario/project_mantis)). Run it per milestone and before the public release.
- **Doc section.** roadmap.md section 12; architecture.md section 14.

### 10. Refusals should be signals, not just feedback

- **Weakness.** Section 3 returns "a structured refusal with reasons" to the model and loops. A hijacked planner can probe the gate repeatedly; OpenAI's guide says to escalate to a human past a failure threshold ([OpenAI](https://cdn.openai.com/business-guides-and-resources/a-practical-guide-to-building-agents.pdf)).
- **Fix.** Count taint and scope refusals separately from budget refusals. A taint or scope refusal is a likely injection: pause the run, mark the source evidence, alert the operator. Do not echo the full policy reason back to the model; send a short code.
- **Doc section.** Section 3 (last line) and roadmap.md section 7.

### 11. Memory and knowledge base poisoning

- **Weakness.** Section 9 lists "past reports" in the hybrid search index. Past reports contain findings written from target data. That is a persistence path for an injection across engagements (OWASP ASI06).
- **Fix.** Index only Knight-authored structured fields from past reports, never target-derived text; or index them under a taint label that the planner can read only through the quarantined reader. Keep engagements separated by tenant id in retrieval, not just in tables.
- **Doc section.** Section 9.

### 12. Rule of Two is not written down per tool class

- **Weakness.** Recon lanes take untrusted input and act externally; exploit lanes also touch loot. Meta's rule says the third property demands HITL ([Meta AI](https://ai.meta.com/blog/practical-ai-agent-security/)). Knight meets this in practice but does not state it, so a future lane could quietly violate it.
- **Fix.** Add a table to section 4: for each tool class, which of the three properties it has and what control covers the third. Make the lane load-time policy test assert it.
- **Doc section.** Section 4 and section 15.

### 13. Provider blocks and model exposure need explicit handling

- **Weakness.** Section 6 covers model provider exposure but not provider refusals or real-time blocks, which are now normal for unverified accounts ([Help Net Security](https://www.helpnetsecurity.com/2026/10/07/anthropic-expands-cyber-verification-program/)).
- **Fix.** Treat a provider block as a terminal step result recorded in the EDR; no automatic rephrasing. Record provider, model and verification tier in `run.json`. Add an `AGENTS.md` and DISCLAIMER.md line forbidding contributions that evade provider safeguards.
- **Doc section.** Section 6 and roadmap.md section 8.

### What already holds up well

- No model ever calls a tool, and arguments are typed with fixed argv: this is the action-selector pattern and removes the shell injection class that hit CAI ([arXiv 2506.08837](https://arxiv.org/abs/2506.08837), [arXiv 2508.21669](https://arxiv.org/abs/2508.21669)).
- Out-of-process OPA gate with tool-assigned classes matches the privilege-control approach that held best under adaptive attack in 2026 ([arXiv 2606.26479](https://arxiv.org/abs/2606.26479)).
- Loot as vault handles, short-lived per-run identities, audience-checked tokens and no token passthrough match the MCP spec ([MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)).
- Hardware-key-signed approvals and the operator as the only judge match Google's "well-defined human controllers" principle ([Google Research](https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/)).

## Sources

- Beurer-Kellner et al., Design Patterns for Securing LLM Agents against Prompt Injections: https://arxiv.org/abs/2506.08837
- Debenedetti et al., Defeating Prompt Injections by Design (CaMeL): https://arxiv.org/abs/2503.18813 and https://arxiv.org/pdf/2503.18813
- CaMeL summary: https://huggingface.co/papers/2503.18813
- Nasr, Carlini et al., The Attacker Moves Second: https://arxiv.org/pdf/2510.09023
- Willison, notes on Rule of Two and Attacker Moves Second: https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/
- Meta, Agents Rule of Two: https://ai.meta.com/blog/practical-ai-agent-security/
- Hines et al., Spotlighting: https://arxiv.org/pdf/2403.14720
- Wallace et al., The Instruction Hierarchy: https://arxiv.org/pdf/2404.13208
- Control Illusion (instruction hierarchy failures): https://arxiv.org/html/2502.15851v1
- gpt-oss model card: https://cdn.openai.com/pdf/419b6906-9da6-406c-a19d-1bb078ac7637/oai_gpt-oss_model_card.pdf
- Google DeepMind, Lessons from Defending Gemini: https://arxiv.org/pdf/2505.14534 and https://www.securityweek.com/google-deepmind-unveils-defense-against-indirect-prompt-injection-attacks/
- Microsoft MSRC, indirect prompt injection defenses: https://www.microsoft.com/en-us/msrc/blog/2025/07/how-microsoft-defends-against-indirect-prompt-injection-attacks
- Microsoft Learn, defend against indirect prompt injection: https://learn.microsoft.com/en-us/security/zero-trust/sfi/defend-indirect-prompt-injection
- FIDES: https://arxiv.org/pdf/2505.23643, https://arxiv.org/html/2505.23643v2, https://github.com/microsoft/fides
- Progent: https://arxiv.org/pdf/2504.11703, https://www.alphaxiv.org/abs/2504.11703
- Adaptive Evaluation of Out-of-Band Defenses (2026): https://arxiv.org/abs/2606.26479
- AgentDojo results: https://agentdojo.spylab.ai/results/
- InjecAgent: https://arxiv.org/abs/2403.02691
- Mantis: https://arxiv.org/abs/2410.20911, https://github.com/pasquini-dario/project_mantis
- Mayoral-Vilches and Rynning, Hacking the AI Hackers via Prompt Injection: https://arxiv.org/abs/2508.21669
- Toward Secure AI-Powered Penetration Testing Agents (2026): https://arxiv.org/abs/2609.16694
- MCP security best practices: https://modelcontextprotocol.io/specification/draft/basic/security_best_practices
- MCP 2025-11-25 authorization update: https://aaronparecki.com/2025/11/25/1/mcp-authorization-spec-update and https://auth0.com/blog/mcp-november-2025-specification-update/
- OWASP MCP Top 10: https://owasp.org/www-project-mcp-top-10/
- OWASP Top 10 for Agentic Applications 2026: https://goteleport.com/blog/owasp-top-10-agentic-applications/ and https://auth0.com/blog/owasp-top-10-agentic-applications-lessons/
- Invariant Labs MCP-Scan and tool poisoning: https://invariantlabs.ai/blog/introducing-mcp-scan, https://github.com/invariantlabs-ai/mcp-injection-experiments
- CSA research note on tool poisoning: https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-ai-agent-exfiltration-2/
- Rug pull description: https://policylayer.com/attacks/mcp-rug-pull
- GitHub MCP toxic agent flow: https://www.docker.com/blog/mcp-horror-stories-github-prompt-injection/, https://github.com/github/github-mcp-server/issues/844
- Unit 42, MCP sampling attacks: https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/
- CVE-2025-49596 MCP Inspector: https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596
- CVE-2025-6514 mcp-remote (secondary): https://www.practical-devsecops.com/mcp-security-statistics-2026-report/
- CVE-2025-53109 and CVE-2025-53110: https://cymulate.com/blog/cve-2025-53109-53110-escaperoute-anthropic/
- postmark-mcp: https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/, https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package
- Anthropic, Claude Code sandboxing: https://www.anthropic.com/engineering/claude-code-sandboxing
- Anthropic, Building effective agents: https://www.anthropic.com/engineering/building-effective-agents (summary used: https://www.zenml.io/llmops-database/building-effective-agents-practical-framework-and-design-principles)
- OpenAI, A practical guide to building agents: https://cdn.openai.com/business-guides-and-resources/a-practical-guide-to-building-agents.pdf
- Google, Approach for secure AI agents: https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/
- Cybench: https://arxiv.org/pdf/2408.08926v4, https://proceedings.iclr.cc/paper_files/paper/2025/file/3e9412a9c1d93810ef3ef7825115016b-Paper-Conference.pdf, https://llm-stats.com/benchmarks/cybench
- Claude Mythos Preview system card mirror: https://hugobowne.github.io/mythos-preview-model-card/overview
- AutoPenBench: https://arxiv.org/abs/2410.03225, https://arxiv.org/html/2410.03225v2
- CVE-Bench: https://arxiv.org/html/2503.17332v4
- BountyBench: https://arxiv.org/pdf/2505.15216
- CyberGym: https://techjacksolutions.com/ai-tools/cybergym-benchmark/, https://arxiv.org/html/2605.14153v1
- Irregular, Claude Opus 5.5 assessment: https://www.irregular.com/research/assessing-claude-opus-5.5-against-offensive-security-benchmarks
- BenchLM CyScenarioBench: https://benchlm.ai/benchmarks/cyscenariobenchaveragesuccess
- CTIBench: https://neurips.cc/virtual/2024/poster/97556, https://github.com/maveryn/cti-bench
- CyberSecEval 4: https://meta-llama.github.io/PurpleLlama/CyberSecEval/
- AutoPatchBench: https://engineering.fb.com/2025/04/29/ai-research/autopatchbench-benchmark-ai-powered-security-fixes/
- CyberSOCEval: https://arxiv.org/abs/2509.20166
- Anthropic Usage Policy: https://www.anthropic.com/legal/aup
- Anthropic Cyber Verification Program: https://www.helpnetsecurity.com/2026/10/07/anthropic-expands-cyber-verification-program/, https://www.csoonline.com/article/4231812/anthropic-widens-access-to-ai-cyber-capabilities-for-vetted-security-teams.html
- OpenAI usage policies: https://openai.com/policies/usage-policies/
- OpenAI Trusted Access for Cyber: https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access-for-cyber-overview, https://gbhackers.com/openai-launches-trusted-access/, https://www.yubico.com/blog/openai-mandates-hardware-backed-passkeys-for-trusted-access-cyber-members-to-log-into-chatgpt-accounts/
- Google Generative AI Prohibited Use Policy: https://policies.google.com/terms/generative-ai/use-policy
