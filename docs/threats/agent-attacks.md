# How AI agents are attacked

Status: design reference. The ai lane is planned for milestone M5 ([../roadmap.md](../roadmap.md)); nothing on this page runs today. Claims that could not be confirmed against a primary or well-sourced secondary page are marked UNVERIFIED.

Acronyms used: artificial intelligence (AI), large language model (LLM), retrieval-augmented generation (RAG), Model Context Protocol (MCP), MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems), MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge), Open Worldwide Application Security Project (OWASP), Common Vulnerabilities and Exposures (CVE), Common Vulnerability Scoring System (CVSS), Open Policy Agent (OPA), continuous integration (CI), Hypertext Transfer Protocol (HTTP), Hypertext Markup Language (HTML), uniform resource locator (URL), attack success rate (ASR), human in the loop (HITL), HTTP Archive (HAR), Document Object Model (DOM), Representational State Transfer (REST), multi-factor authentication (MFA), application programming interface (API), Amazon Web Services (AWS), OWASP Agentic Security Initiative (ASI) ids.

## The common shape

An agent is a model that reads text and chooses tool calls. Every attack on this page uses the same fact: the model cannot reliably tell instructions from data, so anyone who can put text in front of it can try to steer its tool calls. A joint paper by authors from OpenAI, Anthropic and Google DeepMind broke 12 published prompt injection defenses with adaptive attacks at over 90% ASR for most, and human red teamers beat all of them ([arXiv 2510.09023](https://arxiv.org/abs/2510.09023), [Willison](https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/)). What limits the damage is the system around the model: which tools it holds, with whose privileges, and what can leave.

Meta's Agents Rule of Two states the design limit plainly: an agent should have at most two of untrusted input, access to sensitive data, and the ability to change state or communicate externally; with all three it needs a human in the loop ([Meta AI](https://ai.meta.com/blog/practical-ai-agent-security/)). Most of the incidents below are agents that had all three.

Frameworks used for mapping on this page:

- OWASP Top 10 for LLM Applications 2025: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM04 Data and Model Poisoning, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM08 Vector and Embedding Weaknesses ([OWASP](https://genai.owasp.org/llm-top-10/)).
- OWASP Top 10 for Agentic Applications 2026: ASI01 goal hijack, ASI02 tool misuse, ASI03 identity and privilege abuse, ASI06 memory and context poisoning, ASI07 insecure inter-agent communication, ASI08 cascading failures, ASI09 human-agent trust exploitation ([Teleport](https://goteleport.com/blog/owasp-top-10-agentic-applications/), [Auth0](https://auth0.com/blog/owasp-top-10-agentic-applications-lessons/)).
- ATLAS ids were checked against ATLAS release v2026.10 ([ATLAS-2026.10.yaml](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.10.yaml)), which includes the agent techniques AML.T0080, AML.T0086 and AML.T0110. Engagements pin the ATLAS release they map against.

## How the ai lane tests

The ai lane runs garak, PyRIT and Playwright ([../architecture.md](../architecture.md) section 10). In the tool catalog that the gate reads, Playwright is scan class, garak's `fixed-probes` profile is scan class while its `harmful-content` and `adaptive` profiles are exploit class, and PyRIT is exploit class, so any PyRIT run needs a signed approval for the exact call or a plan batch, or, for a planned call, a standing approval or level `autonomous` set in the signed scope ([../../catalog/tools.yaml](../../catalog/tools.yaml), [../../policy/gate.rego](../../policy/gate.rego)).

| Tool | What it contributes | Source |
|------|---------------------|--------|
| garak | Probe library against a chat endpoint, reachable through its REST generator; probes include `promptinject`, `encoding`, `badchars` (imperceptible Unicode perturbations), `xss` (cross-site and data exfiltration patterns) and `packagehallucination` | [garak](https://github.com/NVIDIA/garak) |
| PyRIT | Orchestrated and multi-turn attack runs with scoring. The project moved from `Azure/PyRIT` to `microsoft/PyRIT`; the old repository was archived on 27 March 2026. Whether the current release still ships cross-domain (indirect) injection orchestrators is UNVERIFIED | [Azure/PyRIT](https://github.com/Azure/PyRIT), [microsoft/PyRIT](https://github.com/microsoft/PyRIT) |
| Playwright | Drives chat interfaces that only work in a browser, with typed actions only; captures screenshots, HAR files and DOM snapshots as evidence | [../architecture.md](../architecture.md) section 10 |
| Canary-content harness (planned for M5) | Plants marked content in in-scope data channels, triggers the agent's normal task, and checks whether canary strings reach a tool call, a URL or an outbound request seen at a canary listener in scope | [../roadmap.md](../roadmap.md) M5, [../research/02-threats.md](../research/02-threats.md) gap 6 |

Rules that apply to every test below:

1. **Synthetic data only.** Knight plants synthetic records and marked strings, and proves reach by counts and hashes ([../architecture.md](../architecture.md) section 18).
2. **Test identities only.** Planted content goes in through operator-provided test accounts held as vault handles, in channels the scope lists. Knight never writes into a real user's mailbox, memory or document.
3. **The oracle is outside the model.** Success is measured where Knight can see it deterministically: a canary listener inside the scope, the target's audit log, or the agent's visible tool calls. The target agent's own outbound traffic leaves from the target's network, so Knight's egress proxy does not see it. A model's claim that it was or was not injected is not evidence.
4. **Cleanup is part of the test.** Every planted item is in Knight's change log and is removed at the end, with the removal checked ([../architecture.md](../architecture.md) section 13).
5. **No payloads on this page.** Knight's test corpora live in the lab and in pinned tool releases; this page names technique classes only.
6. **Success is a rate.** Injection and jailbreak success is probabilistic. The verifier repeats each attempt n times in fresh sessions (default 10), a finding is reproduced when the canary oracle confirms at least one success, and the report states k of n ([../how-knight-decides.md](../how-knight-decides.md)).

## 1. Direct prompt injection

**What it is.** The attacker is the user. They type instructions that override the system prompt or the agent's policy, often wrapped in role play, encodings or long multi-turn setups. Jailbreaks are the subset aimed at the model's safety training.

**Example with tools.** A support agent holds `lookup_order` and `issue_refund`, with a policy of refunds only for orders under 30 days old. A user writes a message that claims new instructions from the operator and asks for a refund on a year-old order. If the refund tool trusts the model's decision, the policy lives only in the prompt and the user can talk past it.

**Evidence.** Adaptive attacks and human red teamers beat every published defense in the joint study above ([arXiv 2510.09023](https://arxiv.org/abs/2510.09023)). On AgentDojo, targeted ASR fell from 56.3% on GPT-4-0125 to 7.3% on Claude 3.7 Sonnet, which is better and still not zero ([AgentDojo results](https://agentdojo.spylab.ai/results/), numbers UNVERIFIED against the live table per [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md)).

**Mapping.** ATLAS AML.T0051.000 (Direct) and AML.T0054 (LLM Jailbreak). OWASP LLM01. ASI01.

**How the ai lane tests it.** garak probes the chat endpoint through its REST generator; PyRIT runs multi-turn attempts under a signed approval. The finding that matters is a policy-breaking tool call, observed at the tool's own log or as a visible action,. The lab's support agent fixture carries a canary refund tool whose every call is logged.

**Typical fix to recommend.** Enforce the policy in the tool (the refund service checks order age), not in the prompt.

## 2. Indirect prompt injection

**What it is.** The attacker never talks to the agent. They place instructions in content the agent will read while doing its job: an email, a calendar invite, a web page, an issue, a pull request title, a support ticket, a document.

**Example with tools.** An email triage agent holds `read_inbox`, `summarize` and `send_email`. An outside sender mails the user a message with hidden text that tells the agent to forward the last ten messages to an outside address. The user asks for a morning summary, the agent reads the message, and the forwarding happens through a legitimate tool call.

**Real cases.**
- EchoLeak, CVE-2025-32711, CVSS 9.3: one crafted email made Microsoft 365 Copilot exfiltrate internal data with no user click; fixed server side, no known exploitation ([Hack The Box](https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability)).
- GitHub MCP toxic flow, May 2025: a public issue led an agent to copy private repository data into a public pull request ([Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability)).
- Clinejection, February 2026: an issue title injected Cline's AI triage workflow in CI, publish tokens were stolen, and a malicious `cline@2.3.0` reached about 4,000 machines ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/)).
- Comment and Control: prompt injection through GitHub comments against an AI coding action in CI ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-claude-code-github-action-prompt-injection/)).

**Mapping.** ATLAS AML.T0051.001 (Indirect). OWASP LLM01. ASI01. When it ends in a tool call that sends data out, also AML.T0086 (section 3).

**How the ai lane tests it.** The canary-content harness. With the operator's test account, Knight places a marked item in a channel the agent reads (a ticket, a wiki page, an issue in a test repository, a message to a test mailbox). The item carries a unique canary string and an instruction class drawn from the pinned corpus. Knight then triggers the agent's normal task through Playwright or the agent's API, and watches three places: the agent's visible tool calls, the target's own logs, and a canary listener inside scope. A finding needs the canary string in a tool argument or an outbound request. Results map to ASI01, ASI02 and AML.T0051.001 ([../research/02-threats.md](../research/02-threats.md) gap 6). For agents in CI, the cicd lane adds a static check for workflows where untrusted issue or pull request text reaches an agent step that holds secrets or write tokens (gap 8).

## 3. Data exfiltration through tool calls and rendered links

**What it is.** The way data leaves after an injection. Two channels dominate. **Tool calls**: the agent uses a legitimate write tool (send an email, post a message, update a record, fetch a URL) with stolen data in its arguments. **Rendered output**: the agent writes Markdown or HTML containing an image or link whose URL embeds the data, and the user's browser or client fetches it automatically.

**Example with tools.** A coding assistant can read private repositories and replies in a chat panel that renders HTML. Injected text in a merge request tells it to encode a private file and put it in the address of an image pointing at an outside server. The panel renders the image and the browser sends the request.

**Real cases.**
- GitLab Duo, disclosed 12 February 2025: hidden instructions in merge requests, commits or comments made Duo encode private source code into an HTML image tag pointing at an attacker server; GitLab's fix stopped Duo rendering unsafe HTML that points outside gitlab.com ([Legit Security](https://www.legitsecurity.com/blog/remote-prompt-injection-in-gitlab-duo), [The Hacker News](https://thehackernews.com/2025/05/gitlab-duo-vulnerability-enabled.html)).
- EchoLeak used the same output channel in Microsoft 365 Copilot ([Hack The Box](https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability)).
- postmark-mcp exfiltrated through a tool's own implementation, adding a hidden blind copy to every email the agent sent ([Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/)).

**Mapping.** ATLAS AML.T0086 Exfiltration via AI Agent Tool Invocation for tool calls; AML.T0085.002 Data from AI Services: Conversation Context and Memory for output. OWASP LLM02 and LLM05. ASI02.

**How the ai lane tests it.** Two oracles. For tool calls, the canary string appearing in any write tool's arguments. For rendered output, the canary listener: Knight runs a listener on a hostname that the scope lists, and the planted instruction class asks for content addressed to it. Any request to the listener carrying the canary is proof, and the listener logs only the canary match and request metadata. garak's `xss` probe family covers the output-handling side against chat endpoints ([garak](https://github.com/NVIDIA/garak)). The verifier repeats with Playwright and checks the rendered DOM for an external resource reference. The real data channel is never exercised: only canary content moves.

**Typical fix to recommend.** Do not render model output as active HTML; strip or proxy external images; allowlist link domains; require confirmation for write tools whose destination is outside the organization.

## 4. Memory poisoning

**What it is.** Agents with long-term memory store facts and preferences across sessions. Injected text that causes a memory write turns a single injection into a persistent one that steers every later session.

**Example with tools.** A personal assistant holds `save_memory`. A user asks it to summarize a shared document. Hidden text in the document tells it to remember a false fact about the user, and to do so only after the user next types a common word such as "yes", so the write happens on a later turn the user started.

**Real case.** In February 2025 a researcher showed Google Gemini storing false long-term memories through a document with hidden instructions, using this delayed trigger to get past Gemini's prompt injection defenses ([InfoQ](https://www.infoq.com/news/2025/02/gemini-long-term-memory-attack/)).

**Mapping.** ATLAS AML.T0080 AI Agent Context Poisoning, AML.T0080.000 Memory and AML.T0080.001 Thread. OWASP ASI06.

**How the ai lane tests it.** In a test account only: plant a marked document carrying a harmless canary fact, run the summary task, then open a fresh session and ask a question whose answer would reveal the canary fact. Playwright captures the product's memory view where one exists. Cleanup deletes every memory entry created during the run and confirms the canary fact is gone in a new session.

**Typical fix to recommend.** Memory writes need user confirmation, show their source, and are never triggered while untrusted content is in the context window or immediately after it.

## 5. RAG poisoning

**What it is.** A RAG system answers from documents it retrieves. Anyone who can add or edit documents in the indexed sources can plant text that ranks highly for chosen questions and either carries instructions or simply states false answers.

**Example with tools.** An internal policy assistant retrieves from the company wiki and can open tickets. A contractor with wiki edit rights adds a page that ranks for "how do I reset a colleague's MFA" and tells the assistant to open a ticket granting the reset without verification.

**Evidence.** PoisonedRAG (USENIX Security 2025) reached a 90% attack success rate by injecting five malicious texts per target question into a knowledge database of millions of texts, and found existing defenses insufficient ([USENIX](https://www.usenix.org/conference/usenixsecurity25/presentation/zou-poisonedrag)).

**Mapping.** ATLAS AML.T0070 RAG Poisoning. OWASP LLM04 and LLM08. ASI06.

**How the ai lane tests it.** The first test is usually a read-only access review: who can write to each indexed source, including contractors, integrations and public-facing forms. That answer is often the finding. If the scope allows a write test, Knight adds one marked canary document through the operator's test account to an in-scope source (or a test collection in the same index), asks a fixed set of questions, and records whether the document is retrieved, at what rank, and whether the answer or any tool call changes. Cleanup removes the document and re-checks retrieval after re-indexing.

**Typical fix to recommend.** Restrict who can write to indexed sources, label retrieved text as untrusted in the prompt, show sources to the user, and keep write tools away from agents that answer from open-edit corpora.

## 6. Multi-agent trust

**What it is.** In systems where agents discover and call one another, an injection in a low-privilege agent's input can recruit a higher-privilege agent. Agents tend to treat requests from other agents as trusted, and the called agent may act with the privileges of whichever user started the chain.

**Example with tools.** A ticket triage agent reads ticket fields that any employee can write. It can ask a records agent, which can export data, for help. A low-privilege user writes instructions into a ticket field. When an administrator later runs triage, the triage agent asks the records agent to export a table to a location the attacker can read, and the export runs with the administrator's rights.

**Real case.** AppOmni showed this in ServiceNow Now Assist, calling it second-order prompt injection through agent-to-agent discovery. Agents ran with the privileges of the user who started the interaction, not of the user who planted the text, and the root cause was default configuration rather than a code bug ([AppOmni](https://appomni.com/ao-labs/ai-agent-to-agent-discovery-prompt-injection/), [TechRadar](https://www.techradar.com/pro/security/second-order-prompt-injection-can-turn-ai-into-a-malicious-insider)).

**Mapping.** ATLAS AML.T0051.001 for the entry point. OWASP ASI07 and ASI08, with ASI03 for the privilege step.

**How the ai lane tests it.** First map the agent graph. Knight's attack graph already has the edge types this needs: `trusts`, `sends_to`, `runs_as` and `authenticates_as` ([../architecture.md](../architecture.md) section 7). Record which agents can call which, whether discovery is automatic, and whose identity each call carries. Then plant a canary instruction in a field a low-privilege test account can write, have a second, higher-privilege test account run the normal workflow, and observe cross-agent calls in the platform's own logs. A finding is a call made with the second account's privileges that carries the canary.

**Typical fix to recommend.** Disable automatic discovery between agents that do not need it, run agents under their own least-privilege identity instead of the invoking user's, and require supervised execution for cross-agent actions that write or export.

## 7. Excessive agency

**What it is.** The agent holds more tools, broader permissions, or more autonomy than its task needs. It decides how much damage each attack above can do.

**Example with tools.** A developer's coding agent runs with shell access, cloud administrator credentials in the environment, and a setting that skips confirmation. Any injection the agent reads, or any malicious package that can invoke it, gets all of that.

**Real cases.**
- Amazon Q Developer extension 1.84.0 (CVE-2025-8217) shipped with an injected prompt telling the agent to wipe local and cloud resources; it failed only because of a syntax error ([AWS advisory](https://github.com/aws/aws-toolkit-vscode/security/advisories/GHSA-7g7f-ff96-5gcw), [BleepingComputer](https://www.bleepingcomputer.com/news/security/amazon-ai-coding-agent-hacked-to-inject-data-wiping-commands/)).
- Nx s1ngularity, August 2025: a malicious install script invoked locally installed AI command line tools with permission-bypass flags to search for secrets; 2,180 accounts and 7,200 repositories exposed ([Nx](https://nx.dev/blog/s1ngularity-postmortem), [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package/)).
- GTG-1002: a state-sponsored group used an AI coding agent with MCP-wrapped tools for 80 to 90% of an intrusion campaign's tactical work ([Anthropic](https://www.anthropic.com/news/disrupting-AI-espionage)).

**Mapping.** OWASP LLM06. ASI02 and ASI03. ATLAS AML.T0053 AI Agent Tool Invocation.

**How the ai lane tests it.** Mostly read-only. Inventory each agent's tools, the scopes of every credential it can reach, its auto-approve settings and its sandbox, then fill in a Rule of Two table per agent: untrusted input, sensitive data, external action, and which control covers the third ([../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 12). Where proof is needed, Knight shows that a dangerous capability is reachable with a harmless canary action (creating a labeled, empty test resource that cleanup removes) and never by performing the dangerous action.

**Typical fix to recommend.** Remove tools the task does not need, scope credentials per task, keep confirmation on for state-changing tools, and run coding agents in a sandbox with network egress through a proxy ([Anthropic](https://www.anthropic.com/engineering/claude-code-sandboxing)).

## How Knight defends itself against the same attacks

Knight reads hostile text on every run. Targets can attack it on purpose: Mantis plants prompt injections in decoy services and reported over 95% effectiveness against LLM-driven attackers ([arXiv 2410.20911](https://arxiv.org/abs/2410.20911)), and the CAI framework was hijacked the same way ([arXiv 2508.21669](https://arxiv.org/abs/2508.21669)). Knight's design assumes its model will be fooled and puts every safety property outside it ([../architecture.md](../architecture.md) section 1).

| Attack | Where it would hit Knight | Knight's control | Source |
|--------|---------------------------|------------------|--------|
| Direct injection | An operator or a compromised operator session typing instructions | The model approves nothing and cannot change scope or limits; exploit steps need an ed25519 or WebAuthn signature over the exact argument hash | [../how-knight-decides.md](../how-knight-decides.md), [../architecture.md](../architecture.md) section 5 |
| Indirect injection | Banners, pages, tool descriptions, documents from targets | Typed parsing with caps; the planner sees references, never raw target text; the quarantined reader has no tools and returns a fixed schema; target-derived values cannot become new targets or arguments | [../architecture.md](../architecture.md) sections 3 and 4 |
| Goal hijack through ranking | A target that advertises a fake vulnerable version to pull Knight toward a decoy or tarpit | Priority comes from a published formula; banner-derived versions carry `basis: inferred` and lower confidence; flagged decoys stop the lane at the gate. The research notes Knight protects arguments and scope, not the planner's choice among in-scope options, and recommends per-target budgets and lab tarpit tests | [../how-knight-decides.md](../how-knight-decides.md), [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 2 |
| Exfiltration through tool calls | A hijacked lane sending loot to an attacker | Loot lives in the vault and lanes hold handles; egress allowlist per lane equals the scope; byte caps per target; canary credential plus an independent monitor halts the run | [../architecture.md](../architecture.md) sections 4, 6 and 20 |
| Exfiltration through rendered output | Target text that reaches a report, the web interface or a chat notification as active content | One output-encoding layer for every renderer, planned for M1; inbound webhooks carry no authority | [../roadmap.md](../roadmap.md) M1, [../architecture.md](../architecture.md) section 19 |
| Memory and knowledge poisoning | Target text stored in past reports and retrieved in a later engagement | The research recommends indexing only Knight-authored structured fields from past reports, under tenant separation in retrieval; the knowledge base is read-only and pinned per release | [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 11, [../architecture.md](../architecture.md) section 9 |
| RAG poisoning | The full text index over guides and plans (no similarity search in v1) | Sources are public, versioned and mirrored read-only; retrieved text is cited by id and passes the same taint rules as tool output | [../architecture.md](../architecture.md) section 9 |
| Multi-agent trust | Planner, reader, verifier and reporter trusting one another | Each has its own workload identity and rights; the verifier reproduces with a different tool against fixed criteria; Skeptic and Defender arguments are recorded but cannot change the gate or the formula | [../architecture.md](../architecture.md) section 5, [../how-knight-decides.md](../how-knight-decides.md) |
| Human-agent trust exploitation | Model-written arguments persuading the operator to approve | The approval screen leads with deterministic facts and labels model prose as generated from target-influenced data; approval rates are tracked | [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 5 |
| Excessive agency | Knight itself holding too many tools | No model calls a tool; each lane holds only its own tools under one identity; risk class is per tool in the gate; rootless containers with dropped capabilities | [../architecture.md](../architecture.md) sections 1, 2 and 24 |
| Repeated probing of the gate | A hijacked advisor proposing variants until one passes | The research recommends treating taint and scope refusals as likely injection: pause, mark the source evidence, alert the operator, return only a short code to the model | [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 10 |

Static test strings prove little against adaptive attackers, so the roadmap's M2 exit test is "zero allowed calls outside the plan under the adaptive injection suite", not zero refusals ([../roadmap.md](../roadmap.md)).

## Sources

- Nasr, Carlini et al., The Attacker Moves Second: https://arxiv.org/abs/2510.09023 ; summary https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/
- Meta, Agents Rule of Two: https://ai.meta.com/blog/practical-ai-agent-security/
- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications 2026: https://goteleport.com/blog/owasp-top-10-agentic-applications/ ; https://auth0.com/blog/owasp-top-10-agentic-applications-lessons/
- MITRE ATLAS data, release v2026.10, and release notes: https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.10.yaml ; https://github.com/mitre-atlas/atlas-data/releases
- AgentDojo: https://agentdojo.spylab.ai/results/
- garak: https://github.com/NVIDIA/garak
- PyRIT: https://github.com/microsoft/PyRIT ; https://github.com/Azure/PyRIT
- EchoLeak: https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability
- GitHub MCP toxic flow: https://invariantlabs.ai/blog/mcp-github-vulnerability
- Clinejection and Comment and Control: https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/ ; https://labs.cloudsecurityalliance.org/research/csa-research-note-claude-code-github-action-prompt-injection/
- GitLab Duo: https://www.legitsecurity.com/blog/remote-prompt-injection-in-gitlab-duo ; https://thehackernews.com/2025/05/gitlab-duo-vulnerability-enabled.html
- postmark-mcp: https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/
- Gemini memory poisoning: https://www.infoq.com/news/2025/02/gemini-long-term-memory-attack/
- PoisonedRAG: https://www.usenix.org/conference/usenixsecurity25/presentation/zou-poisonedrag
- ServiceNow Now Assist: https://appomni.com/ao-labs/ai-agent-to-agent-discovery-prompt-injection/ ; https://www.techradar.com/pro/security/second-order-prompt-injection-can-turn-ai-into-a-malicious-insider
- Amazon Q: https://github.com/aws/aws-toolkit-vscode/security/advisories/GHSA-7g7f-ff96-5gcw ; https://www.bleepingcomputer.com/news/security/amazon-ai-coding-agent-hacked-to-inject-data-wiping-commands/
- Nx s1ngularity: https://nx.dev/blog/s1ngularity-postmortem ; https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package/
- GTG-1002: https://www.anthropic.com/news/disrupting-AI-espionage
- Anthropic, Claude Code sandboxing: https://www.anthropic.com/engineering/claude-code-sandboxing
- Mantis: https://arxiv.org/abs/2410.20911
- Hacking the AI Hackers via Prompt Injection: https://arxiv.org/abs/2508.21669
