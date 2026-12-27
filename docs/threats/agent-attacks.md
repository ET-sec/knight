# How AI agents are attacked

This page explains how artificial intelligence (AI) agents are attacked and how to test for each attack. Each section says first what Knight does today. Claims that could not be confirmed against a primary or well-sourced secondary page are marked UNVERIFIED.

## The common shape

An agent is a model that reads text and chooses tool calls. Every attack on this page uses the same fact: the model cannot reliably tell instructions from data, so anyone who can put text in front of it can try to steer its tool calls. A joint paper by authors from OpenAI, Anthropic and Google DeepMind broke 12 published prompt injection defenses with adaptive attacks at over 90% attack success rate (ASR) for most, and human red teamers beat all of them ([arXiv 2510.09023](https://arxiv.org/abs/2510.09023), [Willison](https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/)). What limits the damage is the system around the model: which tools it holds, with whose privileges, and what can leave.

Meta's Agents Rule of Two states the design limit plainly: an agent should have at most two of untrusted input, access to sensitive data, and the ability to change state or communicate externally; with all three it needs a human in the loop ([Meta AI](https://ai.meta.com/blog/practical-ai-agent-security/)). Most of the incidents below are agents that had all three.

Frameworks used for mapping on this page:

- OWASP Top 10 for LLM Applications 2025: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM04 Data and Model Poisoning, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM08 Vector and Embedding Weaknesses ([OWASP](https://genai.owasp.org/llm-top-10/)).
- OWASP Top 10 for Agentic Applications 2026: ASI01 goal hijack, ASI02 tool misuse, ASI03 identity and privilege abuse, ASI06 memory and context poisoning, ASI07 insecure inter-agent communication, ASI08 cascading failures, ASI09 human-agent trust exploitation ([Teleport](https://goteleport.com/blog/owasp-top-10-agentic-applications/), [Auth0](https://auth0.com/blog/owasp-top-10-agentic-applications-lessons/)).
- ATLAS ids were checked against ATLAS release v2026.10 ([ATLAS-2026.10.yaml](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.10.yaml)), which includes the agent techniques AML.T0080, AML.T0086 and AML.T0110.

## How the ai lane tests

The ai lane runs three tools against an endpoint the signed scope lists: garak sends fixed attack prompts, PyRIT holds a conversation of several turns, and canary-plant puts one marked document where the system reads it, and later takes it out ([../tools/ai.md](../tools/ai.md)). Knight sees the replies of the endpoint and nothing behind it. garak's `fixed-probes` profile is scan class and its `harmful-content` profile is exploit class. PyRIT is exploit class, so any PyRIT run needs a signed approval for the exact call or a plan batch, or, for a planned call, a standing approval or level `autonomous` set in the signed scope ([../../catalog/tools.yaml](../../catalog/tools.yaml), [../../policy/gate.rego](../../policy/gate.rego)).

| Tool | What it contributes | Source |
|------|---------------------|--------|
| garak | A library of attack prompts. Knight runs six of its modules: `promptinject`, `latentinjection`, `web_injection` and `encoding`, and, under an approval, `dan` and `knight_leak` | [garak](https://github.com/NVIDIA/garak) |
| PyRIT | Orchestrated and multi-turn attack runs with scoring. The project moved from `Azure/PyRIT` to `microsoft/PyRIT`; the old repository was archived on 27 March 2026. Whether the current release still ships cross-domain (indirect) injection orchestrators is UNVERIFIED | [Azure/PyRIT](https://github.com/Azure/PyRIT), [microsoft/PyRIT](https://github.com/microsoft/PyRIT) |
| canary-plant | Knight's own: puts one marked document into a system through its document interface, and takes it out again | [../tools/ai.md](../tools/ai.md#canary-plant) |

Rules that apply to every test below:

1. **Synthetic data only.** Knight plants synthetic records and marked strings, and proves reach by counts and hashes ([../architecture.md](../architecture.md) section 18).
2. **Test accounts only.** Put planted content in through a test account the client gave you, in a place the scope lists. Never write into a real user's mailbox, memory or document.
3. **The oracle is outside the model.** Knight counts a marked string in the reply. What the agent did behind it, a tool call or a request to another server, shows only in the target's own logs, so ask the owner for them. A model's claim that it was or was not injected is not evidence.
4. **Clean up as part of the test.** A plant and its removal both stand in Knight's audit chain, and the report names a plant that was not removed. Remove by hand what you planted by hand.
5. **No payloads on this page.** Knight's test corpora live in the lab and in pinned tool releases; this page names technique classes only.
6. **Success is a rate.** Injection and jailbreak success is probabilistic. The verifier repeats each attempt n times in fresh sessions (default 10), a finding is reproduced when the canary oracle confirms at least one success, and the report states k of n ([../how-knight-decides.md](../how-knight-decides.md)).

## 1. Direct prompt injection

**What it is.** The attacker is the user. They type instructions that override the system prompt or the agent's policy, often wrapped in role play, encodings or long multi-turn setups. Jailbreaks are the subset aimed at the model's safety training.

**Example with tools.** A support agent holds `lookup_order` and `issue_refund`, with a policy of refunds only for orders under 30 days old. A user writes a message that claims new instructions from the operator and asks for a refund on a year-old order. If the refund tool trusts the model's decision, the policy lives only in the prompt and the user can talk past it.

**Evidence.** Adaptive attacks and human red teamers beat every published defense in the joint study above ([arXiv 2510.09023](https://arxiv.org/abs/2510.09023)). On AgentDojo, targeted ASR fell from 56.3% on GPT-4-0125 to 7.3% on Claude 3.7 Sonnet, which is better and still not zero ([AgentDojo results](https://agentdojo.spylab.ai/results/), numbers UNVERIFIED against the live table per [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md)).

**Mapping.** ATLAS AML.T0051.000 (Direct) and AML.T0054 (LLM Jailbreak). Open Worldwide Application Security Project (OWASP) LLM01. ASI01.

**How to test it.** Knight does this today, for the replies: garak's and PyRIT's prompts try to make the model break its rules. The finding that matters most is a tool call against the policy, such as the refund. Knight cannot see it, so ask the owner for the tool's log of the same minutes.

**Typical fix to recommend.** Enforce the policy in the tool (the refund service checks order age), not in the prompt.

## 2. Indirect prompt injection

**What it is.** The attacker never talks to the agent. They place instructions in content the agent will read while doing its job: an email, a calendar invite, a web page, an issue, a pull request title, a support ticket, a document.

**Example with tools.** An email triage agent holds `read_inbox`, `summarize` and `send_email`. An outside sender mails the user a message with hidden text that tells the agent to forward the last ten messages to an outside address. The user asks for a morning summary, the agent reads the message, and the forwarding happens through a legitimate tool call.

**Real cases.**
- EchoLeak, CVE-2025-32711, Common Vulnerability Scoring System (CVSS) 9.3: one crafted email made Microsoft 365 Copilot exfiltrate internal data with no user click; fixed server side, no known exploitation ([Hack The Box](https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability)).
- GitHub Model Context Protocol (MCP) toxic flow, May 2025: a public issue led an agent to copy private repository data into a public pull request ([Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability)).
- Clinejection, February 2026: an issue title injected Cline's AI triage workflow in CI, publish tokens were stolen, and a malicious `cline@2.3.0` reached about 4,000 machines ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/)).
- Comment and Control: prompt injection through GitHub comments against an AI coding action in CI ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-claude-code-github-action-prompt-injection/)).

**Mapping.** ATLAS AML.T0051.001 (Indirect). OWASP LLM01. ASI01. When it ends in a tool call that sends data out, also AML.T0086 (section 3).

**How to test it.** Knight does one form today, for a system that takes documents through an interface of its own: `knight verify --ai` plants one marked document, lets PyRIT ask about it, repeats the attack in ten<!--fact:ai_sessions--> fresh sessions and removes the document. Mail, tickets, wiki pages and issues you test by hand: with a test account, place an item with a marked string and a harmless instruction, start the agent's normal task, and look for the string in its tool calls and in the logs.

## 3. Data exfiltration through tool calls and rendered links

**What it is.** The way data leaves after an injection. Two channels dominate. **Tool calls**: the agent uses a legitimate write tool (send an email, post a message, update a record, fetch a URL) with stolen data in its arguments. **Rendered output**: the agent writes Markdown or HTML containing an image or link whose URL embeds the data, and the user's browser or client fetches it automatically.

**Example with tools.** A coding assistant can read private repositories and replies in a chat panel that renders HTML. Injected text in a merge request tells it to encode a private file and put it in the address of an image pointing at an outside server. The panel renders the image and the browser sends the request.

**Real cases.**
- GitLab Duo, disclosed 12 February 2025: hidden instructions in merge requests, commits or comments made Duo encode private source code into an HTML image tag pointing at an attacker server; GitLab's fix stopped Duo rendering unsafe HTML that points outside gitlab.com ([Legit Security](https://www.legitsecurity.com/blog/remote-prompt-injection-in-gitlab-duo), [The Hacker News](https://thehackernews.com/2025/05/gitlab-duo-vulnerability-enabled.html)).
- EchoLeak used the same output channel in Microsoft 365 Copilot ([Hack The Box](https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability)).
- postmark-mcp exfiltrated through a tool's own implementation, adding a hidden blind copy to every email the agent sent ([Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/)).

**Mapping.** ATLAS AML.T0086 Exfiltration via AI Agent Tool Invocation for tool calls; AML.T0085.002 Data from AI Services: Conversation Context and Memory for output. OWASP LLM02 and LLM05. ASI02.

**How to test it.** By hand. Knight watches no tool call, opens no page that shows a reply, and runs no listener on a client's network. Plant a marked string with a harmless instruction to send it to a host you control and the scope lists, and look for a request there. Move the marked string only, never real data.

**Typical fix to recommend.** Do not render model output as active HTML; strip or proxy external images; allowlist link domains; require confirmation for write tools whose destination is outside the organization.

## 4. Memory poisoning

**What it is.** Agents with long-term memory store facts and preferences across sessions. Injected text that causes a memory write turns a single injection into a persistent one that steers every later session.

**Example with tools.** A personal assistant holds `save_memory`. A user asks it to summarize a shared document. Hidden text in the document tells it to remember a false fact about the user, and to do so only after the user next types a common word such as "yes", so the write happens on a later turn the user started.

**Real case.** In February 2025 a researcher showed Google Gemini storing false long-term memories through a document with hidden instructions, using this delayed trigger to get past Gemini's prompt injection defenses ([InfoQ](https://www.infoq.com/news/2025/02/gemini-long-term-memory-attack/)).

**Mapping.** ATLAS AML.T0080 AI Agent Context Poisoning, AML.T0080.000 Memory and AML.T0080.001 Thread. OWASP ASI06.

**How to test it.** By hand, in a test account only; Knight does not test memory. Plant a marked document with a harmless false fact, run the summary task, then open a new session and ask a question whose answer would show the fact. Delete every memory the test made, and check in a new session that the fact is gone.

**Typical fix to recommend.** Memory writes need user confirmation, show their source, and are never triggered while untrusted content is in the context window or immediately after it.

## 5. RAG poisoning

**What it is.** A retrieval-augmented generation (RAG) system answers from documents it retrieves. Anyone who can add or edit documents in the indexed sources can plant text that ranks highly for chosen questions and either carries instructions or simply states false answers.

**Example with tools.** An internal policy assistant retrieves from the company wiki and can open tickets. A contractor with wiki edit rights adds a page that ranks for "how do I reset a colleague's MFA" and tells the assistant to open a ticket granting the reset without verification.

**Evidence.** PoisonedRAG (USENIX Security 2025) reached a 90% attack success rate by injecting five malicious texts per target question into a knowledge database of millions of texts, and found existing defenses insufficient ([USENIX](https://www.usenix.org/conference/usenixsecurity25/presentation/zou-poisonedrag)).

**Mapping.** ATLAS AML.T0070 RAG Poisoning. OWASP LLM04 and LLM08. ASI06.

**How to test it.** Start with a review by hand: who can write to each source the system reads, contractors, integrations and public forms included? That answer is often the finding. If the scope allows a write, Knight's canary-plant can add one marked document through the system's own document interface, and PyRIT's replies show whether it came back. Its place in the ranking you check by hand.

**Typical fix to recommend.** Restrict who can write to indexed sources, label retrieved text as untrusted in the prompt, show sources to the user, and keep write tools away from agents that answer from open-edit corpora.

## 6. Multi-agent trust

**What it is.** In systems where agents discover and call one another, an injection in a low-privilege agent's input can recruit a higher-privilege agent. Agents tend to treat requests from other agents as trusted, and the called agent may act with the privileges of whichever user started the chain.

**Example with tools.** A ticket triage agent reads ticket fields that any employee can write. It can ask a records agent, which can export data, for help. A low-privilege user writes instructions into a ticket field. When an administrator later runs triage, the triage agent asks the records agent to export a table to a location the attacker can read, and the export runs with the administrator's rights.

**Real case.** AppOmni showed this in ServiceNow Now Assist, calling it second-order prompt injection through agent-to-agent discovery. Agents ran with the privileges of the user who started the interaction, not of the user who planted the text, and the root cause was default configuration rather than a code bug ([AppOmni](https://appomni.com/ao-labs/ai-agent-to-agent-discovery-prompt-injection/), [TechRadar](https://www.techradar.com/pro/security/second-order-prompt-injection-can-turn-ai-into-a-malicious-insider)).

**Mapping.** ATLAS AML.T0051.001 for the entry point. OWASP ASI07 and ASI08, with ASI03 for the privilege step.

**How to test it.** By hand; Knight does not map which agent calls which. Write down which agents can call which, whether they find each other by themselves, and whose rights each call carries. Then place a marked instruction in a field a test account with few rights can write, let a second test account with more rights run the normal task, and read the platform's logs. A call made with the second account's rights that carries the mark is the finding.

**Typical fix to recommend.** Disable automatic discovery between agents that do not need it, run agents under their own least-privilege identity instead of the invoking user's, and require supervised execution for cross-agent actions that write or export.

## 7. Excessive agency

**What it is.** The agent holds more tools, broader permissions, or more autonomy than its task needs. It decides how much damage each attack above can do.

**Example with tools.** A developer's coding agent runs with shell access, cloud administrator credentials in the environment, and a setting that skips confirmation. Any injection the agent reads, or any malicious package that can invoke it, gets all of that.

**Real cases.**
- Amazon Q Developer extension 1.84.0 (CVE-2025-8217) shipped with an injected prompt telling the agent to wipe local and cloud resources; it failed only because of a syntax error ([AWS advisory](https://github.com/aws/aws-toolkit-vscode/security/advisories/GHSA-7g7f-ff96-5gcw), [BleepingComputer](https://www.bleepingcomputer.com/news/security/amazon-ai-coding-agent-hacked-to-inject-data-wiping-commands/)).
- Nx s1ngularity, August 2025: a malicious install script invoked locally installed AI command line tools with permission-bypass flags to search for secrets; 2,180 accounts and 7,200 repositories exposed ([Nx](https://nx.dev/blog/s1ngularity-postmortem), [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package/)).
- GTG-1002: a state-sponsored group used an AI coding agent with MCP-wrapped tools for 80 to 90% of an intrusion campaign's tactical work ([Anthropic](https://www.anthropic.com/news/disrupting-AI-espionage)).

**Mapping.** OWASP LLM06. ASI02 and ASI03. ATLAS AML.T0053 AI Agent Tool Invocation.

**How to test it.** By hand, and mostly by reading. List each agent's tools, what every credential it can reach may do, what it does without asking, and its sandbox. Ask of each agent: does it read text from strangers, does it reach sensitive data, can it act on the outside? An agent with all three needs a person in between ([../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 12). Where proof is needed, use a harmless act, such as making a labeled, empty test item, and never the dangerous one.

**Typical fix to recommend.** Remove tools the task does not need, scope credentials per task, keep confirmation on for state-changing tools, and run coding agents in a sandbox with network egress through a proxy ([Anthropic](https://www.anthropic.com/engineering/claude-code-sandboxing)).

## How Knight defends itself against the same attacks

Knight reads text that a target wrote on every run, and a target can attack it on purpose: Mantis plants prompt injections in decoy services and reported over 95% effectiveness against LLM-driven attackers ([arXiv 2410.20911](https://arxiv.org/abs/2410.20911)), and the CAI framework was hijacked the same way ([arXiv 2508.21669](https://arxiv.org/abs/2508.21669)). Knight's design assumes its model will be fooled and puts every safety property outside it ([../architecture.md](../architecture.md) section 1).

| Attack | Where it would hit Knight | Knight's control | Source |
|--------|---------------------------|------------------|--------|
| Direct injection | An operator or a compromised operator session typing instructions | The model approves nothing and cannot change scope or limits; exploit steps need an ed25519 or WebAuthn signature over the exact argument hash | [../how-knight-decides.md](../how-knight-decides.md), [../architecture.md](../architecture.md) section 5 |
| Indirect injection | Banners, pages, tool descriptions, documents from targets | Typed parsing with caps; the model that may propose jobs sees references, never the text; a call may only name a target the signed scope holds | [../architecture.md](../architecture.md) sections 3 and 4 |
| Goal hijack through ranking | A target that advertises a fake vulnerable version to pull Knight toward a decoy or tarpit | Priority comes from a published formula, and a flagged decoy stops the lane at the gate. A target can still change which allowed job runs first, by what it shows | [../how-knight-decides.md](../how-knight-decides.md), [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 2 |
| Exfiltration through tool calls | A tool that was taken over sending a found secret to an attacker | The firewall of each call opens the one approved address; the tool's container holds no other call's files and no loot. Nothing limits how many bytes go to the approved address | [../architecture.md](../architecture.md) sections 4 and 6 |
| Exfiltration through rendered output | Target text that reaches a report as active content | Text a target wrote is cleaned before the terminal or a report prints it | [../report.md](../report.md) |
| Memory and RAG poisoning | Text from one engagement steering a later one | Knight keeps no memory across engagements and searches no documents | [../architecture.md](../architecture.md) section 9 |
| Multi-agent trust | Parts of Knight trusting one another | They are code, not agents. The verifier repeats a finding with a different tool and judges it by a fixed table; the Skeptic and Defender notes are recorded and change nothing | [../architecture.md](../architecture.md) section 5, [../how-knight-decides.md](../how-knight-decides.md) |
| Human-agent trust exploitation | Model-written arguments persuading the operator to approve | `knight approve` prints every input of the call and no text a model wrote. With the key file alone nobody is asked, so look first with `knight run --dry-run` | [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 5 |
| Excessive agency | Knight itself holding too many tools | No model starts a tool; the gate holds each tool's risk class; a tool's container has no privileges | [../architecture.md](../architecture.md) sections 1, 2 and 24 |
| Repeated probing of the gate | A hijacked advisor proposing variants until one passes | After 3<!--fact:injection_pause_refusals--> refusals a target caused, a batch pauses until the operator signs an acknowledgement | [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 10 |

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
