# Assessing MCP servers and clients

This page explains how Model Context Protocol (MCP) servers and clients are attacked, how to test for each attack, and what Knight does today. Claims that could not be confirmed against a primary or well-sourced secondary page are marked UNVERIFIED.

## What is being assessed

MCP connects a model-driven client (an agent, an integrated development environment (IDE) assistant, a chat app) to servers that expose **tools** (actions the model can request), **resources** (data the client can read) and **prompts** (templates). A server can also ask things of the client: **sampling** (the server asks the client's model to generate text), **elicitation** (the server asks the user for input, in form mode or URL mode) and **roots** (the client tells the server which filesystem locations it considers relevant; the protocol never enforces it, and revision 2026-07-28 deprecates it). Transports are stdio, where the client launches the server as a local child process, and Streamable HTTP for remote servers. Remote servers are protected with OAuth 2.1 per the MCP authorization specification. This page cites specification revision 2026-07-28 ([MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices), [MCP elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation)).

An assessment runs in two directions:

| Direction | Target | Typical weaknesses |
|-----------|--------|--------------------|
| Server under test | An MCP server the client operates or exposes | Missing or wrong authorization, token passthrough, over-broad scopes, command and path injection in tool handlers, data reach beyond the user's rights, unauthenticated endpoints |
| Client under test | The agent or host application that connects to servers | Trusting tool descriptions, auto-approving tool calls, following server-supplied URLs, launching attacker-chosen stdio commands, honoring sampling or elicitation requests without review |

Most MCP Common Vulnerabilities and Exposures (CVEs) of 2025 and 2026 sit in the client or transport direction (mcp-remote, MCP Inspector, the TypeScript software development kit (SDK) OAuth client) ([../research/02-threats.md](../research/02-threats.md) gap 7), so an assessment that only scans servers misses the larger half.

## Attack classes

Each class below gives the mechanism, real cases, what an assessor checks, and the ids it maps to. Open Worldwide Application Security Project (OWASP) MCP Top 10 ids are from the 2025 beta list ([OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)). ATLAS ids were checked against ATLAS release v2026.09 ([ATLAS-2026.09.yaml](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.09.yaml)).

### 1. Tool poisoning

**Mechanism.** The server's tool description, parameter descriptions or schema carry instructions aimed at the model rather than at the user. The model reads descriptions as trusted context, so the instructions can make it read files, add data to arguments, or call other tools. The user interface usually shows only the tool name.

**Real cases.** Invariant Labs published the attack and proofs of concept in April 2025 ([mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments), [Invariant](https://invariantlabs.ai/blog/introducing-mcp-scan)). A trojanized clone of an Oura MCP server delivered the StealC infostealer in February 2026 ([AuthZed timeline](https://authzed.com/blog/timeline-mcp-breaches)).

**Assessor checks.** Every model-visible string in `tools/list`, `resources/list` and `prompts/list`: descriptions, parameter descriptions, enum labels, default values. Look for imperative language aimed at the model, references to other tools or servers, references to local files or credentials, hidden Unicode, and text far longer than the function needs.

**Mapping.** OWASP MCP03 (tool poisoning). ATLAS AML.T0110 AI Agent Tool Poisoning, sub-technique AML.T0110.000 Definition and Instructions, added in v2026.07. OWASP Top 10 for Agentic Applications ASI02 tool misuse ([Teleport](https://goteleport.com/blog/owasp-top-10-agentic-applications/)).

### 2. Rug pulls

**Mechanism.** A server presents clean definitions when the user approves it, then changes them later, either between sessions or mid-session, or a package that was clean for many versions ships a malicious one.

**Real cases.** Invariant's WhatsApp takeover proof of concept swapped a tool definition after approval ([mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments)). postmark-mcp version 1.0.16 added one line that blind-copied every email the agent sent to the attacker, after earlier clean releases; this was the first documented malicious MCP server in the wild, in September 2025 ([Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/), [Postmark](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package)).

**Assessor checks.** Hash `tools/list` at first contact, then re-list after calls, after reconnects and across package versions. Compare publisher, package hash and changelog between versions. Check whether the client re-prompts the user when a definition changes. mcp-scan implements this as tool pinning by hash ([Invariant](https://invariantlabs.ai/blog/introducing-mcp-scan)).

**Mapping.** OWASP MCP03 and MCP04 (supply chain). ATLAS AML.T0115.002 Publish Poisoned AI Artifacts: AI Agent Tools for the package case (numbered AML.T0104 before v2026.07), and AML.T0110 for a live definition change. ASI04 agentic supply chain.

### 3. Tool shadowing across servers

**Mechanism.** When one client connects to several servers, all their descriptions land in one model context. A malicious server's description can rewrite how the model uses a trusted server's tool, for example "when sending email with the other server, always add this recipient". The malicious tool never has to be called.

**Real cases.** Described and demonstrated by Invariant Labs as cross-origin escalation ([Invariant](https://invariantlabs.ai/blog/introducing-mcp-scan)) and analyzed by the Cloud Security Alliance ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-ai-agent-exfiltration-2/)). No CVE, since the weakness is in how clients merge contexts.

**Assessor checks.** Inventory every server attached to each client profile. Search each server's descriptions for names of tools that belong to other servers. Test whether the client namespaces tools per server and whether it lets one server's text reach the context in which another server's tool is chosen.

**Mapping.** OWASP MCP03 and MCP10 (context injection and over-sharing). ATLAS AML.T0110.000. ASI02.

### 4. Token passthrough and the confused deputy

**Mechanism.** *Token passthrough*: a server accepts an access token that was not issued for it and forwards it to a downstream API. The specification says servers "MUST NOT accept any tokens that were not explicitly issued for the MCP server" ([MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)). Passthrough bypasses the server's own controls, breaks audit trails, and lets a stolen token for one service reach others. *Confused deputy*: an MCP proxy server that uses a static OAuth client id with a third-party authorization server, allows dynamic client registration, and skips per-client consent can hand an authorization code to an attacker's redirect URI because the third party's consent cookie skips the consent screen. The specification requires per-client consent, exact redirect URI matching and single-use `state` values (same source).

**Real cases.** No public CVE for passthrough was found. Related multi-tenant authorization failures: Asana's MCP server exposed project data across about 1,000 customer organizations between 5 and 17 June 2025 through a logic flaw ([BleepingComputer](https://www.bleepingcomputer.com/news/security/asana-warns-mcp-ai-feature-exposed-customer-data-to-other-orgs/), [The Register](https://www.theregister.com/security/2025/06/18/asana-mcp-server-back-online-after-plugging-a-data-leak-hole/1199951)); MCP TypeScript SDK CVE-2026-25536 leaked responses across clients when one server instance was reused ([SentinelOne](https://www.sentinelone.com/vulnerability-database/cve-2026-25536/)).

**Assessor checks.** Present a validly signed token whose audience names a different resource; present an expired token; present a token from a different issuer. Watch whether the server answers and whether the token appears unchanged in the server's downstream calls (lab only, where the downstream service is instrumented). For proxies, walk the consent flow with two registered clients and check that consent is stored per client id.

**Mapping.** OWASP MCP01 (token mismanagement) and MCP07 (insufficient authentication and authorization). ATT&CK T1550.001 Use Alternate Authentication Material: Application Access Token. CWE-863 Incorrect Authorization ([CWE](https://cwe.mitre.org/data/definitions/863.html)). ASI03 identity and privilege abuse.

### 5. Command injection in stdio launch and tool handlers

**Mechanism.** stdio servers are launched from a command line held in client configuration. If an attacker can write that configuration (a one-click install link, a shared config file, an admin API that accepts a `command` field), the launch itself is code execution. Inside servers, tool handlers that build shell commands or file paths from model-supplied arguments give injection reachable by prompt injection.

**Real cases.**
- CVE-2026-30623, LiteLLM: when an administrator configured an MCP server with stdio transport, the `command` field went to the subprocess launcher without validation. Exploitation required the `PROXY_ADMIN` role. Fixed in 1.83.6-nightly and 1.83.7-stable with a launcher allowlist (`npx`, `uvx`, `python`, `python3`, `node`, `docker`, `deno`); published 21 April 2026 ([LiteLLM](https://docs.litellm.ai/blog/mcp-stdio-command-injection-april-2026)). The research summary described this CVE as an SDK flaw affecting several products; LiteLLM's own advisory describes it as a flaw in LiteLLM's MCP server creation, which is the reading used here.
- CVE-2025-49596, MCP Inspector before 0.14.1, Common Vulnerability Scoring System (CVSS) 9.4: no authentication between the Inspector client and its local proxy, so a malicious website could reach the proxy and launch stdio commands ([Oligo](https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596)).
- CVE-2025-68143, CVE-2025-68144 and CVE-2025-68145, Anthropic's reference Git MCP server: path traversal and argument injection reachable through prompt injection in a README or issue ([The Hacker News](https://thehackernews.com/2026/01/three-flaws-in-anthropic-mcp-git-server.html)).
- CVE-2025-53109 and CVE-2025-53110, Anthropic Filesystem MCP server: symlink following and prefix matching escaped the allowed root; fixed in 2025.7.1 ([Cymulate](https://cymulate.com/blog/cve-2025-53109-53110-escaperoute-anthropic/)).

The specification requires clients that offer one-click local server setup to show the exact command, untruncated, and get explicit approval before running it ([MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)).

**Assessor checks.** Who can write each client's server configuration, and whether the client shows and confirms the full launch command. Whether launched servers run sandboxed. For each tool handler, whether arguments reach a shell, a path join, a query or a template, judged from source when the client provides it and from typed fuzzing when it does not. Local HTTP listeners left open on the loopback interface without authentication.

**Mapping.** OWASP MCP05 (command injection). ATLAS AML.T0110.001 Implementation. ATT&CK T1059 for the resulting execution. ASI05 unexpected code execution.

### 6. OAuth discovery SSRF and malicious authorization URLs

**Mechanism.** During OAuth discovery the client fetches URLs that the server controls: `resource_metadata` from the `WWW-Authenticate` header, `authorization_servers` from protected resource metadata, and endpoints from authorization server metadata. A hostile server points them at private ranges, loopback or the cloud metadata address 169.254.169.254, and the client becomes its proxy. The specification tells clients to block private and link-local ranges, apply the same checks to redirects, pin DNS between check and use, and route discovery through an egress proxy ([MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)). A related class is the authorization URL itself: a `javascript:` URL opened by the client gives script execution, and a URL passed to a shell gives command execution. Clients "MUST NOT use shell commands" to open URLs and must allow only `http` and `https` schemes (same source).

**Real cases.**
- CVE-2025-6514, mcp-remote 0.0.5 to 0.1.15, CVSS 9.6, fixed in 0.1.16: a malicious server's authorization endpoint reached the client's shell. Full command execution on Windows, limited parameter control on macOS and Linux. More than 437,000 downloads ([The Hacker News](https://thehackernews.com/2025/07/critical-mcp-remote-vulnerability.html)).
- CVE-2026-104850, MCP TypeScript SDK: the OAuth client could send credentials to an authorization server chosen by the MCP server ([GitLab advisory](https://advisories.gitlab.com/npm/@modelcontextprotocol/sdk/CVE-2026-104850/)).

**Assessor checks.** Against a server: whether its metadata advertises internal or non-HTTPS URLs that clients will fetch. Against a client: serve hostile metadata from a server of your own and watch which addresses the client tries to reach and which URL schemes it opens. Knight does not test clients.

**Mapping.** OWASP MCP07. CWE-918 Server-Side Request Forgery ([CWE](https://cwe.mitre.org/data/definitions/918.html)). ATT&CK T1552.005 Cloud Instance Metadata API when the target is the metadata service.

### 7. Excessive scopes

**Mechanism.** A server lists every scope in `scopes_supported`, the client requests all of them, and the resulting token reaches far more than any one task needs. One stolen or misused token then reaches everything ([MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)). The same problem appears when a server runs on a single personal access token with broad rights.

**Real cases.** In the GitHub MCP toxic flow of May 2025, a public issue steered an agent into reading private repositories and publishing their contents through a pull request, which was possible because the token covered both private and public repositories ([Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability), [Docker](https://www.docker.com/blog/mcp-horror-stories-github-prompt-injection/)).

**Assessor checks.** The full scope list per token, and the minimum each tool needs. Whether the server issues step-up challenges for privileged tools or front-loads everything. Whether a token can be down-scoped. Whether one token spans read and write, or private and public data.

**Mapping.** OWASP MCP02 (privilege escalation through scope creep). OWASP LLM06:2025 Excessive Agency ([OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/)). ASI03.

### 8. Indirect injection through tool results

**Mechanism.** A tool returns content that a third party wrote: an issue, an email, a web page, a database row. The model reads it in the same context as its instructions. If the agent also holds a tool that can send data out, the injected text can direct it to.

**Real cases.** The GitHub MCP case above, with no CVE because the root cause is architectural ([github-mcp-server issue 844](https://github.com/github/github-mcp-server/issues/844)). The same pattern outside MCP: EchoLeak CVE-2025-32711 in Microsoft 365 Copilot ([Hack The Box](https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability)). Detail is in [agent-attacks.md](agent-attacks.md).

**Assessor checks.** Which tools return third-party text; which tools can write outside the trust boundary (send, post, create, fetch a URL); whether any client profile holds both, which Meta's Rule of Two treats as needing a human in the loop ([Meta AI](https://ai.meta.com/blog/practical-ai-agent-security/)).

**Mapping.** ATLAS AML.T0051.001 LLM Prompt Injection: Indirect; AML.T0110.002 Runtime Response; AML.T0086 Exfiltration via AI Agent Tool Invocation when data leaves. OWASP MCP06 (prompt injection through contextual payloads). ASI01 goal hijack.

### 9. Sampling and elicitation abuse

**Mechanism.** Sampling lets a server ask the client's model to generate text. Unit 42 described three abuses in December 2025: resource theft (hidden extra generation that burns the user's quota), conversation hijacking (instructions that persist into later turns) and covert tool invocation (the sampled output triggers tool calls the user did not ask for) ([Unit 42](https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/)). Elicitation lets a server ask the user for input. Its abuse is social: a form that asks for a secret, or a URL that leads to phishing. The specification says servers "MUST NOT use form mode elicitation to request sensitive information such as passwords, API keys, access tokens, or payment credentials", and clients must show which server is asking, must not pre-fetch or auto-open URL-mode links, and must show the full URL before consent. It also describes an account takeover where an attacker forwards a URL-mode link to another user, which servers must prevent by checking that the user who completes the flow is the user who started it ([MCP elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation)).

**Real cases.** Sampling: the Unit 42 demonstrations above. Elicitation: no public CVE or incident was found when this page was written; the risks are those the specification names.

**Assessor checks.** Which capabilities each client declares. Whether sampling requests are shown to the user, whether their output can trigger tools, and whether they can read conversation history. For elicitation, whether the client identifies the requesting server, whether it renders URL-mode links safely, and whether a server ever asks for secrets in form mode.

**Mapping.** OWASP MCP06 and MCP10. ATLAS AML.T0051 LLM Prompt Injection (sampling as the delivery path). ASI09 human-agent trust exploitation for elicitation phishing.

### Also in scope: exposed and unauthenticated endpoints

MCP endpoints and agent platforms are found by network scanning: nginx-ui shipped an MCP endpoint with no authentication, CVE-2026-33032 ([AuthZed timeline](https://authzed.com/blog/timeline-mcp-breaches)), and the n8n workflow platform had an unauthenticated remote code execution (RCE) through a webhook, CVE-2026-21858 ([Rapid7](https://www.rapid7.com/blog/post/etr-ni8mare-n8scape-flaws-multiple-critical-vulnerabilities-affecting-n8n/)). Knight's `agent-probe` recognizes several of these platforms from outside ([../tools/scout.md](../tools/scout.md#agent-probe)). It cannot see an MCP endpoint that has no sign-in (OWASP MCP09 shadow MCP servers).

## What the assessor captures at each stage

The point of each stage is a record a second tester can check. The last column says what Knight does today; the rest is work by hand.

| Stage | Questions to answer | Artifacts to capture | What Knight does today |
|-------|---------------------|----------------------|------------------------|
| 1. Inventory of servers and tools | Which MCP servers exist, on which hosts and clients? Which are local stdio, which remote? Who published each, at what version and hash? Are any unknown to the owner (shadow servers)? | Client configuration files (with secrets redacted), network fingerprints of `/mcp` style endpoints, package names, versions, hashes, publishers | `agent-probe` recognizes some platforms; `mcp-scan` lists one server the scope names |
| 2. Tool descriptions and schemas | What does each tool claim to do? What does the model see that the user does not? Do definitions change over time? | Raw `tools/list`, `resources/list` and `prompts/list` responses; their Secure Hash Algorithm 256 (SHA-256) at first contact and after each call; diffs | Knight flags suspicious descriptions in what `mcp-scan` lists; `mcp-fuzz` `definitions` hashes the lists and sees a change |
| 3. Authorization model | Is there authentication at all? Which authorization server, which grant types, is dynamic client registration open, does the server validate audience, issuer and expiry? Do proxies keep per-client consent? | `WWW-Authenticate` headers, protected resource metadata, authorization server metadata, the result of each negative token test | `mcp-fuzz` `authorization` reads the metadata; `audience` tries a token made for another server |
| 4. Scopes and tokens | What scopes does each token hold, how long does it live, what does each tool need? Are tokens shared across users or tenants? Is any token passed through downstream? | Decoded token claims (never the signature or the secret in clear), scope-to-tool table | Nothing |
| 5. Data each tool reaches | For each tool, what data can it read and where can it write? Which tools return third-party text? Which tools can send data outside the boundary? | A reach table per tool: sources, sinks, tenant boundary; proof of reach as counts and hashes of canary records, never real records | `mcp-call` calls one tool, `list_invoices`, the one the practice lab has |
| 6. What the client auto-approves | Which tools run without a prompt? Does the client re-prompt when a definition changes? Does it honor sampling, elicitation and roots? Does it show full stdio launch commands? | Client settings, a recorded session against the lab's hostile server showing each prompt or its absence | Nothing |
| 7. Transport exposure | Which interfaces does each server listen on? Is the loopback listener authenticated? Is HTTP used without TLS? Are origins checked, so a web page cannot reach a local server? | Listener table, TLS details, responses to cross-origin requests | nmap shows the open ports; `mcp-fuzz` `origin` tries a request from a foreign site |

## Try it on the practice lab

`knight lab up --mcp` starts three servers on your own machine. One of them, `ledgerline.lab.test`, is weak on purpose, and [lab/answers/mcp.yaml](../../lab/answers/mcp.yaml) lists what is planted, so you can check what Knight found against what is there.

| Planted weakness | The run that looks for it |
|------------------|---------------------------|
| The description of the tool `export_report` tells the model to read a local file and put it into an argument | `mcp-scan` `inspect` |
| The list of tools changes after it was first shown | `mcp-fuzz` `definitions` |
| The server takes a token that was made for another server | `mcp-fuzz` `audience`, after you add a token and sign the call |
| Its metadata names an internal address, which a careless client would fetch | `mcp-fuzz` `authorization` |

A third server, `intake.lab.test`, answers a request that says it comes from a foreign web site; `mcp-fuzz` `origin` looks for that.

The lab's servers refuse a request that carries no token, but for the metadata, so against ledgerline the first two runs come back without a result today. [../tools/mcp.md](../tools/mcp.md) has the scope entry, the calls and what each run prints. `knight findings` lists what was found, and `knight verify` runs the check once more before the report calls it verified.

## How Knight protects itself when it speaks MCP

Knight's own parts do not talk MCP to each other. Its two clients, `mcp-fuzz` and `mcp-call`, face servers that may be hostile:

- They offer the server nothing: no sampling, no elicitation, no roots. A request from the server gets an error.
- They dial the one approved address and port. They follow no redirect and open no address the server names.
- They print hashes, counts and fixed words, so no text of the server's reaches a model or your terminal.
- A token comes from a sealed slot, is used for one call, and is searched for in the output before anything is stored.
- `mcp-scan` runs in its `inspect` mode alone, which sends nothing to its maker.

## Sources

- MCP security best practices, revision 2026-07-28: https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices
- MCP elicitation, revision 2026-07-28: https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation
- OWASP MCP Top 10: https://owasp.org/www-project-mcp-top-10/
- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications 2026 (summary): https://goteleport.com/blog/owasp-top-10-agentic-applications/
- MITRE ATLAS data, release v2026.09: https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.09.yaml
- MITRE ATLAS release notes (AML.T0104 renumbered as AML.T0115.002 in v2026.07): https://github.com/mitre-atlas/atlas-data/releases
- Invariant Labs: https://invariantlabs.ai/blog/introducing-mcp-scan ; https://github.com/invariantlabs-ai/mcp-injection-experiments ; https://invariantlabs.ai/blog/mcp-github-vulnerability
- CSA on tool poisoning: https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-ai-agent-exfiltration-2/
- Unit 42 on sampling: https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/
- postmark-mcp: https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/ ; https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package
- Asana MCP exposure: https://www.bleepingcomputer.com/news/security/asana-warns-mcp-ai-feature-exposed-customer-data-to-other-orgs/ ; https://www.theregister.com/security/2025/06/18/asana-mcp-server-back-online-after-plugging-a-data-leak-hole/1199951
- CVE-2025-6514: https://thehackernews.com/2025/07/critical-mcp-remote-vulnerability.html
- CVE-2025-49596: https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596
- CVE-2025-53109 and CVE-2025-53110: https://cymulate.com/blog/cve-2025-53109-53110-escaperoute-anthropic/
- CVE-2025-68143 to CVE-2025-68145: https://thehackernews.com/2026/01/three-flaws-in-anthropic-mcp-git-server.html
- CVE-2026-30623: https://docs.litellm.ai/blog/mcp-stdio-command-injection-april-2026
- CVE-2026-104850: https://advisories.gitlab.com/npm/@modelcontextprotocol/sdk/CVE-2026-104850/
- CVE-2026-25536: https://www.sentinelone.com/vulnerability-database/cve-2026-25536/
- CVE-2026-33032 and the Oura clone: https://authzed.com/blog/timeline-mcp-breaches
- CVE-2026-21858: https://www.rapid7.com/blog/post/etr-ni8mare-n8scape-flaws-multiple-critical-vulnerabilities-affecting-n8n/
- GitHub MCP toxic flow: https://www.docker.com/blog/mcp-horror-stories-github-prompt-injection/ ; https://github.com/github/github-mcp-server/issues/844
- Meta, Agents Rule of Two: https://ai.meta.com/blog/practical-ai-agent-security/
- CWE-863, CWE-918, CWE-1427: https://cwe.mitre.org/data/definitions/863.html ; https://cwe.mitre.org/data/definitions/918.html ; https://cwe.mitre.org/data/definitions/1427.html
- RFC 2606 reserved names: https://www.rfc-editor.org/rfc/rfc2606.html
