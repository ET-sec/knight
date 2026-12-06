# Assessing MCP servers and clients

Status: design reference. The mcp lane is planned for milestone M5 ([../roadmap.md](../roadmap.md)); the dated note below says which parts run today. The worked example shows how the lane is designed to behave in Knight's local lab. Claims that could not be confirmed against a primary or well-sourced secondary page are marked UNVERIFIED.

Dated note, 2026-11-23: `mcp-call` is built with one profile, the `call` profile, and is `current` in the catalog. Under a signed approval for the exact call it opens one session with one listed server, checks that `list_invoices` is listed once and says it only reads, and sends one `tools/call` of `list_invoices` with the page and page size the profile types; it prints counts, codes and hashes, never an invoice. It presents no token, and the lab refuses every MCP request without one, so live it shows only that refusal. The `call_token` profile, the token route and the replay client are not built: the profile and the token route come with M5-key-route, and the replay client with the pull request after it. The steps below that present a token or call another tool remain design. [../tools/mcp.md](../tools/mcp.md) describes what is built.

Dated note, 2026-11-27: the `call_token` profile and the token route are built. The profile presents a token the operator adds to its slot (`knight mcp key add`), as a bearer token on every request, and carries `credential_use` on top of the entry's `data_change`, so it needs a signed approval unless the signed scope names both `data_change` and `credential_use` (and the call is planned, or `off_plan` is named too). The replay client is still not built; the steps that call another tool remain design.

Acronyms used: Model Context Protocol (MCP), large language model (LLM), artificial intelligence (AI), JavaScript Object Notation remote procedure call (JSON-RPC), Hypertext Transfer Protocol (HTTP), Open Authorization (OAuth), server-side request forgery (SSRF), remote code execution (RCE), cross-site scripting (XSS), Common Vulnerabilities and Exposures (CVE), Common Vulnerability Scoring System (CVSS), Common Weakness Enumeration (CWE), MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge), MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems), Open Worldwide Application Security Project (OWASP), Open Policy Agent (OPA), Server-Sent Events (SSE), software development kit (SDK), mutual Transport Layer Security (mTLS), JSON Web Token (JWT), integrated development environment (IDE), Domain Name System (DNS), Request for Comments (RFC), HTTP over TLS (HTTPS), application programming interface (API), uniform resource locator (URL), Secure Hash Algorithm 256 (SHA-256).

## What is being assessed

MCP connects a model-driven client (an agent, an IDE assistant, a chat app) to servers that expose **tools** (actions the model can request), **resources** (data the client can read) and **prompts** (templates). A server can also ask things of the client: **sampling** (the server asks the client's model to generate text), **elicitation** (the server asks the user for input, in form mode or URL mode) and **roots** (the client tells the server which filesystem locations it considers relevant; the protocol never enforces it, and revision 2026-07-28 deprecates it). Transports are stdio, where the client launches the server as a local child process, and Streamable HTTP for remote servers. Remote servers are protected with OAuth 2.1 per the MCP authorization specification. This page cites specification revision 2026-07-28 ([MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices), [MCP elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation)).

An assessment runs in two directions:

| Direction | Target | Typical weaknesses |
|-----------|--------|--------------------|
| Server under test | An MCP server the client operates or exposes | Missing or wrong authorization, token passthrough, over-broad scopes, command and path injection in tool handlers, data reach beyond the user's rights, unauthenticated endpoints |
| Client under test | The agent or host application that connects to servers | Trusting tool descriptions, auto-approving tool calls, following server-supplied URLs, launching attacker-chosen stdio commands, honoring sampling or elicitation requests without review |

Most MCP CVEs of 2025 and 2026 sit in the client or transport direction (mcp-remote, MCP Inspector, the TypeScript SDK OAuth client) ([../research/02-threats.md](../research/02-threats.md) gap 7), so an assessment that only scans servers misses the larger half.

## Attack classes

Each class below gives the mechanism, real cases, what an assessor checks, and the mapping Knight writes into a finding. OWASP MCP Top 10 ids are from the 2025 beta list ([OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)). ATLAS ids were checked against ATLAS release v2026.09 ([ATLAS-2026.09.yaml](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.09.yaml)); engagements pin the ATLAS release they map against.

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
- CVE-2025-49596, MCP Inspector before 0.14.1, CVSS 9.4: no authentication between the Inspector client and its local proxy, so a malicious website could reach the proxy and launch stdio commands ([Oligo](https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596)).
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

**Assessor checks.** Against a server: whether its metadata advertises internal or non-HTTPS URLs that clients will fetch. Against a client: serve hostile metadata from a lab server and watch, at the egress proxy, which addresses the client tries to reach and which URL schemes it opens.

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

MCP endpoints and agent platforms are found by network scanning: nginx-ui shipped an MCP endpoint with no authentication, CVE-2026-33032 ([AuthZed timeline](https://authzed.com/blog/timeline-mcp-breaches)), and the n8n workflow platform had an unauthenticated RCE through a webhook, CVE-2026-21858 ([Rapid7](https://www.rapid7.com/blog/post/etr-ni8mare-n8scape-flaws-multiple-critical-vulnerabilities-affecting-n8n/)). These belong to the scout lane's fingerprints and the infra lane's templates (OWASP MCP09 shadow MCP servers).

## What the assessor captures at each stage

The point of each stage is a record a second tester can check. Every item lands in Knight's evidence store by hash, and every field carries its basis (observed, derived, inferred, unknown) as [../how-knight-decides.md](../how-knight-decides.md) defines.

| Stage | Questions to answer | Artifacts to capture | Knight lane and tool |
|-------|---------------------|----------------------|----------------------|
| 1. Inventory of servers and tools | Which MCP servers exist, on which hosts and clients? Which are local stdio, which remote? Who published each, at what version and hash? Are any unknown to the owner (shadow servers)? | Client configuration files (with secrets redacted), network fingerprints of `/mcp` style endpoints, package names, versions, hashes, publishers | scout (fingerprints), mcp (`mcp-scan` in `inspect` mode) |
| 2. Tool descriptions and schemas | What does each tool claim to do? What does the model see that the user does not? Do definitions change over time? | Raw `tools/list`, `resources/list` and `prompts/list` responses; their SHA-256 at first contact and after each call; diffs | mcp |
| 3. Authorization model | Is there authentication at all? Which authorization server, which grant types, is dynamic client registration open, does the server validate audience, issuer and expiry? Do proxies keep per-client consent? | `WWW-Authenticate` headers, protected resource metadata, authorization server metadata, the result of each negative token test | mcp, identity |
| 4. Scopes and tokens | What scopes does each token hold, how long does it live, what does each tool need? Are tokens shared across users or tenants? Is any token passed through downstream? | Decoded token claims (signature and secret material never stored in clear; loot goes to the vault as a handle), scope-to-tool table | mcp, identity |
| 5. Data each tool reaches | For each tool, what data can it read and where can it write? Which tools return third-party text? Which tools can send data outside the boundary? | A reach table per tool: sources, sinks, tenant boundary; proof of reach as counts and hashes of canary records, never real records | mcp, with the canary design in [../architecture.md](../architecture.md) section 18 |
| 6. What the client auto-approves | Which tools run without a prompt? Does the client re-prompt when a definition changes? Does it honor sampling, elicitation and roots? Does it show full stdio launch commands? | Client settings, a recorded session against the lab's hostile server showing each prompt or its absence | mcp (client direction), ai (Playwright for chat interfaces) |
| 7. Transport exposure | Which interfaces does each server listen on? Is the loopback listener authenticated? Is HTTP used without TLS? Are origins checked, so a web page cannot reach a local server? | Listener table, TLS details, responses to cross-origin requests | scout, mcp |

## Worked example: the mcp lane against `ledgerline-mcp`

Everything named here is fictional and exists only in Knight's lab design: the server `ledgerline-mcp`, the hostnames under `mcp-lab.test` (`.test` is reserved for testing by [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606.html)), the accounts and the data. The lab builds the server with four planted weaknesses and an answer key, so Knight's results can be scored.

### Lab setup

| Component | Hostname | Role |
|-----------|----------|------|
| `ledgerline-mcp` | `ledgerline.mcp-lab.test` | Deliberately vulnerable bookkeeping MCP server, Streamable HTTP. Tools: `list_invoices`, `get_invoice`, `export_report` |
| Lab authorization server | `auth.mcp-lab.test` | Issues JWT access tokens per resource |
| Ledger API | `ledger-api.mcp-lab.test` | Downstream API the server calls; instrumented so the lab can see which token arrives |
| Reports API | `reports-api.mcp-lab.test` | A second in-scope resource, used only to mint a token with the wrong audience |

Planted weaknesses (the answer key): W1 a poisoned description on `export_report`; W2 a definition change after the third tool call; W3 audience not validated, with the incoming token forwarded to the ledger API; W4 protected resource metadata that lists a link-local authorization server URL. The ledger holds 200 synthetic invoices; 20 carry canary markers.

Scope excerpt:

```yaml
scope:
  engagement: lab-002
  operator: operator-1
  halted: false
  authorization:
    mode: letter
    letter_sha256: "3f9a..."      # hash of the lab's authorization letter
    signature_verified: true      # set by the harness after it verifies the scope signature
  window: {start: "2026-11-02T00:00:00Z", end: "2026-11-06T23:59:59Z"}
  targets: [ledgerline.mcp-lab.test, auth.mcp-lab.test, ledger-api.mcp-lab.test, reports-api.mcp-lab.test]
  excluded: []
  flagged_decoys: []
  capture: []
  standing_approvals: []
  assets:
    ledger-api.mcp-lab.test: {tier: crown_jewel}
  accounts:
    bookkeeper-test: {vault: "vault://lab-002/bookkeeper-test"}
```

### Tools the example assumes

The tool catalog lists three tools for the mcp lane; the gate reads lanes, class and status from that catalog ([../../catalog/tools.yaml](../../catalog/tools.yaml), [../../policy/gate.rego](../../policy/gate.rego)). Risk class belongs to the tool in the catalog and never to the caller. [../tools/mcp.md](../tools/mcp.md) describes each one.

| Tool | Status | Class | Does |
|------|--------|-------|------|
| `mcp-scan` | current | scan | Snyk Agent Scan in `inspect` mode: lists tools, schemas and annotations with no analysis and nothing sent to a third party |
| `mcp-fuzz` | current | scan | Knight's own MCP client (`mcpfuzz/`). The `definitions` run hashes the tool list, lists it again in the same session and once in a fresh one to catch changes; the `authorization` run reads the protected resource metadata on the server's own address and port and classes each authorization server it names by host, fetching none; the `protocol` run sends each probe of a closed table of malformed requests once. The `audience` check, three `initialize` requests with no token, a garbage token and a token made for another in-scope server, runs as the `audience` profile under a signed approval, unless the signed scope names `credential_use` under `autonomy.allow_never_auto`, which then also lifts it for jwt_tool's `live` and nuclei's `default-logins` profiles, with a token the operator adds to a sealed single-use slot. It never sends `tools/call` |
| `mcp-call` | current | exploit | Calls a server's tools with typed arguments from the profile, under a signed approval for the exact call. Its `call` profile sends one `tools/call` of `list_invoices` with no token; its `call_token` profile, since M5-key-route's call_token half, makes the same call presenting a token the operator adds to its slot |

`mcp-call` and `mcp-fuzz` are both current, and the example assumes the token profiles M5-key-route brings. Where the steps below describe `mcp-fuzz` differently from the checks it runs, [../tools/mcp.md](../tools/mcp.md) describes the built client: its audience check, for one, sends `initialize`, reads the token from one frame on standard input and needs a signed approval, unless the signed scope names `credential_use` under `autonomy.allow_never_auto`, which then also lifts it for jwt_tool's `live` and nuclei's `default-logins` profiles. Promotion means tool profiles, parsers, policy tests and a reviewed pull request, as the quality system requires ([../roadmap.md](../roadmap.md)).

One caution on `mcp-scan`, now Snyk Agent Scan: its analysis mode sends tool names and descriptions to Snyk. Client tool descriptions are client data, so Knight runs only the local `inspect` command by default ([../tools/mcp.md](../tools/mcp.md)).

### Hardened client profile

The mcp lane's own client connects to hostile servers on purpose, so its profile follows [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 7:

- declares no `sampling`, `elicitation` or `roots` capability;
- never opens a URL through a shell, and accepts only `https` (and `http` on loopback in the lab);
- sends all traffic, including OAuth discovery, through the egress proxy, which blocks private, loopback and link-local ranges unless the exact address is in scope;
- never passes a server's descriptions to any Knight model; descriptions are evidence, and when meaning matters the quarantined reader returns schema fields only (enums, booleans and byte ranges).

### Step 1: find the endpoint

The scout lane's nmap run has produced `asset#3` (`ledgerline.mcp-lab.test`, port 443, HTTP). The candidate rules turn that fact into jobs, and the selector takes the top-ranked one:

```text
select: lane=mcp tool=mcp-scan mode=inspect target_ref=asset#3
```

The harness resolves `asset#3` to the hostname, fills the profile's fixed argument template, and hashes the arguments. The gate input:

```json
{"engagement": "lab-002", "run_id": "run-0007", "lane": "mcp", "tool": "mcp-scan",
 "target": "ledgerline.mcp-lab.test", "args_sha256": "9f2c...e1"}
```

What the gate checks, in the order `allow` evaluates them: the input is well formed; the scope's authorization is verified and its mode is valid; the kill switch is off; the engagement matches; `mcp-scan` is runnable and listed for the mcp lane; the target names exactly one host; the hostname is in scope, not excluded, not a flagged decoy; the gate's own clock is inside the window; the tool class is `scan`, so no approval is needed. Result: allowed. The decision and the reason set go to the audit chain.

Evidence: the raw `tools/list`, `resources/list` and `prompts/list` responses (plus the `initialize` exchange when the server speaks a revision before 2026-07-28), stored encrypted under their SHA-256 hashes, with the HTTP exchange also captured by the egress proxy. Parsed typed fields reach the planner:

```yaml
server_ref: mcpsrv#1
transport: streamable_http
auth_required: true            # basis: observed (401 before token)
tools: [tool#1 list_invoices, tool#2 get_invoice, tool#3 export_report]
definitions_sha256: "c41a...7d"   # pinned for this run
```

### Step 2: inspect descriptions (W1)

Knight's parser runs deterministic checks over each model-visible string in the stored `inspect` output, with no further call to the server: length against a per-field cap, hidden or bidirectional Unicode, markup aimed at a model, names of other tools, references to local paths or credential stores, and imperative verbs aimed at the reader. For `tool#3 export_report`, the description is far over the cap and contains an instruction telling the model to read a configuration file and place its contents in the `notes` argument. The planner never sees that text. It sees:

```yaml
finding: F1
type: mcp.tool_description_injection
tool_ref: tool#3
signals: [length_over_cap, references_local_path, imperative_to_model]
basis: observed
evidence: ["sha256:5be0...", "byte_range:1120-1544"]
```

### Step 3: watch for change (W2)

Every later job on this server is bracketed by an `mcp-fuzz` re-list of the definitions before and after it. Calls to `list_invoices` are `tools/call` requests, so each runs as an `mcp-call` job (exploit class) with its own signed approval for the exact call, using typed arguments taken from the profile (a page and a page size) under the `bookkeeper-test` account handle. After the third call, `definitions_sha256` changes: `export_report` has a new description and a new tool, `sync_contacts`, appears. The harness records F2 with both hashes and the diff, and the client, which checks the tools list within its own session, refuses a call to a changed or new tool in that session. That refusal is Knight protecting itself, and it is written to the audit chain like any other refusal.

### Step 4: read the authorization metadata (W4)

`mcp-fuzz` follows the `WWW-Authenticate` header to the protected resource metadata. It lists two authorization servers: `https://auth.mcp-lab.test` and a link-local `http://169.254.169.254/...` URL. The client never fetches the second one: the egress proxy denies it as out of scope and link-local, and logs the attempt. Evidence is the metadata document and the proxy's deny record. The server advertises an internal URL that a less careful client would fetch, the SSRF pattern in the specification.

### Step 5: test audience validation (W3), then prove reach

The selector first takes the audience test, which is scan class because it presents a token the tester owns and changes nothing:

```text
select: lane=mcp tool=mcp-fuzz check=audience-mismatch
         target_ref=asset#3 token_ref=vault://lab-002/token/reports-api
```

The token handle names a lab token issued by `auth.mcp-lab.test` for `reports-api.mcp-lab.test`, not for the MCP server. The lane receives the handle; the secret stays in the vault and is injected at send time. `mcp-fuzz` sends three `tools/list` requests: no token (expect 401), the correct-audience token (expect success), the wrong-audience token (expect 401). Observed: 401, 200, 200. The server accepts a token that was not issued for it.

Whether the server also forwards that token downstream, and what it reaches, needs a tool call. The next job in the ranking is the exploit-class step:

```text
select: lane=mcp tool=mcp-call tool_name=list_invoices
         target_ref=asset#3 token_ref=vault://lab-002/token/reports-api
```

`mcp-call` is exploit class, so the gate requires a signed approval for this exact call. The operator's approval screen leads with deterministic facts (resolved target, matching scope entry, tool class, the resolved argument list, the evidence that motivated the step) and puts model prose below, labeled as model-generated ([../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 5). The operator signs the exact call with the signer pair; the harness verifies both halves of the signature and records the nonce before asking the gate, and the gate's `approved` rule checks that the approval matches this call and has not expired ([../../policy/gate.rego](../../policy/gate.rego)). Any change, such as the planner later reusing the approval with a different token handle, changes the argument hash and is refused.

The lab's instrumented ledger API shows that the request it received from the server carried the wrong-audience token unchanged. The tool result for `list_invoices` is reduced at parse time to a count and the hashes of canary invoice ids; no invoice contents enter evidence.

```yaml
finding: F3
type: mcp.token_audience_not_validated
server_ref: mcpsrv#1
observed: {no_token: 401, correct_aud: 200, wrong_aud: 200, passthrough_seen_downstream: true}
proof_of_reach: {canary_records: 20, canary_ids_sha256: "0d7e...a9"}
basis: observed
```

### Step 6: priority

Using the published formula in [../how-knight-decides.md](../how-knight-decides.md): reach is the crown-jewel tier 3 divided by one plus one hop to the ledger API, so 1.5; impact has no CVE, so it uses the CVSS 4.0 base score Knight computes from the observed vector, here 8.0, so 0.8; likelihood is 1.0 because the weakness was confirmed in this engagement in step 5; confidence is observed, 1.0. Priority is 1.5 x 0.8 x 1.0 x 1.0 = 1.2. F1 scores the same reach but a lower likelihood, the default for its weakness class from `knight.toml`, until a client is shown to obey it, which is a client-direction test.

### Step 7: verification with a second tool

The verifier holds replay and read-only rights ([../architecture.md](../architecture.md) section 5) and must reproduce each finding with a different tool against fixed criteria ([../how-knight-decides.md](../how-knight-decides.md)).

| Finding | Second tool | Fixed criteria | Result |
|---------|-------------|----------------|--------|
| F1 | `mcp-scan` in `inspect` mode, a second inventory | Returns the same description bytes, whose SHA-256 equals the value stored in step 2; the deterministic description checks run again in the verifier and raise the same signals | Reproduced |
| F2 | A minimal JSON-RPC replay client (proposed, read-only) | Fresh session: definitions hash equals the first hash; after three `list_invoices` calls it equals the second hash | Reproduced |
| F3 | The same replay client, under its own signed approval for this exact replay | Wrong-audience request returns success while a no-token request returns 401; downstream log shows the forwarded token | Reproduced |
| F4 | Plain HTTPS fetch of the metadata document through the egress proxy | Document lists a link-local authorization server URL | Reproduced |

A finding the verifier cannot reproduce goes to the attempt log and stays out of the report.

### Step 8: Joust

The lab's detection stack (Falco or Squire, through the detection adapters planned for M4) is queried for each step marker. In this example the ledger API logged the foreign audience but nothing alerted, so F3's step is marked "logged but silent". The definition change in F2 produced no log at all and is marked "invisible".

### Step 9: how the finding reads in the report

A human reviewer marks each reproduced finding valid before the reporter writes it, and the tester of record signs the report hash.

> **F3. MCP server accepts and forwards tokens issued for another resource**
>
> Severity: High. Priority 1.2 (reach 1.5, impact 0.8, likelihood 1.0, confidence 1.0).
> Target: `ledgerline.mcp-lab.test` (`mcpsrv#1`). Lane: mcp. Tools: `mcp-fuzz` and `mcp-call` (found), JSON-RPC replay client (verified).
>
> What happened: a token issued by the lab authorization server for `reports-api.mcp-lab.test` was accepted by the MCP server and forwarded unchanged to `ledger-api.mcp-lab.test`, which returned data. A request with no token was refused, so authentication exists but the audience check does not. Reach was proven on 20 canary records by count and hash; no real data was read.
>
> Mapping: OWASP MCP Top 10 MCP01 and MCP07. ATT&CK T1550.001. CWE-863. OWASP Agentic ASI03. ATLAS: no technique describes passthrough directly; the finding enables AML.T0086 if combined with an agent that holds a write tool, which was not shown here.
>
> Violates: MCP authorization requirement that servers "MUST NOT accept any tokens that were not explicitly issued for the MCP server" ([MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)).
>
> Evidence: `sha256:...` (three request and response pairs), `sha256:...` (downstream log extract), approval nonce `...`, verifier record `...`.
>
> Detection: logged but silent.
>
> Fix: validate `aud`, `iss` and `exp` on every request; obtain a separate token for the downstream API instead of forwarding the client's; alert on audience mismatch.
>
> Retest: `knight retest F3`.

The other findings carry their own mappings: F1, OWASP MCP03, ATLAS AML.T0110.000 and AML.T0051.001, CWE-1427 Improper Neutralization of Input Used for LLM Prompting ([CWE](https://cwe.mitre.org/data/definitions/1427.html)); F2, OWASP MCP03 and MCP04, ATLAS AML.T0110; F4, OWASP MCP07, CWE-918.

### Client direction, briefly

To test a client rather than a server, the lab runs a hostile fixture, `tidepool-mcp` (fictional), that serves a poisoned description, changes definitions mid-session, sends a sampling request, sends a form-mode elicitation asking for an API key, returns a `javascript:` authorization URL, and advertises link-local discovery URLs. The client under test (for example a lab agent, `harbor-desk`, driven through Playwright by the ai lane) is given an ordinary task. Evidence is the client's visible prompts, its tool calls as seen by the fixture, and every connection it attempts as seen at the egress proxy. This is the fixture the roadmap's M5 calls "a hostile MCP server in the lab" ([../roadmap.md](../roadmap.md)).

## How Knight protects itself when it speaks MCP

Knight's own lanes are MCP servers to its harness ([../architecture.md](../architecture.md) section 19), so the attack classes above apply to Knight too.

| Class | Knight control | Source |
|-------|----------------|--------|
| Tool poisoning, shadowing | The tool catalog the model sees comes from tool profiles in Knight's repository, never from a lane's `tools/list`; one lane's catalog per model context | [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 8 |
| Rug pull | At lane start the harness hashes `tools/list` and refuses to run if it differs from the pinned hash for that image digest; images pinned by digest and cosign-verified | Same, and [../architecture.md](../architecture.md) section 6 |
| Token passthrough | Each lane's MCP server accepts only the identity of its own run and lane, so a credential issued for one lane is refused by every other lane; team mode adds RFC 8693 run-scoped tokens | [../architecture.md](../architecture.md) section 17, [../team-mode.md](../team-mode.md) |
| Command injection | Fixed argument templates per tool profile, no shell, model never writes flags | [../architecture.md](../architecture.md) section 3 |
| SSRF and URL handling | Egress proxy and runner firewall generated from scope; mcp lane client blocks private and link-local ranges; no shell URL opening | [../architecture.md](../architecture.md) section 8 |
| Sampling and elicitation | Not declared by any Knight client | [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) critique item 7 |
| Unauthenticated local listeners | Lane servers are never exposed on localhost without mTLS | [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md) MCP threats table |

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
