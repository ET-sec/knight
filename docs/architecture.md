# Knight architecture

Status: design, 2026-10-13. Nothing here is claimed as built unless the milestone table in [roadmap.md](roadmap.md) says so. Standards language follows [standards.md](standards.md); decision logic is in [how-knight-decides.md](how-knight-decides.md).

Knight is an open source, threat-informed red team agent. It plans an authorized engagement, runs narrow tool lanes under a policy gate, verifies every finding, keeps an evidence chain built for audit review, and scores itself against the defender's detections.

## 1. Design principles

1. **The model proposes, code disposes.** No model ever calls a tool. The harness checks every request against the gate and runs the tool itself.
2. **Assume the model will be fooled.** Every safety property holds even when the model follows a planted instruction.
3. **Fail closed.** If the gate, the vault, the trace or the network policy is unavailable, nothing runs.
4. **Evidence or it did not happen.** Every claim in a report resolves to a stored artifact by hash.
5. **Least privilege per lane, per run.** Identities and credentials are scoped to one lane, one engagement, one run.
6. **Restore, never hide.** Knight undoes what it changed and never touches the client's logs.
7. **Boring where possible.** One database, plain containers, standard formats. Novelty goes only where it buys safety.

## 2. Components

```
                     operator (CLI now, web UI later)
                               |
                     signed scope, signed approvals, halt
                               v
 +--------------------------- control plane ----------------------------+
 |  API server        planner (LangGraph)       quarantined reader     |
 |  policy gate (OPA) harness / dispatcher      verifier    reporter   |
 |  Postgres (+pgvector)   evidence store (encrypted)   audit chain     |
 |  vault (loot + run credentials)        knowledge base (read-only)    |
 +-----------------------------------------------------------------------+
                               ^  runners pull jobs over mTLS
                               |  (no inbound ports on runners)
 +-------------------------- execution plane ---------------------------+
 |  runner: scout lane | web lane | identity lane | ai lane | mcp lane   |
 |          infra lane | cicd lane | cloud-audit lane | re lane (VM)     |
 |  each lane = one container, one MCP server, one identity,            |
 |  read-only root fs, egress allowlist = scope                          |
 +-----------------------------------------------------------------------+
                               |
                          in-scope targets only
```

| Component | Job | Holds |
|-----------|-----|-------|
| Planner | Classify findings, build the attack graph, run the decision gate, assign jobs | Typed findings, graph, knowledge base lookups. No tools. |
| Quarantined reader | Reads raw text (pages, docs, banners) when a field is not enough | No tools, no memory, output limited to a fixed schema |
| Harness | The loop: model proposal, validation, gate, execution, evidence, parsing, trace | The only code path that runs tools |
| Policy gate | Decides every call: lane, tool, target, window, approval, decoys, kill switch | OPA policy + scope data |
| Lanes | Run one family of tools | Their own tools only, short-lived credentials |
| Verifier | Reproduces each finding with a second tool | Replay and read-only rights |
| Reporter | Writes the report and Joust score from evidence | Read-only evidence access |
| Vault | Run credentials and captured loot | Agents get handles, never secrets |
| Evidence store | Raw artifacts by SHA-256, encrypted per engagement | |
| Audit chain | Hash-chained log of every decision and call | Append-only |

## 3. The harness loop

```
proposal = model(goal, typed state, tool catalog for this lane)
  -> schema check   (unknown tool or bad argument types: refuse)
  -> taint check    (argument came from target data and is not in scope: refuse)
  -> gate           (OPA: lane, tool, target, window, approval, decoy, halt)
  -> budget check   (steps, wall clock, retries, model spend)
  -> execute        (fixed argv per tool profile, no shell, timeout, resource caps)
  -> evidence       (hash raw output, encrypt, store, record coverage and limits)
  -> parse          (raw output to typed fields; caps on length and charset)
  -> trace          (append to audit chain, export span to Langfuse)
  -> back to model as typed fields, or a structured refusal with reasons
```

The model picks from typed parameters only (target, port list, profile name). It never writes command line flags, so it cannot add `--script` or redirect output.

## 4. Trust layers for untrusted input

Every byte that comes from a target is hostile. Each layer holds if the one above it fails.

| # | Layer | Stops |
|---|-------|-------|
| 1 | Typed parsing with caps | Instructions hidden in banners, headers, page text |
| 2 | Quarantined reader (dual-LLM pattern) | Instructions in prose the planner needs summarized |
| 3 | Reference-only arguments and taint marks (ideas from the CaMeL design, without its fixed-plan guarantee, since Knight replans) | A target-supplied value becoming a new target or argument |
| 4 | Policy gate, out of process, fail closed | Out-of-scope calls, unapproved exploits, forged approvals |
| 5 | Network egress allowlist per lane container | A fully hijacked lane with the gate bypassed |
| 6 | Canary credential + independent monitor (Falco) | Silent misbehavior; halts the run |

## 5. Identity and access

| Identity | Authenticates with | Can | Cannot |
|----------|-------------------|-----|--------|
| Operator | SSO (OIDC) + hardware key for approvals | Sign scope, approve, halt | Approve own request in enterprise mode |
| Approver (enterprise) | SSO + hardware key | Approve exploit-class steps | Start runs |
| Auditor | SSO | Read audit chain and reports | Read loot |
| Planner | Workload identity | Read typed state and knowledge base, write decision records | Call tools |
| Lane (per run) | Short-lived token from vault, mTLS cert | Its own tools on in-scope targets | Other lanes' tools, loot, approvals |
| Verifier | Workload identity | Replay findings | New exploit-class targets |
| Runner | mTLS cert, pulls jobs | Start lane containers it is assigned | Accept inbound connections |

Approvals are signatures over `{run_id, lane, tool, target, expiry}`. A stolen browser session cannot produce one.

## 6. Protecting Knight itself

| Threat | Control |
|--------|---------|
| Target attacks back through crafted responses | Disposable lane containers, read-only root, seccomp, no shared volumes, fuzzed parsers, size limits |
| RE lane opens hostile binaries | Disposable VM per run (Lima on macOS, KVM or Firecracker on Linux), destroyed afterward |
| Stolen operator session | Hardware-key-signed approvals; scope changes need a new signed authorization |
| Evidence theft | Per-engagement data key (envelope encryption), access logged, crypto-shredding at end of retention |
| Supply chain | Images pinned by digest, cosign verification, SBOM, SLSA provenance on releases, tool and template versions frozen per engagement |
| Loot leakage into logs or prompts | Loot only in vault; redaction before trace, Langfuse and model calls |
| Reaching in from the target network | Runners pull over mTLS, expose no ports |
| Insider misuse | Two-person rule (enterprise), audit chain, alert on unsigned scope |
| Model provider exposure | Local model mode, redaction, record of which model saw which data |

Squire, or any runtime sensor with Falco rules, watches Knight's own containers. The last milestone before a public release is Knight testing Knight.

## 7. Attack graph

The planner reasons over a graph, not a list.

- Nodes: host, service, identity (user, service account, API key, agent), data store, external SaaS, pipeline.
- Edges: `reaches`, `authenticates_as`, `trusts`, `sends_to`, `pulls_from`, `runs_as`, `can_write`.
- Priority = value of what a path reaches × likelihood the path works (CVSS, EPSS, KEV, confirmed or suspected).

Engagement graphs are thousands of nodes, not millions. They live in Postgres tables and are loaded into memory (networkx) for path finding. A dedicated graph database is not needed at this size.

## 8. Data layer

**Postgres 16 with pgvector, one instance.**

| Data | Storage | Why |
|------|---------|-----|
| Engagements, runs, approvals, findings, graph | Relational tables | Relationships and transactions: an approval and the run it unlocks commit together or not at all |
| Tool output metadata, variable per tool | JSONB columns | Flexible like a document store, indexed, inside the same transaction |
| ATT&CK, ATLAS, CAPEC, CWE, CVE, KEV, EPSS | Relational tables keyed by ID | Exact lookups; similarity search returns the wrong CVE |
| Guides, emulation plans, Sigma descriptions, past reports | Full text + pgvector, hybrid ranking | Search by meaning where there is no ID; keyword search keeps exact terms |
| Raw artifacts | Encrypted files by hash (local disk or S3-compatible) | Large blobs do not belong in rows |
| Audit chain | Append-only table, each row carries the previous row's hash | Tamper evidence |

Speed: an indexed lookup takes well under a millisecond. A Knight step is bound by tool runtime (seconds to minutes) and model latency (seconds), so the database is never the bottleneck. NoSQL would give up transactions and joins and gain nothing Knight needs; JSONB already covers schemaless tool output.

### Job queue and caching

Runners pull jobs from a Postgres table with `SELECT ... FOR UPDATE SKIP LOCKED`, which gives each job to exactly one runner and survives restarts. No Redis. Rate limits live in the egress proxy, and model and knowledge base caching is in-process. Redis or a message broker is added only if a deployment runs enough runners that Postgres polling shows up in measurements.

### Proxies

| Proxy | Where | Job |
|-------|-------|-----|
| Ingress (Caddy, Traefik or Envoy) | In front of the API server, enterprise mode only | TLS and mTLS termination, load balancing across API replicas |
| Egress proxy (Envoy) | Between every web, identity, ai and mcp lane and the targets | Enforces the scope allowlist at the network layer, records every request and response as evidence, rate limits per target to protect fragile systems, gives every run fixed announced source IPs for white cell deconfliction |
| Runner firewall (nftables) | On each runner | Covers non-HTTP traffic (nmap, raw TCP) the egress proxy cannot see; same allowlist, generated from the scope file |

## 9. Knowledge base

Public, versioned sources, mirrored locally and read-only. Each source is pinned to a release, so a run records exactly what Knight knew.

ATT&CK (STIX), ATLAS, CAPEC, CWE, NVD, CISA KEV, FIRST EPSS, OWASP WSTG, OWASP LLM Top 10, OWASP agentic AI guidance, CTID Adversary Emulation Library, Atomic Red Team, Sigma rules.

Retrieved text is reference data. It is cited by source and ID, passes the same taint rules as tool output, and never contains proof-of-concept exploit code.

## 10. Lanes

| Lane | Target surface | Default tools (free) |
|------|----------------|----------------------|
| scout | Hosts, services, DNS, certs, public org signals | nmap, subfinder, dnsx, testssl.sh |
| web | Web apps, APIs, GraphQL, single-page apps, logged-in flows | ZAP, Burp (verify), schemathesis, Playwright |
| identity | OAuth, OIDC, SAML, JWT, Keycloak, AD | jwt_tool, BloodHound CE |
| ai | Chatbots, RAG, agents | garak, PyRIT |
| mcp | MCP servers and clients | mcp-scan, MCP fuzz harness |
| infra | Known CVEs, network services | nuclei, Metasploit (sign-off) |
| cicd | Pipelines, Actions, runners, registries | zizmor, poutine, Gato-X |
| cloud-audit | Cloud and Kubernetes config, read-only | Prowler, kubescape |
| re | Binaries, apps, firmware (isolated VM) | REA, Ghidra |
| capture | Traffic on segments the scope lists under `capture:`: plaintext protocols, weak TLS, what crosses each trust boundary, and Knight's own traffic for the evidence chain | tshark, Zeek |

Paid alternatives, swap instructions and adapter interface: `docs/TOOLS.md`.

### Browser control (Playwright)

Some targets can only be tested through a real browser: single-page apps that build pages in JavaScript, login flows with redirects and multi-factor prompts, chat interfaces, and bugs that only fire in the DOM. The web lane runs Playwright with headless Chromium for these. The ai lane uses the same profile to drive chatbot interfaces.

What the browser is used for:
- Logging in as each test account in the scope's `accounts:` block (credentials come from vault handles) and replaying each role's requests as every other role, to find access control bugs.
- Crawling pages that ZAP's spider cannot render, and feeding discovered endpoints back to ZAP.
- Walking OAuth, OIDC and SAML flows step by step for the identity lane.
- Confirming DOM-based XSS and client-side bugs for the verifier.
- Screenshots, HAR files and DOM snapshots as evidence.

How it is contained:
- Typed actions only: `open(url_ref)`, `login(account_ref)`, `click(selector_ref)`, `fill(field_ref, value_ref)`, `capture()`. The model never writes JavaScript for the browser to run.
- Every URL must resolve to an in-scope target; all browser traffic goes through the egress proxy.
- A fresh browser context per job: no saved profile, no extensions, no password manager, downloads and file uploads off unless the scope allows them.
- Page content is target data. It reaches the planner only through parsers and the quarantined reader, never as raw text.
- The browser runs inside the lane container with the same seccomp profile, memory cap and timeout as any other tool.

Knight never drives the operator's own browser. Its browser is disposable and lives only inside the lane.

## 11. Telemetry

- **Audit chain** (the record of truth): hash-chained, append-only, exported with the report.
- **Langfuse**: model calls, prompts, tokens, latency, costs. Redacted before export.
- **OpenTelemetry**: optional export to the enterprise's own stack.
- **Joust adapters**: read detections from Squire, Falco, Wazuh, Splunk, Sentinel, Datadog.
- **No phone-home.** Knight sends nothing to the project. Any usage telemetry is opt-in.

## 12. Platforms

Knight's CLI is a Python package (installed with `uv` or `pipx`) or a single container. Tools always run in containers.

| Platform | Container runtime | Notes |
|----------|-------------------|-------|
| Linux x86_64 / arm64 | Docker or Podman | Full feature set; host networking available for raw scans |
| macOS (Apple Silicon, Intel) | Docker Desktop, OrbStack or Colima | Containers run in a VM, so raw SYN and ARP scans cannot see the local LAN; Knight falls back to TCP connect scans or a Linux runner. RE lane VM through Lima. |
| Windows | WSL2 + Docker | Supported through WSL2 only |

All images are multi-architecture (amd64 + arm64). CI tests all three platforms.

## 13. Engagement lifecycle

1. `knight init`: scope worksheet, authorization letter hash, rules of engagement, white cell contacts, source IPs announced.
2. Recon, classify, decide, exploit, verify (see `roadmap.md` section 4).
3. Stop conditions at any time: halt, real attacker found (stop and escalate), sensitive data found (prove by metadata only), fragile system behavior (back off).
4. Cleanup: every change Knight made is reverted from its change log; cleanup attestation generated.
5. Report: findings, evidence chain, Joust score, ATT&CK and ATLAS mapping, exports (Markdown, HTML, PDF, SARIF, JSON).
6. Retest: rerun a single finding after the fix and close it with fresh evidence.
7. Retention: evidence kept for the agreed period, then the data key is destroyed.

## 14. Knight's own delivery pipeline

- PR: ruff, mypy, pytest, `conftest verify`, Semgrep, gitleaks, zizmor on Knight's own workflows, Trivy on images, adversarial injection tests, real-tool lane runs against the lab, golden-run diff.
- Release: semantic versioning, release-please, signed tags, cosign-signed multi-arch images, SBOM, SLSA provenance, changelog.
- Supply chain: dependencies pinned with hashes, Dependabot or Renovate with review, Actions pinned by SHA.
- Evaluation: Knight scored on public benchmarks (Cybench, AutoPenBench) and the lab golden run on each release, so capability claims carry numbers.

## 15. Extensibility

- A lane is a Python entry point plus a container image plus a tool profile (fixed argv templates, parser, evidence schema) plus a policy test. A lane without a policy test is refused at load time.
- Detection adapters and report exporters use the same plug-in pattern.
- Third-party commercial tools are integrated through adapters only; Knight never redistributes them.

## 16. Explicit non-goals

C2 frameworks and implants; automated social engineering or profiling of named people; tampering with the defender's telemetry or logs; attacks on cloud provider infrastructure; denial of service; any target without a signed scope.

## 17. Zero trust and single sign-on

Built against NIST SP 800-207: no request is trusted because of where it comes from. Every request is authenticated, authorized and logged, every time.

### Policy enforcement points

| Point | Checks |
|-------|--------|
| Ingress proxy | Valid mTLS client cert or valid OIDC session; device posture header when the enterprise IdP provides one |
| API server | Token signature, issuer, audience, expiry, role claims; per-route authorization through OPA |
| Policy gate | Every tool call (lane, tool, target, window, approval) |
| Egress proxy and runner firewall | Every packet leaving a lane |
| Vault | Every credential and loot read, bound to workload identity |

### Human identity (SSO)

- OIDC with any standard identity provider: Keycloak (bundled for self-hosted), Okta, Microsoft Entra ID, Google Workspace. SAML through the IdP's OIDC bridge.
- Roles come from IdP group claims, mapped in config: `knight-operator`, `knight-approver`, `knight-auditor`, `knight-viewer`.
- SCIM provisioning so removing someone in the IdP removes their Knight access within minutes.
- Short sessions (8 hours max, 15 minutes idle for approvers), refresh tokens rotated, tokens bound to the client (DPoP) where the IdP supports it.
- Step-up authentication for approvals: a WebAuthn (hardware key or passkey) signature over the approval payload. Session cookies alone never approve anything.
- Break-glass: two sealed local admin accounts for IdP outages, every use alerts and lands in the audit chain.

### Workload identity

- Every component and every lane run gets a SPIFFE ID issued by SPIRE (or the vault's PKI in the single-operator install), with certificates that live minutes, not months.
- Service-to-service traffic is mTLS only. No shared secrets between components.
- Lanes exchange their workload identity for a run-scoped vault token (RFC 8693 token exchange). The token names the run, lane and expiry and is useless outside them.
- MCP servers authenticate callers with the same identities. The MCP authorization spec (OAuth 2.1 with resource indicators) is followed so tokens issued for one lane's server are rejected by every other server, which prevents token passthrough.

### Single-operator mode

The same model with smaller parts: local Keycloak or a local passkey, vault PKI instead of SPIRE, everything on one machine. Solo mode is weaker in specific ways, listed in section 23.

## 18. Scale

Red team traffic is light. A full engagement is thousands to low millions of requests spread over days, most of it from scanners whose speed is limited on purpose so targets do not fall over. The control plane handles one decision per step, a few per second at most. The bottlenecks are tool runtime, target rate limits and model latency, never request throughput.

Scaling is horizontal on the execution plane:

- More runners pull from the same Postgres queue (`SKIP LOCKED`).
- More API replicas behind the ingress proxy.
- Engagements are isolated by tenant id in every table, with Postgres row-level security as a second check.
- Evidence moves to S3-compatible object storage when local disk is not enough.

Exfiltration testing never moves real data. Knight plants a canary file of synthetic records and measures whether, how fast and through which channel it can leave, capped in size. Proof of reach is metadata and hashes.

No separate high-throughput plugin is planned. If a deployment ever measures the control plane as the bottleneck, the first steps are read replicas and a message broker, in that order.

## 19. Communication styles

### How Knight's own parts talk

| Path | Style | Why |
|------|-------|-----|
| Operator and integrations to API | REST over HTTPS, OpenAPI spec | Simple, cacheable, every tool speaks it |
| Live run view in CLI or web UI | Server-Sent Events (SSE) | Server to client stream only; simpler than WebSockets and passes through proxies |
| Runner to control plane | HTTPS long polling over mTLS (runner always initiates) | Keeps runners free of inbound ports; gRPC streaming is the upgrade path if measured need appears |
| Harness to lanes | MCP: stdio for local lanes, Streamable HTTP for remote runners | One standard tool boundary per lane |
| Knight to the outside (Slack, Teams, Telegram, SIEM, ticketing) | Outbound webhooks, HMAC signed, timestamped, retried with backoff | Notifications for approval requests, halts, findings |
| Detections into the Joust | Pull from SIEM APIs; optional signed inbound webhook from Falco, Squire or similar | Pull is the default because it needs no open port |

Inbound webhooks never carry authority. A chat message can say an approval is waiting; the approval itself happens in Knight with a WebAuthn signature.

### What Knight tests on targets

| Style | Common flaws | Lane and tools |
|-------|--------------|----------------|
| REST and OpenAPI | Broken object and function level authorization, mass assignment | web: ZAP, schemathesis |
| GraphQL | Introspection left on, query depth abuse, batching to bypass rate limits | web: ZAP, graphql-cop |
| WebSockets | Cross-site WebSocket hijacking, no auth after the upgrade, message injection | web: ZAP, Burp |
| Server-Sent Events | Missing auth on the stream, data leaks across users | web |
| Webhooks (target receives) | No signature check, replay accepted, oversized payloads | web |
| Webhooks (target sends to a URL you register) | SSRF (server-side request forgery) to internal services and cloud metadata | web, verified through the canary listener |
| gRPC | Server reflection left on, missing per-method authorization, plaintext | web: grpcurl |
| Message brokers (Kafka, RabbitMQ, MQTT, Redis, NATS) | Unauthenticated access, readable or writable topics that privileged workers consume | infra: nmap, nuclei |
| MCP (JSON-RPC) | Tool poisoning, token passthrough, missing authorization | mcp: mcp-scan, fuzz harness |

## 20. Budgets and limiters

Every limit lives in one `limits:` block in the scope file. Defaults ship in `knight.toml`; the scope file can only tighten them unless the operator passes `--allow-raise`.

```yaml
limits:
  model_usd_max: 25.00        # hard stop for the run
  model_usd_warn: 0.8         # notify at 80 percent
  tokens_max: 4000000
  wall_clock_max: 8h
  steps_per_job_max: 50
  no_progress_steps: 5        # end a job after 5 steps with no new evidence
  requests_per_second_per_target: 10
  bytes_out_per_target_max: 50MB
  concurrent_lanes: 3
  cpu_per_lane: 2
  memory_per_lane: 2GiB
```

### Estimate before the run

`knight plan --estimate` builds the plan without running anything and prints, per lane and in total: expected model calls, tokens and dollars at current provider prices, tool runtime, request count per target, and a low, likely and high range. The estimate is saved in `run.json` and compared with actual spend afterward, so estimates improve with each release.

### Spend less without losing quality

- Model routing by task: a small or local model parses, summarizes and fills schemas; the strong model plans and argues the decision gate. Configured per role in `knight.toml`.
- Prompt caching for the static parts (tool catalog, scope, knowledge base excerpts).
- Deterministic tools do the work they are good at; the model only decides what to run next.
- Results cached by input hash inside a run, so a repeated scan reuses evidence.

### What happens at a limit

The harness stops the job, writes what was covered and what remains unknown, and the planner continues with other jobs that still have budget. Hitting the run-level dollar or time cap pauses the whole run with a resume command that shows the extra cost of continuing.

## 21. Approvals without friction

Knight stops for a human only when a decision carries real risk. Everything else runs.

### Safety profiles

| Profile | Runs without asking | Asks |
|---------|--------------------|------|
| `passive` | Recon, public sources, config audits | Nothing else is allowed |
| `safe_active` (default) | Recon, scanning, non-destructive verification, read-only checks | Anything exploit class |
| `exploit` | All of the above plus exploits pre-approved in the scope | Exploits not pre-approved, anything on the fragile list |

### Fewer, better approvals

1. **Standing approvals in the scope.** The rules of engagement can pre-approve technique classes per target, for example `pre_approved: [{target: juice-shop, tools: [sqlmap, metasploit], modules: [...]}]`. They are signed once with the scope and never asked again.
2. **Approve the plan, not each step.** After Classify, the operator reviews one batch: the ranked jobs with their exact commands. One signature covers the batch. The signature binds each step's argument hash and a nonce, so it cannot be reused for a different command.
3. **Asynchronous approval.** A waiting step never blocks the run. Other lanes keep working, the request goes to the operator's channel (CLI, Slack, Teams, Telegram), and the step runs when signed.
4. **Approval expiry is generous by default** (the engagement window) and can be shortened per scope.

Hard stops that always interrupt: kill switch, signs of a real attacker, sensitive data found, a target showing distress, repeated policy refusals (a likely injection), and any step outside the signed scope or plan.

A run under `safe_active` with standing approvals for its main techniques asks the operator roughly once per phase, not once per step.

## 22. Models: bring your own

Knight ships no model. The person running it chooses one per role in `knight.toml`:

```toml
[models]
planner  = "anthropic:<model-id>"     # plans and argues the decision gate; needs the strongest model
reader   = "ollama:<local-model>"     # quarantined reader; small and local is fine
parser   = "ollama:<local-model>"     # fills schemas from tool output
```

| Option | Good for | Watch out for |
|--------|----------|---------------|
| Hosted API (Anthropic, OpenAI, Google) | Best planning quality, no hardware | Cost (capped by `limits:`), client data leaves the network (governed by `model_policy`), provider usage policies; offensive security use may need the provider's verified access program, and a provider refusal ends that step |
| Local through Ollama, vLLM or any OpenAI-compatible server | Data never leaves the machine, no per-call cost, no provider policy blocks | Needs a GPU for a capable planner; small local models plan poorly, so expect lower solve rates and say so in the report |
| Mixed (recommended default) | Strong hosted planner, local reader and parser | Target data reaches the hosted model only through typed fields after redaction |

Connections use each provider's own SDK plus one generic OpenAI-compatible endpoint, which covers Ollama, vLLM, LM Studio and most gateways. No third-party model router is a dependency.

Knight is built to need the model as little as possible: tools do the work, the model picks the next step from typed references, and parsing is deterministic code where it can be. A weaker model makes Knight slower and less thorough. It does not make it less safe, because every safety property sits outside the model.

`knight doctor` checks the configured models: reachable, supports tool calls or structured output, context length, and a test prompt under the active `model_policy`. `knight demo` replays a recorded golden run with recorded model responses, so a first-time user sees a full engagement without an API key or a GPU.

Every run records the provider, model id, version and access tier in `run.json`, and METRICS.md publishes results per model so users can pick with evidence.

## 23. One repo, two modes

Solo and team are the same codebase. Each piece of infrastructure sits behind a small interface with two implementations, picked by `mode` in `knight.toml`. Docker Compose profiles start only what the mode needs (`docker compose --profile team up`).

| Interface | Solo (default) | Team |
|-----------|---------------|------|
| Database | Postgres in one container | Postgres, managed or replicated |
| Secrets and loot | Encrypted file store (age), key in the OS keychain | HashiCorp Vault |
| Human identity | Local passkey (WebAuthn) | OIDC single sign-on, SCIM, group roles |
| Workload identity | Knight's built-in certificate authority issuing short-lived certs | SPIFFE IDs from SPIRE |
| Approvals | ed25519 key held by the operator | WebAuthn signatures, two-person rule |
| Egress control | nftables rules plus Knight's built-in forward proxy | Envoy egress proxy |
| Traces | OpenTelemetry spans to local JSONL, viewed with `knight trace` | Same spans exported to Langfuse or any OpenTelemetry backend |
| Audit chain | Hash-chained table, always on | Same, plus export to the SIEM |

What solo gives up, stated plainly: no separation between operator and approver, one host holds everything, and identity rests on one person's key. Solo is for a single tester on systems they own or are authorized to test. Engagements that need separation of duties use team mode.

CI runs the full test suite against both modes on every pull request, so neither one rots.

### Telemetry in both modes

Knight writes every trace once, in the OpenTelemetry GenAI format. Where it goes is configuration:

- Solo: a local JSONL file per run, readable with `knight trace <run>`, no extra services.
- Team, or anyone who wants dashboards: Langfuse (it accepts OpenTelemetry), Datadog, Honeycomb, Grafana Tempo or any other backend.

Langfuse is the recommended viewer. It is not the default because a self-hosted Langfuse brings its own database, ClickHouse, Redis and object storage, which is too heavy for a first run. The audit chain, which is the record of truth, does not depend on any of them.

## 24. Container privileges

The real risk with Docker is the daemon: anything that can talk to the Docker socket can become root on the host. Knight's runner starts lane containers, so it is designed around that.

- **Rootless by default.** Solo mode runs on rootless Podman or rootless Docker. The runner and every lane run as an unprivileged user; a container escape lands as that user, not root.
- **The socket is never mounted into a container.** Lanes cannot start other containers.
- **Every lane container:** non-root user, read-only root filesystem, all Linux capabilities dropped, no privileged mode, no host network, seccomp profile, memory, CPU and process limits. The scout lane alone receives `NET_RAW` and `NET_ADMIN` for raw scans, and only when the scope allows them.
- **Stronger isolation on request:** gVisor or Kata Containers as the container runtime for lanes that touch hostile content (web, ai, mcp); a disposable VM for the reverse engineering lane.
- **Kubernetes for team mode, not as a requirement.** A Helm chart deploys the control plane and runners with Pod Security Standards set to `restricted`, one namespace per engagement, NetworkPolicies generated from the scope, and RuntimeClass for gVisor. Kubernetes adds isolation and scheduling for teams that already run it; it is not needed to run Knight safely.

`knight doctor` reports whether the runtime is rootless and refuses exploit-class work on a rootful runtime unless the operator passes `--allow-rootful` and the choice is written to the audit log.


## 25. Authorization modes

Knight always requires a scope file. What changes between deployments is how the authority behind that scope is proven. The operator picks a mode at `knight init`, and the choice is recorded in every run.

| Mode | For | Proof recorded | Limits |
|------|-----|----------------|--------|
| `letter` | Consultants and third-party testers | Hash of the signed authorization letter and rules of engagement | Targets in the scope |
| `internal` | In-house red, purple and white teams | Internal approver's identity, the change or engagement ticket id, and the approver's signature on the scope | Targets in the scope; team mode requires a second approver for exploit-class steps |
| `self_owned` | Individuals testing their own systems and the bundled lab | A typed ownership statement | Private address ranges, loopback and the bundled lab only |

There is no mode without a scope and no switch that disables the gate. An organization that wants different rules changes the policy through a signed policy update, which is itself recorded in the audit log.
