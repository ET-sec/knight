# Knight architecture

Status: design. Nothing here is claimed as built unless the milestone table in [roadmap.md](roadmap.md) says so. Standards language follows [standards.md](standards.md); decision logic is in [how-knight-decides.md](how-knight-decides.md). This page describes solo mode, which ships first; team-mode infrastructure and later work are in [team-mode.md](team-mode.md).

Acronyms: DNS Security Extensions (DNSSEC), Registration Data Access Protocol (RDAP), command line interface (CLI), application programming interface (API), Open Policy Agent (OPA), mutual Transport Layer Security (mTLS), Model Context Protocol (MCP), large language model (LLM), single sign-on (SSO), OpenID Connect (OIDC), identity provider (IdP), secure computing mode (seccomp), reverse engineering (RE), kernel-based virtual machine (KVM), virtual machine (VM), software bill of materials (SBOM), Supply-chain Levels for Software Artifacts (SLSA), Secure Hash Algorithm 256 (SHA-256), Secure Hash Algorithm 1 (SHA-1), IP version 4 (IPv4), IP version 6 (IPv6), Common Vulnerability Scoring System (CVSS), Exploit Prediction Scoring System (EPSS), Known Exploited Vulnerabilities (KEV), JSON binary storage type in Postgres (JSONB), structured query language (SQL), MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), Adversarial Threat Landscape for AI Systems (ATLAS), Common Attack Pattern Enumeration and Classification (CAPEC), Common Weakness Enumeration (CWE), Common Vulnerabilities and Exposures (CVE), Structured Threat Information Expression (STIX), National Vulnerability Database (NVD), Cybersecurity and Infrastructure Security Agency (CISA), Forum of Incident Response and Security Teams (FIRST), Open Worldwide Application Security Project (OWASP), Web Security Testing Guide (WSTG), Center for Threat-Informed Defense (CTID), Domain Name System (DNS), Open Authorization (OAuth), Security Assertion Markup Language (SAML), JSON Web Token (JWT), Active Directory (AD), retrieval-augmented generation (RAG), continuous integration and continuous delivery (CI/CD), Secure Shell (SSH), Windows Remote Management (WinRM), Transport Layer Security (TLS), test access point (TAP), Switched Port Analyzer (SPAN), Document Object Model (DOM), cross-site scripting (XSS), HTTP Archive (HAR), Hypertext Transfer Protocol (HTTP), Transmission Control Protocol (TCP), User Datagram Protocol (UDP), synchronize packet (SYN), Address Resolution Protocol (ARP), local area network (LAN), Windows Subsystem for Linux 2 (WSL2), Static Analysis Results Interchange Format (SARIF), JavaScript Object Notation (JSON), continuous integration (CI), pull request (PR), Python Package Index (PyPI), National Institute of Standards and Technology Special Publication (NIST SP), Representational State Transfer (REST), Server-Sent Events (SSE), gRPC Remote Procedure Calls (gRPC), hash-based message authentication code (HMAC), security information and event management (SIEM), server-side request forgery (SSRF), command and control (C2), JSON Lines (JSONL), OpenTelemetry (OTel), generative AI (GenAI), Internet Protocol (IP), Server Name Indication (SNI), graphics processing unit (GPU), software development kit (SDK), operating system (OS), identifier (ID), Hypertext Transfer Protocol Secure (HTTPS), uniform resource locator (URL), Hypertext Markup Language (HTML), Portable Document Format (PDF), user interface (UI), Message Queuing Telemetry Transport (MQTT), NATS messaging system (NATS), central processing unit (CPU), software as a service (SaaS), Web Authentication (WebAuthn).

Knight is an open source red team agent that plans from threat intelligence. It plans an authorized engagement, runs narrow tool lanes under a policy gate, verifies every finding, keeps an evidence chain built for audit review, and scores itself against the defender's detections.

## 1. Design principles

1. **Only the harness runs tools.** A model can propose a call, and code decides whether it runs. The harness checks every request against the gate and runs the tool itself.
2. **Assume the model will be fooled.** Every safety property holds even when the model follows a planted instruction.
3. **Fail closed.** If the gate, the vault, the trace or the network policy is unavailable, nothing runs.
4. **Every report claim has stored evidence.** Each claim resolves to a stored artifact by hash.
5. **Least privilege per lane, per run.** Identities and credentials are scoped to one lane, one engagement, one run.
6. **Knight reverts its changes and leaves the client's logs alone.**
7. **Standard parts.** Knight uses one Postgres database, plain containers and standard file formats, and builds something new only where it adds safety.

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
 |  runner: scout | web | identity | ai | mcp | infra | emulate          |
 |          capture | cicd | cloud-audit | re lane (VM)                 |
 |  each lane = one container, one MCP server, one identity,            |
 |  read-only root fs, egress allowlist = scope                          |
 +-----------------------------------------------------------------------+
                               |
                          in-scope targets only
```

| Component | Job | Holds |
|-----------|-----|-------|
| Planner | Code that classifies and scores findings, builds the attack graph from parsed tool output, turns it into candidate jobs and selects the top-ranked one ([decision 0010](decisions/0010-deterministic-selector.md)); runs the decision review and assigns jobs | Typed findings, graph, knowledge base lookups. No tools. |
| Advisor | An optional model that proposes a few extra candidate jobs by reference and writes the Skeptic and Defender notes. It never chooses: its proposals are scored and gated like every other candidate | Typed fields and references only. No tools. |
| Quarantined reader | Reads raw text (pages, docs, banners) when a field is not enough | No tools, no memory; answers only with enums, booleans and byte-range references into stored evidence, under a fixed schema |
| Harness | The loop: selected job, validation, gate, execution, evidence, parsing, trace. A tool's parser runs in a confined child process on macOS (`src/knight/sandbox.py`) and in the harness process elsewhere, which the run record states as `parser_sandbox` | The only code path that runs tools |
| Policy gate | Decides every call: authorization, lane, tool and profile class, single host, target, window, approval, decoys, kill switch | OPA policy, scope data and the tool catalog (`catalog/tools.yaml`) |
| Lanes | Run one family of tools | Their own tools only, short-lived credentials |
| Verifier | Reproduces each finding with a second tool | Replay and read-only rights |
| Reporter | Writes the report and Joust score from evidence | Read-only evidence access |
| Vault | Run credentials and captured loot (in solo mode a loot store sealed per engagement, built; HashiCorp Vault in team mode) | Agents get handles, never secrets |
| Evidence store | Raw artifacts sealed to each engagement's own public key under keyed names, with the plaintext SHA-256 in the audit chain ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md)) | Writers seal and cannot read back; one reader holds the engagement's key |
| Audit chain | Hash-chained log of every decision and call | Append-only |

**Decision review.** Before an exploit or capture step, the Skeptic and the Defender write notes into the decision record for the operator. They start as fixed checks in code ([decision 0017](decisions/0017-model-providers-and-advisor.md), `src/knight/notes.py`): the Skeptic names a crown jewel touched, no declared cleanup, a never-auto effect, a host known only by inferred facts, and first contact with a host; the Defender names a step ranked first, a standing approval that names it, and a declared cleanup with no lasting effect. Model-written notes come later. Either way they are advisory: they cannot change the gate, the priority formula, the ranking or the approval.

## 3. The harness loop

```
candidates = rules(graph) + advisor proposals (typed, capped, optional)
job = selector(candidates)   (formula score, fixed tie-break, deterministic)
  -> schema check   (unknown tool or bad argument types: refuse)
  -> taint check    (argument came from target data and is not in scope: refuse)
  -> gate           (OPA: authorization, lane, tool and profile class, single host,
                     target, window, approval, decoy, halt)
  -> budget check   (steps, wall clock, retries, model spend)
  -> execute        (fixed argv per tool profile, no shell, timeout, resource caps)
  -> evidence       (hash raw output, encrypt, store, record coverage and limits)
  -> parse          (raw output to typed fields; caps on length and charset)
  -> trace          (append to audit chain, write OpenTelemetry span)
  -> back into the graph as typed fields, or a structured refusal with reasons
```

A job holds typed parameters only (target reference, port list, profile name), whether it came from a rule or from the advisor. No model writes command line flags, so it cannot add `--script` or redirect output. Each call names exactly one host; ranges belong in the scope, and the harness expands them into one call per host so exclusions and decoys are checked for every address.

When a tool's profile declares `output`, today nmap's and naabu's scout profiles, the call starts its image with stdin open and `--entrypoint` naming the in-image wrapper at `/usr/local/bin/knight-wrapper` (built from [wrapper/](../wrapper/README.md)), which runs the tool and writes its output as frames, and the harness sends it a control header and heartbeats on stdin, hands its stdout to the frame reader as it arrives, and gives each verified member its keyed name only once the final frame matches the tool's exit ([decision 0041](decisions/0041-framed-output-sha256-inputs-and-bake.md)); the lab name lookup runs nmap unwrapped.

## 4. Trust layers for untrusted input

Every byte that comes from a target is hostile. Each layer holds if the one above it fails.

| # | Layer | Stops |
|---|-------|-------|
| 1 | Typed parsing with caps | Instructions hidden in banners, headers, page text |
| 2 | Quarantined reader (dual-LLM pattern) | Instructions in prose the planner needs summarized |
| 3 | Reference-only arguments and taint marks (ideas from the CaMeL design, without its fixed-plan guarantee, since Knight replans) | A target-supplied value becoming a new target or argument |
| 4 | Policy gate, out of process, fail closed | Unauthorized scopes, out-of-scope calls, unapproved exploits, forged approvals |
| 5 | Network egress allowlist per lane container | A fully hijacked lane with the gate bypassed |
| 6 | Canary credential + independent monitor (Falco) | Silent misbehavior; halts the run |

## 5. Identity and access

| Identity | Authenticates with | Can | Cannot |
|----------|-------------------|-----|--------|
| Operator | Solo: approvals signed with an ed25519 key, plus an optional passkey signature ([passkeys.md](passkeys.md)). Team: SSO (OIDC) plus a hardware key for approvals | Sign scope, approve, halt | Approve own request in team mode |
| Approver (team mode) | SSO + hardware key | Approve exploit-class and capture-class steps | Start runs |
| Policy admin (team mode) | SSO + hardware key | Change policy through a signed, tested, audited update ([decision 0008](decisions/0008-no-master-override.md)) | Approve steps, bypass the gate |
| Auditor | SSO | Read audit chain and reports | Read loot |
| Planner | Workload identity | Read typed state and knowledge base, write decision records | Call tools |
| Lane (per run) | Short-lived run credential from the vault, mTLS cert | Its own tools on in-scope targets | Other lanes' tools, loot, approvals |
| Verifier | Workload identity | Replay findings | New exploit-class targets |
| Runner | mTLS cert, pulls jobs | Start lane containers it is assigned | Accept inbound connections |

A per-call approval is a signature over `{engagement, run_id, lane, tool, profile, target, args_sha256, exec_sha256, signed_by, expires, nonce}`, where `exec_sha256` is the hash of what the call runs ([decision 0021](decisions/0021-approval-2.md)) and `nonce` is a random one-time value `knight approve` writes in. The harness verifies the signature, checks every field against the call and refuses a nonce already spent; it spends the nonce once the gate allows the call and the tool's guard is up, just before the tool starts. The audit chain decides whether a nonce was spent: the spend sits in the call's commit, its one `call_started` entry, written under the chain's write lock with the call's start and its plan claim (`src/knight/commit.py`); chains from before it hold an `approval_spent` entry, which every reader still reads. Solo mode also keeps spent nonces in a local SQLite file (`$KNIGHT_HOME/approvals.db`) as a second witness, written after the chain entry, and a call is refused when either one names its nonce; team mode moves that ledger to Postgres. The gate then checks that every field matches the call, that `signed_by` equals the scope's `operator`, that `signature_verified` is true and that the approval has not expired. The commit reads the expiry again under the chain's lock, so an approval that runs out while the call looks its target up, builds its images or starts its guard is refused there and its nonce stays unspent; the same check refuses a window that has ended, a halt file, and a halt that landed after the call began even when a resume lifted it, counted by the `halt` entries in the chain, and the stop is asked once more after the commit, just before the tool. `policy/gate.rego` is the reference. A stolen browser session cannot produce one. A batch approval over a recorded plan, standing approvals in the signed scope and the scope's autonomy level are the other ways a call is approved (section 21).

## 6. Protecting Knight itself

| Threat | Control |
|--------|---------|
| Target attacks back through crafted responses | Disposable lane containers, read-only root, seccomp, no shared volumes, fuzzed parsers, size limits |
| RE lane opens hostile binaries | Disposable VM per run (Lima on macOS, KVM or Firecracker on Linux), destroyed afterward |
| Stolen operator session | Signed approvals (ed25519 key in solo mode, with a passkey signature too once the scope lists approvers, unless the scope lets the key file approve alone; in the enterprise design an administrator's file can do the same, and the team design uses a hardware key); scope changes need a new signed authorization |
| Evidence theft | A key per engagement: writers seal to its public key and cannot read back, its root is kept wrapped under the operator's passphrase, and `knight engagement close` destroys it, which shreds the evidence ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md), [decision 0033](decisions/0033-legal-hold-close-and-backups.md)); access logging is planned |
| Supply chain | Images pinned by digest, or built from a repository folder that pins its base by digest and tagged by the hash of its files, with the full hash checked in an image label before reuse (the crawler also pins its packages by hash, naabu its Go modules and nmap its source tarball, and the guard, naabu and nmap pin Alpine packages by version); origin and upstream recorded for every catalog tool; cosign verification, SBOM, SLSA provenance on releases, tool and template versions frozen per engagement |
| Loot leakage into logs or prompts | Loot only in vault; redaction before traces, trace exports and model calls |
| Reaching in from the target network | Runners pull over mTLS, expose no ports |
| Insider misuse | Two-person rule (team mode), audit chain, alert on unsigned scope |
| Model provider exposure | Local model mode, redaction, record of which model saw which data |

Squire, or any runtime sensor with Falco rules, watches Knight's own containers. Before a public release, Knight is tested by attacking Knight itself; findings are fixed or listed in [LIMITATIONS.md](../LIMITATIONS.md).

## 7. Attack graph

The planner stores what it learns as a graph of hosts, identities and the trust between them. The graph is built only from parsed tool output; no model text becomes a node, an edge or an attribute ([decision 0010](decisions/0010-deterministic-selector.md)).

- Nodes: host, service, web app, page, identity (user, service account, API key, agent), data store, external SaaS, pipeline, plus one `vantage` node for the position Knight tests from.
- Edges: `exposes` (a host offers a service or a web app), `reaches`, `serves` (a scanned service serves a crawled web app), `contains` (a web app holds a page), `authenticates_as`, `trusts`, `sends_to`, `pulls_from`, `runs_as`, `can_write`.
- Priority uses the published formula in [how-knight-decides.md](how-knight-decides.md): reach x impact x likelihood x confidence.

**Built today (solo mode):** `knight graph <engagement>` builds the graph from the scout lane's parsed nmap and naabu records and the web lane's parsed crawl records ([src/knight/graph.py](../src/knight/graph.py)). It makes host and service nodes, an `exposes` edge from each host to each of its services, and a `reaches` edge from `vantage` to each open service. A finished crawl adds a web app node for the origin it crawled and a page node for each path it fetched, with an `exposes` edge from the host, a `reaches` edge from `vantage`, a `serves` edge from the scanned service on the same address and port when there is one, and a `contains` edge to each page.

- **The audit chain is the index.** The builder reads the chain once and verifies it, then reads only the run records that finished calls in the chain name. It refuses to build if a record's SHA-256 no longer matches the chain, if the record disagrees with its chain entry (engagement, run, target or evidence hash), if its shape is wrong, or if an evidence file it cites no longer matches its hash. Editing or planting a run record alone cannot add, change or hide a fact. `knight findings`, `knight pages <engagement> <run_id>`, `knight assets <engagement> <run_id>` and `knight osint list` read the same way, through [src/knight/records.py](../src/knight/records.py), the one module that names the evidence folders; `scripts/check_repo.py` fails on an evidence folder path built anywhere else under `src/knight`. Someone who can also rewrite or truncate the chain can, until the chain head is anchored outside the machine ([threat model 4.7](threat-model.md#47-evidence-store-and-audit-chain), Gap).
- **IDs carry no text a target supplied.** A node ID is built from the call's target as the gate approved it, in the gate's canonical form (lower case, no trailing dot, IP addresses compressed), a canonical IP address, the port number and a protocol from a fixed set (tcp, udp, sctp), as in `service:juice-shop.lab.test@172.18.0.2:3000/tcp`. Spellings the gate treats as one target make one node, and no target can shape an ID. The advisor's view names hosts and services only as `target#N` and `service#N` references (`src/knight/advisor.py`), which code the model never sees maps back to these targets. Product and version strings stay attributes, already cleaned and capped by the parser.
- **Pages are typed fields.** A page node holds the status, content type, title, redirect, Server and X-Powered-By headers, forms (method, action, input names), query parameter names and script paths that the crawl parser `scrapling_crawl_v1` already typed, cleaned, capped and kept on the origin. The build checks that shape again and refuses a crawl record whose page breaks it: a path that is not one absolute printable path, a status outside 100 to 599, a text field past 256<!--fact:field_cap--> characters or holding a control character, a link that leaves the origin, a list longer than 64<!--fact:list_cap--> items or more than 500<!--fact:page_cap--> pages, a crawl from another lane, or one with no approved address. A web app lists at most 16 technologies its pages' headers name, each `inferred`, since a header is the target's word. A web app ID is built from the call (scheme, target, approved address, port), as in `web:juice-shop.lab.test@172.18.0.2:3000/http`, and a page ID adds the first 32 hexadecimal characters of the SHA-256 of its path, so a path a target chose never shapes an ID either. A later crawl of the same page replaces its fields and keeps both evidence hashes. Two spellings of one path that RFC 3986 section 6.2.2 calls equal are one page: an escaped unreserved character is decoded (`/%61` is `/a`) and every other escape is written in upper case (`%2f` is `%2F`); case, a trailing slash, dot segments and query order are left alone, since a server may read each differently. A web app keeps at most 500 pages across all its crawls, the first seen in chain order, and counts the rest in `pages_not_kept`. A page whose body the crawler cut at its 4 MB cap says `truncated: true`.
- **Failed jobs.** The graph also lists jobs that failed for a reason the target caused (the run record's `failure` is `tool_exit` or `parser`), by job, with how many times each failed and which of those reasons (`failed`, hashed apart as `failed_sha256`), read from the run records the audit chain vouches for like everything else. `knight graph` lists the web lane's failed jobs alone; `knight plan` reads the failed jobs of every lane but OSINT, whose queries planning does not read, for a `knight-plan/2` plan, and both refuse a failed call entry, in a lane they read, that names no run record. A failed call whose null input its profile, as the checkout holds it, does not read is left out of `failed`, with a note naming its record under the graph's `skipped`, so a later profile change never blocks a plan. Rule `web.first-crawl` stops proposing an origin whose crawl failed twice, and a rule set that declares a failure cap stops proposing any job that reached it ([how-knight-decides.md](how-knight-decides.md), "Rule sets").
- **Every fact cites evidence.** Each host, service and edge lists the evidence hash of every observation behind it. When the same service on the same address is observed again, the later observation in chain order replaces its state, and a port seen closed loses its `reaches` edge. A service on one address never hides the same port on another.
- **The same output gives the same hash.** `sha256` covers the nodes and edges with their evidence hashes, and is the value the selector records as one of its inputs ([how-knight-decides.md](how-knight-decides.md#built-today)). `facts_sha256` leaves the evidence hashes out, so two scans that differ only in timestamps give the same value. Neither covers record files, run IDs or `$KNIGHT_HOME`, so both are the same on any machine. Services sort by host, then address, protocol and port number.
- **Jobs already done.** The graph also lists the lane, tool, canonical target and inputs of every finished call the chain vouches for, whether or not it found anything, with its own hash `done_sha256`. The selector reads it so a scan that found nothing is not proposed again.

Engagement graphs hold tens to a few thousand nodes. In solo mode today the graph is rebuilt from the records on each call, which is fast at this size. With the Postgres layer it moves to two Postgres tables, nodes and edges, and path queries use recursive SQL ([decision 0004](decisions/0004-database.md)). A dedicated graph database is not needed at this size.

## 8. Data layer

**Postgres 16 with pgvector, one instance** ([decision 0004](decisions/0004-database.md)).

| Data | Storage | Why |
|------|---------|-----|
| Engagements, runs, approvals, findings, graph | Relational tables | Relationships and transactions: an approval and the run it authorizes commit together or not at all |
| Tool output metadata, variable per tool | JSONB columns | Flexible like a document store, indexed, inside the same transaction |
| ATT&CK, ATLAS, CAPEC, CWE, CVE, KEV, EPSS | Relational tables keyed by ID | Exact lookups; similarity search returns the wrong CVE |
| Guides, emulation plans, Sigma descriptions, past reports | Full text search; pgvector installed but unused for prose in v1 | Exact terms matter; similarity search over prose adds a poisoning path with no measured benefit yet |
| Raw artifacts | Encrypted files by hash (local disk or S3-compatible) | Large blobs do not belong in rows |
| Audit chain | Append-only table, each row carries the previous row's hash | Tamper evidence |

Speed: an indexed lookup takes well under a millisecond. A Knight step is bound by tool runtime (seconds to minutes) and model latency (seconds), so the database is not expected to be the bottleneck. A document database would give up transactions and joins and gain nothing Knight needs; JSONB already covers schemaless tool output.

### Job queue and caching

Runners pull jobs from a Postgres table with `SELECT ... FOR UPDATE SKIP LOCKED`, which gives each job to exactly one runner and survives restarts. No Redis. Rate limits live in the egress proxy, and model and knowledge base caching is in-process. Redis or a message broker is added only if a deployment runs enough runners that Postgres polling shows up in measurements.

In solo mode today the same shape runs inside one process: `knight run --calls` puts the calls on a priority queue (a call's `rank` from `knight plan --calls-out` decides; 1 starts first, unranked calls start last in the order given), a pool of workers takes them, and a limit per target keeps several workers from scanning one host at once. That limit is keyed by the name a call gives, so each call's commit (`src/knight/commit.py`) also holds the address its guard opened: it counts the commits at that address this engagement's audit chain holds open and refuses the call once they reach `per_target` (one for a single `knight run`), naming each commit that holds the address. It does not wait; the address frees when one of those calls' outcome is recorded, a halt reaches its daemon, or `knight reconcile` settles it (an `abandoned` outcome, or a `slot_release` once the kill is confirmed). A call whose kill its daemon did not confirm keeps its commit open, so it holds its address until a halt or reconcile frees it. The refusal is Knight's own scheduling, class `infra_transient`, so no run credential counts it. A decoy interrupts the queue: when the gate refuses a call and reports `stop_lane` (its target or resolved address is a flagged decoy; the runner reads that value, never the wording of a reason, because reasons quote the target), that lane stops at once, its running containers (labelled `knight.lane`) are killed, its waiting calls are refused, and a `lane_stopped` entry goes in the audit chain. A decoy stops its lane whether or not the gate answers: when `opa` gives no decision, or the gate refuses every call for a root it cannot trust, `gate.ask` matches the call against the scope's decoys itself (`src/knight/gate.py` `_decoy_hold`) and reports `stop_lane` on a match, and the call's chain entry records why the gate's decision is absent as `gate_no_answer`. Other lanes go on. A call in a stopped lane that was waiting for its target's slot, or was about to start its tool, is refused at its last check before the network. If a lane stop cannot be written to the audit chain, no worker takes another call, and every call not yet answered is refused with the reason. Only batch runs (`knight run --calls`) stop a lane; a single `knight run` call is refused alone. An open source intelligence (OSINT) lookup in the same file, a call in lane `osint`, goes to that lane under the batch's run credential and its run and lane stops, holding one slot per source since it names no target, and a refused lookup counts at renewal and toward the pause as a refused call does. Each call still takes the full run loop, so concurrency adds throughput and never a path around the gate. Load balancing in Knight means spreading tool runs across workers and runners while holding every target to its rate; a network load balancer belongs only in front of the team mode control plane.

### Proxies

| Proxy | Where | Job |
|-------|-------|-----|
| Egress proxy (Knight's forward proxy in solo mode, Envoy in team mode) | Between every web, identity, ai and mcp lane and the targets | Not built: designed for M5, the next M5 pull request, and the egress guard below stands in for it, the ai lane included ([LIMITATIONS.md](../LIMITATIONS.md)). Enforces the scope allowlist at the network layer, records every request and response as evidence, rate limits per target to protect fragile systems, gives every run fixed announced source IPs for white cell deconfliction. For HTTPS it terminates TLS with a per-engagement Knight certificate authority that only lane containers trust, checks the Host header against the SNI and the scope, and records the decrypted exchange; the authority's key lives in the vault and is destroyed with the engagement |
| Runner firewall (nftables) | On each runner | Covers non-HTTP traffic (nmap, raw TCP) the egress proxy cannot see; same allowlist, generated from the scope file |
| Egress guard (built today, in place of both rows above until they exist) | One guard container for each container Knight runs, except a `none` container (`container.NONE`), which runs with no network at all and no guard, and which the run loop does not build yet; the tool, or the list scan that looks a lab name up, runs inside its guard's network namespace | An iptables firewall that allows loopback and the one address the gate approved and drops everything else. For a profile the catalog lists under `single_port` (a web crawl or scan of one origin) it opens that address on the one TCP port the profile's typed input names, which the gate also checks, so a tool told one port cannot reach another. garak's `fixed-probes`, the one ai lane profile built, is such a profile: its guard opens the approved address on the port of the scope's `ai_endpoints` entry for the target, and since the guard reads no request or reply it cannot see a canary marker; the capture witness checks for one in CI ([witness.md](witness.md)). For an osint lane source it opens the source's address on TCP port 443 only, the one port Knight's fetcher dials. It also drops traffic to 127.0.0.11, Docker's embedded DNS resolver, which answers inside the namespace and forwards queries out, so a tool cannot resolve names or tunnel data through DNS. The harness resolves names before the tool starts, so the tool needs no DNS. A lab name resolves in a container behind a resolve guard open only to 127.0.0.11 on the internal lab network: nmap's list scan, with no reverse query. That guard starts only on a network the daemon reports as internal, the lab's, where Docker answers lab names itself and forwards nothing from the host, keeps loopback, where Docker's resolver listens, and accepts nothing else; it carries the call's lane, so a lane stop kills it, and asks the same stop questions as the tool. A lab name is looked up only on Docker Engine 26 or later, whose internal networks forward nothing from the host (CVE-2024-29018), and a lookup a halt or a lane stop kills reads as halted. Any other name is looked up by the harness over DNS over HTTPS through every configured resolver, DNSSEC validated where the zone is signed, and screened before the claim, never in a container, since on the egress network Docker forwards a lookup from its own namespace, past any guard ([decision 0023](decisions/0023-network-modes.md)). Every guard, resolve guards included, drops an outgoing packet that carries an IPv6 routing header or IPv4 options, where source routing lives, so no packet it lets out is steered through another address. A guard for an IPv6 address first checks with `ip -6 route get` that the address has a route from a source outside fe80::/10, and exits 3 before any accept rule otherwise. It admits Neighbor Discovery solicitations and advertisements, which name no single address, only at hop limit 255, which no packet from beyond the link carries, and never router advertisements or redirects. In both families the approved address answers in `ESTABLISHED` alone, and in `RELATED` only for the Internet Control Message Protocol errors an answer may bring. The path MTU (Maximum Transmission Unit) error, IPv4 fragmentation needed and IPv6 packet too big, comes from whichever router on the path cannot pass a packet, so it alone is accepted in `RELATED` from any address; conntrack calls an error `RELATED` only when the header it carries matches a flow the guard tracks, and every other error still comes from the approved address alone. A kernel without the matches these rules need fails a rule before the ready file, so the guard never comes up ([decision 0042](decisions/0042-ipv6-reach.md)). The guard writes a ready file on its own `/run` tmpfs after its last rule; the harness learns it is ready from the exit code of `guard.sh ready`, run in the guard with `docker exec`, and reads no guard output, since the guard, like every container Knight starts for a call, keeps no container log. The tool has no `NET_ADMIN` capability and cannot change the rules, and a halt makes every guard drop all traffic ([guard/guard.sh](../guard/guard.sh)) |

Team mode adds an ingress proxy in front of the API server ([team-mode.md](team-mode.md#ingress-proxy)).

## 9. Knowledge base

Public, versioned sources, mirrored locally and read-only. Each source is pinned to a release, so a run records exactly what Knight knew.

ATT&CK (STIX), ATLAS, CAPEC, CWE, NVD, CISA KEV, FIRST EPSS, OWASP WSTG, OWASP LLM Top 10, OWASP agentic AI guidance, CTID Adversary Emulation Library, Atomic Red Team, Sigma rules.

Retrieved text is reference data. It is cited by source and ID, passes the same taint rules as tool output, and never contains proof-of-concept exploit code.

## 10. Lanes

[`catalog/tools.yaml`](../catalog/tools.yaml) is the source of truth for which tools each lane may use, their risk class and whether the gate runs them. Tools marked `proposed` there are documented and refused by the gate until they are integrated.

| Lane | Target surface | Default tools (free) |
|------|----------------|----------------------|
| scout | Hosts, services, DNS, certs, public org signals | nmap; subfinder, dnsx, testssl.sh (proposed) |
| web | Web apps, APIs, GraphQL, single-page apps, logged-in flows | ZAP, Playwright, Scrapling; schemathesis (proposed) (Burp Suite Professional by hand only, outside Knight's automation) |
| identity | OAuth, OIDC, SAML, JWT, Keycloak, AD | jwt_tool, Playwright; BloodHound CE (proposed) |
| ai | Chatbots, RAG, agents | garak (profiles `fixed-probes` scan, `harmful-content` and `adaptive` exploit), PyRIT, Playwright |
| mcp | MCP servers and clients | mcp-scan; MCP fuzz harness, mcp-call (proposed) |
| infra | Known CVEs, network services | nuclei, Metasploit (check modules, approval required) |
| emulate | Endpoint techniques the defender should detect, run once on designated test hosts over SSH or WinRM, with cleanup and no persistent agent | Atomic Red Team through Invoke-AtomicRedTeam (proposed) |
| capture | Traffic on segments the scope lists under `capture:`: plaintext protocols, weak TLS, what crosses each trust boundary, and Knight's own traffic for the evidence chain | tshark, Zeek |
| cicd | Pipelines, GitHub Actions, runners, registries | zizmor, poutine, gato-x-enum (all proposed) |
| cloud-audit | Cloud and Kubernetes config, read-only | Prowler, kubescape (all proposed) |
| re | Binaries, apps, firmware (isolated VM) | REA, Ghidra |

Paid alternatives, trade-offs, swap instructions and the adapter interface: [tools/README.md](tools/README.md) and one page per lane.

### Capture lane

A container in its own network namespace sees only its own traffic, so the capture lane runs on a dedicated sensor runner attached to a mirror (SPAN) port or a TAP, in the host network namespace, with `NET_RAW` and `NET_ADMIN`. It is the only lane allowed host networking for capture, and only on runners the scope names. tshark is class `capture`: every capture needs an approval, and its target must match a segment listed under `capture:` in the scope. Zeek works on the stored capture as `analyze`. TLS 1.3 encrypts the server certificate, so passive capture sees only what the client and server hello messages reveal; a weak TLS finding on a 1.3 server needs a scout lane connection.

Recording traffic on a network can fall under wiretap, interception and workplace monitoring laws. The authorization letter must name capture explicitly. Knight's documentation has had no legal review; the gap is listed in [LIMITATIONS.md](../LIMITATIONS.md).

### Browser control (Playwright)

Some targets can only be tested through a real browser: single-page apps that build pages in JavaScript, login flows with redirects and multi-factor prompts, chat interfaces, and bugs that only fire in the DOM. The web lane runs Playwright with headless Chromium for these. The ai lane uses the same profile to drive chatbot interfaces.

What the browser is used for:
- Logging in as each test account in the scope's `accounts:` block (credentials come from vault handles) and replaying each role's requests as every other role, to find access control bugs.
- Crawling pages that ZAP's spider cannot render, and feeding discovered endpoints back to ZAP.
- Walking OAuth, OIDC and SAML flows step by step. The identity lane runs these walks with the same Playwright profile, since the catalog lists Playwright for the web, ai and identity lanes.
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

[Decision 0009](decisions/0009-telemetry.md) records the choice.

- **Audit chain** (the record of truth): hash-chained, append-only, always on, exported with the report. In team mode it can also be exported to a SIEM.
- **OpenTelemetry spans**: model calls, tool runs, gate decisions, tokens, latency and costs, in the OTel GenAI format. Written to a local JSONL file per run by default and read with `knight trace <run>`; sent to any OpenTelemetry backend (Langfuse recommended, or Datadog, Honeycomb, Grafana Tempo) when configured. Redacted before export, and spans carry evidence hashes and references and no raw target content.
- **Joust adapters**: read detections from Squire, Falco, Wazuh, Splunk, Sentinel, Datadog.
- **No phone-home.** Knight sends nothing to the project. Any usage telemetry is opt-in.

Langfuse is not the default because a self-hosted Langfuse brings its own database, ClickHouse, Redis and object storage, which is too heavy for a first run. The audit chain does not depend on any trace backend.

## 12. Platforms

Knight's CLI is a Python package, built as the wheel `knightsec` and run as the `knight` command (installed with `uv` or `pipx`), or as a single container. It goes to PyPI with the public release, not before. Tools always run in containers.

| Platform | Container runtime | Notes |
|----------|-------------------|-------|
| Linux x86_64 / arm64 | Docker or Podman | Full feature set on Docker Engine 26 or later. On Podman, and on an older Docker Engine, a lab hostname is refused before any claim and a target runs only by its address ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). SYN, UDP and OS detection profiles need a runner marked `raw_scan: true` that uses host networking; the choice is recorded in the run. Rootless lanes use TCP connect profiles. |
| macOS (Apple Silicon, Intel) | Docker Desktop, OrbStack or Colima | Containers run in a VM, so raw SYN and ARP scans cannot see the local LAN; Knight falls back to TCP connect scans or a Linux runner. RE lane VM through Lima. |
| Windows | WSL2 + Docker | Supported through WSL2 only |

CI tests the Linux platform today. Multi-architecture images and CI on all three platforms are planned with the release work in [team-mode.md](team-mode.md#release-and-platforms).

## 13. Engagement lifecycle

1. `knight init`: scope worksheet, the authorization proof for the chosen mode (section 25), rules of engagement, white cell contacts, source IPs announced.
2. Recon, classify, decide, approve, run, verify, validate, report (see [how-knight-decides.md](how-knight-decides.md#how-a-step-moves-through-knight), "How a step moves through Knight").
3. Stop conditions at any time: halt, real attacker found (stop and escalate), sensitive data found (prove by metadata only), fragile system behavior (back off).
4. Cleanup: every change Knight made is reverted from its change log; cleanup attestation generated.
5. Report: findings, evidence chain, Joust score, ATT&CK and ATLAS mapping, exports (Markdown, HTML, PDF, SARIF, JSON).
6. Retest: rerun a single finding after the fix and close it with fresh evidence.
7. Retention: evidence kept for the agreed period, then `knight engagement close` destroys the engagement's key and its sealed stores, refused while a legal hold stands ([decision 0033](decisions/0033-legal-hold-close-and-backups.md)).

## 14. Knight's own delivery pipeline

- Today, every PR runs `opa test policy catalog examples/scope` against the real tool catalog with 100% coverage of the gate and `opa check --strict` over the gate, on the OPA version `src/knight/opa.py` pins (Knight itself runs only that release, installed by `knight opa install` and checked by SHA-256, and checked again whenever the file changes), ruff lint, mypy strict typing of the security modules, Knight's own Semgrep rules, the Python unit tests with pytest (the injection suite among them, on a fake container backend), the live lab suite (real nmap scans and crawls against the bundled lab, the M1 and M2 exit tests, and the gVisor runtime tests), the repository checks in `scripts/check_repo.py` with the in-image wrapper's Go checks (vet, race tests, fuzzing, a cgo check, govulncheck and static builds), gitleaks over the full history, and zizmor on Knight's own workflows. GitHub Actions are pinned by commit SHA ([maintenance.md](maintenance.md#quality-gates)).
- Planned and not running yet: Trivy on images and the golden-run diff. Grype already scans every image Knight builds, and each pinned image that runs as it is, once a day ([tool-freshness.md](tool-freshness.md)).
- Supply chain: dependencies pinned with hashes, and every `pip install` in a workflow or Dockerfile installs with `--require-hashes`. Dependabot proposes updates for the Actions, the Python packages in `scripts/`, `requirements-dev.txt` and the crawler lock file, the Node packages, the base images of the build folders, naabu's `go.sum`, the in-image wrapper's `go.mod` and the lab image, and each is reviewed before merge; the nmap source tarball hash and the image pins in `profiles/` are updated by hand ([maintenance.md](maintenance.md#what-runs-automatically)).
- Release signing, provenance and public benchmark scores are planned work, listed in [team-mode.md](team-mode.md#release-and-platforms).

## 15. Extensibility

- A lane is a Python entry point plus a container image plus a tool profile (fixed argv templates, parser, evidence schema) plus a policy test. A lane without a policy test is refused at load time.
- A tool profile is one YAML file per catalog profile, `profiles/<lane>/<tool>.<profile>.yaml` (or `<tool>.yaml` for a tool with no catalog profiles). It names the catalog profile it serves, and the harness refuses a call whose profile differs from the file, so the command that runs is the one the gate classed. It declares typed inputs (`enum`, `port`, or `int` with bounds), names the enum input that picks the argument template (`mode_input`), and fills templates only through whole-argument slots: `{resolved_ip}`, `{target}`, the scope's rate and `{inputs.<name>}`. Its own resolve step is optional and serves lab names only; without one the harness resolves a lab name with the scout lane's nmap list scan, and looks every name off the lab up itself over DNS over HTTPS.
- A profile names exactly one image source: `image`, pinned by digest, or `build`, a folder in this repository that Knight builds and tags `knight-<folder>:<first 16 hexadecimal characters of the folder hash>`, where the hash covers every file in the folder (`src/knight/images.py`). The full hash goes in the image label `knight.src`, and Knight checks that label before it reuses a local image, so a short-tag collision or a stale build is rebuilt. Anyone with Docker access on the machine could still plant an image with a matching label; Docker access is root there, which the threat model already treats as a compromised host. A build folder that is itself a symbolic link, or that holds a symbolic link, `__pycache__` or `.dockerignore`, is refused. The crawler folder pins its base image by digest and its packages by hash. The naabu and nmap folders build those tools from source, naabu's Go modules pinned by hash in `go.sum` and nmap's tarball by SHA-256, on Alpine pinned by digest with packages pinned by version. The egress guard uses the same tagging; its folder pins the base by digest and iptables by Alpine package version. `knight tools build` builds the guard and every build folder of a current tool. `knight tools scan` scans those images with the pinned Grype and keeps each one's fixable Critical and High findings under its image id; a call then refuses an image whose record lists one, unless a dated waiver bound to that id applies, which goes into the audit chain ([tool-freshness.md](tool-freshness.md#scanning-images-on-this-machine)). A call builds or finds its image and the guard's after the gate allows the call by name and before any claim or approval spend, so a refused call never builds anything; halt and lane stop are checked again after the guard is up, just before the tool starts. Tool output is read through a bounded reader that kills a tool once its standard output passes the run cap or its standard error passes 1<!--fact:harness_stderr_cap_mb--> MB. The run loop and the osint lane start every container through one pipeline (`src/knight/container.py`) behind a small backend interface: images made ready (the tool's and the guard's), the lab network's subnets, who its daemon is (its name, socket, engine id and version, whether it is rootless, and the runtimes it registers, each with its path and arguments), an image's id, a run under an isolation spec, a guard drop and a kill by label, each failing loudly when the daemon does not answer. Every container Knight starts for a call (the tool, the name lookup, the OSINT fetcher and each egress guard) runs with `--log-driver none`, so Docker keeps no copy of its output under the daemon's data root, and the output lives only in the `$KNIGHT_HOME` folders `src/knight/records.py` writes; `scripts/check_repo.py` fails on a `docker run` built without the flag, and a Semgrep rule fails on a `docker logs` built in `src/knight`. The bundled lab's own services keep their logs, since they hold no Knight evidence and the injection suite reads its sink's log. Docker is the only backend, and the spec it runs carries an isolation class and a network mode. A guarded or resolve container runs behind a guard container; a `none` container runs with `--network none` and no guard, and the run loop builds none yet. The interface is where a Firecracker or VM backend would plug in.
- Every catalog tool records its `origin` (`third_party` or `in_house`), its `upstream`, and an optional `wrapper` folder of Knight's own code around a third-party tool, and `knight tools list` shows them. [maintenance.md](maintenance.md#attaching-a-tool) walks through attaching a tool.
- Risk class lives in the catalog. A tool whose modes carry different risk lists them under `profiles`, each with its own class: for example jwt_tool `offline` is `analyze` and `live` is `exploit`. The caller names the profile, the catalog decides its class, and the gate refuses an unknown profile.
- Detection adapters and report exporters use the same plug-in pattern.
- Third-party commercial tools are integrated through adapters only; Knight never redistributes them.

## 16. Explicit non-goals

Automated social engineering or profiling of named people; tampering with the defender's telemetry or logs; attacks on cloud provider infrastructure; denial of service; any target without a signed scope. The roadmap's "Out of scope, on purpose" section is the full list.

## 17. Zero trust and single sign-on

Follows the zero trust principles in NIST SP 800-207: no request is trusted because of where it comes from. Every request is authenticated, authorized and logged.

### Policy enforcement points

| Point | Checks |
|-------|--------|
| API server | Token signature, issuer, audience, expiry, role claims; per-route authorization through OPA |
| Policy gate | Every tool call (authorization, lane, tool, profile class, target, window, approval) |
| Egress proxy and runner firewall | Every packet leaving a lane |
| Vault | Every credential and loot read, bound to workload identity |
| Later, team mode: ingress proxy | Valid mTLS client cert or valid OIDC session ([team-mode.md](team-mode.md#ingress-proxy)) |

### Human identity

Roles: `knight-operator`, `knight-approver`, `knight-auditor`, `knight-viewer` and `knight-policy-admin`. The policy admin changes policy only through a signed, audited update ([decision 0008](decisions/0008-no-master-override.md)). In solo mode one person holds the operator role and signs scopes and approvals with an ed25519 key, plus a passkey signature once the scope lists passkey approvers (built, [passkeys.md](passkeys.md)); there is no sign-in, since the roles above and the sessions below are design. Session cookies alone never approve anything.

Team mode maps the roles from IdP group claims and adds OIDC single sign-on, SCIM provisioning, short sessions, WebAuthn step-up for approvals and break-glass accounts ([team-mode.md](team-mode.md#human-identity)).

### Workload identity

In the design, every component and every lane run gets a short-lived certificate from Knight's own certificate authority in solo mode. That authority has no code yet: today the only workload credential is the run credential (`src/knight/credential.py`), a batch's authority to keep starting calls. Service-to-service traffic is mTLS only, with no shared secrets between components. Each lane's MCP server accepts only the identity of the run and lane it belongs to, so a credential issued for one lane is refused by every other lane. Team mode replaces the built-in authority with SPIFFE IDs from SPIRE and run-scoped vault tokens ([team-mode.md](team-mode.md#workload-identity)).

**Lifetimes and renewal.** Nothing a lane holds outlives a short window, so a stolen credential is worth minutes, not a working day.

| Item | Lifetime | Renewed |
|------|----------|---------|
| Run credential and lane certificate | 15<!--fact:credential_lifetime_minutes--> minutes | Every 1<!--fact:credential_renew_minutes--> min, by the harness, while the run is live |
| Per-call approval | 10<!--fact:approval_ttl_default--> minutes by default, 30<!--fact:approval_ttl_max--> at most | Never. It is single use; a new step needs a new signature |
| Standing approval | Until the entry's own `expires`, at most the engagement window's end, at autonomy level `standing` or `autonomous`, for planned calls only | Only by signing a new scope |
| Batch approval (`knight approve --plan`) | 10<!--fact:approval_ttl_default--> minutes by default, 30<!--fact:approval_ttl_max--> at most | Never. Each rank is spent once, and the batch is void when `knight plan` records the plan again |

The harness renews a run credential only after it checks, each time: the scope signature still verifies, the clock is inside the engagement window, the halt document says `false`, and the run has made no refused call or refused OSINT lookup since the last renewal. Any failed check means no renewal, and the old credential dies at its expiry. A renewal that fails on Knight's own infrastructure, a write to the audit chain or a read of the scope that raised an operating system error, or a chain lock another writer still held, is recorded as a `credential_renew_failed` entry and tried again after 1, 5 and 15 seconds; a failure after the last pause revokes the credential with its reason. A halt, a closed window, a scope signature that no longer verifies, a counted refusal and a chain that does not verify revoke at once, with no retry. A halt does not wait for expiry: the harness revokes every live run credential and certificate at once, alongside the egress drop. Each renewal issues a new credential and revokes the one it replaces, and both events go in the audit chain. Lanes never renew their own credentials. Today the credential is a batch's authority to start calls (`src/knight/credential.py`); when lanes hold vault tokens and certificates, the same renewal gates those.

### Solo mode

Solo mode is designed to use a passkey, Knight's own certificate authority and an encrypted file store in place of the IdP, SPIRE and Vault. Of these the passkey is built ([passkeys.md](passkeys.md)), and so is the encrypted file store for evidence and loot, sealed per engagement ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md)); the certificate authority and a store for run credentials have no code. Section 23 lists each swap and what solo gives up.

## 18. Scale

Red team traffic is light. A full engagement is thousands to low millions of requests spread over days, most of it from scanners whose speed is limited on purpose so targets do not fall over. The control plane handles one decision per step, a few per second at most. The bottlenecks are tool runtime, target rate limits and model latency, rarely request throughput.

Scaling is horizontal on the execution plane:

- More runners pull from the same Postgres queue (`SKIP LOCKED`).
- Evidence moves to S3-compatible object storage when local disk is not enough.

API replicas, tenant isolation with row-level security, read replicas and a message broker are team-mode options ([team-mode.md](team-mode.md#scale)).

Exfiltration testing never moves real data. Knight plants a canary file of synthetic records and measures whether, how fast and through which channel it can leave, capped in size. Proof of reach is metadata and hashes.

## 19. Communication styles

### How Knight's own parts talk

| Path | Style | Why |
|------|-------|-----|
| Operator and integrations to API | REST over HTTPS, OpenAPI spec | Simple, cacheable, every tool speaks it |
| Live run view in CLI or web UI | SSE | Server to client stream only; simpler than WebSockets and passes through proxies |
| Runner to control plane | HTTPS long polling over mTLS (runner always initiates) | Keeps runners free of inbound ports; gRPC streaming is the upgrade path if measured need appears |
| Harness to lanes | MCP: stdio for local lanes, Streamable HTTP for remote runners | One standard tool boundary per lane |
| Knight to the outside (Slack, Teams, Telegram, SIEM, ticketing) | Outbound webhooks, HMAC signed, timestamped, retried with backoff | Notifications for approval requests, halts, findings |
| Detections into the Joust | Pull from SIEM APIs; optional signed inbound webhook from Falco, Squire or similar | Pull is the default because it needs no open port |

Inbound webhooks never carry authority. A chat message can say an approval is waiting; the approval itself happens in Knight with a signature (ed25519, plus a WebAuthn passkey signature when the scope lists approvers and has not allowed the key file alone).

### What Knight tests on targets

| Style | Common flaws | Lane and tools |
|-------|--------------|----------------|
| REST and OpenAPI | Broken object and function level authorization, mass assignment | web: ZAP, schemathesis |
| GraphQL | Introspection left on, query depth abuse, batching to bypass rate limits | web: ZAP, graphql-cop |
| WebSockets | Cross-site WebSocket hijacking, no auth after the upgrade, message injection | web: ZAP (Burp by hand) |
| Server-Sent Events | Missing auth on the stream, data leaks across users | web |
| Webhooks (target receives) | No signature check, replay accepted, oversized payloads | web |
| Webhooks (target sends to a URL you register) | SSRF to internal services and cloud metadata | web, verified through the canary listener |
| gRPC | Server reflection left on, missing per-method authorization, plaintext | web: grpcurl |
| Message brokers (Kafka, RabbitMQ, MQTT, Redis, NATS) | Unauthenticated access, readable or writable topics that privileged workers consume | scout: nmap; infra: nuclei |
| MCP (JSON-RPC) | Tool poisoning, token passthrough, missing authorization | mcp: mcp-scan, fuzz harness |

## 20. Budgets and limiters

Every limit lives in one `limits:` block in the scope file. Today the harness reads one of them, `requests_per_second_per_target`: the scope may set any whole number from 1 to 10000<!--fact:rate_max-->, the default is 50<!--fact:default_rate--> when the scope sets none (`DEFAULT_RATE` in `src/knight/profile.py`), and the crawler caps itself at 10<!--fact:crawler_rate_cap-->. The rate still applies to each call: the commit holds a call's address, so at most `per_target` of an engagement's tool calls run against one address at once, and each of them gets the full rate; one rate split across a host's calls is not built. `knight plan` enforces the model budgets (`model_usd_max`, `model_usd_warn`, `tokens_max`, `model_requests_per_window`, `model_calls_max`) and holds the advisor's own time within `wall_clock_max`, counted over the engagement's audit chain before each advisor call (`src/knight/consult.py`, [decision 0017](decisions/0017-model-providers-and-advisor.md) point 10). The other limits below are planned and nothing reads them yet.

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

`knight plan --estimate <plan>` reads a recorded plan and runs nothing: no network, no clock and no model call ([decision 0017](decisions/0017-model-providers-and-advisor.md)). It refuses a plan that does not reproduce or is stale. Per candidate and for the batch it prints the requests per target (a floor, such as nmap's `top100` at 100 connection attempts, or a cap, such as a crawl's `max_pages`, as each tool profile declares under `estimate`), the wall time at the scope's request rate capped by the profile's timeout, and for the batch a floor no start order can beat beside the likely figure when calls start the way the dispatcher hands them out, bytes out when a profile bounds them, model calls and tokens, which candidates need approval and on what basis under the scope's autonomy level, the model budgets, `wall_clock_max` and `bytes_out_per_target_max` against those figures (the other limits are not budgets it can estimate), and the hash of every input it read. Model use is the advisor call the plan made, as recorded, and what each later plan's one call would take under the configuration in `knight.toml`: an input token estimate at a fixed 4 bytes per token, the output cap, and spend only from prices the user puts in `knight.toml`, since Knight ships none. Recording the estimate beside the run and comparing it with what the run used is planned.

### Reducing cost

- Model choice by role: a small or local model parses, summarizes and fills schemas; the strong model plans and writes the Skeptic and Defender arguments for the decision review. Configured per role in `knight.toml` (no router library, [decision 0005](decisions/0005-no-model-router.md)).
- Prompt caching for the static parts (tool catalog, scope, knowledge base excerpts).
- Deterministic tools do the work they are good at; the model only decides what to run next.
- Results cached by input hash inside a run, so a repeated scan reuses evidence.

### What happens at a limit

The harness stops the job, writes what was covered and what remains unknown, and the planner continues with other jobs that still have budget. Hitting the run-level dollar or time cap pauses the whole run with a resume command that shows the extra cost of continuing.

## 21. Approvals

Knight asks for a human decision on exploit-class and capture-class steps and on the hard stops listed below. Recon and scanning run without a prompt.

### Risk classes decide what asks

Every tool, and every profile of a tool, has a risk class in `catalog/tools.yaml`. The caller names the profile; the catalog decides its class; the gate refuses an unknown profile.

| Class | Runs without an approval | What the gate needs |
|-------|--------------------------|---------------------|
| `recon`, `scan`, `analyze`, `verify` | Yes | A verified scope, an in-scope single host, the window, no halt. A replay (`verify`) must also carry the harness's `replay_of` naming recon or scan work (`replay_ok`); a replay of anything above scan class waits for M3b |
| `exploit` | No | All of the above plus one of: a signed approval (one call, or a plan batch); a matching standing approval at level `standing` or `autonomous`; level `autonomous`. Never-auto effects still need a signature unless the scope allows them by name |
| `capture` | No | All of the above plus an approval, and the target must match a segment listed under `capture:` in the scope |

Profiles keep one tool's harmless and risky modes apart: ZAP `baseline` is `scan` and `active` is `exploit`; jwt_tool `offline` is `analyze` and `live` is `exploit`; nuclei `detect` is `scan` while `default-logins` and `kev-verify` are `exploit`; garak `fixed-probes` is `scan` while `harmful-content` and `adaptive` are `exploit`; Metasploit `check` is `exploit`.

What runs without asking is fixed by risk class and by the scope's `autonomy` level, which the operator signs ([scope.md](scope.md#autonomy-and-never-auto-effects)). The catalog tags never-auto effects (privilege escalation, credential use, persistence, data change) per tool or profile, and the gate adds `off_plan` to exploit and capture work no plan chose; a call with one needs a signature at every level unless the scope allows that effect by name.

### Reducing approval prompts

1. **Standing approvals in the scope.** The signed scope can list `standing_approvals`, each naming a lane, a tool, an optional profile, a target and the `exec_sha256` of what the call runs (`knight tools list` prints it, and `--json` puts it under each tool's `exec_sha256` key, for each runnable profile of a tool off the catalog's grandfather list and outside the osint lane, and none for a profile that cannot hash without inputs; an edit to the profile, catalog entry, images or limits changes it and ends the approval until the scope is signed again), and an `expires` no later than the window's end; an entry with no `expires`, or one later than the window's end, refuses the scope. No exploit class or capture class profile has a file yet, so the entry below is a placeholder. At autonomy level `standing` or `autonomous`, a matching planned exploit-class or capture-class call is approved until the entry's `expires`, by the gate's own clock, still inside the window and subject to every other gate check, and never for a never-auto effect the scope does not allow by name. An entry without a profile matches only calls that name no profile.
   ```yaml
   autonomy: {level: standing}
   standing_approvals:
     - {lane: infra, tool: metasploit, profile: check, target: juice-shop.lab.test, exec_sha256: <placeholder: Metasploit is grandfathered until M6, so knight tools list prints no hash for it>, expires: "2027-12-31T23:59:59Z"}
   ```
2. **Batch approval (built, M2).** `knight approve --scope S --key K --pub P --plan PLAN --run-id R [--ranks 1,3] [--ttl N] --out FILE` signs once over the chosen ranks of a plan: the plan hash, the plan record, the run, and each rank's lane, tool, profile, target, argument hash and `exec_sha256` (format `knight-batch-approval/2`; format 1 is refused).
   - Before signing, it checks that the plan reproduces, is recorded in the audit chain, comes from this scope and is not stale (see the [glossary](glossary.md)).
   - `knight run --batch FILE` turns the batch into one approval per call (batch nonce plus rank), so the gate's rule does not change and each rank runs once.
   - A batch stops working when it expires (10<!--fact:approval_ttl_default--> minutes by default, 30<!--fact:approval_ttl_max--> at most), when `knight plan` records the plan again (even with the same hash), when the run id differs, when its rank has already run, or when what a rank runs no longer hashes to the item's `exec_sha256`.
3. **Autonomy level in the scope (built, M2).** `ask`, `standing` or `autonomous`, with never-auto effects that keep asking unless the scope allows each by name ([scope.md](scope.md#autonomy-and-never-auto-effects)).
4. **Asynchronous approval.** A waiting step never blocks the run. Other lanes keep working, the request goes to the operator's channel (CLI, Slack, Teams, Telegram), and the step runs when signed.
5. **Approval expiry is short by default** (10<!--fact:approval_ttl_default--> minutes, 30<!--fact:approval_ttl_max--> at most), matching section 17. The expiry itself is not checked against the engagement window, but the gate's own window check refuses any call outside the window whatever the approval says.

The planner's rules and score sit in a rule set registry ([src/knight/rules/](../src/knight/rules/__init__.py)): each plan names the set it used by id, and a `knight-plan/2` plan also records a hash of each module the set's rules import, so `knight plan --check` names a module edited since ([how-knight-decides.md](how-knight-decides.md), "Rule sets"). The one set registered today, `web-1`, plans only recon (naabu and nmap sweeps and service scans, and the Scrapling fetch crawl), which runs without approval anyway. Batch approval, standing approvals and the `autonomous` level cover only planned calls, so they cover exploit work once a rule set plans it. Until then every exploit and capture call is hand-written, carries `off_plan`, and needs `knight approve --call`.

Hard stops that always interrupt: kill switch, signs of a real attacker, sensitive data found, a target showing distress, and any step outside the signed scope or plan. Repeated policy refusals (a likely injection) pause the run and alert the operator: built for batches, where 3<!--fact:injection_pause_refusals--> gate refusals of failure class `target_caused` or withheld OSINT lookups revoke the run credential at once and write `injection_suspected` to the audit chain, and the run id stays refused in every process until the operator signs an acknowledgement with `knight audit acknowledge` ([decision 0016](decisions/0016-injection-suite.md), [decision 0039](decisions/0039-failure-classes.md)).

Once a rule set plans exploit work, a run with standing approvals for its main techniques should ask the operator about once per phase. Today it asks for every exploit call.

## 22. Models: bring your own

Knight ships no model. The person running it chooses one per role in `knight.toml`. The advisor's table, `[advisor]`, is built and ships with `provider = "off"`; the reader and parser roles are planned. [models.md](models.md) has the full guidance and the setup steps.

```toml
[advisor]
provider = "ollama"            # off, ollama or anthropic; off plans with rules alone
model    = "gemma4:e4b"        # an exact, pinned model ID
base_url = "http://127.0.0.1:11434"   # Ollama only, loopback only
```

| Option | Good for | Watch out for |
|--------|----------|---------------|
| Hosted API (Anthropic, OpenAI, Google) | Best advisor quality, no hardware | Cost (capped by `limits:`), client data leaves the network (governed by `model_policy`), provider usage policies; offensive security use may need the provider's verified access program, and a provider refusal ends that step. Knight never switches models to get past a refusal |
| Local through Ollama, vLLM or any OpenAI-compatible server | Data never leaves the machine, no per-call cost | Needs a GPU for a capable advisor; small local models propose poorly, so expect fewer useful proposals and say so in the report |
| Mixed (recommended default) | Strong hosted advisor, local reader and parser | Target data reaches the hosted model only through typed fields after redaction |

The design connects through each provider's own SDK plus one generic OpenAI-compatible endpoint, which covers Ollama, vLLM, LM Studio and most gateways ([decision 0005](decisions/0005-no-model-router.md)). As built, the advisor's two adapters (`src/knight/providers.py`) speak HTTP through the Python standard library, Ollama's own `/api/chat` and Anthropic's Messages API, because Knight pins no provider SDK. No third-party model router is a dependency.

Knight is built to need the model as little as possible: tools do the work, code selects the next step, and parsing is deterministic code where it can be. The model only adds proposals and notes. A weaker model makes Knight less thorough, and with the advisor off Knight still plans. Safety stays the same, because every safety property sits outside the model.

`knight doctor` checks the configured models: reachable, supports tool calls or structured output, context length, and a test prompt under the active `model_policy`. `knight demo` is built in its first form (milestone M4): it replays a recorded engagement of the bundled lab from `demo/` in a temporary Knight home and runs no tool, so a first-time user sees a signed, linted report and its metrics without an API key, a GPU or Docker. The recording holds no plan and no model response; the advisor evaluation scores that `config/models.toml` records come to the demo in a later pull request of milestone M4 ([roadmap.md](roadmap.md), [report.md](report.md#the-demo-report)).

Every run records the provider, model id, version and access tier in `run.json`, and [METRICS.md](../METRICS.md) counts the advisor calls of the recorded demo run by provider and model; it holds no solve rate and no cost, since that run calls no model.

## 23. One repo, two modes

Solo and team are the same codebase ([decision 0006](decisions/0006-solo-and-team-modes.md)). Each piece of infrastructure sits behind a small interface with two implementations, picked by `mode` in `knight.toml`. Docker Compose profiles start only what the mode needs (`docker compose --profile team up`). Team mode is listed under "Later" in the roadmap.

| Interface | Solo (default) | Team |
|-----------|---------------|------|
| Database | Postgres in one container | Postgres, managed or replicated |
| Secrets and loot | Loot sealed per engagement in Knight's own format (the STREAM construction age uses), its key wrapped under the operator's passphrase, built ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md)) | HashiCorp Vault |
| Human identity | Optional local passkey (WebAuthn) for signing, built ([passkeys.md](passkeys.md)) | OIDC single sign-on, SCIM, group roles |
| Workload identity | Knight's own certificate authority issuing short-lived certs (design, no code) | SPIFFE IDs from SPIRE |
| Approvals | ed25519 key held by the operator, plus a passkey signature once the scope lists approvers (unless it allows the key file alone) | WebAuthn signatures, two-person rule |
| Egress control | nftables rules plus Knight's built-in forward proxy | Envoy egress proxy |
| Traces | OpenTelemetry spans to local JSONL, viewed with `knight trace` | Same spans exported to Langfuse or any OpenTelemetry backend |
| Audit chain | Hash-chained table, always on | Same, plus export to the SIEM |

What solo gives up: no separation between operator and approver, one host holds everything, and identity rests on one person's key. Solo is for a single tester on systems they own or are authorized to test. Engagements that need separation of duties use team mode.

Once team mode exists, CI runs the full test suite against both modes on every pull request, so neither one rots. Telemetry in both modes is described in section 11.

## 24. Container privileges

The real risk with Docker is the daemon: anything that can talk to the Docker socket can become root on the host. Knight's runner starts lane containers, so it is designed around that ([decision 0007](decisions/0007-rootless-containers.md)).

- **Rootless by default.** Solo mode runs on rootless Podman or rootless Docker. The runner and every lane run as an unprivileged user; a container escape lands as that user.
- **The socket is never mounted into a container.** Lanes cannot start other containers.
- **Every Docker command names its daemon.** Knight passes `--host` with a local `unix://` socket before every subcommand, built in one place (`src/knight/daemons.py`), so a halt, a lane stop or a timeout kill reaches the daemon the call's containers run on, never whichever daemon the shell names. The lanes, their guards, image builds and the lab use the Docker context `[docker] context` names in the operator's `$KNIGHT_HOME/knight.toml`, turned into its socket once per call; without that table, the Docker command line's current context, and `knight doctor` warns. The reverse engineering VM's daemon is never configured ([decision 0020](decisions/0020-knight-re-confined-vm.md)). The shell's `DOCKER_`, `BUILDX_`, `BUILDKIT_` and `COMPOSE_` variables never reach a lanes command, except `DOCKER_CONFIG`, so `COMPOSE_PROFILES` cannot start the lab's hostile services. Doctor fails a lanes daemon older than Docker Engine 26, the release whose internal networks stop forwarding a container's DNS out through the daemon (CVE-2024-29018). An engine that reports a version below Docker's year and month numbering (17.03 on), as Podman reports its own, is not Docker Engine: doctor warns, a lab name is refused there because only Docker Engine runs the embedded resolver the lookup's guard opens, and a target given by address runs. A daemon that cannot name the lab network's subnets refuses a call to an address before any claim, so a lab address is never sent to the egress network for want of an answer.
- **Every lane container:** non-root user, read-only root filesystem, all Linux capabilities dropped, no privileged mode, no host network (except the two cases below), seccomp profile, memory, CPU and process limits, and no container log (`--log-driver none`), so Docker keeps no copy of tool output outside `$KNIGHT_HOME`.
- **Memory kills.** A tool's container, the lab name lookup's and an osint fetcher's run without `--rm`, so once `docker run` returns Knight reads Docker's own record of whether the memory limit killed a process in it (`State.OOMKilled`, read by `container.Docker._memory`) and only then removes the container with `docker rm -f`. A child killed for its memory while the tool exits 0 (case B) fails the call as a 137 memory kill does, with failure `tool_exit`, and nothing the tool wrote is parsed. A record Knight cannot read fails the call closed with failure `docker` and the reason "cannot read whether the memory limit killed a process". When `docker run` itself exited 125, 126 or 127, the call keeps its "tool exited with N" reason and Docker's own error instead, since the daemon failed before the tool ran. In both cases an unwrapped call's output and any stderr are kept as evidence, a framed call's members are removed as any failed framed call's are (`src/knight/run.py` `FramedCapture.discard`), and nothing is parsed. A lab name lookup whose record names a kill, or that exited 0 with a record Knight cannot read, gives no address, and the call is refused before any tool starts. An osint fetcher's record is judged the same way once a halt or a lane stop is ruled out (`src/knight/osint.py` `_execute`): a recorded kill fails the lookup with failure class `tool` whatever the fetcher exited, and a record Knight cannot read fails it with class `infra_transient`; its replies' queries stay in the chain with the hashes of what came back, each written failed with that class since the record is judged before any query is written, one more query says why, and no fact is kept ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). Four other `docker run` sites are not read ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)): the egress guard (`src/knight/guard.py`) and the key broker (`src/knight/broker.py`) are Knight's own processes, whose exits are no verdict and whose memory kill the call already sees as a lost network or a lost key channel; the bundled lab's services (`lab/compose.yaml`) are targets, never calls; and the live test fixtures under `tests/live` are not Knight's run path.
- **Raw network access.** Only the scout and capture lanes may receive `NET_RAW` (and `NET_ADMIN` for capture): scout only when the scope allows raw scans, capture only on segments listed under `capture:`. Under rootless user-mode networking `NET_RAW` has no effect on traffic leaving the host, so SYN, UDP and OS detection profiles run only on a runner marked `raw_scan: true` that uses host networking, and the capture lane runs only on a sensor runner attached to a mirror port or TAP (section 10). Both choices are recorded in the run.
- **The reverse engineering lane** runs in a disposable VM.

`knight doctor` reports whether the runtime is rootless. The refusal lives in the run loop (`src/knight/run.py`): `knight run` refuses exploit and capture class work on a rootful runtime unless the operator passes `--allow-rootful`, and the override is written to the run record and the audit chain as `rootful_override`. Once per call, after its images are ready and before any plan claim or approval spend, the run loop asks the call's own daemon who it is with one `docker info`, read with a 5 second limit and a 1 MiB cap. A daemon that does not answer refuses the call. The rootless check judges that answer, never the shell's daemon, and the daemon's name, socket and engine id go into the run record, the audit chain's `call` entry and the plan claim; an id that is not an engine id's letters, digits, colons and dashes is refused, so nothing else a daemon says reaches the chain. The OSINT lane asks the same way before its rate wait, names the daemon in every query recorded after that and in its facts record, and follows the same class rule with no override.

- **Isolation classes.** A profile may name `isolation`: `runc` (the default), `gvisor` or `vm`. The gate refuses a call whose class is below its tool's catalog minimum `isolation_min` ([decision 0020](decisions/0020-knight-re-confined-vm.md)). `gvisor` runs the tool under Docker's `runsc` runtime with no network, so a guarded call of that class is refused, and only on a daemon that reports itself rootful and registers `runsc` (on knight-re, exactly the entry `src/knight/confine.py` provisions). `vm` is refused as unavailable. The run loop judges the class on the same `docker info` reply as the rootless check, before any claim or approval spend, and records the class, the runtime the daemon registers for it and the ids of the images it readied. That is the daemon's own word, read before the run. No shipped profile names a class, so every tool runs under `runc`. The OSINT lane and the lab-name resolver take `runc` only: a profile in the osint lane that names another class is refused at load, and `scripts/check_repo.py` refuses another `isolation_min` on an osint source and on nmap, and another class in nmap's scout profile file.

gVisor as a team-mode default for lanes that touch hostile content, Kata Containers, and Kubernetes with a Helm chart, are team-mode options ([team-mode.md](team-mode.md#kubernetes-and-stronger-isolation)).

## 25. Authorization modes

Knight always requires a scope file. What changes between deployments is how the authority behind that scope is proven. The operator picks a mode at `knight init`, and the choice is recorded in every run. The harness verifies the signature over the scope and sets `authorization.signature_verified`; the gate refuses any scope where that field is not `true`, and refuses a mode whose proof is missing.

| Mode | For | Proof the gate checks | Limits |
|------|-----|-----------------------|--------|
| `letter` | Consultants and third-party testers | `letter_sha256`, the hash of the signed authorization letter and rules of engagement, and for each target the owner's proof the harness verified (`authorization.domain_proofs`) | Targets in the scope whose owner published a record for this scope |
| `internal` | In-house red, purple and white teams | `approver` (the internal approver's identity) and `ticket` (the change or engagement ticket id), and outside the free ranges the owner's proof, as in `letter` mode | Targets in the scope |
| `self_owned` | Individuals testing their own systems and the bundled lab | `owner_statement`, a typed ownership statement | Every target must be loopback, a `*.lab.test` host from the bundled lab, or a private range no larger than a /24 (IPv4) or /120 (IPv6) listed under `authorization.owned` with its own statement. A private address alone is not treated as owned |

In `letter` mode the scope is written by the operator, so its signature alone cannot show the target's owner agreed. Before the first call to a target in each run, the harness checks the owner's proof and writes the result into the verified scope under `authorization.domain_proofs`, discarding any value the file held ([decision 0014](decisions/0014-proof-of-authorization.md), `src/knight/authorize.py`). For a hostname the proof is a text record (TXT) at `_<token>._knight-authorization.<domain>` holding the hash of the authorization summary, read over HTTPS from every configured resolver (at least 2<!--fact:proof_min_resolvers-->), which must all agree, with DNSSEC validated by Knight from the root trust anchor by walking down one label at a time (`src/knight/doh.py`). A host the scope lists under `well_known` may serve the same value as a file instead. An Internet Protocol (IP) address needs proof of its own: a private, loopback, link local or carrier shared range stands on the operator's attestation, and a public address needs the same value in its reverse DNS zone or the scope's file served from the address for one host, which opens only web calls that name that host on port 443. A registry match over RDAP on a public range is kept as supporting evidence and proves nothing. Because a name can point at anyone's server, the address a hostname resolves to needs that proof too (`authorization.address_proofs`), checked after resolution and before the tool starts. Each proof carries a strength, and the gate opens call classes by it: an unsigned zone, a zone held through SHA-1 and the file on one host open recon and scan calls only ([decision 0030](decisions/0030-authority-and-policy.md)). The gate has no network: it reads only whether the harness's results hold. A record keeps counting for up to 5<!--fact:proof_recheck_minutes--> minutes within a run (`recheck_minutes` in `config/knight.toml`), a batch checks again through its run credential every minute, under every summary in the run's memory, so a scope signed again during the run leaves no running call's proof unchecked, and a record that disappears or stops matching stops the run. A check Knight cannot make, because a resolver, the host or the registry cannot be reached, refuses new calls on that target without counting them and stops running work only at that same bound, except that a check already in flight at the bound finishes first, up to the request deadline per resolver ([decision 0014](decisions/0014-proof-of-authorization.md), note of 2026-10-29). `internal` mode needs no proof inside the free ranges, the private ranges plus the IPv4 and IPv6 ranges the administrator lists under `[internal] ranges` in the root owned `/etc/knight/knight.toml`; a target or resolved address outside them needs the owner's proof as `letter` mode does. In every mode the gate refuses a target or resolved address on the never-connect list in `src/knight/addresses.py`, the cloud metadata addresses among them ([decision 0030](decisions/0030-authority-and-policy.md)). [scope.md](scope.md#the-owners-proof) has the fields and commands.

Team mode is meant to require a second approver for exploit-class steps in `internal` mode. The gate today checks one signer (`signed_by` equal to the scope's `operator`), so that rule needs a gate change with tests when team mode is built ([team-mode.md](team-mode.md#two-person-approvals)).

The kill switch is the scope's `halted` field. The gate allows a call only while it is literally `false`; a missing key, `null`, `1` or the string `"true"` all halt. The harness also keeps halt state in a separate, unsigned file it writes (`$KNIGHT_HOME/halt/<engagement>.json`, `src/knight/audit.py`), which overrides the signed value, so a halt never needs a new signature ([scope.md](scope.md)).

`knight halt` reaches every Docker daemon that may run the engagement's work, never only the one the shell names. `knight run` writes a call's `call_started` entry to the audit chain, naming its daemon's name, socket and the id the daemon reports, once the call's guard is up and before its tool starts; the lab lookup and the guard run before it on the lanes daemon, which every halt sweeps whatever the chain holds. An osint lookup still writes its start before its first container. A call's `call` or `osint_query` entry closes its start, unless that entry is marked `unstopped`: the daemon did not confirm the kill at the call's timeout or the removal of its guard, so a container may still run, and every later halt dials that daemon until one reaches it. The halt file is written to a temp file, flushed to the drive, renamed, and then its folder is flushed, so a power loss right after `knight halt` returns leaves the whole file in place on a volume that honors the flush ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). A halt file that cannot be written, as on a full disk, never stops the sweep: the halt goes on, says and records that the halt file could not be written and that new calls are not refused, and exits 1. After the halt file is written, the halt reads the chain and sweeps the lanes daemon, the reverse engineering VM's daemon when its socket is there, and every daemon an open claim or an open call start records, one thread each: the daemon is asked who it is, its guards drop all traffic, up to 16<!--fact:halt_drop_workers--> at once and for at most 5<!--fact:halt_drop_seconds--> seconds, then its containers die, guards included, whatever the drops left, then the containers `docker run` has made and not yet started, which `docker ps` lists only with `-a` (the `created` state), are removed with `docker rm -f`. The same thread then waits 1<!--fact:second_sweep_seconds--> second and sweeps that daemon a second time, without the guard drop, so a daemon that stalls delays no other daemon's second sweep; after the second sweeps the halt reads the chain again and sweeps any daemon first named there. A daemon that does not say who it is within its time limit is slow or stalled: its first sweep still tries every step, its second is skipped, its row is not reached, and the halt is incomplete. The `halt` entry lists each daemon, whether it answered and the id it reported. When the chain holds work on a daemon that did not answer, or on one whose socket now answers with another id, or when no daemon answered at all (Docker absent included), or when the chain did not verify, or when a daemon still lists a container after the kill (docker kill failed, or the second sweep lists an id the first one killed) or a created container after its removal, or when a daemon's second sweep was skipped, or when the halt file could not be written, a `halt_incomplete` entry says why and the command exits 1; new calls are refused either way, unless the halt file could not be written. A daemon that did not answer and holds no recorded work is listed but does not make the halt incomplete, because Docker Desktop and the reverse engineering VM never run together. A claim or a call start stays open, so planning stays refused, until a halt or `knight reconcile` reaches its daemon; one whose daemon was replaced closes after one `halt_incomplete` reports it. Only words shaped like container ids from a daemon's `docker ps` reach `docker kill`, after `--`, at most 256<!--fact:halt_kill_ids--> to one kill, or `docker exec`, which relies on that shape check alone. Every reply is read only to a size cap (64<!--fact:halt_ps_cap_kib--> KiB for a `docker ps`), the docker command line stopped past it; a listing cut at the cap is still acted on, and the kill lists and kills again, up to 4<!--fact:halt_kill_rounds--> rounds. Whatever is still listed then, or a listing still cut, makes the halt incomplete, and so does a listing cut at the cap with no container id in what was read. A daemon that listed and killed but did not say who it is is marked `answered`: its kills count, though no recorded work can be matched to it without its id. No guard runs on the reverse engineering VM, so no guard drop is sent there. A daemon whose sweep, both passes, has not finished after 60<!--fact:halt_sweep_seconds--> seconds is left to it and counts as not answering, keeping what its first pass did if that finished. So a daemon that answers gets its second sweep about 1<!--fact:second_sweep_seconds--> second plus its kill time after its first, and a stalled daemon holds the halt for at most 60<!--fact:halt_sweep_seconds--> seconds, plus as long again only for a daemon first named by the chain's second read; and a chain the halt cannot read or write to never stops the kill. A lane stop or a revoked proof records each daemon whose kill was not confirmed (`kill_error`); one marked `answered` is not named there, since a lane stop matches no recorded work to a daemon's id. The lanes daemon is never knight-re's: a docker context that reaches knight-re's socket, whatever its name, is refused, and any command to that socket carries knight-re's placeholder configuration. What the reverse engineering VM's daemon reports is the guest's word ([decision 0020](decisions/0020-knight-re-confined-vm.md)), and the halt does not stop that VM.

A call to a tool has 180<!--fact:call_budget_seconds--> seconds from the moment its images are ready to its commit (`commit.Deadline`, `src/knight/commit.py`), so an image build never spends it. The lab name lookup, every docker command that starts a guard and the wait for the guard to be ready each get the smaller of their own limit and what is left of that budget, and a call whose budget runs out before its commit is refused as `infra_transient`, which no run credential counts, and starts no tool. The commit lands no later than the budget's end, so the call's hard deadline is that end plus the profile's timeout plus 30<!--fact:tool_grace_seconds--> seconds, never later than the end of the scope's window. The `call_started` entry records it in Coordinated Universal Time (UTC) as `deadline`, every container of the call, the lookup and both guards included, carries it as the `knight.deadline` label, and the tool's timeout is the smaller of the profile's and the time left to it, measured once the commit is written, so a commit that waited on the chain's lock never lets the tool run past it. Each guard of the call is started with `--until`, a time in epoch seconds ([guard/guard.sh](../guard/guard.sh)): the tool's guard 120<!--fact:guard_margin_seconds--> seconds after the hard deadline, the lookup's guard 120<!--fact:guard_margin_seconds--> seconds after the latest its 60 second lookup can end, both never later than the window end. At that time the guard drops all traffic, as on a halt, and exits, so a tool left running by a harness that died, or by a kill its daemon did not confirm, has no way out from then on. That drop is the safety argument for releasing such a call's slot five<!--fact:release_margin_minutes--> minutes after its hard deadline. The in-image wrapper stops nmap's and naabu's tools itself at its own deadline, `container.WRAPPER_GRACE_SECONDS` past the tool's timeout, which can fall up to that long after the hard deadline and the window end, and nothing in any other tool's container does, so the drop stays the argument and the release stays off (`DEADLINE_RELEASE` in `src/knight/reconcile.py`, until the live guard test in `tests/test_guard.py` passes on the lab job; see [LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). The guard reads the wall clock every 5 seconds, so a host that sleeps does not stretch the deadline; whether the pinned guard image's `date` and `sleep` and a Mac VM's clock after a sleep behave as that needs is not verified ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). An osint lookup is a call with an id too: its start is its commit, its hard deadline is its profile's timeout plus 30<!--fact:tool_grace_seconds--> seconds from that start, never later than the window end, and its fetcher's guard gets `--until` 120<!--fact:guard_margin_seconds--> seconds after it ([docs/tools/osint.md](tools/osint.md)).

`knight reconcile ENGAGEMENT` settles the calls a process that died left open, without a halt and without a scope or key, since it only removes containers and records (`src/knight/reconcile.py`). `knight run` and the osint lane each hold an exclusive lock, its lease, on `$KNIGHT_HOME/leases/<engagement>/<call id>` for each call from before the call's first audit chain entry until it returns, and the operating system drops the lock when the process dies; reconcile acts on a call only while it holds that lock itself, taken without waiting, so a call whose process still runs is left alone and reported. Reconcile reads a chain that verifies, and on a torn tail refuses and names `knight audit repair` and `knight halt`. For each open call start whose lease is free, it asks the daemon the start recorded who it is and removes every container labelled with the call's id, in any state. A start with no outcome gets a `call` entry with status `abandoned` and failure class `unknown_outcome`: without `unstopped` when the daemon answered with the recorded id and lists none of the call's containers, which closes the start, its plan claim and its address slot, the plan rank staying spent; with `unstopped` and the reason when it did not answer, answered with another id or still lists a container, and then all three stay held. A start whose outcome is `unstopped` gets a `slot_release` entry with `how: kill_confirmed` once its daemon answers with the recorded id and lists none of its containers, and the release closes the start and its claim. An osint start's outcome is the `osint_query` entries naming it, so reconcile abandons it only when none does, with an `osint_query` of status `abandoned` in place of the `call` entry, and the chain then refuses any further query naming that start ([docs/tools/osint.md](tools/osint.md)). A release with `how: deadline_passed`, five<!--fact:release_margin_minutes--> minutes after the call's hard deadline, is built and switched off until the live guard test passes on the lab job. Then reconcile lists every container of the engagement on the lanes daemon, knight-re and each daemon a start recorded, and removes those whose `knight.call` label names a call with no open start and a free lease, the orphans a process that died before its commit left; one `orphan_killed` entry records them. A start written before calls had an id is reported and left to `knight halt`, and so are containers with no call label. Neither `abandoned` nor `slot_release` is a refusal, so neither the run credential nor the injection pause counts them. Run again with nothing left open, reconcile writes nothing and exits 0; it exits 1 while anything stays open or unconfirmed. A container that a dead process's `docker run` creates just after reconcile listed the daemon is missed, so reconcile is run again ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). A tool's container, the lab name lookup's and an osint fetcher's run without `--rm`, so Knight can read the exit state Docker records for them once they end, and then removes them with `docker rm -f`. A process that dies at any point after `docker run` creates one leaves it on its daemon with its call's labels once it stops, whether the tool ends by itself, the in-image wrapper kills it at its deadline or a halt's kill stops it. A halt kills running containers and removes created ones only, so it stops that container and leaves it exited, and a plain `knight run` does not reconcile when it starts. `knight reconcile ENGAGEMENT` clears a crash's leftovers: the tool's and the osint fetcher's container through the call's open start, and the lookup's, which ran before the commit, as an orphan. `tests/test_reconcile.py` covers the tool's and the lookup's.

There is no mode without a scope and no switch that disables the gate. In team mode, a policy admin changes the policy through a signed policy update, which goes through the policy tests and is recorded in the audit log ([decision 0008](decisions/0008-no-master-override.md)). Solo mode changes policy by commit to the user's own copy, which every run records by hash.
