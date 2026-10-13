# Tools by lane

Status: design. Only the policy gate is built (see [roadmap.md](../roadmap.md)). Tool profiles, parsers and lane containers described here are the planned design, and no lane runs yet.

Knight runs every tool inside a lane: one container, one Model Context Protocol (MCP) server, one identity and one family of tools. The planner model never calls a tool. It proposes a typed action, the harness fills a fixed argument template from that action, the Open Policy Agent (OPA) gate in [policy/gate.rego](../../policy/gate.rego) allows or refuses the call, and the harness runs the tool with no shell. See [architecture.md](../architecture.md) sections 3, 10 and 24 and [how-knight-decides.md](../how-knight-decides.md).

Each page below covers one lane: what it tests, the free default tools, paid alternatives, trade-offs, how to swap a tool, and safety notes.

## Index

| Lane | Default tools (free) | What it tests | Page |
|------|---------------------|---------------|------|
| scout | nmap, subfinder, dnsx, testssl.sh | Hosts, open ports, services, Domain Name System (DNS) names, Transport Layer Security (TLS) configuration | [scout.md](scout.md) |
| web | ZAP, schemathesis, Playwright, graphql-cop, grpcurl; Burp Suite Professional as an optional paid verifier | Web apps, Representational State Transfer (REST) and GraphQL application programming interfaces (APIs), gRPC, single-page apps, logged-in and multi-role flows | [web.md](web.md) |
| identity | jwt_tool, BloodHound Community Edition | JSON Web Tokens (JWTs, where JSON is JavaScript Object Notation), OAuth and OpenID Connect flows, Active Directory and Entra ID attack paths | [identity.md](identity.md) |
| ai | garak, PyRIT, Playwright | Chatbots, retrieval augmented generation (RAG) apps, artificial intelligence (AI) agents | [ai.md](ai.md) |
| mcp | mcp-scan (now Snyk Agent Scan), Knight's MCP fuzz harness | MCP servers and clients | [mcp.md](mcp.md) |
| infra | nuclei, Metasploit Framework | Known vulnerabilities and misconfigurations in network services | [infra.md](infra.md) |
| emulate | Atomic Red Team with Invoke-AtomicRedTeam, Apache Caldera results import | Endpoint techniques that a defender's detections should catch | [emulate.md](emulate.md) |
| re | REA, Ghidra | Binaries, apps and firmware, inside a disposable virtual machine | [reverse-engineering.md](reverse-engineering.md) |
| cicd and cloud-audit | zizmor, poutine, Gato-X (enumeration only), Prowler, kubescape | Pipeline workflows, runners, cloud accounts and Kubernetes configuration, read-only | [cicd-and-cloud.md](cicd-and-cloud.md) |
| capture | tshark, Zeek | Traffic on segments the scope lists under `capture:` | No page yet; see [architecture.md](../architecture.md) section 10 and the catalog notes |

## Risk classes

Every tool has exactly one class, set in [catalog/tools.yaml](../../catalog/tools.yaml). The gate looks it up by tool name and never takes it from the caller ([gate.rego](../../policy/gate.rego)).

| Class | Meaning | Needs a signed approval |
|-------|---------|------------------------|
| recon | Discovers what exists; light or no touch on the target | No |
| scan | Sends test traffic or reads configuration to find weaknesses | No |
| analyze | Works on a local copy of an artifact; no traffic to a target | No |
| verify | Replays one known finding to confirm it | No |
| exploit | Changes state, runs code, or proves impact on a target | Yes, for each exact command, unless pre-approved in the signed scope |

A tool missing from the catalog, without a class, or marked `status: retired` is refused. A lane can only call tools whose catalog entry lists that lane.

## Catalog coverage

The catalog lists these tools: nmap, zap, burp, playwright, jwt_tool, garak, pyrit, mcp-scan, nuclei, metasploit, rea, ghidra, tshark and zeek. Every other tool on these pages is a proposal. Adding one follows [maintenance.md](../maintenance.md): a catalog entry, a tool profile, a policy test, a lab fixture, and an update to the lane page here. The emulate, cicd and cloud-audit lanes have no catalog entries yet, so the gate does not know them.

Naming notes: the catalog and gate call the reverse engineering lane `re`. The architecture lists `cicd` and `cloud-audit` as two lanes; they share one page here because they share a read-only posture and the same paid market.

## Rules that apply to every lane

- The model picks from typed parameters (references such as `asset#42` and enum values such as a port profile name). It never writes a command line, uniform resource locator (URL), Internet Protocol (IP) address or script.
- Every tool profile has a fixed argument template. Values come only from typed references that resolve to in-scope targets.
- Raw output is hashed and stored before parsing. Parsers cap length and character set, and every parsed field carries a basis: observed, derived, inferred or unknown.
- Lane containers run as a non-root user with a read-only root filesystem, all Linux capabilities dropped, a seccomp profile and memory, central processing unit (CPU) and process limits ([architecture.md](../architecture.md) section 24).
- Knight never redistributes commercial tools. A paid tool is connected through an adapter the user installs and licenses.
- Prices on these pages come from the vendor's public page when these pages were written, and change often. Check the vendor before buying.
