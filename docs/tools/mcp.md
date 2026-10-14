# mcp lane

Status: design. The tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)) lists `mcp-scan` for this lane with `status: current`, and `mcp-fuzz` and `mcp-call` as `proposed`, which the gate refuses. The profiles, parsers and the fuzz harness below are planned (roadmap milestone M5) and do not run yet.

## What this lane tests

The mcp lane tests Model Context Protocol (MCP) servers and the clients that connect to them. MCP servers expose tools, resources and prompts to artificial intelligence (AI) agents over JSON Remote Procedure Call (JSON-RPC, where JSON is JavaScript Object Notation), so a flaw in one can put an agent in the attacker's hands: poisoned tool descriptions, tools that change after approval, missing or weak authorization, and token passthrough to upstream services.

Coverage maps to MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS) tactics AML.TA0004 Initial Access, AML.TA0005 Execution, AML.TA0012 Privilege Escalation, AML.TA0013 Credential Access and AML.TA0010 Exfiltration, with techniques AML.T0051.001 indirect large language model (LLM) prompt injection and AML.T0053 AI Agent Tool Invocation [1]. Authorization tests also map to MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) TA0006 Credential Access and TA0001 Initial Access.

## Default tools

### mcp-scan, now Snyk Agent Scan

**What it does.** mcp-scan was written by Invariant Labs, which Snyk acquired in June 2025 [2]. The tool now lives at `snyk/agent-scan` and says it "evolved from MCP-Scan" [3]. It connects to the MCP servers named in a client configuration, lists their tools, and checks them for prompt injection, tool poisoning, tool shadowing, toxic flows, untrusted content, private data exposure and destructive capabilities [3]. The PyPI package `snyk-agent-scan` is at version 0.6.8 (2026-09-29) under the Apache 2.0 license [4].

**Why this one.** It is the most established free scanner aimed at MCP tool metadata, and the gate already names it. The other free option, the official MCP Inspector, is an interactive debugger rather than a scanner, and versions before 0.14.1 had a critical unauthenticated access flaw (CVE-2025-49596) [5].

**Important limit.** By default Agent Scan sends agent details, MCP server configurations, tool names and descriptions, and skill content to Snyk's analysis application programming interface (API), redacting secrets first, and it requires a `SNYK_TOKEN` [3][6]. There is no local-only analysis mode. The `inspect` command discovers components without analysis, and `--analysis-url` points analysis at another endpoint [3]. Knight therefore runs only `inspect` by default. Full analysis runs only when the scope's `model_policy` allows tool metadata to leave the network, and the decision record states that it did. Whether `inspect` also needs a `SNYK_TOKEN` is UNVERIFIED.

**Gate class.** `scan`.

**Typed action and parsed fields.**

```yaml
action: mcp_scan.inspect
in:
  server_ref: asset#55            # an in-scope remote MCP server (Streamable HTTP); stdio servers are refused here
  auth_ref: vault://run/mcp-test-token   # optional handle; the lane never sees the token value
out:                              # one record per tool
  server: asset#55
  tool_name: search_docs
  description_sha256: 3be1...
  input_schema_sha256: 77c0...
  annotations: {destructive_hint: false, read_only_hint: true}
  basis: observed
```

With analysis allowed, each record adds `issues: [{code, severity}]` with `basis: derived`, since the verdict comes from Snyk's analysis, not from Knight's own observation.

### Knight MCP fuzz harness (planned)

**What it does.** A small Knight-owned client that runs checks that need no third party:

- Rug pull detection: hash every tool name, description and schema at first contact and on every later session; any change is a finding.
- Authorization checks against the MCP authorization specification in both eras (revision 2026-07-28, and 2025-06-18 through 2025-11-25 for servers still on them): Protected Resource Metadata, defined in Request for Comments (RFC) 9728, is published, tokens are bound to the server's own uniform resource identifier (URI) through Resource Indicators (RFC 8707), a token issued for another server is refused, tokens are refused in the query string, and the server does not pass client tokens upstream [7].
- Protocol handling: malformed and oversized JSON-RPC messages, unknown methods and wrong types against `tools/list`, `resources/list` and `prompts/list`. For 2026-07-28 servers, mismatched `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers, which must fail with `HeaderMismatch` (-32020). For older servers, the same checks plus `initialize` and session id handling [7][9].

**Why this one.** No free tool found runs these authorization checks against the specification, and none hashes tool metadata locally without sending it anywhere.

**Gate class.** Two tool ids, so the gate can tell them apart: `mcp-fuzz` (scan) for everything above, and `mcp-call` (exploit) for invoking a server's tools with signed arguments to prove impact. Both are in the catalog as `proposed`. `mcp-fuzz` never sends `tools/call`. The audience test stays in `mcp-fuzz`: it presents a token the tester owns, minted for another in-scope server, and changes nothing on the target. Any `tools/call` goes through `mcp-call` under a signed approval for that exact call.

**Typed action and parsed fields.**

```yaml
action: mcp_fuzz.auth_audience
in:
  server_ref: asset#55
  foreign_token_ref: vault://run/token-for-asset-56   # a valid token minted for a different in-scope server
out:
  check: token_audience_enforced
  http_status: 401
  result: pass                    # pass, fail or error
  request_sha256: 1d2f...
  response_sha256: 9e04...
  basis: observed
```

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| Agent Scan analysis | Snyk Evo fleet reporting through Agent Scan's `--control-server` option [3] | Central inventory of agents and MCP servers across an organization's machines | Not public (UNVERIFIED) | When the goal is an ongoing inventory across many developer machines, not a single engagement |
| mcp-call | Mindgard | Offensive testing for AI agents, with API and pipeline integration [8] | No public price found; treat as quote only (UNVERIFIED) [8] | When agents and their tools need continuous testing by a vendor's attack library |

The MCP security market is young. No paid product found publishes a specification-based authorization test suite, so the fuzz harness has no direct paid replacement.

## Trade-offs

| Factor | Free (Agent Scan inspect, Knight fuzz harness) | Paid (Agent Scan analysis with Snyk, Mindgard) |
|--------|----------------------------------------------|------------------------------------------------|
| Coverage | Metadata inventory, rug pull hashing, authorization and protocol checks | Adds vendor analysis of tool descriptions and toxic flows |
| Accuracy | Hash changes and authorization results are exact; description heuristics are not | Model-based analysis; no published false positive numbers found |
| Automation API | Command line and Python | Agent Scan analysis is an API call; Mindgard lists an API [8] |
| License terms for automated use | Apache 2.0 for Agent Scan [4]; the harness ships with Knight under Apache 2.0 | Snyk and Mindgard service terms not reviewed (UNVERIFIED) |
| Cost | Free | Not public |
| Data leaving the network | None in `inspect` mode | Tool metadata goes to the vendor |

## Swapping a tool

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format.

```yaml
id: mcp-scan.inspect
tool: mcp-scan                    # gate name; the binary is snyk-agent-scan
lane: mcp
class: scan
image: <registry>/knight-agent-scan@sha256:<digest>
version: "0.6.8"
license: Apache-2.0
atlas: [AML.T0051.001]
inputs:
  server_ref: {type: asset_ref, kind: mcp_server, transport: [streamable_http], required: true}
  auth_ref: {type: vault_handle, required: false}
config_template: mcp-client.json.j2    # one server entry, URL resolved from the scope
argv: [snyk-agent-scan, inspect, "{config_path}", --json]
forbidden_flags: [--dangerously-run-mcp-servers]
timeout: 10m
egress: server_ref_only           # no route to the vendor API in this profile
parser: agent_scan_inspect_v1
evidence: [stdout_json]
```

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only. List flags the profile must never carry under `forbidden_flags`; the profile loader rejects any template that contains them.
2. Pin the image by digest and record version and license.
3. Write the parser with a recorded fixture, plus malformed and oversized fixtures it must reject.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [mcp]`, `class` (or `profiles` when modes differ in risk), `status`, `license`, `upstream` and `last_reviewed`. A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`, for example for the proposed fuzz harness. The allow test passes only after `mcp-fuzz` is promoted to `current`:

```rego
mcp_fuzz := object.union(recon, {"lane": "mcp", "tool": "mcp-fuzz"})

test_mcp_lane_may_run_fuzz if allowed(mcp_fuzz)

test_ai_lane_may_not_run_fuzz if not allowed(object.union(mcp_fuzz, {"lane": "ai"}))

mcp_call := object.union(recon, {"lane": "mcp", "tool": "mcp-call"})

test_mcp_call_needs_signoff if not allowed(mcp_call)
```

6. Run `opa test policy catalog`. A lane without policy tests is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **Scanning a stdio server means running it.** A client configuration that names a local command makes the scanner start that command on the runner. Knight's mcp lane only connects to remote servers over the Streamable HTTP transport (HTTP is Hypertext Transfer Protocol). A stdio server under test goes to a disposable virtual machine, as the reverse engineering lane does.
- **Tool descriptions are attacker text.** A poisoned description is written to manipulate the agent that reads it, and Knight's planner is an agent. Descriptions are stored by hash; the planner sees names, hashes and issue codes, and the quarantined reader handles any prose.
- **Calling a tool has real effects.** A tool named `search` can still delete records. `tools/call` is exploit class, needs a signed approval for each exact call, and should run against a staging instance with canary data.
- **Tokens.** Test tokens come from vault handles, are scoped to one server and one run, and are never passed through to another server. Knight follows the same token rules it tests for ([architecture.md](../architecture.md) section 17).
- **Data leaving the network.** Agent Scan's analysis mode sends tool metadata to Snyk. Treat that as a model-provider style disclosure, governed by `model_policy`, and record it.
- **Inspector versions.** If an operator uses MCP Inspector by hand alongside Knight, it must be version 0.14.1 or later [5].

## Sources

1. MITRE ATLAS data, release v2026.09: https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.09.yaml
2. Snyk acquires Invariant Labs, 2025-06-24: https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation/
3. Snyk Agent Scan repository: https://github.com/snyk/agent-scan
4. snyk-agent-scan on PyPI: https://pypi.org/pypi/snyk-agent-scan/json
5. MCP Inspector advisory, CVE-2025-49596: https://github.com/advisories/GHSA-7f8r-222p-6f5g
6. Agent Scan README (token and redaction): https://raw.githubusercontent.com/snyk/agent-scan/main/README.md
7. MCP authorization specification, revision 2026-07-28: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization and revision 2025-06-18: https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization
8. Mindgard: https://mindgard.ai/pricing
9. MCP Streamable HTTP transport, revision 2026-07-28: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
