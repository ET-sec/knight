# Threat documentation

Status: design reference, 2026-10-13. These pages describe how attackers operate and how Knight tests for the same behavior. They do not claim any lane is built; the milestone table in [../roadmap.md](../roadmap.md) is the record of what runs.

Acronyms on this page: MITRE ATT&CK (Adversarial Tactics, Techniques and Common Knowledge), MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems), Model Context Protocol (MCP), Open Worldwide Application Security Project (OWASP), artificial intelligence (AI).

## Pages

| Page | What it covers | Read it when |
|------|----------------|--------------|
| [landscape-by-industry.md](landscape-by-industry.md) | For financial services, healthcare, government and defense supply chain, retail, and technology and software as a service: the most active threat groups, how they get in, their ATT&CK techniques, public incidents from 2025 to 2026, and which Knight lanes and adversary profiles exercise those techniques | Scoping an engagement for a client in one of those sectors, or choosing an adversary profile |
| [mcp-compromise.md](mcp-compromise.md) | How to assess MCP servers and clients: the attack classes with real CVEs, what an assessor captures at each stage, and a step-by-step worked example of Knight's mcp lane against a deliberately vulnerable lab server | Planning or reviewing an mcp lane run, or reading an MCP finding in a report |
| [agent-attacks.md](agent-attacks.md) | How AI agents are compromised in practice (direct and indirect prompt injection, exfiltration through tool calls and rendered links, memory and retrieval poisoning, multi-agent trust, excessive agency), how the ai lane tests each one, and how Knight defends itself against the same attacks | Planning an ai lane run, or reviewing Knight's own threat model |

## Ground rules for these pages

1. Every factual claim links to a source. Claims that could not be checked against a primary or well-sourced secondary page are marked UNVERIFIED.
2. Techniques are described at the depth of an assessment methodology. No page contains a working exploit payload beyond what a public advisory already describes.
3. Technique ids come from ATT&CK and ATLAS. ATLAS changed almost monthly in 2026 (101 to 120 techniques between July and September, per [atlas-data releases](https://github.com/mitre-atlas/atlas-data/releases)), so every engagement pins the ATLAS release it maps against, as [../architecture.md](../architecture.md) section 9 requires. Ids on these pages were checked against the releases page and secondary mirrors on 2026-10-13; where only a secondary source confirmed an id, the page says so.
4. Lab names in worked examples (for example `ledgerline-mcp` and the `.test` hostnames) are fictional and exist only in Knight's local lab design.
5. Where a page names a lane, tool or profile that the architecture proposes but the tool catalog does not yet list, the page says it is proposed.

## Sources these pages build on

- [../research/02-threats.md](../research/02-threats.md): threat landscape research, 2025 to October 2026
- [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md): AI agent and MCP security research
- [../research/qc-citations.md](../research/qc-citations.md): citation check; its corrections are applied in these pages
- [../architecture.md](../architecture.md) and [../how-knight-decides.md](../how-knight-decides.md): the lanes, gate, harness and decision rules referenced throughout
- [../concepts/mcp.md](../concepts/mcp.md), [../concepts/ai-and-agents.md](../concepts/ai-and-agents.md) and [../tools/](../tools/README.md): background concepts and per-lane tool notes
- [../../catalog/tools.yaml](../../catalog/tools.yaml): the tool catalog the gate reads for lanes and risk classes
