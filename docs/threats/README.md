# Threat documentation

These pages describe how attackers work. Where a page speaks of Knight, it says what Knight does today and what you have to test by hand; [tools/README.md](../tools/README.md) lists every tool with a yes or a no.

## Pages

| Page | What it covers | Read it when |
|------|----------------|--------------|
| [landscape-by-industry.md](landscape-by-industry.md) | For financial services, healthcare, government and defense supply chain, retail, and technology and software as a service: the most active threat groups, how they get in, their ATT&CK techniques, public incidents from 2025 to 2026, and which of those techniques Knight can test for today | Scoping an engagement for a client in one of those sectors, or choosing an adversary profile |
| [mcp-compromise.md](mcp-compromise.md) | How to assess Model Context Protocol (MCP) servers and clients: the attack classes with real CVEs, what an assessor captures at each stage, and how to try Knight's mcp lane on a server built to be weak | Planning or reviewing an mcp lane run, or reading an MCP finding in a report |
| [agent-attacks.md](agent-attacks.md) | How artificial intelligence (AI) agents are compromised in practice (direct and indirect prompt injection, exfiltration through tool calls and rendered links, memory and retrieval poisoning, multi-agent trust, excessive agency), how to test for each one, and how Knight holds up against the same attacks | Planning an ai lane run, or reviewing Knight's own threat model |

## Ground rules for these pages

1. Every factual claim links to a source. Claims that could not be checked against a primary or well-sourced secondary page are marked UNVERIFIED.
2. Techniques are described at the depth of an assessment methodology. No page contains a working exploit payload beyond what a public advisory already describes.
3. Technique ids come from ATT&CK and ATLAS. ATLAS changed almost monthly in 2026 (101 to 120 techniques between July and September, per [atlas-data releases](https://github.com/mitre-atlas/atlas-data/releases)), so every engagement pins the ATLAS release it maps against, as [../architecture.md](../architecture.md) section 9 requires. Ids on these pages were checked against ATLAS release v2026.10 ([ATLAS-2026.10.yaml](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.10.yaml)). ATT&CK ids follow ATT&CK v19, which split Defense Evasion into TA0005 Stealth and TA0112 Defense Impairment.
4. Lab names (for example `ledgerline` and the `.test` hostnames) are made up and exist only in Knight's practice lab.
5. Where a page names a lane, tool or profile that the tool catalog lists as `proposed`, or does not list at all, the page says it is proposed. The gate refuses both.
6. Victims named in real cases come from public reporting, cited inline. Naming them has had no legal review; that is a known limit in [known-gaps.md](../engineering/known-gaps.md).

## Sources these pages build on

- [../research/02-threats.md](../research/02-threats.md): threat landscape research, 2025 to October 2026
- [../research/04-ai-agent-security.md](../research/04-ai-agent-security.md): AI agent and MCP security research
- [../research/reviews/qc-citations.md](../research/reviews/qc-citations.md): citation check; its corrections are applied in these pages
- [../architecture.md](../architecture.md) and [../how-knight-decides.md](../how-knight-decides.md): the lanes, gate, harness and decision rules referenced throughout
- [../concepts/mcp.md](../concepts/mcp.md), [../concepts/ai-and-agents.md](../concepts/ai-and-agents.md) and [../tools/](../tools/README.md): background concepts and per-lane tool notes
- [../../catalog/tools.yaml](../../catalog/tools.yaml): the tool catalog the gate reads for lanes and risk classes
