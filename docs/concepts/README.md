# Concepts primer

Knight touches many layers of a system: the network, web applications and their application programming interfaces (APIs), identity providers, artificial intelligence (AI) models and agents, and Model Context Protocol (MCP) servers. Few people are fluent in all of them. These pages teach the minimum a newcomer needs at each layer to follow what Knight does there and why.

Each page starts with what the layer is and why an attacker cares, then walks through the core ideas with concrete examples. Every concept ends with an "In Knight" note that points to the lane, gate rule or document where it matters. Each page closes with its sources, which are official specifications, RFCs (Request for Comments, the internet's standards documents), the Open Worldwide Application Security Project (OWASP), MITRE and vendor documentation.

These pages explain concepts. They are not a testing guide and contain no exploit code. For how Knight is built, read [architecture.md](../architecture.md). For which decisions are made by code, by formula, by a model or by a person, read [how-knight-decides.md](../how-knight-decides.md). Short definitions of Knight's own terms are in the [glossary](../glossary.md).

## Reading order

Read them in this order if the whole stack is new. Each page assumes the ones before it.

| # | Page | Covers | Knight lanes it explains |
|---|------|--------|--------------------------|
| 1 | [networking.md](networking.md) | Addresses, Classless Inter-Domain Routing (CIDR), ports, Transmission Control Protocol (TCP) and User Datagram Protocol (UDP), the handshake, the Domain Name System (DNS), Network Address Translation (NAT), layers, Transport Layer Security (TLS) | scout, infra, and the egress controls on every lane |
| 2 | [web-and-apis.md](web-and-apis.md) | The Hypertext Transfer Protocol (HTTP), cookies and sessions, Representational State Transfer (REST), GraphQL, WebSockets, webhooks, same-origin policy, Cross-Origin Resource Sharing (CORS), the main bug classes | web |
| 3 | [identity-and-access.md](identity-and-access.md) | Authentication and authorization, multi-factor authentication (MFA), sessions and tokens, JSON Web Tokens (JWT), OAuth 2, OpenID Connect (OIDC), Security Assertion Markup Language (SAML), workload identity, least privilege | identity, plus Knight's own access model |
| 4 | [ai-and-agents.md](ai-and-agents.md) | What a large language model is, context, tool calling, agents and harnesses, retrieval-augmented generation (RAG), prompt injection, excessive agency, guardrails | ai, plus Knight's own planner and harness |
| 5 | [mcp.md](mcp.md) | Hosts, clients and servers, transports, tools, resources, prompts, sampling, elicitation, authorization | mcp, plus how the harness talks to lanes |
| 6 | [red-team-methodology.md](red-team-methodology.md) | Test types, rules of engagement, kill chain and MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge), assumed breach, deconfliction, reporting | The whole engagement lifecycle |

If you already know one layer well, skip its page. The last page, on methodology, is worth reading even for experienced engineers, because it explains why Knight asks for a signed scope, a white cell contact and a named tester before it will run anything.

## Shortcuts by role

| If you are | Start with |
|------------|-----------|
| A developer who has never done security testing | 2, 3, 6 |
| A network or infrastructure engineer | 1 (skim), 2, 3, 6 |
| A security tester new to AI systems | 4, 5 |
| A detection engineer reading a Joust score | 6, then the page for the lane you care about |
| A student | All six, in order |

## Conventions used on these pages

- Example addresses come from the ranges reserved for documentation: `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` for IPv4, and `2001:db8::/32` for IPv6. Example names use `example.com`. None of them point at a real system.
- "Attacker" means anyone testing a system from the outside, including an authorized tester. Knight only ever acts as an authorized tester, inside a signed scope.
- Acronyms are spelled out the first time they appear on each page, so any page can be read on its own.
