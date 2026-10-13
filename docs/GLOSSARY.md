# Glossary

Terms used across Knight's docs, in plain English.

| Term | Meaning |
|------|---------|
| Knight | The red team agent in this repo |
| Squire | A separate defender project (SOC analyst agent) that Knight can be scored against; any detection tool can take its place |
| Joust | Comparing what Knight did with what the defender detected, step by step |
| Lane | One group of related tools (web, identity, AI, and so on) running in its own container with its own identity |
| Harness | The code loop that takes a model's proposed action, checks it, runs the tool, and stores the result. The only code that runs tools |
| Gate | The OPA policy that allows or refuses every tool call |
| Decision gate | The Proposer, Skeptic, Defender and Judge review before risky steps |
| Decision record | The file written for each decision gate: options, arguments, choice, reason |
| Audit chain | Append-only log where each entry includes the hash of the one before, so edits or deletions are detectable |
| Scope file | YAML that lists targets, exclusions, time window, limits, and approvals. Knight does nothing outside it |
| Taint | A mark on any value that came from the target. Tainted values cannot become new targets or tool arguments |
| Quarantined reader | A model with no tools that reads untrusted text and can only answer from a fixed list of choices |
| Dual LLM pattern | Splitting work between a privileged model that never sees untrusted text and a quarantined one that does |
| CaMeL | A 2025 Google DeepMind design ("Defeating Prompt Injections by Design"). A privileged model writes the whole plan as code before seeing any untrusted data; a quarantined model parses the data; an interpreter runs the plan and tracks where every value came from. Knight borrows the ideas but replans as it learns, so it is not CaMeL |
| OPA | Open Policy Agent, a general policy engine. Policies are written in Rego |
| MCP | Model Context Protocol, a standard way for models to discover and call tools |
| mTLS | Mutual TLS: both sides of a connection prove their identity with certificates |
| SPIFFE / SPIRE | SPIFFE is a standard for naming software identities (for example `spiffe://knight/lane/web`). SPIRE is the server that checks a workload is what it claims and issues it short-lived certificates. Think single sign-on for machines |
| Vault | HashiCorp's secrets manager |
| Envoy | A network proxy; Knight uses it to control and record outbound traffic in team mode |
| OIDC / SAML | Standard single sign-on protocols used by Okta, Entra ID, Google and Keycloak |
| SCIM | A standard for creating and removing user accounts automatically from the identity provider |
| WebAuthn | The standard behind passkeys and hardware security keys |
| ed25519 | A modern digital signature algorithm |
| Nonce | A value used once, so a signed approval cannot be replayed |
| OpenTelemetry | An open standard format for traces and metrics |
| Langfuse | An open source dashboard for model calls, prompts and costs |
| CVE / CVSS / EPSS / KEV | A published vulnerability id / its severity score / the chance it gets exploited in the next 30 days / CISA's list of vulnerabilities known to be exploited |
| ATT&CK / ATLAS | MITRE's catalogs of attacker techniques, for IT systems and for AI systems |
| PTES | Penetration Testing Execution Standard |
| SIEM | Security information and event management, the defender's central log and alert system |
| REA | An open source reverse engineering toolkit used by Knight's RE lane |
