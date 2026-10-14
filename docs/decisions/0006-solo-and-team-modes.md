# 0006: Two modes, solo and team, and no enterprise mode

Status: accepted, 2026-10-13

Acronyms: single sign-on (SSO), OpenID Connect (OIDC), System for Cross-domain Identity Management (SCIM), Secure Production Identity Framework for Everyone (SPIFFE), SPIFFE Runtime Environment (SPIRE), Web Authentication (WebAuthn), security information and event management (SIEM), continuous integration (CI), operating system (OS).

## Context

Knight's users range from a student with a laptop to an internal red team with an identity provider and a two-person approval rule ([roadmap.md](../roadmap.md)). Research found the first-run experience too heavy: practitioners expect one `docker compose up` and a report in about 15 minutes, and an earlier draft overstated solo mode by claiming security properties identical to a full deployment (synthesis, MUST 3 and MUST 7).

## Decision

One codebase, two modes, picked by `mode` in `knight.toml` ([architecture.md section 23](../architecture.md#23-one-repo-two-modes)). Each piece of infrastructure sits behind a small interface with two implementations:

| Interface | Solo (default) | Team |
|-----------|---------------|------|
| Database | Postgres in one container | Postgres, managed or replicated |
| Secrets and loot | Encrypted file store (age), key in the OS keychain | HashiCorp Vault |
| Human identity | Local passkey (WebAuthn) | OIDC SSO, SCIM, group roles |
| Workload identity | Knight's built-in certificate authority | SPIFFE IDs from SPIRE |
| Approvals | ed25519 key held by the operator | WebAuthn signatures, two-person rule |
| Egress control | nftables plus Knight's forward proxy | Envoy egress proxy |
| Traces | Local JSONL | Exported to Langfuse or any OpenTelemetry backend |

Solo mode states what it gives up: no separation between operator and approver, one host holds everything, and identity rests on one person's key. Engagements that need separation of duties use team mode. CI runs the full suite in both modes on every pull request.

## Alternatives considered

**A single mode with every component.** Why not: Vault, SPIRE, Envoy and an identity provider protect a multi-host deployment that a solo tester does not have, and they push the first run far past 15 minutes. Most users would never get to a report.

**A single minimal mode.** Why not: consultants and internal red teams need separation of duties, central identity and a two-person rule; regulated engagements expect them.

**A third, enterprise mode** (high availability, multi-tenant isolation, SIEM-native deployment, commercial support hooks). Why not: there is no enterprise user yet to design against, and every mode doubles the test matrix for each interface. Team mode already covers the controls that matter for a regulated engagement; the parts an enterprise might add (replicated API servers, row-level tenant isolation, break-glass accounts) are described in [team-mode.md](../team-mode.md) and can be added as team-mode options behind the same interfaces when a real user asks.

## Consequences

- Every infrastructure interface has exactly two implementations and both are tested.
- The solo versus team table is part of the public documentation, so nobody mistakes solo for a controlled multi-person deployment.
- Features that only make sense for large organizations go in as team-mode options, not a new mode.

## Notes

- Note, 2026-10-13: team mode is listed under "Later" in the roadmap, so the both-modes CI run described above starts once team mode exists. Team-mode infrastructure is described in [team-mode.md](../team-mode.md).
- Note, 2026-10-14: the "no enterprise mode" part of this record is superseded by [decision 0011](0011-editions-one-package-three-modes.md), which sets three setup modes in one package and starts team and enterprise work now as Track B. The rule of two implementations for each interface still holds.
