# Team mode and later infrastructure

Status: design. Team mode is listed under "Later" in [roadmap.md](roadmap.md), and nothing on this page is built. It holds the infrastructure that [architecture.md](architecture.md) leaves out so the main design reads as solo mode, which ships first. The interfaces both modes share are in [architecture.md section 23](architecture.md#23-one-repo-two-modes) and [decision 0006](decisions/0006-solo-and-team-modes.md).

Note, 2026-10-14: team and enterprise work now runs as Track B, alongside the core milestones and behind the `mode` setting ([decision 0011](decisions/0011-editions-one-package-three-modes.md)). The job queue, runner identity and transport encryption for team mode are set in [decision 0012](decisions/0012-team-queue-and-runner-transport.md). Both are design only. Since 2026-10-29, `mode = "team"` and `mode = "enterprise"` in `knight.toml` refuse to start rather than run solo behavior under another name; only solo has code ([passkeys.md](passkeys.md#settings), `src/knight/mode.py`).

Acronyms: single sign-on (SSO), OpenID Connect (OIDC), Security Assertion Markup Language (SAML), identity provider (IdP), System for Cross-domain Identity Management (SCIM), Demonstrating Proof of Possession (DPoP), Web Authentication (WebAuthn), Secure Production Identity Framework for Everyone (SPIFFE), SPIFFE Runtime Environment (SPIRE), Request for Comments (RFC), Model Context Protocol (MCP), Open Authorization (OAuth), mutual Transport Layer Security (mTLS), Transport Layer Security (TLS), application programming interface (API), continuous integration (CI), software bill of materials (SBOM), Supply-chain Levels for Software Artifacts (SLSA), security information and event management (SIEM).

## Ingress proxy

| Proxy | Where | Job |
|-------|-------|-----|
| Ingress (Caddy, Traefik or Envoy) | In front of the API server, team mode only | TLS and mTLS termination, load balancing across API replicas |

As a policy enforcement point, the ingress proxy accepts a request only with a valid mTLS client certificate or a valid OIDC session, and checks a device posture header when the organization's IdP provides one.

## Human identity

- OIDC with any standard identity provider: Keycloak, Okta, Microsoft Entra ID, Google Workspace. SAML through the IdP's OIDC bridge.
- Roles come from IdP group claims, mapped in config: `knight-operator`, `knight-approver`, `knight-auditor`, `knight-viewer` and `knight-policy-admin`. The policy admin changes policy only through a signed, audited update ([decision 0008](decisions/0008-no-master-override.md)).
- SCIM provisioning, so removing someone in the IdP removes their Knight access within minutes.
- Short sessions (8 hours at most, 15 minutes idle for approvers), refresh tokens rotated, and tokens bound to the client with DPoP where the IdP supports it.
- Step-up authentication for approvals: a WebAuthn signature (hardware key or passkey) over the approval payload. Session cookies alone never approve anything.
- Break-glass: two sealed local admin accounts for IdP outages. Every use alerts and lands in the audit chain.

## Workload identity

- Every component and every lane run gets a SPIFFE ID issued by SPIRE, with certificates that expire after a few minutes.
- Service-to-service traffic is mTLS only. No shared secrets between components.
- Lanes exchange their workload identity for a run-scoped vault token (RFC 8693 token exchange). The token names the run, lane and expiry and is useless outside them.
- MCP servers authenticate callers with the same identities. The MCP authorization specification (OAuth 2.1 with resource indicators) is followed, so tokens issued for one lane's server are rejected by every other server, which prevents token passthrough.

## Two-person approvals

Team mode is meant to require a second approver for exploit-class steps, and `internal` authorization mode depends on it. The gate today accepts an approval whose `signed_by` equals the scope's single `operator`, so the two-person rule needs a gate change: a second, distinct signer from the approver role, with tests for a missing second signature, the same person signing twice and an operator approving their own request.

## Scale

- More API replicas behind the ingress proxy.
- Engagements isolated by tenant id in every table, with Postgres row-level security as a second check.
- If a deployment ever measures the control plane as the bottleneck, the first steps are read replicas and then a message broker, in that order.

## Kubernetes and stronger isolation

- gVisor or Kata Containers as the container runtime for lanes that touch hostile content (web, ai, mcp).
- A Helm chart deploys the control plane and runners with Pod Security Standards set to `restricted`, one namespace per engagement, NetworkPolicies generated from the scope, and a RuntimeClass for gVisor.
- Kubernetes adds isolation and scheduling for teams that already run it. It is not needed to run Knight safely ([decision 0007](decisions/0007-rootless-containers.md)).

## Release and platforms

This work is planned and not yet assigned to a milestone.

- Multi-architecture images (amd64 and arm64), and CI on Linux, macOS and Windows through Windows Subsystem for Linux 2 (WSL2).
- Releases: semantic versioning, release-please, signed tags, cosign-signed images, an SBOM, SLSA provenance and a changelog.
- Evaluation: Knight scored on public benchmarks (Cybench, AutoPenBench) and on the lab golden run for each release, so capability claims carry numbers.
- Once team mode exists, CI runs the full test suite against both modes on every pull request.
