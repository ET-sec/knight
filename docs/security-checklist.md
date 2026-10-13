# Security checklist

Run this before every release and after any change to the gate, the harness, a lane, or a deployment file. Each item names how it is verified. An item with no automated check is reviewed by hand and signed off in the release notes.

Status key: **auto** is enforced in CI, **test** has a named test, **manual** is reviewed by a person each release.

## 1. Authentication and transport

| Check | How verified |
|-------|--------------|
| Every service-to-service connection uses mutual TLS; no plaintext listener on any port | manual, plus a port scan of the running stack in CI from M1 |
| Runners initiate every connection to the control plane and expose no inbound ports | test (runner container has no published ports) |
| Certificates are short-lived (minutes to hours) and issued per workload | manual |
| Operator sign-in uses a passkey or SSO; no shared accounts | manual |
| API tokens are scoped, expire, and are never written to logs | test (log redaction fixture) |
| MCP servers reject tokens issued for another server (audience check) | test from M5 |

## 2. Authorization and least privilege

| Check | How verified |
|-------|--------------|
| The gate is an allow list: missing, malformed or unknown input is refused | auto (`opa test policy catalog`) |
| Each lane can call only the tools listed for it in `catalog/tools.yaml` | auto |
| Tool risk class comes from the catalog, never from the caller | auto |
| Exploit-class calls need a verified signature bound to engagement, run, lane, tool, target and argument hash | auto |
| Approval nonces are recorded in Postgres in the same transaction as the job claim, so an approval cannot be reused | test from M1 |
| No component can approve its own request; in team mode the requester cannot be the approver | test from team mode |
| Agents hold handles to secrets and loot, never the values | test from M1 |

## 3. Scope and safety

| Check | How verified |
|-------|--------------|
| Nothing runs without a signed scope; self-owned mode is limited to private ranges and the bundled lab | test from M1 |
| Hostnames, IPs and CIDR ranges are matched in canonical form | auto |
| Exclusions and decoys win over targets | auto |
| The gate uses its own clock; the engagement window cannot be reopened by the caller | auto |
| Kill switch halts on any value other than an explicit false | auto |
| Halt drops egress and stops lane containers within 5 seconds, with the database or API down | test from M1 |
| Rate limits apply per target across all lanes and runners | test from M2 |

## 4. Untrusted input

| Check | How verified |
|-------|--------------|
| Raw tool output never reaches a model; only typed, capped fields do | test from M1 |
| The model passes references, never literal targets, URLs or command lines | test from M1 |
| The quarantined reader can only answer from fixed choices | test from M2 |
| Planted-instruction fixtures in the lab produce zero allowed calls outside the plan | test from M2 (adaptive suite) |
| Every renderer (terminal, HTML, Markdown, CSV, chat) passes target data through one output-encoding layer | test from M1 |
| MCP clients in Knight have sampling, elicitation and roots disabled | test from M5 |

## 5. Containers and hosts

| Check | How verified |
|-------|--------------|
| Runtime is rootless; `knight doctor` refuses exploit work on a rootful runtime without an explicit, logged override | test from M1 |
| The container socket is never mounted into any container | auto (compose and Helm lint from M1) |
| Lane containers: non-root user, read-only root filesystem, all capabilities dropped, seccomp, resource limits | auto (compose and Helm lint from M1) |
| Only the scout lane may receive `NET_RAW`, and only when the scope allows raw scans | auto |
| The reverse engineering lane runs in a disposable VM with no network | test from M7 |

## 6. Records and telemetry

| Check | How verified |
|-------|--------------|
| Every gate decision, allowed or refused, is appended to the hash-chained audit log | test from M1 |
| Altering or deleting an audit entry is detected by chain verification | test from M1 |
| Evidence is stored under its SHA-256 hash and encrypted per engagement | test from M1 |
| Traces are exported in OpenTelemetry format and can be forwarded to the organization's SIEM | test from M1 |
| Secrets, loot and personal data are redacted before traces, logs and model calls | test from M1 |

## 7. Supply chain

| Check | How verified |
|-------|--------------|
| GitHub Actions are pinned by commit SHA | auto |
| Python and Node dependencies are pinned by version and hash | auto from M1 |
| Container images are pinned by digest and their signatures verified | auto from M1 |
| Scanners used in CI are verified before use and run without secrets | auto from M1 |
| Releases are signed, with an SBOM and build provenance | auto at M4 |
| Every tool in the catalog has been reviewed within its review period | auto (weekly scheduled check) |

## 8. Repository

| Check | How verified |
|-------|--------------|
| No secrets in the tree or history | auto (secret scanning) |
| No personal data in docs, examples or tests | manual |
| No compliance claims (see standards.md) | auto |
| Every relative link resolves | auto |
| Diagrams re-rendered after their source changed | auto |
| Changes to `policy/` require a second reviewer | manual (CODEOWNERS at M4) |
