# 0009: OpenTelemetry spans to local JSONL, optional backends, a separate audit chain

Status: accepted, 2026-10-13

Acronyms: OpenTelemetry (OTel), JSON Lines (JSONL), generative AI (GenAI), security information and event management (SIEM), large language model (LLM).

## Context

Knight needs two kinds of record:

- **Traces** for debugging and tuning: model calls with tokens and latency, tool runs, gate decisions, timings. Useful, high volume, and fine to sample or lose.
- **An audit record** for proof: every decision and call, in order, tamper-evident, never sampled. Reports and the evidence chain depend on it.

Research recommended keeping the first run free of extra services and treating a plain trace file plus the audit chain as the record of truth (synthesis, over-engineering item 3). Langfuse is the most common open source viewer for LLM traces, but a self-hosted Langfuse runs a web service, a worker, Postgres, ClickHouse, Redis and object storage ([Langfuse compose file](https://github.com/langfuse/langfuse/blob/main/docker-compose.yml)). Its core is MIT with enterprise directories under a separate license, and its copyright line now reads ClickHouse, Inc. ([Langfuse license](https://github.com/langfuse/langfuse/blob/main/LICENSE)).

## Decision

1. Knight emits OTel spans using the GenAI semantic conventions, now maintained in their own repository ([semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai)). Knight pins the convention version it emits and records it in each run.
2. **Default (solo):** spans go to a local JSONL file per run, read with `knight trace <run>`. No extra services.
3. **Optional:** any OTel exporter. Langfuse is the recommended viewer; Datadog, Honeycomb, Grafana Tempo and others work through the same exporter. Choosing a backend is a configuration setting.
4. **The audit chain is separate.** It is a hash-chained, append-only table in Postgres ([0004](0004-database.md)), always on, never sampled, and independent of any trace backend. In team mode it can also be exported to a SIEM. A standalone `knight verify-chain` script checks it without trusting Knight.
5. Span attributes carry evidence hashes and references, not raw target content or secrets, so a trace backend never becomes a second copy of client data.

## Alternatives considered

**Langfuse as the default.** Why not: six services is too much for a first run, and making a third-party service the record of truth would tie Knight's audit claims to its availability and schema.

**One stream for traces and audit.** Why not: traces are sampled, dropped and reshaped by backends; an audit record must not be. Mixing them weakens the audit chain or bloats tracing.

**No tracing, audit chain only.** Why not: the audit chain records decisions, not latency, token counts or model behavior, and those are what METRICS.md and cost tuning need.

**A Knight-specific trace format.** Why not: OTel is the standard every backend reads; a custom format would need custom viewers.

## Consequences

- A first run produces readable traces with no additional services.
- Users who already run an observability stack plug Knight into it by setting an exporter.
- The GenAI conventions may still change; pinning the version and recording it keeps old runs readable. Whether the conventions are marked stable was not confirmed on 2026-10-13 (UNVERIFIED).
- Because the audit chain does not depend on any trace backend, losing or replacing a backend never affects a report's evidence.
