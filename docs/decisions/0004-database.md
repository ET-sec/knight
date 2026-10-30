# 0004: One Postgres database, with JSONB and pgvector available

Status: accepted, 2026-10-13

Acronyms: JSON binary storage type in Postgres (JSONB), structured query language (SQL), MITRE Adversarial Tactics, Techniques and Common Knowledge (ATT&CK), Common Weakness Enumeration (CWE), Common Vulnerabilities and Exposures (CVE), open source intelligence (OSINT).

## Context

Knight stores typed findings, the attack graph, decision records, approvals with their nonces, the job queue, planner checkpoints ([0002](0002-planner-framework.md)), the hash-chained audit log and knowledge base lookups by ATT&CK, CWE and CVE id. Records have a stable core and a varying tail (each tool profile emits different fields). Several writes must be atomic together: consuming an approval nonce and recording the call it authorized is one transaction, or replay becomes possible.

Design principle 7 says one database.

## Decision

Postgres in both modes: one container in solo mode, managed or replicated in team mode ([0006](0006-solo-and-team-modes.md)).

- Stable fields are columns with constraints. The varying tail of a finding or tool output is JSONB, validated against Knight's JSON schemas before insert.
- The attack graph is two tables (nodes and edges) queried with recursive SQL. Engagement graphs are small, from tens to a few thousand nodes.
- The audit chain is an append-only table; each row carries the hash of the previous row, and the application role has no update or delete grant on it.
- The pgvector extension is installed but v1 does not use similarity search over prose. Knowledge base lookups are exact, by id. Similarity search over guides or past reports adds a poisoning path with no proven benefit (synthesis, over-engineering item 4), so it waits for a measured need.

## Alternatives considered

**A document database (NoSQL).** Why not: Knight's integrity rests on multi-row transactions (nonce consumption plus audit entry plus job state) and foreign keys between findings, evidence and decisions. JSONB gives document flexibility where it is needed without giving those up.

**A graph database.** Why not: the attack graph is small and is one part of the data, not the whole. A second database means a second backup, a second access control model and a second failure mode for fail-closed checks. Recursive SQL handles path queries at this size.

**SQLite for solo mode.** Attractive for a zero-service first run. Why not: two database engines means two dialects, two migration paths and two sets of tests for every query, and the LangGraph Postgres checkpointer and row locking for the job queue would need second implementations. A Postgres container starts in seconds under Docker Compose, which keeps the 15-minute first run within reach.

## Consequences

- Solo mode needs a container runtime even for the smallest run. `knight doctor` checks for it.
- Schema migrations are versioned and run in CI against both modes.
- Backups, encryption at rest and retention are handled once, for one database.
- If retrieval over prose is added later, it uses pgvector in the same database, indexes only Knight-authored fields, and is separated per tenant.

## Notes

- 2026-10-13: in solo mode today the attack graph is rebuilt from chain-verified run records on each call (`knight graph`, [architecture.md section 7](../architecture.md#7-attack-graph)). The nodes and edges tables arrive with the Postgres layer; the decision is unchanged.
- 2026-10-29: until the Postgres layer lands, the audit chain is one JSON Lines file per engagement (`src/knight/audit.py`). Each entry is written whole and flushed to the drive before the call goes on: through F_FULLFSYNC on macOS, where fsync can leave it in the drive's cache, and through fsync elsewhere or on a volume that refuses F_FULLFSYNC. A write that fails partway, on a full disk or past a file size limit, is cut back to where the chain ended, and every entry written from slice 1.6 on carries `"sync": "full"` inside the body its hash covers. Run records, evidence and the halt file are flushed with their folders too. Measured on one Apple silicon Mac's internal drive, an append took a median of 3.0 milliseconds with F_FULLFSYNC (95th percentile 4.0 to 5.4 milliseconds) against 0.3 to 0.4 with fsync alone, over runs of 300 and 500 appends, while another test run shared the drive. The decision is unchanged.
- 2026-10-30: until the Postgres layer lands, evidence, run records, OSINT records and loot are files in one folder per engagement (`$KNIGHT_HOME/engagements/<engagement>.noindex/`), each sealed to the engagement's public key ([decision 0022](0022-evidence-sealed-per-engagement.md)). Backups, encryption at rest and retention are handled per engagement there: the store is kept out of Time Machine from the moment its first key is made (a refused exclusion is recorded and named at close), and `knight engagement close` destroys one engagement's key and store ([decision 0033](0033-legal-hold-close-and-backups.md)). The audit chain stays plaintext. The decision is unchanged.
