# 0019: One finding record with a stable id, and a lifecycle only code and the tester of record can move

Status: proposed, 2026-10-16. The record, the candidate stage and `knight findings` are built; the verifier and the tester's signature are the next steps of M3.

Acronyms: architecture decision record (ADR), Common Weakness Enumeration (CWE), Open Worldwide Application Security Project (OWASP), Web Application Security Consortium (WASC), Secure Hash Algorithm 256 (SHA-256), Static Analysis Results Interchange Format (SARIF), JavaScript Object Notation (JSON), Hypertext Transfer Protocol (HTTP).

## Context

M3 ends with a test: a ZAP finding confirmed by an independent replay, an unreproducible finding dropped, and a report whose every claim resolves to evidence. Three parts meet in one record: the scanner that reports an alert, the verifier that replays it with a second tool, and the reporter that writes only what was verified. If each part kept its own idea of a finding, the report could cite something the verifier never saw, or a finding could be marked verified by whoever can edit a file.

ZAP's baseline scan is the first scanner. Its report holds alerts with a plugin id, a rule name, a risk and confidence, a CWE and WASC id, and one instance per place it saw the alert: URL, method, parameter, attack and evidence. The URL, parameter, attack and evidence come from the target, so they are hostile text.

## Decision

1. **One record, `schemas/finding.schema.json`, schema id `knight.finding/1`.** It carries the id, engagement, status, title, target as the gate approved it, location (URL, scheme, host, port, path, method, parameter), standard ids (CWE, the OWASP Top 10 2021 categories that list that CWE, WASC, ZAP plugin id and alert reference), severity and confidence exactly as the scanner reported them, the evidence excerpt and attack as inert text, the tool and parser it came from, its sources, a `reproduce` block and a `verification` block. Every text a target could write is cleaned and capped by the parser and escaped by every renderer.

2. **The id is stable.** It is `F-` and the first 24 hexadecimal characters of a SHA-256 over the engagement, the canonical target, scheme, port, method, path, parameter, plugin id and alert reference. The same rule at the same place in the same engagement is the same finding in every run; a later scan adds a source to it. The evidence text, the time and the run id are left out, because they change between scans of an unchanged weakness.

3. **Sources tie a finding to evidence.** Each source names the run, the audit chain entry that vouches for the run record, the record's SHA-256, the stored report's SHA-256 and the address the gate approved. `knight findings` builds findings only from run records the engagement's audit chain names, as the attack graph does, and stops on a record or evidence file whose hash no longer matches.

4. **Three states, and who moves a finding between them.**

| From | To | Moved by | Evidence required |
|------|----|----------|-------------------|
| (none) | `candidate` | Code: a parser's alert in a chain-vouched run record | The scanner's stored report and the run record, by hash |
| `candidate` | `verified` | The verifier only, after a second tool, not the scanner that reported it, replays the request through the gate and the response meets the criteria fixed in code for that finding type | The filled `reproduce` block: the replay's tool, request and its hash, the criteria, the replay's chain entry and stored response hash; `verification.result` is `reproduced` |
| `candidate` | `dropped` | The verifier, when the replay does not meet the criteria | The same replay evidence, with `verification.result` `not_reproduced` and the reason |
| `candidate` or `verified` | `dropped` | The tester of record, rejecting it | A signature with the operator's key over the finding id and a reason, with `verification.result` `rejected` |

No model, advisor or planner rule can move a finding, and the scanner's own confidence, even `confirmed`, never skips the replay. A move is an entry in the audit chain, and a finding's state is read from the chain, never from a file someone could edit. A dropped finding that a later scan reports again stays dropped and gains a source, so the tester sees it was seen again; only the tester's signed entry can reopen it as a candidate.

5. **The report uses only verified findings** that the tester of record has signed. Candidates and dropped findings go to the report's "not verified and why" section with their reasons.

6. **`reproduce` is empty while a finding is a candidate**, and `verification` is null. The schema enforces both, and requires the full `reproduce` block for `verified` and a reason for `dropped`.

## Alternatives considered

- **A findings table or file that holds the status.** Simple to query, but anyone who can write the file can mark a finding verified. Lost to deriving state from the audit chain, which the graph already does for facts.
- **A new id per run.** Easy, but the same weakness would appear once per scan, and a retest could not close the finding it retests.
- **The evidence text in the id.** It changes with timestamps and session tokens in the response, so one weakness would get many ids.
- **SARIF as the record.** A good export format and planned as one, but its result object has no place for Knight's sources, gate decisions or lifecycle without extensions.
- **Letting high scanner confidence count as verified.** Lost to the roadmap's rule that every finding is reproduced by a second tool.

## Consequences

- The verifier has one shape to fill and one place to record its result.
- A report claim resolves to a finding id, then to a replay and a scan, each by hash.
- Paths over 1,024 characters are cut, so two findings that differ only after that point share an id; the record marks `path_truncated`.
- The id covers the parameter name and path as the parser cleaned them. Two parameter names that differ only by characters the parser strips (control characters, every Unicode format character and the other invisible ones in `output.py`) give one id, so one finding stands for both; a target cannot use invisible characters to split one weakness into many findings or hide one behind another.
- The OWASP Top 10 2021 category comes from the CWE lists OWASP publishes for each category; a CWE in none of them gets none, and CWE-259 gets two.
- Severity stays the scanner's; Knight's priority for a finding comes from the published formula once the knowledge base exists.

## Notes

- 2026-10-29: a session value or other secret in an alert's text becomes a loot handle before the record is written (`src/knight/loot.py`, LOOT-01). The free text fields, `evidence_excerpt` and `attack`, carry `{loot:<kind>:<handle>}`, where the handle names the value in the engagement's loot store. `path` and `param`, which the id hashes, carry `{loot:<kind>}` alone, with the kind the detectors find in that field's own text, or `secret` for a value only another field of the batch showed, so what else a scan saw cannot change the id: a second scan of the same place carries a new session id, and a handle in the path would give that one weakness a new id each time, the fault the rejected alternative "the evidence text in the id" names. A record written before this note is scrubbed when `knight findings` reads it, so a finding whose path held a session value changes id once; no finding is verified or dropped yet, so nothing stored depends on an id.
- 2026-10-29: the verifier is built for ZAP baseline findings (`knight verify`, `src/knight/verifier.py`). The second tool is `replay`, Knight's own standard library client (`replay/replay.py`, catalog class `verify`, profile `request`), which resends the GET or HEAD request the finding names to the one address and port the gate approved, with a fixed header list and no cookie, body or redirect. `knight verify` makes one call per distinct request (scheme, port, method, path and host) and the call sends it three times, one second apart; one gate decision and one `call` entry vouch for all three replies, and every finding at that request is judged from them. A finding is `reproduced` when all three replies arrived and each meets every criterion, `not_reproduced` when all three arrived and none does, and `inconclusive` otherwise, including a call that was refused, failed or halted; `inconclusive` moves nothing. The criteria are data in `catalog/verification.yaml`, one row per ZAP plugin id with six rows in M3, in place of the "criteria fixed in code" of decision item 4; the SHA-256 of the table goes into every verdict. Three chain kinds record a verdict: `finding_replayed` (`candidate` to `verified`), `finding_dropped` (`candidate` to `dropped`, result `not_reproduced`) and `finding_replay_inconclusive` (no move). Each holds the finding, the replay `call` entry, the run, the record and evidence hashes, the request and its SHA-256, the criteria, which sends met them, the result, the reason, `table_sha256` and the verifier; `findings.TRANSITIONS` holds the two moves. State is still read from the chain, and `knight findings` judges every verdict again as it reads. The replay entry must be a replay call the chain vouches for, of this finding's request. A `reproduced` or `not_reproduced` verdict needs a `done` call, and a verdict on a `done` call must be the one the judge gives again on the replies its record holds; otherwise the listing stops. An inconclusive verdict may cite a call that was refused, failed or halted, or no call when none reached the chain. A verdict judged on a replay older than a source the finding already had is listed and moves nothing, so the finding stays a candidate for the next replay. `reproduce` and `verification` are filled from the first verdict that moved the finding. The gate allows a replay only of recon or scan work, named by the harness from the chain-vouched finding; a replay of anything above scan class waits for M3b and its approval. The schema stays `knight.finding/1`; `findings.problems` now requires a drop to carry its replay evidence and the two blocks to agree.
- 2026-10-29: the tester of record's move and the report are built ([report.md](../report.md)). `knight findings reject` appends a `finding_rejected` entry naming the finding and the reason, signed under the scope's signer policy as a pause acknowledgement is: the operator's key, and a passkey over the same statement when the scope lists approvers, held to its `approval_signers`. That replaces "a signature with the operator's key" in the last row of item 4. The finding becomes `dropped` with `verification.result` `rejected` and the tester as `by`; no entry reopens a dropped finding yet. For item 5, the report's section 4 holds the findings verified at the report's head that no rejection names, and the tester of record signs that set with both report tiers in one step (`knight report sign`). The "not verified and why" of item 5 is the report's section 6, "Attempts that did not produce a finding", as in `templates/findings-report.md`: each dropped finding with the verifier's or the tester's reason, and each candidate with why it is still one.
