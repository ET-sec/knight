# Data handling

**Template only.** This is not legal advice and no lawyer has reviewed it. Fill in governing law and jurisdiction yourself, and have your own counsel review it before you rely on it. Where personal data is involved, data protection law may require a separate processing agreement; this template does not replace one.

Acronyms: Secure Hash Algorithm 256 (SHA-256), open source intelligence (OSINT), personally identifiable information (PII), Payment Card Industry Data Security Standard (PCI DSS), Federal Risk and Authorization Management Program (FedRAMP), National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES), Threat Intelligence-Based Ethical Red Teaming (TIBER-EU).

Drafted with reference to the data handling and destruction items in NIST SP 800-115, the evidence handling and retention points in the PCI DSS penetration testing guidance, the masking rules in the FedRAMP penetration test guidance, and PTES pre-engagement.

---

**Engagement id:** [engagement id]
**Governing law:** [governing law: ________]
**Jurisdiction and venue:** [jurisdiction: ________]

## 1. Roles

| Role | Party | Contact |
|------|-------|---------|
| Owner of the data in the tested systems | [Client legal name] | [contact] |
| Party holding evidence during the engagement | [Tester legal name] | [contact] |
| Data protection contact on each side | [names] | [contacts] |

Data protection roles under applicable law (for example controller and processor): [to be decided with counsel].

## 2. What Knight collects

| Class | Examples | Where Knight keeps it |
|-------|----------|----------------------|
| Tool output | Scan results, HTTP exchanges, screenshots | The engagement's sealed evidence store, under a keyed name (see the notice in section 3) |
| Traffic captures | Packet captures from segments the scope lists under `capture` | The engagement's sealed evidence store (see the notice in section 3) |
| Loot | Credentials, tokens, keys found during testing | The engagement's sealed loot store under the Knight home (see the notice in section 3). Secrets that Knight's detectors recognize in Zed Attack Proxy (ZAP) alerts, crawl pages, sqlmap injection points and ffuf paths are replaced in records and findings by a handle or a placeholder that names only their kind; other tools' output and secrets of other shapes are kept as found (see Knight's LIMITATIONS.md). A vault is planned |
| Audit records | Every gate decision, approval and call | Hash-chained audit log |
| Reports | Full and sanitized reports | [location] |
| Model call records | Which model was asked, where, and the hashes of what it was shown | The audit chain keeps the hashes (`advisor_call`, `advisor_reply`); the model's raw reply is in the sealed plan when it is at most 65,536 characters; no file keeps the prompt text |

Knight proves access to sensitive data by metadata, counts and hashes, and exfiltration tests use synthetic canary records. It still may record personal data incidentally in tool output and captures.

Data the Tester must not collect beyond proof: [for example cardholder data, health records, message content].

## 3. Storage and access

- Evidence is kept on the Tester's machine, sealed with a key of the engagement's own. Location: [local disk / object storage, region].
- Who may read evidence: [names or roles]. Who may read loot: [names or roles].
- Access to evidence is logged.
- Evidence never leaves [location] except as agreed in section 4.

**Notice (2026-10-30):** each engagement's evidence, run records, OSINT records and loot are sealed to a key of the engagement's own (Knight's decision 0022). A run seals what it writes and cannot read it back, except a run that replays a finding to confirm it, which unlocks the engagement's key once, with the operator there, before its first call; reading needs the engagement's key, which Knight keeps wrapped under the operator's passphrase, or under a key file on the same disk, which a `letter` mode engagement refuses. The audit chain, plans and rendered reports stay plaintext, readable by their owner only: the chain keeps every target, decision and the SHA-256 of each piece of evidence, so keep the Knight home (`KNIGHT_HOME`) on an encrypted disk; `knight doctor` warns when the disk is not confirmed encrypted. `knight engagement close` destroys the engagement's key and its sealed stores. It cannot reach Time Machine backups made before the store was excluded from them, local snapshots of the disk, agent client transcripts that quoted tool output, or anything exported by hand, and it lists those on every close. Access logging and the vault are planned; until they ship, those controls are commitments of the people involved, not of the software.

**Notice (2026-10-31):** this changes one sentence of the notice above. A plan file `knight plan` writes is now sealed to the engagement's key as well (Knight's decision 0022), so the recorded scope, the graph facts and the advisor's reply in it are not readable on disk, and `knight engagement close` removes it with the engagement's sealed store. These stay plaintext: the audit chain, which holds the plan's candidates and the SHA-256 of the plaintext the plan file seals; the output of `knight plan --json` and the `--calls-out` file; the rendered reports; and any plan written before Knight sealed plans, which `knight engagement close` names as kept. Keep the Knight home on an encrypted disk.

## 4. Transfer

| What | To whom | How | Protection |
|------|---------|-----|------------|
| Full report and evidence package | [recipient] | [channel] | [encryption, password delivered separately] |
| Sanitized report | [recipients] | [channel] | |

The sanitized report carries no passwords, password hashes, keys, tokens or personal data, and masking is not reversible.

## 5. Model providers

- **Model policy:** [local_only / allowlist of provider, model, region and retention mode]. This becomes `model_policy` in the scope file (planned).
- Only typed fields reach an AI model provider outside the tester's machine, and only when the signed scope allows that provider; a model on the tester's own machine needs no scope line. The fields: a numbered stand-in for each target with its tier, the client's own ranking from the scope; port and service details; counts from crawled web apps; and the jobs already done on each target, as lane, tool and typed inputs. Some of those fields are text a target sent: the service, product and version strings, and the technologies a web app's response headers name, as header and value, set apart as untrusted text. Knight writes no host name, address or URL of yours into what it sends: each target is a numbered stand-in. The product, version and header strings are your systems' own words. Knight removes control characters and cuts each at 256 characters, and does not read what they say: if one of them contains a host name, an address or a secret, it is sent as written. Page content, loot and evidence are never sent.
- The audit chain records each model call: `advisor_call`, written before the call, holds the model, the endpoint and the hashes of the prompt and of the facts shown, and `advisor_reply` holds the usage and the hash of the reply. The raw reply is kept in the sealed plan only when it is at most 65,536 characters; a longer one leaves only its hash and length. No file keeps the prompt text; `knight plan --check` rebuilds it from the plan's recorded inputs.
- Provider retention for the account used: [retention].

## 6. Retention

Set separate periods for the report and the raw evidence. Some regimes expect results to be kept for a minimum period; check what applies to the client.

| Item | Kept for | Starting from | Then |
|------|----------|---------------|------|
| Full report | [period] | [report delivery] | [destroyed / returned] |
| Sanitized report | [period] | [report delivery] | [destroyed / returned] |
| Raw evidence | [period] | [engagement end] | Destroyed by `knight engagement close`; any backup made before the store was excluded is deleted by hand |
| Traffic captures | [period, ideally short] | [engagement end] | Destroyed by `knight engagement close`; any backup made before the store was excluded is deleted by hand |
| Loot | [period, ideally until cleanup is attested] | [engagement end] | Destroyed by `knight engagement close`; the client rotates every exposed credential |
| Audit log | [period] | [engagement end] | [destroyed / handed to client] |

## 7. Legal hold

If either party receives notice of a dispute, investigation or legal process that concerns the engagement, it tells the other party within [period], and destruction of the affected items stops until the hold is lifted in writing. Knight also sets a hold on its own from the engagement's audit chain when a run sees suspected prompt injection, a decoy, a revoked authorization or credential, or a refusal the target caused, and `knight engagement close` refuses while any hold stands. Only a signed `knight engagement hold release`, naming a reason, lifts it (Knight's decision 0033). A hold from outside Knight is kept by not closing the engagement.

## 8. Destruction

- Method: `knight engagement close`, signed by the Tester, destroys the engagement's key and then deletes its sealed evidence and loot, and prints what it could not reach. The audit chain is kept, as the record of what was tested and who approved it. Backups, snapshots and exports close lists are deleted by [method].
- What close cannot reach, which it lists on every close: Time Machine backups made before the store was excluded from them, local snapshots of the disk, agent client transcripts that quoted tool output, findings or loot, anything exported by hand, and the engagement's event log in the Knight home. Close also leaves in place the rendered reports, the daemon's log, the scheduler journal, the approvals ledger, the key file when the engagement's key was kept under one, and any plan written before Knight sealed plans. Each of these is deleted by [method].
- Copies outside Knight (reports, notes, exports): [method].
- Certificate of destruction delivered to [recipient] within [period] of destruction.

## 9. Incidents

If evidence, loot or a report is exposed to anyone not listed in section 3, the holding party tells [contact] within [period] and describes what was exposed, when, and what it has done.

## 10. Signatures

| | Client | Tester |
|---|--------|--------|
| Name | [name] | [name] |
| Title | [title] | [title] |
| Signature | | |
| Date | [date] | [date] |

---

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment (data handling): https://csrc.nist.gov/pubs/sp/800/115/final
- PCI Security Standards Council, Information Supplement: Penetration Testing Guidance (evidence handling and retention): https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf
- FedRAMP Penetration Test Guidance (sensitive data masking): https://www.fedramp.gov/resources/documents/CSP_Penetration_Test_Guidance.pdf
- PTES, Pre-engagement Interactions: http://www.pentest-standard.org/index.php/Pre-engagement
- European Central Bank, TIBER-EU framework (handling of test information): https://www.ecb.europa.eu/paym/cyber-resilience/tiber-eu/html/index.en.html
