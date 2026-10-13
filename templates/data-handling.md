# Data handling

> **Template only.** This is not legal advice and no lawyer has reviewed it. Fill in governing law and jurisdiction yourself, and have your own counsel review it before you rely on it. Where personal data is involved, data protection law may require a separate processing agreement; this template does not replace one.

Acronyms: Secure Hash Algorithm 256 (SHA-256), personally identifiable information (PII), Payment Card Industry Data Security Standard (PCI DSS), Federal Risk and Authorization Management Program (FedRAMP), National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES), Threat Intelligence-Based Ethical Red Teaming (TIBER-EU).

Drafted with reference to the data handling and destruction items in NIST SP 800-115, the evidence handling and retention points in the PCI DSS penetration testing guidance, the masking rules in the FedRAMP penetration test guidance, and PTES pre-engagement.

---

**Engagement id:** `[engagement id]`
**Governing law:** `[governing law: ________]`
**Jurisdiction and venue:** `[jurisdiction: ________]`

## 1. Roles

| Role | Party | Contact |
|------|-------|---------|
| Owner of the data in the tested systems | `[Client legal name]` | `[contact]` |
| Party holding evidence during the engagement | `[Tester legal name]` | `[contact]` |
| Data protection contact on each side | `[names]` | `[contacts]` |

Data protection roles under applicable law (for example controller and processor): `[to be decided with counsel]`.

## 2. What Knight collects

| Class | Examples | Where Knight keeps it |
|-------|----------|----------------------|
| Tool output | Scan results, HTTP exchanges, screenshots | Evidence store, under its SHA-256 hash, encrypted per engagement |
| Traffic captures | Packet captures from segments the scope lists under `capture` | Evidence store, encrypted per engagement |
| Loot | Credentials, tokens, keys found during testing | Vault; agents and lanes hold handles, never values |
| Audit records | Every gate decision, approval and call | Hash-chained audit log |
| Reports | Full and sanitized reports | `[location]` |
| Model call records | Which model saw which typed fields | Run records |

Knight proves access to sensitive data by metadata, counts and hashes, and exfiltration tests use synthetic canary records. It still may record personal data incidentally in tool output and captures.

Data the Tester must not collect beyond proof: `[for example cardholder data, health records, message content]`.

## 3. Storage and access

- Evidence is encrypted with a per-engagement key. Location: `[local disk / object storage, region]`.
- Who may read evidence: `[names or roles]`. Who may read loot: `[names or roles]`.
- Access to evidence is logged.
- Evidence never leaves `[location]` except as agreed in section 4.

The evidence store, vault and audit chain are planned for milestone M1. Until then these controls are commitments of the people involved, not of the software.

## 4. Transfer

| What | To whom | How | Protection |
|------|---------|-----|------------|
| Full report and evidence package | `[recipient]` | `[channel]` | `[encryption, password delivered separately]` |
| Sanitized report | `[recipients]` | `[channel]` | |

The sanitized report carries no passwords, password hashes, keys, tokens or personal data, and masking is not reversible.

## 5. Model providers

- **Model policy:** `[local_only / allowlist of provider, model, region and retention mode]`. This becomes `model_policy` in the scope file (planned).
- Only typed, redacted fields reach a hosted model. Raw target text does not.
- The run records which model saw which evidence hash.
- Provider retention for the account used: `[retention]`.

## 6. Retention

Set separate periods for the report and the raw evidence. Some regimes expect results to be kept for a minimum period; check what applies to the client.

| Item | Kept for | Starting from | Then |
|------|----------|---------------|------|
| Full report | `[period]` | `[report delivery]` | `[destroyed / returned]` |
| Sanitized report | `[period]` | `[report delivery]` | `[destroyed / returned]` |
| Raw evidence | `[period]` | `[engagement end]` | Per-engagement key destroyed |
| Traffic captures | `[period, ideally short]` | `[engagement end]` | Per-engagement key destroyed |
| Loot | `[period, ideally until cleanup is attested]` | `[engagement end]` | Destroyed; the client rotates every exposed credential |
| Audit log | `[period]` | `[engagement end]` | `[destroyed / handed to client]` |

## 7. Legal hold

If either party receives notice of a dispute, investigation or legal process that concerns the engagement, it tells the other party within `[period]`, and destruction of the affected items stops until the hold is lifted in writing. Knight's design includes a legal hold flag that blocks key destruction; it is not built yet.

## 8. Destruction

- Method: destruction of the per-engagement encryption key, plus deletion of the encrypted files and any backups by `[method]`.
- Copies outside Knight (reports, notes, exports): `[method]`.
- Certificate of destruction delivered to `[recipient]` within `[period]` of destruction.

## 9. Incidents

If evidence, loot or a report is exposed to anyone not listed in section 3, the holding party tells `[contact]` within `[period]` and describes what was exposed, when, and what it has done.

## 10. Signatures

| | Client | Tester |
|---|--------|--------|
| Name | `[name]` | `[name]` |
| Title | `[title]` | `[title]` |
| Signature | | |
| Date | `[date]` | `[date]` |

---

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment (data handling): https://csrc.nist.gov/pubs/sp/800/115/final
- PCI Security Standards Council, Information Supplement: Penetration Testing Guidance (evidence handling and retention): https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf
- FedRAMP Penetration Test Guidance (sensitive data masking): https://www.fedramp.gov/resources/documents/CSP_Penetration_Test_Guidance.pdf
- PTES, Pre-engagement Interactions: http://www.pentest-standard.org/index.php/Pre-engagement
- European Central Bank, TIBER-EU framework (handling of test information): https://www.ecb.europa.eu/paym/cyber-resilience/tiber-eu/html/index.en.html
