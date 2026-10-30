# Findings report

**Template only.** This is not legal advice and no lawyer has reviewed it. Fill in governing law and jurisdiction yourself, and have your own counsel review it before you rely on it. A report built from this template does not show that any regulation is met; the organization, its assessor and its regulator decide that.

Acronyms: Domain Name System (DNS), DNS Security Extensions (DNSSEC), Secure Hash Algorithm 256 (SHA-256), Common Vulnerabilities and Exposures (CVE), Common Vulnerability Scoring System (CVSS), Common Weakness Enumeration (CWE), MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS), Exploit Prediction Scoring System (EPSS), Known Exploited Vulnerabilities (KEV), National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES), Payment Card Industry Data Security Standard (PCI DSS), Federal Risk and Authorization Management Program (FedRAMP), Threat Intelligence-Based Ethical Red Teaming (TIBER-EU).

Drafted with reference to the reporting sections of NIST SP 800-115 and PTES, the report contents listed in the PCI DSS penetration testing guidance and the FedRAMP penetration test guidance, and the red team report items in TIBER-EU.

## Two tiers

| Tier | Audience | Contains |
|------|----------|----------|
| **Full** | The client's named recipients only | Everything below, with evidence hashes, reproduce blocks and command lines |
| **Sanitized** | Wider sharing, auditors, regulators where allowed | Same structure. No passwords or password hashes (even encrypted), keys, tokens, personal data, internal hostnames or command lines unless the client approves each one. Masking is not reversible |

Each section below is marked **[both]** or **[full only]**. Knight's reporter, built in milestone M3, writes both tiers in these sections from the engagement's audit chain and the evidence it vouches for, pinned at one chain entry, with a claim on every line that states a fact: `knight report render`, then `knight report lint` on each file, then `knight report sign` ([docs/report.md](../docs/report.md)). Its tests include `test_the_full_tier_renders_from_the_chain_and_records_alone`, `test_the_sanitized_tier_holds_no_host_address_path_or_session_value` and `test_the_rendered_lab_report_lints`. Knight's sanitized tier has no per item client approval: it turns hosts, addresses and paths into handles and leaves out evidence excerpts, reproduce blocks and section 10. Knight's full tier holds no command lines; each call is cited by its audit chain entry and run record instead. Fill this template in by hand for work Knight did not record.

---

# [Report title]

**Engagement id:** [engagement id] **[both]**
**Client:** [Client legal name] **[both]**
**Tester:** [Tester legal name] **[both]**
**Tier:** [full / sanitized] **[both]**
**Report version and hash:** [version], [SHA-256 of this file] **[both]**
**Governing law for the engagement:** [governing law: ________] **[full only]**

## 1. Summary [both]

- What was tested, when, and why: [two or three sentences]
- The most important results in plain language: [three to five bullets]
- Overall view of risk: [one paragraph]

## 2. Scope and authorization [both]

- **Authorization mode:** [letter / internal / self_owned], proof reference [letter hash / approver and ticket / owner statement]
- **Window:** [start] to [end]
- **Targets:** [list, or a count in the sanitized tier]
- **Excluded:** [list, or a count]
- **The owner's proof, per target and address** (mode `letter`, and mode `internal` outside the private ranges and the administrator's list; from `knight authorize check` and the audit chain). Say which proofs Knight verified and which a person attested; an attestation is never written as proven:

| Target or address | Proof | Strength, and the calls it opened | Verified by Knight or attested by a person | Detail |
|-------------------|-------|-----------------------------------|--------------------------------------------|--------|
| [target or address] | [DNS record / well-known file / reverse zone record / served file / attested private range] | [validated, address_bound or attested_private: every class; validated_legacy, unsigned or well_known: recon and scan only; a served file: web calls naming its host] | [verified by Knight / attested by the operator] | [record name and DNSSEC result, reverse zone name, file address and host, or registry owner; client co-signature verified, failed or absent; security.txt contact and the confirmation received] |

- **Deviations from the rules of engagement,** each with reason and approver:

| Deviation | Reason | Approved by | When |
|-----------|--------|-------------|------|
| [deviation] | [reason] | [name] | [when] |

## 3. Methodology [both]

- Phases followed and how they map to NIST SP 800-115 and PTES.
- Lanes and tools used, with versions (versions in the full tier only).
- Role of automation: which steps Knight ran, which steps people ran, and who reviewed every finding.
- Models used for planning, by provider, model and version, and what data each saw: [local only / typed fields after redaction].
- Knowledge base releases pinned for the run (ATT&CK, ATLAS, CVE, KEV, EPSS).

## 4. Findings [both, redacted in the sanitized tier]

Only findings that a second tool reproduced and a named person validated appear here. Findings that were not reproduced are listed in section 6.

### Finding [id]: [short title]

| Field | Value |
|-------|-------|
| Severity | [critical / high / medium / low / informational], set or confirmed by [reviewer] |
| Priority | [value], with factors: reach [x], impact [x], likelihood [x], confidence [x] |
| Affected asset | [host or reference] |
| Weakness | [CWE id]; [CVE id and CVSS base score, if any] |
| Technique | [ATT&CK or ATLAS id] |
| Basis | [observed / derived / inferred] |
| Evidence | [evidence SHA-256 hashes] **[full only]** |
| Reproduced by | [second tool], [result; for model-dependent findings, k of n attempts] |
| Validated by | [reviewer name], [date] |

**What we found.** [plain description]

**Why it matters.** [impact on the client, in business terms]

**How to fix it.** [specific remediation]

**Reproduce** **[full only]**

```
target:        [host]
lane / tool:   [lane] / [tool] [profile]
arguments:     [resolved arguments, or the profile and argument hash]
args_sha256:   [hash]
approval:      [signed / batch / standing / autonomous / none]  [approval or batch id when signed]
expected:      [what a vulnerable system returns]
evidence:      [evidence hashes]
```

Repeat for each finding.

## 5. Detection results [both]

| Step | Technique | Verdict (alerted / logged but silent / invisible) | Detection source |
|------|-----------|---------------------------------------------------|------------------|
| [step] | [id] | [verdict] | [source] |

Delete this section if detection scoring was not part of the engagement.

## 6. Attempts that did not produce a finding [both]

List every technique tried that did not succeed, and every finding the verifier could not reproduce. A failed attempt is a record of coverage. It does not show that the system is safe against that technique.

| Attempt | Target | Outcome | Notes |
|---------|--------|---------|-------|
| [technique] | [asset] | [failed / blocked / not reproduced] | [notes] |

## 7. Not tested and why [both]

Every part of the agreed scope, and every attack vector a regime or the client expected, that was not covered, with the reason. Include what Knight does not do by design.

| Area or vector | Reason not tested |
|----------------|-------------------|
| Denial of service | Outside Knight's design and the rules of engagement |
| Social engineering, including phishing | Outside Knight's design; [tested by people under separate terms / not tested] |
| [mobile application] | [reason] |
| [host or range] | [unreachable / out of window / provider policy / stopped under a stop condition] |

## 8. Stops and incidents [both]

| When | Stop condition | What happened | Resumed |
|------|----------------|---------------|---------|
| [when] | [condition] | [description] | [yes, approved by / no] |

## 9. Cleanup [both]

Cleanup attestation reference: [reference]. Items left for the client: [list].

## 10. Appendix: machine-only results [full only]

Results Knight produced that no person validated. These are not findings and carry no severity.

## 11. Tester of record [both]

I reviewed every finding in section 4, and I am the tester of record for this report.

Knight's reporter fills this section from the tester's notes file, and the tester signs both tiers in one step with `knight report sign`, under the scope's signer policy: the operator's key, and a passkey when the scope lists approvers. The signature covers both tiers' SHA-256, the findings verified, dropped and still candidates by their keyed ids, and the not tested list, and is kept in the audit chain and in a `.sig.json` file beside each tier.

| | |
|---|---|
| Name | [full name] |
| Organization | [Tester legal name] |
| Qualifications | [relevant qualifications] |
| Independence statement | [how the tester is independent of the people who run the tested systems, or "not independent" with the reason] |
| Report hash signed | [SHA-256] |
| Signature | |
| Date | [date] |

---

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment (reporting): https://csrc.nist.gov/pubs/sp/800/115/final
- PTES, Reporting: http://www.pentest-standard.org/index.php/Reporting
- PCI Security Standards Council, Information Supplement: Penetration Testing Guidance (reporting guidelines): https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf
- FedRAMP Penetration Test Guidance (reporting and sensitive data masking): https://www.fedramp.gov/resources/documents/CSP_Penetration_Test_Guidance.pdf
- European Central Bank, TIBER-EU framework (red team test report): https://www.ecb.europa.eu/paym/cyber-resilience/tiber-eu/html/index.en.html
