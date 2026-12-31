# Rules of engagement

**Template only.** This is not legal advice. Fill in governing law and jurisdiction yourself, and have your own counsel review it before you rely on it.

Drafted with reference to National Institute of Standards and Technology Special Publication (NIST SP) 800-115 Appendix B and the Penetration Testing Execution Standard (PTES) pre-engagement section, with the scope, deviation and reporting items that the Payment Card Industry Data Security Standard (PCI DSS) penetration testing guidance, the Federal Risk and Authorization Management Program (FedRAMP) penetration test guidance and Threat Intelligence-Based Ethical Red Teaming (TIBER-EU) ask about. Delete sections that do not apply and record why.

---

**Engagement id:** [engagement id]
**Version:** [version]  **Agreed on:** [date]

## 1. Parties and roles

| Role | Name | Organization | Contact |
|------|------|--------------|---------|
| Client sponsor | [name] | [Client legal name] | [contact] |
| Tester of record | [name] | [Tester legal name] | [contact] |
| Knight operator (signs scope and approvals) | [name] | [organization] | [contact] |
| Approver, if separate from the operator | [name] | [organization] | [contact] |
| Control team or white cell lead | [name] | [Client legal name] | [contact] |
| Blue team contact, if the defenders are told | [name] | [Client legal name] | [contact] |

Is the defending team told about the test in advance? [yes / no / lead only]

## 2. Purpose and methodology

- **Objective:** [what the Client wants to learn, for example whether an outside attacker can reach the customer database]
- **Type:** [external / internal / web application / API / AI and agent / assumed breach / segmentation]
- **Methodology:** Knight's phases (recon, classify, decide, approve, run, verify, validate, report), mapped to NIST SP 800-115 and PTES. Web testing follows [Open Worldwide Application Security Project (OWASP) Web Security Testing Guide (WSTG)]. Techniques are tagged with MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) or ATLAS ids.
- **Role of automation:** Knight is the tester's instrument. A named human reviews every finding before it enters the report.
- **Prior results to retest:** [report reference, or none]

## 3. Targets and exclusions

Targets are the systems in schedule A of the authorization letter, and nothing else. Exclusions in schedule B win over targets.

- **Excluded systems:** [list, or see schedule B]
- **Fragile systems needing reduced rates or manual handling:** [list]
- **Decoys and canaries the Client has deployed that the Tester should stop at:** [list, or "the Client prefers not to disclose"]
- **Segmentation tests required:** [yes / no]. Source segments: [list]. Protected zone: [description].

## 4. Windows

| Window | Start (with time zone offset) | End | Notes |
|--------|-------------------------------|-----|-------|
| Main testing window | [start] | [end] | |
| Blackout periods (no testing) | [start] | [end] | [reason, for example a release freeze] |
| Hours for exploit class steps | [hours] | | [for example business hours only, so staff are on hand] |

Knight's policy gate uses its own clock and refuses any call outside the main window.

## 5. Limits

| Limit | Value |
|-------|-------|
| Requests per second per target | [value] |
| Maximum outbound data per target | [value] |
| Concurrent lanes | [value] |
| Maximum model spend for the engagement | [value] |
| Maximum wall clock per run | [value] |

These values become the `limits` block in the scope file. Knight reads `requests_per_second_per_target` today: a whole number from 1 to 10000<!--fact:rate_max-->, 50<!--fact:default_rate--> when the scope sets none, and the crawler caps itself at 10<!--fact:crawler_rate_cap-->. The rate does not hold Knight's browser jobs (`api-map.browser`, `playwright.browse`, `playwright.variant` and `playwright.workflow`): each may send up to 512 requests in one browser run, as fast as the browser asks. For a system that cannot take that, leave `web/scan` and `web/exploit` out of the scope's `techniques`, which turns off every other web scan and web attack as well. The other limits are planned and nothing reads them yet.

## 6. Techniques and approvals

| Technique family | Allowed | Approval needed | Scope entry | Notes |
|------------------|---------|-----------------|-------------|-------|
| Reconnaissance, discovery and scanning | [yes / no] | No | `scout/recon`, `scout/scan`, `web/recon`, `cicd/recon` | |
| Reading the settings of a cloud account, tenant or organization with a test account | [yes / no] | Yes, for each call | `cloud-audit/analyze`, `cloud-audit/scan` | Read-only. In this version Knight refuses it in letter mode |
| Reading a file the client recorded of a Kubernetes cluster | [yes / no] | No | `cluster-audit/scan` | Knight never speaks to the cluster. In this version Knight refuses it in letter mode and internal mode |
| Web application scanning, passive | [yes / no] | No | `web/scan` | |
| Web application active testing | [yes / no] | Yes, exploit class | `web/exploit` | |
| Replaying a finding's recorded request to verify it | [yes / no] | No | `web/verify` | |
| Identity and token testing against live services | [yes / no] | Yes, exploit class | `identity/analyze`, `identity/exploit` | |
| AI and agent testing (prompt injection with canary content) | [yes / no] | Depends on tool profile | `ai/scan`, `ai/exploit`, `mcp/scan`, `mcp/exploit` | Probe sets that request harmful content categories need a signed approval unless a standing approval or autonomy level `autonomous` covers it; those cover an unplanned call only when the signed scope also names `off_plan` under `autonomy.allow_never_auto` |
| Known vulnerability checks and exploit modules | [yes / no] | Depends on tool profile | `infra/scan`, `infra/exploit`, `scout/exploit` | nuclei `detect` is scan class; nuclei `default-logins`, `file-read` and `kev-verify` and Metasploit `check` are exploit class, and so is nmap's try of the Windows account `guest`, the one job of `scout/exploit`. Check-only modules by default |
| Offline analysis of pipeline definitions and binaries | [yes / no] | No | `cicd/analyze`, `re/analyze` | |
| Endpoint technique emulation on designated test hosts | [yes / no] | Yes | `emulate/analyze`, `emulate/exploit` | Designated hosts: [list] |
| Traffic capture | [yes / no] | Yes, capture class | `capture/capture`, `capture/analyze` | Only on segments named in the authorization letter |
| Denial of service, social engineering, implants, telemetry tampering | No | Not available | none | Outside Knight's design |

**Scope entries.** The scope file's `techniques` list holds the entry of every family marked allowed, and nothing else. In letter mode Knight refuses a scope without the list and any call whose entry the list leaves out. Passive open source intelligence (OSINT) lookups are judged by the scope's `osint` block instead.

**Recheck interval.** [minutes, from 1 to 15<!--fact:recheck_ceiling_minutes-->; 5<!--fact:proof_recheck_minutes--> when left out]. How long a run reuses the owner's proof before checking it again. It becomes `authorization.recheck_minutes` in the scope file.

**The Client's choices are bound into the owner's record.** In letter mode, and in internal mode for a target outside the private ranges and the administrator's list, the techniques, autonomy level, standing approvals and recheck interval in this section, and the capture segments, join the summary the owner's record names, so a change to any of them after the owner publishes the record needs a new record.

**Autonomy level.** [ask / standing / autonomous]. At `ask` the Tester signs every exploit or capture call. At `standing` the standing approvals below also count. At `autonomous` any planned call that passes every other check runs without a signature. Standing approvals and `autonomous` cover only calls from a recorded plan.

**Never-auto effects the Client allows.** [none / list]. Privilege escalation, credential use, persistence, data change and work no plan chose need a signed approval at every level unless the Client approves each effect here by name.

**Standing approvals.** List any exploit or capture class step the Client approves for the whole engagement. Each entry names a lane, a tool, an optional profile and a target. They count only at level `standing` or `autonomous`. Anything not covered needs a signed approval for the exact call or a batch approval over a plan.

| Lane | Tool | Profile | Target |
|------|------|---------|--------|
| [infra] | [metasploit] | [check] | [host] |

**Data proof rule.** Access to sensitive data is proven by metadata, counts and hashes. Exfiltration tests use synthetic canary records only.

## 7. Contacts, deconfliction and escalation

- **Source Internet Protocol (IP) addresses the Tester will use:** [list]. The Client may allowlist or monitor these.
- **How the Tester confirms it is the source of an alert:** [procedure, for example a call to the white cell lead with the engagement id]
- **Emergency stop:** any contact in section 1 may order a stop by [channel]. The operator sets `halted` in the scope, which makes the gate refuse every call.

| Escalation | Who | Channel | Response time |
|------------|-----|---------|---------------|
| Testing issue | [name] | [channel] | [time] |
| Suspected outage | [name] | [channel] | [time] |
| Evidence of a real attacker | [name] | [channel] | [time] |

## 8. Stop conditions

The Tester stops the affected testing at once, records the stop in the audit log, and notifies the contacts above when:

1. Any authorized contact asks for a stop.
2. A target shows signs of distress: errors, slow responses, failed health checks.
3. Signs of a real attacker or a prior compromise appear.
4. Sensitive data is found beyond what the test needs: personal data, payment card data, health data, credentials for systems outside scope.
5. A step would reach a system outside schedule A, or a decoy listed in section 3.
6. Knight's policy gate refuses calls repeatedly in a way that suggests prompt injection from target content.
7. [additional conditions]

Testing resumes only with written agreement from [role].

## 9. Data handling

Evidence, captures and credentials are handled under the data handling terms for this engagement ([reference]). Summary: [storage location], sealed with a key per engagement on an encrypted disk, kept for [period], destroyed by `knight engagement close` and [method] for any copy it cannot reach. Model providers that may see typed fields derived from target data: [local only / list providers].

## 10. Communication and reporting

- **Status updates:** [frequency and channel]
- **Critical findings reported during the test:** [yes, within N hours / at the end]
- **Report formats:** full report to [recipients]; sanitized report to [recipients].
- **Deviations from this plan** are recorded with their reason and approver and listed in the report.
- **Retest:** [included / separate engagement]

## 11. Cleanup

Knight writes each call that can change data on a target to its change log in the audit chain, and the Tester reverts each change at the end; Knight undoes nothing itself. The Tester provides a cleanup attestation listing each change and its reversal. Items that cannot be reverted by the Tester are handed to [Client contact] with instructions.

## 12. Governing law

[governing law: ________]
[jurisdiction and venue: ________]

## 13. Signatures

| | Client | Tester |
|---|--------|--------|
| Name | [name] | [name] |
| Title | [title] | [title] |
| Signature | | |
| Date | [date] | [date] |

---

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment, Appendix B: https://csrc.nist.gov/pubs/sp/800/115/final
- PTES, Pre-engagement Interactions: http://www.pentest-standard.org/index.php/Pre-engagement
- PCI Security Standards Council, Information Supplement: Penetration Testing Guidance: https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf
- FedRAMP Penetration Test Guidance: https://www.fedramp.gov/resources/documents/CSP_Penetration_Test_Guidance.pdf
- European Central Bank, TIBER-EU framework: https://www.ecb.europa.eu/paym/cyber-resilience/tiber-eu/html/index.en.html
