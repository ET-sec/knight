# Internal test approval

> **Template only.** This is not legal advice and no lawyer has reviewed it. Fill in governing law and company policy references yourself, and have your own counsel or policy owner review it before you rely on it. An approval does not by itself make testing lawful; the approver must actually have authority over every listed system.

Acronyms: Internet Protocol (IP), Classless Inter-Domain Routing (CIDR), security operations center (SOC), software as a service (SaaS).

Use this when an in-house team tests its own organization's systems and there is no outside client. It replaces the authorization letter for authorization mode `internal`.

How Knight uses this approval: the approver's name and title go into the scope file as `authorization.approver`, and the reference number goes in as `authorization.ticket`. The reference can come from any system, such as Jira, ServiceNow, a change board minute, an email subject line or a paper form number. Knight cannot check either value against anything. It records both in the signed scope, the audit chain and the findings report, so the paper trail cannot be changed quietly afterwards. Schedule A becomes `targets` and schedule B becomes `excluded`. Keep this signed document with the engagement records; Knight never stores or sends it.

---

**Engagement id:** `[engagement id, same as the scope file]`
**Reference (ticket, change or request number):** `[reference, any system]`
**Date of approval:** `[date]`

## 1. Who is involved

- **Organization:** `[organization legal name]`
- **Testing team:** `[team name]`
- **Tester of record (the named person accountable for the work and the report):** `[full name]`, `[role]`
- **Approver:** `[full name]`, `[title]`

## 2. Authority of the approver

The approver confirms that:

1. They have the authority, under `[policy or delegation reference]`, to approve security testing of every system in schedule A.
2. Every system in schedule A is owned or controlled by the organization. Systems run for the organization by an outside party (a cloud provider, hosting company, managed service provider or SaaS vendor) are listed in section 5 with that party's testing rules.
3. The owners of each system in schedule A have been told, or their notification is deliberately withheld for this exercise, as recorded here: `[system owner, told or withheld, date]`.

## 3. What is approved

- **Window start:** `[date and time with time zone offset]`
- **Window end:** `[date and time with time zone offset]`
- **Purpose:** `[for example: annual external test, purple team exercise, detection validation, pre-release check]`
- **Techniques permitted:** as listed in section 6 of the rules of engagement. Exploit class steps run only under a signed approval for the exact command or a plan batch, a standing approval written into the signed scope, or autonomy level `autonomous` if the rules of engagement set it. Privilege escalation, credential use, persistence and data change always need a signed approval unless the rules of engagement allow that effect by name.
- **Techniques excluded:** denial of service, social engineering of named people, command and control implants, persistence without a logged cleanup, tampering with or flooding the organization's security monitoring, and any testing of a cloud provider's own infrastructure. Add any others: `[additional exclusions]`.

Systems in schedule B are excluded. Any system not in schedule A is excluded.

## 4. Who knows about the test

- **Security operations (SOC) or blue team:** `[told in advance / not told, this is a detection exercise]`
- **White cell (the small group who know and can stop the test):** `[names and how to reach them at any hour]`
- **Stop contacts:** anyone listed here may stop all testing at once: `[names, phone numbers]`

## 5. Outside parties

| System in schedule A | Run by | Their testing rules checked | Reference |
|----------------------|--------|-----------------------------|-----------|
| `[system]` | `[provider]` | `[yes / no]` | `[third-party checklist reference]` |

## 6. Traffic capture

Recording network traffic, even on the organization's own network, can fall under wiretap and workplace monitoring laws and company policy.

- [ ] **No capture.** The team will not record network traffic other than its own requests and responses.
- [ ] **Capture permitted** on these segments only, with the consents required: `[segment, purpose, consent reference, retention]`

## 7. Conditions

1. The team stops all testing on request from any stop contact, and when any stop condition in the rules of engagement occurs.
2. Access to sensitive data is proven by metadata and hashes, and no more data is copied than the rules of engagement allow.
3. Every change is reverted and recorded in a cleanup attestation.
4. Evidence is handled under the organization's data handling rules: `[policy reference]`.
5. The tester of record reviews every finding and signs the report.

## 8. Signatures

| | Approver | Tester of record |
|---|----------|------------------|
| Name | `[name]` | `[name]` |
| Title | `[title]` | `[title]` |
| Signature | | |
| Date | `[date]` | `[date]` |

## Schedule A: systems in scope

| # | Host, IP address or CIDR range | System owner | Environment (production, staging, test) | Notes |
|---|--------------------------------|--------------|-----------------------------------------|-------|
| 1 | `[app.example.com]` | `[team or person]` | `[production]` | `[notes]` |

## Schedule B: systems excluded

| # | Host, IP address or CIDR range | Reason |
|---|--------------------------------|--------|
| 1 | `[host]` | `[reason]` |

---

## Sources

- National Institute of Standards and Technology Special Publication (NIST SP) 800-115, Technical Guide to Information Security Testing and Assessment, Appendix B: https://csrc.nist.gov/pubs/sp/800/115/final
- Penetration Testing Execution Standard (PTES), Pre-engagement Interactions: http://www.pentest-standard.org/index.php/Pre-engagement
