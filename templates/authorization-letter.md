# Authorization letter

**Template only.** This is not legal advice and no lawyer has reviewed it. Fill in governing law and jurisdiction yourself, and have your own counsel review it before you rely on it. A signed letter does not by itself make testing lawful; the signer must actually have authority over every listed system.

Acronyms: Internet Protocol (IP), Classless Inter-Domain Routing (CIDR), Secure Hash Algorithm 256 (SHA-256), National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES).

How Knight uses this letter: in authorization mode `letter`, the SHA-256 hash of this signed letter together with the signed rules of engagement goes into the scope file as `authorization.letter_sha256`. Schedule A becomes `targets`, schedule B becomes `excluded`, and section 4 decides whether `capture` may list any segment. See [README.md](README.md) for the full mapping.

---

**Engagement id:** [engagement id, same as the scope file]
**Date of signature:** [date]

## 1. Parties

- **System owner (the Client):** [Client legal name], [registered address], [registration number, if any]
- **Tester:** [Tester legal name], [address]
- **Tester of record (the named person accountable for the work and the report):** [full name], [role], [qualifications relevant to this engagement]
- **Operator key fingerprint:** [the line `knight anchor fingerprint --pub` prints for the operator's public key file, the signer pair, starting `pair-sha256:`]. It names the one key that signs this engagement's scope, report and engagement bundle; whoever reads the bundle compares it with the fingerprint the bundle's checker prints.

## 2. Authority of the signer

The person signing for the Client confirms that:

1. They are [title] of [Client legal name] and have the authority to permit security testing of every system listed in schedule A.
2. The Client owns or controls each system in schedule A, or has obtained written permission from the party that does. Each such permission is attached as [attachment reference].
3. Any other party with control over a listed system or the premises it sits in (for example a landlord, a parent company, a hosting provider, a managed service provider, or a public body that controls a building) has been told about the test or has consented, as recorded here: [party, how informed, date, reference].
4. The signer has disclosed any conflict of interest: [none, or describe].

### Phone callback

Before testing starts, the Tester confirms the signer's authority by calling the Client back on a number published by the Client, never one taken from this letter or from the person who sent it, and records the call here. The Tester also records it in the engagement's audit chain with `knight authorize callback`, signed with the operator's key, and Knight runs no letter mode call until, of the records for the signed scope, the one with the latest call time confirms the signer's authority. A record of a later call that does not confirm it stops the run, and when two records give the same call time the authority is not confirmed. The last column names the flag for the call time, the channel and the outcome, and for each of the other fields the key of the JSON object `knight authorize callback` reads from `--fields-fd N`; without that option the command asks for each on the terminal. Those fields name or reach a person, so they never go on the command line, which shell history and process listings keep, and Knight seals them under the engagement's evidence key.

| Field | Entry | Flag or key |
|-------|-------|------|
| Who confirmed (name and title at the Client) | [name], [title] | `confirmed_by`, `title` |
| Who called (name, for the Tester) | [name] | `called_by` |
| Number called | [number: digits, spaces and `+ - ( ) .`, 6 to 20 characters] | `number` |
| Where the number was published (never this letter) | [for example the Client's website contact page or a public register, with its address or reference] | `published_at` |
| When | [date and time with time zone offset, such as 2026-10-12T09:30:00+00:00] | `--when` |
| Channel | [voice, video, in_person or other] | `--channel` |
| Outcome | [authority confirmed / not confirmed] | `--outcome confirmed` or `--outcome not_confirmed` |

## 3. What is authorized

The Client authorizes the Tester to perform security testing of the systems in schedule A, using the techniques and under the conditions in the rules of engagement for engagement [engagement id], during the window below.

- **Window start:** [date and time with time zone offset]
- **Window end:** [date and time with time zone offset]
- **Techniques permitted:** as listed in section 6 of the rules of engagement. Exploit class steps run only under a signed approval for the exact command or a plan batch, a standing approval written into the signed scope, or autonomy level `autonomous` if the rules of engagement set it. Privilege escalation, credential use, persistence and data change always need a signed approval unless the rules of engagement allow that effect by name.
- **Techniques excluded:** denial of service, social engineering of named people, command and control implants, persistence without a logged cleanup, tampering with or flooding the Client's security monitoring, and any testing of a cloud provider's own infrastructure. Add any others: [additional exclusions].

Systems in schedule B are excluded. Any system not in schedule A is excluded.

## 4. Traffic capture

Recording network traffic can fall under wiretap, interception and workplace monitoring laws, which may require consent from the network owner and in some places from the people whose traffic is recorded.

Choose one:

- [ ] **No capture.** The Tester will not record network traffic other than its own requests and responses.
- [ ] **Capture permitted** on the segments listed below only. The Client confirms it has the consents required for each segment, recorded as [consent reference].

| Segment (CIDR or host) | Purpose | Consent reference | Retention of raw capture |
|------------------------|---------|-------------------|--------------------------|
| [segment] | [purpose] | [reference] | [period] |

## 5. Third parties

The Client confirms that it has checked the testing rules of every hosting, cloud, software as a service and model provider involved in the listed systems, using the third-party checklist, and that testing under this letter stays within those rules. Records: [checklist reference].

Where a listed chat or AI endpoint calls a hosted model under the Client's account, the Client accepts that probe traffic may trigger that provider's abuse monitoring: [yes / no / not applicable].

## 6. Conditions

1. The Tester stops all testing on request from any contact listed in the rules of engagement, and when any stop condition in the rules of engagement occurs.
2. The Tester proves access to sensitive data by metadata and hashes, and does not copy more data than the rules of engagement allow.
3. The Tester reverts every change it makes and provides a cleanup attestation.
4. Evidence is handled under the agreed data handling terms.
5. A named tester of record reviews every finding and signs the report.

## 7. Permission statement

The Client states that testing performed under this letter, within its scope, window and conditions, is authorized by the Client. To the extent the Client is able to do so, the Client agrees not to pursue the Tester for access to the listed systems that stays within this authorization. [Counsel to review and adapt this clause. Public safe harbor templates such as the disclose.io terms show the kinds of clauses parties commonly consider.]

This statement binds only the Client. It does not bind any third party, regulator or prosecutor.

## 8. Liability and insurance

- **Limitation of liability:** [to be drafted by counsel]
- **Indemnity:** [to be drafted by counsel]
- **Tester insurance:** [type of cover, insurer, policy number, limit]. Certificate attached: [yes / no].

## 9. Governing law

[governing law: ________]
[jurisdiction and venue: ________]

## 10. Signatures

| | Client | Tester |
|---|--------|--------|
| Name | [name] | [name] |
| Title | [title] | [title] |
| Signature | | |
| Date | [date] | [date] |

## Schedule A: systems in scope

| # | Host, IP address or CIDR range | Owner or controlling party | Environment (production, staging, test) | Notes |
|---|--------------------------------|----------------------------|-----------------------------------------|-------|
| 1 | [app.example.com] | [Example Corp] | [production] | [notes] |

## Schedule B: systems excluded

| # | Host, IP address or CIDR range | Reason |
|---|--------------------------------|--------|
| 1 | [host] | [reason] |

---

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment, Appendix B: https://csrc.nist.gov/pubs/sp/800/115/final
- PTES, Pre-engagement Interactions: http://www.pentest-standard.org/index.php/Pre-engagement
- PCI Security Standards Council, Information Supplement: Penetration Testing Guidance: https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf
- FedRAMP Penetration Test Guidance: https://www.fedramp.gov/resources/documents/CSP_Penetration_Test_Guidance.pdf
- disclose.io terms repository (safe harbor examples): https://github.com/disclose/dioterms
