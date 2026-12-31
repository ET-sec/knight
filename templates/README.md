# Engagement kit

**Template only.** This is not legal advice. Fill in governing law and jurisdiction yourself, and have your own counsel review every document before you rely on it.

These templates are the paperwork around a Knight engagement. They are written in plain English and drafted with reference to public testing guidance: National Institute of Standards and Technology Special Publication (NIST SP) 800-115, Penetration Testing Execution Standard (PTES), the Payment Card Industry Data Security Standard (PCI DSS) penetration testing guidance, the Federal Risk and Authorization Management Program (FedRAMP) penetration test guidance and Threat Intelligence-Based Ethical Red Teaming (TIBER-EU). None of them satisfies any regulation by itself. Whether an engagement meets a given regime is decided by the organization, its assessor and its regulator ([../docs/standards.md](../docs/standards.md)).

Every template leaves governing law and jurisdiction blank as [governing law: ________]. Fill-in fields look like [Client legal name]. Example parties are called Example Corp.

## The templates

| Template | Use it to | Signed by |
|----------|-----------|-----------|
| [authorization-letter.md](authorization-letter.md) | Record the system owner's written permission and the signer's authority to grant it | The client's authorized signatory, and the tester |
| [internal-approval.md](internal-approval.md) | Record an in-house approver's permission for authorization mode `internal`, with the reference number from whatever system the organization uses | The approver, and the tester of record |
| [rules-of-engagement.md](rules-of-engagement.md) | Agree targets, exclusions, windows, techniques, stop conditions, contacts and data handling | Both parties |
| [scope-worksheet.md](scope-worksheet.md) | Run the interview that `knight init` turns into a scope file | The operator, checked by the client contact |
| [third-party-checklist.md](third-party-checklist.md) | Check hosting, cloud, SaaS and model provider testing rules before any target is listed | The operator |
| [data-handling.md](data-handling.md) | Agree how evidence, captures and credentials are stored, kept, held and destroyed | Both parties |
| [findings-report.md](findings-report.md) | Write the full and sanitized report, with a reproduce block per finding and a "not tested and why" section | The tester of record |
| [cleanup-attestation.md](cleanup-attestation.md) | State what Knight changed and how each change was reverted | The tester of record, acknowledged by the client |
| [process-check-helpdesk.md](process-check-helpdesk.md) | Record, in place of a profile step Knight never runs against people, what the client's help desk procedure says it would do with a caller asking for a password reset or a new multi-factor device; `knight evidence record-check` seals the filled file as evidence | The tester of record |

## Printable forms

[forms/](forms/) holds short, general purpose versions of the two permission documents as Word and PDF files, in Arial and solid black, for any organization to fill in and sign, with or without Knight: the security testing authorization (a client permits an outside tester) and the internal security testing approval (a team tests its own organization). `python scripts/make_forms.py` rebuilds them; it needs `python-docx` and LibreOffice.

## Order of use

1. Third-party checklist, so every hosting and provider rule is known before targets are fixed.
2. Scope worksheet, filled in with the client contact.
3. Rules of engagement and data handling, agreed and signed.
4. Authorization letter, signed by someone with authority over every target, or the internal approval for an in-house test.
5. `knight init` builds the scope file from the worksheet, with a fresh token from `knight authorize token`. The operator signs it.
6. In mode `letter`, `knight authorize record` prints the Domain Name System (DNS) record (or the well-known file line) for each target, and the client publishes it. `knight authorize check` confirms it and prints the confirmation message the operator sends through the client's published contact. The operator makes the engagement's evidence key with `knight evidence migrate <engagement> --scope <scope> --pub <key>` (under passphrase custody, the default, which asks for the passphrase that guards the key; letter mode refuses file custody), since the call's personal details are sealed under it, then calls the client back on a number the client publishes and records the call with `knight authorize callback`, which reads who confirmed, their title, who called, the number and where it is published from `--fields-fd N` or asks for each on the terminal, never on the command line; `knight authorize check` must show a confirmed callback before any letter mode call runs.
7. The engagement runs.
8. Cleanup attestation, then the findings report.

## How the templates map to the scope file

The scope file is described in [../docs/scope.md](../docs/scope.md) and checked against [../schemas/scope.schema.json](../config/schemas/scope.schema.json). The policy gate ([../policy/gate.rego](../policy/gate.rego)) reads it on every tool call. The table shows where each scope field comes from.

| Scope field | Comes from | Read by the gate today |
|-------------|------------|------------------------|
| `engagement` | Scope worksheet, section 1; the engagement id on the authorization letter and rules of engagement | Yes. Every call must name the same id |
| `operator` | Scope worksheet, section 2 | Yes. Per-call and batch approvals must be signed by this identity |
| `halted` | Set to `false` by `knight init`; the kill switch | Yes. Anything other than a literal `false` halts every call |
| `window.start`, `window.end` | Rules of engagement, section 4; scope worksheet, section 3 | Yes, on the gate's own clock |
| `authorization.mode` | Scope worksheet, section 9 | Yes |
| `authorization.letter_sha256` | Secure Hash Algorithm 256 (SHA-256) hash of the signed authorization letter together with the signed rules of engagement (mode `letter`) | Yes. Must be present for mode `letter` |
| `authorization.token` | `knight authorize token`; the client publishes the record built from it (mode `letter`, optional for `internal`) | Not directly. The harness checks the owner's record with it and gives the gate the result |
| `authorization.well_known`, `authorization.attested` | Scope worksheet, section 4: hosts whose owner serves a file instead of a DNS record, and for each private, loopback, link local or carrier shared range the owner the letter names (mode `letter`, and mode `internal` outside the private ranges and the administrator's list). A public address is proven by its reverse DNS zone record or the file served from it, never by an attestation | Not directly. The harness checks them and gives the gate the result; in mode `letter`, and in mode `internal` outside the private ranges and the administrator's list, the gate refuses a target or address without a verified proof |
| `authorization.approver`, `authorization.ticket` | Internal approval: the approver's name and title, and the reference number from any system (mode `internal`) | Yes. Both must be present for mode `internal` |
| `authorization.owner_statement`, `authorization.owned` | Ownership statement and owned private ranges (mode `self_owned`) | Yes. Every target must be loopback, the bundled lab, or a listed private range no larger than a /24 (IPv4) or /120 (IPv6) |
| `targets` | Authorization letter, schedule A; scope worksheet, section 4 | Yes. Hostnames, Internet Protocol (IP) addresses or Classless Inter-Domain Routing (CIDR) ranges; each call names one host |
| `excluded` | Authorization letter, schedule B; rules of engagement, section 3; scope worksheet, section 5 | Yes. Wins over `targets` |
| `flagged_decoys` | Scope worksheet, section 6 | Yes. The lane stops at a decoy |
| `capture` | Authorization letter, section 4; scope worksheet, section 7 | Yes. A capture class call needs an approval and a target inside a listed segment. Joins the owner's summary |
| `autonomy` | Rules of engagement, section 6; scope worksheet, section 8 | Yes. `level` is `ask` (the default when missing), `standing` or `autonomous`; `allow_never_auto` names each never-auto effect the client allows to run without a signature. Joins the owner's summary |
| `standing_approvals` | Rules of engagement, section 6; scope worksheet, section 8 | Yes. Lane, tool, optional profile and target, approved for the whole engagement; they count only at autonomy level `standing` or `autonomous` and only for planned calls. The client's documents never carry an entry's `exec_sha256`, the hash of what the call runs: before signing, add it to each entry from `knight tools list`, or the gate refuses every call under the scope. Joins the owner's summary |
| `techniques` | Rules of engagement, section 6 (the scope entry column); scope worksheet, section 8 | Yes. Required in mode `letter`; a call whose `lane/class` pair is not listed is refused. Joins the owner's summary |
| `authorization.recheck_minutes` | Rules of engagement, section 6; scope worksheet, section 8 | Not directly. The harness reuses an owner's proof for at most this many minutes, 1 to 15<!--fact:recheck_ceiling_minutes-->, 5<!--fact:proof_recheck_minutes--> when left out. Joins the owner's summary |
| `white_cell`, `source_ips` | Rules of engagement, section 7 | Planned |
| `limits` | Rules of engagement, section 5 | Planned |
| `model_policy`, `ai_endpoints` | Third-party checklist, section 4; data handling, section 5 | Planned |
| `capture_consent` | Authorization letter, section 4 | Planned |

The scope file never vouches for itself. The harness verifies the operator's signature over the file and sets `authorization.signature_verified`; the gate refuses any scope where that field is not `true`. `knight scope verify`, `knight gate check` and `knight run` all make that check before the gate sees the scope.

## Open legal questions

The questions a lawyer would need to answer about these templates, including interception law for capture, safe harbor wording, data protection roles and export controls, are listed in [the known gaps](../docs/engineering/known-gaps.md#open-legal-questions).

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment, Appendix B (Rules of Engagement template): https://csrc.nist.gov/pubs/sp/800/115/final
- PTES, Pre-engagement Interactions: http://www.pentest-standard.org/index.php/Pre-engagement
- PCI Security Standards Council, Information Supplement: Penetration Testing Guidance: https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf
- FedRAMP Penetration Test Guidance: https://www.fedramp.gov/resources/documents/CSP_Penetration_Test_Guidance.pdf
- European Central Bank, TIBER-EU framework: https://www.ecb.europa.eu/paym/cyber-resilience/tiber-eu/html/index.en.html
