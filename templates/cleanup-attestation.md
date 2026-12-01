# Cleanup attestation

**Template only.** This is not legal advice and no lawyer has reviewed it. Fill in governing law and jurisdiction yourself, and have your own counsel review it before you rely on it.

Acronyms: Secure Hash Algorithm 256 (SHA-256), National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES), Payment Card Industry Data Security Standard (PCI DSS).

Knight writes each call that can change data on a target to its change log as the call starts: a `change` object in the call's commit entry in the audit chain, written before the tool starts, naming the target and, for a replay, the method, the path and the request's hash, with a word for how to undo it (`delete_created`, `restore_prior`, `restore_from_backup` or `see_evidence`). The call's closing entry says whether the request went out (`change_outcome`); a null there, or no outcome at all, means Knight cannot tell, so treat the target as changed. Knight undoes nothing itself. At the end of the engagement each change is reverted and the reversal is checked. This attestation lists both. Generating the change table from the log is planned; until then, fill it in by hand from the log's `change` entries and the tester's notes.

Drafted with reference to the cleanup and post-test items in NIST SP 800-115, PTES and the PCI DSS penetration testing guidance.

---

**Engagement id:** [engagement id]
**Client:** [Client legal name]
**Tester:** [Tester legal name]
**Testing window:** [start] to [end]
**Change log hash:** [SHA-256 of the change log or audit chain export]
**Governing law:** [governing law: ________]

## 1. Changes and their reversal

| # | When | Target | Change made | How it was reverted | How the reversal was checked | Evidence |
|---|------|--------|-------------|---------------------|-------------------------------|----------|
| 1 | [time] | [host] | [for example test account created] | [account deleted] | [lookup shows no account] | [hash] |
| 2 | [time] | [host] | [canary file planted] | [file removed] | [directory listing] | [hash] |
| 3 | [time] | [host] | [emulation technique run on a designated test host] | [cleanup command run] | [check result] | [hash] |

Change types to look for: accounts, files, scheduled tasks, services, registry or configuration changes, planted canary content in mailboxes, documents or agent memory, database rows, uploaded files, issued tokens, firewall or proxy entries made for the test.

## 2. Changes the Tester could not revert

| # | Target | Change | Why it could not be reverted | Instructions for the client |
|---|--------|--------|------------------------------|-----------------------------|
| [n] | [host] | [change] | [reason] | [steps] |

## 3. Credentials and access

- [ ] Every credential, token or key found during testing is listed for rotation: [reference, full report only].
- [ ] Every test account the client issued for the engagement is listed for removal or reset.
- [ ] Knight's per-engagement certificate authority key and run credentials are destroyed: [date].
- [ ] Source IP allowlist entries made for the test can now be removed by the client.

## 4. Statement

I confirm that, to the best of my knowledge after checking the change log against the targets, every change listed in section 1 was reverted and checked, and that section 2 lists every change that was not. Changes outside Knight's change log, made by people working by hand, are listed here: [list or none].

| | Tester of record | Client acknowledgement |
|---|------------------|------------------------|
| Name | [name] | [name] |
| Title | [title] | [title] |
| Signature | | |
| Date | [date] | [date] |

---

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment: https://csrc.nist.gov/pubs/sp/800/115/final
- PTES, Post Exploitation (cleanup): http://www.pentest-standard.org/index.php/Post_Exploitation
- PCI Security Standards Council, Information Supplement: Penetration Testing Guidance (post-test cleanup): https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf
