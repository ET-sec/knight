# Scope worksheet

**Template only.** This is not legal advice and no lawyer has reviewed it. Fill in governing law and jurisdiction yourself, and have your own counsel review it before you rely on it. This worksheet records answers; it does not grant permission. Permission comes from the authorization letter, an internal approval, or your own ownership of the systems.

Acronyms: Domain Name System (DNS), Internet Protocol (IP), Classless Inter-Domain Routing (CIDR), Secure Hash Algorithm 256 (SHA-256), National Institute of Standards and Technology Special Publication (NIST SP), Penetration Testing Execution Standard (PTES).

This is the interview `knight init` walks through. Each answer maps to a field in the scope file described in [../docs/scope.md](../docs/scope.md). The command (planned, no milestone set) writes the file, and the operator signs it. Fill it in with the client contact, then check every answer against the signed authorization letter and rules of engagement.

**Governing law for the engagement documents:** [governing law: ________]

---

## 1. Engagement

| Question | Answer | Scope field |
|----------|--------|-------------|
| What is the engagement id? Use the same id on the letter and the rules of engagement. | [engagement id] | `engagement` |
| Who is the client? | [Client legal name] | Not in the scope file; on the letter |

## 2. Operator and tester of record

| Question | Answer | Scope field |
|----------|--------|-------------|
| Whose signing identity approves exploit and capture steps? | [operator identity] | `operator` |
| Who is the tester of record who signs the report? | [full name] | Recorded with the run and the report |

## 3. Window

| Question | Answer | Scope field |
|----------|--------|-------------|
| When may testing start? Give date, time and time zone offset. | [YYYY-MM-DDThh:mm:ss+hh:mm] | `window.start` |
| When must testing end? | [timestamp] | `window.end` |

The gate checks the window on its own clock. A call one second after `window.end` is refused.

## 4. Targets

| Question | Answer | Scope field |
|----------|--------|-------------|
| Which hostnames, IP addresses and CIDR ranges are in scope? Copy them from schedule A of the authorization letter. | [list] | `targets` |
| For each target, who owns or controls it? | [list] | Checked against the third-party checklist |
| Mode `letter`, and mode `internal` outside the private ranges and the administrator's list: which hosts will the owner prove with a file on the host instead of a DNS record? | [list, usually none] | `authorization.well_known` |
| Same modes: for each private, loopback, link local or carrier shared range, which owner does the letter name? | [range, owner] | `authorization.attested` |
| Same modes: for each public IP address or range, will its owner publish the scope's record in the address's reverse DNS zone, or serve the file from the address for a host listed under `authorization.well_known`? An attestation never proves a public address, a cloud address included. | [address, reverse zone record or served file and its host] | None; `knight authorize record` prints both, and the host goes under `authorization.well_known` |

In mode `letter`, and in mode `internal` for a target or address outside the private ranges and the administrator's list, the owner of each hostname publishes a DNS record that `knight authorize record` prints, the owner of each public address publishes the record in its reverse DNS zone or serves the file from it for a listed host, and Knight refuses a target until it finds the proof ([../docs/scope.md](../docs/scope.md#the-owners-proof)). Each tool call names one host. The harness is designed to expand ranges (planned, no milestone set) into one call per host so exclusions and decoys are checked for every address.

## 5. Exclusions

| Question | Answer | Scope field |
|----------|--------|-------------|
| Which hosts or ranges inside the targets must never be touched? | [list] | `excluded` |

Exclusions win over targets. If an excluded system is named by hostname, also list its addresses, because the gate compares addresses as networks.

## 6. Decoys

| Question | Answer | Scope field |
|----------|--------|-------------|
| Has the client planted decoys, honeypots or canaries that Knight should stop at if it reaches them? | [list, or none disclosed] | `flagged_decoys` |

## 7. Capture

| Question | Answer | Scope field |
|----------|--------|-------------|
| Does the authorization letter permit traffic capture? | [yes / no] | |
| If yes, on which segments? | [list] | `capture` |
| What consent reference covers each segment? | [list] | `capture_consent` (planned) |

Leave `capture` empty unless section 4 of the authorization letter names the segment.

## 8. Autonomy and standing approvals

| Question | Answer | Scope field |
|----------|--------|-------------|
| Which autonomy level did the client approve: `ask` (every exploit or capture call is signed), `standing` (standing approvals below also count) or `autonomous` (any planned call that passes every other check runs)? | [ask / standing / autonomous] | `autonomy.level` |
| Which never-auto effects, if any, has the client allowed to run without a signature: `privilege_escalation`, `credential_use`, `persistence`, `data_change`, `off_plan`? Name each one; there is no wildcard. | [none / list] | `autonomy.allow_never_auto` |
| Which exploit or capture class steps has the client approved for the whole engagement? Give lane, tool, profile and target for each, copied from section 6 of the rules of engagement. Leave empty at level `ask`. The operator adds each entry's `exec_sha256` from `knight tools list` later, when writing the scope. | [list] | `standing_approvals` |
| Which lane and class pairs does section 6 of the rules of engagement allow? Copy the scope entry of every family marked allowed there, and nothing else. Required in `letter` mode. | [list, such as scout/recon, scout/scan, web/scan] | `techniques` |
| How many minutes may a run reuse the owner's proof before checking it again? From 1 to 15<!--fact:recheck_ceiling_minutes-->; leave it empty for 5. | [minutes] | `authorization.recheck_minutes` |

An entry without a profile matches only calls that name no profile. Standing approvals count only at level `standing` or `autonomous` and only for planned calls; the gate refuses a scope that lists them at level `ask`. Anything not covered needs a signed approval for the exact call or a batch approval over a plan.

In `letter` mode the owner's record binds every answer in this section and the capture segments in section 7, so a change to any of them after the owner publishes the record needs a new record. Knight refuses a letter mode call whose lane and class pair `techniques` leaves out.

## 9. Authorization mode

Pick one. The gate refuses a scope whose proof for the chosen mode is missing.

| Mode | When to use it | Questions | Scope fields |
|------|----------------|-----------|--------------|
| `letter` | A consultant or third party testing for a client | What is the SHA-256 hash of the signed authorization letter and the signed rules of engagement? | `authorization.mode: letter`, `authorization.letter_sha256` |
| `internal` | An in-house team testing its own organization | Who approved the test, and what is the change or engagement ticket id? For a target or address outside the private ranges and the administrator's list, the owner's proof that mode `letter` needs (section 4). | `authorization.mode: internal`, `authorization.approver`, `authorization.ticket`, and `authorization.token` for any target outside them |
| `self_owned` | An individual testing systems they own, or the bundled lab | What is your ownership statement? Which private ranges do you own, each with its own statement? | `authorization.mode: self_owned`, `authorization.owner_statement`, `authorization.owned` |

In `letter` mode the operator also calls the client back on a number the client publishes, never one from the letter or its sender, to confirm the signer's authority, and records the answer with `knight authorize callback SCOPE --pub ... --key ...` and the fields of the letter's phone callback table, giving who confirmed, their title, who called, the number and where it is published on `--fields-fd N` or at the terminal's prompts, never on the command line. Knight refuses every letter mode call until, of these records for the signed scope, the one with the latest call time confirms it; when two give the same call time it is not confirmed. A confirmation counts only for the scope summary it was made for, so record the call again after a change the owner's record covers; a call that did not confirm withdraws every summary of the same letter. Before the call, make the engagement's evidence key with `knight evidence migrate ENGAGEMENT --scope SCOPE --pub ...`. The record is kept in the audit chain, not in the scope file, and who confirmed, their title, who called, the number and where it is published are sealed under that key and erased at close.

In `self_owned` mode every target must be loopback, a `*.lab.test` host from the bundled lab, or a private range no larger than a /24 (IPv4) or /120 (IPv6) listed under `authorization.owned` with its own statement. A private address on its own is not treated as owned.

Do not write `authorization.signature_verified` in the file. The harness sets it after it checks the operator's signature.

## 10. Planned fields

The schema accepts these today and the gate does not read them yet. Answer them so the record is complete.

| Question | Answer | Scope field |
|----------|--------|-------------|
| What rate and spend limits apply? | [values] | `limits` |
| Which source IP addresses will be announced to the client? | [list] | `source_ips` |
| Who can confirm or stop the test on the client side? | [names and contacts] | `white_cell` |
| May target data reach a hosted model, and which ones? | [local_only / allowlist] | `model_policy` |
| Which chat or AI endpoints are in scope, which provider sits behind each, and has the client accepted the provider risk? | [list] | `ai_endpoints` |
| Which test accounts may Knight sign in as? Give vault handles, never passwords. | [list] | `accounts` |
| Which assets are crown jewels, standard or low value? | [list] | `assets` |

## 11. Review

- [ ] In `letter` mode, after the scope is signed and the owner's record published, the operator records the phone callback and `knight authorize check` shows it confirmed before the first call ([templates README](README.md), step 6).
- [ ] Every target appears in schedule A of the authorization letter, or in schedule A of the [internal approval](internal-approval.md), or is self owned as defined above.
- [ ] Every exclusion and decoy is listed, with addresses for hostnames.
- [ ] The window matches the rules of engagement.
- [ ] Capture segments match the letter.
- [ ] Autonomy level, allowed never-auto effects and standing approvals match the rules of engagement.
- [ ] `techniques` and the recheck interval match section 6 of the rules of engagement.
- [ ] The third-party checklist is complete for every target.
- [ ] The client contact has checked this worksheet: [name], [date].

---

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment, Appendix B: https://csrc.nist.gov/pubs/sp/800/115/final
- PTES, Pre-engagement Interactions (scoping): http://www.pentest-standard.org/index.php/Pre-engagement
- PCI Security Standards Council, Information Supplement: Penetration Testing Guidance (scoping and segmentation): https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf
