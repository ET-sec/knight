# 0014: Proof of authorization from the target's owner before the first call to a domain

Status: accepted and built, 2026-10-14. Code: `src/knight/authorize.py` and `src/knight/doh.py`; tests: `tests/test_authorize.py`, `tests/test_doh.py`, `policy/gate_owner_test.rego`. The section "As built" at the end records where the build differs in detail from the text above.

Acronyms: Domain Name System (DNS), DNS Security Extensions (DNSSEC), DNS over HTTPS (DoH), Hypertext Transfer Protocol Secure (HTTPS), text record (TXT), Secure Hash Algorithm 256 (SHA-256), Automatic Certificate Management Environment (ACME), certificate authority (CA), Multi-Perspective Issuance Corroboration (MPIC), Request for Comments (RFC), Registration Data Access Protocol (RDAP), Public Suffix List (PSL), Internet Protocol (IP), architecture decision record (ADR), identifier (ID), Network Address Translation from IPv6 to IPv4 (NAT64), JavaScript Object Notation (JSON), Coordinated Universal Time (UTC), Secure Shell (SSH), Delegation Signer (DS), Next Secure (NSEC), Next Secure version 3 (NSEC3), Internet Assigned Numbers Authority (IANA), name server (NS), start of authority (SOA).

## Context

Every Knight run needs a signed scope, and the gate refuses any target outside it ([architecture section 25](../architecture.md#25-authorization-modes)). But the scope is written and signed by the operator. In `letter` mode the gate checks that `letter_sha256` is present, which proves a letter was hashed, not that the target's owner agreed. Nothing stops an operator from writing a scope for a site they have no right to test. The M2 row of the [roadmap](../roadmap.md) lists the fix: a DNS record the client publishes, a client co-signature, and a contact check through `security.txt`.

The method is not new. Proving control of a domain with a DNS TXT record is how ACME (the DNS-01 challenge Let's Encrypt uses) issues certificates, and how Google, Microsoft and GitHub verify domain ownership. Only whoever controls a domain's DNS can add a record to it. Since March 2025 the CA/Browser Forum also requires public CAs to confirm each domain check from several network locations at least 500 km apart (MPIC, ballot SC-067), so one spoofed answer cannot pass. Knight borrows both ideas.

What no record can prove: that the person who added it has authority to approve a security test. A system administrator can edit DNS without leadership's consent. That check stays human.

## Decision

1. **Where it applies.** `letter` mode needs a verified proof for every domain in `targets` before the first call to it. `internal` mode may use the same proof and records it when present, and never requires it: in-house targets often have no public DNS, and the mode already names an approver and a reference number. `self_owned` mode is unchanged, since its targets are already limited to loopback, the bundled lab and small private ranges the operator owns.

2. **The DNS record.** The client publishes a TXT record at `_<token>._knight-authorization.<domain>`, where `<token>` is a random label Knight generates for the engagement and writes into the scope. The record's value is:

   `v=knight1; scope=<SHA-256 of the authorization summary>; expires=<UTC date and time>`

   The authorization summary is the part of the scope the client is agreeing to: the engagement ID, the token, `targets`, `excluded`, the window, the mode and `letter_sha256`, in canonical JSON. Changing any of them needs a new record; changing an operator setting such as the autonomy level or rate limits does not. `knight authorize record` prints the exact record for the operator to send to the client.

   - The random label keeps the record from telling defenders a test is coming: nobody can look it up without knowing the label. A red team engagement often has to stay hidden from the blue team. One caveat goes in the docs: a zone signed with plain NSEC records (not NSEC3) can be walked, which lists every name in it, including the label.
   - The value holds only a hash and a date, no secret. It binds the record to one exact set of targets, window and engagement, so it cannot authorize a different one.
   - A record at a parent domain covers listed subdomains up to the registrable domain, found with the PSL. A record never covers a domain the scope does not list.

3. **How Knight checks it.** The harness (the gate has no network) asks at least two independent DoH resolvers, configured in `knight.toml`, and every answer must agree. When the domain is signed with DNSSEC, Knight validates the signatures itself and records `dnssec: validated`. An unsigned domain records `dnssec: unsigned`. A failed validation refuses. Disagreeing resolvers refuse, and the refusal names each answer.

4. **The single host file.** For one host where DNS is hard to change, the client may serve the same value at `https://<host>/.well-known/knight-authorization.txt` instead, over HTTPS with a valid certificate. It covers only that host, never its parent or siblings, and records `method: well_known`. It is weaker than DNS, because Knight fetches it from one vantage point, and the record says so.

5. **When it is checked, and revocation.** Knight checks before the first call to each domain and at the start of every run. A run still going after an hour checks again, every hour, and an answer less than an hour old is reused so Knight does not query DNS for every step. If the record disappears, stops matching or expires, Knight stops new runs against that domain at once, stops a running one within the hour, and records why. Deleting the record is the client's own off switch, which needs nothing from the operator.

6. **How the gate learns the result.** The harness writes each result into the verified scope as `authorization.domain_proofs.<domain>` with `verified`, `method`, `checked_at`, the resolvers asked and the DNSSEC result. Any value for these fields written in the scope file is discarded first, exactly as `signature_verified` is today, and they are left out of the bytes the scope signature and the authorization summary cover. The gate refuses a `letter` mode target whose domain has no verified proof.

7. **Client co-signature.** The client may also sign the scope. To spare clients from installing Knight, the signature is an OpenSSH signature (`ssh-keygen -Y sign -n knight-scope`), which ships with Windows 10 and later, macOS and Linux. The client publishes the public key in a TXT record at `_<token>._knight-key.<domain>`. Knight verifies the signature against that key and records it. Co-signing is recommended and recorded, never required: the DNS record already shows the owner agreed, and a second step would add work for every client.

8. **The contact check.** Knight fetches the target's `/.well-known/security.txt` (RFC 9116, which requires a `Contact` and an `Expires` field), records the contact and whether the file was current, and prints a confirmation message for the operator to send through that contact. Knight never sends anything itself. The operator records the confirmation (who, when, by what channel) in the engagement worksheet. A missing `security.txt` is recorded, not refused, because many owners do not publish one.

9. **Bare IP addresses.** An IP target with no domain has no DNS record to check. In `letter` mode Knight looks up the address's registered owner over RDAP and records it, and the operator attests in the scope that the letter names that owner. A cloud address registers to the cloud provider, so the scope also names the client's cloud account. Reports mark these targets as attested, never proven.

10. **Authority stays human.** The templates keep a named officer's signature on the letter and a confirmation through a public phone number, and the findings report states which proofs were verified by Knight and which were attested by a person.

## Alternatives considered

**Trust the letter hash alone, as today.** Why not: it proves a document existed, not that the target's owner agreed to this scope.

**One DNS lookup through the system resolver.** Why not: a poisoned cache or a hostile network answers it. Several independent resolvers that must agree, plus DNSSEC where present, is the same defense CAs adopted.

**A record at a fixed, well-known name.** Why not: anyone could look it up and learn that a test is planned, which ruins a covert red team engagement. The random label costs nothing.

**A central Knight service that verifies owners.** Why not: it would make an open-source tool depend on a server, see every client's targets, and break offline use. Nothing about an engagement should leave the operator's machine except the DNS and HTTPS lookups themselves.

**Bug bounty platform scope APIs.** Not rejected: a platform's published program scope is good proof for bounty work, and it can become another `method` later.

## Consequences

- An operator can no longer point Knight at a public domain in `letter` mode without the owner publishing a record for that exact scope.
- The client gets a way to stop testing without calling anyone: delete the record.
- Knight makes outbound DoH and HTTPS requests to resolvers and the target before testing. They are recorded in the audit chain, and the resolvers are the user's choice.
- Proof needs internet access at check time. Testing a public target needs it anyway.
- Limits stated in the docs: DNS proves control of the domain, not authority to approve a test; the well-known file is checked from one vantage point; bare IPs are attested, not proven.
- Tests need a fake DoH resolver, signed and unsigned zones, disagreeing resolvers, an expired record, a record removed during a long run, and a bad co-signature. The lab gets a local resolver for the live tests.

## Owner decisions, 2026-10-14

1. `internal` mode keeps the DNS proof optional.
2. The client co-signature is recommended and recorded, never required.
3. Knight checks before every run, re-checks every hour during a long run, and reuses an answer less than an hour old.
   Changed by the owner on 2026-10-15: the window is five minutes by default, configurable from 1 to 60 minutes as `recheck_minutes` in `config/knight.toml`, and the run credential renews every minute, so a deleted record stops a long run within the window plus one minute. An hour was far too long to notice a revoked or changed record.

## Notes

- Sources checked on 2026-10-14: RFC 8555 (ACME, the DNS-01 challenge); CA/Browser Forum ballot SC-067 (multi-perspective domain validation, enforced from 15 March 2025, perspectives at least 500 km apart); RFC 9116 (`security.txt`, required `Contact` and `Expires`); RFC 9083 (RDAP responses); OpenSSH `ssh-keygen -Y sign` (SSH signatures with a namespace).

## As built

What the code does, where the decision above left a detail open or the build chose differently. Where the build is stricter than the text above, or narrower, the bullet says so.

- **Commands.** `knight authorize token` prints a fresh token for `authorization.token` (26 lower-case letters and digits, 128 random bits; the schema allows 16 to 62, so `_<token>` fits one 63-octet label). `knight authorize record <scope>` prints the text record (TXT) name and value for each domain target, the file line for each `well_known` host, and a note for each address; `--expires` overrides the default expiry, which is the end of the scope window, and `--summary-out` writes the summary bytes the client may co-sign. `knight authorize check <scope> --pub <key>` checks every target now, reads each host's `security.txt`, and prints the confirmation message; it exits 2 when a `letter` mode target has no proof that holds.
- **The summary** covers `flagged_decoys` and `resolved` as well as the fields item 2 names, so dropping the addresses recorded for an excluded host also needs a new record. This is stricter than item 2.
- **Scope fields.** `authorization.token` (required in `letter` mode by the schema), `authorization.well_known` (the hosts that use the file instead of DNS, so Knight never sends a request to a host the scope did not name for it), and `authorization.attested` (one entry per address or range: `range`, `owner`, `statement` and, for a cloud address, `cloud_account`).
- **Attested addresses** (item 9). The attested range must sit inside the block the registry returns over the Registration Data Access Protocol (RDAP), from its start and end addresses or its `cidr0_cidrs`, and may be no wider than /16 for IPv4 or /48 for IPv6. The `owner` must appear as a run of whole words in the network's name or the registrant's name, at least three characters once generic words such as Inc, LLC, Net or Hosting are set aside, ignoring case; handles and administrative contacts never count. Only 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (carrier shared space, which is not routed on the internet), 127.0.0.0/8, ::1/128, fe80::/10 and fc00::/7 stand on the attestation alone, and the record says so; every other range needs the registry's agreement. Letter mode refuses ranges and addresses that carry or translate other addresses: IPv4-mapped ::ffff:0:0/96, 6to4 2002::/16, Teredo 2001::/32 and the NAT64 prefixes 64:ff9b::/96 and 64:ff9b:1::/48. An address covered only by an attestation must itself sit in that list. The result carries `attested: true` and `verified: false`, so nothing downstream calls it proven.
- **The address behind a name.** Item 2 shows the owner controls a name, and a name can point anywhere, including at someone else's server. So in `letter` mode, after the harness resolves a hostname, the address it will connect to must also sit in an attested range that passes the checks above, written to `authorization.address_proofs`; otherwise the gate refuses the call and tells the operator to attest the hosting range (for a cloud host, the provider as owner and the client's account). This is a deliberate cost beyond the decision text: every `letter` engagement against a hostname also needs the hosting range attested.
- **Where the gate looks.** `authorization.domain_proofs` is keyed by the scope entry in the gate's canonical form, and the gate accepts a proof with `verified` or `attested` set for an entry the call's target falls under (`owner_proven` in `policy/gate.rego`); `address_owner_ok` reads `address_proofs` for the resolved address. The refusal carries the harness's reason, for example `no owner's record at ...` or `it expired at ...`.
- **A record that does not match** at the target's own name is a refusal; Knight looks at a parent domain only when the closer name provably has no record. Two records for the same scope at one name are fine, and the later expiry counts.
- **DNSSEC.** Knight walks down from the bundled root trust anchors (key tags 20326 and 38696) one label at a time, asking for each name's DS record. A signed DS starts a signed child zone; otherwise a denial signed by the current zone itself must say whether the name is inside the zone or an unsigned delegation (NS without DS). No unsigned answer, such as an SOA record, decides where a zone starts, and a parent's record at a delegation cannot speak for names inside the child (RFC 6840 section 4.1). In a signed zone a missing record needs its own signed proof, wildcard included, before Knight looks at a parent domain. Wildcard answers, CNAMEs and DNAMEs are refused, and NSEC3 with more than 150 iterations is refused (RFC 9276). Each resolver's answer is validated on its own before the answers are compared. Two limits stay. When the owner's zone is signed with NSEC3 opt-out, an attacker who controls the answers of every configured resolver can claim an unsigned delegation where none exists (RFC 5155 section 12.2). The same attacker can replay an old signed answer until its signature expires: the owner's deleted record, often for one to four weeks, bounded only by the record's own `expires=`, or the old proof of no DS record shortly after the owner turns DNSSEC on. So deleting the record stops the test within `recheck_minutes` plus one minute against an honest resolver, and the record's `expires=` should be short.
- **When it is checked** (item 5, narrower in timing). There is no sweep at the start of a run: each run checks a target before its first call and keeps the answer, verified or not, in memory for `recheck_minutes` (five by default, 1 to 60, set in `config/knight.toml`, per owner decision 3 as changed on 2026-10-15) or until the record's own expiry, whichever is sooner. A `knight run --calls` batch re-checks through its run credential, which renews every minute and asks again only for answers that are due, so a deleted record stops the batch within the window plus one minute after the last check, six minutes by default, or at the next call to that target if that comes first; either way the running containers are killed and an `authorization_revoked` entry is written. A single `knight run --call` is a run of one call and checks afresh every time, so it needs no later check. Nothing is cached on disk where it could be edited; the durable record is the audit chain, with an `authorization_check` entry per check listing every lookup (resolver, name, type and result).
- **The co-signature covers the authorization summary**, the same bytes the record's hash covers, so a change to an operator setting does not need the client to sign again. The client's signature file sits beside the scope as `<scope>.cosig`. Only the key type and base64 body of the published key are passed to `ssh-keygen`, and no failure in this optional check can fail the proof it belongs to.
- **Bundled data.** The Public Suffix List, the Internet Assigned Numbers Authority (IANA) root trust anchors and the RDAP bootstrap files live in `config/authorization/`, with their sources, versions, dates and hashes in `sources.toml`. The repository checks fail on a hash mismatch and warn once a file is older than the catalog's review period.
- **Reports.** `templates/findings-report.md` already has the table of which proofs Knight verified and which a person attested; the reporter fills it in once findings reports are built (milestone M3). Until then the wording appears in `knight authorize check` and in the audit chain.
- **Lookups.** Every DNS over HTTPS query and HTTPS fetch has a whole-request deadline of 20 seconds as well as a 10 second limit per socket operation, so a server that drips bytes cannot stall a check.
