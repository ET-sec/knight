# 0018: An organization-level OSINT lane that never takes a person as a subject

Status: accepted, 2026-10-15, with the owner's decisions below. Design only; the full design is in [osint.md](../osint.md).

Acronyms: open source intelligence (OSINT), architecture decision record (ADR), application programming interface (API), Domain Name System (DNS), certificate transparency (CT), Registration Data Access Protocol (RDAP), autonomous system number (ASN), Internet Protocol (IP), Hypertext Transfer Protocol Secure (HTTPS), DNS over HTTPS (DoH), Transmission Control Protocol (TCP), Sender Policy Framework (SPF), DomainKeys Identified Mail (DKIM), Domain-based Message Authentication, Reporting, and Conformance (DMARC), SMTP Mail Transfer Agent Strict Transport Security (MTA-STS), Simple Mail Transfer Protocol (SMTP), General Data Protection Regulation (GDPR), Penetration Testing Execution Standard (PTES), MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), Threat Intelligence-based Ethical Red Teaming (TIBER-EU), Have I Been Pwned (HIBP), Secure Hash Algorithm 256 (SHA-256), Open Policy Agent (OPA), Completely Automated Public Turing test to tell Computers and Humans Apart (CAPTCHA), continuous integration (CI).

## Context

Testers start an engagement by learning what the client exposes. Knight has no lane for that today: the scout lane scans hosts already in scope, and subfinder is listed as `proposed` in the catalog. The roadmap carries an organization-level OSINT lane as a design item, with the owner's rule that it never profiles named people.

Every framework a tester follows covers people as well as systems. PTES gathers intelligence on the corporation and on individuals; MITRE ATT&CK TA0043 lists T1589 Gather Victim Identity Information (credentials, email addresses, employee names); the January 2025 TIBER-EU threat intelligence guidance names leaked employee credentials and staff social media posts as part of the digital footprint ([osint.md section 2](../osint.md#2-what-the-established-frameworks-do-and-where-knight-stops)). Regulated red teams do that work through people under contract. Automated people-finding is where harm is most likely and the legal footing weakest: names and emails are personal data under the GDPR, and third-party terms of service forbid the scraping that people-finding usually needs.

The lane also changes the egress model. Every call today goes to a target the gate approved. An OSINT query goes to a third-party database about the target, so the network destination and the subject of the call are no longer the same thing.

## Decision

1. **A new lane, `osint`, for organization-level collection.** It answers what the organization exposes: domains, hosts, address blocks, certificates, public code, mail posture, cloud hosting. It runs in M3 beside the web lane.

2. **Subjects are typed, and no type is a person.** Allowed `subject_kind` values: `domain`, `hostname`, `organization`, `asn`, `ip_range`, `code_org`, `cloud_account`. There is no input type, graph node type or parser output type for a person, an email address, a username, a phone number or a social media handle. The gate refuses an OSINT call with any other kind.

3. **The signed scope lists subjects and sources.** A new `osint` block names `subjects` (by kind), `sources` (catalog ids), `third_party_lookups` (`allowed` or `offline_only`), `personal_data` (`redact` or `drop`) and `keep_raw`. The gate refuses a subject or a source the block does not list. Querying any outside source (crt.sh, GitHub, Shodan) lets that source see the domain asked about, the operator's IP address and any API key used; Knight announces nothing. Setup asks for every new engagement whether it is covert and sets `offline_only`, which uses only data bundled with Knight, on yes and `allowed` on no. An operator who always works one way sets `default_third_party_lookups` in `$KNIGHT_HOME/knight.toml`, and setup then uses that answer without asking.

4. **Destination and subject are checked separately.** The catalog lists each source's endpoints. The harness resolves the endpoint, the gate checks it against the catalog, and the egress guard opens that address only. Active collection from hosts the target owns (the MTA-STS policy file, careers pages, public documents) is not lane `osint`: it runs through the web lane against a host in `targets` and passes every existing check, including the owner's proof in `letter` mode.

5. **Personal data is minimized at parse time.** Person-identifying fields in provider responses are replaced by a token keyed per engagement plus a category; counts survive. A raw response is the source's full original reply before redaction. Raw responses are off by default, may be kept with `keep_raw: true`, encrypted, as evidence, and are destroyed with the token key at engagement close.

6. **No breach data; verifying a found secret is a never-auto step.** Knight does not collect leaked credentials, paste site content or dark web data. Secret scanning of public repositories of a listed `code_org` is allowed, and a finding stores type, location and the SHA-256 of the value. Verifying a found secret (for example calling a cloud provider's identity endpoint with a leaked key) uses the credential, so it carries the never-auto effect `credential_use`: it runs only when the signed scope names that credential's provider or account as in scope and either a signed approval or an explicit `allow_never_auto: [credential_use]` entry covers it, so it never happens by accident. Only an approved verification may keep the value, encrypted, for that finding's evidence.

7. **Third-party sites are read within their terms.** Published APIs only, at or below their published rates, stopping a source for the run on 403 or 429; no stealth, CAPTCHA services or proxy rotation against sites the client does not own. Sources whose terms forbid commercial or automated use are left out (the VirusTotal public API, Shodan Membership for client work, third-party job boards).

8. **Findings are candidates until the operator signs them in.** New names and addresses enter the attack graph as candidate nodes the selector does not rank. A candidate becomes a target only through a re-signed scope, and in `letter` mode only once the owner's record covers it ([decision 0014](0014-proof-of-authorization.md)). Facts carry provenance and a basis: CT log entries and RDAP data are `derived`, scan database results and job post inferences are `inferred`.

9. **Every outbound query is recorded.** Source, subject, time, sizes and the response hash go into the audit chain for every request, including refused and failed ones.

10. **Each source states what it sees.** The design lists it per source, so an operator running a covert engagement knows what `offline_only` gives up.

11. **Cloud storage name guessing is active and off by default.** Tools such as cloud_enum, S3Scanner and GCPBucketBrute send requests to cloud providers about bucket names that may belong to someone else. It runs only when the scope names the client's cloud account under `cloud_accounts` and the call passes the gate as an active call.

12. **Look-alike domains are out of the lane.** dnstwist and similar tools are not planned (considered): the organization's own sites give the lane enough, and look-alike hosts belong to third parties.

## Alternatives considered

**Wrap SpiderFoot, theHarvester or recon-ng.** Why not: each can collect email addresses, names or contacts, and filters them by configuration. Knight's line is enforced by having no type to hold a person, which a wrapper around those tools cannot guarantee. Their organization-level sources are reachable directly.

**Let OSINT add targets automatically.** Why not: the scope is the client's agreement. A discovered host may belong to a third party (a shared host, a supplier, a look-alike registrant), and testing it would be unauthorized.

**Look for look-alike domains with dnstwist.** Why not: owner decision 5 below; look-alike hosts belong to third parties, and the organization's own sites give the lane enough.

**Collect breach exposure for the report.** Why not by default: it means handling leaked credentials and personal data the client never gave Knight, and HIBP's domain search already lets the client see it after proving control of the domain. Owner decision 2 below asks whether to import a client-supplied summary.

**Treat passive queries as free of authorization.** Why not: a query reveals the client's name to the provider and can tip off a defender in a covert test (the TIBER-EU guidance stresses not alerting the blue team). Listing subjects and sources in the signed scope makes the collection part of what the client agreed to.

## Consequences

- Operators get a scoped, recorded picture of the client's exposure before the first scan, with every query traceable.
- Knight cannot do the people half of a full red team's reconnaissance. Reports say so in their "not tested and why" section.
- The gate and the egress guard gain a destination that is not a target. That needs new gate rules with tests at 100% OPA coverage, and catalog fields for source endpoints and disclosure.
- Some useful data stays out: free tiers that forbid commercial use, job boards, social media. Bring-your-own-key paid sources fill part of that gap.
- The redaction key and purge at engagement close need the planned `knight engagement close` command.
- Tests use recorded fixtures only; CI blocks outbound sockets for these tests.

## Owner decisions, 2026-10-15

1. **Found secrets.** The absolute rule against verifying a found secret is dropped. Verification is the never-auto effect `credential_use`: it needs the credential's provider or account named in the signed scope, and a signed approval or an explicit `allow_never_auto` entry. Secret scanning of public repositories of a listed `code_org` stays allowed; only type, location and a hash are stored unless verification is approved.
2. **Outside lookups.** `disclose_to_providers` is renamed `third_party_lookups` (`allowed` or `offline_only`). The docs say plainly that any outside source sees the domain asked about, the operator's IP address and any API key, and that Knight announces nothing. Setup asks for every new engagement whether it is covert (owner, 2026-10-15); a default in `$KNIGHT_HOME/knight.toml` skips the question for operators who always answer the same way.
3. **Raw responses.** Off by default, opt in for evidence, purged at engagement close. A raw response is the source's full original reply before redaction.
4. **Cloud storage name guessing.** Off by default. It is an active technique that can touch buckets the client does not own, allowed only when the scope names the client's cloud account and the call passes the gate as active.
5. **Look-alike domains.** Removed from the lane; dnstwist is not planned (considered).
6. **Accepted as proposed.** No breach data, with an optional client-supplied HIBP domain search summary as counts only; Shodan (Freelancer or higher) and Censys allowed with the operator's own key, off by default; passive lookups in `letter` mode do not need the owner's DNS record, and every active call does.

## Notes

- Sources for every fact used here are listed at the end of [osint.md](../osint.md), checked on 2026-10-15, with unverified items marked.
- Note, 2026-10-24: where point 4 says the egress guard opens "that address only", it opens that address on TCP port 443 only, the one port Knight's fetcher ([osint/fetch.py](../../osint/fetch.py)) dials. Before this the guard was started with no port, which opened every port and protocol on the address: a resolver's plain DNS on port 53, or crt.sh's database port. The port is a lane constant, `EGRESS_PORT` in [osint.py](../../src/knight/osint.py), since every source in the catalog is HTTPS, and the harness refuses a destination that is not an HTTPS address on that port before the gate is asked, an RDAP redirect hop included. The gate does not check the port an osint guard opens yet, as it does for `single_port` profiles; that waits for the gate's port rules to stop applying to osint calls (slice 1.2 in [06-build-review.md](../research/06-build-review.md)). A source on another port would need the fetcher to dial it and a note here.
- Note, 2026-10-24: where point 6 and owner decision 1 let "a signed approval or an explicit `allow_never_auto` entry" cover a never-auto step, only the second reaches a lookup today. The gate's osint branch ignored never-auto effects entirely, so a source tagged with one would have run on its own while the gate's reasons asked for a signature. It now refuses such a lookup unless the signed scope lifts each effect by name, with a reason that says so, since `knight approve --call` and `--plan` bind a target and no approval binds a subject. Signing a lookup waits for approval/2 in slice 3.4 of [06-build-review.md](../research/06-build-review.md), which binds a subject kind and subject. No source in the catalog carries a never-auto effect yet, and secret verification is not built.
- Note, 2026-10-26: the gate now checks the port, which closes the first note of 2026-10-24. Each online source carries `egress_port: 443` in the catalog, and the harness hands that port to the gate with every lookup, as it does for a `single_port` profile; the gate refuses a lookup whose catalog entry or call names another port, or none, and an offline source's call that carries one. The target lane's rules no longer read an osint call: the gate's port rules for profiles, the letter-mode rule for attested addresses and the checks on `resolved_address` all skip it. A lookup names the address it reaches as `destination_address` only, and one that carries `resolved_address` is refused. The destination address may not be one the scope excludes or flags as a decoy. A lookup whose destination address or subject is a flagged decoy stops the osint lane, as a decoy stops any other lane (point 4 of [decision 0016](0016-injection-suite.md)). In the target lane, a name off the lab that resolves into a private or special-use IPv4 block, in `internal` or `letter` mode, is refused unless an IP address or range inside that block under the scope's targets covers the answer, so a listed public name cannot carry a run into the operator's own network.
- Note, 2026-10-24: item 4's lookup of a source endpoint stays on the system resolver (`osint.resolve_host`); [decision 0023](0023-network-modes.md)'s DNS over HTTPS lookup covers `knight run` targets only. The endpoint is a catalog name reached over HTTPS with its certificate checked, and mail posture's endpoint is itself a DoH resolver, which DoH could not look up without a resolver to start from.
- Note, 2026-10-30: point 5, owner decision 3 and the consequence line on close are built ([decision 0022](0022-evidence-sealed-per-engagement.md) and [decision 0033](0033-legal-hold-close-and-backups.md)). The token key comes from the engagement's writer card, raw replies are sealed to the engagement's public key under keyed names, and `knight engagement close` destroys the key and purges the sealed records and raw replies.
