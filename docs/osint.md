# OSINT lane: organization-level open source intelligence

**What runs is on [tools/osint.md](tools/osint.md) and in [section 12](#12-slice-1-as-built):** five sources, `crtsh`, `rdap`, `mail_posture`, `censys` and `shodan`, the last two with a key of your own. The rest of this page holds the rules for the lane and the sources that were looked at. Three more tools, `subfinder`, `s3scanner` and `dnsx`, are programs of other makers that ask one outside service a call, of those the signed scope lists. A source this page names beside those is not built, and the gate refuses it.

## 1. What this lane is for

Before a tester touches anything, they want to know what the organization exposes: which domains and hosts it owns, which address blocks route to it, which certificates it has been issued, what its public code shows, and how its mail is protected. The open source intelligence (OSINT) lane collects that picture from public sources so the operator can write a better scope and the planner can rank work with more context.

It answers one question: **what does this organization expose to the internet?** It never answers "who works there and how do we reach them". That second question belongs to social engineering and to profiling people, which Knight refuses ([architecture section 16](architecture.md#16-explicit-non-goals), [known-gaps.md](engineering/known-gaps.md), [decision 0008](decisions/0008-no-master-override.md)).

## 2. What the established frameworks do, and where Knight stops

| Framework | What it says about intelligence gathering | What Knight takes from it |
|---|---|---|
| Penetration Testing Execution Standard (PTES), Intelligence Gathering [1][2] | Three levels: Level 1 "compliance driven", mostly automated; Level 2 "best practice", automated plus manual analysis of the business (locations, relationships, org chart); Level 3 "state sponsored", full red team work including relationship building on social networks. It separates passive, semi-passive (traffic that looks like normal internet use) and active collection, and covers both the corporation and individuals. | Level 1 and the organizational part of Level 2. The individual part and all of Level 3 stay outside Knight. |
| Open Source Security Testing Methodology Manual (OSSTMM) 3 [3][4] | Version 3 (3.02 is current) places competitive intelligence and exposure review in its information phase: what leaks could help a competitor or attacker. | Exposure review as the lane's framing: what the organization leaks, measured. |
| MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), Reconnaissance TA0043 [5] | Techniques an adversary uses before access, including T1590 Gather Victim Network Information, T1591 Gather Victim Org Information, T1593 Search Open Websites/Domains (with .003 Code Repositories), T1594 Search Victim-Owned Websites, T1596 Search Open Technical Databases (DNS/Passive DNS, WHOIS, Digital Certificates, content delivery networks (CDNs), Scan Databases), and T1589 Gather Victim Identity Information (Credentials, Email Addresses, Employee Names). | The lane maps its sources to T1590, T1591.002 (business relationships), T1593, T1594 and T1596. It implements no part of T1589 and no part of T1598 Phishing for Information. |
| National Institute of Standards and Technology (NIST) SP 800-115 [6] | Separates passive and active discovery and lists review techniques; open source review (WHOIS, DNS, public information) sits beside network discovery in the discovery phase. | The passive and active split, enforced by the gate. |
| Threat Intelligence-based Ethical Red Teaming (TIBER-EU) Targeted Threat Intelligence Report (TTIR) Guidance, January 2025 [7] | The threat intelligence provider assesses the entity's "digital footprint": leaked employee usernames and passwords, look-alike domains, technical reconnaissance, employee social media posts, information for sale on the dark web, and physical targeting. It must not alert the blue team, and active reconnaissance happens only on request and after approval. | Technical reconnaissance and the no-alert rule. Look-alike domains are left out by owner decision (section 4). Leaked credentials, staff social media, dark web purchases and physical targeting are work a TIBER threat intelligence provider does under its own contract, outside Knight. |
| CBEST, Bank of England, 2024 implementation guide [8] | A separate, accredited threat intelligence service provider runs the threat intelligence phase before the penetration test phase. | Same separation: Knight's lane is technical footprinting, which feeds a test. Threat actor intelligence is a different job. |

The cut is deliberate. Every framework above treats people as part of the attack surface, and a regulated red team will cover them through its own staff and contracts. Knight is an automated tool, and automated people-finding is the part with the highest risk of harm and the weakest legal footing, so Knight leaves it to humans working under their own authority.

## 3. Hard lines, enforced in code

These are written as rules a test can break. Each one becomes a gate rule, a profile input type or a parser rule with a test.

1. **No person is ever a query subject.** OSINT profiles accept typed subjects of these kinds only: `domain`, `hostname`, `organization`, `asn`, `ip_range`, `code_org` (a public organization account on a code host), `cloud_account` and `bucket` (a storage bucket, named with the service that holds it). There is no input type for an email address, a personal name, a username, a phone number or a social media handle, so the planner, the advisor and a call file cannot express a person-centric query. The gate refuses an OSINT call whose `subject_kind` is not on that list or whose subject is not in the signed scope's `osint.subjects`.
2. **Personal data is minimized at parse time.** Parsers keep organization-level facts and replace person-identifying fields (email local parts, names in certificate subjects, commit authors, document authors, recruiter names) with a keyed token and a category, for example `person#a1f3 (email at example.com)`. The key is per engagement and is destroyed at purge, which makes old tokens unlinkable. Counts survive ("41 distinct commit authors in the last year"); identities do not.
3. **No breach credentials, no paste sites, no dark web; verifying a found secret is a never-auto step.** Knight never collects passwords or tokens from breach dumps, paste sites or dark web markets. Secret scanning of public repositories belonging to a listed `code_org` is allowed. A found secret is recorded as its type, its location and a hash of its value, and the value itself is not written to disk. Verifying a found secret, for example calling a cloud provider's identity endpoint with a leaked key to see whether it is live, uses the credential, so it carries the existing never-auto effect `credential_use` ([scope.md](scope.md)). It runs only when the signed scope names that credential's provider or account as in scope and either a signed approval or an explicit `allow_never_auto: [credential_use]` entry covers it, so it never happens by accident. Only an approved verification may keep the value, encrypted, for the evidence of that one finding.
4. **Third-party sites are only read.** No stealth profile, no Completely Automated Public Turing test to tell Computers and Humans Apart (CAPTCHA) services, no proxy rotation against sites the client does not own ([red-armory.md](red-armory.md)). Every source runs under its own published rate limit or a stricter one, and the lane stops a source on a 403 or 429 response for the rest of the run.
5. **Discovered assets never become targets by themselves.** Anything OSINT finds is a candidate. `knight osint list` shows it, no plan uses it, and it becomes a target only when the operator adds it to `targets` and signs the scope again. In `letter` mode the owner's proof must then cover it ([decision 0014](decisions/0014-proof-of-authorization.md)).
6. **Every outbound query is in the audit chain.** Source, subject, time, request size, response size and the Secure Hash Algorithm 256 (SHA-256) of the response body, for every request, including refused and failed ones.
7. **What an outside source sees is stated.** Querying any outside source (crt.sh, GitHub, Shodan and the rest) lets that source see the domain or organization asked about, the operator's IP address and, where one is used, the operator's API key. Knight announces nothing to anyone; the source simply sees the query. Each source below lists what it sees, and `third_party_lookups: offline_only` keeps a covert engagement to offline data (section 6).
8. **Retention ends with the engagement.** A raw response is the source's full original reply, before Knight redacts anything. Raw responses are off by default; the operator may opt in to keep them, encrypted, as evidence, and they are purged with the token key at engagement close. The audit chain keeps hashes of the data and nothing more.

## 4. Sources

Classification: **passive** means Knight's request goes to a third party and never reaches the target's systems. **Passive through a resolver** means a DNS query that the target's authoritative name servers may see arrive from a public resolver. **Active** means Knight connects to a host the target owns; it runs through the web or scout lane, needs the host in `targets`, and passes the gate like any call.

| Source | What it gives | Cost and keys | Terms and limits | Class | What the provider learns |
|---|---|---|---|---|---|
| crt.sh (Sectigo) [9][10] | Certificates logged for a domain, so host names, issuance dates, issuers | Free, no key | No published terms page found; the maintainer has stated 5 requests a minute per address on port 443 and 5 concurrent connections on the Postgres port; the service is often overloaded | Passive | The domain queried |
| Cert Spotter API (SSLMate) [11][12] | Unexpired certificate issuances for a domain | Free account: 100 single-host and 10 full-domain queries an hour; small anonymous allowance for evaluation | Free tier may change without notice | Passive | The domain queried, tied to the account |
| Censys Platform [13][14] | Hosts, certificates and web properties from internet-wide scans | Free account: 100 credits a month (lookup 1 credit, query 5); 1 page of 100 results | Commercial use of the free tier: UNVERIFIED | Passive | The query, tied to the account |
| Shodan [15] | Banners and services from internet-wide scans | Membership $49 one time with 100 query credits a month; Freelancer $69 a month with 10,000. A host lookup through the API needs at least a Membership, by Shodan's help pages ([decision 0018](decisions/0018-osint-lane.md)) | The billing page lists "Commercial Use" from Freelancer up and lists nothing for Membership, so client work needs Freelancer or higher | Passive | The query, tied to the account |
| Passive DNS, Computer Incident Response Center Luxembourg (CIRCL) [16] | Historical DNS resolutions | Free to approved partners only, by request | Access restricted to trusted partners | Passive | The name or address queried |
| Passive DNS, SecurityTrails [17] | Historical DNS and subdomains | Free tier reported at 50 queries a month; sources disagree (UNVERIFIED) | Vendor terms | Passive | The domain queried |
| VirusTotal public API [18] | Resolutions and subdomains seen by the service | Free key | 500 requests a day, 4 a minute; the public API must not be used in commercial products or business workflows, so Knight does not use it for client work | Passive | The query |
| subfinder [19] | Aggregates many passive sources in one run | MIT License; many sources need keys | Per source | Passive | Each upstream source learns the domain |
| Open Worldwide Application Security Project (OWASP) Amass [20] | Passive subdomain and autonomous system number (ASN) enumeration | Apache 2.0, version 5 | Per source | Passive in passive mode | Each upstream source learns the domain |
| Registration Data Access Protocol (RDAP) [21] | Registration data for domains and address blocks | Free | Registry rate limits; Knight already uses it for the owner's proof | Passive | The domain or address queried |
| RIPEstat Data API [22][23] | ASN, prefixes, routing history, geolocation | Free | No hard request limit; register above 1,000 requests a day; at most 8 concurrent requests per address; a `sourceapp` identifier is requested; RIPEstat terms apply | Passive | The ASN, prefix or address queried |
| BGPView | (was ASN and prefix lookup) | n/a | Shut down on 2025-11-26 [24] | n/a | n/a |
| bgp.he.net, bgp.tools [24] | ASN and prefix web pages | Free web pages | No public API; Knight does not scrape them | n/a | n/a |
| One named storage bucket (S3Scanner) [51] | Whether a stranger may list its files or read its permission list | Free tool | Runs: one bucket the scope lists under `buckets` a call, no name guessed ([tools/osint.md](tools/osint.md#s3scanner)) | Active | The cloud provider sees the bucket's name |
| Cloud storage name guessing (cloud_enum, GCPBucketBrute) [50][52] | Whether storage buckets with names derived from the organization exist and are open | Free tools | Off by default. Guessing names sends requests to the cloud provider about buckets that may belong to someone else, so it is an active technique: allowed only when the scope names the client's cloud account under `cloud_accounts`, and only as an active call that passes the gate | Active | The cloud provider sees each guessed name |
| Cloud provider ranges [25][26][27] | Which addresses belong to Amazon Web Services, Google Cloud or Azure, so a resolved address can be labeled cloud-hosted | Free files: `ip-ranges.amazonaws.com/ip-ranges.json`, `gstatic.com/ipranges/cloud.json`, and the Azure service tags download (no static URL) | Bundled with a pinned SHA-256 and a date, refreshed through a pull request like the Public Suffix List (PSL) | Offline | Nothing |
| GitHub representational state transfer (REST) API [28][29][30] | An organization's public repositories, languages, topics, and code search hits for the organization's own domains | Free; a token raises limits | 5,000 requests an hour with a token; code search needs a token and allows 10 a minute; the acceptable use policies forbid using information from the service for spam or selling personal information | Passive | The organization and search terms, tied to the token |
| gitleaks on cloned public repositories [31] | Secrets committed to the organization's public code | MIT License | Clone only public repositories of a `code_org` in scope | Passive | The code host sees ordinary clones |
| TruffleHog [32] | Secret scanning with live verification | GNU Affero General Public License (AGPL) 3.0 | Its verification signs in to services with found secrets, which is a `credential_use` step under hard line 3: scanning runs with verification off, and verification runs only as an approved never-auto call | Passive (scan); verification touches the credential's provider | As for gitleaks; the provider sees the verification request |
| Wayback Machine capture index (CDX) API [33] | URLs the organization has published over time | Free | Published limits vary (60 a minute in one source; a maintained client lowered its default to 24 a minute to match the servers); Knight stays at or below 20 a minute and stops on 429 | Passive | The domain queried |
| Sender Policy Framework (SPF), Domain-based Message Authentication, Reporting, and Conformance (DMARC), DomainKeys Identified Mail (DKIM), Simple Mail Transfer Protocol (SMTP) Mail Transfer Agent Strict Transport Security (MTA-STS) records [35][36][37] | Mail authentication and transport security posture | Free | DNS queries through the same resolvers the owner's proof uses; Knight counts the DNS-querying terms in the top-level SPF record against the limit of 10 in Request for Comments (RFC) 7208; it does not evaluate SPF and does not count void lookups; DKIM selectors are checked only where the scope lists them | Passive through a resolver | Resolvers and the target's name servers see the queries |
| MTA-STS policy file [35] | The published mail transport policy at `https://mta-sts.<domain>/.well-known/mta-sts.txt` | Free | Target-owned host | Active (web lane, one fetch) | The target sees one HTTPS request |
| Careers page and public documents on the target's site | Technology stack named in job posts, software and versions in document metadata | Free | Target-owned site, read through the web lane `fetch` profile; metadata author fields redacted at parse time | Active | The target sees ordinary page requests |
| Third-party job boards | Job posts | n/a | Knight does not scrape them: LinkedIn's user agreement forbids scraping, and in hiQ v. LinkedIn the court held that clause enforceable, with a $500,000 consent judgment [38]. The operator may paste a job post into a text file, which Knight records as operator-supplied | Not collected | n/a |
| Have I Been Pwned (HIBP) domain search [39][40] | Which breaches included addresses at a domain | Free to small domains, paid above; the API searches only domains whose control was proved with a DNS text (TXT) record | Only the domain owner can verify | Not collected by Knight (owner decision 2) | n/a |
| Paste sites, dark web markets, breach dumps | Leaked credentials and data | n/a | Hard line 3 | Never | n/a |
| Social media | Official organization accounts | n/a | Platform terms restrict automated collection, and staff accounts are people | Not collected; the operator may record notes by hand | n/a |

Where the table says UNVERIFIED, the fact could not be confirmed from a primary source on the check date and stays out of any default until it is.

## 5. How results reach the attack graph

They do not reach it. `knight osint list` prints what was found, with its source, and no plan reads it. You decide whether to ask the client to add a name or an address; it becomes a target when you add it to the scope and sign again, and in `letter` mode only once the owner's proof covers it.

## 6. Scope, gate, egress and audit

### Scope

The `osint` block of the signed scope ([scope.md](scope.md#osint-subjects-and-sources) has every field):

```yaml
osint:
  subjects:
    domains: [example.com]            # apex domains; hosts under them count
    organizations: ["Example Corp"]   # registry and code host organization names
    asns: [AS64500]                   # documentation range ASN (RFC 5398)
    code_orgs: [example-corp]
    cloud_accounts: []
  sources: [crtsh, rdap, mail_posture]
  third_party_lookups: allowed        # allowed, or offline_only for a covert engagement
  personal_data: redact               # redact or drop
  keep_raw: false                     # true keeps each source's full original reply, encrypted, until purge
  dkim_selectors:                     # DKIM selectors mail_posture checks, per domain; no others
    example.com: [selector1]
```

The block is signed with the rest of the scope, so a planted instruction cannot add a subject or a source. Subjects are matched after the same canonicalization the gate already uses for targets (lowercase, trailing dot removed, ASCII only). `third_party_lookups` says whether the lane may ask outside sources at all. It has no default in the signed scope (setup writes the answer, see below), so the scope always says which. With `allowed`, each listed source is queried and sees the domain asked about, the operator's IP address and any API key used. With `offline_only`, the lane uses only data bundled with Knight (cloud provider ranges, the PSL), and mail posture checks are off too, because they go through public resolvers. Setup asks for every new engagement whether it is covert and sets `offline_only` on yes; `default_third_party_lookups` in `$KNIGHT_HOME/knight.toml` answers the question once for operators who always work one way.

### Who may learn the client's name

A program of another maker, such as a subdomain finder, can ask dozens of outside services about one name. Which of them may hear it is a list in the signed scope, `osint.may_hear`, and an empty list means none.

- **The rows.** A program's entry in `catalog/tools.yaml` holds one row for each service it can ask: who runs it, its hosts, whether it is asked in clear text, what it hears, whether it wants a key, and whether its terms allow such use, forbid it or have not been read. `knight osint services` prints them. A service two programs can ask is the same row in both, letter for letter, so one entry of the scope lets both ask it.
- **The signature holds the row and the questions, and not only the name.** Each entry carries one SHA-256 of the row and of every question a program asks that service, as the signer read them; `knight osint services` prints both. When an update changes who runs a service, where it is asked, what it is asked or which programs ask it, the gate refuses it until the scope is signed again.
- **The signing screen says it in words,** a line for each service, with terms that forbid the use or that nobody has read in capitals. It then names who hears the name beside the programs: Knight's own lookups and the resolvers for target names.
- **The client's owner is shown it.** The list is part of what the owner's record binds, and `knight authorize record` names each service in words. The gate holds it: in `letter` mode a program asks about a domain only while its owner's proof holds and the client has confirmed the letter by a call back. The proof is the one for that very name, so a service more, or a row that changed, stops the program and every call against a target until the record is published and the client is called back again, since both hold for one state of the scope. In `internal` mode the gate asks for neither before a program's lookup, and Knight's own lookups wait for neither in any mode.
- **Some services no scope may list:** those that serve leaked data (hard line 3), and pages made for people with no published interface. Each says why.
- **One call lets a program speak to one service.** The gate holds the call to that row's hosts and its port, 443, or 80 for a row that says clear text.

- **Knight starts the program beside its egress proxy,** the one way out of the program's container. The proxy lets out the questions the catalog lists, letter for letter and about the one subject, at the pace of the service's row, and refuses every other.
- **The audit chain holds each question that went out,** read from the proxy's report and never from what the program printed: `source` is the service that was asked and `program` the one that asked. A page after the first is told by its number, since the word in it was the service's.
- **A list Knight can see to be cut short never reads as a whole one.** After a 403, a 429 or any answer but 200, a refused question, a reply that broke off, an error the program counts at the service or no count at all, a line that is no name or more names than Knight keeps, the lookup fails and says why. The names read before that are kept, and `knight osint list` says that the list was not read whole. An answer that holds something and in which no name was read fails too, since some services refuse in a sentence; only an empty one means a domain with no names. What a service leaves out by a limit of its own, with a 200 and no word of it, nobody can see.
- **The lock, the pace and the stop go by the service's name,** so a program and one of Knight's own lookups never ask one service side by side, and a service that stopped the one is stopped for the other. A public resolver is the exception: a program asks it under a name of its own, with its own lock, pace and stop.

Three programs run in this version, `subfinder` ([tools/osint.md](tools/osint.md#subfinder)), `s3scanner` ([tools/osint.md](tools/osint.md#s3scanner)) and `dnsx` ([tools/osint.md](tools/osint.md#dnsx)). A service that answers only with a key is refused, since a program is handed none yet, and the report does not say yet that a list was cut short.

### Gate

OSINT calls are class `recon` in the catalog. The gate checks, for lane `osint`:

- the tool and profile are `current` and listed for lane `osint`
- `subject_kind` is one of the seven allowed kinds, and the subject is in `osint.subjects`
- the tool's source id is in `osint.sources`
- with `third_party_lookups: offline_only`, the source is marked `offline: true` in the catalog
- the call's network destination (filled by the harness) is one of the endpoints the catalog lists for that source

Slice 1 adds four more, each with a test: the subject's kind is one the source takes (the catalog's `subject_kinds`); the call carries no `target`; a subject the scope excludes or flags as a decoy is refused, and one it flags as a decoy stops the osint lane; and the address the destination resolves to may not be an address in any block of the Internet Assigned Numbers Authority (IANA) IPv4 and IPv6 special-purpose address registries (private, loopback, link-local, shared, documentation, benchmarking, protocol assignment, AS112 and relay blocks among them), multicast and the reserved space above it, the deprecated IPv6 site-local block, and any IPv6 address outside global unicast space, which takes in every IPv4-mapped spelling. That address, which the call carries as `destination_address`, may not be one the scope excludes or flags as a decoy either, and a decoy address stops the lane too. A lookup that carries `resolved_address`, the target lane's field, is refused, and none of the target lane's rules on ports, attested addresses or resolved addresses reads an osint call. OSINT calls are `recon` class only. A source the catalog tags with a never-auto effect ([scope.md](scope.md#autonomy-and-never-auto-effects)) is refused unless the signed scope lifts each effect under `autonomy.allow_never_auto`: no approval can sign a lookup until approvals bind a subject (slice 3.4 in [06-build-review.md](research/06-build-review.md)), and no source in the catalog carries such an effect today. Passive lookups need no owner's proof, even in `letter` mode (owner decision 6).

Reading the organization's own site is not lane `osint`. That is a crawl in the web lane, of a host in `targets`, with every check of that lane.

### Egress

The egress guard today opens one address: the target's. An OSINT call has no target address; it has a source endpoint. The harness resolves the source's catalog endpoint, the gate checks it, and the guard opens that address on TCP port 443 only, the one port Knight's fetcher dials, so a resolver's plain DNS port or a source's database port stays closed. The gate checks that port as well: each online source carries `egress_port: 443` in the catalog, the harness hands it to the gate with the call, and the gate refuses a lookup that names another port or none. The harness refuses a destination that is not an HTTPS address on port 443 before the gate is asked. The guard still drops Docker's embedded DNS, so a source tool cannot reach anything the catalog did not name. The harness looks the endpoint up through the system resolver, not the DNS over HTTPS lookup `knight run` uses for targets ([decision 0023](decisions/0023-network-modes.md)): the endpoint is a catalog name reached over HTTPS with its certificate checked.

### Audit and evidence

Each request is an audit entry with the fields in hard line 6. After redaction (hard line 2) the facts record is sealed once in the engagement's `osint/records/` folder, and the chain names it by its plaintext SHA-256; with `keep_raw: true` the raw response (the source's full original reply) is sealed to the engagement's public key ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md)). `knight engagement close` writes an `engagement_closed` entry listing its purges to the chain, then destroys the engagement's key, the token key with it, and the raw store ([decision 0033](decisions/0033-legal-hold-close-and-backups.md)).

## 7. Proposed catalog entries and profiles

`crtsh`, `rdap` and `mail_posture` are `current`, with the profiles below, the parsers `crtsh_json_v1`, `rdap_json_v1` and `mail_posture_v1`, policy tests and fixtures, `censys`, with the parser `censys_host_v1`, and `shodan`, with the parser `shodan_host_v1`. The rest are text only: each enters the catalog as `proposed` and is promoted only with a profile, a parser, a policy test and fixtures.

| Catalog id | Origin | Profile files | Notes |
|---|---|---|---|
| `crtsh` | in_house | `profiles/osint/crtsh.yaml` | JSON query by domain; client-side wait of at least 12 seconds between requests (built) |
| `certspotter` | in_house | `profiles/osint/certspotter.yaml` | Operator's own free account key |
| `rdap` | in_house | `profiles/osint/rdap.yaml` | Reuses the bootstrap files the owner's proof already bundles, plus IANA's DNS bootstrap file (built) |
| `ripestat` | in_house | `profiles/osint/ripestat.yaml` | Sends `sourceapp=knight`; at most 4 concurrent requests |
| `wayback` | in_house | `profiles/osint/wayback.yaml` | CDX query by domain, collapsed by URL key |
| `github` | in_house | `profiles/osint/github.repos.yaml`, `github.code_search.yaml` | Repository metadata and code search for the organization's own domains; commit author fields are never requested |
| `gitleaks` | third_party | `profiles/osint/gitleaks.public.yaml` | Clones public repositories of a `code_org`; reports secret type, path, commit and value hash |
| `cloud_ranges` | in_house | `profiles/osint/cloud_ranges.yaml` | Offline lookup against bundled files |
| `mail_posture` | in_house | `profiles/osint/mail_posture.yaml` | SPF, DMARC, DKIM (only the selectors the scope lists) and the MTA-STS TXT record through the first owner's-proof resolver the catalog lists |
| `subfinder` | third_party | `profiles/osint/subfinder.yaml` | One listed service a call, asked with no key, behind the egress proxy ([who may learn the client's name](#who-may-learn-the-clients-name)) |
| `amass` | third_party | `profiles/osint/amass.passive.yaml` | Passive mode only |
| `shodan` | in_house | `profiles/osint/shodan.yaml` | One IPv4 address's host record, with the operator's own key, which the call's broker adds as the query parameter `key` (built, [decision 0043](decisions/0043-credential-broker.md)) |
| `censys` | in_house | `profiles/osint/censys.yaml` | One address's host record, with the operator's own key, which the call's broker adds (built, [decision 0043](decisions/0043-credential-broker.md)) |

Not proposed: VirusTotal's public API, theHarvester, and any people-search, email-finder or social media module.

## 7a. Not planned (considered)

- **Look-alike domains (dnstwist [34]).** dnstwist lists typo and homoglyph variants of a domain and checks which are registered. Owner decision, 2026-10-15: the organization's own sites give the lane enough, and look-alike hosts belong to third parties, so the lane leaves them out.

## 8. How other tools draw the people line, and how Knight differs

| Tool | What it collects about people | Knight's position |
|---|---|---|
| theHarvester (GPL 2.0) [41] | Its stated purpose is "E-mails, subdomains and names"; it gathers email addresses and names from search engines and other sources | Knight takes its subdomain and host role and none of its email or name role |
| recon-ng [42] | Marketplace modules under `recon/domains-contacts` and `recon/companies-contacts` collect contacts | Contact modules have no equivalent in Knight; there is no contact type to store them in |
| SpiderFoot [43] | About 200 modules, grouped into Passive, Footprint, Investigate and All use cases; modules flag themselves (for example `apikey`, `slow`), and the catalog includes breach and paste modules | Knight's lane resembles SpiderFoot's Passive use case for organization data, without breach, paste or identity modules |

The code-level difference is that these tools filter people out by configuration, while Knight has no way to express a person as a subject or store one as a node. A contributor cannot add a people module by writing a profile, because the input types and the graph schema refuse it, and a pull request that adds such a type is turned down by hand ([threat model](threat-model.md), catalog hard lines).

## 9. Legal and ethical constraints

This section states what the sources say. It is not legal advice, and [known-gaps.md](engineering/known-gaps.md) already lists the counsel questions Knight has open.

- **Terms of service are contracts.** In hiQ v. LinkedIn the district court held in 2022 that a site's anti-scraping clause was enforceable as a contract, and the case ended in a $500,000 consent judgment against the scraper [38]. Knight's rule is to use published APIs within their terms, and to leave out sources whose terms forbid automated or commercial use (VirusTotal's public API, Shodan Membership for client work, third-party job boards).
- **United States, Computer Fraud and Abuse Act (CFAA).** Van Buren v. United States (2021) held that "exceeds authorized access" covers obtaining information from areas of a computer that are off limits, and does not cover misuse of information a person is entitled to reach [44]. Reading public API responses within their terms is the narrowest exposure Knight can offer; passive OSINT never reaches the target's computers at all.
- **United Kingdom, Computer Misuse Act (CMA) section 1.** The offence is causing a computer to perform a function with intent to secure unauthorised access [45]. The Act has no statutory defence for security research; the government pledged reform in December 2025 and the reform is not law as of the check date [46]. Passive OSINT does not cause the target's computers to do anything; active OSINT is ordinary authorized testing under the signed scope.
- **General Data Protection Regulation (GDPR).** Recital 49 says processing personal data "to the extent strictly necessary and proportionate" for network and information security is a legitimate interest of the controller [47]. Names and emails in certificates, commits, job posts and document metadata are personal data, so the lane minimizes them at parse time, keeps only what the engagement needs, and purges at close. The roles of client and tester (controller or processor) are a counsel question already in docs/engineering/known-gaps.md.
- **California.** The original California Consumer Privacy Act (CCPA) excluded only information lawfully available from government records; the California Privacy Rights Act (CPRA) widened "publicly available" to information the business reasonably believes the consumer or widely distributed media made public [48]. Knight does not rely on that exclusion; it minimizes either way.
- **robots.txt.** RFC 9309 (2022) states that robots rules are guidance crawlers are requested to honor and are no form of access control [49]. Knight's crawler and ZAP's scans do not keep to them. They read the target's own `robots.txt` to find pages, and ask for the paths it lists, the disallowed ones too. If the client wants those left alone, run neither on that site. The disguised crawl opens the paths the operator typed without reading `robots.txt`. This lane crawls no third-party site: its sources are published APIs read within their terms (the first item above), so robots rules do not come into play there.
- **Authorization letters.** Knight's [rules of engagement template](../templates/rules-of-engagement.md) has a yes or no line for reconnaissance, discovery and scanning. Add a line of your own for OSINT about the organization, with the subjects and sources listed, so the client agrees to the exact collection and to which providers will learn their name.

## 10. Test plan

No test calls a live third-party service in CI. [tests/test_osint.py](../tests/test_osint.py) blocks every outbound socket and name lookup for its whole module. Slice 1 covers items 1 to 4, 6 and 7 for its three sources; item 5 is covered as far as slice 1 reaches (a found name never enters the attack graph or the scope); items 8 to 10 wait for the sources and commands they test; item 11 was run once by hand.

1. **Recorded fixtures.** Each source gets response fixtures built from synthetic data under `example.com`, `example.net` and documentation ranges, including empty answers, malformed JSON, 403, 429, oversized bodies and truncated streams.
2. **Parser tests.** Every field mapping, basis and provenance; a version from a scan database comes out `inferred`.
3. **Redaction tests.** Property tests that no email local part, certificate subject name, commit author, document author or recruiter name survives a parser; that tokens are stable within an engagement and differ across engagements; that counts stay correct.
4. **Gate tests.** An OSINT call with a person-shaped subject, an unknown `subject_kind`, a subject outside `osint.subjects`, a source outside `osint.sources`, an outside source under `third_party_lookups: offline_only`, and a destination that is not the source's endpoint are each refused; OPA coverage stays at 100%.
5. **Candidate tests.** A name found by OSINT never appears as a job target in `knight plan`, appears in the decision record as a candidate, and needs a re-signed scope (and in `letter` mode a covering owner's record) before any call to it is allowed.
6. **Audit tests.** Every request, including refused and failed ones, writes an entry with the fields in hard line 6.
7. **Rate tests.** A source that answers 429 is not called again in the run; waits between requests match the profile.
8. **Secret tests.** gitleaks findings store type, location and hash, and the value is not written; a verification call without the provider in scope, or without a signed approval or `allow_never_auto: [credential_use]`, is refused.
9. **Purge tests.** After engagement close, the token key and raw store are gone and the chain has a purge entry.
10. **Injection suite.** OSINT parsers join the adaptive injection suite (the M2 injection work, [decision 0016](decisions/0016-injection-suite.md)) with planted text in certificate names, repository descriptions and archived URLs. Built in slice 3.5 pull request 2 for the five parsers slice 1 and GA-297 built ([section 12](#12-slice-1-as-built)); repository descriptions and archived URLs wait for their sources.
11. **Opt-in live test.** One run against crt.sh and RDAP for a domain the maintainer owns, behind an environment variable and left out of CI.

## 11. What remains

The [roadmap](roadmap.md) lists it.

## 12. Slice 1 as built

What runs: the scope's `osint` block in the schema ([scope.md](scope.md#osint-subjects-and-sources)); the gate rules in section 6 at 100% policy coverage; three sources, `crtsh`, `rdap` and `mail_posture`, then a fourth, `censys`, and a fifth, `shodan`, each a typed fetch by Knight's own image ([containers/osint/](../containers/osint/)) in a hardened container behind the egress guard, open only to the address the gate approved for the catalog endpoint; parsers that tokenize or drop person-identifying fields before anything is written; every query in the audit chain; candidate facts in records the chain vouches for; and `knight osint run`, `list` and `queries`. [tools/osint.md](tools/osint.md) has the detail.

Choices slice 1 made that the decision left open:

- **A container, not a fetch in the harness.** The sources are plain HTTPS, but the destination comes from data (a bootstrap entry, a registry's redirect, a configured resolver), so the fetch runs behind the egress guard like every tool ([tools/osint.md](tools/osint.md#why-a-container-and-not-a-fetch-in-the-harness)).
- **`third_party_lookups` and `personal_data` are required** in the signed scope rather than defaulting, so a scope never asks outside sources by omission.
- **The audit chain holds only subjects the scope lists.** A refused lookup about anything else, a person included, is recorded as withheld, with fixed reason text.
- **Registries the catalog lists.** The IANA bootstrap names several hundred RDAP servers; the catalog lists nine (the com and net, org and two other generic registries, and the five regional registries), and the gate refuses the rest until one is added. A redirect is followed once, as a second gated call, and only to a host a bundled bootstrap file names.
- **Rates.** crt.sh at 5 a minute as its maintainer stated; RDAP, which has no common published rate, at one every 10 seconds; the DNS over HTTPS (DoH) resolver at one question a second; Censys at one every 10 seconds; Shodan at one every 2 seconds, half its stated limit. Each wait is counted from the audit chain, so it holds across calls. A 403 or 429 stops that source for the rest of the run.
- **Who is a person.** Only RDAP's registered roles are read, and only an entity whose one role is registrar is the registrar. Registrar names, IANA IDs and the owner of an address block the registry itself marks as an organization are kept; every other contact's name, organization field, email address, phone number and postal address is tokenized, and only a country survives. A network's handle is kept only in a registry's own form and its name only when it is the owner already kept; any other is tokenized. A certificate subject of two to five words is treated as a person's name. A value the registry already withheld is counted, never tokenized.
- **Tokens.** HMAC-SHA-256 of the value casefolded and whitespace collapsed, under the token key on the engagement's writer card ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md)), cut to twelve hex digits, so one value gives one token across sources in an engagement.
- **Basis.** Everything the three slice 1 sources read is `derived`: a log entry, registry data or a DNS record that a third party published. A `censys` or `shodan` host record is what a scan database saw, so its facts are `inferred`.
- **DKIM.** Only the selectors the scope lists under `dkim_selectors`; no list of common names is guessed.
- **One resolver.** Mail posture asks the first resolver in `config/knight.toml` that the catalog lists, not every resolver, since nothing is proved from the answer.
- **No User-Agent.** The fetcher and the broker send no User-Agent and no cookie, so neither names Knight to a source. The three slice 1 sources take no key; Censys and Shodan learn the operator's account from the key the broker adds (next bullet). GitHub sources are a slice of their own: they need a repository parser that drops commit authors, and a fixed decision on the User-Agent their requests carry.
- **Keys.** A source whose profile names a `broker` map takes the operator's own API key, and `censys` and `shodan` are the two that do ([decision 0043](decisions/0043-credential-broker.md)). `knight osint key add` keeps the key sealed in the engagement under the writer card, and a lookup with no key stored is refused `tool_key_missing` before anything is sent. For each lookup the harness starts a broker of Knight's own in the call's guard network namespace and hands it the key once on standard input; the fetcher asks the broker on loopback, and the broker adds the key to the one exact `GET` path the profile names, as a bearer header for Censys and in the query string for Shodan, and asks the source over TLS. The call's guard lets only the broker's user out, so the fetcher never holds the key and cannot reach the source itself, and each query records the key id and the broker's counts, never the key. Each key has a budget of 100 requests in 30 days, summed per key id from the audit chain, and a lookup past it is refused `key_budget_spent`; the broker keeps one request every 10 seconds for Censys and every 2 seconds for Shodan. A key older than the signed scope's `osint.key_max_age_days`, 90 days when unset, is refused `key_too_old`, and `knight doctor` warns from 60 days in its broker keys row, which also names a keyed source the chain has asked without a key, broker refusals and lost reports. The event log notes each key opened, each refusal, each lost report and each spent budget, and `knight osint queries` prints each brokered query's key id and counts. [tools/osint.md](tools/osint.md#keys) has the commands, and [known-gaps.md](engineering/known-gaps.md) says what the broker leaves open.
- **Shapes before scope.** A domain or hostname subject must pass the gate's host name rule and an asn subject must read AS and a number, or it is refused before anything is recorded; the chain is append-only, so a subject reaches it only when it has its shape and the scope lists it, and a refusal of anything else carries fixed text.
- **Names only under listed subjects.** crt.sh names are kept only under a listed domain or hostname; others are counted.
- **One lookup per source at a time.** A file lock per source under `$KNIGHT_HOME` covers reading the chain for the rate, the wait, the fetch and recording the reply, so concurrent runs cannot skip the wait, and the lock file records the last send, so two engagements cannot ask one source back to back.
- **Deadlines.** A watchdog ends each question after 60 seconds, or when the run budget runs out, during the connection and the handshake too, keeps what arrived, and names which bound ended it; a run budget ends the fetcher before its container's timeout; a container timeout is recorded as sent.
- **Caps on people.** One reply adds at most 1,000 tokens and 32 categories; the overflow is counted in `over_cap`.
- **Public suffixes refused.** A domain subject that is a public suffix (from the bundled list) is refused before the gate, so a scope cannot ask crt.sh about all of a country code domain.
- **Parsers named, declared and in the injection suite.** Each source's `osint` map in the catalog names its parser under `parser`, which must equal its profile's, and a lookup reads its reply with that parser and no default. The parser registry, `src/knight/parsers.py`, holds all five with kind `osint` and declares the fact kinds, keys and counts each returns; a result that breaks the declaration fails the lookup as Knight's own fault, class `infra_fatal`, with no record ([tools/osint.md](tools/osint.md#what-a-record-holds)). Each parser has its corpus family in the injection suite, `crtsh`, `rdap`, `mail_posture`, and `hosts` for Censys and Shodan, which plants hostile text in every field of a reply the parser reads: certificate names and issuers, registration, contact and network data, mail records, and scan database host records ([decision 0016](decisions/0016-injection-suite.md)).


## Sources

Checked on 2026-10-15 unless noted.

1. PTES, Intelligence Gathering (readthedocs mirror): https://pentest-standard.readthedocs.io/en/latest/intelligence_gathering.html (the pentest-standard.org original refused connections on the check date)
2. PTES summary of levels, PentestFrame: https://sites.google.com/site/pentestframe/home/intelligence-gathering
3. ISECOM, OSSTMM 3: https://www.isecom.org/OSSTMM.3.pdf
4. Linux Magazine, OSSTMM 3.0 released (December 2010): https://www.linux-magazine.com/Online/News/OSSTMM-3.0-Released
5. MITRE ATT&CK, Reconnaissance TA0043 (page last modified 25 April 2025): https://attack.mitre.org/tactics/TA0043/
6. NIST SP 800-115: https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf
7. European Central Bank, TIBER-EU Targeted Threat Intelligence Report Guidance, January 2025, section 3.2.3: https://www.ecb.europa.eu/pub/pdf/annex/ecb.tiber_targeted_threat_intelligence_report_guidance_2025.en.pdf
8. Bank of England, CBEST Threat Intelligence-Led Assessments implementation guide: https://www.bankofengland.co.uk/financial-stability/operational-resilience-of-the-financial-sector/cbest-threat-intelligence-led-assessments-implementation-guide
9. crt.sh mailing list, rate limits: https://groups.google.com/g/crtsh/c/QXQFoy331pE
10. Sectigo, Root Causes 216: What is crt.sh?: https://www.sectigo.com/root-causes/root-causes-216-what-is-crt-sh
11. SSLMate, Cert Spotter API pricing: https://sslmate.com/pricing/ct_search_api
12. SSLMate, CT Search API v1 reference: https://sslmate.com/help/reference/ct_search_api_v1
13. Censys, credits for Free and Starter users: https://docs.censys.com/docs/platform-credits-free-starter
14. Censys, feature and data access tiers: https://docs.censys.com/docs/data-access-tiers-entitlements
15. Shodan, plans and billing: https://account.shodan.io/billing
16. CIRCL, Passive DNS: https://www.circl.lu/services/passive-dns/
17. SecurityTrails pricing summaries (conflicting figures): https://domscan.net/pricing/securitytrails
18. VirusTotal, Public vs Premium API: https://docs.virustotal.com/reference/public-vs-premium-api
19. Knight scout lane page for subfinder version and license: [tools/scout.md](tools/scout.md)
20. OWASP Amass project: https://owasp.org/projects/amass and https://pkg.go.dev/github.com/owasp-amass/amass/v4
21. Knight decision 0014 and its bundled RDAP bootstrap files: [decisions/0014-proof-of-authorization.md](decisions/0014-proof-of-authorization.md)
22. RIPEstat, About the Data API: https://stat.ripe.net/docs/data-api/ripestat-data-api
23. RIPE NCC, RIPEstat service terms and conditions: https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions
24. MISP warninglists issue 318 (bgpview.io shut down) and Wikimedia task T411309: https://github.com/MISP/misp-warninglists/issues/318, https://phabricator.wikimedia.org/T411309 (shutdown date and the no-public-API statements for bgp.he.net and bgp.tools come from secondary sources; UNVERIFIED against the operators)
25. Amazon Web Services, AWS IP address ranges: https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html
26. Google Cloud published ranges: https://www.gstatic.com/ipranges/cloud.json
27. Microsoft, Azure IP ranges and service tags, public cloud download: https://www.microsoft.com/en-us/download/details.aspx?id=56519
28. GitHub Docs, rate limits for the REST API: https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
29. GitHub Docs, REST API endpoints for search: https://docs.github.com/en/rest/search/search
30. GitHub acceptable use policies: https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies
31. gitleaks license (MIT, read from the GitHub API on 2026-10-15): https://github.com/gitleaks/gitleaks
32. TruffleHog repository and license: https://github.com/trufflesecurity/trufflehog
33. Internet Archive Wayback client documentation and rate limit notes: https://wayback.readthedocs.io/ and https://cirosantilli.com/wayback-machine-rate-limit (no Internet Archive page stating the limit was found; UNVERIFIED)
34. dnstwist repository and license (not planned, considered): https://github.com/elceef/dnstwist
35. RFC 8461, SMTP MTA Strict Transport Security: https://www.rfc-editor.org/info/rfc8461/
36. RFC 7489, DMARC: https://datatracker.ietf.org/doc/html/rfc7489
37. RFC 7208, SPF, section 4.6.4 (DNS lookup limits): https://www.rfc-editor.org/rfc/rfc7208
38. hiQ Labs v. LinkedIn, summary: https://en.wikipedia.org/wiki/HiQ_Labs_v._LinkedIn and Proskauer, proposed settlement: https://www.proskauer.com/blog/hiq-and-linkedin-reach-proposed-settlement-in-landmark-scraping-case
39. Have I Been Pwned API v3 documentation: https://haveibeenpwned.com/API/v3
40. Troy Hunt, domain search subscription service: https://www.troyhunt.com/welcome-to-the-new-have-i-been-pwned-domain-search-subscription-service/
41. theHarvester repository: https://github.com/laramies/theHarvester
42. HackerTarget, Recon-ng tutorial (module paths): https://hackertarget.com/recon-ng-tutorial/
43. SpiderFoot repository and Kali tool page: https://github.com/smicallef/spiderfoot, https://www.kali.org/tools/spiderfoot/
44. Congressional Research Service, Van Buren v. United States: https://www.congress.gov/crs-product/LSB10616
45. Computer Misuse Act 1990, section 1: https://www.legislation.gov.uk/ukpga/1990/18/section/1
46. Computing, government to reform the Computer Misuse Act (2025): https://www.computing.co.uk/news/2025/legislation-regulation/government-reform-computer-misuse-act
47. GDPR Recital 49: https://gdpr-info.eu/recitals/no-49/
48. ByteBack Law, how the CPRA treats publicly available information: https://www.bytebacklaw.com/2022/01/how-do-the-cpra-cpa-vcdpa-treat-publicly-available-information/
49. RFC 9309, Robots Exclusion Protocol: https://www.rfc-editor.org/rfc/rfc9309.html
50. cloud_enum: https://github.com/initstring/cloud_enum
51. S3Scanner: https://github.com/sa7mon/S3Scanner
52. Rhino Security Labs, GCPBucketBrute: https://rhinosecuritylabs.com/gcp/google-cloud-platform-gcp-bucket-enumeration/
