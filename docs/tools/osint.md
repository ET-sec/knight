# osint lane

Status: slice 1 built and tested (M3). Three sources have `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)): `crtsh`, `rdap` and `mail_posture`. Each has a profile under [profiles/osint/](../../profiles/osint/), a parser in [src/knight/osint_parse.py](../../src/knight/osint_parse.py), gate rules in [policy/gate.rego](../../policy/gate.rego) with tests, and recorded fixtures. `knight osint run` asks one source about one subject, `knight osint list` shows what was found, and `knight osint queries` shows every query. The design, the legal notes and every source considered are in [osint.md](../osint.md) and [decision 0018](../decisions/0018-osint-lane.md); this page covers what runs.

Acronyms: open source intelligence (OSINT), certificate transparency (CT), Registration Data Access Protocol (RDAP), Domain Name System (DNS), DNS over HTTPS (DoH), Hypertext Transfer Protocol Secure (HTTPS), Transmission Control Protocol (TCP), Internet Protocol (IP), Sender Policy Framework (SPF), DomainKeys Identified Mail (DKIM), Domain-based Message Authentication, Reporting, and Conformance (DMARC), SMTP Mail Transfer Agent Strict Transport Security (MTA-STS), Simple Mail Transfer Protocol (SMTP), mail exchanger (MX), JavaScript Object Notation (JSON), Internet Assigned Numbers Authority (IANA), Advanced Encryption Standard in Galois/Counter Mode (AES-GCM), hash-based message authentication code (HMAC), Secure Hash Algorithm 256 (SHA-256), MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), Request for Comments (RFC), Public Suffix List (PSL).

## What this lane tests

What an organization exposes before anyone touches it: the host names its certificates were issued for, who registered its domains and address ranges and with which registrar, and how its mail is protected. Every query goes to a third party about the organization and never to the organization's own systems. It never answers who works there: no subject kind names a person, and person-identifying fields in a reply are tokenized or dropped before anything is written.

Coverage maps to ATT&CK TA0043 Reconnaissance: T1596.003 Search Open Technical Databases: Digital Certificates (`crtsh`), T1596.002 WHOIS (`rdap`) and T1590.002 Gather Victim Network Information: DNS (`mail_posture`). Nothing here implements T1589 Gather Victim Identity Information.

## Running a lookup

```sh
knight osint run --scope engagement.yaml --pub operator.pub --run-id r1 --source crtsh --kind domain --subject example.com
knight osint list <engagement>
knight osint queries <engagement>
```

The signed scope must list the subject and the source in its `osint` block ([scope.md](../scope.md#osint-subjects-and-sources)). For one call the harness:

1. picks the destination: crt.sh from the catalog, the registry the bundled IANA bootstrap files name for an RDAP lookup, or the first DoH resolver in `config/knight.toml` the catalog lists for mail posture. A domain that is a public suffix (from the bundled PSL) is refused here, and so are a destination that is not an HTTPS address on port 443 and a source this run stopped after a 403 or 429 answer;
2. asks the gate with the destination's name, resolves it, and asks again with the address. The gate checks the subject against the scope and the destination against the catalog's endpoints for that source, each on its own, and refuses an address in any block of the IANA IPv4 and IPv6 special-purpose address registries (private, loopback, link-local, shared, documentation, benchmarking, protocol assignment, AS112 and relay blocks among them), multicast and the reserved space above it, the deprecated IPv6 site-local block, and any IPv6 address outside global unicast space, which takes in every IPv4-mapped spelling;
3. takes a lock for the source under `$KNIGHT_HOME/osint-locks/`, held across processes until the reply is recorded, and waits out the source's catalog rate, counted from the later of the last query to that source in this engagement's audit chain and the last send by any engagement, which the lock file records. A run paused or a lane stopped is checked once the gate passes the destination's name, before the name is resolved, and again once the wait ends, so a stop that came during the wait sends nothing;
4. starts an egress guard open to that one address on TCP port 443 only, the one port the fetcher dials, and runs Knight's fetcher inside it. A halt, a run stop or a lane stop is checked just before the guard starts and again once it is up. A halt or a lane stop while the fetch runs kills the fetcher: its queries are still recorded, the call reads as halted, and nothing it found is kept. A run stop lets a fetch already under way finish;
5. records every query in the audit chain, then parses the replies, minimizes personal data, and writes the facts as a record the chain vouches for.

The run and lane stops are the ones a batch keeps (decision 0016 point 6): a run paused as likely injection or whose run credential was revoked, and a lane stopped when a call in it reached a flagged decoy. A call that only follows one of them is refused, never halted; only the kill switch halts a lookup. A lookup gets them in a batch: put osint calls in a `knight run --calls` file, alone or beside calls in other lanes, and the dispatcher hands each one to this lane under the batch's run credential and its run and lane stops, with one slot per source in place of the limit per target. A lookup the gate refuses counts toward the batch's injection pause as a call the gate refuses does, and every refused lookup counts at the credential's next renewal except one that only follows a run, lane, source or decoy stop. A lookup the dispatcher refuses before it reaches this lane is still recorded as a refused query, marked with the stop it follows. A single `knight osint run` has no run credential, as a single `knight run --call` has none, so only the halt reaches it. No approval can sign a lookup yet, and a batch approval never covers one.

A refused call is recorded too. The chain is append-only and can never be purged, so it records a subject only when the subject has its kind's shape (a host name, an AS number, an address or range) and the signed scope lists it. Anything else, a person's name or email address above all, is refused before the gate and recorded as withheld with fixed reason text, never with words built from the subject. A source or kind the caller wrote that the lane does not have is withheld the same way.

### Why a container and not a fetch in the harness

The harness already makes HTTPS requests itself for the owner's proof ([doh.py](../../src/knight/doh.py)), and the three sources are plain HTTPS. Slice 1 still runs them in a container behind the egress guard, for two reasons. The destination is chosen from data rather than fixed in code: a bootstrap file entry, a registry's redirect, a resolver in a configuration file. Inside the guard, a wrong choice or a parser bug can reach the one approved address on port 443 and nothing else, while the harness runs with the operator's whole network. And it is the house pattern for anything that sends traffic: no capabilities, no shell, a read-only root, a non-root user, memory and process limits, one container per call. The fetcher, [osint/fetch.py](../../osint/fetch.py), uses the standard library only, so the image installs nothing. It connects only to the approved address and checks the endpoint's certificate against the endpoint's name, follows no redirect, sends no cookie, no key and no User-Agent, and reads at most 16 MiB of one reply. A watchdog cuts each question off after 60 seconds, or sooner when the run budget runs out first, however slowly the source drips bytes and during the connection and the handshake too, keeping the status line and whatever arrived; a question whose connection outlasts its deadline is never sent. The cut-off message names which of the two ended it, and the fetcher stops asking once its 240 second run budget is spent, before the container's 300 second timeout. A container that still hits that timeout is recorded as sent, so the rate holds for the next call. The cost is about a second per call to start the guard and the container.

## Sources

| Catalog id | Takes | Endpoints | Rate (catalog) | What the provider sees | Parser |
|---|---|---|---|---|---|
| `crtsh` | domain | crt.sh | 5 requests a minute, so one every 12 seconds | The domain and the operator's address; no key | `crtsh_json_v1` |
| `rdap` | domain, ip_range | the registries for com and net, org, two registries that run many generic top-level domains, and the five regional internet registries | one every 10 seconds | The domain or range and the operator's address | `rdap_json_v1` |
| `mail_posture` | domain | the three resolvers `config/knight.toml` ships with | one question a second | The resolver sees each name asked about and the operator's address; the domain's name servers see the resolver's queries | `mail_posture_v1` |

### crtsh

Asks crt.sh's JSON output for `%.<domain>`, which lists every logged certificate for names under the domain. One fact per distinct host name, with how many certificates named it, whether one was a wildcard, the earliest start and latest end date, and up to eight issuing organizations. A name is kept only when it sits under a domain or hostname the scope lists; any other name (a shared certificate's, or a person's name written with a dot) is counted and not kept. An email address in a certificate becomes a token in the category `certificate email at <domain>`; a subject name of two to five words, which could be a person's, becomes a token in the category `certificate subject name`. Anything else that is not a host name, such as markup or planted instructions, is counted as unparseable and kept nowhere. Knight reads at most 50,000 certificates and keeps at most 5,000 names from one reply, and the record says when it cut one short.

### rdap

Asks the registry for a domain or an address range. The domain's registry comes from the bundled [IANA DNS bootstrap file](../../config/authorization/rdap-dns.json), an address's from the IPv4 and IPv6 files the owner's proof already bundles. A registry the catalog does not list is refused by the gate: add its host to the `rdap` endpoints in the catalog to allow it. A registry that redirects to another is asked again in a second call that the gate checks like the first, and only when a bundled bootstrap file names the new host.

Kept: the domain's status (only values RDAP registers), registration, expiry and last-changed dates, name servers (as candidate names), whether the delegation is signed, and the registrar's name and IANA ID; for a range, its handle, name and type (only when each reads as an identifier, never prose), country, blocks (as candidate ranges) and the owner's name when the record itself marks that entity an organization. Only the entity roles RDAP registers are read, and an entity counts as the registrar only when registrar is its one role. Every other contact's name, organization field, email address, phone number and postal address becomes a token, and only a contact's country survives. A network's handle is kept only in a form a registry gives it (an ARIN handle of hex groups, or an address range or prefix), its name only when it is the owner organization already kept, and its type only in the words registries use; any other handle or name could be a person's (JANE-DOE, JDOE1) and becomes a token. A value the registry already withheld ("REDACTED FOR PRIVACY") is counted as withheld and never tokenized.

### mail_posture

Asks one DoH resolver for the domain's MX records, its TXT records (for SPF), `_dmarc`, `_mta-sts`, and `<selector>._domainkey` for each DKIM selector the scope lists under `osint.dkim_selectors`, never a list of common selector names. Kept: the MX hosts (as candidate names) and whether the domain accepts mail at all; whether SPF is present, its `all` qualifier, its include and redirect domains and its count of DNS-querying terms at the top level against the limit of 10 in RFC 7208; the ranges SPF lists (as candidate ranges); DMARC's policy tags and the domains its reports go to; whether an MTA-STS record is present and its id; and each listed DKIM selector as present, revoked or absent. The report addresses in DMARC become tokens. Other TXT records at the domain are not kept, since they can hold anything. A reply that is cut off, broken or answers another question costs only its own question, which is listed as unanswered and unparseable; the other answers are kept.

The MTA-STS policy file itself sits on a host the target owns, so fetching it is active collection in the web lane against a host in `targets`, never this lane.

## Personal data

`personal_data` in the scope decides what happens to each person-identifying field: `redact` replaces it with a token and a category, such as `person#1f0c9a2be47d (registrant email at example.com)`; `drop` removes it. The token is the first twelve hex digits of an HMAC-SHA-256 over the value casefolded and whitespace collapsed, keyed by a random key made for the engagement at `$KNIGHT_HOME/osint/<engagement>/token.key`, so the same value gives the same token within an engagement and an unrelated one in another. Counts per category survive either way. One reply adds at most 1,000 tokens and 32 categories of at most 96 characters; past the token cap a field is still counted under its own category and in `over_cap.tokens`, with no token; past the category cap it is counted under `other person field` and in `over_cap.categories`.

`keep_raw: true` keeps each source's full original reply, before redaction, encrypted with AES-GCM under a second key for the engagement, at `$KNIGHT_HOME/osint/<engagement>/raw/<sha256>`. It is off unless the scope sets it. The planned `knight engagement close` destroys both keys and the raw store; until it exists, deleting `$KNIGHT_HOME/osint/<engagement>/` is the purge.

## What a record holds

Each lookup that got an answer writes one record under `$KNIGHT_HOME/osint/<engagement>/records/`, stores the same bytes in the evidence store, and writes an `osint_facts` entry with the record's SHA-256 to the audit chain. Every fact carries its basis (`derived` for everything slice 1 reads: a log entry, registry data, a DNS record) and its provenance: the source, the subject, the destination, and for each query its question, the SHA-256 of the reply and the audit entry that recorded it. Names and address ranges are marked `candidate: true`. `knight osint list` reads only records the chain names and refuses one whose hash differs. Candidates never become targets: nothing in this lane writes to the scope, the attack graph or the planner, and a candidate is tested only after the operator adds it under `targets` and signs the scope again.

Every query, sent or not, is an `osint_query` entry: the run, source, subject kind, subject, destination and its address, the question, whether it was sent, its outcome (`done`, `failed`, `skipped` or `refused`, or `halted` for a lookup the kill switch stopped as its guard started), the HTTP status, when it started, the bytes sent and received, the SHA-256 of the reply, and the reasons. A 403 or 429 also writes an `osint_source_stopped` entry, and the harness refuses that source for the rest of the run. A refusal that only follows a run stop, a lane stop or that source stop carries `run_stopped`, `lane_stopped` or `source_stopped`, and one the gate reports as reaching a flagged decoy carries `decoy`, each set to true, so it can be told from a refusal a target caused and a run credential leaves it uncounted; no other entry carries them. Once the fetcher's images are ready, and before the rate wait, the lane asks the Docker daemon that will run the fetcher who it is; every query recorded after that, and the facts record, carry that daemon's name, socket and engine id as `daemon`, and a query refused before it carries none. A daemon that does not answer fails the lookup before any wait. An exploit or capture class source on a rootful daemon would be refused, with no override, as `knight run` refuses such work; every source here is recon, so none is.

## Not in slice 1

GitHub organization code and secret scanning, Shodan and Censys with the operator's own key, cloud storage name guessing, the other sources in [osint.md section 7](../osint.md#7-proposed-catalog-entries-and-profiles), `knight engagement close` with the purge, OSINT facts in the attack graph and the planner, and the covert question at setup with `default_third_party_lookups`. The [roadmap](../roadmap.md) tracks them.

## Safety notes

- The gate reads only the signed scope and the catalog. A call cannot carry its own destination or address: the harness refuses a call that brings either, and fills both itself.
- `third_party_lookups: offline_only` refuses all three sources, since each asks an outside service. No offline source is built yet.
- Tests run on recorded fixtures only, and [tests/test_osint.py](../../tests/test_osint.py) blocks every outbound socket and name lookup for its whole module, so CI never asks crt.sh, a registry or a resolver.

## Sources

1. crt.sh rate limits stated by its maintainer: https://groups.google.com/g/crtsh/c/QXQFoy331pE
2. RFC 9082 and RFC 9083, RDAP query format and JSON responses: https://www.rfc-editor.org/rfc/rfc9082 and https://www.rfc-editor.org/rfc/rfc9083
3. RFC 9224, finding the authoritative RDAP service, and the IANA bootstrap files: https://www.rfc-editor.org/rfc/rfc9224 and https://data.iana.org/rdap/
4. RFC 7095, jCard, the JSON form of vCard used in RDAP entities: https://www.rfc-editor.org/rfc/rfc7095
5. RFC 8484, DNS queries over HTTPS: https://www.rfc-editor.org/rfc/rfc8484
6. RFC 7208, SPF, section 4.6.4 on DNS lookup limits: https://www.rfc-editor.org/rfc/rfc7208
7. RFC 7489, DMARC: https://www.rfc-editor.org/rfc/rfc7489
8. RFC 8461, MTA-STS: https://www.rfc-editor.org/rfc/rfc8461
