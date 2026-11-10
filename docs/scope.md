# Scope file specification

Status: the fields under "Fields the gate reads today" are enforced by [policy/gate.rego](../policy/gate.rego) and covered by its tests. The fields under "Fields the harness and planner read" are read by `knight run` and `knight plan`. The fields under "Planned fields" are accepted and type checked by the schema, and nothing reads them yet.

Acronyms used in this file: Open Policy Agent (OPA), Domain Name System (DNS), DNS Security Extensions (DNSSEC), Hypertext Transfer Protocol Secure (HTTPS), Registration Data Access Protocol (RDAP), text record (TXT), Elliptic Curve Digital Signature Algorithm (ECDSA), Rivest-Shamir-Adleman (RSA), Delegation Signer (DS), Network Address Translation from IPv6 to IPv4 (NAT64), Next Secure (NSEC), Next Secure version 3 (NSEC3), Internet Protocol (IP), IP version 4 and 6 (IPv4, IPv6), address record (A), IPv6 address record (AAAA), Classless Inter-Domain Routing (CIDR), JavaScript Object Notation (JSON), YAML Ain't Markup Language (YAML), Secure Hash Algorithm 1 (SHA-1), Secure Hash Algorithm 256 (SHA-256), Transport Layer Security (TLS), Coordinated Universal Time (UTC), Request for Comments (RFC), American Standard Code for Information Interchange (ASCII), identifier (ID), application programming interface (API).

The scope file says what an engagement may touch, when, and on whose authority. Every tool call is checked against it by the policy gate, and a call that does not match is refused. There are no default targets and no way to run without a scope ([decision 0008](decisions/0008-no-master-override.md)).

| Item | Where |
|------|-------|
| Example | [examples/scope/lab.yaml](../examples/scope/lab.yaml) |
| JSON Schema | [schemas/scope.schema.json](../schemas/scope.schema.json) |
| Schema check | `python scripts/check_repo.py` validates every file in `examples/scope/` against the schema on each pull request, warns when an example window ends within 60<!--fact:window_warn_days--> days, and refuses a file that sets `signature_verified` |
| Gate tests against the example | `opa test policy catalog examples/scope`. Without the directory, `opa test policy catalog` still passes but skips the example; CI loads it and checks separately that a verified lab call is allowed |

## File layout

A scope file is YAML with one top-level key, `scope`. OPA names data by its directory relative to the path it loads, so loading the directory that holds the file (`opa eval -d examples/scope` or `opa test policy catalog examples/scope`) puts the file at `data.scope`, which is where the gate reads it. Load the directory, not its parent: `-d examples` would put it at `data.scope.scope` and the gate would refuse every call. One directory holds one scope.

```yaml
scope:
  engagement: lab-001
  operator: operator-1
  halted: false
  window:
    start: "2026-10-13T00:00:00Z"
    end: "2027-12-31T23:59:59Z"
  authorization:
    mode: self_owned
    owner_statement: "I own and operate every target in this lab."
  targets:
    - juice-shop.lab.test
  excluded: []
  flagged_decoys: []
  capture: []
  standing_approvals: []
```

Write timestamps in quotes so YAML keeps them as strings.

## Fields the gate reads today

| Field | Type | Required | Meaning |
|-------|------|----------|---------|
| `engagement` | string | yes | Engagement id. A call naming any other engagement is refused. |
| `operator` | string | yes | The identity whose signature the gate accepts on a per-call approval (`signed_by`). |
| `halted` | boolean | yes | Kill switch. Calls run only when it is the boolean `false`; `true`, a string, a number, null or a missing key all halt. See "Where the halt flag lives". |
| `window.start`, `window.end` | RFC 3339 timestamp strings | yes | The engagement window. The gate compares them with its own clock, never with a time the caller sends. A tool, or a fetch in the `osint` lane, gets at most the seconds left before `window.end` as its timeout, measured on the harness's wall clock once the tool's egress guard is up, and one killed there is recorded `halted` with the cause `window_closed`. A tool that would start after `window.end` never starts, and the call is recorded `halted` with the same cause. The tool's timer runs on its own clock, so a sleep and wake of the machine while a tool runs can shift its kill away from the window end; that has not been measured on a Mac. |
| `authorization` | object | yes | How the scope's authority is proven. See "Authorization". |
| `targets` | list of strings, at least one | yes | Hostnames, single IP addresses and CIDR ranges in scope. ASCII only: write an internationalized name in its `xn--` form. The gate refuses a non-ASCII call target, approval target or scope entry (in `targets`, `excluded` or `flagged_decoys`, where a non-ASCII entry refuses the whole scope so an exclusion never silently stops working), because lower-casing maps some non-ASCII letters to ASCII ones, so a look-alike name could match an in-scope name while DNS resolves a different host. |
| `excluded` | list of strings | yes | Hostnames, addresses and ranges that are refused even inside a target range. |
| `flagged_decoys` | list of strings | yes | Assets the client marked as decoys. A call against one is refused and the lane stops. |
| `capture` | list of strings | no | Segments where capture class tools may run. A capture call also needs an approval. An empty or missing list means no capture. |
| `standing_approvals` | list of objects | no | Approvals signed once with the scope. They count only at autonomy level `standing` or `autonomous`. See "Standing approvals". |
| `autonomy` | object | no | How much exploit and capture work runs without a signature per call. Missing means level `ask`. See "Autonomy and never-auto effects". |
| `techniques` | list of strings | in `letter` mode | The lane and class pairs the client's rules of engagement allow, each written `lane/class`, such as `scout/recon` or `web/exploit` (section 6 of the [rules of engagement template](../templates/rules-of-engagement.md)). The gate refuses a call whose pair the list leaves out, naming the pair, and that refusal counts toward the injection pause. In `letter` mode a scope without the list, and in any mode a value that is not a list, has every call refused. Outside `letter` mode a scope without it is unrestricted and one with it is held to it. It joins the owner's summary ([decision 0030](decisions/0030-authority-and-policy.md#the-clients-choices-in-the-owners-record)). |
| `resolved` | map of hostname to list of addresses | no | Every A and AAAA address of each excluded and decoy name. The gate and the harness refuse these addresses as well as the names. Nothing in Knight writes this field yet: list the addresses before you sign, until `knight scope resolve` arrives in a later slice. |
| `address_families` | `[4]` or `[4, 6]` | no | The address families the scope's calls may use. Only exactly `[4, 6]` opens IPv6 (family 6); the gate reads a missing field, `[4]` or any value that does not equal `[4, 6]` as `[4]`, and the schema accepts only `[4]` and `[4, 6]` written as integers (`4.0` is refused), so a verified scope never reaches the gate with another spelling. See "Address families and IPv6". |
| `resolved_families` | `[4]` or `[4, 6]` | no | The families `resolved` holds for the excluded and decoy names: `[4]` for their A addresses, `[4, 6]` for their A and AAAA addresses. A missing field reads `[4]`. When the scope opens family 6 and `excluded` or `flagged_decoys` lists a hostname, the gate refuses every family 6 call, for the whole run, unless this is `[4, 6]`, since such a name meets an IPv6 answer only through the AAAA addresses listed under `resolved`. |
| `environments` | list of objects | no | Which targets are staging. Each row names one entry of `targets`, written as it is written there, under `target`, and the word `staging` or `production` under `environment`; a target with no row is production. A tool the catalog marks `staging_only` runs only on a target marked staging, and any other call to it is refused, naming the scope target that is not marked; that refusal counts toward the injection pause. A value that is not such a list, or a row that names no scope target, names one twice or holds any other key or word, has every call outside the `osint` lane refused, and that refusal does not count toward the injection pause. The rows are shown in the signing summary. See "How targets match". |
| `osint` | object | no | Organization-level open source intelligence: the subjects the `osint` lane may ask about, by kind, the sources it may ask, whether outside sources may be asked at all, and what happens to personal data. The gate refuses every `osint` call without it. See "OSINT subjects and sources". |

The gate refuses every call when `excluded` or `flagged_decoys` is missing or not a list, or when any entry in them or in `resolved` is not a hostname, IP address or valid range, since these lists can only take calls away. The schema rejects unknown fields, so a typo such as `targt` fails the check instead of being ignored.

### How targets match

Each call names exactly one host: a hostname or a single IP address. A range or a host written with a prefix (`10.20.0.5/32`) is refused in a call, because ranges belong in the scope, where exclusions and decoys inside them are checked per address.

- Hostnames compare lowercased with any trailing dot removed, so `Juice-Shop.` matches `juice-shop`.
- IP addresses compare as networks. A single address in the scope is treated as a /32 (IPv4) or /128 (IPv6), so `2001:db8::5` and `2001:0db8:0:0::5` match the same entry.
- A CIDR entry in `targets`, `excluded`, `flagged_decoys` or `capture` matches every address inside it.
- Exclusions and decoys win over targets.
- A hostname is matched by name only. The harness resolves it and checks the resolved address again before the tool runs: a lab name on the lab network, and any other name over DNS over HTTPS through every resolver in `config/knight.toml`, for its A and AAAA records ([decision 0023](decisions/0023-network-modes.md)). Before the claim, every address any resolver returned in either family, every IPv4 address an AAAA answer carries and every alias is matched against `excluded` and `flagged_decoys`, and a decoy among them stops the lane. Every A and AAAA address of each excluded and decoy name belongs under `resolved`; the gate and the harness refuse those addresses as well as the names.

A tool the catalog marks `staging_only` (`catalog/tools.yaml`) meets one more rule. Every target is production unless a row under `environments` marks it staging, and a call to such a tool runs only when every scope target that matches its target is marked staging, and so is every scope target that holds the address the harness resolved for it. So when a range is production and a host inside it is marked staging, a call to that host is refused, and a staging name that resolves into a production range is refused. Write each row's target as the entry is written under `targets`; the gate compares the two by the spelling rules above. The mark is the operator's claim, signed with the scope. Knight cannot check that a host really is staging, and the owner's DNS record does not cover `environments`, so the owner's proof says nothing about it.

### Address families and IPv6

Each call of a target lane connects over one address family, 4 for IPv4 or 6 for IPv6. A call names it in `address_family`, which must be the number 4 or 6. A call that names none is family 6 when its target is an IPv6 address and family 4 otherwise, a hostname and an IPv4-mapped address such as `::ffff:192.0.2.5` included. `knight run` refuses a family other than 4 or 6, and a family an address target is not of, before it asks the gate. The gate refuses a call whose family is outside the scope's `address_families`, an address target of the other family and a resolved address of the other family.

A family 6 call connects over IPv6 where its network and this machine give it a path ([decision 0042](decisions/0042-ipv6-reach.md)): its daemon is not knight-re, its network carries an IPv6 subnet, which `knight-egress` and the lab network do when the Docker daemon gives IPv6 as Knight makes them, and, off the lab, this machine has an IPv6 default route. On the lab, a family 6 lab name is listed with nmap's `-6`, and only an IPv6 address inside the lab network's IPv6 subnet answers it. On any other name, `knight run` asks the gate with the name, looks the name up and picks its IPv6 address, screens every answer, asks the gate again with that address and connects to it. Off the lab, an IPv6 address given as the target connects after the gate's checks, once every IPv4 address it carries has met `excluded` and `flagged_decoys` and the address is clear of Knight's own networks. Without a path, or when the call's profile names no family 6 arguments (only nmap and naabu do), the call is refused as untested before the claim: on the lab before any lookup, and off the lab after the gate's second check. That refusal has the failure class `policy`, the run credential does not count it, and it spends no plan rank, approval or slot ([LIMITATIONS.md](../LIMITATIONS.md)). A family 6 call on a name with no IPv6 address is refused at the lookup, naming the IPv6 family's status, and that refusal is counted (class `target_caused`). A family 4 call connects over IPv4 alone, so one on a name with only IPv6 addresses is refused as untested. A `knight-egress` Knight made IPv4 only, when the daemon refused IPv6, carries the label `knight.egress` and stays IPv4 only after the daemon gains IPv6; a family 6 call there is refused naming the label, and `docker network rm knight-egress`, run while no run uses it, lets the next call make it with IPv6. A signed approval or a batch item for a call of one family never covers a call of the other, since a family 6 call's `args_sha256` carries its family. A standing entry carries no `args_sha256` and covers whichever family its target matches, within the scope's `address_families`.

The gate's IPv6 rules apply to the target and the resolved address of a target lane call. An IPv4-mapped address is judged by the IPv4 rules instead.

- The gate allows `::1` only in a `self_owned` scope; `internal` and `letter` mode refuse it as a target and as a resolved address.
- In `internal` and `letter` mode an IPv6 target or resolved address must sit in global unicast space, `2000::/3`, or in unique local space, `fc00::/7`.
- In `internal` and `letter` mode a name off the lab whose IPv6 answer sits in a special-use row of the gate's `special_ranges`, such as `2001:db8::/32`, `3fff::/20` or `fc00::/7`, is refused unless an IP address or range under `targets` lies inside that row and covers the answer, the rule IPv4 answers already meet. An answer in no row and outside `2000::/3` reads as the reserved block around it, `::/3`, `4000::/2` or `8000::/1`.
- An IPv6 address can carry an IPv4 address in its last 32 bits. `gate.ask` works out the IPv4 addresses the target and the resolved address carry, as exact and possible members, and hands them to the gate in `embedded_ipv4` and `resolved_embedded_ipv4`; a value the caller sets is dropped, and a call that reaches the gate without them is refused. An exact member is matched against `excluded` and `flagged_decoys`, and against the addresses under `resolved` of each name they list, as any address is, and is refused on the never-connect list. A possible member meets only such an entry or address that names a single address, and is refused only in the never-connect list's link-local and cloud metadata rows, since the last 32 bits of every IPv6 address are a possible member. A decoy among them stops the lane. A translated address (IPv4-compatible, NAT64, 6to4 or Teredo) is refused by its own rule and is not read this way.
- An IPv6 range under `targets` wider than /48 refuses every target lane call under the scope, for the whole run, until it is narrowed. An IPv4-mapped spelling with a prefix shorter than /96 is an IPv6 range, since it covers IPv6 space, and meets the same cap, so `::ffff:0:0/0` refuses the scope and `::ffff:0:0/64` does not; one of /96 or narrower is an IPv4 range. Ranges under `excluded` and `flagged_decoys` may be wider.

### Authorization

| Field | Type | Used in mode | Meaning |
|-------|------|--------------|---------|
| `signature_verified` | boolean | all | Set by `knight` after it verifies the operator's ed25519 signature over the scope file (`knight scope verify`, `knight gate check`). The signature sits in a detached `<scope>.sig` file and covers a canonical JSON encoding of the scope, so reformatting the YAML keeps it valid and changing any value breaks it. `knight scope sign` first checks the file against the scope schema and refuses one the schema refuses, with the schema's words, as `knight scope verify` does, before it shows or signs anything. When the scope lists no passkey approver and its engagement has no pin, `knight scope sign` prints the signing summary before it signs, then one line per address or range under `targets`: how many addresses it holds, `public` or `private`, `wider than /16` for IPv4 or `wider than /48` for IPv6, and the never-connect list when the target sits on it or holds part of it. A range reads `private` when it lies wholly inside special-purpose space that is not globally routable, such as loopback, link-local, the private and shared address ranges, unique local IPv6 and the documentation ranges, and `public` when it holds any globally routable address. An IPv4-mapped IPv6 range (inside `::ffff:0:0/96`) of /96 or narrower is read as the IPv4 network it maps, as the gate reads it, and its line opens with `read as <network>`. A hostname gets no line, since the command looks nothing up. It asks nothing. On every path, whether or not a passkey is listed or pinned, the command reads the file once into an owner-only temporary copy and runs the schema check, the summary when one is printed, and `scope.sign` on that copy, and `knight approver add` signs the same way. It writes nothing beside the file until both of these hold after `scope.sign` returns: the signature it wrote must verify over the canonical form of the scope shown, with the public half of the key that signed, and a read of the file must still have that canonical form. When either fails, it refuses, writes no signature or passkey signature beside the file, leaves one that was there before as it was, and puts back a pin that the refused sign wrote. The check covers the whole scope, so a change to a field the summary does not print, such as `limits`, is refused too, a file changed after it is shown and changed back before the last read is signed as it was shown, and a passkey approver added to the file while it is signed gets no signature and leaves no pin. A sign that makes no passkey signature removes one an earlier sign left beside the file. Admin mode changes none of this. The gate refuses the scope unless it is `true`. Never write it in a scope file; the schema check refuses a file that does. |
| `mode` | `letter`, `internal` or `self_owned` | all | How the authority is proven. Any other value is refused. |
| `letter_sha256` | 64 lowercase hex characters | `letter` | SHA-256 of the signed authorization letter and rules of engagement. |
| `recheck_minutes` | whole number, 1 to 15<!--fact:recheck_ceiling_minutes--> | `letter`, `internal` | How many minutes a run reuses an owner's proof before it checks it again, as the client chose in the rules of engagement; 5 when left out. `recheck_minutes` in `config/knight.toml` may only shorten it. It joins the owner's summary. See "The owner's proof". |
| `approver` | string | `internal` | The internal approver's identity. |
| `ticket` | string | `internal` | The change or engagement ticket id. |
| `owner_statement` | string | `self_owned` | The operator's statement that they own the targets. |
| `owned` | list of `{range, statement}` | `self_owned` | Private addresses or ranges the operator owns, each with its own statement. |

In `self_owned` mode every entry in `targets` must be one of:

- `localhost`, or an address in `127.0.0.0/8` or `::1/128`;
- a hostname ending in `.lab.test`, the bundled lab;
- an entry listed under `owned` with a non-empty statement, inside a private range (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`), and no larger than a /24 for IPv4 or a /120 for IPv6.

A private address on its own proves nothing about ownership: employer, school, hotel and cloud networks use the same ranges. Testing those needs `letter` or `internal` mode.

### The owner's proof

A signed scope shows who wrote it. It does not show that the target's owner agreed, so in `letter` mode the gate also refuses a target until the harness has checked the owner's proof for it ([decision 0014](decisions/0014-proof-of-authorization.md)). The harness writes each result into the verified scope; the scope file only gives the harness what it needs to check. There are three kinds of proof, one per target:

- **A Domain Name System (DNS) record**, for a hostname. `knight authorize record <scope>` prints it: a text record (TXT) at `_<token>._knight-authorization.<domain>` whose value is `v=knight1; scope=<hash>; expires=<UTC time>`. The hash covers the authorization summary: `engagement`, `targets`, `excluded`, `flagged_decoys`, `resolved`, `window`, `address_families` and `resolved_families` when the scope has them, the client's choices `autonomy`, `standing_approvals`, `capture`, `techniques` and `authorization.recheck_minutes` when the scope has them, and `token`, `mode` and `letter_sha256` from `authorization`. Adding, changing or removing any of these needs a new record; changing an operator setting such as `limits` does not. The record may sit at the target's own name or at a parent domain up to the registrable domain (from the bundled Public Suffix List), never higher. Knight asks every resolver in `config/knight.toml`, at least 2<!--fact:proof_min_resolvers--> resolvers on different hosts, over Hypertext Transfer Protocol Secure (HTTPS), validates DNS Security Extensions (DNSSEC) signatures itself from the root, and refuses unless every resolver gives the same answer. An unsigned domain is accepted and recorded as unsigned; a signed one whose signatures fail is refused, and in a signed zone a missing record counts as missing only with a signed proof that it is missing.
- **A file**, for a host listed under `well_known`: the same value on one line at `https://<host>/.well-known/knight-authorization.txt`, served with a valid certificate. It covers that host only, and it is weaker than DNS because Knight fetches it from one place, so it opens recon and scan calls only. Knight looks for the host's own DNS record first, and when that record holds it proves the name with its zone's strength; the file is read only when the record gives no proof.
- **An attestation**, for an Internet Protocol (IP) address or range. There is no DNS record to check, so the operator attests the owner the letter names, and Knight looks the range up over the Registration Data Access Protocol (RDAP). The attested range must sit inside the registry's block and be no wider than /16<!--fact:attest_min_prefix_v4--> for IPv4 or /48<!--fact:attest_min_prefix_v6--> for IPv6, and `owner` must appear as a run of whole words in the network's name or the registrant's name, at least three characters once generic words (Inc, LLC, Ltd, Corp, Co, Company, Net, Network, Networks, Technologies, Services, Communications, Cloud, Hosting, Limited, GmbH, SA, AG, BV, PLC, Group, Holdings) are set aside; handles and contacts never count. Only these ranges have no registry and stand on the attestation alone: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (carrier shared space, which is not routed on the internet), 127.0.0.0/8, ::1/128, fe80::/10 and fc00::/7. Every other range, reserved space included, is public: the registry's agreement is checked and kept as supporting evidence, and it never proves the range or an address in it, so a public address needs proof tied to it, a record in its reverse DNS zone or the scope's record served from it for one host (see [LIMITATIONS.md](../LIMITATIONS.md)). Letter mode refuses ranges and addresses that carry or translate other addresses: IPv4-mapped ::ffff:0:0/96, IPv4-compatible ::/96 (but `::` and `::1`, which carry nothing), 6to4 2002::/16, Teredo 2001::/32 and the NAT64 prefixes 64:ff9b::/96 and 64:ff9b:1::/48. A private range that passes is marked attested by a person; a public one carries the registry's answer under `supporting`.

**The address behind a name.** A name's owner can point it at any address, someone else's included. So in `letter` mode the address Knight connects to (the lowest address every resolver returned for the name) needs its owner's proof too, or the gate refuses the call and says what is missing. A private, loopback, link local or carrier shared address must sit in a range under `attested` that passes the same checks; attest every such range the name's addresses use, since the zone decides which is lowest. A public address needs proof tied to it, as above: attesting a provider's range, even with the client's account under `cloud_account`, no longer opens it. The first proof Knight asks for is a record in the address's reverse DNS zone: the same TXT value at `_<token>._knight-authorization.` under the address's reverse name or under its /24<!--fact:reverse_zone_prefix_v4--> zone for IPv4 or /48<!--fact:reverse_zone_prefix_v6--> zone for IPv6 (for 203.0.113.5, the zone is `113.0.203.in-addr.arpa` and the address's own name is `5.` in front of it), where one record covers every address in the zone. A public range named as a target is proven the same way and may be no wider than /24<!--fact:reverse_zone_prefix_v4--> or /48<!--fact:reverse_zone_prefix_v6-->. Knight asks every configured resolver and refuses an alias at either name, so a reverse zone delegated under RFC 2317 classless names cannot carry the proof; an unsigned reverse zone is accepted, recorded as unsigned and opens recon and scan calls only. The proof opens any call to the address. When the reverse zone gives no proof, or a weak one (an unsigned zone or one held through SHA-1), and the call names a host listed under `well_known`, Knight fetches that host's file from the address itself on port 443: it connects to the address, names the host in TLS and the Host header, trusts only the certificate authorities it pins, and follows no redirect. A file that matches proves the address for that host only, since other tenants can share the address, so the gate opens with it a one port web call to port 443 that names the host and refuses a scan by address. Beside a weak reverse record both proofs are written, and the gate takes whichever opens the call. When the reverse zone gave no proof, a file that is missing, does not match or fails its certificate check refuses the call, and the refusal names what both proofs found. Beside a weak reverse record, a file that fails that way leaves the weak record standing: recon and scan calls stay open, any other call is refused for the record's strength, and the file's failure is named only in the audit chain. `knight authorize record` prints the names for each public target, and a registry match on an attested range is kept beside it as supporting evidence. This is a deliberate cost: an engagement against hostnames also proves the addresses that host them.

**What a proof opens.** Each proof that holds carries a strength, and the gate opens call classes by it ([decision 0030](decisions/0030-authority-and-policy.md)). A DNS record in a zone Knight validates from the root with no SHA-1 signature on the chain (`validated`), a validated reverse zone record or the file served from the address (`address_bound`), and the attestation of a private range (`attested_private`) open every class. A zone still signed with RSASHA1 or RSASHA1NSEC3SHA1, or held by its parent only through a SHA-1 DS digest (`validated_legacy`), an unsigned zone (`unsigned`) and the file on one host (`well_known`) open recon and scan calls only, and the refusal of any other call names the proof's strength and the call's class. `knight authorize check` prints each proof's strength and what it opens.

| Field | Type | Used in mode | Meaning |
|-------|------|--------------|---------|
| `token` | 16 to 62 lowercase letters and digits | `letter` (required), `internal` (needed for a target outside the free ranges) | The random label in the owner's DNS record, from `knight authorize token`. |
| `well_known` | list of hostnames | `letter`, `internal` | Hosts whose owner serves a file instead of publishing a DNS record. |
| `attested` | list of `{range, owner, statement, cloud_account}` | `letter`, `internal` | For a private, loopback, link local or carrier shared range in `targets` or behind a hostname target, the operator's statement that the letter names the range's owner, which proves the range. A public range's entry is checked against the registry over RDAP and kept as supporting evidence only (`cloud_account` names the client's account at a cloud provider the registry lists); it never proves an address. `internal` mode reads it for a loopback, link local or carrier shared address, which the free ranges do not hold. |
| `domain_proofs`, `address_proofs` | map | `letter`, `internal` | Set by the harness after it checks the owner's proof for each target and the range of each address a call will reach. Never write them in a scope file: a value there is discarded, and the signature does not cover them. |
| `artifact_proofs` | map | none yet | Kept for the proofs of the artifacts a call reads, which only the harness will set; no code sets it yet. A value in a scope file is discarded before the signature check and the schema check, and the signature does not cover it. |
| `admin_ranges` | list | `internal` | Set by the harness from the administrator's `[internal] ranges`. A value in a scope file is discarded. |
| `authority_check` | object | `letter` | Set by the harness from the phone callback records in the audit chain: `confirmed` true with the deciding record's chain entry and call time, or `confirmed` false with the reason. A value in a scope file is discarded. See the phone callback under "Limits to know". |

```yaml
authorization:
  mode: letter
  letter_sha256: "<sha256 of the signed letter>"
  token: "<from knight authorize token>"
  well_known: [legacy.example.com]
  attested:
    - {range: 10.20.0.0/24, owner: "Example Corp", statement: "The letter names Example Corp as the owner of this range."}
```

With this scope, a target `203.0.113.5` is proven when Example Corp, or whoever runs its reverse zone, publishes the record value `knight authorize record` prints at `_<token>._knight-authorization.` under `113.0.203.in-addr.arpa`, the /24<!--fact:reverse_zone_prefix_v4--> zone, or under the address's own reverse name, `5.` in front of that zone.

The harness checks a target before the first call to it in each run, and keeps the answer for the recheck interval or until the record expires. The interval is the shorter of the scope's signed `authorization.recheck_minutes`, which may be from 1 to 15<!--fact:recheck_ceiling_minutes--> minutes and is 5 minutes when the scope leaves it out, and `recheck_minutes` under `[authorization]` in `config/knight.toml`, 5<!--fact:proof_recheck_minutes--> as shipped: the configuration may only shorten a signed interval, never lengthen it, and a value over the ceiling there is refused. The ceiling is the run credential's lifetime. Five minutes matches the common 300 second TXT time to live, and resolvers cache to that, so asking sooner learns nothing new. A `knight run --calls` batch renews its run credential every 1<!--fact:credential_renew_minutes--> min and checks again any answer that is due under every summary in the run's memory, each with the scope and interval of its own summary, so a scope file signed again during the run leaves no running call's proof unchecked, and a record that disappears, stops matching or expires stops the batch within the interval plus one minute, or at the next call to that target: no new calls start, the engagement's running containers are killed, and the reason goes into the audit chain. After a re-sign the owner keeps the record for the old summary published beside the new one until the run ends, since the run still checks the old summary's proofs, and replacing it with the new summary's record alone stops the run. A check that cannot be made because a resolver or registry is unreachable refuses new calls on that target without counting them, asks again after 5, 10 and 20 seconds while each pause and one whole check fit by that bound, and stops running work only at that same bound, except that a check already in flight at the bound finishes first, up to the request deadline per resolver ([decision 0014](decisions/0014-proof-of-authorization.md), note of 2026-10-29). A single `knight run --call` checks afresh every time. Deleting the record is the owner's own off switch, with one limit: someone who controls the answers of every configured resolver can keep serving the old signed record until its signature expires, often one to four weeks, so the owner should set the record's `expires=` short, a few days past the window's end at most. Every lookup is recorded in the audit chain. `knight authorize check <scope> --pub <key>` runs every check at once, reads each host's `security.txt` contact, and prints a confirmation message for the operator to send; Knight sends nothing itself.

In `internal` mode the owner's proof is needed only outside the free ranges ([decision 0030](decisions/0030-authority-and-policy.md#internal-mode-and-the-never-connect-list)). The free ranges are the private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7`) and the ranges the administrator lists under `[internal] ranges` in the root owned `/etc/knight/knight.toml` ([passkeys.md](passkeys.md#settings)): IPv4 ranges of /22<!--fact:admin_min_prefix--> to /32, and IPv6 ranges of /48<!--fact:admin_min_prefix_v6--> to /128 inside global unicast space (`2000::/3`) or unique local space (`fc00::/7`), each written in its one RFC 5952 spelling with no host bits. A target or an address it resolves to inside them needs no proof; any other target or address needs the same proof `letter` mode does, so a scope that names one needs a `token` too. A name is judged at the address it resolves to, so a name that resolves into the free ranges needs no proof and a name that resolves outside them needs its own owner's proof as well as the address's. The harness writes the administrator's list into the verified scope as `admin_ranges`, a field a scope file cannot set, and records every change to it in the audit chain (`internal_ranges`). `self_owned` mode needs none.

In every mode Knight never connects to the rows of the never-connect list in `src/knight/addresses.py` other than loopback. The IPv4 rows are `0.0.0.0/8`, link local `169.254.0.0/16` (which holds the cloud metadata address), multicast and reserved `224.0.0.0/3`, a cloud metadata address, a cloud host address, Docker Desktop's `192.168.65.0/24`, and the special use blocks `192.31.196.0/24`, `192.175.48.0/24` and `192.88.99.0/24`. The IPv6 rows are the unspecified address `::`, link local `fe80::/10`, site local `fec0::/10`, multicast `ff00::/8`, five cloud metadata rows inside `fc00::/7` (so none of them is free in `internal` mode), and the AS112 blocks `2620:4f:8000::/48` and `2001:4:112::/48`. The gate refuses a target or a resolved address on it, and so does `knight run` for a literal address before any claim.

The client may also co-sign the summary: `knight authorize record <scope> --summary-out summary.json` writes it, the client signs it with `ssh-keygen -Y sign -n knight-scope` and publishes their public key as a TXT record at `_<token>._knight-key.<domain>`, and the operator saves the signature as `<scope>.cosig`. Knight accepts an Ed25519 key (`ssh-ed25519`, or `sk-ssh-ed25519@openssh.com` from a security key), an ECDSA P-256 key (`ecdsa-sha2-nistp256`), or an RSA key (`ssh-rsa`) of at least 2048 bits with the exponent 65537, the same floor as the passkey verifier; OpenSSH alone would accept RSA down to 1024 bits. Knight parses each published key first, records why any key was refused, verifies the signature and records the result. It is never required, and no failure here fails the owner's proof.

Limits to know:

- Control of a domain does not show authority to approve a test. The letter and its named officer stay required, and in `letter` mode Knight runs no call until a phone callback record confirms the signer's authority.
- The phone callback: the operator calls the client back on a number the client publishes, never one from the letter or its sender, and records the answer with `knight authorize callback <scope> --pub <key> --key <private key> --when <time> --channel <channel> --outcome <outcome>` and the fields of the [authorization letter template's](../templates/authorization-letter.md#phone-callback) phone callback block. Who confirmed, their title, who called, the number and where it is published never go on the command line, which shell history and process listings keep: the command reads them as one JSON object from a file descriptor (`--fields-fd N`, with the keys `confirmed_by`, `title`, `called_by`, `number` and `published_at`) or asks for each on the terminal. The command prints the outcome and the audit chain entry, never who confirmed, and a refusal never says a number back. The record is signed with the operator's key into the engagement's audit chain, bound to the engagement, the scope's summary and the letter's hash, and its statement names its purpose, `"kind": "knight.authority_check.v2"`; a statement without it, or with any key beyond the seven a record writes, counts for nothing. When the scope lists approvers, the command also asks a passkey to sign, unless `--no-passkey` is given and the scope's `approval_signers` accepts `ed25519`. The passkey is checked only when the record is written: a record in the chain is checked by its ed25519 signature alone, and a check of the passkey when the record is read is planned. Of the confirmations the operator's key signed for this summary and the withdrawals it signed for any summary of the same engagement and letter, the one with the latest signed call time decides, wherever it sits in the chain: a later call that did not confirm withdraws an earlier confirmation of every summary of the letter, a copy of an older confirmation appended after it decides nothing, and when two records give the same time the one that did not confirm decides, so a tie never confirms. A record signed with another key, one for another engagement or letter, and a confirmation for another summary count for nothing, so record the call again after the summary changes. The harness writes what it found under `authorization.authority_check`, and the gate refuses every letter mode call alike while it is not confirmed; a running batch reads it again at each run credential renewal, for every summary its calls used. A withdrawal reaches a running batch at its next run credential renewal, within a minute, which revokes the credential, kills the engagement's containers and sets the legal hold, and so does a scope file signed again with another summary than the run's, such as a changed `techniques` list. `knight authorize check` says whether a confirmed callback stands. Admin mode does not waive it. Knight cannot hear the call: the record is the operator's signed word. Who confirmed and their title, who called, the number and where it is published are kept only in one object sealed under the engagement's evidence key, and the record keeps their SHA-256, salted with 32 random bytes, beside the call time, the channel and the outcome. `knight engagement close` shreds that key, so the details are erased while the record still verifies and still decides, and `knight authorize check` says whether they are sealed, missing or erased without opening them, or that it could not look for them, and why, when the engagement's key files cannot be read. It says erased from this disk only when close could not keep Time Machine out of the key's files, and after a close cut short with the wrapped key still on disk it says the details are not erased yet and to run `knight engagement close` again. Sealing needs the engagement's evidence key before the call is recorded, and recording never asks for the passphrase, so under passphrase custody run `knight evidence migrate` first. A confirmation in the old format, `knight.authority_check.v1`, which kept those details in clear, counts for nothing: record the call again. A withdrawal in that format still withdraws, read by its call time and outcome alone, so only a call made after it confirms again ([decision 0030](decisions/0030-authority-and-policy.md#the-phone-callback-record), [LIMITATIONS.md](../LIMITATIONS.md)).
- The random label keeps the record hidden only while the owner's zone cannot be listed. A zone signed with plain NSEC records can be walked name by name, which reveals the label and so that a test is planned; NSEC3 makes that much harder.
- When the owner's zone is signed with NSEC3 opt-out, someone who controls the answers of every configured resolver can claim an unsigned delegation where none exists (RFC 5155 section 12.2).
- Someone who controls the answers of every configured resolver can replay an old answer until its signature expires: the owner's deleted record and its signature, often for one to four weeks, bounded only by the record's own `expires=`; or, shortly after the owner turns DNSSEC on, the old signed proof that the zone had no DS record. Keep `expires=` short.

### Standing approvals

Exploit and capture class calls need an approval. A per-call approval travels with the call and covers one exact command. A standing approval is written into the signed scope:

| Field | Type | Required | Meaning |
|-------|------|----------|---------|
| `lane` | string | yes | The lane allowed to make the call. |
| `tool` | string | yes | Catalog tool id. |
| `profile` | string | no | Catalog profile. Leave it out only for a tool without profiles. |
| `target` | string | yes | Hostname, address or range the approval covers. |
| `exec_sha256` | 64 lowercase hex characters | yes | The hash of what the call runs: its profile file, catalog entry, images, isolation, network mode and limits. `knight tools list` prints it for each profile that can hash without inputs (below). |
| `expires` | RFC 3339 timestamp string | yes | When the entry stops covering calls. It may be no later than `window.end`. The signing summary prints it after the hash, as `until <expires>`. |
| `subject_kind` | `host` | no | What `target` names. Missing means `host`, the only kind so far. |

It covers that lane, tool, profile and target until its `expires`, at most the window's end, while what the call runs still hashes to `exec_sha256`. The gate reads the time from its own clock, as it does for the window; once an entry's `expires` has passed, the entry covers nothing, and a call it covered needs a signature like any other. Editing the profile, its catalog entry, an image, the limits or anything else the hash covers ends the approval: the call then needs a signature until the entry names the new hash and the scope is signed again. A profile with one egress port hashes its port, so `knight tools list` names the default port its hash was taken with, and a call on another port has another hash. The call must still pass every other check, including exclusions, decoys and the kill switch.

`knight tools list` prints an `exec_sha256` line for each runnable profile of a tool that is off the catalog's grandfather list and outside the osint lane, and `knight tools list --json` gives the same hashes under each tool's `exec_sha256` key. A profile that cannot hash without inputs, such as `web/replay/request`, which needs a finding, gets no hash and a line saying why. No exploit class or capture class profile has a file yet, so no hash it prints can stand in a standing approval today, and the hash in the example below is a placeholder.

A scope with a standing approval that names no `exec_sha256`, written before entries carried one, fails the schema check, and the gate refuses every call under it: add the hash to each entry and sign the scope again. A standing approval with no `expires`, written before entries carried one, fails the schema check too. The gate refuses every call under a scope with an entry whose `expires` is missing, cannot be read or is later than `window.end`, with the reason "every standing approval needs an expires no later than the engagement window's end": fix each entry and sign the scope again.

A standing approval counts only when `autonomy.level` is `standing` or `autonomous`, only for a planned call (one that names a recorded plan and rank), and never for a never-auto effect the scope does not allow by name. A scope that lists standing approvals at level `ask` is refused, so a scope cannot list approvals the gate would quietly ignore. Set `autonomy.level: standing` or remove them, then re-sign. `autonomy` is explained below.

```yaml
autonomy:
  level: standing
  allow_never_auto: [data_change]   # ZAP active changes data on the target
standing_approvals:
  - {lane: web, tool: zap, profile: active, target: juice-shop.lab.test, exec_sha256: <placeholder: ZAP active has no profile file yet, so knight tools list prints no hash for it>, expires: "2027-12-31T23:59:59Z"}
```

### Autonomy and never-auto effects

The operator decides how far Knight runs on its own, and writes it into the signed scope. Nothing a target, a tool or a model writes can change it, because the gate reads it only from the verified scope.

| `autonomy.level` | Exploit and capture work runs when |
|------------------|------------------------------------|
| `ask` (default, and what a missing block means) | The operator signed that call, one at a time (`knight approve --call`) or in a batch over a plan (`knight approve --plan`) |
| `standing` | As for `ask`, or a standing approval in the scope matches it |
| `autonomous` | As for `standing`, or it is a planned call the gate allows on every other check (scope, window, exclusions, decoys, halt, capture segment), except never-auto effects the scope does not allow |

Recon, scanning, analysis and verification run on their own at every level, unless the catalog tags the call with a never-auto effect.

Some effects ask at every level unless the scope allows them by name. The catalog tags tools and profiles with them, and the gate adds `off_plan` itself:

| Effect | Means | Example |
|--------|-------|---------|
| `privilege_escalation` | Gains higher rights on the target | Atomic tests for root or SYSTEM |
| `credential_use` | Signs in with, or replays, credentials | nuclei `default-logins`, jwt_tool `live` |
| `persistence` | Leaves something behind that survives a restart | Scheduled tasks, new accounts |
| `data_change` | Changes or deletes data on the target | ZAP `active` submits forms |
| `off_plan` | Exploit or capture work no recorded plan chose | A hand-written call |

A call with one of these needs a signed approval (`knight approve --call`, or a batch from `knight approve --plan`), even at `autonomous`, unless the scope lists the effect under `allow_never_auto`:

```yaml
autonomy:
  level: autonomous
  allow_never_auto: [credential_use]
```

An `osint` lookup cannot be signed yet, because no approval binds a subject, so for a lookup whose source carries one of these effects `allow_never_auto` is the only way through ("OSINT subjects and sources" below).

Each effect must be named exactly. There is no wildcard and no `all`; an unknown name refuses the scope. Naming all five makes the run fully autonomous. Listing `off_plan` also lets hand-written exploit calls run unsigned. That is the operator's call to sign.

No level treats an unanswered request as a yes. A request nobody signs never runs, and a signed approval still expires (10<!--fact:approval_ttl_default--> minutes by default, 30<!--fact:approval_ttl_max--> at most). Every allowed call records what let it through (`signed` for its own approval, `batch` for a plan batch, `standing`, `autonomous`, or `none` for free class work), and `knight audit attempts` shows it. Use that to list everything that ran without its own signature.

### Knowledge level

`knowledge` says how much the tester is given before testing starts. It is optional; when it is present the gate checks it.

| Level | What Knight is given | How a run starts |
|-------|----------------------|------------------|
| `black_box` | The targets and nothing else, the view an outside attacker has | Scout builds the asset inventory from nothing. The gate refuses a black box scope that also lists `provided` material or test `accounts` |
| `gray_box` | Some inside knowledge, listed under `provided`, usually test accounts | Scout still maps the targets; lanes that sign in use the listed accounts |
| `white_box` | Full inside knowledge, listed under `provided`: accounts, source code, architecture documents, network maps, earlier reports | The provided material seeds the asset inventory and the plan, and source review and reverse engineering lanes can use it as their lanes land |

`provided` takes `accounts`, `source_code`, `architecture_docs`, `network_map` and `prior_reports`. The level is recorded with every run, so a report states which kind of test it was.

```yaml
knowledge:
  level: gray_box
  provided: [accounts, architecture_docs]
```

The gate enforces the level's shape today. The planner (`knight plan`) does not use provided material yet, and the lanes that read source code or binaries arrive in M6 and M7.

### OSINT subjects and sources

The `osint` lane asks third parties what an organization exposes ([osint.md](osint.md), [decision 0018](decisions/0018-osint-lane.md), [tools/osint.md](tools/osint.md)). A call names a subject, never a target, and the gate refuses it unless the subject and the source are both listed here. The block is signed with the rest of the scope, so nothing a source returns can add a subject or a source.

```yaml
osint:
  subjects:
    domains: [example.com]          # apex domains; a hostname under one counts as a hostname subject
    hostnames: [mail.example.net]
    organizations: ["Example Corp"]
    asns: [AS64500]
    ip_ranges: []                   # addresses and ranges, written at their network address
    code_orgs: [example-corp]
    cloud_accounts: []
  sources: [crtsh, rdap, mail_posture]
  third_party_lookups: allowed      # or offline_only for a covert engagement
  personal_data: redact             # or drop
  keep_raw: false
  dkim_selectors:
    example.com: [selector1]
  key_max_age_days: 90            # optional; how many days an API key may be used
```

| Field | Type | Required | Meaning |
|-------|------|----------|---------|
| `subjects` | map of kind to list | yes | What the lane may ask about. The kinds are `domains`, `hostnames`, `organizations`, `asns`, `ip_ranges`, `code_orgs` and `cloud_accounts`; there is no kind for a person, an email address, a username, a phone number or a social media handle, and the schema refuses any other key. Subjects match as targets do: lower-cased, trailing dot removed, ASCII only, ranges as networks. A hostname counts when it is listed or sits under a listed domain; a range counts when it sits inside a listed range. |
| `sources` | list of catalog ids | yes | The sources the lane may ask. A source not listed is refused. |
| `third_party_lookups` | `allowed` or `offline_only` | yes | `allowed` lets each listed source be asked, and each one sees the subject, the operator's IP address and any API key used; Knight announces nothing to anyone. `offline_only` keeps a covert engagement to data bundled with Knight and refuses every outside source. The field has no default, so the signed scope always says which. |
| `personal_data` | `redact` or `drop` | yes | What parsers do with a person-identifying field in a reply: a token keyed per engagement plus a category, or nothing. Counts survive either way. |
| `keep_raw` | boolean | no | Keep each source's full original reply, before redaction, encrypted under a key for the engagement. Off when unset. |
| `dkim_selectors` | map of domain to list of selectors | no | The DomainKeys Identified Mail (DKIM) selectors `mail_posture` checks for each domain. It checks no others. |
| `key_max_age_days` | whole number, 1 to 365 | no | How many days a source's API key may be used after it was added, 90 when unset, counted from the audit chain's `tool_key` entry that added the key. A lookup with a key added that many days ago or more is refused `key_too_old`, class `operator`, with nothing sent; replace the token at the source and add it again with `knight osint key add`. `knight doctor` warns of a key from 60 days, or from two thirds of a lower max once a lookup of that key has started or been refused `key_too_old`, since doctor reads no scope and learns the max from those entries. The value is signed with the scope, so only the operator who signs the scope can lengthen it. |

The gate also refuses an `osint` call that carries a `target` or a `resolved_address`, one whose subject the scope excludes or flags as a decoy, one to a source that does not take the subject's kind, one whose destination is not an endpoint the catalog lists for that source, and one whose destination resolves to an address in any block of the IANA IPv4 and IPv6 special-purpose address registries (private, loopback, link-local, shared, documentation, benchmarking, protocol assignment, AS112 and relay blocks among them), multicast and the reserved space above it, the deprecated IPv6 site-local block, and any IPv6 address outside global unicast space, which takes in every IPv4-mapped spelling. That destination address, which the call carries as `destination_address`, may not be one the scope excludes or flags as a decoy either. A subject or destination address the scope flags as a decoy also stops the osint lane. The gate checks the port too: a lookup to an online source must carry `egress_port: 443`, the one port the egress guard opens, and is refused with any other port or none, and a lookup to an offline source, which reaches nothing, may carry no port. While any scope target is not ASCII, every `osint` call is refused, as every target-lane call is. It refuses a lookup whose source the catalog tags with a never-auto effect unless the scope lifts each such effect under `autonomy.allow_never_auto`; no approval can sign a lookup until approvals bind a subject, and no source in the catalog carries such an effect today. Passive lookups need no owner's proof, even in `letter` mode (decision 0018, owner decision 6). Every lookup, refused ones included, is recorded in the audit chain. A subject is recorded only when the scope lists it and it has its kind's shape (a host name, an AS number, an address or range); any other is recorded as withheld, with fixed reason text.

## Where the halt flag lives

The gate reads the kill switch from `data.scope.halted`. The signed scope sets only the initial value: the harness keeps halt state in a separate, unsigned file it writes, `$KNIGHT_HOME/halt/<engagement>.json`, and lays it over the verified scope before it asks the gate (`audit.apply_halt` in `src/knight/audit.py`). Halting must not need a new signature, because the person stopping a test in a hurry may not hold the signing key, and a signature check must never stand between a stop request and the stop. The harness writes that document when anyone with the halt right asks, and the gate then refuses every call. Moving the flag changes where the gate reads it; the rule that anything other than an explicit `false` halts stays the same.

## Fields the harness and planner read

| Field | Type | Read by | Use |
|-------|------|---------|-----|
| `limits.requests_per_second_per_target` | whole number | `knight run` (`src/knight/run.py`) | The rate passed to tool profiles that take one. Any whole number from 1 to 10000<!--fact:rate_max-->; without it the default is 50<!--fact:default_rate--> (`DEFAULT_RATE` in `src/knight/profile.py`). The crawler caps itself at 10<!--fact:crawler_rate_cap--> requests a second whatever the scope says. The rate applies to each call, so several calls to one host at the same time each get the full rate; one rate split across a host's calls is not built. |
| `approvers` | list of passkeys | `knight scope verify`, `knight scope sign`, `knight approve`, `knight gate check`, `knight run` (`src/knight/passkey.py`) | The passkeys whose signature the scope, its approvals and its batches need beside the key file's; written by `knight approver add` and pinned per engagement ([passkeys.md](passkeys.md)). Each entry holds a name, public key, credential ID, model identifier, sync flag and attestation result. |
| `approval_signers` | `[webauthn]` or `[webauthn, ed25519]` | `knight approve`, `knight gate check`, `knight run` | `[webauthn]`, the default once approvers are listed, needs a passkey signature on every approval and batch. `[webauthn, ed25519]` also accepts the key file alone. |
| `require_attestation` | boolean | `knight approver add`, `knight scope verify`, `knight scope sign` | Accept only passkeys whose attestation chains to a vendor root in `$KNIGHT_HOME/attestation-roots/`. |
| `assets` | list of `{target, tier}` | `knight plan` (`src/knight/plan.py`) | Asset value tiers for the priority formula: `crown_jewel`, `standard` or `low` ([how-knight-decides.md](how-knight-decides.md)). A target with no entry counts as `standard`; when two entries name it, the highest tier wins. |
| `model_policy` | `local_only` or `allowlist` | `knight plan` (`src/knight/consult.py`) | Where typed data about the targets may go for model calls ([models.md](models.md)). Read before any advisor call: `local_only`, the default when unset, refuses a hosted provider such as `anthropic`; `allowlist` allows one only when `model_providers` names it. A local runner on the loopback address needs neither. |
| `model_providers` | list of strings | `knight plan` | Hosted model providers the engagement may send typed data to, each named exactly (`anthropic` today), read only when `model_policy` is `allowlist` ([decision 0017](decisions/0017-model-providers-and-advisor.md) point 7). A provider not named is refused before any call. |
| `limits.model_usd_max`, `model_usd_warn`, `tokens_max`, `model_requests_per_window` (`{requests, window}`), `model_calls_max`, `wall_clock_max` | numbers, an object and a duration | `knight plan` (`src/knight/consult.py`), `knight plan --estimate` | The advisor's budgets, in whichever shape fits how the model is paid for ([decision 0017](decisions/0017-model-providers-and-advisor.md) point 10): a dollar cap for pay-per-token API keys, counted only from prices set in `knight.toml`; a token cap; a request cap per time window; and for a local model, a cap on calls and on the advisor's own time. Each counts every advisor call the engagement's audit chain records, and `knight plan` checks them again before each plan's call. It reserves the call's worst case in the chain and refuses a call that could pass a cap, for that plan only. Once the counted usage has reached an engagement total (calls, tokens, dollars for a hosted provider, or the advisor's time), every later plan is refused the advisor; the request window is rolling. The record says which budget, when and why, and planning goes on with the rules ([models.md](models.md#budgets)). |

## Planned fields

These are in the schema so a scope written now keeps working, but the gate and harness do not read them yet.

| Field | Type | Planned use |
|-------|------|-------------|
| `limits`, other than `requests_per_second_per_target` and the model budgets | object | Run budgets and limits: `steps_per_job_max`, `no_progress_steps`, `bytes_out_per_target_max`, `concurrent_lanes`, `cpu_per_lane`, `memory_per_lane`, and `wall_clock_max` for tools ([architecture.md](architecture.md) section 20). `knight plan --estimate` reports `wall_clock_max` and `bytes_out_per_target_max` against its figures. |
| `accounts` | list of `{id, target, role, credential_ref}` | Test accounts the web and identity lanes sign in as. `credential_ref` is a vault handle, never the credential. |
| `ai_endpoints` | list of `{id, target, provider, account, provider_risk_accepted}` | Chat endpoints in scope, the model provider and account behind each, and whether the client accepted the risk that probe traffic trips the provider's abuse monitoring. |
| `capture_consent` | list of `{segment, owner_consent_ref}` | The network owner's consent for each capture segment. Milestone M6, with the capture lane. |
| `source_ips` | list of addresses | Source addresses announced to the white cell, so the client can tell Knight's traffic from a real attack. |
| `white_cell` | list of `{name, contact, role}` | People on the client side who can confirm the test is authorized or stop it. |

## Changing the format

A change to the scope format is a major version ([maintenance.md](maintenance.md)). Change the schema, this page, the example and the gate tests in the same pull request.
