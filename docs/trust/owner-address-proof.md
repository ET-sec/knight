# The owner's proof for a public address

Status: built, [decision 0030](../decisions/0030-authority-and-policy.md) and the dated note of 2026-10-30 on [decision 0014](../decisions/0014-proof-of-authorization.md). The exact names, values and refusals are in [scope.md](../scope.md#the-owners-proof).

Acronyms: Internet Protocol (IP), IP version 4 and 6 (IPv4, IPv6), Domain Name System (DNS), text record (TXT), DNS Security Extensions (DNSSEC), Secure Hash Algorithm 1 (SHA-1), Hypertext Transfer Protocol Secure (HTTPS), Transport Layer Security (TLS), Registration Data Access Protocol (RDAP), Request for Comments (RFC).

## What it is

A hostname can point at anyone's server, and a registry record says who holds an address block, not who agreed to a test. So a public address a call reaches, as a target or as the address a name resolves to, needs a proof the address's owner publishes. There are two:

- **A record in the address's reverse DNS zone.** The same TXT value as the [DNS record](owner-dns-record.md), at `_<token>._knight-authorization.` under the address's reverse name, or under its /24<!--fact:reverse_zone_prefix_v4--> zone for IPv4 or /48<!--fact:reverse_zone_prefix_v6--> zone for IPv6, where one record covers every address in the zone. Whoever runs the reverse zone controls the address: the hosting provider for most cloud and shared addresses, the client for their own allocation.
- **The scope's file served from the address.** For a host the scope lists under `well_known`, Knight connects to the address itself and asks for the [owner's file](owner-well-known-file.md), naming the host in TLS and in the Host header.

## How Knight verifies it

The reverse zone is asked first, through every configured resolver, which must agree, with DNSSEC validated from the root as for any record. An alias at either name is refused, so a reverse zone delegated under RFC 2317 classless names cannot carry the proof. The served file is fetched over HTTPS on port 443 from the address, trusting only the certificate authorities Knight pins, following no redirect. Knight fetches it when the reverse zone gives no proof, and also when the reverse zone's proof is weak (an unsigned zone or one held through SHA-1), so a stronger file is never hidden behind a weak record. Knight never looks up or dials an address on the never-connect list.

## What each proof opens

Each proof carries a strength, and the gate opens call classes by it:

| Proof | Strength | Opens |
|-------|----------|-------|
| Reverse zone record, validated from the root | `address_bound` | Every class, for any call to the address |
| Reverse zone record, unsigned zone or held through SHA-1 | `unsigned` or `validated_legacy` | Recon and scan only |
| File served from the address for one host | `address_bound`, bound to the host and port 443 | Every class, for a one port web call to port 443 that names the host; never a scan by address, since other tenants can share the address |

When a weak reverse record and a served file both hold, both are written and the gate takes whichever opens the call.

## Modes and default

Required in `letter` mode for every public address a call reaches, and in `internal` mode for every public address outside the administrator's ranges. A private, loopback, link local or carrier shared range is proven by the operator's [attestation](owner-attested-addresses.md) instead. Not used in `self_owned` mode.

## What leaves the machine

DNS queries for the reverse names, sent to the resolvers in `config/knight.toml`, and for the served file one HTTPS request to the address.

## What it stops, and what it does not

- It stops a proven domain from being pointed at someone else's server, and a registry's owner record from standing in for the owner's agreement.
- A deliberate cost: an engagement against hostnames also proves the addresses that host them, and a client behind a shared front (a content delivery network) can prove only through the file, for web calls that name the host.
- It does not prove the person who published it had authority to approve a test. That check stays human.

## Sources

- [Decision 0030](../decisions/0030-authority-and-policy.md), [decision 0014](../decisions/0014-proof-of-authorization.md) and [scope.md](../scope.md).
- RFC 2317, classless in-addr.arpa delegation: https://www.rfc-editor.org/rfc/rfc2317 , checked 2026-10-30.
