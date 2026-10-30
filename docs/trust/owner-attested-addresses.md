# Attested addresses

Status: built, [decision 0014](../decisions/0014-proof-of-authorization.md) item 9 as narrowed by its dated note of 2026-10-30 and [decision 0030](../decisions/0030-authority-and-policy.md).

Acronyms: Internet Protocol (IP), IP version 4 and 6 (IPv4, IPv6), Registration Data Access Protocol (RDAP), Domain Name System (DNS), Network Address Translation between IPv6 and IPv4 (NAT64), Request for Comments (RFC).

## What it is

An address in a private, loopback, link local or carrier shared range has no registry owner and no public DNS of its own to check. So for those ranges the operator attests in the scope, under `authorization.attested`, that the client's letter names the range's owner, and the attestation proves the range. The ranges are 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8, ::1/128, fe80::/10 and fc00::/7.

A public range can still be listed under `attested`. Knight then asks the regional internet registry over RDAP who holds the block and records a match as supporting evidence beside the address's own proof. It never proves the range or an address in it: a public address needs a record in its reverse DNS zone or the scope's file served from it ([owner-address-proof.md](owner-address-proof.md)).

## How Knight verifies it

A private range stands on the attestation alone and is recorded as attested by a person, with strength `attested_private`, which opens every class. For a public range, the attested range must sit inside the block the registry returns and be no wider than the size cap, and the owner named in the scope must match the registry's network or registrant name as whole words; the result is kept under `supporting`. Ranges that carry or translate other addresses, such as 6to4 and NAT64 prefixes, are refused. The exact rules are in [scope.md](../scope.md#the-owners-proof).

## Modes and default

In `letter` mode, the proof for a private, loopback, link local or carrier shared target or resolved address. In `internal` mode the private ranges and the administrator's ranges need no proof, so an attestation is read for a loopback, link local or carrier shared address. Not used in `self_owned` mode, which has its own `owned` list.

## What leaves the machine

Nothing for a private range. RDAP queries to the registries for a public range listed under `attested`.

## What it stops, and what it does not

- It stops a name proven in DNS from being pointed at a private address the letter does not cover.
- It is a person's statement. It is never recorded as proven by the owner, and reports say so.
- A registry match on a public range says who holds the block, not that they agreed to this test, so it opens nothing.

## Sources

- [Decision 0014](../decisions/0014-proof-of-authorization.md) (RFC 9083, RDAP responses), [decision 0030](../decisions/0030-authority-and-policy.md) and [scope.md](../scope.md).
