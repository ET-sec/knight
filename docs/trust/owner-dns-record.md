# The owner's DNS record

Status: built, [decision 0014](../decisions/0014-proof-of-authorization.md). The exact record format, check timing and revocation are in [scope.md](../scope.md) and the decision's as-built section; this page explains the idea.

Acronyms: Domain Name System (DNS), text record (TXT), DNS Security Extensions (DNSSEC), DNS over HTTPS (DoH), Hypertext Transfer Protocol Secure (HTTPS), Automatic Certificate Management Environment (ACME), Secure Hash Algorithm 256 (SHA-256), Secure Hash Algorithm 1 (SHA-1), Delegation Signer (DS), certificate authority (CA).

## What it is

The client adds one TXT record in their DNS provider, the same kind of record they add to verify a domain for Google Workspace or Microsoft 365. Its name starts with a random label Knight makes for the engagement, and its value holds the SHA-256 of the exact targets, window and engagement the client agreed to, plus an expiry date. `knight authorize record` prints the exact name and value to send.

Only someone who controls a domain's DNS can add a record to it, which is how certificate authorities check domain control for a certificate (the ACME DNS-01 challenge Let's Encrypt uses).

## Who uses it

Every client in `letter` mode with a domain target. Any DNS administrator can add it; nothing needs installing.

## How Knight verifies it

Automatically. The harness asks independent DoH resolvers (Cloudflare and Google, the ones Knight ships), and every answer must agree. Knight validates DNSSEC itself from the root trust anchors and never trusts a resolver's own validation flag. It checks before the first call to each domain and again on a timer during long runs. Deleting the record is the client's own off switch.

## Modes and default

Required in `letter` mode for each domain target (or the [file on the web server](owner-well-known-file.md) for a single host). In `internal` mode, required for a target or resolved address outside the free ranges (the private ranges and the administrator's ranges) and not needed inside them ([decision 0030](../decisions/0030-authority-and-policy.md)). Not used in `self_owned` mode.

A record in a zone validated from the root opens every class of call. A record in an unsigned zone, or in one whose chain holds a SHA-1 signature or a SHA-1-only DS link, opens recon and scan calls only. For a host the scope lists under `well_known`, Knight looks for this record first, and the file is read only when the record gives no proof.

## What leaves the machine

DNS queries for the record's name, sent to the resolvers in `config/knight.toml`. The random label keeps the record from announcing the test to anyone who does not know it.

## What it stops, and what it does not

- It stops an operator from testing a public domain without the owner publishing a record for that exact scope.
- It does not prove the person who added it has authority to approve a test. That check stays human.
- It does not cover the server a name points to; the [public address proof](owner-address-proof.md) and, for a private range, the [attested addresses](owner-attested-addresses.md) cover that.
- Limits in [LIMITATIONS.md](../../LIMITATIONS.md): an attacker who controls every resolver's answers can replay an old signed answer until its signature expires, so the record's own expiry should be short.

## Sources

- [Decision 0014](../decisions/0014-proof-of-authorization.md) and its sources (RFC 8555 ACME, CA/Browser Forum ballot SC-067).
