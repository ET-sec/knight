# The owner's file on a single web server

Status: built, [decision 0014](../decisions/0014-proof-of-authorization.md) item 4.

Acronyms: Domain Name System (DNS), text record (TXT), Hypertext Transfer Protocol Secure (HTTPS), Hypertext Transfer Protocol (HTTP), Automatic Certificate Management Environment (ACME), information technology (IT).

## What it is

For a client who can put files on their website but cannot easily add a DNS record. Say the target is `shop.example.com`, and the company's DNS is run by a parent company's IT team that takes weeks to add a record. The shop's web developer can still upload a file. So the client uploads a small text file to:

```
https://shop.example.com/.well-known/knight-authorization.txt
```

The file holds the same one-line value the DNS record would hold. Only someone who controls that website can put a file there, so it shows control of that one host. It is the same choice Let's Encrypt offers: prove a domain with a DNS record (DNS-01) or with a file on the web server (HTTP-01).

## How Knight verifies it

Knight downloads the file over HTTPS, refuses redirects, requires a valid certificate, and checks the value against the scope. Hosts that use this method are listed in the scope under `authorization.well_known`, so Knight never sends a request to a host the scope did not name for it.

## Modes and default

Used for each host listed under `authorization.well_known`, in `letter` mode and in `internal` mode outside the free ranges ([decision 0030](../decisions/0030-authority-and-policy.md)). Knight looks for the host's own DNS record first; when that record holds, it proves the name with its zone's strength, and the file is read only when it does not. The same file, served from a public address for this host, also proves that address for web calls that name the host on port 443 ([owner-address-proof.md](owner-address-proof.md)).

## What leaves the machine

One HTTPS request to that host for that one file.

## What it stops, and what it does not

- It covers only that exact host. It says nothing about the parent domain or other subdomains, where a DNS record at the parent can cover subdomains the scope lists.
- Knight fetches it from one network location, where DNS gets several independent resolvers that must agree. So it is the weaker of the two: the proof records `method: well_known` and strength `well_known`, which opens recon and scan calls only.
- Removing the file revokes the proof, the same way deleting the DNS record does.

## Sources

- [Decision 0014](../decisions/0014-proof-of-authorization.md) and [scope.md](../scope.md).
- Let's Encrypt, challenge types (HTTP-01 and DNS-01): https://letsencrypt.org/docs/challenge-types/ , checked 2026-10-15.
