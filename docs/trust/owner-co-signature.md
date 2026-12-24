# The owner's co-signature

Status: built, [decision 0014](../decisions/0014-proof-of-authorization.md) item 7. Recommended for technical clients, never required.

Acronyms: Secure Shell (SSH), Domain Name System (DNS), text record (TXT), Elliptic Curve Digital Signature Algorithm (ECDSA), RSA (Rivest, Shamir and Adleman, the algorithm's authors).

## What it is

A client who is comfortable with a terminal can sign the scope's authorization summary with their own SSH key, using `ssh-keygen -Y sign -n knight-scope`, which ships with Windows 10 and later, macOS and Linux. They publish the public key in a second TXT record next to the first one. Knight then has both the owner's DNS record and the owner's own signature over the same summary.

## How Knight verifies it

`ssh-keygen -Y verify` against the published key, with the namespace pinned to `knight-scope`. Each published key is parsed first, and only these are accepted: Ed25519 (`ssh-ed25519`, and the security key type `sk-ssh-ed25519`, which OpenSSH names with an `@openssh.com` suffix), ECDSA P-256 (`ecdsa-sha2-nistp256`), and RSA (`ssh-rsa`) with at least 2048 bits and exponent 65537. OpenSSH itself accepts RSA down to 1024 bits, so Knight's floor is stricter. Every refused key is recorded with its reason, and past 8 refused keys one line gives their count, their total length and one Secure Hash Algorithm 256 (SHA-256) hash, since the zone chooses how many it publishes. When `ssh-keygen` refuses the signature, the record gives the one of its own fixed phrases Knight knows, such as `incorrect signature`, or its exit status, and never its output, since the client wrote the signature file.

## Modes and default

Optional in every mode that uses the owner's proof. A failure in this check never fails the DNS proof it belongs to; it is recorded.

## What leaves the machine

A DNS query for the key record.

## What it stops, and what it does not

- It adds the owner's own signature on top of the DNS record, which helps when the client wants a signed record of exactly what they agreed to.
- It does not add authority. Like the DNS record, it shows control of a key. Whether the signer may approve a test stays a human check.

## Sources

- [Decision 0014](../decisions/0014-proof-of-authorization.md) and [scope.md](../scope.md).
- OpenSSH `ssh-keygen -Y` signatures: https://www.openssh.org/txt/release-8.1 , checked 2026-10-15.
