# The owner's security contact

Status: built, [decision 0014](../decisions/0014-proof-of-authorization.md) item 8. Recorded when found, never required.

Acronyms: Request for Comments (RFC), Hypertext Transfer Protocol Secure (HTTPS).

## What it is

Many organizations publish a `security.txt` file at `https://<host>/.well-known/security.txt`, defined in RFC 9116 with a required `Contact` and `Expires` field. Knight reads it for each target, records the contact and whether the file is current, and prints a confirmation message for the operator to send through that contact. Knight never sends anything itself.

## How Knight verifies it

It only reads and records. The file must be served as `text/plain`, and an `Expires` without a time zone counts as invalid. The operator records the reply (who confirmed, who called, the number and where it is published, when, by what channel, and the outcome) with `knight authorize callback`, which signs it into the engagement's audit chain; in `letter` mode Knight runs no call until a record for the scope's summary confirms the signer's authority.

## What leaves the machine

One HTTPS request per host for `security.txt`.

## What it stops, and what it does not

- It gives the operator a channel to confirm the engagement with someone at the client who is not the person who signed the letter.
- A missing file is recorded and refuses nothing, because many owners do not publish one.

## Sources

- RFC 9116, A File Format to Aid in Security Vulnerability Disclosure: https://www.rfc-editor.org/rfc/rfc9116 , checked 2026-10-15.
- [Decision 0014](../decisions/0014-proof-of-authorization.md).
