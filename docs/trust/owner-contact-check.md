# The owner's security contact

Status: built, [decision 0014](../decisions/0014-proof-of-authorization.md) item 8. Recorded when found, never required; the phone callback that `letter` mode requires is a separate record ([scope.md](../scope.md#the-owners-proof)).

Acronyms: Request for Comments (RFC), Hypertext Transfer Protocol Secure (HTTPS).

## What it is

Many organizations publish a `security.txt` file at `https://<host>/.well-known/security.txt`, defined in RFC 9116 with a required `Contact` and `Expires` field. Knight reads it for each target, records each contact by its hash and whether the file is current, and prints a confirmation message for the operator to send through that contact. Knight never sends anything itself.

The host writes the file, so Knight keeps and prints none of it as text. The `contact_check` entry records each contact and the `Expires` value by its length and Secure Hash Algorithm 256 (SHA-256) hash. The terminal prints the contacts the same way, and for `Expires` only whether the file is current. Past 8 contacts, the entry and the terminal give one line with their count, their total length and one hash of them all. When the file is served with a `Content-Type` other than `text/plain`, the reason in the entry and on the terminal names that content type by its length and hash. The operator reads the contacts in the file itself, at the address the entry records.

To match a value read in the file to its hash, take the text after the first colon of its `Contact:` or `Expires:` line, with the whitespace around it removed, and hash its UTF-8 bytes with no line break after them, as `printf '%s' '<value>' | sha256sum` does; `echo` adds a line break and gives another hash. The length is the value's count of characters. A byte that is not UTF-8 counts as one character and is hashed as the host sent it, and when the file names `Expires` more than once Knight takes the last. With 8 contacts or fewer each has a hash of its own. Past 8, no single contact can be matched: the one hash covers the list as Python's `json.dumps(contacts, ensure_ascii=False)` writes it, an array of strings in the file's order with a comma and a space between items, such as `["https://example.com/a", "https://example.com/b"]`, and the length is the sum of the contacts' lengths.

## How Knight verifies it

It only reads and records. The file must be served as `text/plain`, and an `Expires` without a time zone counts as invalid. A reply through this contact is the operator's to keep and is not the phone callback. In `letter` mode the operator also calls the client back on a number the client publishes and records that call with `knight authorize callback` ([scope.md](../scope.md#the-owners-proof)); Knight runs no letter mode call until such a record for the scope's summary confirms the signer's authority.

## What leaves the machine

One HTTPS request per host for `security.txt`.

## What it stops, and what it does not

- It gives the operator a channel to confirm the engagement with someone at the client who is not the person who signed the letter.
- A missing file is recorded and refuses nothing, because many owners do not publish one.

## Sources

- RFC 9116, A File Format to Aid in Security Vulnerability Disclosure: https://www.rfc-editor.org/rfc/rfc9116 , checked 2026-10-15.
- [Decision 0014](../decisions/0014-proof-of-authorization.md).
