# `OWNER-NUMBER`: ZAP's API scan reads the definition with Knight's own reader, in the container, and builds every request on the call's origin

Status: proposed, 2026-12-02, and built with this record in M3b part 3. The record's number is the owner's to give at landing. Code: `profiles/web/zap.api.yaml`, `containers/zap-active/active.py` (`definition_requests`, `scan_api`, `history_check`), `src/knight/profile.py` (`api_fields`), `src/knight/run.py` (`api_slots`), `policy/gate.rego` (the `api_definition_ok` rules), `src/knight/changelog.py`, `lab/apishop/`.

Acronyms: architecture decision record (ADR), application programming interface (API), JavaScript Object Notation (JSON), YAML Ain't Markup Language (YAML), Uniform Resource Locator (URL), Secure Hash Algorithm 256 (SHA-256), Structured Query Language (SQL).

## Context

ZAP's active profile, `zap.active`, finds what it attacks by crawling the target's pages and by the seed paths a call names. An API often has no pages to crawl: what it answers is written in its definition, an OpenAPI file or a GraphQL schema. That definition is a file the client or an outsider wrote, and it can name other servers, other ports, absolute paths, links to other documents and example values that are host names or addresses. ZAP's own importers read a definition's server list and follow its outside links, so a hostile file could point the scan off the approved origin before any check of Knight's sees a request.

## Decision

1. **A profile of its own.** `zap.api` is a new profile in the `zap-active` image, class `exploit` with the never-auto effect `data_change`, on knight-net alone, with the active scan's one scan policy. It runs no spider and opens no seed. `zap.active` is unchanged.
2. **The definition is an input member pinned in the signed scope.** The operator keeps the file with `knight input add`; the scope's `api_definitions` entry binds its SHA-256 and size to one target, scheme and port, with its base path, kind and format and the `methods` and `values` words the owner allows. The call names the file by its hash. The harness names the one entry that lists it for the call's origin, and fills the base path, kind and format as slots, so the approval's argument hash binds them. A caller's own entry id or words are discarded.
3. **Knight's own reader, in the container.** `containers/zap-active/active.py` reads the file before ZAP starts, after checking its hash a third time. It reads OpenAPI 3 and GraphQL schemas given as introspection results, in JSON or YAML; YAML through PyYAML's parser events alone, with no constructor. Size, depth, value count, `$ref` depth and GraphQL's counts of types and fields are capped, and one of these passed refuses the whole file. The counts of operations read and built, parameters to an operation, values built for one body and steps of reading its objects, properties to a body object and arguments to a field, and the length of a path, are capped too, and what passes one is skipped and counted; the cap on operations built, and GraphQL's cap on operations read, end the read there and are counted once. Swagger 2.0 is not read. ZAP's importers are never used.
4. **Every request is built on the call's origin.** The reader never reads a server list, a callback or a link for a URL. Each request is the call's origin, the entry's base path and a path held to the seed characters; an operation whose path is absolute, traverses or holds an escape is skipped, and a `$ref` outside the document refuses the file. Each request enters ZAP once, with redirects off.
5. **Three methods words, two values words.** `read` sends `GET` and `HEAD` and GraphQL queries, `write` adds `POST`, `PUT`, `PATCH` and GraphQL mutations, and `destructive` adds `DELETE`, which the gate allows only on a target the scope marks staging. `fixed` sends Knight's own word for each type; `examples` sends a definition's example only in the form of its schema's type: for a string a short word that is not `localhost` and not a hexadecimal number, for an integer or a number a plain decimal number; and whatever type the definition gives it, a number or a string of digits alone is sent only when no resolver reads it as a usable address.
6. **The history is the check of what went.** ZAP's method filter does not confine a scan, so after the scan the wrapper reads every message in ZAP's history and withholds the report when one left the origin or used a method the call did not allow.
7. **What is recorded.** The run record holds the definition's hash and size and the reader's counts, never its text. The change log entry names the scope entry, the hash, the kind, format and base path, and both words. A `GET` or `HEAD` finding is replayed through `replay.active`, as an active-scan finding is; a finding on any other method stays a candidate.

## Editions

One codebase, three setup modes ([decision 0011](0011-editions-one-package-three-modes.md)). Solo is the only mode with code; team and enterprise are design only, not built.

| Mode | How an API scan is set up and run |
|------|-----------------------------------|
| Solo (built in M3b part 3) | The operator keeps the file with `knight input add`, lists it in the signed scope, and approves each call |
| Team (design only, not built) | Nothing moves: the scope entry, the reader, the gate rules and the approval are the same code |
| Enterprise (design only, not built) | The team shape; nothing moves |

## Alternatives considered

- **ZAP's OpenAPI and GraphQL importers.** They read the definition's servers and follow its outside references inside ZAP, where no check of Knight's sees the requests before they go. Lost: the origin could not be held by Knight's code.
- **A plan input on `zap.active`.** One profile with two shapes would carry the definition input on every active call, and its catalog row could not say which shape a call is. Lost to a profile of its own.
- **JSON only, with the operator converting YAML by hand.** Simpler to read, but a hand conversion is a step outside the record, and its output is not the file the client gave. The choice is YAML read in the container with the same caps.
- **The file on standard input with no wrapper.** A new feed in the harness for unwrapped tools, with one hash check in the container in place of two. Lost to the wrapper, which already hands members over as checked input frames.
- **A separate small image that turns the definition into a request list.** Two containers a call and a list that travels between them. Lost to one reader inside the scan's own container.
- **Routes on the Juice Shop lab.** Juice Shop has no clean twin for each weak operation, and what its own definition holds is not the lab's to choose. Lost to `apishop`, a practice API built with its answer key.

## Consequences

- The `zap-active` image carries the in-image wrapper, built from source as nmap's is, and the 16 pinned PyYAML files the reader imports; a change to `sandbox/wrapper/` moves its tag with nmap's and naabu's (LIMITATIONS.md), and the new image reaches knight-net, where `zap.api` runs and every build is refused, only by `knight net images export` and `sandbox/vm/knight-net.sh build`.
- An API that needs a signed-in caller is scanned as an outsider sees it: the profile has no credential input.
- The adaptive injection suite gains the `api_definitions` family, which drives the reader with hostile definitions ([decision 0016](0016-injection-suite.md), the note of 2026-12-02).
- The definition file is kept in plaintext under the Knight home and outlives the engagement, as every input member does (LIMITATIONS.md).
