# 0030: The owner's proof opens call classes by its strength

Status: accepted, 2026-10-30. Supersedes in part [decision 0014](0014-proof-of-authorization.md), items 1 and 9. Slice 3A step 5 is built: the strength of each proof and the gate rule below. Step 6 is built: internal mode and the never-connect list, in the section of that name. Later steps of slice 3A add the rest of the authority controls (07 AUTHZ-05 to AUTHZ-07) to this record. Code: `src/knight/authorize.py`, `src/knight/doh.py`, `src/knight/ranges.py`, `src/knight/run.py`, `policy/gate.rego`; tests: `tests/test_authorize.py`, `tests/test_doh.py`, `tests/test_ranges.py`, `tests/test_run.py`, `policy/gate_strength_test.rego`, `policy/gate_internal_test.rego`.

Acronyms: Domain Name System (DNS), DNS Security Extensions (DNSSEC), Delegation Signer (DS), Request for Comments (RFC), Internet Protocol version 4 and 6 (IPv4, IPv6), text record (TXT), Secure Hash Algorithm 1 (SHA-1), Secure Hash Algorithm 256 and 384 (SHA-256, SHA-384), Rivest-Shamir-Adleman (RSA), Open Policy Agent (OPA), Hypertext Transfer Protocol Secure (HTTPS).

## Context

Under decision 0014 every owner's proof that held opened every class of call. A record in an unsigned zone, which anyone who can answer for the zone on the path to every configured resolver can forge, opened exploit and capture calls as a record validated from the root did. So did a zone still signed with SHA-1, whose signatures are no longer a strong check, and the file on one host, which Knight fetches from one vantage point. Item 1 asked for "a verified proof" and item 9 let an attestation stand for an address; neither said how much a proof should open.

07 AUTHZ-05 says gated work needs validated or address-bound proof. Recon and scan calls only look; analyze, verify, exploit and capture calls act on what they find or reach deeper, so they need a proof an attacker on the network path cannot forge.

## Decision

1. **Every proof that holds carries a strength**, written by the harness beside `verified` or `attested` in `authorization.domain_proofs` and `authorization.address_proofs`. A proof that does not hold carries none.

   | `strength` | Written when | Opens |
   |---|---|---|
   | `validated` | a TXT record in a zone Knight validated from the root, with no SHA-1 signature or SHA-1-only DS link on the chain | every class |
   | `address_bound` | a record in the address's reverse zone validated the same way, or the file served from the address for one host (still limited to web calls that name the host) | every class |
   | `attested_private` | an attestation of a private, loopback, link local or carrier shared range | every class |
   | `validated_legacy` | a validated record, forward or reverse, whose chain holds an RSASHA1 or RSASHA1NSEC3SHA1 signature, or a zone whose keys match its parent's DS records only through SHA-1 digests | recon and scan |
   | `unsigned` | a record, forward or reverse, in an unsigned zone that every resolver agrees on | recon and scan |
   | `well_known` | the file on one host at `/.well-known/knight-authorization.txt` | recon and scan |
   | none | an old harness or a direct OPA caller | recon and scan |

   A strength the gate does not know opens no class.
2. **SHA-1 is found by the validator.** `doh.Validator` marks a zone that signed an answer it checked with algorithm 5 or 7 using one of its own keys, and an answer is legacy when any zone from the root down to the one holding it is marked. RFC 8624 still lets a validator accept a DS record with a SHA-1 digest (digest type 1), so a zone whose keys match its parent's DS records only through SHA-1 digests is marked too; a SHA-1 digest beside a SHA-256 or SHA-384 one that also matches marks nothing. The DS set is signed as a whole, so a resolver can neither drop the stronger digest nor add one. Resolvers that disagree about it disagree about the answer, and the proof is refused.
3. **The gate opens a call's class by the strength** (`proof_class_ok` in `policy/gate.rego`): a letter mode target is proven only by an entry whose proof holds and opens the call's class, and the same rule applies to the proof of the address a call reaches. The lists sit in the gate (`strong_proofs`, `weak_proofs`, `weak_classes`) and in `authorize.py` (`STRONG`, `WEAK`, `WEAK_CLASSES`), and a test holds them equal.
4. **The refusal says why**: "the owner's proof for X is unsigned, which opens recon and scan only; this call is exploit class". It counts toward the injection pause as any refusal a target could steer, since a target could point Knight at an entry whose proof is weaker.
5. **`knight authorize check` prints the strength** of each proof that holds and what it opens.

## Internal mode and the never-connect list

Under decision 0014 an `internal` scope carried an approver name and a ticket id, and the gate asked for no owner's proof at all, so a public address the operator's organization does not run passed on the operator's word.

6. **Internal mode reaches the free ranges with no proof.** The free ranges are the private ranges (RFC 1918 and `fc00::/7`) and the IPv4 ranges the administrator lists under `[internal] ranges` in the root owned `/etc/knight/knight.toml`. A listed range must be a /22 to a /32, written without host bits, and clear of the never-connect list and loopback; IPv6 ranges wait for slice 3.7a. One bad entry refuses the whole list, which then opens nothing. `src/knight/ranges.py` reads the list, the harness writes it into the verified scope as `admin_ranges` (a harness field a scope file cannot set), and the gate checks each entry again before it uses one.
7. **Outside the free ranges internal mode needs the owner's proof**, the same proof and strength rule as `letter` mode. The first ask judges the entry: an address entry outside the free ranges needs its proof. A name is judged at the address it resolves to: inside the free ranges it needs nothing, and outside them both the address and the name need the owner's proof.
8. **Every change to the administrator's list is recorded** in the engagement's audit chain as `internal_ranges`, with the list, its hash and the hash of the record before it. A list refused whole is recorded as the empty list in force, with the reason. `knight doctor` shows the list in force.
9. **The never-connect list applies in every mode.** Its rows are `addresses.NEVER_V4` and `addresses.NEVER_V6` without loopback, which the run loop refuses off the lab on its own terms. The IPv6 rows came later: the gate at first held the IPv4 rows only, so a cloud metadata address inside `fc00::/7` was free in internal mode. The gate refuses a target or a resolved address on any row, whatever the mode or proof, and `knight run` refuses a literal address on a row before any claim.
10. **Counting.** A refused internal target outside the free ranges counts toward the injection pause, since a target could steer Knight toward one, unless no entry of the scope is free or proven: such a scope cannot have been steered, it was written that way. A scope that lists a name always counts, since the harness hands the gate the proofs of the call's own entries only, and another name may resolve to an address its owner proved. A never-connect refusal counts in every mode.

## Alternatives considered

**Keep one tier.** Simplest, and an unsigned zone keeps opening exploit calls on the word of whoever answers DNS on the way.

**Refuse weak proofs outright.** Safer, and it would stop many owners from being tested at all: most zones are unsigned, and some hosts can only serve a file. Recon and scan calls on a weak proof keep those engagements possible.

**Let an internal approver open public targets.** The approver and ticket are text the operator writes; anything running as the operator could write them too. The owner's proof is the check a same user process cannot make up.

**Accept administrator ranges of any size.** A /8 on the list would make internal mode as loose as before for that block; a /22 keeps the list to networks an administrator can name.

**Treat SHA-1 zones as strong.** Most validators still accept RSASHA1 (RFC 8624 keeps validation of it), so Knight validates them too; it marks them so the owner learns why exploit calls are refused.

## Consequences

- An owner with an unsigned zone or only a host file gets recon and scan. To open more, they sign the zone with a current algorithm, publish the record in a validated reverse zone, or serve the file from the address.
- A proof written before this change has no strength and reads as the weakest, so a scope checked by an older harness opens only recon and scan until it is checked again.
- Fixtures in the policy tests carry a strength wherever they meant a full proof.
- An internal scope that named public targets on the operator's word is refused until the owner publishes a proof or the administrator lists the range. `knight authorize check` fails for an address entry outside the free ranges whose proof does not hold, notes a name entry whose proof does not hold without failing, since the name may resolve inside them, and names each free entry.
- The administrator's list is only as strong as the file's ownership check: it stops a process running as the operator, and anyone with root can change it ([LIMITATIONS.md](../../LIMITATIONS.md)).

## Notes

- Note, 2026-11-01: slice 3.7a pull request 2 lets the administrator list IPv6 ranges under `[internal] ranges` ([decision 0042](0042-ipv6-reach.md), item 5), so item 6's "IPv6 ranges wait for slice 3.7a" no longer holds. An IPv6 entry must be a /48 (`ranges.ADMIN_MIN_PREFIX_V6`) or narrower, written in its one spelling (RFC 5952) with no host bits, inside 2000::/3 or fc00::/7, and clear of every never-connect row and of ::1. One bad entry still refuses the whole list, and the gate counts the IPv6 entries as free ranges as it counts the IPv4 ones.
