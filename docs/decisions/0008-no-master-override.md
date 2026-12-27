# 0008: No universal override key or passkey

Status: accepted, 2026-10-13

Acronyms: Request for Comments (RFC), Internet Protocol (IP), Web Authentication (WebAuthn), Domain Name System (DNS), Internet Protocol version 6 (IPv6).

## Context

Knight refuses a call that has no signed scope, falls outside the scope, needs an approval it does not have, or arrives after the kill switch. Users will ask for a way past those refusals: a test on their own home lab with no paperwork, a demo in front of a class, a lab whose scope file was lost. One proposed answer is a master override: a key, passkey or flag that tells Knight to skip the gate.

Knight is open source under Apache 2.0. Anything compiled into it, or any secret that disables its checks, is published to everyone who reads the repository.

## Decision

Knight ships no universal override. There is no built-in key, passkey, environment variable or hidden flag that disables the gate or the scope check.

There are four legitimate paths:

1. **Self-attested scope for systems the operator owns.** `knight init --self-owned` creates a scope in which the operator attests ownership instead of attaching a third party's authorization letter. It allows loopback, the bundled lab network, and private ranges the operator lists one at a time, each no larger than a /24 (IPv4) or /120 (IPv6), each with its own ownership statement. A private address is not proof of ownership: employer, school, landlord, hotel and cloud networks use the same ranges, and testing them needs `letter` or `internal` mode. Public addresses, public hostnames and any hostname outside the bundled lab are refused. The attestation, the operator's identity and the ranges are recorded in the audit log and printed on every report from that run.
2. **Per-install generated keys.** Each install generates its own approval and signing keys on first run. Nothing about one install's keys helps against another's.
3. **Signed policy changes in team mode.** A user with the admin role can change policy, but only through a signed change (WebAuthn in team mode) that is recorded in the audit chain, goes through the policy tests, and is shown on the next report.
4. **Forking.** Apache 2.0 lets anyone fork Knight and change the gate. A fork is a different tool under its own name and its own responsibility; Knight's run records and reports state the version and commit they came from, so a forked run cannot pass as a Knight run.

## Alternatives considered

**A master passkey or key held by the maintainers.** Why not: in open source code, the verification logic is public. Either the key is in the repository, which makes it a public backdoor, or it is held privately, which makes the maintainers a single point of compromise for every install and puts them in the position of approving other people's tests. Both are worse than no key.

**An override flag such as `--force` or `--no-gate`.** Why not: anything that reads the planner's output or the operator's shell history could use it, including an injected instruction that reaches an agent client driving Knight. It would also turn every safety claim in the documentation into "unless someone typed the flag".

**An unlock code that expires or is bound to a machine.** Why not: still a backdoor; it only changes how long it lasts.

## Consequences

- Some legitimate users will be slowed down: a tester whose client's scope is outside private ranges must write a real scope with an authorization reference. That is the intended cost.
- The self-owned path must be tested hard: address canonicalization, IPv4-mapped IPv6, DNS names that resolve to public addresses, and rebinding. Those tests will be locked from M4 and cannot change in the same pull request as the rule they cover.
- Contributions that add any form of global override are declined, and CONTRIBUTING.md says so.
- Forks are allowed and expected. The license grants that right; Knight's records make it clear which code produced a run.

## Notes

- Note, 2026-10-13: the admin role in path 3 is named `knight-policy-admin` ([architecture.md section 17](../architecture.md#17-zero-trust-and-single-sign-on)). In solo mode, policy changes by commit to the user's own copy, which every run records by hash.
- Note, 2026-10-13: the gate enforces path 1. A `self_owned` scope is refused unless every target is loopback, a `*.lab.test` host or a private range listed under `authorization.owned` with its own statement.
- Note, 2026-10-13: whether a typed ownership statement gives the operator, contributors or maintainers any legal protection has not had legal review. It is listed as a known limit in [known-gaps.md](../engineering/known-gaps.md).
