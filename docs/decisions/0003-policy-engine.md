# 0003: Open Policy Agent for the policy gate

Status: accepted, 2026-10-13 (records a choice already made at milestone M0)

Acronyms: Open Policy Agent (OPA), Cloud Native Computing Foundation (CNCF), classless inter-domain routing (CIDR), continuous integration (CI), Secure Hash Algorithm 256 (SHA-256), GitHub Security Advisory (GHSA), Internet Protocol version 6 (IPv6), JavaScript Object Notation (JSON).

## Context

Every tool call passes a gate that decides on lane, tool, target, engagement window, approval, decoys and the kill switch. The gate must fail closed, be reviewable by people who are not Knight's authors, and carry a test for every rule. Milestone M0 built it in OPA's Rego language, with tests run by `opa test policy catalog` ([roadmap.md](../roadmap.md)).

## Decision

Keep OPA. The gate is `policy/gate.rego` with its tests in `policy/gate_test.rego`. The harness calls OPA as a library or a local sidecar, never over a network the target can reach. If OPA is unavailable, nothing runs.

OPA status on 2026-10-13: Apache 2.0, a graduated CNCF project, latest release v1.21.2 on 2026-10-12 ([repository](https://github.com/open-policy-agent/opa)).

## Alternatives considered

**Cedar.** Apache 2.0, actively maintained, latest command line release 4.13.0 on 2026-09-15 ([repository](https://github.com/cedar-policy/cedar)). Cedar's strengths are a small, analyzable language and a clean principal, action, resource model, and it has an IP address extension for range checks. Why not: the gate already exists in Rego with tests, Knight's decisions lean on data lookups over the scope file (exclusions, decoys, standing approvals, per-target ownership) that Rego expresses directly, and the policy testing tools Knight relies on (`opa test`, `conftest`) are part of the OPA ecosystem. A rewrite would buy formal analysis Knight does not use yet.

**Checks written in Python inside the harness.** Why not: policy would mix with the code it is meant to constrain, so a reviewer could not read the rules without reading the dispatcher. A separate policy file with its own required reviewers and locked tests is easier to audit and harder to weaken by accident in an unrelated pull request.

## Consequences

- Contributors must learn enough Rego to change a rule. The policy tests and examples lower that cost.
- OPA holds no running state, so budgets and spend caps stay in the harness, not the gate (synthesis, conflict 3).
- Addresses are canonicalized in the harness before they reach the gate; Rego compares canonical forms with `net.cidr_contains`.
- If Cedar's analysis tooling becomes useful (for example, proving that no rule allows an exploit-class tool without approval), the gate's inputs are plain JSON and a parallel Cedar policy can be tested against the same fixtures.

## Notes

- Note, 2026-10-13: CI pins OPA 1.15.2 (`.github/workflows/ci.yml`), so that is the version the gate is tested on, not the v1.21.2 release cited above.
- Note, 2026-10-16: CI now pins OPA 1.21.2, a security release (built with Go 1.27.2, and an encoded-slash mismatch in basic authorization policy input fixed). It came out on 2026-10-12, inside the 7-day cooldown; the owner approved taking it early on 2026-10-16.
- Note, 2026-10-13: Knight's tests run with `opa test policy catalog` only; `conftest` is not used in the repository or in CI.
- Note, 2026-10-13: the gate now canonicalizes targets itself (lowercase, trailing dot removed) and matches IP targets against scope entries as networks, so any spelling of an address matches. Each call must name exactly one host; ranges are scope-only. The gate also checks the authorization mode and the harness-verified scope signature, reads risk class per tool profile from `catalog/tools.yaml`, and accepts standing approvals from the signed scope ([architecture.md sections 21 and 25](../architecture.md)).
- Note, 2026-10-29: "a library or a local sidecar" in the Decision means OPA runs on the operator's machine, never as a service the target can reach. Knight runs neither: it runs the OPA command line once per gate call (`opa eval`), as a child process with an empty environment and a timeout. That binary is only the OPA 1.21.2 release `knight opa install` writes to `$KNIGHT_HOME/bin`, which `src/knight/opa.py` checks against the SHA-256 of the release asset for the platform and by its reported version, and checks again whenever the file changes; an `opa` on PATH is never run. Each call loads only the rule files `src/knight/gate.py` `RULE_FILES` names, each tracked by git and read where it really lives, never a whole folder. An installed package's bundle has no git, so there only the named files guard it. The decision is unchanged.
- Note, 2026-10-29: a gate that cannot answer still runs nothing, and from slice 1.6 its refusal is marked infrastructure (`infra_transient`) when a fixed health question asked through the same `opa` command fails too; when that question gets its pinned answer, the error belongs to the call and stays an ordinary refusal ([decision 0039](0039-failure-classes.md)).
- Note, 2026-11-15: a call that reaches a flagged decoy is refused as a decoy and stops its lane whether or not the gate answers (fail-open D3). When `opa` gives no decision about such a call, `src/knight/gate.py` `_decoy_hold` matches it against the scope's decoys itself, so the refusal carries class `decoy` and no infrastructure class, even with the health question failed too ([decision 0039's note of 2026-11-15](0039-failure-classes.md#notes)).
- Note, 2026-11-01: Knight and CI now pin OPA 1.22.0 (released 2026-10-29), in `src/knight/opa.py` and both setup-opa steps; the 2026-10-29 note's 1.21.2 reads 1.22.0 from here on. It carries the fix for GHSA-g2pf-6v5v-qcc8 (first in 1.21.3), a way to skip bundle signature checks; Knight loads no bundles and configures no signing, so the advisory did not reach the gate. 1.22.0 changes how files named `*signatures.json` inside a bundle are read; Knight has no such file and loads no bundle. The owner took it inside the 7-day cooldown.
- Note, 2026-11-02: two more changes in OPA 1.22.0 reach the gate. `net.cidr_contains` no longer misses an IPv6 subnet that ends at `::ffff:ffff:ffff` (opa issue 9396); the fix only turns a false answer true, and the gate uses that builtin both to allow (an address inside a free or attested range, a range inside global unicast or unique local space) and to refuse, so on 1.22.0 an address in such a subnet is matched where it was missed before, whichever way the rule points. Numbers of up to 15 digits now compare as exact decimals, and the ordering of JSON numbers is corrected (opa pull requests 9331 and 9411); the gate compares port numbers, prefix lengths, counts and times in nanoseconds, and the policy tests, which cover every line of the gate, pass on 1.22.0. 1.22.0 also deprecates the `_static` release assets (opa pull request 9441), which `knight opa install` downloads where a release has one (`src/knight/opa.py` `download_asset`); it takes the plain asset when the pin table names no static one, and the release notes say the plain asset is statically linked too. The deprecation warning prints only when the binary's file name ends in `_static`, and Knight runs it as `opa-<version>`. The decision is unchanged.
