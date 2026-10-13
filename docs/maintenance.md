# Keeping Knight current

Tools age, standards change, and a security project with stale guidance loses trust quickly. This page explains where every changeable fact lives, how it is checked, and how to swap a tool without breaking least privilege or the audit trail.

## Where facts live

Anything that changes over time is stored once, as data, and everything else reads from it.

| Fact | Single source | Read by |
|------|---------------|---------|
| Tools, their lanes, risk class, status, license, last review date | `catalog/tools.yaml` | The policy gate, the repo checker, the tool docs |
| What an engagement may touch | `examples/scope/*.yaml` and each user's own scope | The policy gate |
| Policy rules | `policy/gate.rego` | The harness, through OPA |
| Model choices per role | `knight.toml` (from M1) | The harness |
| Knowledge base source versions (ATT&CK, KEV, EPSS, NVD) | `catalog/sources.yaml` (from M2) | The knowledge base loader |
| Diagrams | `docs/diagrams/src/*.html` | `npm run diagrams` renders PNG and PDF |

The rule: if a value appears in two places, one of them is generated from or checked against the other.

## What runs automatically

| When | Check | Where |
|------|-------|-------|
| Every pull request | Policy tests against the real catalog | `.github/workflows/ci.yml` |
| Every pull request | Writing rules, banned claims, broken links, catalog fields, stale diagrams | `scripts/check_repo.py` |
| Weekly | Tools past their review date fail the build and need a review commit | `ci.yml` schedule with `--strict-freshness` |
| Weekly (from M1) | Dependency and image updates proposed as pull requests | Renovate |
| Each release | METRICS.md regenerated from the lab golden run, per model | Release workflow (M4) |

## Reviewing a tool

Every tool is reviewed at least every 180 days (`review_every_days` in the catalog). A review answers four questions and records the answer in the pull request:

1. Is it maintained? Last release date, open security advisories, maintainer activity.
2. Is it still what practitioners use? Recent conference talks, vendor-neutral surveys, community activity.
3. Has a better option appeared? Free and paid.
4. Did its license or terms change in a way that affects automated use?

If the answers hold, update `last_reviewed`. If not, mark it `deprecated` with a note and open an issue for the replacement.

## Swapping or adding a tool

1. Add or change the entry in `catalog/tools.yaml`: lanes, class, status, license, upstream, review date.
2. Add a tool profile (from M1): the fixed argument templates, the parser that turns output into typed fields, and the evidence schema. The model never writes arguments, so the profile defines everything the tool can be asked to do.
3. Add a policy test that proves the tool runs only in its lane and that an exploit-class tool needs a signed approval.
4. Add a lab fixture that the tool must find, so the golden run covers it.
5. Update the lane page in `docs/tools/`. The repo checker warns if a catalog tool is missing from the docs.
6. To retire the old tool, set `status: retired`. The gate refuses it from that commit on, and older runs remain reproducible because each run records the tool versions it used.

A new tool inherits least privilege from its lane, every call goes through the gate, and every result lands in the audit log and the trace export. A tool that cannot run inside those rules does not belong in Knight.

## Versioning

- Knight follows semantic versioning. A change to the scope file format, the policy input, or the report schema is a major version.
- The catalog and the knowledge base sources are versioned with the code, so a given Knight release always means the same tools at the same versions.
- Every run records the Knight version, catalog hash, policy hash, tool versions and model ids in `run.json`, so a report can be reproduced or explained years later.
- Docs carry no "as of" dates in prose; dates live in the catalog and in research files, where the checker can see them.
