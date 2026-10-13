# Keeping Knight current

Tools age, standards change, and a security project with stale guidance loses trust quickly. This page explains where every changeable fact lives, how it is checked, and how to swap a tool without breaking least privilege or the audit trail.

Acronyms used in this file: Open Policy Agent (OPA), continuous integration (CI), MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK), Known Exploited Vulnerabilities (KEV), Exploit Prediction Scoring System (EPSS), National Vulnerability Database (NVD), JavaScript Object Notation (JSON), Portable Network Graphics (PNG), Portable Document Format (PDF), Secure Hash Algorithm 256 (SHA-256).

## Where facts live

Anything that changes over time is stored once, as data, and everything else reads from it.

| Fact | Single source | Read by |
|------|---------------|---------|
| Tools, their lanes, risk class (per profile where a tool has profiles), status, license, last review date | `catalog/tools.yaml` | The policy gate; the repo checker, which also checks the lane names in `docs/tools/README.md` against it |
| Scope file format | [scope.md](scope.md) and `schemas/scope.schema.json` | The repo checker, which validates every example scope against the schema |
| What an engagement may touch | `examples/scope/lab.yaml` for the lab, and each user's own scope | The policy tests (`opa test policy catalog examples/scope` loads the example at `data.scope`); the harness at runtime from M1 |
| Policy rules | `policy/gate.rego` | The harness, through OPA |
| Model choices per role | `knight.toml` (from M1) | The harness |
| Knowledge base source versions (ATT&CK, KEV, EPSS, NVD) | `catalog/sources.yaml` (from M2) | The knowledge base loader |
| Lane views | `scripts/make_lane_views.py` | Writes `docs/diagrams/src/1*-lane-*.html`; the repo checker fails if those files differ from its output |
| Diagrams | `docs/diagrams/src/*.html` and `style.css` | `npm run diagrams` renders PNG and PDF; `python scripts/check_repo.py --record-renders` then records the SHA-256 of each source in `docs/diagrams/.rendered.json` |

The rule: if a value appears in two places, one of them is generated from or checked against the other.

## What runs automatically

Every job below is in `.github/workflows/ci.yml`.

| When | Check | Job |
|------|-------|-----|
| Every pull request | Policy tests against the real catalog and the example scope | `policy` |
| Every pull request | Every line of the gate covered by a test (`--coverage --threshold 100`) | `policy` |
| Every pull request | Writing rules, compliance claims in docs and diagram text, broken links outside code blocks, catalog fields, lane names, test counts, scope schema, stale renders, Actions pinned by commit SHA | `repo-checks` (`scripts/check_repo.py`) |
| Every pull request | Secrets in the full git history | `secrets` (gitleaks) |
| Every pull request | Workflow security audit | `workflow-audit` (zizmor) |
| Weekly | Tools past their review date, and example scopes whose window has ended, fail the build and need a review commit | `repo-checks` on the schedule, with `--strict-freshness` |
| Weekly | Updates to GitHub Actions, Python and Node dependencies proposed as pull requests | Dependabot (`.github/dependabot.yml`) |
| Each release | METRICS.md regenerated from the lab golden run, per model | Release workflow (M4) |

The diagram render check warns instead of failing until `docs/diagrams/.rendered.json` is first recorded. The example scope's window warns 60 days before it ends.

## Reviewing a tool

Every tool is reviewed at least every 180 days (`review_every_days` in the catalog). A review answers four questions and records the answer in the pull request:

1. Is it maintained? Last release date, open security advisories, maintainer activity.
2. Is it still what practitioners use? Recent conference talks, vendor-neutral surveys, community activity.
3. Has a better option appeared? Free and paid.
4. Did its license or terms change in a way that affects automated use?

If the answers hold, update `last_reviewed`. If not, mark it `deprecated` with a note and open an issue for the replacement.

## Swapping or adding a tool

1. Add or change the entry in `catalog/tools.yaml`: lanes, class, status, license, upstream, review date, and `profiles` when the tool has modes with different risk. A new tool enters as `status: proposed`, which the gate refuses, and moves to `current` once steps 2 to 4 are done.
2. Add a tool profile (from M1): the fixed argument templates, the parser that turns output into typed fields, and the evidence schema. The model never writes arguments, so the profile defines everything the tool can be asked to do. Its profile names match the `profiles` keys in the catalog, which set the risk class of each.
3. Add policy tests that prove the tool runs only in its lanes and that every exploit or capture class profile needs an approval. The coverage floor fails the build if a new gate rule has no test.
4. Add a lab fixture that the tool must find, so the golden run covers it.
5. Update the lane page in `docs/tools/`. The repo checker warns if a catalog tool is missing from the docs, and fails if a lane in the tools index is not in the catalog.
6. To retire the old tool, set `status: retired`. The gate refuses it from that commit on, and older runs remain reproducible because each run records the tool versions it used.

A new tool inherits least privilege from its lane, every call goes through the gate, and every result lands in the audit log and the trace export. A tool that cannot run inside those rules does not belong in Knight.

## Versioning

- Knight follows semantic versioning. A change to the scope file format, the policy input, or the report schema is a major version. A scope format change updates [scope.md](scope.md), the schema, the example and the gate tests in one pull request.
- The catalog and the knowledge base sources are versioned with the code, so a given Knight release always means the same tools at the same versions.
- Every run records the Knight version, catalog hash, policy hash, tool versions and model ids in `run.json`, so a report can be reproduced or explained years later.
- Dates in prose are allowed only where a claim was checked against an outside source (a Status line or a "checked on" note). Design text carries no dates; the milestone table in [roadmap.md](roadmap.md) is the record of what runs.
