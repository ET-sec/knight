# How Knight decides

Status: design. Of everything on this page, the policy gate, signed scopes and approvals, and `knight run` for one call run today. The formula, planner, verifier and reporter arrive in milestones M1 to M3 ([roadmap.md](roadmap.md)).

Acronyms: Common Vulnerabilities and Exposures (CVE), Common Vulnerability Scoring System (CVSS), Exploit Prediction Scoring System (EPSS), Known Exploited Vulnerabilities (KEV), Cybersecurity and Infrastructure Security Agency (CISA), Common Weakness Enumeration (CWE), Secure Shell (SSH), Open Policy Agent (OPA), YAML Ain't Markup Language (YAML), uniform resource locator (URL), Internet Protocol (IP).

Every choice Knight makes falls into one of three kinds: rules in code, scores from a formula, and judgment from a model or a person. This page lists which is which, so a reviewer can tell exactly where a model has influence and where it has none.

## The short version

- **Code decides what is allowed.** The policy gate, the harness and the stop conditions are deterministic by design. The same input always gives the same answer, and no model can change it.
- **A formula decides priority.** Findings are ranked by a published scoring formula whose weights live in config and are printed in every decision record.
- **A model chooses among options code has already allowed and ranked.** It picks the next job from the top of the ranked list, writes the Skeptic and Defender arguments, and writes summaries. Every model choice is recorded with its inputs.
- **A person decides anything with real consequence:** exploit steps, scope, which findings are valid, and the final report.

## Who decides what

| Decision | Decided by | Deterministic | Where to check it |
|----------|-----------|---------------|-------------------|
| Is this call allowed? | Policy gate | Yes | `policy/gate.rego`, the reason in the audit log |
| Which tools a lane may use | The catalog, read by the gate | Yes | `lanes` in `catalog/tools.yaml` |
| How risky a call is | The catalog, by tool or by tool profile, never by the caller | Yes | `class` or `profiles` in `catalog/tools.yaml`, exposed as `call_class` in the gate |
| The exact command line | Tool profile template filled from typed references | Yes | The profile YAML and the argument hash |
| Priority of each finding | Scoring formula | Yes | The score breakdown in the decision record |
| Which job runs next | Planner model, limited to the top of the ranked list | No, but recorded | The decision record: options shown, option chosen, cited evidence |
| Skeptic and Defender arguments | Models | No, advisory only | The decision record |
| Whether an exploit or capture step runs | The operator's signature over the exact call, or a standing approval in the signed scope | Human | The signed approval and its nonce, or the scope's `standing_approvals` |
| Whether a finding is reproduced | Verifier with a second tool against fixed criteria per finding type | Yes | The verifier's evidence record |
| Whether a finding goes in the report | A human reviewer | Human | `human_validated` with reviewer identity |
| When a job or run stops | Harness limits and stop conditions | Yes | `limits:` in the scope, the stop reason in the audit log |
| Joust verdict per step | Matching alerts to step markers | Yes | `joust.json` |

## The priority formula

```
priority = reach x impact x likelihood x confidence
```

| Factor | Source | Range |
|--------|--------|-------|
| reach | Asset value tier from the scope (`crown_jewel` 3, `standard` 2, `low` 1), divided by one plus the number of graph hops to the nearest crown jewel | 0 to 3 |
| impact | CVSS base score divided by 10; for findings without a CVE, the CVSS 4.0 base score Knight computes from the observed vector, divided by 10 | 0 to 1 |
| likelihood | 1.0 if confirmed exploitable in this engagement or listed as exploited (CISA KEV or VulnCheck KEV); 0.7 if a public exploit, a reviewed Metasploit module or a nuclei template exists; otherwise the larger of the EPSS probability and 0.1. Findings with no CVE use the default for their CWE class from `knight.toml` (0.6 for high-severity classes), printed in the decision record | 0.1 to 1 |
| confidence | observed 1.0, derived 0.8, inferred 0.5 (for example a version read from a banner), unknown 0.3 | 0.3 to 1 |

Ties go to the job with the lower estimated cost. The tier values, confidence values, likelihood floor and CWE defaults are in `knight.toml`, and the decision record prints every factor, so anyone can recompute a ranking by hand.

EPSS estimates whether exploitation of a CVE is observed anywhere on the internet in the next 30 days. It says nothing about whether this instance, in this engagement, can be exploited, and new CVEs start low, which is why the floor is 0.1 and a known public exploit lifts likelihood to 0.7. A version read only from a banner is not ranked against CVEs at all until a check confirms it, because Debian, Ubuntu and Red Hat backport fixes without changing the version string.

A worked example: a chat endpoint that can reach client documents (crown jewel, one hop: reach 1.5), a prompt injection weakness rated high (impact 0.8), no CVE so likelihood uses the CWE default (0.6), observed directly (confidence 1.0). Priority = 1.5 x 0.8 x 0.6 x 1.0 = 0.72. An SSH server on a standard asset two hops from the nearest crown jewel (reach 2 / 3 = 0.67), CVSS 9.8 (0.98), EPSS 0.1% so the floor applies (0.1), confirmed by a version check (confidence 0.8). Priority = 0.67 x 0.98 x 0.1 x 0.8 = 0.053. The chat endpoint goes first, and the record shows why.

## How a step moves through Knight

1. **Recon** runs tools in the scout lane. Output is parsed into typed fields by code. Every field carries its basis (observed, derived, inferred, unknown).
2. **Classify** looks up each finding in the local knowledge base (CVE, CVSS, EPSS, KEV, CWE) and computes its priority. No model is involved in the numbers.
3. **Decide.** The planner model sees the top of the ranked list as references (`asset#42`, `finding#7`), never as raw target text. It proposes a job. The Skeptic and Defender seats argue. Their arguments are recorded but cannot change the gate or the formula.
4. **Approve.** Recon, scanning, analysis and verification run without asking. Exploit and capture steps need the operator's signature over the exact call, or a standing approval in the signed scope for that lane, tool, profile and target. From M2, one signature over an approved plan batch is expanded by the harness into per-call approvals, so the gate's rule does not change.
5. **Run.** The harness fills the tool profile from the references, hashes the arguments, asks the gate, runs the tool with no shell, and stores the raw output under its hash.
6. **Verify.** The verifier reproduces the finding with a different tool against fixed criteria. A finding it cannot reproduce stays out of the report and is listed in the attempt log. For model-dependent findings (ai and mcp lanes) the criterion is a success rate: the verifier repeats the attempt n times (n set in the profile, default 10), the finding counts as reproduced when it succeeds at least once against the canary oracle, and the report states k of n.
7. **Validate.** A human reviewer marks each reproduced finding valid or not.
8. **Report.** The reporter writes only from stored evidence. The tester of record signs the report hash.

## What Knight's planner, reader and parser never do

- Write a command line, a URL, an IP address or JavaScript
- See raw target text (the planner gets typed fields and references; the quarantined reader sees text but answers only with enums, booleans and byte-range references under a fixed schema)
- Approve anything, change the scope, or lift a limit
- Decide that a finding is valid
- Retry or reword a request that a model provider refused

Some lane tools run their own model against the target, such as PyRIT's attacker model in the ai lane. That model is part of the tool and sits outside Knight's decision loop: it runs inside the lane container, behind the egress proxy, under an exploit-class approval that fixes its objective and turn limit, and its output reaches the planner only as typed fields.

## Reproducing a run

The gate, the formula, the parsers and the verifier give the same results for the same inputs. Model outputs are not deterministic, so every model call is recorded with its exact inputs and output. Replaying a run substitutes the recorded outputs, which makes the whole run reproducible. `knight demo` (milestone M4) will work this way.
