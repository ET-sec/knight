# How Knight decides

Every choice Knight makes falls into one of three kinds: rules in code, scores from a formula, and judgment from a model or a person. This page lists which is which, so a reviewer can tell exactly where a model has influence and where it has none.

## The short version

- **Code decides what is allowed.** The policy gate, the harness and the stop conditions are deterministic. The same input always gives the same answer, and no model can change it.
- **A formula decides priority.** Findings are ranked by a published scoring formula whose weights live in config and are printed in every decision record.
- **A model chooses among options code has already allowed and ranked.** It picks the next job from the top of the ranked list, argues the Skeptic and Defender seats, and writes summaries. Every model choice is recorded with its inputs.
- **A person decides anything with real consequence:** exploit steps, scope, which findings are valid, and the final report.

## Who decides what

| Decision | Decided by | Deterministic | Where to check it |
|----------|-----------|---------------|-------------------|
| Is this call allowed? | Policy gate | Yes | `policy/gate.rego`, the reason in the audit log |
| Which tools a lane may use | Gate table | Yes | `lane_tools` in the gate |
| How risky a tool is | Gate table, by tool, never by caller | Yes | `tool_class` in the gate |
| The exact command line | Tool profile template filled from typed references | Yes | The profile YAML and the argument hash |
| Priority of each finding | Scoring formula | Yes | The score breakdown in the decision record |
| Which job runs next | Planner model, limited to the top of the ranked list | No, but recorded | The decision record: options shown, option chosen, cited evidence |
| Skeptic and Defender arguments | Models | No, advisory only | The decision record |
| Whether an exploit step runs | The operator's signature | Human | The signed approval and its nonce |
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
| impact | CVSS base score divided by 10; for findings without a CVE, the severity of the weakness class | 0 to 1 |
| likelihood | 1.0 if listed as exploited (CISA KEV or VulnCheck KEV); otherwise the EPSS probability, with a floor of 0.05 | 0.05 to 1 |
| confidence | observed 1.0, derived 0.8, inferred 0.5 (for example a version read from a banner), unknown 0.3 | 0.3 to 1 |

Ties go to the job with the lower estimated cost. Weights are in `knight.toml`, and the decision record prints every factor, so anyone can recompute a ranking by hand.

A worked example: a chat endpoint that can reach client documents (crown jewel, one hop: reach 1.5), a prompt injection weakness rated high (impact 0.8), no CVE so likelihood uses the weakness default (0.6), observed directly (confidence 1.0). Priority = 1.5 x 0.8 x 0.6 x 1.0 = 0.72. An SSH server two hops from nothing important (reach 0.67), CVSS 9.8 (0.98), EPSS 0.1% so the floor applies (0.05), version from a banner (0.5). Priority = 0.016. The chat endpoint goes first, and the record shows why.

## How a step moves through Knight

1. **Recon** runs tools in the scout lane. Output is parsed into typed fields by code. Every field carries its basis (observed, derived, inferred, unknown).
2. **Classify** looks up each finding in the local knowledge base (CVE, CVSS, EPSS, KEV, CWE) and computes its priority. No model is involved in the numbers.
3. **Decide.** The planner model sees the top of the ranked list as references (`asset#42`, `finding#7`), never as raw target text. It proposes a job. The Skeptic and Defender seats argue. Their arguments are recorded but cannot change the gate or the formula.
4. **Approve.** Recon, scanning and verification run without asking. Exploit-class steps need the operator's signature over the exact command, unless the signed scope pre-approved that technique on that target.
5. **Run.** The harness fills the tool profile from the references, hashes the arguments, asks the gate, runs the tool with no shell, and stores the raw output under its hash.
6. **Verify.** The verifier reproduces the finding with a different tool against fixed criteria. A finding it cannot reproduce stays out of the report and is listed in the attempt log.
7. **Validate.** A human reviewer marks each reproduced finding valid or not.
8. **Report.** The reporter writes only from stored evidence. The tester of record signs the report hash.

## What the model never does

- Writes a command line, a URL, an IP address or JavaScript
- Sees raw target text (it gets typed fields and references)
- Approves anything, changes the scope, or lifts a limit
- Decides that a finding is valid
- Retries or rewords a request that a model provider refused

## Reproducing a run

The gate, the formula, the parsers and the verifier give the same results for the same inputs. Model outputs are not deterministic, so every model call is recorded with its exact inputs and output. Replaying a run substitutes the recorded outputs, which makes the whole run reproducible. `knight demo` works this way.
