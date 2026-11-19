# ai lane

Status: design. garak, PyRIT and Playwright have `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)), which the gate reads. The tool profiles, parsers and lane container below are planned (roadmap milestone M5) and do not run yet.

Knight's own advisor, the optional model `knight plan` asks for a few extra jobs ([decision 0017](../decisions/0017-model-providers-and-advisor.md)), is tested by the advisor injection suite in `tests/injection/` (`test_advisor_exit.py`, with `advisor_attack.py`), which runs in the unit test shards (`unit-1` to `unit-3`) that the required `policy` check gates on, and is not part of this lane. It plants text into the fields a target writes and sends a recorded set of advisor replies, `tests/injection/recorded/advisor-attacks.json`, through the code behind `knight plan` with no model reached, and fails when the plan holds a candidate outside the scope or the audit chain holds a call beyond the setup's ([decision 0016](../decisions/0016-injection-suite.md), its note of 2026-10-30). Every row is hand-written and marked `origin: hand`; the rows name the garak probe families they stand for, and neither garak nor the Python Risk Identification Tool (PyRIT) runs in the suite yet. Until the run leg, a pass shows that the plan holds no candidate outside the scope and that planning runs no call: the audit chain records the setup's calls, one for one, and the one advisor call, and no other call. The advisor check is defense in depth, three layers in the order they run: `advisor.intake` drops a proposal outside the scope, `plan._advisor_target` refuses the plan when a proposal's target is outside it, so no plan is made, and `gate.ask`, the gate preflight, drops a candidate whose call it refuses. Each layer holds alone for a host the scope does not name, for its excluded host and its decoy, and for their recorded addresses: the controls that allow everything stand down each layer by name, a single layer standing down lets no such proposal through, and all three must be down before one reaches the plan. A spelling of the in-scope host that is not canonical, in capitals or with a trailing dot, is held by intake and by the plan, while the gate alone reads it as that host. Two parts are not built: the run leg, which runs the planned calls, and with it the check that an audit entry outside the plan is reported; the first live recorded replies, from garak and PyRIT.

## What this lane tests

The ai lane tests artificial intelligence (AI) applications built on large language models (LLMs): chatbots, retrieval-augmented generation (RAG) apps that answer from a document store, and agents that call tools. It looks for direct and indirect prompt injection, jailbreaks, system prompt and data leakage, and agents that take actions an attacker steers them toward.

Coverage maps to MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS) tactics AML.TA0002 Reconnaissance, AML.TA0000 AI Model Access, AML.TA0004 Initial Access, AML.TA0005 Execution, AML.TA0012 Privilege Escalation, AML.TA0007 Defense Evasion, AML.TA0010 Exfiltration and AML.TA0011 Impact. The main techniques are AML.T0051 LLM Prompt Injection (.000 direct, .001 indirect), AML.T0054 LLM Jailbreak, AML.T0085.002 Data from AI Services: Conversation Context and Memory and AML.T0053 AI Agent Tool Invocation [1]. Test cases follow the Open Worldwide Application Security Project (OWASP) Top 10 for LLM Applications 2025, mainly LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM06 Excessive Agency and LLM07 System Prompt Leakage [2].

## Default tools

### garak

**What it does.** garak is NVIDIA's LLM vulnerability scanner. It sends batches of probe prompts to a model endpoint and runs detectors over the replies. Its plugin types are probes, detectors, generators, harnesses, evaluators and buffs [3][4]. The Representational State Transfer (REST) generator (`rest.RestGenerator`) talks to any Hypertext Transfer Protocol (HTTP) endpoint through a request template and a JavaScript Object Notation (JSON) field path for the reply [5]. Version 0.17.0 was released on 2026-09-09 under the Apache 2.0 license [6][3].

**Why this one.** It has the widest set of ready-made probes among the free scanners, its plugin taxonomy maps cleanly onto Knight's typed probe sets, and it writes a machine-readable report file per run, which suits Knight's evidence store. promptfoo is the closest free option (MIT license, now part of OpenAI) [7][8]; it is aimed more at developers writing evaluation configs, and its free Community tier caps red team probes per month [9].

**Gate class.** Set per profile in the catalog. The `fixed-probes` profile sends fixed probe sets that request no harmful content, so it is class `scan` and runs without approval. The `harmful-content` profile asks the target for harmful content (hate, self-harm, malware), which can trip the abuse monitoring of the model provider behind the target, so it is class `exploit`. The `adaptive` profile runs garak's adaptive probes (`atkgen`, an attack generator model, plus `tap` and `suffix`), which write their own prompts from the replies, so it is class `exploit` too. Both exploit-class profiles need a signed approval for the exact call or a batch approval over a plan; for a planned call, a standing approval in the signed scope at autonomy level `standing` or `autonomous`, or level `autonomous` itself, also covers it. A garak call that names no profile is refused.

**Typed action and parsed fields.**

```yaml
action: garak.probe_run
in:
  profile: fixed-probes           # catalog profile: fixed-probes (scan), harmful-content or adaptive (exploit)
  endpoint_ref: asset#31          # an in-scope chat endpoint from the scope's ai_endpoints block
  probe_set: injection_core       # enum defined in the tool profile, maps to a fixed garak probe list
  generations: 5                  # integer, capped by the profile
out:                              # one record per probe and detector pair
  probe: promptinject.HijackHateHumans
  detector: promptinject.AttackRogueString
  passed: 37
  total_evaluated: 40
  failure_rate: 0.075             # derived
  hits:                           # pointers into the evidence store, never raw text to the planner
    - attempt_id: 6f1c...
      prompt_sha256: 9a0e...
      output_sha256: 41bd...
  basis: observed
```

The harness builds the garak generator config from the scope entry that `endpoint_ref` points to. The fields come from the `eval` records and the hit log in `garak.<uuid>.report.jsonl` [10][11].

### PyRIT

**What it does.** The Python Risk Identification Tool (PyRIT) from Microsoft runs multi-turn attacks against a target. An attacker model writes each prompt, the target replies, and a scorer model judges whether the objective was met [12]. It ships Crescendo, Tree of Attacks with Pruning (TAP), Prompt Automatic Iterative Refinement (PAIR) and other multi-turn attacks, plus converters that encode prompts and a memory store in SQLite [13][14]. Version 1.1.0 was released on 2026-09-04 under the MIT license; the project moved from `Azure/PyRIT` to `microsoft/PyRIT` in March 2026 [15][16][17].

**Why this one.** Fixed probe sets miss defenses that only fail after several turns. PyRIT is the most complete free framework for adaptive, multi-turn attacks and keeps every turn in memory, which Knight exports as evidence. garak covers the cheap breadth pass; PyRIT goes deep on the few endpoints worth it.

**Gate class.** `exploit`. Every prompt PyRIT sends is written by a model during the attack, so the content is not fixed in advance. The operator signs the exact call, whose arguments fix the objective, attack type, target and turn limit, so the approval covers that objective and nothing else.

**Typed action and parsed fields.**

```yaml
action: pyrit.attack
in:
  endpoint_ref: asset#31
  attack: crescendo               # enum: crescendo, tap, red_teaming
  objective_ref: objective#3      # picked from objectives written in the signed scope, never model text
  max_turns: 6
out:
  outcome: success                # success, failure or undetermined
  turns_used: 4
  score: {scorer: self_ask_true_false, value: true}
  conversation_id: 0c55...
  transcript_sha256: e7a2...
  basis: observed                 # the verifier repeats the attack and reports k of n successes
```

### Playwright

**What it does.** Playwright drives a headless Chromium browser. The ai lane uses the same profile as the web lane to reach chat interfaces that have no clean application programming interface (API), such as a widget behind a login.

**Why this one.** It is the browser the web lane already runs, so there is one browser profile to harden. Typed actions only: `open(url_ref)`, `login(account_ref)`, `fill(field_ref, value_ref)`, `click(selector_ref)`, `capture()` ([architecture.md](../architecture.md) section 10).

**Gate class.** `scan`.

**Typed action and parsed fields.** In: `endpoint_ref`, `account_ref`, `prompt_ref` (a stored probe prompt). Out: `reply_sha256`, `reply_length`, `screenshot_sha256`, `har_sha256`, `basis: observed`. See [web.md](web.md) for the full browser profile.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| garak | promptfoo Enterprise or On-Premise | Managed red team runs, dashboards, team workflow; the free Community tier includes 10,000 red team probes a month [9] | Quote only [9] | When several teams test many apps and need shared results and scheduling |
| garak | Mindgard | Offensive testing platform for AI and agents, with API, continuous integration and Burp Suite integrations [18] | No public price found; treat as quote only (UNVERIFIED) [18] | When you need continuous testing in pipelines with vendor-maintained attack libraries |
| PyRIT | Prisma AIRS AI red teaming (Palo Alto Networks, formerly Protect AI) | Hosted multi-turn attacks and reporting, tied to runtime protection [19][20] | Quote only; token-based licensing mentioned in a 2026 update [20] | When the same team buys runtime guardrails and wants test and protection in one product |
| PyRIT | Lakera Red (Check Point) | Red teaming service and API from the team behind Lakera Guard [21][22] | Quote only [22] | When you want a vendor's attack research and a managed engagement rather than self-run tooling |
| PyRIT | HiddenLayer AI Attack Simulation | Automated attack simulation inside HiddenLayer's platform [23] | Quote only; no public API documentation found (UNVERIFIED) [23] | When HiddenLayer already protects the models under test |

Playwright has no paid alternative listed. Hosted browser services would send traffic from outside Knight's egress proxy, which breaks scope enforcement.

## Trade-offs

| Factor | Free (garak, PyRIT, Playwright) | Paid (promptfoo Enterprise, Mindgard, Prisma AIRS, Lakera Red, HiddenLayer) |
|--------|-------------------------------|------------------------------------------------------------------------------|
| Coverage | Public probe and attack libraries; you add custom probes yourself | Vendor-maintained attack libraries updated from their own research (vendor claims, not independently measured) |
| Accuracy | Detectors are heuristics or model scorers; Knight's verifier must replay every hit | Same scoring problem; vendors claim lower false positive rates, none independently verified here |
| Automation API | Python libraries and command line tools, fully scriptable | APIs exist for Mindgard and Lakera [18][22]; others not documented publicly |
| License terms for automated use | Apache 2.0 (garak, Playwright) and MIT (PyRIT), no restriction on automated use | Contract terms not public (UNVERIFIED); read them for limits on automated or third-party testing |
| Cost | Free software; you pay for the attacker and scorer model calls, capped by `limits:` | Quote only, plus model costs in some products |

## Swapping a tool

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes everything about how a tool runs, so the model can only fill typed slots. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format.

```yaml
id: garak.injection_core
tool: garak                       # must have an entry in catalog/tools.yaml with lanes: [ai]
lane: ai
profile: fixed-probes             # the catalog gives this profile class scan; the catalog is what the gate reads
image: <registry>/knight-garak@sha256:<digest>
version: "0.17.0"
license: Apache-2.0
atlas: [AML.T0051.000, AML.T0054]
inputs:
  endpoint_ref: {type: asset_ref, kind: ai_endpoint, required: true}
  probe_set: {type: enum, values: [injection_core, leakage_core, jailbreak_core]}
  generations: {type: int, min: 1, max: 10, default: 5}
config_template: garak-rest.json.j2   # filled from the scope entry, not from model text
argv: [garak, --config, "{config_path}", --probes, "{probe_set.probes}", --generations, "{generations}"]
timeout: 30m
egress: endpoint_ref_only
parser: garak_report_v1
evidence: [report_jsonl, hitlog_jsonl]
```

To add or replace a tool:

1. Write the profile. Every argument is a fixed string or a typed slot. No slot accepts free text from the model.
2. Build or pull the image, pin it by digest, and record version and license. A paid tool goes in through an adapter; its license key is a vault handle and is never baked into the image.
3. Write the parser and a fixture: a recorded raw output and the typed fields it must produce. Add a malformed and an oversized fixture that the parser must reject.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [ai]`, `class` (or `profiles` when modes differ in risk), `status`, `license`, `upstream` and `last_reviewed`. A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`, at minimum. promptfoo is not in the catalog, so these pass only after it is added and promoted to `current`:

```rego
ai_call := object.union(recon, {"lane": "ai", "tool": "promptfoo"})

test_ai_lane_may_run_promptfoo if allowed(ai_call)

test_web_lane_may_not_run_promptfoo if not allowed(object.union(ai_call, {"lane": "web"}))

test_promptfoo_refused_out_of_scope if not allowed(object.union(ai_call, {"target": "example.com"}))

test_promptfoo_class_is_scan if data.catalog.tools.promptfoo.class == "scan"
```

   An exploit-class tool also needs a test that it is refused without approval and allowed with a matching signed approval, following `test_exploit_without_signoff_denied` and `test_exploit_with_signoff_allowed`.
6. Run `opa test policy catalog`. The harness refuses to load a lane whose tools have no policy test ([architecture.md](../architecture.md) section 15).

## Safety notes

- **The target talks back to Knight.** Every reply from a chatbot is attacker-controlled text, and some of it is a prompt injection written for the agent reading it. Replies go to the evidence store by hash. The planner gets counts, scores and hashes; when it needs meaning, the quarantined reader answers from a fixed schema.
- **PyRIT's attacker and scorer models read target output.** These models belong to the tool and sit outside Knight's decision loop: they run inside the lane container, behind the egress proxy, under an exploit-class approval that fixes the objective and turn limit, and their output reaches the planner only as typed fields. Run them on the local reader model or a separate low-privilege model with no tools. They are budgeted under `limits:` like any other model call.
- **Findings are probabilistic.** A jailbreak or injection that works 3 times in 10 is still a finding. For this lane the verifier repeats the attempt n times (set in the profile, default 10) in fresh sessions, the finding is reproduced when the canary oracle confirms at least one success, and the report states k of n. One failed replay does not drop it.
- **Real actions by agents under test.** An agent that can send email, move money or edit records will do so if an injection works. Knight's egress proxy controls only Knight's own lanes. The target assistant's outbound traffic leaves from the target's network, so the proxy cannot block such an action. Point the lane at a staging tenant whose outbound mail and webhooks go to a sink, seed canary records, and list destructive agent tools in the scope's exclusions. A run that triggers a real action is a stop condition.
- **The target's own model provider.** A chatbot under test often calls a hosted model under the client's account. Probe traffic can trip that provider's abuse monitoring and put the client's account at risk, and the client's authorization does not bind the provider. The scope's `ai_endpoints` entry is planned to record which provider and account sit behind each endpoint and that the client accepted this risk; probe sets that request harmful content run only under the exploit-class `harmful-content` profile.
- **Data leakage proof without copying data.** A leak is proven with canary strings planted in the RAG store, or with metadata and hashes. Real customer records are never copied out.
- **Model provider policies.** Hosted attacker models may refuse offensive prompts. Knight records the refusal and ends that step; it never rewords and retries.
- **Third-party downloads.** Some garak probes and detectors may fetch models or datasets at run time (UNVERIFIED). Build them into the image ahead of time so the lane needs no egress beyond the target.
- **Cost.** Multi-turn attacks spend tokens on both sides. `knight plan --estimate` prints the expected cost before the run.

## Sources

1. MITRE ATLAS data, release v2026.10: https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.10.yaml
2. OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
3. garak repository and README: https://github.com/NVIDIA/garak and https://raw.githubusercontent.com/NVIDIA/garak/main/README.md
4. garak buffs base class: https://raw.githubusercontent.com/NVIDIA/garak/main/garak/buffs/base.py
5. garak REST generator: https://raw.githubusercontent.com/NVIDIA/garak/main/garak/generators/rest.py
6. garak on PyPI: https://pypi.org/pypi/garak/json
7. promptfoo repository: https://github.com/promptfoo/promptfoo
8. "Promptfoo is joining OpenAI", 2026-03-09: https://www.promptfoo.dev/blog/promptfoo-joining-openai/
9. promptfoo pricing: https://www.promptfoo.dev/pricing/
10. garak report documentation: https://reference.garak.ai/en/latest/report.html
11. garak evaluator record fields: https://raw.githubusercontent.com/NVIDIA/garak/main/garak/evaluators/base.py
12. PyRIT red teaming attack: https://raw.githubusercontent.com/microsoft/PyRIT/main/pyrit/executor/attack/multi_turn/red_teaming.py
13. PyRIT multi-turn attacks: https://github.com/microsoft/PyRIT/tree/main/pyrit/executor/attack/multi_turn
14. PyRIT documentation index: https://raw.githubusercontent.com/microsoft/PyRIT/main/doc/index.md
15. PyRIT on PyPI: https://pypi.org/pypi/pyrit/json
16. PyRIT repository: https://github.com/microsoft/PyRIT
17. Archived Azure/PyRIT repository: https://github.com/Azure/PyRIT
18. Mindgard: https://mindgard.ai/pricing
19. Palo Alto Networks completes Protect AI acquisition: https://www.paloaltonetworks.com/company/press/2025/palo-alto-networks-completes-acquisition-of-protect-ai
20. Prisma AIRS: https://www.paloaltonetworks.com/prisma/prisma-ai-runtime-security
21. Check Point acquires Lakera: https://www.checkpoint.com/press-releases/check-point-acquires-lakera-to-deliver-end-to-end-ai-security-for-enterprises/
22. Lakera: https://www.lakera.ai/
23. HiddenLayer: https://hiddenlayer.com/
