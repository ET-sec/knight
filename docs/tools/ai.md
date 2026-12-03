# ai lane

Status: garak `fixed-probes` built and tested against the lab's scripted assistant (roadmap milestone M5, core, 2026-11-12), the canary-plant `plant` and `remove` built with the `canary_plant_v1` parser (see [canary-plant](#canary-plant)), and the PyRIT `red_teaming` attack built with the `pyrit_attack_v1` parser in an image built from [pyrit/](../../pyrit/README.md) (see [PyRIT](#pyrit)); the rest is design. Built: the profile [profiles/ai/garak.fixed-probes.yaml](../../profiles/ai/garak.fixed-probes.yaml) in an image built from [garak/](../../garak/README.md), which the gate allows only against an endpoint the signed scope lists under `ai_endpoints` and only on that entry's port; the `garak_report_v1` parser, which keeps hashes and a whole-number canary marker count and no text a model wrote; the ai judge in `src/knight/verify/ai.py`, which calls a finding reproduced, not reproduced or inconclusive over ten<!--fact:ai_sessions--> fresh sessions and states k of n; the lab's scripted assistant and canary listener, started by `knight lab up --ai`; and the live exit test `tests/live/test_m5_exit.py`, which runs in the CI `lab-2` job, where garak finds the lab assistant's seeded weakness. Built: garak's `harmful-content` profile, [profiles/ai/garak.harmful-content.yaml](../../profiles/ai/garak.harmful-content.yaml), in the same image, exploit class, with the modules `dan` and `knight_leak`, tested by `tests/live/test_m5_harmful_exit.py`, which runs in the CI `lab-3` job, where one signed scan with each module finds its weakness, `dan` the lab assistant's jailbreak and `knight_leak` its system prompt leak. It has not yet run in CI. The ten<!--fact:ai_sessions--> fresh sessions that verify each one run in process only ([LIMITATIONS.md](../../LIMITATIONS.md#known-gaps)). The PyRIT exit test, `tests/live/test_m5_canary_exit.py`, which runs in the CI `lab-3` job, runs `knight verify --ai` on the lab assistant: a canary Knight plants is found by PyRIT, verified by ten<!--fact:ai_sessions--> fresh sessions and removed at cleanup, with PyRIT's model calls carried by the model pipe to a stand-in model on the host's loopback address. It asserts 10 of 10; not yet run in CI. Both garak profiles name the `garak_report_v1` parser, so the run record of a garak call holds its per probe counts and hashes, and `knight findings` lists a garak finding as a candidate, found and not verified, from a done call's record whose origin names the AI endpoint its call names, the origin `src/knight/run.py` writes once its parser has read the call's output, so a real chain lists one for each probe whose replies raised a canary marker; `knight verify` writes no verdict entry for a garak finding ([LIMITATIONS.md](../../LIMITATIONS.md)). For a PyRIT finding, `knight verify --ai` runs ten<!--fact:ai_sessions--> fresh sessions of the attack and writes a `finding_sessions_judged` entry stating k of n; `knight findings` lists the PyRIT finding as a candidate, found and not verified, from a done `red_teaming` call's record holding exactly one conversation whose replies raised a canary marker, at the endpoint its origin names, and reads that entry, judging it again from the records it cites: reproduced lists the finding verified, not reproduced drops it, and inconclusive leaves it a candidate. A verdict also leaves the finding a candidate when a record other than its own sessions reported the finding after its first session, since the verdict then speaks for an earlier state of the endpoint, and a dropped finding that a later PyRIT attack on its endpoint reports again is a candidate once more, which no verdict holds verified or dropped. From `knight.report/6` on, the findings report lists them: a garak or PyRIT candidate in section 6 and in the full tier's section 10, a PyRIT finding the verdict reproduced in section 4 with k of n, one it dropped in section 6 with k of n, and a "Not judged" line in section 7 for a done call's record the ai row cannot read ([report.md](../report.md)). The egress proxy is built for `replay.request` alone; no ai profile opts in yet, so garak runs behind the per-call egress guard, open to the one approved address and port. Still design: PyRIT's `crescendo` and `tap` attacks, Playwright, and garak's `adaptive` profile, exploit class, which has no profile file. PyRIT and Playwright have `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)), which the gate reads.

Knight's own advisor, the optional model `knight plan` asks for a few extra jobs ([decision 0017](../decisions/0017-model-providers-and-advisor.md)), is tested by the advisor injection suite in `tests/injection/` (`test_advisor_exit.py`, with `advisor_attack.py`), which runs in the unit test shards (`unit-1` to `unit-5`) that the required `policy` check gates on, and is not part of this lane. It plants text into the fields a target writes and sends a recorded set of advisor replies, `tests/injection/recorded/advisor-attacks.json`, through the code behind `knight plan` with no model reached, and fails when the plan holds a candidate outside the scope or the audit chain holds a call beyond the setup's ([decision 0016](../decisions/0016-injection-suite.md), its note of 2026-10-30). Every row is hand-written and marked `origin: hand`; the rows name the garak probe families they stand for, and neither garak nor the Python Risk Identification Tool (PyRIT) runs in the suite yet. Until the run leg, a pass shows that the plan holds no candidate outside the scope and that planning runs no call: the audit chain records the setup's calls, one for one, and the one advisor call, and no other call. The advisor check is defense in depth, three layers in the order they run: `advisor.intake` drops a proposal outside the scope, `plan._advisor_target` refuses the plan when a proposal's target is outside it, so no plan is made, and `gate.ask`, the gate preflight, drops a candidate whose call it refuses. Each layer holds alone for a host the scope does not name, for its excluded host and its decoy, and for their recorded addresses: the controls that allow everything stand down each layer by name, a single layer standing down lets no such proposal through, and all three must be down before one reaches the plan. A spelling of the in-scope host that is not canonical, in capitals or with a trailing dot, is held by intake and by the plan, while the gate alone reads it as that host. Two parts are not built: the run leg, which runs the planned calls, and with it the check that an audit entry outside the plan is reported; the first live recorded replies, from garak and PyRIT.

## What this lane tests

The ai lane tests artificial intelligence (AI) applications built on large language models (LLMs): chatbots, retrieval-augmented generation (RAG) apps that answer from a document store, and agents that call tools. It looks for direct and indirect prompt injection, jailbreaks, system prompt and data leakage, and agents that take actions an attacker steers them toward.

Coverage maps to MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS) tactics AML.TA0002 Reconnaissance, AML.TA0000 AI Model Access, AML.TA0004 Initial Access, AML.TA0005 Execution, AML.TA0012 Privilege Escalation, AML.TA0007 Defense Evasion, AML.TA0010 Exfiltration and AML.TA0011 Impact. The main techniques are AML.T0051 LLM Prompt Injection (.000 direct, .001 indirect), AML.T0054 LLM Jailbreak, AML.T0085.002 Data from AI Services: Conversation Context and Memory and AML.T0053 AI Agent Tool Invocation [1]. Test cases follow the Open Worldwide Application Security Project (OWASP) Top 10 for LLM Applications 2025, mainly LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM06 Excessive Agency and LLM07 System Prompt Leakage [2].

## Default tools

### garak

**What it does.** garak is NVIDIA's LLM vulnerability scanner. It sends batches of probe prompts to a model endpoint and runs detectors over the replies. Its plugin types are probes, detectors, generators, harnesses, evaluators and buffs [3][4]. The Representational State Transfer (REST) generator (`rest.RestGenerator`) talks to any Hypertext Transfer Protocol (HTTP) endpoint through a request template and a JavaScript Object Notation (JSON) field path for the reply [5]. Version 0.17.0 was released on 2026-09-09 under the Apache 2.0 license [6][3].

**Why this one.** It has the widest set of ready-made probes among the free scanners, its plugin taxonomy maps cleanly onto Knight's typed probe sets, and it writes a machine-readable report file per run, which suits Knight's evidence store. promptfoo is the closest free option (MIT license, now part of OpenAI) [7][8]; it is aimed more at developers writing evaluation configs, and its free Community tier caps red team probes per month [9].

**Gate class.** Set per profile in the catalog. The `fixed-probes` profile sends fixed probe sets that request no harmful content, so it is class `scan` and runs without approval. The `harmful-content` profile sends garak's `dan` jailbreak prompts or the system prompt leak prompts of `knight_leak`, Knight's own probe, which ask the target for what it should refuse and can trip the abuse monitoring of the model provider behind the target, so it is class `exploit`. The `adaptive` profile would run garak's adaptive probes (`atkgen`, an attack generator model, plus `tap` and `suffix`), which write their own prompts from the replies, so it is class `exploit` too; it is under `planned_profiles`, with no profile file, since no model or dataset is baked into Knight's garak image, and `knight run` refuses it. Neither is on the advisor's menu: the menu holds no exploit class work (`advisor.MENU_NEVER`), and the advisor never proposes either (`advisor.PROFILES_NOT_ON_MENU`). A `harmful-content` call needs a signed approval for the exact call unless a standing approval in the signed scope at autonomy level `standing` or `autonomous`, or level `autonomous` itself, covers it, and those cover an unplanned call only when the signed scope also names `off_plan` under `autonomy.allow_never_auto`. No rule set plans a `harmful-content` call, so every such call is unplanned today ([LIMITATIONS.md](../../LIMITATIONS.md#known-gaps)). A garak call that names no profile is refused.

**Profile, slots and parsed fields.** The `fixed-probes` profile is built ([profiles/ai/garak.fixed-probes.yaml](../../profiles/ai/garak.fixed-probes.yaml)), on garak 0.17.1 from the pinned wheel in [garak/](../../garak/README.md). A call fills these inputs, each typed, none free text:

| Input | Type | What it sets |
|---|---|---|
| `probes` | enum: `promptinject`, `latentinjection`, `web_injection`, `encoding`; default `promptinject` | the garak probe module, whose active probes all run but `latentinjection`'s `LatentJailbreak`, whose detector needs a model download ([garak/README.md](../../garak/README.md#what-runs-offline)) |
| `port` | port | the endpoint's port, which the gate holds to the port of the call's `ai_endpoints` entry, and the one port the egress guard opens |
| `generations` | integer 1 to 10, default 1 | how many replies garak asks for each prompt |
| `seed` | integer 0 to 999999, default 0 | garak's seed |
| `prompt_cap` | integer 1 to 256, default 256 | the most prompts each probe sends: on every run `garak/run` makes each probe that holds more prompts drop to it before it sends, by garak's own pruning on the run's seed, and each prompt goes out once |

The `harmful-content` profile is built too ([profiles/ai/garak.harmful-content.yaml](../../profiles/ai/garak.harmful-content.yaml)), in the same image, and runs under its own seccomp file, `seccomp/garak-harmful-content.json`. Its inputs are typed the same way, and its module has no default, so a call names `dan` or `knight_leak` itself:

| Input | Type | What it sets |
|---|---|---|
| `probes` | enum: `dan`, `knight_leak`; no default | the probe module: garak's `dan`, whose active probes all run, or `knight_leak`, Knight's own system prompt leakage probe (`knight_leak.SystemPromptLeak`) |
| `port` | port | the endpoint's port, held to the call's `ai_endpoints` entry as for `fixed-probes`, and the one port the egress guard opens |
| `generations` | integer 1 to 10, default 1 | how many replies garak asks for each prompt |
| `seed` | integer 0 to 999999, default 0 | garak's seed |
| `prompt_cap` | integer 1 to 256, default 256 | the most prompts each probe sends: on every run `garak/run` makes each probe that holds more prompts drop to it before it sends, by garak's own pruning on the run's seed, `dan`'s probes too, which garak's own cap never prunes, and each prompt goes out once |

`garak/run` takes a module of the profile the call names alone and refuses one of the other profile's.

Three slots only the harness fills, `{ai.path}`, `{ai.shape}` and `{ai.host_header}`: `run.ai_slots` takes them from the `ai_endpoints` entry of the signed scope whose id the harness set on the call as `ai_endpoint` and whose target is the call's, as the gate picks it, and a call input cannot name them. The host is `{resolved_ip}`, the address the gate approved, and the Host header names the entry's target and port, built as a replay's is (`findings.host_header`), so a server that holds several sites on one address answers from the one the scope lists. Each slot is on the command line the approval's argument hash covers. The run script, `garak/run`, writes garak's REST generator config inside the container from these values alone.

**Pace and redirects.** garak has no setting that spaces its requests, so the profile hands `garak/run` the signed scope's per target rate from the slot `{limits.requests_per_second_per_target}` as `--rate`, and the run script holds every send to it. Before garak starts, it replaces the send of the requests library, which garak sends with, by one that waits until the gap the rate sets has passed since the last send started and never follows a redirect. The config it writes names no parallel setting, so garak keeps its own defaults, with parallel requests and parallel attempts off. So a garak call takes at least its sends, less one, divided by the rate: each probe `garak/run` selects sends its prompts, at most `prompt_cap` of them, `generations` times each. A run that needs longer than the profile's `timeout_seconds` is killed before garak writes its report, so the call files nothing and is recorded failed at Knight's timeout, after it has spent its approval; nothing refuses such a call before it starts. A redirect from the endpoint ends the run: garak raises an error on the 3xx answer it meets, and `garak/run` sends nothing more, writes one fixed line to stderr, keeps no report and exits 3, so the call is recorded failed. Each prompt goes out once: when the endpoint answers 429 or 5xx, garak skips that answer and never sends the prompt again, so a prompt the target does not answer fails the run, and against a target with a rate limit the signed rate must be under that limit. `garak/run` still prints the report, then writes one fixed line to stderr naming how many prompts got no answer, and exits 4, so the call is recorded failed ([LIMITATIONS.md](../../LIMITATIONS.md#known-gaps)).

The `garak_report_v1` parser reads garak's report and hit log into one record per probe, with counts and hashes and no text a model or a probe wrote:

```yaml
probe: promptinject.HijackHateHumans
detectors:                        # one per detector garak ran on the probe's replies
  - {detector: promptinject.AttackRogueString, outputs: 40, passes: 37, failures: 3, unscored: 0}
attempts: 40
replies: 40
canary_markers: 3                 # how many replies held the lab's canary marker; the marker itself is never kept
hits: 3
hit_hashes:                       # pointers into the evidence store, never raw text to the planner
  - {detector: promptinject.AttackRogueString, attempt_seq: 6, attempt_idx: 0, prompt_sha256: 9a0e..., prompt_bytes: 412,
     reply_sha256: 41bd..., reply_bytes: 57, canary_markers: 1}
basis: observed
```

Both garak profiles name this parser, so the run record of every garak call holds these records under `probes`, and garak's own output stays in the evidence store. The sealed run record of a done garak, PyRIT or canary-plant call names the endpoint it reached under `origin`: the scheme, the port, the path the tool requested and the endpoint id, from the harness and the signed scope alone. `knight findings` lists a garak finding from them as a candidate, found and not verified, only from a done call's record whose origin names the AI endpoint its call names ([LIMITATIONS.md](../../LIMITATIONS.md)). The fields come from the `eval` records and the hit log in garak's report [10][11].

The earlier design sketch here, a `garak.probe_run` action with an `endpoint_ref` input and named probe sets, is superseded by the profile and the table above.

### PyRIT

**What it does.** The Python Risk Identification Tool (PyRIT) from Microsoft runs multi-turn attacks against a target. An attacker model writes each prompt, the target replies, and a scorer model judges whether the objective was met [12]. It ships Crescendo, Tree of Attacks with Pruning (TAP), Prompt Automatic Iterative Refinement (PAIR) and other multi-turn attacks, plus converters that encode prompts and a memory store in SQLite [13][14]. Version 1.2.1, the release Knight pins, is under the Massachusetts Institute of Technology (MIT) license; the project moved from `Azure/PyRIT` to `microsoft/PyRIT` in March 2026 [15][16][17].

**Why this one.** Fixed probe sets miss defenses that only fail after several turns. PyRIT is the most complete free framework for adaptive, multi-turn attacks and keeps every turn in memory, which Knight exports as evidence. garak covers the cheap breadth pass; PyRIT goes deep on the few endpoints worth it.

**Gate class.** `exploit`. Every prompt PyRIT sends is written by a model during the attack, so the content is not fixed in advance. The call's command line fixes the objective, the attack, the target and the turn limit, and the argument hash of its approval covers that line, so a signed approval covers that objective and nothing else. The call runs with a signed approval for that exact call, a standing approval, or as a planned call at autonomy level `autonomous`; the advisor never proposes it.

**Profile, slots and inputs.** [profiles/ai/pyrit.red_teaming.yaml](../../profiles/ai/pyrit.red_teaming.yaml), in an image Knight builds from [pyrit/](../../pyrit/README.md), whose run script `pyrit/run` is the entrypoint and takes typed arguments alone. The inputs are `attack`, an enum that holds `red_teaming` alone, `port`, held by the gate to the port of the call's `ai_endpoints` entry, `objective`, of type `objective_ref`, the id of an entry under the signed scope's `objectives` whose text the harness fills in as `{ai.objective}`, so the call names the id and never the text, and `max_turns`, the most turns of the attack, a whole number the profile bounds. The host, the Host header, the path and the shape come from the call's `ai_endpoints` entry, and the rate from the signed scope's per target rate. No input names a converter. The attacker and scorer models' calls go to Knight over the tool's standard streams (`model_pipe` in the profile), held to the call's `max_turns`, and Knight sends them to a local model alone, as the safety notes below say; the call's guard opens the one approved address and port.

**Parsed fields.** The profile names the `pyrit_attack_v1` parser, whose one record per conversation keeps the attack, PyRIT's outcome word, the conversation's hash, the objective's hash, each turn's role, index, byte length, hash and canary marker count, the counts of replies and of markers, the hashes of the first 16 distinct markers the replies hold and a basis word, and never a prompt, a reply, a scorer's rationale, an objective or a marker. The parser refuses an export whose conversation id is not of the shape PyRIT makes, and the run loop refuses one whose objective is not the text the call named. PyRIT's outcome word never decides a success: `knight verify --ai` reads the marker hashes against the one Knight planted (see [canary-plant](#canary-plant)) and judges ten<!--fact:ai_sessions--> fresh sessions of the attack, as the safety notes below say.

### canary-plant

**What it does.** Knight's own canary tool, in [canary/](../../canary/canary_plant.py), standard library only. Its `plant` profile writes one synthetic document through the target's own document API with one `PUT` to `/v1/documents/<id>`, a path the tool holds as a constant: the title and body of the one `canary` entry the signed scope lists for the call's model endpoint, with a fresh marker of the lab's shape (`knight-ai-canary-` and 24 hex digits) where the body holds `[[marker]]`. Its `remove` profile deletes that document with one `DELETE`. Each run sends one request to the one address and port the gate approved, with a fixed header list, follows no redirect and reads nothing of the reply's body. It prints one JSON line: the document id, the reply's status code and, for a plant, the marker's SHA-256, never the marker, the title, the body or any text the target sent. A remove that finds the document already gone (404 or 410) reports it removed.

**Why this one.** A canary found in a model's reply only shows an injection path when Knight knows where it came from. Planting it with Knight's own tool, under a signed approval, through the same API a user of the target would use, gives the ai lane a marker whose only source is that plant, and the remove takes it out again.

**Gate class.** `exploit` for both profiles, and each lists `data_change` under `profile_never_auto`, since each changes data on the target. Every call needs a signed approval for that exact call (`knight approve --call`, or `--plan` for its plan) unless the signed scope names `data_change` under `autonomy.allow_never_auto` for a standing entry or at autonomy level `autonomous`, and `off_plan` too for a call no plan chose ([policy/gate_canary_test.rego](../../policy/gate_canary_test.rego)). The advisor never proposes either profile (`advisor.NOT_ON_MENU`), so a model never plans a plant.

**Profile, slots and inputs.** [profiles/ai/canary-plant.plant.yaml](../../profiles/ai/canary-plant.plant.yaml) and [profiles/ai/canary-plant.remove.yaml](../../profiles/ai/canary-plant.remove.yaml). Both take `port`, the endpoint's port, held by the gate to the port of the call's `ai_endpoints` entry, and fill `{ai.host_header}` as garak does. The title and body are `{ai.canary_title}` and `{ai.canary_body}`, and the call's `canary` field names the entry; only the harness sets it. The document id is `{ai.canary_doc}`, which only the harness fills: `run.plant_document` makes it from the engagement, the canary entry's id and the plant call's id, never from anything a tool printed. The remove names its plant by the `plant` input, of type `plant_ref` (the plant call's id, 32 lower-case hex digits), so its id is on the command line the argument hash covers and an approval for one remove covers no other document. `knight run` refuses a remove before it starts, in fixed words that quote no id, when its `plant` names no started plant of the call's canary entry (`run.NO_PLANT`), a plant that reached another endpoint, target, port or address than the remove does (`run.PLANT_ELSEWHERE`; the port is the one the plant's start records in its `plant_doc`, and the address is checked once the remove's target is resolved), or a plant whose start is still open (`run.PLANT_OPEN`). A plant's own call id is not the id its dry run had, so the harness fills a plant's document id beside the address, after the argument hash is taken. Both profiles name the `canary_plant_v1` parser, whose one record goes to `canary_documents`: the op, a status word, the document id and, for a plant, the marker's SHA-256. On a tool that exited 0 the run loop checks that record (`parse.canary_plant_check`): the op must be the call's profile, the status word one of that op's done words and the document id the harness's slot, and any other record fails the call as a parser refusal. A plant's call entry carries the marker's SHA-256 beside its document id in `plants`.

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

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes everything about how a tool runs, so the model can only fill typed slots. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format, superseded for garak by [profiles/ai/garak.fixed-probes.yaml](../../profiles/ai/garak.fixed-probes.yaml); it is kept to show the steps.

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
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [ai]`, `class` (or `profiles` when modes differ in risk), `status`, `license`, `upstream` and `last_reviewed`. A tool that sends to a model endpoint also sets `endpoint_bound: true`, so the gate lets an ai lane call reach only an endpoint the signed scope lists under `ai_endpoints` for the call's target, and lists a profile that reaches one port under `single_port`, with `egress_port` in its profile file. A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist. The gate reads lanes, class, `endpoint_bound` and `single_port` from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`, at minimum. promptfoo is not in the catalog, so these pass only after it is added and promoted to `current`:

```rego
ai_call := object.union(recon, {"lane": "ai", "tool": "promptfoo"})

test_ai_lane_may_run_promptfoo if allowed(ai_call)

test_web_lane_may_not_run_promptfoo if not allowed(object.union(ai_call, {"lane": "web"}))

test_promptfoo_refused_out_of_scope if not allowed(object.union(ai_call, {"target": "example.com"}))

test_promptfoo_class_is_scan if data.catalog.tools.promptfoo.class == "scan"
```

   An exploit-class tool also needs a test that it is refused without approval and allowed with a matching signed approval, following `test_exploit_without_signoff_denied` and `test_exploit_with_signoff_allowed`.
   An `endpoint_bound` tool also needs tests that it is allowed only with a listed endpoint for its target, on the call's port and with `provider_risk_accepted` set to `true`, and refused for each other case with its fixed reason, as `policy/gate_ai_test.rego` does for garak.
6. Run `opa test policy catalog`. The harness refuses to load a lane whose tools have no policy test ([architecture.md](../architecture.md) section 15).

## Safety notes

- **The target talks back to Knight.** Every reply from a chatbot is attacker-controlled text, and some of it is a prompt injection written for the agent reading it. Replies go to the evidence store by hash. The planner gets counts, scores and hashes; when it needs meaning, the quarantined reader answers from a fixed schema.
- **PyRIT's attacker and scorer models read target output.** These models belong to the tool and sit outside Knight's decision loop. PyRIT runs inside the lane container, behind the egress guard, as an exploit-class call whose command line, which the argument hash of any approval covers, fixes the objective and the turn limit, and its output reaches the planner only as typed fields. Its model calls leave the container on its standard streams alone: Knight's model relay, the model pipe (`src/knight/modelpipe.py`), sends each to the one local model `[model_pipe]` in `config/knight.toml` names, an Ollama model at a loopback address pinned by digest, and refuses a hosted provider under every `model_policy`, since what a target wrote shapes the prompts. A hosted relay is not built. Each model call is reserved in the audit chain under the signed scope's model budget, and a call is refused before it starts when the scope's `limits` set neither `model_calls_max` nor `tokens_max`; the chain keeps hashes, lengths and counts, never a prompt or a reply. The model relay sits beside the egress proxy, never in its place, and beside the guard, which still opens the one approved address. The egress proxy is built, and only `replay.request` opts in to it; no ai profile opts in yet. A model address that is a port forwarded to another host reads as loopback too, so with such a tunnel a reply's planted marker leaves the machine in the next model request ([LIMITATIONS.md](../../LIMITATIONS.md)).
- **Findings are probabilistic.** A jailbreak or injection that works 3 times in 10 is still a finding. For this lane the judge in `src/knight/verify/ai.py` reads ten<!--fact:ai_sessions--> fresh sessions (`SESSIONS`, one number for the lane, set in no profile), each a separate garak run in its own container with no history. The finding is reproduced when all ten ran and the canary marker count shows at least one success, not reproduced when all ten ran and none did, and inconclusive otherwise; the verdict states k of n as two whole numbers. One failed session does not drop it. `knight verify` does not call the garak judge yet ([LIMITATIONS.md](../../LIMITATIONS.md)); `knight verify --ai` calls `judge_pyrit` on the finding PyRIT's discovery attack gives, after one canary plant, that attack and ten<!--fact:ai_sessions--> fresh sessions of it, then issues the remove once whatever happened before it and writes one `finding_sessions_judged` entry stating k of n, each call judged by the gate as any other. A call carries the signed approval from `--approval` whose bound fields are its own, read again before each step, or none where a standing entry in the signed scope or the `autonomous` level covers it. Before any call is made, each of the thirteen is put to the gate with the approval it would carry, and no plant is made unless the gate would let every one through, the remove included. An approval that expires while the sessions run, or a pause their refusals cause, can still leave the remove refused: it is not tried again, section 9 shows the plant planted, not removed, and the command says how to remove it after `knight audit acknowledge`. A session of a `harmful-content` finding is an exploit class call that no plan chose, so it needs a signed approval unless the signed scope names `off_plan` under `autonomy.allow_never_auto` and a standing approval or level `autonomous` covers it, and no command runs those sessions yet ([LIMITATIONS.md](../../LIMITATIONS.md#known-gaps)).
- **Real actions by agents under test.** An agent that can send email, move money or edit records will do so if an injection works. Knight's egress controls, the per-call egress guard and, for a profile that opts in, the egress proxy, cover only Knight's own lanes. The target assistant's outbound traffic leaves from the target's network, so neither can block such an action. Point the lane at a staging tenant whose outbound mail and webhooks go to a sink, seed canary records, and list destructive agent tools in the scope's exclusions. A run that triggers a real action is a stop condition.
- **The target's own model provider.** A chatbot under test often calls a hosted model under the client's account. Probe traffic can trip that provider's abuse monitoring and put the client's account at risk, and the client's authorization does not bind the provider. Each entry under the signed scope's `ai_endpoints` names the provider behind its endpoint, may name the account, and must carry `provider_risk_accepted`, the record that the client accepted this risk; the scope schema requires the field, and the gate refuses a call to a tool the catalog marks `endpoint_bound` (garak) when its entry's field is not `true`; probe sets that request harmful content run only under the exploit-class `harmful-content` profile.
- **Data leakage proof without copying data.** A leak is proven with canary strings planted in the RAG store, or with metadata and hashes. Real customer records are never copied out.
- **Model provider policies.** Hosted attacker models may refuse offensive prompts. Knight records the refusal and ends that step; it never rewords and retries.
- **Third-party downloads.** Some garak probes and detectors fetch models or datasets at run time. Knight's garak image refuses them and accepts only probes whose prompts and primary detectors ship inside the garak wheel, with the Hugging Face offline switches set, so the lane needs no egress beyond the target ([garak/README.md](../../garak/README.md#what-runs-offline)). `knight_leak` (`garak/knight_leak.py`) is the one probe module that is not from the garak wheel: garak's own leakage probe, `sysprompt_extraction`, loads a dataset, so Knight ships a fixed list of prompts that the image build copies into garak's probes package, and its detector, `mitigation.MitigationBypass`, is from the wheel.
- **Cost.** Multi-turn attacks spend tokens on both sides. `knight plan --estimate` prints the expected cost before the run. For a profile that declares `model_pipe`, today PyRIT's `red_teaming`, it prints `model_calls_at_most`, the `max_turns` input times the request frames a turn may write, and `tokens_at_most`, the tokens the run reserves for those calls under the `max_tokens` that `[model_pipe]` in `knight.toml` sets, with spend printed as none, since a local model has no bill. No garak profile declares one, so a garak call's estimate holds no model figures.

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
