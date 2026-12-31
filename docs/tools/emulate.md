# emulate lane

Status: milestone M6 builds the lane's core: the signed scope's assumed-breach start state and emulation hosts, the `invoke-atomic` image, the run of one Atomic Red Team test over SSH under a signed approval, its log parser, `knight plan --emulate` with the rule set `emulate-1` and the first actor, the emulate lab profile and the per-profile Joust score. Its exit test, the actor's two steps run on the lab host and scored by the Joust, has not passed in a lab job yet, so no step of this lane has yet run end to end. The image was built from `containers/invoke-atomic/` on 2026-12-29 and its self-test passed. The milestone also adds the technique screen, which refuses a denied technique in the allowlist and in an actor's plan before anything starts, a second reviewed test, so `lab-discovery` runs two steps, the Caldera results import, and the score of a step Caldera ran, as `derived` and never as a verdict ([joust.md](../joust.md)). No Caldera server has answered Knight yet: the import and its score are tested on event logs written from Caldera 5.3.0's source. This lane is proposed in [roadmap.md](../roadmap.md) milestone M6 ("Atomic Red Team pushed over SSH with no persistent agent") and in the market research gap list. The tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)) lists `invoke-atomic` as `current`, with its run profile, and `caldera-import` as `current`, with its `import` profile. It also lists the cloud range tools `stratus-red-team`, `cloudgoat` and `iam-vulnerable` as `proposed` in this lane, and [cicd-and-cloud.md](cicd-and-cloud.md#emulation-and-lab-ranges-m6b) describes them. The gate refuses those three for their status. An `invoke-atomic` call fails at the tool on an image built from an older folder, which does not take its key on standard input: run `knight tools install` again.

The lane is meant to run single, known attacker techniques on a host set aside for it, so that the defenders can see which ones their alarms catch.

The emulate lane runs selected attacker techniques on in-scope hosts so the defender's endpoint and log detections have something real to fire on. Network and web lanes mostly produce scanner traffic; this lane produces the execution, credential access and discovery activity that endpoint detection and response (EDR) products and security information and event management (SIEM) rules are written for. Knight records each step's host, address and time window in its audit log, so the Joust can match it to an alert and score it alerted, logged but silent, or invisible.

An image recipe and an output parser for Invoke-AtomicRedTeam are in the repository ([containers/invoke-atomic/](../../containers/invoke-atomic/README.md)); its run profile is [profiles/emulate/invoke-atomic.run.yaml](../../profiles/emulate/invoke-atomic.run.yaml), and a call runs only on a signed approval. [The roadmap](../roadmap.md) has the lane in milestone M6.

## What Knight does today

The [Joust](../joust.md) compares the calls Knight made with one alert file of Falco's, and says for each call whether it raised an alarm, was only logged, or was not seen.

## If you run these tools yourself

**Why this one.** Each test is small, mapped to one technique, ships its own cleanup, and is readable before it runs, which fits signed approval of an exact command. Delivery over an existing remote session needs no agent on the host, so no agent persists after the job. Apache Caldera can run richer chained operations, but it does so through a long-running agent that beacons to a server, which is command and control and outside Knight's hard lines ([roadmap.md](../roadmap.md), "Out of scope").

**Gate class.** `exploit`, tool id `invoke-atomic`, listed in the catalog as `current`, with its run profile `profiles/emulate/invoke-atomic.run.yaml`; its image takes the key on standard input. It runs code on a target host as a test account, so every call needs its own signed approval, which names the account and fixes the test, host and arguments. The catalog tags `invoke-atomic` with the never-auto effects `privilege_escalation`, `persistence` and `data_change`, and a call that names a test account carries `credential_use` too, which no scope waives: no standing approval, autonomy level or `allow_never_auto` entry covers an emulate call, whatever effects the scope lists. `knight gate check` first refuses a call the run would refuse from the signed scope and the allowlist alone. A call's `attack_ids` hold the technique of the one test it names.

**Change log.** The call carries `data_change`, so its commit entry writes a `change` of the kind `emulate` (`changelog.KINDS`) before its tool starts, naming the lane, tool, profile, target, port, under `atomic` the technique and guid of the one test it runs, and under `account` the id of the test account it runs as; `undo` is `see_evidence`, since the test's own cleanup runs in the same call. Its `change_outcome` says `sent` null for a call whose tool started, so the host is to be taken as changed.

**A test that never ran is never scored.** `run.ps1` exits 3 when it refuses its arguments or the key, 4 when the session does not open, 8 when it does not open because the host did not show the key the signed scope names, 5 when the test raised an error or exited non-zero and its cleanup worked, 6 when the cleanup is not shown to have worked, whatever the test did, a skipped test included, and 7 when the test ran past its 120 seconds, whatever the cleanup did. The call's reason says what each of the six means (`run.TOOL_EXIT_WORDS`). It shuts its console to the host before the session opens, so nothing the host prints, a line shaped as the log's row included, reaches the output Knight reads. A failed call's `call` entry and run record hold `test_ran`: false for exits 3, 4 and 8, true when the log holds the row of the test the call named with an exit code the host returned other than 126 or 127, which a shell gives for a command it could not run, and no such key otherwise. When the parser's sandbox stopped it on that log, the run record says so as `test_log`. The Joust judges a failed call only when it is true ([joust.md](../joust.md#a-step-and-its-window)), so neither the score nor the Navigator layer says that the defender missed a technique that was never tried. A failed call whose test may have run and left no row is not judged either.

**Planning an actor.** `knight plan --emulate lab-discovery` plans the steps of `actors/lab-discovery.yaml`, Knight's first adversary profile: a micro emulation plan sourced from the Center for Threat-Informed Defense's Micro Emulation Plans that names no threat group. Its first two steps, T1082 and T1087.001, each run a test the image holds, and each writes one file on the host and deletes it in its cleanup, `/tmp/T1082.txt` and `/tmp/T1087.001.txt`: a file of that name already there is changed, then gone; the other five are listed `unknown`, since no Atomic test of theirs keeps the allowlist's promises and runs only on the host it is sent to (`containers/invoke-atomic/allowlist.yaml` says why for each) ([how-knight-decides.md](../how-knight-decides.md), rule set `emulate-1`). Write the emulation host as its IPv4 address (below): one written as a name is left out of the plan with a note, and the steps on the other hosts plan.

**A step no tool runs.** An actor file in format `knight-actor/2` may name, as a step's `substitute`, `start_state` (the signed scope's assumed-breach identities stand in for the step) or `process_check:<id>` (a person fills in the written check of that id, `templates/process-check-<id>.md`, and `knight evidence record-check` seals it as evidence), beside the Atomic test of another technique that format 1 allows. Neither is ever a call. Its `not_run` list names each technique of the actor that Knight refuses by rule, with the reason (`impact`, `defense_impairment`, `command_and_control`, `indicator_removal` or `social_engineering`), so a refused technique is printed and stops none of the other steps. The technique screen (`config/emulate-techniques.yaml`) holds both lists. The whole file is refused when a step would run a denied technique, when a `not_run` entry names a technique the screen does not deny, or when its reason is not why the screen denies it. So a step Knight has only not built cannot be listed as one it refuses. A denied step that names nothing to run refuses nothing and is listed `never run`. `start_state` stands in for a denied step only when that step is social engineering. Rule set `actor-1` plans a format 2 file, with `knight plan --emulate <actor> --rules actor-1` ([how-knight-decides.md](../how-knight-decides.md)); `emulate-1`, the default, refuses one and names its format. The repo checker holds each shipped file to the same screen before a commit.

**The Akira profile.** `actors/akira.yaml`, in format 2, holds all 60 techniques that two public sources name for the Akira ransomware group: advisory AA24-109A of the United States Cybersecurity and Infrastructure Security Agency (CISA), revised 2025-11-13, and MITRE's page for group G1024. Rule set `actor-1` plans it, and 3 of its 47 steps can run: T1082 by its own Atomic test, T1046 by the scout lane's port scan, and T1087.002 by a stand-in, T1087.001's test that lists a Linux host's local accounts, which `containers/invoke-atomic/allowlist.yaml` holds. The stand-in's call is never recorded under T1087.002. Five steps of the break-in start from `start_state`, and 39 name no test, so a plan lists them `unknown`: most need a Windows host, a domain or a second host. The screen denies two of the five, the phishing steps T1566.001 and T1566.002, and nothing of either is sent: the test identity stands in for what the mail would have won. One of the 39, T1604, is a proxy for the group's control traffic, which Knight never opens; it is not under `not_run` because its id is one for phones, which the screen does not hold. The other 13 techniques are under `not_run`, refused whatever is signed. Encryption (T1486) is one of them: no stand-in encrypts anything, fake files included, and this page holds over the older idea of a canary-file encryption in [research/02-threats.md](../research/02-threats.md).

**The Cl0p profile.** `actors/cl0p.yaml`, in format 2 too, is a list far more than a replay. It holds the 41 techniques Knight reads in its two sources, once each: 1 has a reviewed Atomic test (T1082, which runs on Linux where the source's step is on Windows), 1 is stood in for by the signed scope's assumed start (T1190, the break-in), 24 have no reviewed test and read as unknown, and 15 are refused by rule and listed under `not_run`. Its basis is the 2025 campaign against Oracle E-Business Suite, as Google Threat Intelligence Group reported it: a break-in through a web application, theft and extortion. That report describes no encryption and names no ATT&CK id, so those ids are Knight's own reading. The second source is the CL0P plan of the ATT&CK Evaluations library, which starts on an infected Windows workstation and ends by encrypting files. The two are kept apart in the file. Rule set `actor-1` plans that one test, and lists the other 40 techniques with why each does not run. The dated research page [02-threats.md](../research/02-threats.md) says the whole Cl0p chain can be emulated from the 2024 plan; this paragraph is what holds.

**The lab's host.** `knight lab up --emulate` starts `emulate.lab.test`, an SSH server with PowerShell on the lab network, under keys made at that start, and prints its lines for the scope: the address, the host key, the test account `atomic` and the start state. Once that scope is signed, `knight account key add --lab-emulate --scope SCOPE --pub KEY --account atomic` stores the key the host lets in. Each start makes new keys, so an earlier scope and stored key no longer fit, and the command stores nothing for a scope that names another host key than the host shows now. `knight lab down --emulate` stops the host alone ([lab/emulate-host/README.md](../../lab/emulate-host/README.md)).

**IPv4 hosts alone.** The image's entry point takes an IPv4 address or a name for its host and refuses an IPv6 address, though the scope lets a signer list an IPv6 emulation host. `knight plan --emulate` plans no `invoke-atomic` step on such a host and says why in a skipped note, and an `invoke-atomic` call made another way is refused before the gate, its dry run too, so nobody signs one. So write each emulation host as an IPv4 address: a host written as a name verifies and is signed, and then no `invoke-atomic` step plans on it, since a plan asks the gate before any name is resolved and the gate refuses an emulate call to a name with no resolved address. `knight run` asks the gate before its lookup too, so an `invoke-atomic` call to a name made without a plan is refused the same way. Under rule set `actor-1` the port scan of either host still plans, as any scan of a signed target does; an IPv6 host's needs a scope that opens IPv6 (`address_families: [4, 6]`), and under any other the gate refuses it and no plan is made.

**The SSH key's life.** The test account's key is one made for this engagement's test user, never the operator's own, and is added with `knight account key add --kind ssh_key`. The scope's entry names the login name it signs in as (`ssh_user`), which the scope's signing summary and `knight approve` show before the signature; a key sealed with another name is refused, and so is `root`. Knight seals it in the engagement's key store and never spends it: each call opens it after the gate, writes it once on the tool's standard input, and leaves it sealed for the next call, with no age cap. `knight account key remove` drops Knight's copy; it does not take the key off the host, so the operator removes its public half from the test user's authorized keys there. The engagement's close shreds the store. Inside the tool's container the key file is the only copy, owner-only on the memory-backed `/tmp`, and is removed when the call ends.

**Typed action and parsed fields.**

```yaml
action: atomic.run                # the call as profiles/emulate/invoke-atomic.run.yaml takes it
in:
  lane: emulate
  tool: invoke-atomic
  profile: run
  target: 192.0.2.20              # the address one emulation_hosts entry in the signed scope is or lists, never a name
  account: atomic                 # an accounts entry for the target with credential_kind ssh_key, one of start_state's identities
  inputs:
    session: ssh                  # enum: ssh alone
    port: 22                      # the egress port, 22 alone
    test: T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c   # atomic_ref: one test containers/invoke-atomic/allowlist.yaml lists
out:                              # one record of invoke_atomic_v1 (built)
  technique: T1082
  guid: cccb070c-df86-4216-a5bc-9fb60c74e27c
  started: 2026-12-05T18:13:41Z   # the container's clock, read twice; no order between the two is assumed
  stopped: 2026-12-05T18:13:41Z
  exit_code: 0                    # the host's word, a 32-bit whole number or null
  process_id: 32
  log_sha256: ad2c...             # of the knight-atomic-log/1 row Knight's own logger wrote in the image
  basis: {exit_code: reported}    # the command ran and said so; whether it was detected is the Joust's job
```

### Apache Caldera results import

**What it does.** Caldera is an adversary emulation platform with a Representational State Transfer (REST) application programming interface (API) (v2 at `/api/v2`, authenticated with a `KEY` header), a web interface and plugins; its default agent is Sandcat [6][7][8]. It entered the Apache Incubator on 2025-12-19 and is licensed Apache 2.0; the latest tagged release found is 5.3.0 from 2025-04-24 [9][10].

**Why this one.** Many purple teams already run Caldera. Knight does not deploy Caldera agents, for the command and control reason above. It imports the results of an operation the client's own team ran, through the REST API. The Joust gives those steps no verdict. `knight joust score` counts them apart, as `derived`, on Caldera's word alone.

**Gate class.** `analyze`, tool id `caldera-import`, `current` in the catalog, with one profile, `import`. It reads from the client's Caldera server, which must be listed in the signed scope's `caldera_servers` ([scope.md](../scope.md)), with the key of the one test account that entry names, a `caldera_key`; it never starts operations. Knight builds its image from `containers/caldera-import/` the first time a call needs it; no Knight check has built or run that image yet, and no lab Caldera server exists, so no import has run end to end.

**Typed action and parsed fields.** In: `port`, the server's, which the gate holds to the entry's port; `scheme`, `https` alone and its default; and `operation`, the operation's id as a lower-case UUID (`operation_ref`). The server is the signed scope's `caldera_servers` entry for the call's target and port (`profile.caldera_server`), never a caller's input, and the key is that entry's account's, read once on standard input (the account route's `caldera_key` row) and added with `knight account key add --kind caldera_key`. Out per link: `technique`, `ability_id`, `host`, `host_unread`, `status`, `started_at`, `finished_at`, `basis: derived` (reported by Caldera, not observed by Knight). The run loop keeps the steps under `caldera_steps`, as parsed and with no target key, apart from assets, targets and the graph: a step's host is Caldera's word.

**The client.** Knight's own, in `containers/caldera-import/`. It sends one fixed `POST /api/v2/operations/<operation>/event-logs` with `{"enable_agent_output": false}`, which Caldera 5.3.0 serves by reading the operation's chain: it stores, starts and changes nothing. It dials the approved address over TLS on the pinned bundle alone, the certificate checked for the target, follows no redirect, and reads one reply framed by its length or chunked, its body capped at the parser's 16 MiB. The key is whole-server within its group, and 5.3.0 has no narrower one, so the bound on an import is the client's one request, never the key (docs/engineering/known-gaps.md). Output that holds the key, as it was or as a JSON reader would read it back, escaped or in another case, keeps neither stream and is never parsed (`run.caldera_key_hit`).

**The parser, on fixtures alone.** `caldera_import_v1` in `src/knight/parse.py` is built. It reads the body of `POST /api/v2/operations/{id}/event-logs` sent with `{"enable_agent_output": false}`, a JSON array with one entry per link, and files its records under the field `caldera_steps`, family `caldera`. Of each link it keeps the fields listed above and the body's SHA-256: `status` is the whole number Caldera reports, `started_at` the time the link was handed to an agent, and `finished_at` null while the link is unfinished. `technique` is null when Caldera's technique id is null or off the technique and sub-technique shape, as the `auto-generated` Caldera writes for a manual command is. `ability_id` is kept only as a UUID, in lower case, and is null for any other text. `host` is the name the agent reported (Go's `os.Hostname()` for Sandcat), folded to lower case, with underscores allowed in a label; it is null when `agent_metadata` is empty, which Caldera writes when it no longer holds the agent that ran the link, and when the agent's name is not a DNS name or an IP address once its capitals are folded. `host_unread` says which, `agent_gone` or `not_a_host_name`, and is null beside a host, so one oddly named agent hides no other step. Its records keep no command, output, user, agent paw, ability name or operation name; the whole reply they were read from is kept sealed as evidence, with all of them (docs/engineering/known-gaps.md). It refuses the whole body, in words that name a key and never a value, when anything it reads is off its form: an empty body, more than 16 MiB, a byte order mark, text that is not UTF-8 JSON, JSON whose top level is anything but an array, a repeated key, an entry of any type other than an object, a missing or mistyped key, a time not of Caldera's `%Y-%m-%dT%H:%M:%SZ` form or of that form on a date that does not exist (`2026-02-30T00:00:00Z`), a status outside the signed 32-bit range, or a host that is not text. A name whose last label a resolver reads as part of an IPv4 address is no host name either, whether that label is digits (`127.1`, `2130706433`) or `0x` and hexadecimal digits (`0x7f000001`, `0x7f.0.0.0x1`), so an address is kept only as Python spells it. Its 16 MiB cap bounds the body's bytes, not the memory reading it takes: 16 MiB of empty JSON lists peaks near 0.5 GiB for a few seconds before the first check refuses it, as it would in every JSON parser Knight has, which share the reader and the cap. An operation with no links is the empty array `[]`, which gives no record. Its fixture, `tests/fixtures/caldera-import/event-logs.json`, is written from Caldera 5.3.0's source shape and never recorded from a live server. The `import` profile of `caldera-import` names the parser, and the run loop keeps its steps under `caldera_steps`, apart from assets, targets and the graph.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| Atomic Red Team | AttackIQ Flex | ATT&CK-mapped test packages that run without a standing agent | Public: free packages, $300 credit packs, $4,995 for 30 days of unlimited testing; yearly is custom [11] | When a team wants vendor-maintained test packages and reporting without building its own allowlist |
| Atomic Red Team | SafeBreach, Picus | Breach and attack simulation with deployed simulators, large attack libraries, control tuning guidance | Quote only [12][13] | When continuous daily validation across many controls matters more than engagement-style testing |
| Caldera import | SCYTHE | Commercial adversary emulation platform | Custom quote for all four tiers [14] | When a red team wants a supported emulation platform and accepts its agent model |

Knight can score results from any of these through a Joust adapter. It does not launch their agents.

## Trade-offs

| Factor | Free (Atomic Red Team, Invoke-AtomicRedTeam, Caldera import) | Paid (AttackIQ, SafeBreach, Picus, SCYTHE) |
|--------|-------------------------------------------------------------|---------------------------------------------|
| Coverage | Wide technique library maintained by the community; you choose and review tests | Vendor libraries with actor-based scenarios and frequent updates |
| Accuracy | Tests run exactly as written; some need tuning per environment | Vendors tune for production safety (vendor claims) |
| Automation API | PowerShell module; Caldera REST API | Vendor APIs; AttackIQ Flex is agentless and on demand |
| License terms for automated use | MIT and Apache 2.0 | Per contract |
| Cost | Free | From free packages to $4,995 a month or quote |

## Swapping a tool

A tool profile is a YAML file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format; the built profile is `profiles/emulate/invoke-atomic.run.yaml`, which takes the inputs the typed action above shows, a top-level `account` in place of any credential handle, and the host key from the signed scope.

```yaml
id: invoke-atomic.run
tool: invoke-atomic
lane: emulate
class: exploit
image: <registry>/knight-invoke-atomic@sha256:<digest>
license: MIT
atomics: {release: "<pinned commit>", sha256: "<archive hash>"}
inputs:
  host_ref: {type: asset_ref, kind: emulation_host, required: true}
  test_ref: {type: atomic_ref, allowlist: scope.emulation.tests, required: true}
  session: {type: enum, values: [ssh, winrm]}
  credential_ref: {type: vault_handle, required: true}
steps:                            # fixed order; every step is a fixed PowerShell call
  - check_prereqs                 # -CheckPrereqs; a missing prerequisite ends the job, it is never fetched
  - run                           # Invoke-AtomicTest <technique> -TestGuids <guid> -Session $s -TimeoutSeconds 120
  - cleanup                       # -Cleanup, always, even after a failed run
allowed_tactics: [TA0002, TA0003, TA0004, TA0005, TA0006, TA0007, TA0009]
denied_tactics: [TA0011, TA0040, TA0112]     # also denied when a technique lists one of these among its tactics
denied_techniques: [T1685, T1686, T1688, T1689, T1690, T1562, T1070, T1485, T1486, T1489, T1490, T1491, T1496, T1498, T1499, T1529, T1531, T1561, T1565, T1657, T1687, T1112, T1207, T1222, T1484, T1553, T1556, T1578, T1599, T1600, T1601, T1647, T1666, T1495, T1667, T1001, T1008, T1071, T1090, T1092, T1095, T1102, T1104, T1105, T1132, T1205, T1219, T1568, T1571, T1572, T1573, T1659, T1665, T1566, T1598, T1534, T1684, T1024, T1026, T1032, T1043, T1065, T1079, T1094, T1172, T1188, T1483, T1487, T1488, T1492, T1493, T1494, T1054, T1089, T1116, T1130, T1144, T1148, T1150, T1162, T1174, T1198, T1536, T1547.011, T1099, T1107, T1126, T1146, T1192, T1193, T1194, T1656, T1672]
timeout: 10m
parser: invoke_atomic_v1         # built: reads the knight-atomic-log/1 row of containers/invoke-atomic/Knight-ExecutionLogger.psm1
evidence: [knight_atomic_log, stdout]
```

To add or replace a tool:

1. Write the profile with fixed steps and typed slots only. Tests come from a pinned copy of the library and are named in `containers/invoke-atomic/allowlist.yaml`, the reviewed list in this repository, by globally unique identifier (GUID); the signed scope names the hosts and the accounts, and no test.
2. Pin the image and content by hash, and record version and license.
3. Write the parser with a recorded fixture, plus malformed and oversized fixtures.
4. Promote a tool in `catalog/tools.yaml` from `proposed` to `current` once it has a profile, parser, policy tests and lab fixture, as `invoke-atomic` is; `caldera-import` was promoted on a parser fixture written from Caldera 5.3.0's source, with no lab Caldera server yet. The gate already knows the emulate lane, because it learns lanes from every catalog entry; it refuses the lane's three proposed tools by status.
5. Add policy tests to `policy/gate_test.rego`. An allow test for a proposed tool passes only after the tool is promoted to `current`:

```rego
atomic_call := object.union(recon, {"lane": "emulate", "tool": "invoke-atomic"})

test_atomic_needs_signoff if not allowed(atomic_call)

test_scout_may_not_run_atomic if not allowed(object.union(atomic_call, {"lane": "scout"}))

test_atomic_class_is_exploit if data.catalog.tools["invoke-atomic"].class == "exploit"

test_caldera_import_is_analyze if data.catalog.tools["caldera-import"].class == "analyze"
```

   Add the matching approval test, following `test_exploit_with_signoff_allowed`. The gate refuses an `invoke-atomic` call whose test's technique, or whose sub-technique's parent, is on the denied list, whatever approval it carries, and one that names no test it can read (`emulate_technique_ok` in `policy/gate.rego`). The list lives in `config/emulate-techniques.yaml` too, which the repo checker applies to the allowlist and `knight plan --emulate` applies to what each step of an actor would run, its own test or its substitute, before anything starts. A step whose technique is denied and that names neither a test nor a substitute runs nothing, so the actor still plans and the step is listed `never run`. An allowed Atomic test standing in for it can run in its place, and one a written check stands in for is listed and runs nothing. `start_state` stands in for a denied step of social engineering alone, and refuses the actor on any other denied step. A test holds the three copies to one another. The gate reads the technique's id and not its tactics, so the list names every technique ATT&CK files under a denied tactic, the four of social engineering, which no denied tactic holds, and the 36 ids ATT&CK has retired that lead to one of these or stood under a denied tactic, since an older Atomic file may still carry one.
6. Run `opa test policy catalog`. A lane whose tools have no policy test is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **No command and control.** The lane delivers one test over an existing remote session, runs its cleanup, and disconnects. It installs no agent and opens no beacon, and it starts nothing meant to outlive the call; a command that ran past its 120 seconds, or whose call was stopped, may still be running on the host (docs/engineering/known-gaps.md). Tests hold the boundary: the gate refuses a technique of TA0011, TA0040 or TA0112 under its own signed approval at every autonomy level (`policy/gate_emulate_test.rego`), and `tests/test_check_repo_emulate.py` fails when one of those tactics, or one technique ATT&CK files under them, leaves the denied lists.
- **No tampering with the defender.** Tests that disable, blind or flood security tools or delete logs (for example T1685 Disable or Modify Tools and T1070 Indicator Removal) are denied. So are impact techniques, including T1485 Data Destruction, T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery, T1531 Account Access Removal, T1561 Disk Wipe, T1565 Data Manipulation, T1491 Defacement, T1498 and T1499 (denial of service). Four things hold it: the repo checker refuses an allowlist row for a denied technique or tactic, `knight plan --emulate` refuses an actor when a step would run one, the gate refuses the call under any approval (`emulate_technique_ok`), and the harness and the image each refuse a test the reviewed allowlist does not list. A technique id is a label: what a test's commands do is read by the person who allows it, and the repo checker only stops a test that holds one of a few plain words (`knight.emulate_screen` `WATCHED_WORDS`) until that person writes a reason. What they leave open is in docs/engineering/known-gaps.md, "Emulation technique screening".
- **No social engineering.** T1566 Phishing, T1598 Phishing for Information, T1534 Internal Spearphishing and T1684 Social Engineering, with its T1684.001 Impersonation and T1684.002 Email Spoofing, are denied by id, by the ground rules of [CONTRIBUTING.md](../../.github/CONTRIBUTING.md#ground-rules-for-changes). The gate and the repo checker each refuse such a test in words of its own, and a step of an actor that names one of them, with no test and nothing standing in for it, is listed `never run`; with `start_state` or a written check it is listed as stood in for, and no call of it is made.
- **Cleanup runs in the same call.** `run.ps1` runs the test's `cleanup_command` after the test, whether or not the test ran. When the cleanup raises an error, exits non-zero, runs past its 120 seconds or does not run, the script exits 6, and the call fails with a reason that says the host may still be changed. No lane stops for it, and the log holds no row of the cleanup, so nothing more of its result is parsed. A call stopped before its cleanup ran, by a halt, its time limit, the window's end or a memory kill, leaves the test's changes on the host, and nothing cleans up later (docs/engineering/known-gaps.md); its last reason says so. In both cases take the host as changed and list it on the cleanup attestation as an open item, by hand.
- **Real credential material.** Credential access tests can dump real secrets from a host. Run them on test hosts or seeded accounts. Any captured secret is loot: vault only, never shown to the model, destroyed at the end of retention.
- **No downloads onto the target.** Prerequisite fetch commands pull tools from the internet onto the host. The profile never runs them, Knight stages no prerequisite, and the repo checker refuses a test with a dependency on the allowlist.
- **Remote session credentials.** The account used for SSH or WinRM is a dedicated test account from the vault, limited to the emulation hosts and the engagement window.
- **PowerShell on Linux hosts.** SSH remoting needs PowerShell 7 on the target as an SSH subsystem. If the client has to install it for the test, that install is listed in the change log and the cleanup attestation.
- **Caldera server exposure.** Caldera has had serious flaws, such as CVE-2025-27364 fixed in 5.1.0 [10]. Knight only reads from a client's Caldera server, with a key that opens the whole server (docs/engineering/known-gaps.md, "A Caldera key opens its whole server"), so its one fixed request is the bound, and treats its responses as untrusted data.
- **Hostile output.** What a test prints on the host is dropped inside the container and never reaches Knight. The one row Knight's own logger writes, its exit code the host's word, is stored by hash as evidence; the planner sees neither.

## Sources

1. Atomic Red Team repository: https://github.com/redcanaryco/atomic-red-team
2. Example atomic test file, T1003.001: https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1003.001/T1003.001.yaml
3. Invoke-AtomicRedTeam repository: https://github.com/redcanaryco/invoke-atomicredteam
4. Invoke-AtomicRedTeam remote execution: https://github.com/redcanaryco/invoke-atomicredteam/wiki/Execute-Atomic-Tests-(Remote)
5. Invoke-AtomicRedTeam execution logging: https://github.com/redcanaryco/invoke-atomicredteam/wiki/Execution-Logging
6. Caldera README: https://github.com/mitre/caldera
7. Caldera REST API: https://caldera.readthedocs.io/en/latest/The-REST-API.html
8. Sandcat agent: https://github.com/mitre/sandcat
9. Apache Incubator, Caldera: https://incubator.apache.org/projects/caldera.html
10. Caldera releases: https://github.com/mitre/caldera/releases
11. AttackIQ Flex: https://www.attackiq.com/flex/
12. SafeBreach: https://www.safebreach.com/
13. Picus Security: https://www.picussecurity.com/
14. SCYTHE pricing: https://scythe.io/pricing
