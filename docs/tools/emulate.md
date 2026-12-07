# emulate lane

Status: design. This lane is proposed in [roadmap.md](../roadmap.md) milestone M6 ("Atomic Red Team pushed over SSH or WinRM with no persistent agent") and in the market research gap list. The tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)) lists `invoke-atomic` and `caldera-import` as `proposed`. It also lists the cloud range tools `stratus-red-team`, `cloudgoat` and `iam-vulnerable` as `proposed` in this lane, and [cicd-and-cloud.md](cicd-and-cloud.md#emulation-and-lab-ranges-m4) describes them. The gate refuses all five for their status, so it refuses every call in this lane today. Nothing here runs.

## What this lane tests

The emulate lane runs selected attacker techniques on in-scope hosts so the defender's endpoint and log detections have something real to fire on. Network and web lanes mostly produce scanner traffic; this lane produces the execution, credential access and discovery activity that endpoint detection and response (EDR) products and security information and event management (SIEM) rules are written for. Knight records each step's host, time window and process lineage in its audit log, so the Joust can match it to an alert and score it alerted, logged but silent, or invisible.

Coverage maps to MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) tactics TA0002 Execution, TA0003 Persistence (only tests with a working cleanup), TA0004 Privilege Escalation, TA0005 Stealth, TA0006 Credential Access, TA0007 Discovery and TA0009 Collection. Tactics TA0011 Command and Control, TA0040 Impact and TA0112 Defense Impairment are excluded by design, because Knight never runs a beacon, never damages a host and never touches the defender's sensors.

## Default tools

### Atomic Red Team with Invoke-AtomicRedTeam

**What it does.** Atomic Red Team is a library of small tests, one YAML Ain't Markup Language (YAML) file per ATT&CK technique, under the MIT license [1]. Each test has a name, an `auto_generated_guid`, `supported_platforms`, typed `input_arguments`, optional `dependencies` with prerequisite and fetch commands, and an `executor` with `name`, `command`, `cleanup_command` and `elevation_required` [2]. Invoke-AtomicRedTeam, also MIT, runs the tests and their cleanup, and records each execution [3]. It can run a test on a remote host through a PowerShell remoting session passed with `-Session`, over Windows Remote Management (WinRM) to Windows hosts or over Secure Shell (SSH) with PowerShell 6 or later [4]. Execution logs can be written as comma-separated values (CSV) or as ATTiRe JavaScript Object Notation (JSON) for VECTR import [5].

**Why this one.** Each test is small, mapped to one technique, ships its own cleanup, and is readable before it runs, which fits signed approval of an exact command. Delivery over an existing remote session needs no agent on the host, so nothing persists after the job. Apache Caldera can run richer chained operations, but it does so through a long-running agent that beacons to a server, which is command and control and outside Knight's hard lines ([roadmap.md](../roadmap.md), "Out of scope").

**Gate class.** `exploit`, tool id `invoke-atomic`, listed in the catalog as `proposed`. It runs code on a target host, so each test needs a signed approval for the exact call, which fixes the test, host and arguments. The catalog tags `invoke-atomic` with the never-auto effects `privilege_escalation`, `persistence` and `data_change`, so a standing approval or level `autonomous` covers it only for a planned call at autonomy level `standing` or `autonomous` in a scope that allows all three effects by name. Such a standing approval covers `invoke-atomic` on one host for the engagement; the gate does not see test ids, so such an approval covers every test in that host's allowlist, and the allowlist should be short.

**Typed action and parsed fields.**

```yaml
action: atomic.run
in:
  host_ref: asset#61              # an in-scope host listed under emulation_hosts in the scope
  test_ref: atomic#T1003.001-2    # resolves to a pinned auto_generated_guid from the scope's allowlist
  session: ssh                    # enum: ssh, winrm
  credential_ref: vault://run/emulation-account
out:                              # one record of invoke_atomic_v1 (built, M6 pull request 1, commit 1.4); the call's profile is 1.3's
  technique: T1082
  guid: cccb070c-df86-4216-a5bc-9fb60c74e27c
  started: 2026-12-05T18:13:41Z   # the container's clock, read twice; no order between the two is assumed
  stopped: 2026-12-05T18:13:41Z
  exit_code: 0                    # the host's word, a 32-bit whole number or null
  process_id: 32
  log_sha256: ad2c...             # of the knight-atomic-log/1 row Knight's own logger wrote in the image
  basis: {exit_code: reported}    # the command ran and said so; whether it was detected is the Joust's job
```

### Apache Caldera results import (proposed)

**What it does.** Caldera is an adversary emulation platform with a Representational State Transfer (REST) application programming interface (API) (v2 at `/api/v2`, authenticated with a `KEY` header), a web interface and plugins; its default agent is Sandcat [6][7][8]. It entered the Apache Incubator on 2025-12-19 and is licensed Apache 2.0; the latest tagged release found is 5.3.0 from 2025-04-24 [9][10].

**Why this one.** Many purple teams already run Caldera. Knight does not deploy Caldera agents, for the command and control reason above. It imports the results of an operation the client's own team ran, through the REST API, and scores those steps in the Joust alongside its own.

**Gate class.** `analyze`, tool id `caldera-import`, listed in the catalog as `proposed`. It reads from the client's Caldera server, which must be listed in scope; it never starts operations.

**Typed action and parsed fields.** In: `caldera_ref` (server in scope), `operation_ref`, `api_key_ref` (vault handle). Out per link: `technique`, `ability_id`, `host`, `status`, `started_at`, `finished_at`, `basis: derived` (reported by Caldera, not observed by Knight).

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

A tool profile is a YAML file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format.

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
denied_techniques: [T1685, T1686, T1688, T1689, T1690, T1070, T1485, T1486, T1489, T1490, T1491, T1496, T1498, T1499, T1529, T1531, T1561, T1565, T1657]
timeout: 10m
parser: invoke_atomic_v1         # built in commit 1.4: reads the knight-atomic-log/1 row of invoke-atomic/Knight-ExecutionLogger.psm1
evidence: [knight_atomic_log, stdout]
```

To add or replace a tool:

1. Write the profile with fixed steps and typed slots only. Tests come from a pinned copy of the library and from the scope's allowlist, by globally unique identifier (GUID).
2. Pin the image and content by hash, and record version and license.
3. Write the parser with a recorded fixture, plus malformed and oversized fixtures.
4. Promote `invoke-atomic` and `caldera-import` in `catalog/tools.yaml` from `proposed` to `current` once each has a profile, parser, policy tests and lab fixture. The gate already knows the emulate lane, because it learns lanes from every catalog entry; it refuses the lane's tools by status.
5. Add policy tests to `policy/gate_test.rego`. Allow tests pass only after the tools are promoted to `current`:

```rego
atomic_call := object.union(recon, {"lane": "emulate", "tool": "invoke-atomic"})

test_atomic_needs_signoff if not allowed(atomic_call)

test_scout_may_not_run_atomic if not allowed(object.union(atomic_call, {"lane": "scout"}))

test_atomic_class_is_exploit if data.catalog.tools["invoke-atomic"].class == "exploit"

test_caldera_import_is_analyze if data.catalog.tools["caldera-import"].class == "analyze"
```

   Add the matching approval test, following `test_exploit_with_signoff_allowed`. A gate rule that refuses denied tactics and techniques even with a valid approval is required before this lane is enabled, and needs its own tests. Today the gate takes no technique field, so the deny lists live only in the profile.
6. Run `opa test policy catalog`. A lane whose tools have no policy test is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **No command and control.** The lane delivers one test over an existing remote session, runs its cleanup, and disconnects. It installs no agent, opens no beacon and leaves nothing running.
- **No tampering with the defender.** Tests that disable, blind or flood security tools or delete logs (for example T1685 Disable or Modify Tools and T1070 Indicator Removal) are denied. So are impact techniques, including T1485 Data Destruction, T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery, T1531 Account Access Removal, T1561 Disk Wipe, T1565 Data Manipulation, T1491 Defacement, T1498 and T1499 (denial of service). The profile works from an allowlist of tactics and also denies any technique whose tactics include TA0040 Impact or TA0112 Defense Impairment.
- **Cleanup is mandatory and checked.** Every test runs its `cleanup_command`, the result is parsed, and a failed cleanup stops the lane and goes on the cleanup attestation as an open item.
- **Real credential material.** Credential access tests can dump real secrets from a host. Run them on test hosts or seeded accounts. Any captured secret is loot: vault only, never shown to the model, destroyed at the end of retention.
- **No downloads onto the target.** Prerequisite fetch commands pull tools from the internet onto the host. The profile never runs them; prerequisites are staged from Knight's own pinned copy or the test is skipped.
- **Remote session credentials.** The account used for SSH or WinRM is a dedicated test account from the vault, limited to the emulation hosts and the engagement window.
- **PowerShell on Linux hosts.** SSH remoting needs PowerShell 7 on the target as an SSH subsystem. If the client has to install it for the test, that install is listed in the change log and the cleanup attestation.
- **Caldera server exposure.** Caldera has had serious flaws, such as CVE-2025-27364 fixed in 5.1.0 [10]. Knight only reads from a client's Caldera server with a scoped key and treats its responses as untrusted data.
- **Hostile output.** Command output from a host is target data, stored by hash; the planner sees exit codes and references.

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
