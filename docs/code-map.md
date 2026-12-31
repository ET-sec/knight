# Code map

Which file to open first, for each part of Knight. The parts stand in the order one test goes through them.

- A file name with no folder is in [`src/knight/`](../src/knight/). Every module there is in exactly one part below.
- Tests are in [`tests/`](../tests/). A `*` stands for the rest of a name.
- The code calls one area of testing a **lane**: `scout`, `web`, `mcp`, `ai` and so on. Other words are in the [glossary](glossary.md).

## Names that mislead

| Name | What it really is |
|---|---|
| `commit.py` | The last check before a tool starts, and the log entry that says it started. Nothing to do with git. |
| `ci.py` | The `knight ci` command, for a client's build pipeline. This project's own checks are in `.github/workflows/`. |
| `decide.py` | The queue's rule for which waiting call starts now. |
| `decision.py` | The record of each plan, and of which planned job was taken. |
| `relay.py` | A one time web page on your own machine that asks the browser for a passkey. |
| `netrelay.py` | Carries one call's traffic out of the virtual machine, to one address and port. |
| `relaycall.py` | Starts the recorder beside a browser call. The recorder itself is `sandbox/proxy/relay.py`. |
| `guard.py` and `sandbox/guard/` | The code that starts the firewall, and the firewall itself. |
| `egress.py` and `sandbox/egress/` | The keys and settings for one call's proxy, and the proxy itself. |
| `broker.py` and `sandbox/broker/` | The code that starts the holder of an API key, and the holder itself. |
| `canary.py` and `containers/canary/` | The shape of a planted test marker, and the tool that plants a document holding one. |
| `loot.py` | Takes secrets out of tool output and seals them away. It attacks nothing. |
| `reader.py` | Asks a local model to read one finished conversation with an AI system under test. |
| `kept.py` | Shows an operator the sealed output of a tool Knight has no reader for. |
| `checker/` | The program a client runs to check a report without Knight. The check of this repository is `scripts/check_repo.py`. |

## 1. Permission: who said yes

- **Does:** reads and signs the scope, checks the owner's proof, and signs approvals.
- **Files:** `scope.py` `schema.py` `onekey.py` `signer.py` `authorize.py` `doh.py` `callback.py` `ranges.py` `addresses.py` `mac_ranges.py` `naming.py` `anchor.py` `trust.py` `allowances.py` `approval.py` `batch.py` `binding.py` `passkey.py` `authenticator.py` `relay.py` `credential.py`, `config/schemas/scope.schema.json`, `config/authorization/`
- **Tests:** `test_scope.py` `test_signer.py` `test_authorize.py` `test_doh.py` `test_callback.py` `test_ranges.py` `test_addresses.py` `test_anchor*.py` `test_trust.py` `test_allowances.py` `test_approval*.py` `test_batch.py` `test_binding.py` `test_passkey*.py` `test_authenticator.py` `test_credential.py`
- **Start:** [`examples/scope/lab.yaml`](../examples/scope/lab.yaml), then `verify` in [`scope.py`](../src/knight/scope.py).
- **If it is wrong:** Knight tests a system nobody agreed to.

## 2. Gate: may this call run

- **Does:** answers allow or refuse for one call, with the reasons.
- **Files:** `policy/gate.rego`, `policy/*_test.rego`, `policy/locked.txt`, `catalog/tools.yaml`, `gate.py` `opa.py` `failure.py`
- **Tests:** the `policy/*_test.rego` files, `test_gate*.py` `test_opa.py` `test_locked_policy.py`, `property/test_gate_properties.py`
- **Start:** [`policy/gate_test.rego`](../policy/gate_test.rego). The tests read more easily than the rules, and [`policy/gate.rego`](../policy/gate.rego) is long.
- **If it is wrong:** a call outside the scope runs.

## 3. Planner: what to do next

- **Does:** builds the picture of the engagement and ranks the next jobs. The optional advisor model and the campaign loop are here.
- **Files:** `plan.py` `graph.py` `decision.py` `estimate.py` `notes.py` `kb.py` `advisor.py` `consult.py` `providers.py` `campaign.py`, `config/kb/`, `config/knight.toml`, `config/models.toml`
- **Rule files:** `rules/__init__.py` `rules/common.py` `rules/hashing.py` `rules/caps.py` `rules/web_1.py` `rules/web_1_set.py` `rules/agents.py` `rules/mcp_1.py` `rules/mcp_1_set.py` `rules/ai_1.py` `rules/ai_1_set.py` `rules/ai_2.py` `rules/ai_2_set.py` `rules/steer.py` `rules/verify_ai_1.py` `rules/verify_ai_1_set.py`
- **Tests:** `test_plan*.py` `test_graph*.py` `test_decision.py` `test_estimate.py` `test_notes.py` `test_kb.py` `test_advisor*.py` `test_consult.py` `test_campaign_*.py` `test_rules_*.py`
- **Start:** [`rules/web_1.py`](../src/knight/rules/web_1.py), a short full example, then `compute` in [`plan.py`](../src/knight/plan.py).
- **If it is wrong:** the same facts give different plans, or a model steers the run. The gate still refuses what the scope forbids.

## 4. Run loop: one call from start to record

- **Does:** takes one allowed call through its profile, its start, its output and its outcome.
- **Files:** `run.py` `commit.py` `profile.py` `dispatch.py` `reconcile.py` `wire.py` `frames.py` `changelog.py` `tools.py` `daemons.py`, `profiles/`, `sandbox/wrapper/`
- **Tests:** `test_run*.py` `test_profile.py` `test_dispatch.py` `test_reconcile.py` `test_wire.py` `test_frames*.py` `test_changelog.py` `test_tools.py` `test_daemons.py`, `live/test_run_live.py`, and the Go tests beside the code in `sandbox/wrapper/`
- **Start:** a profile, such as [`profiles/scout/nmap.yaml`](../profiles/scout/nmap.yaml), then `execute` in [`run.py`](../src/knight/run.py).
- **If it is wrong:** a call runs twice, or runs with other inputs than the ones approved.

## 5. Containers and network: the locked box

- **Does:** builds each container's command, its firewall and its proxies, and checks the virtual machines.
- **Files:** `container.py` `guard.py` `egress.py` `broker.py` `relaycall.py` `netrelay.py` `confine.py` `modelpipe.py` `modelshim.py` `modelrequest.py` `tlsfacts.py`, `sandbox/guard/` `sandbox/egress/` `sandbox/broker/` `sandbox/proxy/` `sandbox/holder/` `sandbox/seccomp/` `sandbox/vm/`
- **Tests:** `test_container*.py` `test_guard*.py` `test_egress_*.py` `test_broker.py` `test_proxy.py` `test_relaycall.py` `test_relay_route.py` `test_netrelay.py` `test_confine.py` `test_modelpipe.py` `test_tlsfacts.py` `test_seccomp.py` `test_holder.py` `test_vm_wrappers.py`, `live/test_isolation_live.py`
- **Start:** `container_argv` in [`container.py`](../src/knight/container.py), then [`sandbox/guard/guard.sh`](../sandbox/guard/guard.sh).
- **If it is wrong:** a tool reaches a system it was not sent to, or leaves its box.

## 6. Tool supply: where the tools come from

- **Does:** fetches each tool from its official source, checks it, and builds and scans its image.
- **Files:** `supply.py` `images.py` `imagescan.py`, `config/supply/`, `scripts/pins.py`, `scripts/tool_freshness.py`
- **Tools from others, build files only:** `containers/nmap/` `containers/naabu/` `containers/crawler/` `containers/browser/` `containers/zap/` `containers/zap-active/` `containers/smugglex/` `containers/wcvs/` `containers/ffuf/` `containers/grpcurl/` `containers/garak/` `containers/pyrit/` `containers/agent-scan/` `containers/invoke-atomic/` `containers/nuclei/`
- **Knight's own tools:** `containers/agent-probe/` `containers/api-map/` `containers/canary/` `containers/confirm/` `containers/mcp-call/` `containers/mcpfuzz/` `containers/oast/` `containers/osint/` `containers/replay/` `containers/signin/`
- **Tests:** `test_supply_*.py` `test_images.py` `test_grype_environment.py` `test_pins.py` `test_tool_freshness.py`, and most tools have a test file of their own, such as `test_zap.py`
- **Start:** [`config/supply/trust.yaml`](../config/supply/trust.yaml), then [`containers/nmap/tool.lock`](../containers/nmap/tool.lock).
- **If it is wrong:** a changed tool runs under a trusted name.

## 7. Parsers: reading hostile output

- **Does:** turns raw tool output into small typed records, seals secrets away, and cleans text before it is shown.
- **Files:** `parse.py` `parsers.py` `parserchild.py` `sandbox.py` `osint.py` `osint_parse.py` `loot.py` `output.py` `canary.py` `brief.py` `reader.py` `kept.py`
- **Tests:** `test_parse*.py` `test_parser_registry.py` `test_sandbox.py` `test_osint*.py` `test_loot.py` `test_output.py` `test_brief.py` `test_reader.py`, `injection/`
- **Start:** `nmap_xml_v1` in [`parse.py`](../src/knight/parse.py), then the table in [`parsers.py`](../src/knight/parsers.py).
- **If it is wrong:** text from a target steers Knight, or a secret lands in a record.

## 8. Verifier: is the finding real

- **Does:** lists what the scanners reported, tries each one again, and marks it verified, dropped or undecided.
- **Files:** `findings.py` `verifier.py` `verify/__init__.py` `verify/web.py` `verify/access.py` `verify/upgrade.py` `verify/scout.py` `verify/mcp.py` `verify/mcp_fuzz.py` `verify/ai.py`, `catalog/verification.yaml`, `config/schemas/finding.schema.json`
- **Tests:** `test_findings*.py` `test_verifier.py` `test_verify*.py` `test_upgrade.py` `test_finding_schema.py`
- **Start:** `judge` in [`verify/scout.py`](../src/knight/verify/scout.py), a short judge, then [`catalog/verification.yaml`](../catalog/verification.yaml).
- **If it is wrong:** the report claims a weakness that is not there, or drops a real one.

## 9. Report and hand-over

- **Does:** writes, checks and signs the report, packs the client's bundle, and compares a run with what a sensor saw.
- **Files:** `report.py` `sarif.py` `bundle.py` `defender.py` `joust.py` `metrics.py` `demo.py`, `catalog/sensors.yaml`, `checker/`, `demo/`, `templates/`
- **Tests:** `test_report*.py` `test_sarif.py` `test_bundle.py` `test_checker.py` `test_defender_*.py` `test_joust_*.py` `test_metrics.py` `test_demo.py`
- **Start:** [the example report](example-report.md), then `build` in [`report.py`](../src/knight/report.py).
- **If it is wrong:** a client reads a line the evidence does not support.

## 10. Record: log, evidence, keys and stops

- **Does:** chains every log entry to the one before, seals evidence, keeps the keys, and stops or closes an engagement.
- **Files:** `audit.py` `evidence.py` `records.py` `keystore.py` `accounts.py` `accountsource.py` `toolkey.py` `migrate.py` `close.py` `eventlog.py` `events.py` `datamap.py` `datastatus.py` `paths.py` `observe.py` `deadman.py`
- **Tests:** `test_audit.py` `test_evidence.py` `test_records.py` `test_keystore*.py` `test_accounts*.py` `test_toolkey.py` `test_migrate.py` `test_close.py` `test_eventlog.py` `test_events.py` `test_datastatus.py` `test_paths_volatile.py` `test_observe.py` `test_deadman.py`, `live/test_halt_live.py`
- **Start:** `append` and `halt` in [`audit.py`](../src/knight/audit.py). What Knight writes, file by file, is in the [data map](data-map.md).
- **If it is wrong:** history changes without a trace, a secret leaks, or a stop does not stop.

## 11. Background service: the queue

- **Does:** takes in batches of calls, starts them in turn, and picks up after a crash.
- **Files:** `knightd.py` `intake.py` `tokens.py` `admission.py` `commitsvc.py` `queuestore.py` `pump.py` `sched.py` `decide.py` `schedjournal.py` `control.py`
- **Tests:** `test_knightd*.py` `test_intake.py` `test_tokens.py` `test_admission.py` `test_commitsvc.py` `test_queuestore.py` `test_pump.py` `test_sched*.py` `test_decide.py` `test_control.py`, `property/test_decide_properties.py`
- **Start:** `decide` in [`decide.py`](../src/knight/decide.py). It reads no clock, no file and no random source.
- **If it is wrong:** a queued call runs twice, never runs, or runs after a halt.

## 12. Command line, setup and lab

- **Does:** the `knight` command, the check of your machine, the practice lab and the pipeline command.
- **Files:** `__init__.py` `cli.py` `doctor.py` `lab.py` `ci.py` `mode.py`, `lab/`, `examples/`
- **Tests:** `test_cli_*.py` `test_doctor.py` `test_lab.py` `test_ci.py` `test_mode.py`
- **Start:** `build_parser` in [`cli.py`](../src/knight/cli.py).
- **If it is wrong:** you get a wrong message or trust a setup that is not ready. The safety rules are in the parts above.

## Around the code

How the project checks itself: [`scripts/`](../scripts/), `.githooks/`, `.github/workflows/`, `evals/` and `facts.yaml`. Their tests are `test_check_repo_*.py` `test_facts.py` `test_githooks.py` `test_workflow_guard.py` `test_docs_truth.py` and `test_limitations.py`. The full rules are in [CONTRIBUTING.md](../.github/CONTRIBUTING.md).

## Keeping the map true

This page is written by hand, and no check holds it yet. Run this from the root of the repository. It prints each module the map forgot, and nothing when the map is whole:

```sh
git ls-files 'src/knight/*.py' | sed 's|^src/knight/||' |
while read -r f; do grep -qF "\`$f\`" docs/code-map.md || echo "not on the map: $f"; done
```
