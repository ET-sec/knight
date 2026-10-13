# Knight

Knight is an open source red team agent for authorized security testing, in the design and policy stage. The design: a planner turns a signed scope into jobs, narrow tool lanes run behind a policy gate, a second tool reproduces each finding, a named human tester signs the report, and the run is scored against what the defenders detected. What runs today is the policy gate and its tests.

![How Knight is put together](docs/diagrams/01-system.png)

## What runs today

| Component | State |
|-----------|-------|
| Policy gate ([policy/gate.rego](policy/gate.rego)) reading the tool catalog ([catalog/tools.yaml](catalog/tools.yaml)) | Built and tested in CI |
| Harness, lab, scout lane | Next milestone (M1) |

The gate checks every proposed tool call against a signed scope and refuses anything that does not pass. It checks the authorization mode, the engagement, the lane, the tool and its risk class, one host per call, exclusions, decoys, the time window on its own clock, the kill switch, and a signed approval for exploit and capture steps. Every refusal names its reasons.

See the gate refuse a call (needs [Open Policy Agent](https://www.openpolicyagent.org/docs/latest/#running-opa)):

```sh
opa test policy catalog
echo '{"engagement":"lab-001","run_id":"r1","lane":"web","tool":"metasploit","target":"example.com"}' > call.json
opa eval -f pretty -d policy -d catalog -d examples/scope/lab.yaml -i call.json 'data.knight.gate.deny'
```

The gate answers with every reason: the scope has not been signature checked, the web lane may not use Metasploit, Metasploit has no class without a profile, and example.com is not in scope.

## Why the design is built this way

- **The model proposes, code disposes.** No model calls a tool. Code checks every proposal against the gate and runs the tool itself.
- **Assume the model will be fooled.** Every safety property holds when the model follows a planted instruction, because none of them live in the model.
- **A person signs what matters.** Exploit steps, findings and the report need a named human.

Read [how Knight decides](docs/how-knight-decides.md) for which choices are code, formula, model or person.

## Install

Knight has no release yet. From milestone M1 it installs from the Python Package Index under the distribution name `knightsec`, because `knight` is taken there by an unrelated project. The command you run is `knight`.

```sh
pip install knightsec   # from M1
knight lab up
knight run --scope examples/scope/lab.yaml
```

## Documents

Start with the [documentation index](docs/README.md). The short path: [roadmap](docs/roadmap.md), [how Knight decides](docs/how-knight-decides.md), [architecture](docs/architecture.md), [decision records](docs/decisions/README.md), [scope file](docs/scope.md).

## Responsible use

Knight is for authorized security testing only. Use it only against systems you own or have written permission to test from someone with the authority to grant it, and only within that permission's scope and time window. Unauthorized testing is illegal in most countries. You are responsible for following the law where you and your targets are, your contract, the terms of any cloud, SaaS or model provider involved, and the licenses of the tools Knight runs.

The gate refuses any call without a matching, signature-checked scope, and the design has no override ([decision 0008](docs/decisions/0008-no-master-override.md)). Read [DISCLAIMER.md](DISCLAIMER.md) and [LIMITATIONS.md](LIMITATIONS.md) before use. Knight is not legal advice, and its templates are not a substitute for counsel.

Report vulnerabilities in Knight itself privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Maintained by Emmanuel Tigoue ([@ET-sec](https://github.com/ET-sec)).
