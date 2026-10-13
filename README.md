# Knight

An open source red team agent for authorized security testing. Knight plans an engagement from a signed scope, runs narrow tool lanes behind a policy gate, reproduces every finding with a second tool, and scores the run against what the defenders detected. A named human tester validates the findings and signs the report.

## Status

Design and policy stage. The policy gate is built and tested; the harness, lanes and reports are not built yet. This README lists only what runs.

| Component | State |
|-----------|-------|
| Policy gate (`policy/gate.rego`) | Built. 38 tests pass |
| Harness, lab, scout lane | Next milestone |

## Run the policy tests

```sh
opa test policy          # or: conftest verify --policy policy
```

## Documents

| Document | Contents |
|----------|----------|
| [docs/roadmap.md](docs/roadmap.md) | Milestones, exit tests, quality system, engagement kit |
| [docs/architecture.md](docs/architecture.md) | Components, trust boundaries, identity, data, platforms |
| [docs/how-knight-decides.md](docs/how-knight-decides.md) | Which decisions are code, which are a formula, which are a model or a person |
| [docs/standards.md](docs/standards.md) | Standards Knight supports and what it does not claim |
| [docs/glossary.md](docs/glossary.md) | Terms used across the docs |
| [docs/research/](docs/research/) | The market, threat, regulatory and agent-security research behind the design |

## Responsible use

Use Knight only against systems you own or have written authorization to test. Knight will not run without a signed scope.

## License

Apache License 2.0
