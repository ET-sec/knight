# Knight's documents

The [front page](../README.md) says what Knight is for, shows a demo and gets you started. This page lists every document once, under the reader it serves first. Paths are relative to `docs/`.

## You have two minutes

| Page | What it gives you |
|---|---|
| [example-report.md](example-report.md) | The report `knight demo` writes from a recorded test of the practice lab |
| [../README.md](../README.md) | What Knight is for, its tools, a demo and the first steps |
| [../METRICS.md](METRICS.md) | The numbers of that recorded test. A script writes this page. |
| [../LIMITATIONS.md](../LIMITATIONS.md) | What to mind before you use Knight on a real test |

## You want to try Knight

| Page | What it gives you |
|---|---|
| [quickstart.md](quickstart.md) | From `git clone` to a first scan of the practice lab, every command whole |
| [what-runs-today.md](what-runs-today.md) | The core and the port and web scans at more length, then daily use: approvals, plans and tools |
| [SAFETY.md](SAFETY.md) | What each tool profile does to a target, one row a profile |
| [scope.md](scope.md) | Every field of the scope file, and the signed approvals |
| [passkeys.md](passkeys.md) | Signing with a passkey |
| [trust/](trust/) | Ways to sign, and ways for a target's owner to show consent |
| [tools/](tools/) | One page for each area of testing |
| [models.md](models.md) | Choosing a model |
| [report.md](report.md) | The report, whole and in a copy with the target's names replaced by handles |
| [bundle.md](bundle.md) | What a client receives, and how the client checks a report without Knight |
| [ci.md](ci.md) | Running Knight inside a build pipeline |
| [../demo/README.md](../demo/README.md) | What the recorded demo holds |
| [../examples/scope/lab.yaml](../examples/scope/lab.yaml) | A ready scope for the practice lab |
| [../templates/](../templates/) | Authorization letter, rules of engagement and forms for a real test |
| [../DISCLAIMER.md](DISCLAIMER.md) | Authorized use only, no warranty, no legal advice |

## You want to judge the design

| Page | What it gives you |
|---|---|
| [how-knight-decides.md](how-knight-decides.md) | Which choices belong to code, a formula, a model or a person, and the planner's printed formula |
| [threat-model.md](threat-model.md) | What can go wrong, what stops it, and what remains |
| [security-checklist.md](security-checklist.md) | Each security property and the check behind it |
| [architecture.md](architecture.md) | How Knight works today |
| [runtime.md](runtime.md) | Containers, and the virtual machines on a Mac |
| [decisions/README.md](decisions/README.md) | Why each large choice was made, one record a choice. Three to start with: 0008 (no override), 0022 (evidence sealed for each engagement), 0023 (network modes). |
| [osint.md](osint.md) | Public record lookups: the design and what is built |
| [joust.md](joust.md) | Comparing Knight's calls with what a sensor logged |
| [witness.md](witness.md) | A second, independent measurement of lab traffic |
| [red-armory.md](red-armory.md) | What Knight leaves out on purpose, and why |
| [team-mode.md](team-mode.md) | The team edition. Design only: it refuses to start. |

### For audit and risk review

| Page | What it gives you |
|---|---|
| [grc.md](grc.md) | Roles, risk register and control catalog |
| [standards.md](standards.md) | Standards used, and claims never made |
| [data-handling.md](data-handling.md) | What Knight stores, written for a client |
| [data-map.md](data-map.md) | Every file Knight writes. A script makes this page. |
| [data-status.md](data-status.md) | The command that counts stored data |
| [engineering/known-gaps.md](engineering/known-gaps.md) | Every known gap and the open legal questions, in full. It is long, so search it. |

## You want to change Knight

| Page | What it gives you |
|---|---|
| [../CONTRIBUTING.md](../.github/CONTRIBUTING.md) | How to send a change |
| [code-map.md](code-map.md) | Where each part of the code is, the file to open first, and the names that mislead |
| [glossary.md](glossary.md) | Knight's own words, each with a plain one |
| [maintenance.md](maintenance.md) | The maintainer's handbook |
| [tool-freshness.md](tool-freshness.md) | How old tool versions are found |
| [events.md](events.md) | The event log of the background service |
| [roadmap.md](roadmap.md) | Ground rules, what is built and what comes next |
| [lessons.md](lessons.md) | Problems met while building, and their fixes |
| [../GOVERNANCE.md](../.github/GOVERNANCE.md) | Who decides |
| [../CODE_OF_CONDUCT.md](../.github/CODE_OF_CONDUCT.md) | Expected behavior |
| [../SECURITY.md](../.github/SECURITY.md) | How to report a hole in Knight, in private |
| [../AGENTS.md](../AGENTS.md) | Rules for automated coding tools that work on this repository |

## Background reading

| Page | What it gives you |
|---|---|
| [concepts/](concepts/) | Primers on networks, web, identity and AI |
| [threats/](threats/) | Attacks by topic and by industry |
| [research/README.md](research/README.md) | Reading done before the build, and a check of its citations |

## Licenses and credits

| Page | What it gives you |
|---|---|
| [../LICENSE](../LICENSE) | Apache License 2.0 |
| [../NOTICE](../NOTICE) | Each file in the repository that others wrote, with its maker, license and link |
| [credits.md](credits.md) | The tools, images, libraries and lists Knight stands on, each with its maker, license and link |
| [credits-packages.md](credits-packages.md) | The Python packages and Go modules from the lock files, each with its license |

If a document is missing from this page, that is a fault in the page. Please open an issue.
