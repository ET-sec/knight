# Contributing to Knight

Thank you for helping. Knight is a security tool that strangers will run against real systems, so every change is held to the rules below.

## Before you start

- Read [docs/README.md](docs/README.md) for the reading order, and [docs/how-knight-decides.md](docs/how-knight-decides.md) for which choices are code, formula, model or person.
- For anything larger than a typo, open an issue first so the design can be agreed before you write code.
- Report security problems in Knight privately, as described in [SECURITY.md](SECURITY.md). Never in a public issue.

## Ground rules for changes

1. **No override, ever.** Pull requests that add a way to skip the policy gate, the scope, the approval or the kill switch are closed ([decision 0008](docs/decisions/0008-no-master-override.md)).
2. **Every gate rule has a test**, including a test that checks its refusal reason. The policy job enforces a coverage floor.
3. **The catalog is the single source of truth for tools.** To add or swap a tool, follow [docs/maintenance.md](docs/maintenance.md), "Swapping or adding a tool". A new tool starts as `status: proposed`, which the gate refuses until it has a profile, a parser and tests.
4. **Out of scope on purpose:** command and control frameworks, implants, persistence without a logged cleanup, automated social engineering or profiling of named people, anything that disables or floods the defender's telemetry, denial of service, and attacks on cloud provider infrastructure. See [docs/roadmap.md](docs/roadmap.md).
5. **The README claims only what runs.** Documentation describes a capability as present only when its test passes in CI.
6. **No compliance claims.** Never write that Knight makes anyone compliant, certified or approved. The repo checker fails on this.

## Checks

Install the hooks once per clone:

```sh
git config core.hooksPath .githooks
```

Before you push, run what CI runs:

```sh
opa test policy catalog
python3 scripts/check_repo.py
gitleaks git . --redact --no-banner --config .gitleaks.toml
```

Pull requests need four green checks (policy, repo-checks, secrets, workflow-audit) and are merged by rebase so `main` stays linear.

## Writing style

Plain sentences, spelled-out acronyms on first use in each page, no em dashes, no marketing words. Example data uses documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), `example.com` and `.test` hostnames. Never put a real company, person or address in an example.

## Developer Certificate of Origin

Every commit must be signed off under the [Developer Certificate of Origin 1.1](https://developercertificate.org/). By signing off you state that you wrote the change, or otherwise have the right to submit it under the Apache License 2.0. Add the sign-off with:

```sh
git commit -s
```

which appends a line like:

```
Signed-off-by: Your Name <your-address@users.noreply.github.com>
```

The full text of the certificate:

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

## License

Contributions are accepted under the Apache License 2.0, the same license as the project. No contributor license agreement is required beyond the sign-off.
