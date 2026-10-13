# Governance

## Who decides

Knight has one maintainer today, listed in the [README](README.md) and in [.github/CODEOWNERS](.github/CODEOWNERS). The maintainer reviews and merges pull requests, sets the roadmap, and makes the final call when contributors disagree.

## How decisions are made

- **Day to day:** in pull requests and issues, in the open.
- **Design decisions** that change how Knight works are written as architecture decision records in [docs/decisions/](docs/decisions/README.md). A decision changes only through a new record that supersedes the old one, so the history stays readable.
- **The plan of record** is [docs/roadmap.md](docs/roadmap.md). A milestone is done when its exit test passes.

## Lines that do not move

Some rules are not open to a vote, because removing them would make Knight unsafe for strangers to run:

- No override of the policy gate, the scope, the approval or the kill switch ([decision 0008](docs/decisions/0008-no-master-override.md)).
- The out-of-scope list in the roadmap: command and control, implants, automated social engineering, profiling of named people, tampering with the defender's telemetry, denial of service.
- No claim that Knight makes anyone compliant or certified.

## Becoming a maintainer

A contributor with a sustained record of reviewed, merged work, including at least one change to the gate or a lane with tests, may be invited to become a maintainer. Maintainers are added to CODEOWNERS. Changes to `policy/`, `catalog/` and `.github/` always need maintainer review.

## Changes to this document

This document changes by pull request, reviewed by the maintainer.
