# Governance

## Who decides

Knight has one maintainer today, listed in the [README](README.md) and in [.github/CODEOWNERS](.github/CODEOWNERS). The maintainer reviews and merges pull requests, sets the roadmap, and makes the final call when contributors disagree. The maintainer's own commits carry no Developer Certificate of Origin sign-off, as [CONTRIBUTING.md](CONTRIBUTING.md#developer-certificate-of-origin) says.

## How decisions are made

- **Day to day:** in pull requests and issues, in the open.
- **Design decisions** that change how Knight works are written as architecture decision records in [docs/decisions/](docs/decisions/README.md). A decision changes only through a new record that supersedes the old one, so the history stays readable.
- **The plan of record** is [docs/roadmap.md](docs/roadmap.md). A milestone is done when its exit test passes.

## Rules closed to change

Some rules are not open to a vote, because removing them would make Knight unsafe for strangers to run:

- No override of the policy gate, the scope, the approval or the kill switch ([decision 0008](docs/decisions/0008-no-master-override.md)).
- The out-of-scope list in [LIMITATIONS.md](LIMITATIONS.md), "What Knight will not do".
- No claim that Knight makes anyone compliant or certified.

## Becoming a maintainer

A contributor with a sustained record of reviewed, merged work, including at least one change to the gate or a lane with tests, may be invited to become a maintainer. Maintainers are added to CODEOWNERS. Changes to `policy/`, `catalog/` and `.github/` always need maintainer review. CODEOWNERS names the maintainer; the branch ruleset requires the eight<!--fact:required_checks--> checks but does not yet require that review, so it is a manual step until required reviewers are turned on.

## Changes to this document

This document changes by pull request, reviewed by the maintainer.
