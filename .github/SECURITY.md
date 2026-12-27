# Security policy

A flaw in Knight can hurt the people running it and the systems it touches.

## Reporting a vulnerability in Knight

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). If the "Report a vulnerability" button is not available, contact the maintainer privately through the contact details on the [@ET-sec](https://github.com/ET-sec) GitHub profile. Do not open a public issue. Include the version or commit, what you did, what happened, and what you expected.

You will get an acknowledgment within 7 days. Fixes for confirmed issues are released with an advisory that credits the reporter unless they ask otherwise.

## In scope

- Ways to make the policy gate allow a call it should refuse
- Ways for target data to change Knight's plan, arguments or targets
- Leaks of secrets, loot or evidence outside their stores
- Weaknesses in Knight's own build, release and continuous integration (CI) pipeline

Gaps already listed in [known-gaps.md](../docs/engineering/known-gaps.md), such as the gate trusting `signature_verified`, are known; report new ways around them.

## Out of scope

- Findings about third-party tools Knight runs; report those to their maintainers
- Use of Knight against systems without authorization; that is misuse, not a vulnerability
