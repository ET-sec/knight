# Security policy

Knight is a security tool, so flaws in it matter twice: they can hurt the people running it and the systems it touches.

## Reporting a vulnerability in Knight

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). It is turned on when the repository goes public. Do not open a public issue. Include the version or commit, what you did, what happened, and what you expected.

You will get an acknowledgment within 7 days. Fixes for confirmed issues are released with an advisory that credits the reporter unless they ask otherwise.

## In scope

- Ways to make the policy gate allow a call it should refuse
- Ways for target data to change Knight's plan, arguments or targets
- Leaks of secrets, loot or evidence outside their stores
- Weaknesses in Knight's own build, release and continuous integration (CI) pipeline

## Out of scope

- Findings about third-party tools Knight runs; report those to their maintainers
- Use of Knight against systems without authorization; that is misuse, not a vulnerability
