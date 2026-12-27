# Team mode and later infrastructure

**Knight has no team edition.** It runs as one person's tool on one machine. `mode = "team"` and `mode = "enterprise"` in `knight.toml` refuse to start, so nobody gets the solo rules under another name (`src/knight/mode.py`). What was chosen for later stands in [decision 0006](decisions/0006-solo-and-team-modes.md), [decision 0011](decisions/0011-editions-one-package-three-modes.md) and [decision 0012](decisions/0012-team-queue-and-runner-transport.md). This page says what you go without, and what to do in its place.

## Two-person approvals

The gate accepts an approval signed by the scope's one `operator`. Nothing asks for a second person, so an operator can approve their own attack. If your engagement needs two people to agree, get the second one's yes in writing before each approval, and keep it with the engagement's papers.

## Human identity

There is no sign-in, and there are no roles for an approver, an auditor or a viewer. Whoever can read the operator's key file, and touch the passkey where the scope asks for one, is the operator. Give each tester a key of their own, and never share one.

## Scale

One machine runs everything. More testers means more machines, each with its own Knight home; nothing joins their audit chains or shares a rate between them. Two testers who scan one host at once add up their rates.

## Kubernetes and stronger isolation

Knight runs containers with Docker and has no chart or operator for Kubernetes. No tool runs under gVisor or Kata Containers. The attacking web tools run inside `knight-net`, a virtual machine on a Mac ([runtime.md](runtime.md)).

## Release and platforms

Releases are not signed yet and carry no list of their parts. The automatic tests run on Linux.
