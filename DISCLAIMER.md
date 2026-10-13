# Disclaimer

Knight is a tool for authorized security testing. Read this before you use it.

## Authorized use only

Use Knight only against systems you own, or systems you have written permission to test from someone with the authority to grant it. Stay inside that permission's targets, techniques and time window. Testing a system without authorization is a crime in most countries, and permission must come from someone with authority over the system.

You are responsible for:

- the law where you are and where your targets are, including computer misuse, interception and data protection law
- your contract with the system owner
- the terms of every cloud, hosting, software as a service (SaaS) and model provider involved
- the licenses of the tools Knight runs, which Knight does not ship and which you install yourself

## No warranty

Knight is provided under the Apache License 2.0, "as is", without warranty of any kind. The maintainers and contributors are not liable for any damage, outage, data loss, legal claim or cost that results from using it. See sections 7 and 8 of the [LICENSE](LICENSE).

Security testing can break things. Run Knight against production systems only when the system owner has accepted that risk in writing, and keep a way to halt the run (the scope's `halted` field) in reach.

## Not legal advice

Nothing in this repository is legal advice. The templates in [templates/](templates/) are drafts written from public standards. No lawyer has reviewed them, governing law is left blank for you to fill in, and you should have your own counsel review them before you rely on them. The open legal questions are listed in [LIMITATIONS.md](LIMITATIONS.md).

## Not a compliance product

Knight is not certified, accredited, endorsed or approved by any regulator or standards body, and using it does not make an organization compliant with anything. See [docs/standards.md](docs/standards.md).

## The design has no override

The policy gate refuses any call outside a scope marked signature-verified (`knight` checks the signature before the gate sees the scope; see [LIMITATIONS.md](LIMITATIONS.md) for what that does not cover). There is no flag, environment variable or maintainer key that turns that off ([decision 0008](docs/decisions/0008-no-master-override.md)). Requests to add one will be closed.
