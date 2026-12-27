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

Knight is provided under the Apache License 2.0, "as is", without warranty of any kind. Neither the maintainer nor any contributor is liable for any damage, outage, data loss, legal claim or cost that results from using it. See sections 7 and 8 of the [LICENSE](LICENSE).

Security testing can break things. Run Knight against production systems only when the system owner has accepted that risk in writing.

Know how to stop before you start: `knight halt <engagement> --reason "..."` starts no new call and stops the calls that are running. The reason goes into the report and to the client, so name no other client and nobody in it. If it prints INCOMPLETE, something may still run: run the halt again. Only `knight resume`, with your key, lets calls start again.

## Not legal advice

Nothing in this repository is legal advice. The templates in [templates/](templates/) are drafts written from public standards. Governing law is left blank for you to fill in, and you should have your own lawyer review them before you rely on them. The open legal questions are listed in [the known gaps](docs/engineering/known-gaps.md#open-legal-questions).

## Not a compliance product

Knight is not certified, accredited, endorsed or approved by any regulator or standards body, and using it does not make an organization compliant with anything. See [docs/standards.md](docs/standards.md).

## The design has no override

The policy gate refuses any call outside a scope marked signature-verified (`knight` checks the signature before the gate sees the scope; see [known-gaps.md](docs/engineering/known-gaps.md) for what that does not cover). There is no flag, environment variable or maintainer key that turns that off ([decision 0008](docs/decisions/0008-no-master-override.md)). Requests to add one will be closed.
