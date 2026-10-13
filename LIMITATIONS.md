# Limitations

Acronyms: Internet Protocol (IP), Domain Name System (DNS), artificial intelligence (AI), original equipment manufacturer (OEM), GNU General Public License (GPL), continuous integration and delivery (CI/CD), application programming interface (API), Model Context Protocol (MCP), Secure Sockets Layer (SSL), European Union (EU), General Data Protection Regulation (GDPR).

This page lists what Knight does not do, the known gaps in what it does, and the legal questions nobody has answered for it. Read it before you rely on Knight for anything. Each item is removed only when a test or a written answer closes it.

## What exists today

The policy gate, scope signing, per-call approval signing, `knight doctor`, the bundled lab `knight run` for the nmap scout profile against the lab, the asset parser, the hash-chained audit log and the runtime halt run, with their tests. The harness, lanes, verifier, reports and the rest of the lab (a vulnerable MCP server, a misconfigured identity provider, a chatbot) are designed and scheduled in the [roadmap](docs/roadmap.md), and none of them exists yet. Anything this repository says about them describes the design.

## Known gaps

| Gap | Effect | Closed by |
|-----|--------|-----------|
| The gate trusts the `signature_verified` flags it is given | The gate cannot check a signature itself. `knight` verifies the scope and approval signatures and refuses a spent approval before it asks the gate, but anything that calls OPA directly can set either flag | M1, the run loop as the only path from a call to a tool |
| The halt stops containers, not packets already in flight on the network | `knight halt` writes a runtime halt file the gate honors at once, kills every running container labelled with the engagement (0.3 seconds in the live drill, the target is 5) and sweeps again a second later. Dropping egress at the firewall as well arrives with the egress rules | M1, egress rules |
| The gate does not resolve hostnames | `knight run` resolves a hostname itself, from inside the network the tool will use, and asks the gate again with the address (`resolved_address`). The gate refuses an excluded or decoy address and, in `self_owned` mode, any address that is not loopback or private. A caller that asks OPA directly can leave the address out | M1 egress rules, which hold the tool to the approved address |
| One operator signs approvals | Team mode's two-person approvals and an `internal` mode second approver cannot be expressed yet | Team mode ([team-mode.md](docs/team-mode.md)) |
| Targets are hosts and networks only | Repositories, network segments named by label, artifacts and cloud accounts have no target type in the scope, so lanes that test them cannot be gated yet | M5 to M7 and Later, as each lane lands |
| Plan batch approvals | One signature over an approved plan is designed and not built; today each exploit or capture call needs its own approval or a standing approval in the scope | M2 |
| Address changes after the check | `knight run` hands the tool the address the gate approved and nmap runs with `-n`, so the tool does not look the name up again. Until egress rules exist, nothing stops a tool from connecting somewhere else, which is why `knight run` refuses every target outside the bundled lab today | M1, egress rules from resolved addresses |
| The audit chain has no outside anchor | A hash chain shows edits and deletions inside the log, but nothing yet anchors its head outside the machine that writes it | Not yet scheduled |
| Legal hold | Data handling describes a legal hold, but no milestone builds a flag that stops retention deletes | Not yet scheduled |
| Emulation technique screening | Nothing yet screens an emulation plan for steps that clear or tamper with logs, which the out-of-scope list forbids | M6, with the emulate lane |
| Model-dependent findings | The verifier's k of n rule for AI findings is designed and not built | M5 |

## What Knight will not do

These are out of scope on purpose and will not be added: command and control frameworks, implants, persistence without a logged cleanup, automated social engineering or profiling of named people, disabling or flooding the defender's telemetry, denial of service, attacks on cloud provider infrastructure, and any override of the gate ([decision 0008](docs/decisions/0008-no-master-override.md)).

## Open legal questions

No lawyer has reviewed Knight, its documentation or its templates. The questions below are open. Until someone with the right qualifications answers them for your situation, treat each one as a risk you carry.

1. **Nmap Public Source License.** Whether Knight's nmap adapter, profile and parser count as covered software under the license, and whether a hosted or commercial service built on Knight needs the Nmap OEM license.
2. **Distributing tool images.** Knight does not publish container images of third-party tools. If it ever did, images that include nmap, jwt_tool (GPL-3.0), tshark (GPL-2.0 or later), testssl.sh (GPL-2.0) or Metasploit would need the right source offers, notices and license files.
3. **Commercial tool terms.** Burp Suite Professional forbids automated and CI/CD use, which is why the gate refuses it. The terms of Tenable's Nessus API, Qualys SSL Labs, the Snyk Agent Scan service (which sends MCP configurations and tool descriptions to Snyk), PingCastle, and headless use of IDA Pro, Binary Ninja and JEB have not been reviewed for automated use.
4. **Interception and monitoring law.** The capture lane records network traffic. Wiretap and interception statutes, all-party consent rules, workplace monitoring rules, and EU ePrivacy and GDPR rules may apply, and the authorization letter may need specific wording.
5. **Self-owned mode.** Whether an ownership statement typed into a scope gives the operator, contributors or maintainers any protection, and what warning the command line must show.
6. **Templates.** The authorization letter, rules of engagement, third-party checklist, data handling and other templates in [templates/](templates/) are drafts from public standards. Governing law is left blank. Have your own counsel review them.
7. **Data protection.** Evidence, captures and loot can hold personal data. The roles of client and tester, retention defaults, cross-border transfer when a hosted model sees typed fields, and whether a data processing agreement belongs in the engagement kit are open.
8. **Model provider terms.** The statements about provider policies and programs in [docs/models.md](docs/models.md) rest partly on secondary sources. The provider's current terms govern.
9. **Export controls.** Whether publishing Knight raises intrusion software questions under the US Export Administration Regulations or the Wassenaar Arrangement, or falls under the published, publicly available exclusions.
10. **Trademarks.** The name "Knight" in the security tooling market (Semperis sells a product called Purple Knight), and "Squire" and "Joust" before they appear in package names or branding. Vendor names and prices on the tool pages are used to identify products.
11. **Named incidents.** The threat pages name organizations reported as breach victims, sourced to public reporting.
12. **Contribution terms.** Whether the Developer Certificate of Origin sign-off, the NOTICE file and this disclaimer are enough for the project's needs.
