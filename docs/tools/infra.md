# infra lane

**Knight runs no tool in this lane today.** `knight run` refuses every call to it. This page names the tools chosen for the lane, what to do until they run, and what to mind when you use them yourself.

The lane is meant for known weaknesses in network services: old versions with a published hole, default passwords, admin pages left open.

| Tool | What it is for | Risk class | Why it does not run |
|------|----------------|------------|---------------------|
| [nuclei](https://github.com/projectdiscovery/nuclei) | Tests a service against a library of known problems | `detect` is scan; `default-logins` and `kev-verify` are exploit | Knight has no profile for it |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) | Checks whether a known exploit would work | `check` is exploit | Knight has no profile for it |

Both are in the catalog, so the policy gate knows their risk class. A profile is the file that fixes a tool's image and its exact command. Without one there is nothing to run. [The roadmap](../roadmap.md) has them in milestone M6.

## What Knight does today

The [scout lane](scout.md) finds open ports and asks each service for its name and version. A version in a banner is what the service says about itself. Linux distributions mend holes without changing that number, so an old version is a reason to look and no proof.

Your report has a section for what was not tested. A run with Knight alone did not test for known holes in network services, so write that there, or test them yourself.

## If you run these tools yourself

- **An exploit check can crash a service.** Have the owner's written yes for the exact host, and somebody to call.
- **Default password checks lock accounts.** Ask the client how many failed logins lock one, and stay below that number.
- **nuclei sends 150 requests a second unless you say otherwise.** Set a rate the target can bear.
- **Some nuclei templates call a public server to confirm a finding.** The `-ni` flag turns that off, so the client's data stays out of it.
- **Knight does not see what you do outside it.** Keep your own record of the commands and times.

To add a tool to the lane, follow [the steps in maintenance.md](../maintenance.md#attaching-a-tool).
