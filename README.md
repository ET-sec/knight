<p align="center"><img src="docs/images/banner.png" alt="Knight, a red team agent for authorized security testing" width="880"></p>

# Knight

Knight is an open source red team agent. You sign a list of the systems you are allowed to test. Knight plans the test, runs the scanners and attack tools, repeats the requests that exposed a problem to weed out false alarms, and writes the report.

Before any tool starts, a separate program called the gate checks the target against your signed list. The gate never reads what a target sends back, so a prompt injection hidden in a web page cannot point Knight at someone else's server.

[Demo](#demo) | [How it works](#how-it-works) | [Tools](#tools) | [Get started](#get-started) | [Where things are](#where-things-are) | [Documentation](docs/README.md)

## Demo

<p align="center"><img src="docs/images/knight-demo.gif" alt="Knight signs a scope, allows a scan of a system on the list, refuses one that is not on it, refuses a scope file that was edited after signing, and shows one problem from the report with its fix" width="880"></p>

The demo replays a recorded test of [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a deliberately vulnerable web shop. It needs git and Python 3.11<!--fact:python_min--> or later. On a fresh Ubuntu or Debian, run `sudo apt update && sudo apt install python3-venv` first.

```sh
git clone https://github.com/ET-sec/knight.git
cd knight
python3 -m venv .venv && . .venv/bin/activate
pip install -e .

knight demo --out knight-demo
```

The report is the `.md` file in `knight-demo` with `full` in its name. You can also [read it here](docs/example-report.md).

## How it works

<p align="center"><img src="docs/images/how-a-run-works.gif" alt="The eight steps of a run: you sign the scope, the system owner confirms permission, a planner ranks the next steps, code checks every tool call, attacks wait for a person to approve them, Knight repeats results to confirm them, a named tester signs the report, and you see which steps your defenses caught" width="880"></p>

1. **Scope.** You sign the targets and the dates. Knight refuses the file if it is edited later.
2. **Proof.** The owner of a public system normally publishes a DNS record or a file. Knight checks it first.
3. **Plan.** A [published formula](docs/how-knight-decides.md) ranks the next tool calls. You can add your own, or switch on an AI model that suggests more.
4. **Gate.** Every call is checked against the scope, including an AI model's. A refusal names the reason.
5. **Approve.** Attacks need a signed approval for the exact command, for a plan, or in the scope.
6. **Verify.** Knight repeats the request. Problems it cannot reproduce are listed apart, with the reason.
7. **Report.** Each finding names the hash of its evidence. The tester adds the impact and the fix, then signs.
8. **Score.** Give Knight your [Falco](https://falco.org) alerts and it shows which steps Falco caught.

## Tools

Each tool starts in its own container, behind a firewall that opens only the address the gate approved.

| Target | What Knight does | Tools |
|---|---|---|
| **Networks and hosts** | Finds open ports, the services behind them, and AI agent platforms that answer without a login | [Nmap Security Scanner](https://nmap.org), [naabu](https://github.com/projectdiscovery/naabu), agent-probe |
| **Websites** | Crawls the site, flags missing security headers and settings that let any website read its pages, then repeats the request to confirm | [Scrapling](https://github.com/D4Vinci/Scrapling), [ZAP](https://github.com/zaproxy/zaproxy), replay |
| **Web attacks**, in the [knight-net practice lab](docs/tools/web.md#set-up-the-practice-lab-for-attacks) | Drives a browser, tries SQL injection, and repeats an attack to confirm it | [Playwright](https://github.com/microsoft/playwright), [ZAP](https://github.com/zaproxy/zaproxy) active scan, replay |
| **AI models and chatbots** | Tries jailbreaks, prompt injection and system prompt leaks, in one message or across a conversation | [garak](https://github.com/NVIDIA/garak), [PyRIT](https://github.com/microsoft/PyRIT), canary-plant |
| **MCP (Model Context Protocol) servers** | Lists the tools a server offers, then tries it with no token, with a token made for another server, and with malformed requests | [Snyk Agent Scan](https://github.com/snyk/agent-scan), mcp-fuzz |
| **Public records** | Looks up a domain's certificates, registration and mail settings, and the services an IP address exposes | [crt.sh](https://crt.sh), [RDAP](https://about.rdap.org), mail_posture, [Censys](https://censys.com), [Shodan](https://www.shodan.io) |

Tools without a link are Knight's own. [SAFETY.md](docs/SAFETY.md) lists what every tool sends to a target. Next on the [roadmap](docs/roadmap.md): cloud accounts, build pipelines, login systems and reverse engineering.

## Get started

You will scan the practice lab, a copy of Juice Shop on your own computer with no route to the internet. You need macOS or Linux, Python 3.11<!--fact:python_min--> or later, git, GnuPG (`brew install gnupg` on a Mac), and Docker running.

**1. Install.** Run the demo first, stay in that terminal, then install Open Policy Agent (OPA), which runs the gate's rules.

```sh
knight opa install
```

**2. Make a key and sign the scope.** Write down the fingerprint that `keygen` prints. The last command asks for a passphrase of at least 12 characters, which locks the evidence. `knight assets` and `knight plan` ask for it again.

```sh
mkdir -p -m 700 ~/knight-lab
cp examples/scope/lab.yaml ~/knight-lab/lab.yaml
knight scope keygen --private ~/knight-lab/operator.key --public ~/knight-lab/operator.pub
knight scope sign ~/knight-lab/lab.yaml --key ~/knight-lab/operator.key
knight evidence migrate lab-001 --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub
```

**3. Lock Knight to your key.** This prints a fingerprint and a `sudo` command. If the fingerprint matches the one from step 2, paste the command. Knight then refuses every other key, and the demo no longer runs on this machine.

```sh
knight anchor init --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml
```

**4. Install the tools and start the lab.** Knight shows each tool's version, source and license and waits for your yes. The first install took 15 to 21 minutes on GitHub's machines. We estimate about an hour on a slow one, which nobody has timed yet. It names each tool as it starts and ends.

```sh
knight tools install
knight lab up
```

**5. Scan the lab and list what it found.**

```sh
knight run --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --call examples/calls/lab-scan.json
knight assets lab-001 r1
```

If a step stops, `knight doctor --role lanes` checks this machine and names what is missing.

| Next | Command |
|---|---|
| See what Knight would run next | `knight plan lab-001 --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub` |
| Kill a test's running tools and refuse new ones | `knight halt lab-001 --reason "stopping the test"` |
| Allow the test again after a halt | `knight resume lab-001 --scope ~/knight-lab/lab.yaml --key ~/knight-lab/operator.key --pub ~/knight-lab/operator.pub` |
| Shut the lab down | `knight lab down` |

The [quickstart](docs/quickstart.md) explains each step. To test your own system, write a [scope](docs/scope.md) and use the [authorization letter and forms](templates/README.md).

## Where things are

| Looking for | Go to |
|---|---|
| How each tool is used | [Tool pages](docs/tools/README.md) |
| The rules that allow or refuse a call | [`policy/gate.rego`](policy/gate.rego) |
| Threat model and design decisions | [Threat model](docs/threat-model.md) and [decisions](docs/decisions/README.md) |
| The code | `src/knight/`, with a [code map](docs/code-map.md) |
| Tool list | `catalog/tools.yaml` |
| Each tool's container | `containers/` |
| What locks a tool in | `sandbox/` |
| Practice lab | `lab/` |
| Sending a change | [CONTRIBUTING.md](.github/CONTRIBUTING.md) |
| What Knight does not cover | [LIMITATIONS.md](LIMITATIONS.md) |

## Responsible use

Test only systems you own or have written permission to test. Testing without permission is illegal in most countries. Read [the disclaimer](docs/DISCLAIMER.md) before a real test.

Report a security problem in Knight privately, as [the security policy](.github/SECURITY.md) describes.

## License

[Apache License 2.0](LICENSE). Tools that Knight downloads keep their own licenses, and [the credits](docs/credits.md) name who built them.

Maintained by Emmanuel Tigoue ([@ET-sec](https://github.com/ET-sec)).
