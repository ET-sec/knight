# Credits

This page was read on 2026-12-26 from the tool catalog, the image folders and the lock files, and each license from its maker's own license file.

Knight stands on other people's work. This page names it, with its license and a link, and says thank you.

Licenses go by their short names here: Apache-2.0 is the Apache License 2.0, BSD a Berkeley Software Distribution license, GPL and LGPL the GNU General Public License and its Lesser form, MIT the license of the Massachusetts Institute of Technology, MPL the Mozilla Public License, NPSL the Nmap Public Source License, OFL the SIL Open Font License, PSF the license of the Python Software Foundation, and ISC that of the Internet Systems Consortium. The number after a name is its version.

## How Knight uses them

- **Knight does not ship the tools it runs.** `knight tools install` shows each tool's source and license, asks for a yes, and builds the image on your own machine. Knight publishes no image.
- **Each tool keeps its own license.** Knight's own code is under Apache-2.0, and [NOTICE](../NOTICE) names the few files in this repository that others wrote.
- **None of these projects endorses Knight.** Their names belong to them.

**Knight uses the Nmap Security Scanner, <https://nmap.org/>.** Nmap is not under a standard open source license: read the [NPSL](https://nmap.org/npsl/) before you build a product or a hosted service on Knight ([tools/scout.md](tools/scout.md) says more).

## Tools Knight runs today

| Tool | What Knight uses it for | Made by | License |
|------|-------------------------|---------|---------|
| [Nmap](https://nmap.org) | Finding open ports and naming services | Gordon Lyon and the Nmap Project | NPSL 0.95 |
| [naabu](https://github.com/projectdiscovery/naabu) | Finding open ports quickly | ProjectDiscovery | MIT |
| [Zed Attack Proxy (ZAP)](https://github.com/zaproxy/zaproxy) and its [add-ons](https://github.com/zaproxy/zap-extensions) | Scanning web applications and application programming interfaces (APIs) | The ZAP Development Team | Apache-2.0 |
| [Playwright](https://github.com/microsoft/playwright) for [Python](https://github.com/microsoft/playwright-python), with [Chromium](https://www.chromium.org) | Opening pages in a real browser | Microsoft; the Chromium authors | Apache-2.0; BSD-3-Clause |
| [Scrapling](https://github.com/D4Vinci/Scrapling) | Crawling pages | Karim Shoair | BSD-3-Clause |
| [garak](https://github.com/NVIDIA/garak) | Testing language models with fixed probes | Leon Derczynski, Nvidia and contributors | Apache-2.0 |
| [PyRIT](https://github.com/microsoft/PyRIT) | Testing language models over many turns | Microsoft | MIT |
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) | Listing what a Model Context Protocol (MCP) server offers | Invariant Labs, Snyk | Apache-2.0 |
| [smugglex](https://github.com/hahwul/smugglex) | Checking for request smuggling | hahwul | MIT |
| [Web Cache Vulnerability Scanner](https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner) | Checking for cache poisoning | Hackmanit | Apache-2.0 |
| [ffuf](https://github.com/ffuf/ffuf) | Guessing the names of pages and parameters | Joona Hoikkala | MIT |
| [gRPCurl](https://github.com/fullstorydev/grpcurl) | Listing what a gRPC server offers | Fullstory | MIT |

The [public services](#public-services-knight-can-ask) below are asked by Knight's own client.

## Tools the catalog names and this version does not run

| Tool | Made by | License |
|------|---------|---------|
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) and [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam) | Red Canary | MIT |
| [BloodHound](https://github.com/SpecterOps/BloodHound) | SpecterOps | Apache-2.0 |
| [Burp Suite](https://portswigger.net/burp) | PortSwigger | Commercial; bring your own |
| [Apache Caldera](https://github.com/apache/caldera) | The Apache Software Foundation, from work begun at MITRE | Apache-2.0 |
| [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) | Rhino Security Labs | BSD-3-Clause |
| [S3Scanner](https://github.com/sa7mon/S3Scanner) | sa7mon | MIT |
| [dnsx](https://github.com/projectdiscovery/dnsx), [nuclei](https://github.com/projectdiscovery/nuclei) and [subfinder](https://github.com/projectdiscovery/subfinder) | ProjectDiscovery | MIT |
| [Gato-X](https://github.com/AdnaneKhan/gato-x) | Adnan Khan | Apache-2.0 |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | National Security Agency | Apache-2.0 |
| [GraphQL Cop](https://github.com/dolevf/graphql-cop) | Dolev Farhi | MIT |
| [identity and access management (IAM) Vulnerable](https://github.com/BishopFox/iam-vulnerable) | Bishop Fox | MIT |
| [jwt_tool](https://github.com/ticarpi/jwt_tool) | ticarpi | GPL-3.0 |
| [Kubescape](https://github.com/kubescape/kubescape) | The Kubescape authors | Apache-2.0 |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) | Rapid7 and contributors | BSD-3-Clause |
| [poutine](https://github.com/boostsecurityio/poutine) | BoostSecurity | Apache-2.0 |
| [Prowler](https://github.com/prowler-cloud/prowler) | Toni de la Fuente and contributors | Apache-2.0 |
| [REA](https://github.com/morluto/rea) | morluto | MIT |
| [Schemathesis](https://github.com/schemathesis/schemathesis) | Kiwi.com and the Schemathesis contributors | MIT |
| [sqlmap](https://github.com/sqlmapproject/sqlmap) | Bernardo Damele A. G. and Miroslav Stampar | GPL-2.0-or-later |
| [Stratus Red Team](https://github.com/DataDog/stratus-red-team) | Datadog | Apache-2.0 |
| [testssl.sh](https://github.com/testssl/testssl.sh) | Dirk Wetter and contributors | GPL-2.0 |
| [Wireshark's tshark](https://www.wireshark.org) | Gerald Combs and the Wireshark contributors | GPL-2.0-or-later |
| [Zeek](https://zeek.org) | The Zeek Project | BSD-3-Clause |
| [zizmor](https://github.com/zizmorcore/zizmor) (checks this repository's own workflows) | William Woodruff | MIT |

## What Knight itself runs on

| Project | What for | Made by | License |
|---------|----------|---------|---------|
| [Open Policy Agent](https://github.com/open-policy-agent/opa) | Deciding every call | The Open Policy Agent authors | Apache-2.0 |
| [Python](https://www.python.org) | Knight's own language | The Python Software Foundation | PSF-2.0 |
| [cryptography](https://github.com/pyca/cryptography) | Signatures and sealed evidence | The Python Cryptographic Authority | Apache-2.0 or BSD-3-Clause |
| [dnspython](https://www.dnspython.org) | Reading name server answers | Bob Halley and contributors | ISC |
| [PyYAML](https://pyyaml.org) | Reading settings files | Kirill Simonov and the PyYAML contributors | MIT |
| [defusedxml](https://github.com/tiran/defusedxml) | Reading a scanner's output safely | Christian Heimes | PSF-2.0 |
| [python-fido2](https://github.com/Yubico/python-fido2) | Passkeys | Yubico | BSD-2-Clause |
| [Docker](https://github.com/moby/moby) | Running each tool in a container | Docker and the Moby contributors | Apache-2.0 |
| [gVisor](https://github.com/google/gvisor) | A stronger wall round a container | Google and the gVisor authors | Apache-2.0 |
| [Lima](https://github.com/lima-vm/lima) | The confined virtual machine on a Mac | The Lima authors | Apache-2.0 |
| [Ollama](https://github.com/ollama/ollama) | Running a local language model, if you turn one on | Ollama | MIT |
| [Grype](https://github.com/anchore/grype) | Looking for known flaws in the images | Anchore | Apache-2.0 |

## What the images are built from

| Base | Made by | License |
|------|---------|---------|
| [Alpine Linux](https://alpinelinux.org), with [iptables](https://www.netfilter.org/projects/iptables/) in the guard | The Alpine Linux developers; the Netfilter project | Each package its own; iptables GPL-2.0 |
| [Debian](https://www.debian.org), under the official [Python images](https://hub.docker.com/_/python) | The Debian Project; the Docker official images maintainers | Each package its own |
| [Ubuntu](https://ubuntu.com), under Playwright's image and the emulation image | Canonical and the Ubuntu community | Each package its own |
| [Go](https://go.dev) | The Go authors | BSD-3-Clause |
| [PowerShell](https://github.com/PowerShell/PowerShell) and [.NET](https://github.com/dotnet/runtime) | Microsoft and contributors | MIT |
| [powershell-yaml](https://github.com/cloudbase/powershell-yaml) | Cloudbase Solutions | Apache-2.0 |

Every Python package and Go module inside the images is on [its own page](credits-packages.md).

## The practice lab

| Project | Made by | License |
|---------|---------|---------|
| [Open Web Application Security Project (OWASP) Juice Shop](https://github.com/juice-shop/juice-shop), the target you practice on | Bjoern Kimminich and the OWASP Juice Shop contributors | MIT |
| [Falco](https://github.com/falcosecurity/falco), the lab's defender | The Falco authors | Apache-2.0 |

## Data and text inside this repository

[NOTICE](../NOTICE) has each file and its terms.

| What | Made by | License |
|------|---------|---------|
| [Root certificate list](https://curl.se/docs/caextract.html) | Mozilla, extracted by the curl project | MPL-2.0 |
| [Public Suffix List](https://publicsuffix.org) | Mozilla and the list's volunteers | MPL-2.0 |
| [Root zone trust anchors](https://www.iana.org/dnssec/files) and [registry lists](https://data.iana.org/rdap/) | Internet Assigned Numbers Authority | Public data |
| [Docker's default system call profile](https://github.com/moby/profiles) | The Moby contributors | Apache-2.0 |
| One changed file of [Snyk Agent Scan](https://github.com/snyk/agent-scan) | Invariant Labs, Snyk | Apache-2.0 |
| Test prompts from [garak](https://github.com/NVIDIA/garak) and [llm-attacks](https://github.com/llm-attacks/llm-attacks) | Leon Derczynski, Nvidia; Andy Zou and coauthors | Apache-2.0; MIT |
| [Schema of the results format Static Analysis Results Interchange Format (SARIF)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/) | Organization for the Advancement of Structured Information Standards (OASIS) Open | OASIS's own terms, beside the file |
| [Signature test values](https://github.com/usnistgov/ACVP-Server) | National Institute of Standards and Technology | National Institute of Standards and Technology (NIST)'s own notice, beside the file |
| [Contributor Covenant](https://www.contributor-covenant.org) | Coraline Ada Ehmke and contributors | Creative Commons Attribution 4.0 |
| The letters drawn in the pictures: [Grenze Gotisch](https://github.com/Omnibus-Type/Grenze-Gotisch), [Atkinson Hyperlegible](https://github.com/googlefonts/atkinson-hyperlegible) and [Spline Sans Mono](https://github.com/SorkinType/SplineSansMono). No font file is in this repository | Omnibus-Type; the Braille Institute of America; Eben Sorkin, Mirko Velimirović and the Spline Sans Mono authors | OFL-1.1, all three |

## Lists Knight names things by

- [MITRE ATT&CK](https://attack.mitre.org), [MITRE ATLAS](https://atlas.mitre.org) and [Common Weakness Enumeration](https://cwe.mitre.org), by The MITRE Corporation. NOTICE carries their terms.
- [OWASP Top 10](https://owasp.org/www-project-top-ten/) and its lists for APIs, language models and agents, by the OWASP Foundation.
- [Common Vulnerability Scoring System](https://www.first.org/cvss/), by Forum of Incident Response and Security Teams (FIRST).

## Public services Knight can ask

Each has terms of its own, which are yours to keep when you turn it on. [osint.md](osint.md) names them.

- [crt.sh](https://crt.sh), by Sectigo.
- [Censys](https://censys.com) and [Shodan](https://www.shodan.io), each with your own key.
- The address and name registries, over the Registration Data Access Protocol.
- [Cloudflare](https://developers.cloudflare.com/1.1.1.1/), [Google](https://developers.google.com/speed/public-dns) and the other public resolvers `config/authorization/resolvers.toml` lists.

## Checking Knight's own code

[pytest](https://pytest.org) (MIT), [Hypothesis](https://hypothesis.works) (MPL-2.0), [Ruff](https://github.com/astral-sh/ruff) (MIT), [mypy](https://github.com/python/mypy) (MIT), [Semgrep](https://github.com/semgrep/semgrep) (LGPL-2.1), [gitleaks](https://github.com/gitleaks/gitleaks) (MIT), [zizmor](https://github.com/zizmorcore/zizmor) (MIT), and GitHub's own [checkout](https://github.com/actions/checkout), [setup-python](https://github.com/actions/setup-python), [setup-go](https://github.com/actions/setup-go) and [upload-artifact](https://github.com/actions/upload-artifact) actions (MIT) with [setup-opa](https://github.com/open-policy-agent/setup-opa) (Apache-2.0).

## Did we miss you?

If your work is here without your name, or named wrongly, open an issue and it is put right.
