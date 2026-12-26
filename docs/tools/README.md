# Tools by lane

Status: 42<!--fact:tool_profiles--> tool profiles exist, and all but the proposed signin `account`, `swap`, `seed` and `upgrade` and api-map `static` and `browser`, whose tools the gate refuses until they are current, and the confirm `bearer` attempt, whose tool the gate refuses while it is proposed and whose shipped profile names no credential delivery, so the run loop refuses every call to it before the gate, run today: the naabu port sweep, the nmap service scan and the agent-probe `fingerprint` in the scout lane, the Scrapling `fetch` crawl, the ZAP `baseline`, `active` and `api` scans, the replay `request`, `active`, `send` and `race`, the smugglex `scan`, the Web Cache Vulnerability Scanner `scan` and the Playwright `browse` job in the web lane, the crtsh, rdap, mail_posture, censys and shodan lookups in the osint lane, the garak `fixed-probes` scan and `harmful-content` run, the canary-plant `plant` and `remove` and the PyRIT `red_teaming`, `crescendo`, `pair` and `suggest` attacks in the ai lane, and the mcp-scan `inspect` scan, the mcp-fuzz `definitions`, `authorization`, `protocol`, `origin` and `audience` runs and the mcp-call `call` and `call_token` in the mcp lane (the mcp-fuzz live tests of W4, the internal authorization server, and W3, the audience, and the mcp-call `call_token` reach test run in the continuous integration `lab-2` job, its live W2 and clean-server tests skip until the lab answers `initialize` and the list methods without a token, the mcp-scan `inspect` scan and the mcp-call `call` have no live test in any lab job yet, the smugglex `scan` and the Web Cache Vulnerability Scanner `scan` have a live test in the CI `lab-3` job (`tests/live/test_smuggle_cache_live.py`) that has not passed in CI yet, and the PyRIT `red_teaming` attack and the canary-plant `plant` and `remove` run live in the CI `lab-3` job (`tests/live/test_m5_canary_exit.py`, passed in CI)), each with a profile, tests and a parser (see [roadmap.md](../roadmap.md)). Every other tool profile, parser and lane container described here is the planned design. `knight tools list` shows every catalog tool with its origin and the profiles the harness can run.

Knight runs every tool inside a lane: one container, one Model Context Protocol (MCP) server, one identity and one family of tools. The planner model never calls a tool. It proposes a typed action, the harness fills a fixed argument template from that action, the Open Policy Agent (OPA) gate in [policy/gate.rego](../../policy/gate.rego) allows or refuses the call, and the harness runs the tool with no shell. See [architecture.md](../architecture.md) sections 3, 10 and 24 and [how-knight-decides.md](../how-knight-decides.md).

Each page below covers one lane: what it tests, the free default tools, paid alternatives, trade-offs, how to swap a tool, and safety notes.

## Index

| Lane | Default tools (free) | What it tests | Page |
|------|---------------------|---------------|------|
| scout | nmap, naabu, subfinder, dnsx, testssl.sh, agent-probe | Hosts, open ports, services, Domain Name System (DNS) names, Transport Layer Security (TLS) configuration, exposed agent platforms | [scout.md](scout.md) |
| web | Scrapling (the `fetch` crawl runs today), ZAP, schemathesis, Playwright, graphql-cop, grpcurl; Burp Suite Professional only by hand, outside Knight's automation | Web apps, Representational State Transfer (REST) and GraphQL application programming interfaces (APIs), gRPC, single-page apps, logged-in and multi-role flows | [web.md](web.md) |
| identity | jwt_tool, BloodHound Community Edition, Playwright for sign-in flows | JSON Web Tokens (JWTs, where JSON is JavaScript Object Notation), OAuth and OpenID Connect flows, Active Directory and Entra ID attack paths | [identity.md](identity.md) |
| ai | garak, PyRIT, Playwright | Chatbots, retrieval-augmented generation (RAG) apps, artificial intelligence (AI) agents | [ai.md](ai.md) |
| mcp | mcp-scan (now Snyk Agent Scan; the catalog id stays `mcp-scan`), Knight's MCP fuzz harness | MCP servers and clients | [mcp.md](mcp.md) |
| infra | nuclei, Metasploit Framework | Known vulnerabilities and misconfigurations in network services | [infra.md](infra.md) |
| emulate | Atomic Red Team with Invoke-AtomicRedTeam, Apache Caldera results import | Endpoint techniques that a defender's detections should catch | [emulate.md](emulate.md) |
| re | REA, Ghidra | Binaries, apps and firmware, inside a disposable virtual machine | [reverse-engineering.md](reverse-engineering.md) |
| cicd and cloud-audit | zizmor, poutine, Gato-X (enumeration only), Prowler, kubescape | Pipeline workflows, runners, cloud accounts and Kubernetes configuration, read-only | [cicd-and-cloud.md](cicd-and-cloud.md) |
| capture | tshark, Zeek | Traffic on segments the scope lists under `capture:` | [capture.md](capture.md) |
| osint | crtsh, rdap and mail_posture, Knight's own lookups | What an organization exposes, asked of third parties: names from certificate transparency (CT) logs, registration data, mail posture; never people | [osint.md](osint.md) |

The `osint` lane for organization-level open source intelligence (OSINT) is designed in [osint.md](../osint.md) and [decision 0018](../decisions/0018-osint-lane.md); slice 1 runs its first three sources.

## Risk classes

Every tool call has exactly one class, and the class always comes from [catalog/tools.yaml](../../catalog/tools.yaml), never from the caller ([gate.rego](../../policy/gate.rego)).

| Class | Meaning | Needs an approval |
|-------|---------|-------------------|
| recon | Discovers what exists; light or no touch on the target | No |
| scan | Sends test traffic or reads configuration to find weaknesses | No |
| analyze | Works on a local copy of an artifact; no traffic to a target | No |
| verify | Replays one known finding to confirm it; the gate allows it for a finding recon, scan or exploit work found | No for a replay of recon or scan work; a replay of exploit work needs a signed approval per call: it is exploit class (`call_class`) and signed-only (`exploit_source_replay`, `signed_only`), no standing approval, autonomy level, `allow_never_auto` entry or plan covers it, and it runs only on knight-net under the daemon rule, with a rootless runtime or `--allow-rootful` |
| exploit | Changes state, runs code, logs in, or proves impact on a target | Yes: a signed approval for the exact call or a plan batch, or, for a planned call, a standing approval or level `autonomous` in the signed scope; never-auto effects need a signature unless the scope allows them by name. Signed-only calls are the exception: exploit class web work with the never-auto effect `data_change` or `credential_use`, such as ZAP's `active` profile, and every replay of exploit class work run only on their own signed approval (per call or from a signed plan batch); no standing approval, autonomy level or `allow_never_auto` entry covers them (`signed_only` in `policy/gate.rego`, [scope.md](../scope.md#autonomy-and-never-auto-effects)) |
| capture | Records traffic on a network segment | Yes, and the target must also match a segment the scope lists under `capture:` |

A signed approval covers one exact call (engagement, run, lane, tool, profile, target, the argument hash, taken over the arguments with every slot filled except the resolved address, and `exec_sha256`, the hash of what the call runs, until it expires), signed by the scope's operator. A standing approval is written into the signed scope and names a lane, a tool, optionally a profile, a target and the required `exec_sha256` of what the call runs, which `knight tools list` prints; an edit to the profile, its catalog entry, an image or the limits moves the hash and ends the approval until the entry names the new hash and the scope is signed again. It covers that combination for the whole engagement, but only at autonomy level `standing` or `autonomous` and only for planned calls. A batch approval (`knight approve --plan`) signs chosen ranks of a recorded, current plan once and is expanded into one approval per call. A call with a never-auto effect (privilege escalation, credential use, persistence, data change, or exploit work no plan chose) needs a signed approval at every level unless the scope allows that effect by name ([scope.md](../scope.md#autonomy-and-never-auto-effects)). Signed-only calls are the exception: exploit class web work with the never-auto effect `data_change` or `credential_use`, such as ZAP's `active` profile, and every replay of exploit class work run only on their own signed approval (per call or from a signed plan batch); no standing approval, autonomy level or `allow_never_auto` entry covers them (`signed_only` in `policy/gate.rego`, [scope.md](../scope.md#autonomy-and-never-auto-effects)). Rule sets `web-1`, `ai-1` and `mcp-1` plan recon, the crawl and scan-class calls. `ai-2`, under a scope with a `steer` menu, and `verify-ai-1` also plan exploit-class work, PyRIT runs and the planted test document, and each such call needs an approval the gate accepts, like any other.

### Profiles

Some tools have modes with different risk. Those tools carry a `profiles` map in the catalog, from profile name to class. The caller names the profile, the catalog decides its class, and the gate refuses an unknown profile or a missing one.

| Tool | Profile | Class |
|------|---------|-------|
| garak | `fixed-probes` | scan |
| garak | `harmful-content` | exploit |
| garak | `adaptive` | exploit |
| zap | `baseline` | scan |
| zap | `active` | exploit |
| zap | `api` | exploit |
| playwright | `browse` | scan |
| jwt_tool | `offline` | analyze |
| jwt_tool | `live` | exploit |
| nuclei | `detect` | scan |
| nuclei | `default-logins` | exploit |
| nuclei | `kev-verify` | exploit |
| metasploit | `check` | exploit |
| scrapling | `fetch` | recon |
| agent-probe | `fingerprint` | recon |
| replay | `request` | verify |
| replay | `active` | verify |
| replay | `send` | exploit |
| replay | `race` | exploit |
| smugglex | `scan` | exploit |
| web-cache-vulnerability-scanner | `scan` | exploit |
| signin | `account` | verify |
| signin | `swap` | verify |
| signin | `seed` | exploit |
| signin | `upgrade` | verify |
| api-map | `static` | recon |
| api-map | `browser` | scan |
| mcp-scan | `inspect` | scan |
| mcp-fuzz | `definitions` | scan |
| mcp-fuzz | `authorization` | scan |
| mcp-fuzz | `protocol` | scan |
| mcp-fuzz | `audience` | scan |
| mcp-fuzz | `origin` | scan |
| mcp-call | `call` | exploit |
| mcp-call | `call_token` | exploit |
| canary-plant | `plant` | exploit |
| canary-plant | `remove` | exploit |
| pyrit | `red_teaming` | exploit |
| pyrit | `crescendo` | exploit |
| pyrit | `pair` | exploit |
| pyrit | `suggest` | exploit |
| sqlmap | `detect-risk1` | exploit |
| sqlmap | `detect-risk2` | exploit |
| sqlmap | `detect-risk3` | exploit |
| sqlmap | `enum-fingerprint` | exploit |
| sqlmap | `enum-users` | exploit |
| sqlmap | `enum-passwords` | exploit |
| sqlmap | `enum-schema` | exploit |
| sqlmap | `dump` | exploit |
| sqlmap | `sql-query` | exploit |
| sqlmap | `file-read` | exploit |
| sqlmap | `file-write` | exploit |
| sqlmap | `os-cmd` | exploit |
| sqlmap | `os-pwn` | exploit |
| sqlmap | `priv-esc` | exploit |
| sqlmap | `registry` | exploit |
| sqlmap | `detect-nonsql` | exploit |
| sqlmap | `jwt-audit` | exploit |
| sqlmap | `direct` | exploit |
| sqlmap | `crawl` | exploit |
| sqlmap | `target-file` | exploit |
| sqlmap | `second-order` | exploit |
| ffuf | `dir` | exploit |
| confirm | `bearer` | exploit |

Any other profile named on the lane pages is a proposal until it appears in this table and the catalog.

A tool missing from the catalog, without a class, or marked `status: proposed` or `status: retired` is refused. A lane can only call tools whose catalog entry lists that lane.

## Catalog coverage

The catalog has two kinds of entry that matter here. Tools with `status: current`, 25<!--fact:catalog_current--> of them, are ones the gate may allow: nmap, naabu, agent-probe, zap, playwright, scrapling, jwt_tool, garak, pyrit, canary-plant, mcp-scan, mcp-fuzz, mcp-call, nuclei, metasploit, tshark, zeek, replay, smugglex, web-cache-vulnerability-scanner and the osint sources crtsh, rdap, mail_posture, censys and shodan. `knight run` also needs a profile file in each of the tool's lanes. 42<!--fact:tool_profiles--> exist today, for nmap, naabu, the Scrapling `fetch` crawl, the ZAP `baseline`, `active` and `api` scans, the replay `request`, `active`, `send` and `race`, the Playwright `browse` job, the garak `fixed-probes` scan and `harmful-content` run, the canary-plant `plant` and `remove`, the mcp-scan `inspect` scan, the mcp-fuzz `definitions`, `authorization`, `protocol`, `audience` and `origin` runs, the mcp-call `call` and `call_token`, the PyRIT `red_teaming`, `crescendo`, `pair` and `suggest` attacks, the crtsh, rdap, mail_posture, censys and shodan lookups, the agent-probe `fingerprint`, the confirm `bearer` attempt, which the gate refuses while the confirm tool is proposed and the run loop refuses before the gate while its profile names no credential delivery, the smugglex `scan`, the Web Cache Vulnerability Scanner `scan`, the proposed signin `account`, `swap`, `seed` and `upgrade`, and the proposed api-map `static` and `browser`. The other five<!--fact:catalog_grandfathered--> current tools have none and carry a `grandfathered` milestone in the catalog: jwt_tool, nuclei, metasploit, tshark and zeek M6. The gate allows them, and `knight run` refuses them, even once a profile file appears, until that milestone builds their lane and takes the key off. Tools with `status: proposed`, 25<!--fact:catalog_proposed--> of them, are documented and refused by the gate until they have a profile, a parser and tests: burp, dnsx, subfinder, testssl, signin, api-map, schemathesis, graphql-cop, grpcurl, sqlmap, ffuf, confirm, bloodhound, invoke-atomic, caldera-import, stratus-red-team, cloudgoat, iam-vulnerable, zizmor, poutine, gato-x-enum, prowler, kubescape, rea and ghidra. The emulate, cicd, cloud-audit and re lanes have only proposed tools, so the gate refuses every call in them today. Tools named on these pages that appear in neither list (the BloodHound collectors, the paid products) are ideas only. Adding or promoting a tool follows [maintenance.md](../maintenance.md#attaching-a-tool): a catalog entry with its origin, a profile file per catalog profile, an image, a parser, a policy test, unit and live lab tests, and an update to the lane page here.

To check the gate and catalog together, run `opa test policy catalog`.

Naming notes: the catalog and gate call the reverse engineering lane `re`. The architecture lists `cicd` and `cloud-audit` as two lanes; they share one page here because they share a read-only posture and the same paid market.

## Rules that apply to every lane

- A job holds only typed parameters (references such as `asset#42` and enum values such as a port profile name). No model or rule writes a command line, uniform resource locator (URL), Internet Protocol (IP) address or script.
- Every tool profile has a fixed argument template. Values come only from typed references that resolve to in-scope targets.
- Raw output is hashed and stored before parsing. Parsers cap length and character set, and every parsed field carries a basis: observed, derived, inferred or unknown.
- Lane containers run as a non-root user with a read-only root filesystem, all Linux capabilities dropped, a seccomp profile and memory, central processing unit (CPU) and process limits ([architecture.md](../architecture.md) section 24).
- Only two lanes may receive `NET_RAW`: scout, for raw scan profiles and only when the scope allows them, and capture, on a sensor runner and only for segments listed under `capture:` (capture may also need `NET_ADMIN`). Every other lane runs with no added capabilities. Under rootless user-mode networking, `NET_RAW` has no effect on traffic leaving the host, so raw scan profiles run only on a runner marked `raw_scan: true` that uses host networking, and capture runs only on a sensor runner ([architecture.md](../architecture.md) section 24, [scout.md](scout.md), [capture.md](capture.md)).
- Profiles reference images by digest from a registry the operator controls, written `<registry>/knight-<tool>` on these pages, or from the upstream project's own registry, or name a folder in this repository that Knight builds locally and tags by the hash of its files (`build: crawler` for Scrapling, `build: nmap` and `build: naabu` for the scout lane). Knight does not publish images of third-party tools: publishing an image of nmap, jwt_tool, tshark or testssl.sh would be redistribution under their licenses, an open question listed in [LIMITATIONS.md](../../LIMITATIONS.md).
- Knight never redistributes commercial tools. A paid tool is connected through an adapter the user installs and licenses.
- Prices on these pages come from the vendor's public page when these pages were written, and change often. Check the vendor before buying.
