# Tools by lane

81<!--fact:tool_profiles--> tool profiles exist, and Knight can start all but the github-org `settings` and `repositories` in the cloud-audit lane, which the run loop refuses until Knight's vault signer stands, the Zeek parse in the capture lane, which has read no live recording yet, the caldera-import `import` in the emulate lane, whose image Knight builds on a call's first need, and which no Caldera server has answered, so no import has run end to end, the nuclei `services` and `file-read` runs in the infra lane, which have met no lab service yet, the `bearer` attempt of the proposed confirm tool, which the gate refuses and whose shipped profile names no credential delivery, so the run loop refuses every call to it before the gate, and the param-finder `guess`, whose image passed its live test in CI on 2026-12-31, started by hand, and of which no `knight run` has run end to end: the naabu port sweep, the nmap service scan, nmap's look scripts (`look`, `chosen` and, against a staging target alone, `fragile`), nmap's `guest` sign-in under a signed approval, and the agent-probe `fingerprint` in the scout lane, the Scrapling `fetch` crawl, the api-map `static` and `browser` maps, the ZAP `baseline`, `active` and `api` scans, the replay `request`, `active`, `send` and `race`, graphql-cop's `checks`, sqlmap's `detect-risk1`, `detect-risk2` and `detect-risk3`, the smugglex `scan`, the Web Cache Vulnerability Scanner `scan`, the ffuf `dir` and `params` runs, the grpcurl `list`, the Playwright `browse` job and signed-in `workflow` map and `variant`, the signin `account`, `swap`, `swaplist`, `seed` and `upgrade`, each under a signed approval for its call, and the stealth `crawl`, under a signed approval for its call, in the web lane, the nuclei `detect`, `default-logins` and `kev-verify` runs in the infra lane, whose parser, `nuclei_jsonl_v1`, files their matches apart from assets, each template that matched at an origin becoming a finding of the infra lane, the kubescape scan in the cluster-audit lane, the tshark capture in the capture lane and the invoke-atomic `run` in the emulate lane, the crtsh, rdap, mail_posture, censys and shodan lookups, subfinder's, S3Scanner's and dnsx's in the osint lane, the garak `fixed-probes` scan and `harmful-content` run, the canary-plant `plant` and `remove` and the PyRIT `red_teaming`, `crescendo`, `pair` and `suggest` attacks in the ai lane, the jwt_tool `live` attack and `offline` key check, the oidcflow `flow`, under a signed approval for its call, and off the practice lab over https alone, and the directory-paths reader in the identity lane, the re-identify `identify`, the ghidra `export` and the rea `static` and `unpack` in the re lane, on `knight-re` alone, and the mcp-scan `inspect` scan, the mcp-fuzz `definitions`, `authorization`, `protocol`, `origin` and `audience` runs and the mcp-call `call` and `call_token` in the mcp lane (the mcp-fuzz live tests of W4, the internal authorization server, and W3, the audience, and the mcp-call `call_token` reach test run in the continuous integration `lab-2` job, its live W2 and clean-server tests skip until the lab answers `initialize` and the list methods without a token, the mcp-scan `inspect` scan and the mcp-call `call` have no live test in any lab job yet, the smugglex `scan` and the Web Cache Vulnerability Scanner `scan` have a live test in the CI `lab-7` job (`tests/live/test_smuggle_cache_live.py`), the ffuf `dir` and `params` runs have a live test in the CI `lab-5` job (`tests/live/test_ffuf_live.py`), and the grpcurl `list` has one in the CI `lab-3` job (`tests/live/test_grpcurl_live.py`), and the PyRIT `red_teaming` attack and the canary-plant `plant` and `remove` run live in the CI `lab-3` job (`tests/live/test_m5_canary_exit.py`, passed in CI)), each with a profile, tests and a parser (see [roadmap.md](../roadmap.md)). The api-map `static` map has passed no live test with the `knight run` command itself yet. On a Mac the run loop still refuses the api-map `browser` map and the stealth `crawl`, until this version's guard is measured there (`run.RELAY_KNIGHT_NET_UNMEASURED`). Every other tool profile, parser and lane container described here is the planned design. `knight tools list` shows every catalog tool with its origin and the profiles the harness can run.

A lane is a family of tools, such as those for web sites. Every call of a tool runs in a container of its own. A person or a rule in code names the tool and its few typed inputs, Knight fills a fixed command from them, the policy gate in [policy/gate.rego](../../policy/gate.rego) allows or refuses the call, and Knight runs the tool with no shell. No AI model ever starts a tool. See [architecture.md](../architecture.md) sections 3, 10 and 24 and [how-knight-decides.md](../how-knight-decides.md).

Each page below covers one lane: what it tests, the free default tools, paid alternatives, trade-offs, how to swap a tool, and safety notes.

## Index

| Lane | Runs today | What it looks at | Page |
|------|------------|------------------|------|
| scout | yes | Which hosts answer, which ports are open and what runs on them | [scout.md](scout.md) |
| web | yes | Web sites and their programming interfaces | [web.md](web.md) |
| identity | yes | Sign-in and access | [identity.md](identity.md) |
| ai | yes | Chatbots and AI agents | [ai.md](ai.md) |
| mcp | yes | Model Context Protocol servers, which give AI agents their tools | [mcp.md](mcp.md) |
| infra | yes | Known weaknesses in network services | [infra.md](infra.md) |
| emulate | yes | Attacker techniques a defender should notice | [emulate.md](emulate.md) |
| re | yes | Programs, apps and firmware, read without running them | [reverse-engineering.md](reverse-engineering.md) |
| cicd | no | Build pipelines | [cicd-and-cloud.md](cicd-and-cloud.md) |
| cloud-audit | no | Cloud accounts | [cicd-and-cloud.md](cicd-and-cloud.md) |
| cluster-audit | yes | Recorded files of a Kubernetes cluster | [cicd-and-cloud.md](cicd-and-cloud.md) |
| capture | yes | Traffic on a network | [capture.md](capture.md) |
| osint | yes | What public sources show of an organization, never of a person | [osint.md](osint.md) |

## Tools

A `yes` means that the policy gate may allow the tool and that Knight has a profile to run it by. Playwright, param-finder, smugglex, stealth, the Web Cache Vulnerability Scanner, ZAP's `active` and `api` scans and replay's `active`, `send` and `race` run in `knight-net`, a virtual machine on a Mac, and the road from there to a target outside the practice lab has not been shown on a Mac in this version. The tool marked for the practice lab only is held on a Mac until this version's guard folder is listed. The tools of the re lane run on `knight-re` alone, the confined virtual machine on a Mac. `knight tools list` prints what your own copy holds.

| Tool | Lane | Runs today |
|------|------|------------|
| agent-probe | scout | yes |
| naabu | scout | yes |
| nmap | scout | yes |
| nmap-scripts | scout | yes |
| subfinder | osint | yes |
| s3scanner | osint | yes |
| dnsx | osint | yes |
| testssl | scout | no |
| replay | web | yes |
| scrapling | web | yes |
| zap | web | yes |
| grpcurl | web | yes |
| playwright | web | yes |
| param-finder | web | yes |
| smugglex | web | yes |
| stealth | web | yes, on the practice lab only |
| web-cache-vulnerability-scanner | web | yes |
| ffuf | web | yes |
| api-map | web | yes |
| burp | web | no |
| confirm | web | no |
| graphql-cop | web | yes |
| schemathesis | web | no |
| signin | web | yes |
| sqlmap | web | yes |
| bloodhound | identity | no |
| directory-paths | identity | yes |
| jwt_tool | identity | yes |
| oidcflow | identity | yes |
| canary-plant | ai | yes |
| garak | ai | yes |
| pyrit | ai | yes |
| mcp-call | mcp | yes |
| mcp-fuzz | mcp | yes |
| mcp-scan | mcp | yes |
| metasploit | infra | no |
| nuclei | infra | yes |
| caldera-import | emulate | yes |
| cloudgoat | emulate | no |
| iam-vulnerable | emulate | no |
| invoke-atomic | emulate | yes |
| stratus-red-team | emulate | no |
| ghidra | re | yes |
| re-identify | re | yes |
| rea | re | yes |
| gato-x-enum | cicd | no |
| poutine | cicd | no |
| zizmor | cicd | no |
| kubescape | cluster-audit | yes |
| github-org | cloud-audit | no, until Knight's vault signer stands |
| prowler | cloud-audit | no |
| tshark | capture | yes, in the bundled practice lab alone ([capture.md](capture.md)) |
| zeek | capture | yes |
| censys | osint | yes |
| crtsh | osint | yes |
| mail_posture | osint | yes |
| rdap | osint | yes |
| shodan | osint | yes |

## Risk classes

Every tool call has exactly one class, and the class always comes from [catalog/tools.yaml](../../catalog/tools.yaml), never from the caller ([gate.rego](../../policy/gate.rego)).

| Class | Meaning | Needs an approval |
|-------|---------|-------------------|
| recon | Discovers what exists; light or no touch on the target | No |
| scan | Sends test traffic or reads configuration to find weaknesses | No |
| analyze | Works on a local copy of an artifact; no traffic to a target | No |
| verify | Replays one known finding to confirm it; the gate allows it for a finding recon, scan or exploit work found | No for a replay of recon or scan work; a replay of exploit work needs a signed approval per call: it is exploit class (`call_class`) and signed-only (`exploit_source_replay`, `signed_only`), no standing approval, autonomy level, `allow_never_auto` entry or plan covers it, and it runs only on knight-net under the daemon rule, with a rootless runtime or `--allow-rootful` |
| exploit | Changes state, runs code, logs in, or proves impact on a target | Yes: a signed approval for the exact call or a plan batch, or, for a planned call, a standing approval or level `autonomous` in the signed scope; never-auto effects need a signature unless the scope allows them by name. Signed-only calls are the exception: exploit class web work with the never-auto effect `data_change` or `credential_use`, such as ZAP's `active` profile, every replay of exploit class work, every `emulate` lane call that runs attack code on an emulation host, every exploit class profile of nuclei, today `default-logins`, `file-read` and `kev-verify`, every exploit class call of the sign-in walk, every exploit class call of a plan made from an adversary profile, and every capture class call run only on their own signed approval (per call or from a signed plan batch), and a disguised call, such as `web/stealth/crawl`, only on an approval typed for that one call, never from a plan or a plan batch; no standing approval, autonomy level or `allow_never_auto` entry covers them (`signed_only` in `policy/gate.rego`, [scope.md](../scope.md#autonomy-and-never-auto-effects)) |
| capture | Records traffic on a network segment | Yes, and the target must also match a segment the scope lists under `capture:`, on the sensor the scope names for it, with its owner's consent |

A signed approval covers one exact call (engagement, run, lane, tool, profile, target, the argument hash, taken over the arguments with every slot filled except the resolved address, and `exec_sha256`, the hash of what the call runs, until it expires), signed by the scope's operator. A standing approval is written into the signed scope and names a lane, a tool, optionally a profile, a target and the required `exec_sha256` of what the call runs, which `knight tools list` prints; an edit to the profile, its catalog entry, an image or the limits moves the hash and ends the approval until the entry names the new hash and the scope is signed again. It covers that combination for the whole engagement, but only at autonomy level `standing` or `autonomous` and only for planned calls. A batch approval (`knight approve --plan`) signs chosen ranks of a recorded, current plan once and is expanded into one approval per call. A call with a never-auto effect (privilege escalation, credential use, persistence, data change, or exploit work no plan chose) needs a signed approval at every level unless the scope allows that effect by name ([scope.md](../scope.md#autonomy-and-never-auto-effects)). Signed-only calls are the exception: exploit class web work with the never-auto effect `data_change` or `credential_use`, such as ZAP's `active` profile, every replay of exploit class work, every `emulate` lane call that runs attack code on an emulation host, every exploit class profile of nuclei, today `default-logins`, `file-read` and `kev-verify`, every exploit class call of the sign-in walk, every exploit class call of a plan made from an adversary profile, and every capture class call run only on their own signed approval (per call or from a signed plan batch), and a disguised call, such as `web/stealth/crawl`, only on an approval typed for that one call, never from a plan or a plan batch; no standing approval, autonomy level or `allow_never_auto` entry covers them (`signed_only` in `policy/gate.rego`, [scope.md](../scope.md#autonomy-and-never-auto-effects)). Rule sets `web-1`, `ai-1` and `mcp-1` plan recon, the crawl and scan-class calls. `ai-2`, under a scope with a `steer` menu, and `verify-ai-1` also plan exploit-class work, PyRIT runs and the planted test document, and each such call needs an approval the gate accepts, like any other. `emulate-1`, `actor-1`, `infra-1` and `infra-2` also plan exploit-class calls, and each such call needs a signed approval, its own or a plan batch's. `web-2` also plans a read with two test accounts, and `web-3` a signed-in flow with one step left out: both sign in, so each such call needs a signed approval, its own or a plan batch's, whatever effects the scope allows. `re-1` and `re-2` plan analyze-class calls alone, on the artifacts a scope lists, and their tools run on `knight-re` alone. `all-1` plans the work of all of these but `verify-ai-1`, `re-1`, `re-2`, `infra-1`, `infra-2`, `emulate-1` and `actor-1` together, and eight more tools. The calls of five are recon or scan class: ZAP's `baseline`, the static API map, nuclei's `detect`, the four mcp-fuzz checks that need no token and nmap's scripts that only look. ZAP's `active` and `api` scans, and at a staging target smugglex, web-cache-vulnerability-scanner and the parameter finder, are exploit class work that can change data, so each such call needs a signed approval, its own or a plan batch's, whatever effects the scope allows.

### Profiles

Some tools have modes with different risk. Those tools carry a `profiles` map in the catalog, from profile name to class. The caller names the profile, the catalog decides its class, and the gate refuses an unknown profile or a missing one.

| Tool | Profile | Class |
|------|---------|-------|
| invoke-atomic | `run` | exploit |
| caldera-import | `import` | analyze |
| garak | `fixed-probes` | scan |
| garak | `harmful-content` | exploit |
| garak | `adaptive` | exploit |
| zap | `baseline` | scan |
| zap | `active` | exploit |
| zap | `api` | exploit |
| playwright | `browse` | scan |
| stealth | `crawl` | exploit |
| playwright | `workflow` | exploit |
| playwright | `variant` | exploit |
| jwt_tool | `offline` | analyze |
| jwt_tool | `live` | exploit |
| oidcflow | `flow` | exploit |
| nuclei | `detect` | scan |
| nuclei | `default-logins` | exploit |
| nuclei | `file-read` | exploit |
| nuclei | `kev-verify` | exploit |
| nuclei | `services` | scan |
| metasploit | `check` | exploit |
| scrapling | `fetch` | recon |
| agent-probe | `fingerprint` | recon |
| nmap-scripts | `look` | scan |
| nmap-scripts | `chosen` | scan |
| nmap-scripts | `fragile` | scan |
| nmap-scripts | `guest` | exploit |
| replay | `request` | verify |
| replay | `active` | verify |
| replay | `send` | exploit |
| replay | `race` | exploit |
| re-identify | `identify` | analyze |
| smugglex | `scan` | exploit |
| web-cache-vulnerability-scanner | `scan` | exploit |
| signin | `account` | verify |
| signin | `swap` | verify |
| signin | `swaplist` | verify |
| signin | `seed` | exploit |
| signin | `upgrade` | verify |
| api-map | `static` | recon |
| api-map | `browser` | scan |
| grpcurl | `list` | recon |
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
| param-finder | `guess` | exploit |
| graphql-cop | `checks` | scan |
| ffuf | `params` | exploit |
| confirm | `bearer` | exploit |
| ghidra | `export` | analyze |
| github-org | `settings` | analyze |
| github-org | `repositories` | analyze |
| prowler | `github` | scan |
| rea | `static` | analyze |
| rea | `unpack` | analyze |

Any other profile named on the lane pages is a proposal until it appears in this table and the catalog.

A tool missing from the catalog, without a class, or marked `status: proposed` or `status: retired` is refused. A lane can only call tools whose catalog entry lists that lane.

## Catalog coverage

The catalog has two kinds of entry that matter here. Tools with `status: current`, 46<!--fact:catalog_current--> of them, are ones the gate may allow: nmap, nmap-scripts, naabu, agent-probe, zap, playwright, scrapling, jwt_tool, garak, pyrit, canary-plant, mcp-scan, mcp-fuzz, mcp-call, invoke-atomic, caldera-import, nuclei, metasploit, tshark, zeek, replay, graphql-cop, sqlmap, smugglex, web-cache-vulnerability-scanner, param-finder, ffuf, grpcurl, signin, stealth, api-map, directory-paths, oidcflow, github-org, kubescape, re-identify, ghidra, rea, the osint sources crtsh, rdap, mail_posture, censys and shodan, and subfinder, s3scanner and dnsx, which each ask one listed service a call. `knight run` also needs a profile file in each of the tool's lanes. 81<!--fact:tool_profiles--> exist today, for nmap, nmap's look scripts (`look`, `chosen` and `fragile`) and its `guest` sign-in, naabu, the Scrapling `fetch` crawl, the ZAP `baseline`, `active` and `api` scans, the replay `request`, `active`, `send` and `race`, the Playwright `browse` job and signed-in `workflow` map and `variant`, the garak `fixed-probes` scan and `harmful-content` run, the canary-plant `plant` and `remove`, the mcp-scan `inspect` scan, the mcp-fuzz `definitions`, `authorization`, `protocol`, `audience` and `origin` runs, the mcp-call `call` and `call_token`, the invoke-atomic `run`, the caldera-import `import`, the PyRIT `red_teaming`, `crescendo`, `pair` and `suggest` attacks, the crtsh, rdap, mail_posture, censys and shodan lookups, subfinder's, S3Scanner's, dnsx's, the agent-probe `fingerprint`, the nuclei `detect`, `services`, `default-logins`, `file-read` and `kev-verify` runs, the jwt_tool `live` attack and `offline` key check, the `bearer` attempt of the proposed confirm tool, which the gate refuses and the run loop refuses before the gate while its profile names no credential delivery, the smugglex `scan`, the Web Cache Vulnerability Scanner `scan`, the param-finder `guess`, the tshark capture, the Zeek parse, the directory-paths reader, the oidcflow `flow`, the kubescape scan, the graphql-cop `checks`, the sqlmap `detect-risk1`, `detect-risk2` and `detect-risk3`, the ffuf `dir` and `params` runs, the grpcurl `list`, the signin `account`, `swap`, `swaplist`, `seed` and `upgrade`, the api-map `static` and `browser`, the second of which a Mac's knight-net refuses until this version's guard folder is measured there ([relay-guards.md](../relay-guards.md)), the stealth `crawl`, the re-identify `identify`, the ghidra `export` and the rea `static` and `unpack`, these four on `knight-re` alone, and the github-org `settings` and `repositories`, which the run loop refuses until Knight's vault signer stands. The other one<!--fact:catalog_grandfathered--> current tool has none and carries a `grandfathered` milestone in the catalog: metasploit M6. The gate allows it, and `knight run` refuses it, even once a profile file appears, until that milestone builds its lane and takes the key off. Tools with `status: proposed`, 12<!--fact:catalog_proposed--> of them, are documented and refused by the gate until they have a profile, a parser and tests: burp, testssl, schemathesis, confirm, bloodhound, stratus-red-team, cloudgoat, iam-vulnerable, zizmor, poutine, gato-x-enum and prowler. The cicd lane has only proposed tools, so the gate refuses every call in it today; the run loop refuses every call of the cloud-audit lane until Knight's vault signer stands; the emulate lane's two current tools are invoke-atomic and caldera-import. Tools named on these pages that appear in neither list (the BloodHound collectors, the paid products) are ideas only. Adding or promoting a tool follows [maintenance.md](../maintenance.md#attaching-a-tool): a catalog entry with its origin, a profile file per catalog profile, an image, a parser, a policy test, unit and live lab tests, and an update to the lane page here.

To check the gate and catalog together, run `opa test policy catalog`.

The catalog and the gate call the reverse engineering lane `re`. The lanes `cicd` and `cloud-audit` share one page.

## Rules that apply to every lane

- A job holds only typed parameters (references such as `asset#42` and enum values such as a port profile name). No model or rule writes a command line, uniform resource locator (URL), Internet Protocol (IP) address or script.
- Every tool profile has a fixed argument template. Values come only from typed references that resolve to in-scope targets.
- Raw output is hashed and stored before parsing. Parsers cap length and character set, and every parsed field carries a basis: observed, derived, inferred or unknown.
- Lane containers run as a non-root user (but the one capture profile's, root inside its container: [decision 0007](../decisions/0007-rootless-containers.md), the note of 2026-12-22) with a read-only root filesystem, all Linux capabilities dropped, a seccomp profile and memory, central processing unit (CPU) and process limits ([architecture.md](../architecture.md) section 24).
- No tool gets raw access to the network (`NET_RAW`) but the capture call, on a sensor the scope names. nmap and naabu open ordinary connections, so they send no raw packet: naabu asks UDP ports only when a person asks for it, and neither guesses the operating system ([architecture.md](../architecture.md) section 24).
- Profiles reference images by digest from a registry the operator controls, written `<registry>/knight-<tool>` on these pages, or from the upstream project's own registry, or name a folder in this repository that Knight builds locally and tags by the hash of its files (`build: crawler` for Scrapling, `build: nmap` and `build: naabu` for the scout lane). Knight does not publish images of third-party tools: publishing an image of nmap, jwt_tool, tshark or testssl.sh would be redistribution under their licenses, an open question listed in [known-gaps.md](../engineering/known-gaps.md).
- Knight never redistributes commercial tools. It has no adapter for a paid tool today.
- Prices on these pages come from the vendor's public page when these pages were written, and change often. Check the vendor before buying.
