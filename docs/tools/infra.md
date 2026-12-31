# infra lane

Status: nuclei's three profiles built (roadmap milestone M6): `knight run` runs a `detect`, `default-logins` or `kev-verify` call the gate allows, with the reviewed template sets the image carries; `nuclei_jsonl_v1` files each call's matches in its run record apart from assets, and each template that matched at an origin is a finding of the infra lane, which `knight verify` judges on three fresh calls of the same set; the advisor proposes none of them. The lab's infra profile holds three deliberately vulnerable targets for the sets and for Metasploit's check ([lab/infra/README.md](../../lab/infra/README.md)), and Knight's detect templates report only a reply of their own product, but for `knight-agent-mcp-endpoint`, which reports an OAuth protected resource, and an MCP server is one kind of those; no call has run a set of the image that carries them against the lab, and no lab service has answered one yet. What each sends to a target is in [SAFETY.md](../SAFETY.md). nuclei and Metasploit have `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)), which the gate reads, each with catalog profiles that set its class. Metasploit's profiles and its parser below are design and do not run yet, and so is each typed action below; nuclei's parsed fields are the record its parser writes.

The lane is meant for known weaknesses in network services: old versions with a published hole, default passwords, admin pages left open.

| Tool | What it is for | Risk class | Does it run? |
|------|----------------|------------|--------------|
| [nuclei](https://github.com/projectdiscovery/nuclei) | Tests a service against a library of known problems, thousands of them; Knight runs seven of its checks | `detect` is scan; `default-logins` and `kev-verify` are exploit | `detect` runs, and recognizes seven services. All three have a profile and a reviewed template set, so `knight run` runs a call the gate allows. No call has run against the lab yet |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) | Checks whether a known exploit would work | `check` is exploit | No: Knight has no profile for it |

Both are in the catalog, so the policy gate knows their risk class. A profile is the file that fixes a tool's image and its exact command. Without one there is nothing to run. [The roadmap](../roadmap.md) has the rest in milestone M6.

## nuclei `detect`

**What it asks.** Up to 14 GET requests to one address and one port: Grafana's two login pages, and one or two pages of each of Flowise, Langflow, n8n, Ollama, the MCP Inspector and a Model Context Protocol (MCP) endpoint. Each request comes from a template that a person has read and that stands in [containers/nuclei/templates/](../../containers/nuclei/README.md). nuclei's own library of templates is not in the image, and nuclei fetches nothing: no update, no new template, no call to a public server. Every request carries the name `knight-nuclei (authorized security test)`, so whoever watches the service can tell the test from an attack.

**How Knight runs it.** `knight tools install` builds nuclei 3.11.1 from its makers' Go source, each module held by its hash. The profile is [profiles/infra/nuclei.detect.yaml](../../profiles/infra/nuclei.detect.yaml): class `scan`, one port, the scope's rate, and no approval of its own inside a signed scope.

```sh
echo '{"engagement": "lab-001", "run_id": "n1", "lane": "infra", "tool": "nuclei", "profile": "detect", "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}' > nuclei.json
```

**What it records.** The run record's `nuclei_matches`, by the parser `nuclei_jsonl_v1`: for each match the template's id, its severity and its CVE and CWE ids as the template says them, and two hashes. No address, no page and no text of the target is kept there. `nuclei_requests` counts the requests sent and those with no answer, with `one_page` when every address but the front page got the same reply. One record with no template holds, under `answers`, how many replies of each status code each template drew.

**When it says less than it seems.**
- Some requests got no answer: the call is done and not whole, and says how many.
- None got an answer, or fewer were sent than the set holds: the call fails as inconclusive. It never reads as "nothing found".
- Every answer was a refusal (401, 403, 407 or 429) or a server's error: the call fails as turned away, with the numbers it got. A filter, a rate limit or a sign-in page in front does that, and so does a service that is down.
- Every check got an answer and nuclei names the status of none: the call fails as inconclusive. nuclei does that when it takes the replies for a firewall's.
- The answers to some templates are not known, or every address but the front page got one and the same reply: the call is done and not whole, and says which.
- A filter that gives its own page with a 200 and the front page alike still looks like a service that has none of the seven.
- Over https nuclei checks no certificate. A match then says what answered at the approved address and port, and does not prove whose server it is.

**What is not there yet.** No call has run a set against the lab. A match is a finding of the infra lane, which `knight verify` judges on three fresh calls and the report prints from `knight.report/19` on. The advisor never proposes the job.

## What Knight does today

The [scout lane](scout.md) finds open ports and asks each service for its name and version. A version in a banner is what the service says about itself. Linux distributions mend holes without changing that number, so an old version is a reason to look and no proof.

Your report has a section for what was not tested. A run with Knight alone did not test for known holes in network services, nuclei's `detect` included, since it names a product and proves no hole. Write that there, or test them yourself.

**Why this one.** It has the largest free, community-maintained check library, its templates are readable YAML, and each result includes a reproduction command, a curl command, which a match's record keeps by hash alone (none for a raw request's match, which nuclei writes none for). Greenbone OpenVAS (GNU General Public License v2 for the scanner) is the main free alternative [6]; it is heavier to run and better suited to authenticated host checks than to Hypertext Transfer Protocol (HTTP) services.

- **An exploit check can crash a service.** Have the owner's written yes for the exact host, and somebody to call.
- **Default password checks lock accounts.** Ask the client how many failed logins lock one, and stay below that number.
- **nuclei sends 150 requests a second unless you say otherwise.** Set a rate the target can bear.
- **Some nuclei templates call a public server to confirm a finding.** The `-ni` flag turns that off, so the client's data stays out of it.
- **Knight does not see what you do outside it.** Keep your own record of the commands and times.

| Profile | Class | What it runs |
|---------|-------|--------------|
| `detect` | scan | Detection templates only: the reviewed set holds Knight's six templates for the agent platforms and Grafana's detect template, each sending GET requests alone; no Common Vulnerabilities and Exposures (CVE), default-login or fuzzing templates |
| `default-logins` | exploit | Logs in with default credentials, which is T1078 Valid Accounts and can lock accounts |
| `kev-verify` | exploit | Templates for Known Exploited Vulnerabilities (KEV) entries that confirm a flaw by using it, which is exploitation (T1190): the reviewed set holds one, CVE-2021-43798's, which reads a fixed file through Grafana's plugin path, changes nothing and needs no out-of-band callback |

The two exploit-class profiles need a signed approval for the exact call or a batch approval over a plan. Nothing else runs them: no standing approval, autonomy level or `allow_never_auto` entry, since `default-logins` signs in and `kev-verify` reads a file of the target's server (`nuclei_exploit` in `policy/gate.rego`). The catalog tags `default-logins` with the never-auto effect `credential_use` too.

**Typed action and parsed fields.**

```yaml
action: nuclei.scan
in:
  profile: kev-verify             # catalog profile: detect (scan), default-logins or kev-verify (exploit)
  target_ref: asset#12            # an in-scope service from the inventory
  template_set: cves_high_kev     # enum mapped to a pinned template release and a tag filter; must fit the profile
out:                              # one record per match, as nuclei_jsonl_v1 writes it in nuclei_matches, then one summary
  template: CVE-2021-43798        # a template id of the call's own set; a match of any other fails the call
  severity: high                  # the severity and ids its template says; a line saying others is refused
  cve: [CVE-2021-43798]           # nuclei writes the ids in lower case; the record keeps them in upper case
  cwe: [CWE-22]
  matched_sha256: 5a7f...         # the URL matched at, by hash: no URL reaches the record
  command_sha256: null            # the curl command, by hash; null for a raw request's match, which has none
  basis: {record: derived}        # a matcher hit; the verifier must still reproduce it
  answers: null                   # on the summary, which names no template: the status codes nuclei's own requests drew, by template
```

### Metasploit Framework

**What it does.** Exploit modules with a separate `check` method that tests whether a target is vulnerable without exploiting it. `check` returns Safe, Detected, Appears (passive evidence such as a version), Vulnerable (active proof), Unknown or Unsupported [7]. Knight drives it through `msfrpcd`, the MessagePack Remote Procedure Call (RPC) service, which exposes calls such as `module.check` and `module.execute` [8]. BSD 3-Clause license; the master branch reports version 6.5.7-dev, and the latest tagged release is UNVERIFIED [9][10].

**Why this one.** It is the most widely used free exploit framework, with a stable module interface and an RPC service that avoids screen scraping a console. Standalone proof-of-concept scripts from the internet are not used: they are unreviewed code and break the fixed-argument rule.

**Gate class.** Set per profile in the catalog. The catalog lists one profile, `check`, and gives it class `exploit`, so even a check needs a signed approval for the exact call or a batch approval over a plan; for a planned call, a standing approval in the signed scope at autonomy level `standing` or `autonomous`, or level `autonomous` itself, also covers it. A scan-class check profile is possible, but `check` quality varies by module, so it is not proposed until each allowed module's check has been reviewed. Running a module (`module.execute`) needs its own profile, proposed as `execute` in class `exploit`; until that profile is in the catalog, the gate refuses it.

**Typed action and parsed fields.**

```yaml
action: metasploit.check
in:
  target_ref: asset#12
  profile: check                  # the only Metasploit profile in the catalog
  module_ref: module#17           # from the module list in the tool profile, never model text
  options_ref: options#17         # typed options fixed in the profile (RPORT, SSL, TARGETURI)
out:
  check_code: vulnerable          # appears gives basis inferred; vulnerable gives observed
  module: exploit/<path>          # resolved from module_ref
  rpc_job_id: 41
  basis: observed
```

Running `module.execute`, once the `execute` profile exists, follows the same shape, with an approval for the exact call. Allowed payloads are single-command payloads that run a canary command and exit (see safety notes). The gate sees no module or payload name. The harness hands it the module's family from the reviewed list, `containers/metasploit/allowlist.yaml`, and the gate refuses a `check` of a family the catalog does not list.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| nuclei | ProjectDiscovery Cloud | Hosted scanning, asset tracking and team features from nuclei's maintainer | Public: free tier, then $200, $400 or $800 per seat per month pay as you go; enterprise on request [11] | When the same team wants continuous scanning between engagements |
| nuclei | Nessus Professional | Large commercial plugin library and authenticated host checks | $4,790 for one year on the Tenable store, tax included [12] | For manual use only: Tenable's docs say the Nessus scanning application programming interface (API) may not be used to configure or launch scans outside its enterprise platforms [13], so Knight cannot drive it |
| Metasploit Framework | Metasploit Pro | Workflow automation, reporting and a Representational State Transfer (REST) API (v2) that needs a Pro license [14] | Quote only [15] | When a team already runs Rapid7 tools and wants the Pro API in its pipeline |
| Metasploit Framework | Core Impact (Fortra) | Commercial exploit library with vendor quality assurance | Not public; vendor pages did not load (UNVERIFIED) [16] | When an engagement requires vendor-supported exploits |

## Trade-offs

| Factor | Free (nuclei, Metasploit Framework) | Paid (ProjectDiscovery Cloud, Nessus Professional, Metasploit Pro, Core Impact) |
|--------|-----------------------------------|----------------------------------------------------------------------------------|
| Coverage | Community templates and modules; new CVE entries often land fast, quality varies | Vendor-curated content; Nessus is strong on authenticated checks |
| Accuracy | Matcher hits can be version guesses; Knight's verifier must reproduce | Vendor quality assurance, still not a substitute for verification |
| Automation API | Command line (nuclei) and MessagePack RPC (Metasploit) | ProjectDiscovery Cloud and Metasploit Pro have APIs [11][14]; Nessus Professional scan automation is not permitted [13] |
| License terms for automated use | MIT and BSD 3-Clause, no restriction on automated use | Per contract; read Tenable's API restriction before planning automation |
| Cost | Free | From $200 per seat per month to quote-only enterprise pricing |

## Swapping a tool

A tool profile is a YAML file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format.

```yaml
id: nuclei.cves_high_kev
tool: nuclei
lane: infra
profile: kev-verify                # the catalog gives this profile class exploit
image: <registry>/knight-nuclei@sha256:<digest>
version: "3.11.1"
templates: {release: "<pinned tag>", sha256: "<archive hash>"}
license: MIT
attack: [T1595.002]
inputs:
  target_ref: {type: asset_ref, required: true}
  template_set: {type: enum, values: [cves_high_kev]}   # detect and default-logins have their own profiles
argv: [nuclei, -u, "{target_url}", -t, "{template_dir}", -tags, "{template_set.tags}",
       -rl, "{limits.requests_per_second_per_target}", -jsonl, -silent,
       -iserver, "{canary_listener_url}", -itoken, "{canary_listener_token}", -duc]
template_policy: {protocols_denied: [code, headless, file], tags_denied: [dos, intrusive]}
forbidden_flags: [-update-templates, -code, -t-url]
timeout: 60m
parser: nuclei_jsonl_v1
evidence: [stdout_jsonl]
```

nuclei turns on its interactsh client by default, sends callbacks to public out-of-band servers, and checks for updates at start. The built wrapper turns both off (`-ni`, `-duc`), and the image's build refuses a template that names a callback address. The `-iserver` and `-itoken` flags in the sketch above are not used.

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only.
2. Pin the image and any content (templates, modules) by hash, and record version and license.
3. Write the parser with a recorded fixture, plus malformed and oversized fixtures it must reject.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [infra]`, `class` (or `profiles` when modes differ in risk), `status`, `license`, `upstream` and `last_reviewed`. A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`. For an exploit-class tool such as a Core Impact adapter, which is not in the catalog:

```rego
impact_call := object.union(recon, {"lane": "infra", "tool": "core-impact"})

test_core_impact_needs_signoff if not allowed(impact_call)

test_scout_may_not_run_core_impact if not allowed(object.union(impact_call, {"lane": "scout"}))

test_core_impact_class_is_exploit if data.catalog.tools["core-impact"].class == "exploit"
```

   Then add the matching approval test, following `test_exploit_with_signoff_allowed`.
6. Run `opa test policy catalog`. A lane whose tools have no policy test is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **Exploits can crash services.** Even a `check` can hang a fragile service. Exploit-class steps need a signed approval (for a planned Metasploit `check` alone, a standing approval or level `autonomous` set in the signed scope also covers it), run inside the engagement window, and stop on any sign of distress.
- **No implants, no persistence.** Command and control frameworks are out of scope ([roadmap.md](../roadmap.md)). Profiles allow only single-command payloads that write a canary value and exit. Staged interactive payloads, post-exploitation modules, persistence modules and denial of service (`auxiliary/dos/`) modules are not in any profile. The gate holds a `check` to the module families the catalog lists. The payload limits are a profile rule only, and become gate rules with tests before an `execute` profile ships. Any session that opens is closed and logged in the change log for cleanup.
- **Default logins lock accounts.** The `default-logins` profile authenticates to the target. It is exploit class and tries each credential pair of its set once, with no retry. Knight reads no lockout threshold, so a pair that fails counts toward any lockout the target keeps.
- **Template supply chain.** CVE-2024-43405 let a crafted template bypass nuclei's signature check and run code through code-protocol templates; it was fixed in 3.3.2 [17][18]. Knight pins nuclei and the template release by hash, denies code, headless and file protocol templates, and never updates templates during a run.
- **Out-of-band callbacks.** Some templates confirm blind bugs through a callback server. The wrapper runs nuclei with `-ni`, which starts no callback client, and the image's build refuses a template that names a callback address, so target data never reaches a callback service.
- **Rate limits.** nuclei defaults to 150 requests per second [5]. The profile replaces that with the scope's per-target limit.
- **A target that goes quiet.** nuclei on its own drops a host after 30 errors in a row, or after one refused connection, and says nothing, so a silent target would read as a clean one. The wrapper turns that off (`-nmhe`) and counts nuclei's own logs of requests (`-tlog`), one for each template, since nuclei runs once per template of the set, a second apart. When every request was answered, the call counts as whole on that score. When some got no answer, it ends done and not whole: its record holds the counts, section 7 of the report names the target as not fully tested with how many of its checks got no answer, and nothing reads it as clean. A block is an answer to that count, so section 7 also names a target that answered every request of a call but met one of a template that found nothing with a block, a redirect, an error or any status but a 2xx, 404, 405 or 410, counts the refusals and failures by status, and says "not tested behind the block" only when every request of those templates drew one. A 401 to `default-logins` is told apart: it is what a server that does not hold the default password answers, and the line says so, and that the status alone does not tell it from a block. One refused request is enough for the line, since it may be the one that would have matched. Such a call stays done and whole, unless every answer that is known is a refusal or a server's error: then it fails as turned away. A 401 to `default-logins` does not count as a refusal there. And a filter need not refuse: when every address `detect` asks for but the front page gets one and the same reply, a 2xx or a redirect that is not the front page's, the call is done and not whole, and section 7 says so, and that an application that draws its pages in the browser, or a site that sends every address to a sign-in, may do the same; it never calls that a block. The cost: a real Grafana answers 401 on some of the detect set's paths, so an ordinary target that asks for a sign-in gets that line too. The call fails, with a reason that opens with "inconclusive", when no request was answered, when fewer were sent than the set holds, or when the log could not be read. No percentage decides between these outcomes, and each keeps a match it made. The cost: a silent target is sent the whole set, at most 1300 requests for `kev-verify`, 14 for `detect` and 2 for `default-logins`, the same as one that answers, at the scope's rate.
- **RPC exposure.** `msfrpcd` listens on a network port with credentials [8]. It binds to loopback inside the lane container, its password is a per-run vault handle, and no other lane can reach it.
- **Hostile output.** Matched responses and extracted values are target data. nuclei writes no response into a line (`-or`), the wrapper takes out every extracted value but a version number and counts it (`knight-withheld`), so no key or token a template read reaches the stored output, the parser drops extracted values unread, and a match's record keeps the URL matched at and the curl command by hash alone, beside its template's id, severity and CVE and CWE ids, which it holds to what the template says. Each match becomes a finding, which `knight verify` judges.

## Sources

1. nuclei latest release: https://api.github.com/repos/projectdiscovery/nuclei/releases/latest
2. nuclei repository metadata: https://api.github.com/repos/projectdiscovery/nuclei
3. nuclei output fields: https://raw.githubusercontent.com/projectdiscovery/nuclei/dev/pkg/output/output.go
4. nuclei info fields: https://raw.githubusercontent.com/projectdiscovery/nuclei/dev/pkg/model/model.go
5. Running nuclei: https://docs.projectdiscovery.io/opensource/nuclei/running
6. Greenbone openvas-scanner repository metadata: https://api.github.com/repos/greenbone/openvas-scanner
7. Metasploit, how to write a check method: https://docs.metasploit.com/docs/development/developing-modules/guides/how-to-write-a-check-method.html
8. Metasploit MessagePack RPC: https://docs.metasploit.com/docs/using-metasploit/advanced/RPC/how-to-use-metasploit-messagepack-rpc.html
9. Metasploit Framework license: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/LICENSE
10. Metasploit Framework version file: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/lib/metasploit/framework/version.rb
11. ProjectDiscovery pricing: https://projectdiscovery.io/pricing
12. Tenable store: https://www.tenable.com/buy
13. Tenable Nessus API key documentation: https://docs.tenable.com/nessus/Content/GenerateAnAPIKey.htm
14. Metasploit Pro REST API: https://docs.rapid7.com/metasploit/rest-api/
15. Metasploit editions: https://www.rapid7.com/products/metasploit/download/editions/
16. Core Impact: https://www.coresecurity.com/products/core-impact
17. nuclei advisory GHSA-7h5p-mmpp-hgmm: https://github.com/projectdiscovery/nuclei/security/advisories/GHSA-7h5p-mmpp-hgmm
18. Wiz write-up of the signature bypass: https://www.wiz.io/blog/nuclei-signature-verification-bypass
