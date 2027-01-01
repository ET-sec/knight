# infra lane

**Knight runs five jobs in this lane, all nuclei's.** `detect` is some 4,300 checks that only look. They find open panels, wrong settings, files left open, products and versions, and those known holes that a plain read can show. The job signs in nowhere, changes nothing and runs no command. `services` does the same for what speaks no web page, such as a mail server, a file server or a database: 215 checks that greet a service and look at what it says. `default-logins` tries makers' default passwords, and `file-read` reads a harmless system file as proof of a hole; `kev-verify` is one check of `file-read` alone. Each call of these last three needs a signature of its own. A check that matched is a finding, which `knight verify` looks at again with three fresh calls and the report prints. They are tested with a stand-in for nuclei, and two services of the practice lab answered the whole `detect` list in CI on 2026-12-31 ([lab/infra/README.md](../../lab/infra/README.md) says which services wait for them). What each sends to a target is in [SAFETY.md](../SAFETY.md). The rest of the lane does not run, and this page says what to mind when you use those tools yourself.

The lane is meant for known weaknesses in network services: old versions with a published hole, default passwords, admin pages left open.

| Tool | What it is for | Risk class | Does it run? |
|------|----------------|------------|--------------|
| [nuclei](https://github.com/projectdiscovery/nuclei) | Tests a service against a library of known problems, some 14,000 of them; Knight runs some 4,500 that only look | `detect` and `services` are scan; `default-logins`, `file-read` and `kev-verify` are exploit | `detect` and `services` run, and the three others on a signed approval |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) | Checks whether a known exploit would work | `check` is exploit | No: Knight has no profile for it |

Both are in the catalog, so the policy gate knows their risk class. A profile is the file that fixes a tool's image and its exact command. Without one there is nothing to run. [The roadmap](../roadmap.md) has the rest in milestone M6.

## nuclei `detect`

**What it asks.** Up to some 5,600 requests, one after another, to one address and one port. Each check is a template, a small text file that says what to ask and what to look for. The image's build takes them from the makers' release, and Knight's screen, a program that reads each template before the image is built, lets in only those whose every request is a plain read. [The list](../../containers/nuclei/templates.lock) names each one by the SHA-256 of its bytes. No person has read them all. nuclei fetches nothing at run time: no update, no new template, no call to a public server. Every request carries the name `knight-nuclei (authorized security test)`, so whoever watches the service can tell the test from an attack.

**Which checks run.** The input `checks` says how severe a check must call itself: `all`, the default, or `low`, `medium`, `high` or `critical`, that word and up. It can also list checks by their ids, joined by commas, such as `checks: grafana-detect,knight-agent-ollama`; each must be one of the job's own list, and `knight approve` shows them before you sign. Knight hands them to the tool as one argument of at most 65,536 characters, room for some 3,500 of them; for more, ask by severity. The `services` job takes `all` alone, since its port picks its checks. Knight works the list out before the policy gate is asked and puts its hash on the command line. The image works it out again and refuses a call whose hash is another, so what was approved is what runs.

**How a match is looked at again.** A scan runs its whole list, some 5,600 requests for `detect`. `knight verify` then asks three times more, for the checks that matched at that address and no other, which is usually a few dozen requests in place of three long lists. Three matches confirm the finding. Three small calls that do not find it drop nothing: too few answers came back to tell a service that is gone from a site that shows every stranger one page. For a finding of `detect`, three calls with every check at least as severe follow, and only those can drop it. They follow in the same `knight verify`; in a campaign loop, which sets the time of each step before it starts, they follow in its next verify step. The other jobs' findings are never dropped by a call, so nothing more is sent for them. So the short calls save their requests while a match is still there; when it is gone, a run sends the three long calls too, as it always did, and a few dozen requests more. `knight verify --dry-run` says where they may follow.

**How fast it asks.** One request at a time, evenly spread, two a second fewer than the signed scope's rate, or half of a rate under four: after a slow answer nuclei sends two at once, and so the signed rate still holds. Below three a second one second can hold one request too many. Some checks follow a redirect, on the same host and port alone, whatever their makers wrote. Those run apart and slower, so that the redirects count too. A request and its redirects still go out one right behind the other, so below some ten requests a second one second can hold more than the rate, and the average holds. All of it takes a few minutes at 50 a second, about an hour at five, some three hours at two, and more than five hours at one.

**How Knight runs it.** `knight tools install` builds nuclei 3.11.1 from its makers' Go source, each module held by its hash. The profile is [profiles/infra/nuclei.detect.yaml](../../profiles/infra/nuclei.detect.yaml): class `scan`, one port, the scope's rate, and no approval of its own inside a signed scope.

```sh
echo '{"engagement": "lab-001", "run_id": "n1", "lane": "infra", "tool": "nuclei", "profile": "detect", "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}' > nuclei.json
```

**What it records.** The run record's `nuclei_matches`, by the parser `nuclei_jsonl_v1`: for each match the template's id, the name of its matcher when the list knows it, its severity and its CVE and CWE ids as the template says them, and two hashes. No address, no page and no text of the target is kept there. `nuclei_requests` says how many requests nuclei asked and lost, how many went out with the redirects among them (`sent`), how many checks were picked and reached, and why the run stopped when it stopped early. Its `answers` says how many answers bore each status code, so a run that was cut short still tells how many requests the target refused, and `unnamed` how many bore none. When every answer bore one and the run was whole or matched something, one record with no template holds the same counts, under `answers`.

**When it says less than it seems.**
- Some requests got no answer: the call is done and not whole, and says how many.
- The site sends http on to https: a call reaches one port, so nuclei cannot follow, and such checks count as not answered. Ask the https port with a call of its own. Before Knight takes such a site for a silent one it asks the front page itself, once for every 20 such requests; the record counts those as `looks`.
- The target stops answering: after 20 requests in a row with no answer Knight ends the run. It keeps every match, the call is done and not whole, and it says after how many checks it stopped. The stored output names each check that never ran. A call out of time does the same.
- None got an answer: the call fails as inconclusive. It never reads as "nothing found".
- Every answer was a refusal (401, 403, 407 or 429) or a server's error: the call fails as turned away, with the numbers it got. One that listed its checks by their ids is done all the same when one of them matched, since some checks look for a refusal. A filter, a rate limit or a sign-in page in front does that, and so does a service that is down.
- nuclei guesses that a firewall gave a reply, which can be wrong, or every address but the front page got one and the same reply: the call is done and not whole, and says which.
- A filter that gives its own page with a 200 and the front page alike still looks like a service that has none of what the checks look for.
- A match says that nuclei's check matched. It proves nothing, and the product named is what the target says of itself.
- Over https nuclei checks no certificate. A match then says what answered at the approved address and port, and does not prove whose server it is.
- A service on port 80 that sends every visitor on to https gets few checks: the redirect leaves the approved port, and the guard drops it. Run the job on 443.

## nuclei `services`

**What it asks.** One port that speaks no web request. A call runs the checks whose makers wrote them for that port, and two that ask any: 110 for a file server on port 21, 14 for Secure Shell (SSH) on 22, 9 for a mail server on 25, a handful for most others. Each opens a connection, sends nothing or one short greeting, and looks at what comes back. A person has read every greeting. None completes a sign-in, writes or changes anything. Most ask for a name or a version. Two read a little more: the names of Kafka's topics, and one value of a Modbus controller.

**What to know.**
- Most checks tell a product or a version. Some tell a known hole by the version alone, so a fixed copy that keeps its old number still matches.
- On a port the makers did not expect, such as a file server on 2100, only the two written for any port run.
- The count is of the times nuclei tried to talk. A service that opens and says nothing counts as asked. A finding of this set is never dropped by itself, since such an answer has no status; look again before you reject it.
- Controllers of machines and buildings are among the ports it knows (102, 502, 1911, 44818). The greetings only ask who the device is, but an old one can stumble over any stranger. Ask its owner first. `knight plan` proposes no call to one of their ports; you start it yourself.
- The check of PostgreSQL knocks as a user called `nuclei` with no password. It gets no further, and the server's log shows a failed sign-in.
- Any port is asked by `java-rmi-detect` and `weblogic-iiop-detect`. A printer on port 9100 prints what those two send.
- Certificates are not checked: for each one nuclei calls an address the certificate names, and Knight does not let a target choose a host to call.

## nuclei `default-logins`, `file-read` and `kev-verify`

All three are attacks, class `exploit`. No autonomy level, no standing approval and no `allow_never_auto` entry covers them: a call runs only on a signed approval, its own or its plan's. The approval binds the sum of the picked templates, so it covers one written list. The command, the pace, the early end and what is recorded are as for `detect`, and so is the input `checks`.

**`default-logins`** holds 25 checks, 49 requests in all. Each sends the user names and passwords a product ships with to that product's sign-in page, 16 pairs at most.
- **What it can do to a target.** A pair that works opens a session, and the service may log it or tell its owner. A wrong one counts as a failed sign-in: a service that locks an account after a few can lock it, `admin` above all. Ask the owner first, and do not run it twice in a row: nothing in Knight holds it to one run, and a second signed call sends the same pairs again.
- A 401 says that a pair does not work, so here it is an answer and no refusal.
- The matched pair is in the stored output, inside the curl command nuclei prints. The record keeps its hash alone, and with so few public pairs the hash tells a reader which one it was.

**`file-read`** holds 255 checks, 1,586 requests in all, 1,300 of them from one check that tries a list of plugin names. Each asks for `/etc/passwd` or `win.ini` through a known hole and looks for that file's own words.
- **What it can do to a target.** It reads, and changes nothing. A weak server hands out the file: account names, no passwords. A shield in front may see the address and block the tester.
- No line of the file leaves the container.

**`kev-verify`** is one check of `file-read` alone, the one for CVE-2021-43798 in Grafana, up to 1,300 requests. Pick it when that hole is the question, and `file-read` for all of them. Both find the same finding.

**What has run.** On 2026-12-31 the live tests ran nuclei's `detect` list against the lab in CI (`tests/live/test_nuclei_live.py`), and the M6 exit test made one match a verified finding by three signed calls (`tests/live/test_m6_exit.py`). `default-logins` ran there as the call that must match nothing. The `services` and `file-read` runs have met no lab service. A match is a finding of the infra lane, which `knight verify` judges on three fresh calls and the report prints from `knight.report/19` on. The advisor never proposes the job.

## What Knight does today

The [scout lane](scout.md) finds open ports and asks each service for its name and version. A version in a banner is what the service says about itself. Linux distributions mend holes without changing that number, so an old version is a reason to look and no proof.

Your report has a section for what was not tested. A run with Knight alone tested for few known holes in network services: nuclei's `detect` holds only those that a plain read can show and that hand out no secret as far as its author's words, its matcher, its address or a person's look tell, and `file-read` those that hand out a system file. Write that there, or test them yourself.

**Why this one.** It has the largest free, community-maintained check library, its templates are readable YAML, and each result includes a reproduction command, a curl command, which a match's record keeps by hash alone (none for a raw request's match, which nuclei writes none for). Greenbone OpenVAS (GNU General Public License v2 for the scanner) is the main free alternative [6]; it is heavier to run and better suited to authenticated host checks than to Hypertext Transfer Protocol (HTTP) services.

- **An exploit check can crash a service.** Have the owner's written yes for the exact host, and somebody to call.
- **Default password checks lock accounts.** Ask the client how many failed logins lock one, and stay below that number.
- **nuclei sends 150 requests a second unless you say otherwise.** Set a rate the target can bear.
- **Some nuclei templates call a public server to confirm a finding.** The `-ni` flag turns that off, so the client's data stays out of it.
- **Knight does not see what you do outside it.** Keep your own record of the commands and times.

| Profile | Class | What it runs |
|---------|-------|--------------|
| `detect` | scan | Some 4,300 templates that only look, Knight's six for the agent platforms among them, each sending plain reads alone; those for a Common Vulnerabilities and Exposures (CVE) entry only where a plain read shows the hole, and no default-login or fuzzing template |
| `services` | scan | 215 checks that greet a service which speaks no web request, at one port, and look at what it says; none completes a sign-in or sends more than a greeting |
| `default-logins` | exploit | Logs in with default credentials, which is T1078 Valid Accounts and can lock accounts |
| `file-read` | exploit | Reads a harmless system file through a known hole, which is exploitation (T1190): 255 templates, CVE-2021-43798's for Grafana among them, that change nothing and need no out-of-band callback |
| `kev-verify` | exploit | The one template of `file-read` for CVE-2021-43798, which Known Exploited Vulnerabilities (KEV) lists |

The three exploit-class profiles need a signed approval for the exact call or a batch approval over a plan. Nothing else runs them: no standing approval, autonomy level or `allow_never_auto` entry, since `default-logins` signs in and `file-read` and `kev-verify` read a file of the target's server (`nuclei_exploit` in `policy/gate.rego`). The catalog tags `default-logins` with the never-auto effect `credential_use` too.

**Typed action and parsed fields.**

```yaml
action: nuclei.scan
in:
  profile: file-read              # catalog profile: detect or services (scan), default-logins, file-read or kev-verify (exploit)
  target_ref: asset#12            # an in-scope service from the inventory
  checks: high                    # how severe a template of the set must call itself, that word and up, or ids of templates joined by commas; all by default
out:                              # one record per match, as nuclei_jsonl_v1 writes it in nuclei_matches, then one summary
  template: CVE-2021-43798        # a template id of the call's own set; a match of any other fails the call
  severity: high                  # the severity and ids its template says; a line saying others is refused
  cve: [CVE-2021-43798]           # nuclei writes the ids in lower case; the record keeps them in upper case
  cwe: [CWE-22]
  matched_sha256: 5a7f...         # the URL matched at, by hash: no URL reaches the record
  command_sha256: null            # the curl command, by hash; null for a raw request's match, which has none
  basis: {record: derived}        # a matcher hit; the verifier must still reproduce it
  answers: null                   # on the summary, which names no template: how many answers bore each status code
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
| nuclei | ProjectDiscovery Cloud | Hosted scanning, asset tracking and team features from nuclei's maintainer | Public: free tier, then $200, $400 or $800 per user per month pay as you go; enterprise on request [11] | When the same team wants continuous scanning between engagements |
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
| Cost | Free | From $200 per user per month to quote-only enterprise pricing |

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
- **A target that goes quiet.** nuclei on its own drops a host after 30 errors in a row, or after one refused connection, and says nothing, so a silent target would read as a clean one. The wrapper turns that off (`-nmhe`) and counts nuclei's own log of requests (`-tlog`) and the replies nuclei stores. After 20 requests in a row with no answer it ends the run and keeps every match. When some requests got no answer, or some checks never ran, the call ends done and not whole: its record holds the counts, section 7 of the report names the target as not fully tested, and nothing reads it as clean. A block is an answer to that count, so section 7 also names a target that gave any status but a 2xx, 404, 405 or 410 and counts the refusals and failures by status. The statuses of a run are counted together, so the line cannot say which check met a refusal, and one refused request is enough for it, since it may be the one that would have matched. A 401 to `default-logins` is told apart: it is what a server that does not hold the default password answers, and the status alone does not tell that from a block. When every answer is a refusal or a server's error, the call fails as turned away. And a filter need not refuse: when every address but the front page gets one and the same reply, a 2xx or a redirect that is not the front page's, the call is done and not whole, and section 7 says so. An application that draws its pages in the browser, or a site that sends every address to a sign-in, may do the same, so the line never calls that a block. The cost: an ordinary site that redirects one address or asks for a sign-in on another gets the line too. The call fails, with a reason that opens with "inconclusive", when no request was answered, when more ran than its list holds, or when the log could not be read. No percentage decides between these outcomes, and each keeps a match it made.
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
