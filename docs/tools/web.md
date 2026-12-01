# web lane

Status: Scrapling `fetch`, ZAP `baseline` and Knight's own replay `request` built and tested; the other tools are design. ZAP, Playwright, Scrapling and replay have `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)), which the gate reads. Burp, schemathesis, graphql-cop, grpcurl, sqlmap and ffuf are listed as `proposed`, so the gate refuses them. The Scrapling crawl runs today through `knight run`: profile [profiles/web/scrapling.fetch.yaml](../../profiles/web/scrapling.fetch.yaml), image built from [crawler/](../../crawler/README.md), parser `scrapling_crawl_v1` in [src/knight/parse.py](../../src/knight/parse.py), and `knight pages <engagement> <run_id>` for what it found. The ZAP baseline runs the same way: profile [profiles/web/zap.baseline.yaml](../../profiles/web/zap.baseline.yaml), image built from [zap/](../../zap/README.md), parser `zap_json_v1`, and `knight findings <engagement>` for the candidate findings it gave ([decision 0019](../decisions/0019-finding-record.md)). `knight verify <engagement>` replays the request of each candidate the criteria table can judge with the replay tool and records a verdict for it ([Free verification: replay](#free-verification-replay)). ZAP's `active` profile and Playwright are planned (roadmap milestone M3) and do not run yet.

## What this lane tests

The web lane tests web applications and the application programming interfaces (APIs) behind them: Representational State Transfer (REST) APIs with OpenAPI specs, GraphQL, gRPC, single-page apps that build pages in the browser, and logged-in flows. Access control is the main target: Knight logs in as each test account in the scope and replays each role's requests as every other role to find broken object and function level authorization. Test cases follow the Open Worldwide Application Security Project (OWASP) Web Security Testing Guide and API Security Top 10.

Coverage maps to MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) tactics TA0043 Reconnaissance (T1595.002 Vulnerability Scanning, T1595.003 Wordlist Scanning), TA0001 Initial Access (T1190 Exploit Public-Facing Application), TA0006 Credential Access (T1539 Steal Web Session Cookie) and TA0009 Collection (T1213 Data from Information Repositories, for data exposed across roles).

## Default tools

### ZAP

**What it does.** Spidering, passive scanning and active scanning of web apps and APIs. Version 2.17.0, the one Knight pins, is the current stable release, under the Apache 2.0 license; since September 2024 it is branded "ZAP by Checkmarx", with Checkmarx employing the project leaders and the project staying open source [1][2][3]. It has a REST API that needs a key for actions, and an Automation Framework driven by one YAML Ain't Markup Language (YAML) file [4][5]. Packaged Docker scans include baseline (spider plus passive checks, no attacks), full (spider plus active scan) and API (active scan from an OpenAPI or GraphQL definition) [5]. Each alert in the JavaScript Object Notation (JSON) report has `pluginid`, `alert`, `riskcode`, `confidence`, `uri`, `method`, `param`, `attack`, `evidence`, `cweid` and `wascid` [6].

**Why this one.** Among the free scanners reviewed, it is the only one with an active scan engine, an API and a stable report format, and it is maintained by paid core developers. Burp Suite Community Edition has no scanner [7]. Nikto and wapiti are narrower.

**Gate class.** Set per profile in the catalog. ZAP's own docs warn that active scanning "is an attack on those targets" [8]. The `baseline` profile (spider plus passive checks) is class `scan` and runs without approval. The packaged full and API scans run under the `active` profile, class `exploit`, because they send attack payloads and can change data; each needs a signed approval for the exact call or a batch approval over a plan; for a planned call, a standing approval in the signed scope at autonomy level `standing` or `autonomous`, or level `autonomous` itself, also covers it. The catalog tags `active` with the never-auto effect `data_change`, so it still needs a signature at every level unless the scope allows `data_change` by name.

**What runs today: the `baseline` profile.** [profiles/web/zap.baseline.yaml](../../profiles/web/zap.baseline.yaml) runs ZAP 2.17.0 in an image Knight builds from [zap/](../../zap/Dockerfile). The base is ZAP's own image pinned by the digest of its multi-platform index, which lists `linux/amd64` and `linux/arm64`, so the same line builds on an Apple Silicon Mac and on an x86 CI runner. The entrypoint is Knight's wrapper, [zap/baseline.py](../../zap/baseline.py), so no shell runs. At build time [zap/harden.py](../../zap/harden.py) keeps two allow lists and removes everything else. The first is eleven<!--fact:zap_addons--> add-on files, each pinned by SHA-256: the spider, the passive scanner and its rules, the reports add-on and what they depend on. Every other add-on goes, among them the active scan rules, the fuzzer, the OpenAPI, SOAP, GraphQL and Postman importers, automation, requester and retest, the AJAX spider, browsers and script runners. The importers matter most: their spider parsers read any API definition a page links to and call every operation in it, with POST, PUT and DELETE, on any server the definition names, and ZAP's protected mode does not stop them. The second is the programs ZAP needs: `java` with the JRE's own `jspawnhelper` and `jexec`, `python3`, and Knight's two scripts. Every other program anywhere on the filesystem goes, so no shell, other interpreter, compiler, package manager or network tool is left; so do the compilers' folders, the pip-installed packages (the AWS command line among them), Firefox and the Webswing desktop. A second build step fails the build if anything outside either list is left, an add-on file does not match its pin, or an add-on declares an active scan rule; both lists were checked on linux/arm64 and linux/amd64. The call home add-on stays because ZAP will not start without it; `-silent` turns it off and the egress guard drops anything it would send. No add-on in the image holds an active scan rule or imports an API definition.

| Input | Type | Default | Meaning |
|-------|------|---------|---------|
| `scheme` | enum: `http`, `https` | `http` | Picks the argument template (`mode_input`) |
| `port` | port, 1 to 65535 | 80 | The one port scanned |
| `spider_minutes` | whole number, 1 to 10<!--fact:zap_spider_minutes_max--> | 2 | How long the spider may run |
| `max_depth` | whole number, 1 to 10<!--fact:zap_depth_max--> | 5 | How many links deep the spider follows |

How a scan runs:

- The target is the call's target, which the gate approved; there is no URL input. The wrapper writes a hosts file that maps that name to the address the gate approved and hands it to Java (`jdk.net.hosts.file`), so ZAP sends the in-scope name as the `Host` header and resolves nothing else. The egress guard opens the address the gate approved on this one TCP port only (the profile is `single_port` in the catalog), and drops every other address, every other port and DNS.
- ZAP runs in protected mode with one context holding only this origin. Its API listens on the loopback address with a key made for the run.
- A ZAP rate limit rule holds requests to the scope's `limits.requests_per_second_per_target`, capped at 10<!--fact:zap_rate_cap--> a second whatever the scope says. If ZAP does not keep the rule, nothing is scanned. Before ZAP starts, the wrapper sends one `GET /` of its own, outside ZAP's rate rule, and it reaches the target even when ZAP will not take the rule; the bullet on the wrapper's own `GET /` below says how it is sent.
- The spider reads `robots.txt` and `sitemap.xml`, follows links and GET forms, and never submits a form with POST, so the baseline sends only GET and HEAD requests, to this one origin. The lab test `test_a_hostile_target_gets_only_get_and_head_on_the_approved_port` holds it to that against a target that offers an OpenAPI definition and a WSDL whose operations PUT, POST and DELETE on its own port and another, a POST form, a redirect and a link to the other port. A GET can still change state on a target built to let it; that is the target's weakness to report, and a baseline never sends anything else. It identifies itself as `knight-zap (authorized security test)`.
- Before ZAP starts, the wrapper sends one `GET /` of its own to the approved address on the one port, through the same egress guard, with the origin's own `Host` header. For `https` it speaks Transport Layer Security (TLS) to the address with the origin's name as Server Name Indication (SNI) and no certificate check, as ZAP's own requests do: certificate trust is not the scan's job. A target that sends no HTTP status line back ends the call here, and ZAP never starts.
- After the spider, the wrapper waits up to five minutes for the passive scanner, then prints ZAP's traditional JSON report on standard output and a one-line summary (the wrapper's own request and its answer, spider progress, whether the spider stopped at its time limit, the origin's history entries by kind, passive backlog) on standard error. Both are stored as evidence.
- A scan that reaches nothing fails with exit 4 and prints no report. A scan counts as reached only when the target answered the wrapper's own `GET /` with an HTTP status line and ZAP's history for the origin holds at least one reply ZAP marks as sent: history type `TYPE_SPIDER`, a status code from 100 to 599, none of the three phrases ZAP writes itself for a request it could not send, and a non-zero timestamp. Any status counts, 404, 500, 301 and 302 included. A reply whose status line holds one of those phrases anywhere is judged made up, so a target that copies `HTTP/1.1 400 ZAP IO Error` into its own status line, and answers only that way, reads as unreached and its call fails with exit 4. The wrapper reads the origin's history from its first entry, at most 500 entries, and judges and counts only those, the summary's `read`. Every other history entry never fails the scan; it is counted and named in the summary by its kind: `never_sent`, `made_up_after_failure`, `made_up`, `unknown`, or `oversized` for an entry whose answer alone, with its bodies, is over the 16 MiB cap on one of ZAP's answers, which is counted and never judged. Up to 20 unknown entries are named by type and status line, and the rest are counted. Knight records exit 4 as a failed call: the run record and the call's chain entry carry the reason `tool exited with 4`, and the report's section 7 lists the call under its target only as `failure tool_exit; class tool`, the same words it gives exit 2 and exit 3, so the report alone cannot tell a target the scan never reached from a scan error. That reason gives the number alone, so [LIMITATIONS.md](../../LIMITATIONS.md#known-gaps) says what it means until a later change words it. Exit 3 is a scan error, and exit 2 an argument out of range.
- The passive rule "ZAP is Out of Date" (10116) is off, because it describes the scanner, not the target.
- Container: non-root user 65534, every capability dropped, read-only root and no new privileges, with a memory limit of 2,048 MB, a limit of 512 processes and a timeout of 25<!--fact:zap_timeout_minutes--> minutes. ZAP needs a writable home for its configuration and session database, so this profile asks for a 512<!--fact:zap_tmp_mb--> MB in-memory `/tmp` (`tmp_mb`), still `noexec`, which counts against the memory limit; the Java heap is capped at 1 GB.

**What it records.** The parser `zap_json_v1` gives one record per alert instance: plugin id, alert reference, name, risk and confidence as ZAP reported them, CWE and WASC ids, scheme, host, port, path, method, parameter, attack and evidence. It never reads ZAP's HTML fields (description, solution, reference, other information), so no record holds markup. Every text field is stripped of control and format characters and capped at 256<!--fact:field_cap--> characters; each path is percent-encoded into printable ASCII, cut at 1,024<!--fact:zap_path_cap--> characters and marked when cut. A URL that is not plain HTTP or HTTPS, carries a user name or password, or names a host that is not a DNS name or an IP address refuses the whole report, as does any code out of range or field of the wrong type, or more than 5,000<!--fact:zap_alert_cap--> instances. A report about any origin other than the call's own (its target or approved address, on the scheme and port its typed inputs gave) is not used, and `knight findings` checks every alert against the scheme and port the run record says the call used.

**WebSocket captures (fixtures only).** `zap_websocket_v1` reads a WebSocket capture in Knight's own envelope: a JSON object holding exactly `channels`, `messages` and `alerts`, each a list, with every payload as base64 of the frame's raw bytes. The envelope is the contract the wrapper of the ZAP WebSocket profile is to fill from ZAP's API, so the parser does not read ZAP's own WebSocket output. One record per message, then one per alert, goes to the run record field `frames`, each with the channel's scheme (`ws` or `wss`), host, port and path without its query or any parameter of a path segment (`;jsessionid=...`), whose loss sets `path_truncated`. A message keeps its opcode and Knight's own word for it (a capture's `readableOpcode` is never read), its direction, its time in whole milliseconds, and its payload's SHA-256 and length, never the payload. An alert keeps the plugin id, name, risk, confidence and evidence, cleaned and capped as `zap_json_v1` does. An opcode other than a whole number from 0 to 15, a control frame payload past 125 bytes, a key the envelope does not name, a cap passed, or a reference to a channel or a message the capture does not hold refuses the whole capture in fixed words. Its injection corpus family is `websocket`. No profile names it yet, so it reads only the hand-built fixtures under `tests/fixtures/websocket/`. run.py refuses the field until its part adds a branch (`src/knight/run.py` `REFUSED_FIELDS`), so a call through this parser fails as `unrouted_field`.

**Findings.** `knight findings <engagement> [--status candidate] [--json]` turns the alerts in run records the audit chain vouches for into candidate findings ([decision 0019](../decisions/0019-finding-record.md), [schemas/finding.schema.json](../../schemas/finding.schema.json)). Each has a stable id, its sources (run, chain entry, record and evidence hashes), the CWE, the OWASP Top 10 2021 categories that list that CWE, and the ZAP plugin id. The id covers the parameter name as the parser cleaned it, so two parameter names that differ only by characters the parser strips (control, format and other invisible characters) give one finding. `knight verify` moves a candidate to `verified` or `dropped` on the replies of an independent replay, or leaves it a candidate with the reason ([Free verification: replay](#free-verification-replay)).

A baseline of the lab:

```sh
echo '{"engagement":"lab-001","run_id":"z1","lane":"web","tool":"zap","profile":"baseline","target":"juice-shop.lab.test","inputs":{"scheme":"http","port":3000,"spider_minutes":1,"max_depth":3}}' > /tmp/zap.json
knight run --scope /tmp/lab.yaml --pub /tmp/operator.pub --call /tmp/zap.json
knight findings lab-001
```

The live lab test (`test_a_real_baseline_of_the_lab_gives_candidate_findings`) gave 15 alert instances and 15 candidate findings in 33 to 37 seconds on an Apple Silicon Mac: Content Security Policy header not set (medium), cross-domain misconfiguration (medium, CWE-264, A01:2021) and modern web application (informational).

**The `active` profile (design).** The typed action below is the design for the active profile and is not built. The catalog lists `active` under `planned_profiles`, so it has no profile file and `knight run` refuses it even with an approval.

```yaml
action: zap.scan
in:
  target_ref: asset#20
  profile: active                 # catalog profile: baseline (scan) or active (exploit)
  plan: api                       # enum: baseline, api, full; api and full need profile active
  spec_ref: artifact#4            # OpenAPI file supplied in the scope, stored by hash
  account_ref: account#2          # optional, a vault handle for a test login
out:                              # one record per alert instance
  plugin_id: 40018
  alert: SQL Injection
  risk: high                      # from riskcode
  confidence: medium
  uri_ref: url#301
  method: POST
  param: id
  cwe: 89
  wasc: 19
  evidence_sha256: 0b9c...
  basis: derived                  # scanner verdict; the verifier must reproduce
```

### Playwright

**What it does.** Drives headless Chromium for pages and flows that need a real browser: single-page apps, logins with redirects and multi-factor prompts, and bugs in the Document Object Model (DOM). Version 1.64.0, Apache 2.0 license [9][10]. It records Hypertext Transfer Protocol (HTTP) Archive (HAR) files and execution traces [11][12].

**Why this one.** It is free, supports every major browser engine, records the evidence formats Knight needs, and is driven from Python. Selenium also works but has no built-in tracing or HAR capture.

**Gate class.** `scan`.

**Typed action and parsed fields.** Only typed actions exist: `open(url_ref)`, `login(account_ref)`, `click(selector_ref)`, `fill(field_ref, value_ref)`, `capture()` ([architecture.md](../architecture.md) section 10).

```yaml
action: playwright.role_replay
in:
  request_ref: request#77         # a request captured while logged in as account#1
  as_account_ref: account#3       # replay it as a lower-privilege role
out:
  original_status: 200
  replay_status: 200
  body_similarity: 0.98           # derived; a high value suggests broken access control
  har_sha256: 7d41...
  screenshot_sha256: c2e0...
  basis: observed
```

**The HAR parser (fixtures only).** `playwright_har_v1` in [src/knight/parse.py](../../src/knight/parse.py) reads a HAR 1.x log a browser writes, one record per entry, into the run record field `exchanges`. Each record holds the method, the scheme, host, port and path of the request URL, percent-encoded and without any parameter of a path segment, where a server may put a session id (`;jsessionid=...`), whose loss sets `path_truncated`, the distinct names of its query and never a value (a segment with no `=`, such as a token passed as the whole query, is left out and sets `query_truncated`), the status, every header's name, a value only for a response's first `content-type`, `server` and `x-powered-by`, the media type, a `Location` joined to the request URL without its query or a segment parameter, the start time, the time in whole milliseconds, and the SHA-256 and length of each body the capture embeds, request and response, but never the body. Cookies, query values, fragments, user information, the server's address, keys that start with an underscore, comments, pages, the creator and timings are never read. A cap passed, a wrong type or a request URL that is not plain HTTP or HTTPS refuses the whole capture in fixed words. Its injection corpus family is `har`. No profile names it yet, so it reads only the fixtures under `tests/fixtures/har/`, which are recorded-style and built by hand; the M3b browser profile is to feed it. run.py refuses the field until its part adds a branch (`src/knight/run.py` `REFUSED_FIELDS`), so a call through this parser fails as `unrouted_field`. The trace Playwright records is a zip in a format internal to Playwright, holding page snapshots and screenshots: Knight is to store it whole as evidence by its hash, and no parser reads it.

### Scrapling

**What it does.** Crawls one web origin and records what each page is: status, content type, the Server and X-Powered-By headers, redirect target, title, forms and scripts. Knight runs the HTTP fetcher and spider of Scrapling, a Python web scraping library by D4Vinci under the BSD-3-Clause license, version 0.5.1<!--fact:scrapling_version--> [26][27]. The crawl itself is Knight's own script, [crawler/crawl.py](../../crawler/crawl.py), which drives Scrapling inside an image Knight builds. No browser is installed in that image.

**Why this one.** It gives a fetcher, a spider with link following, and backoff on slow or refusing sites in one library, under a permissive license, and the same library has a browser fetcher and a stealth fetcher for the planned profiles. ZAP's spider is planned too, but it comes with the ZAP daemon and its API; a small crawl that only maps pages does not need either.

**Gate class.** `recon`, through the `fetch` profile. The catalog lists only `fetch`, so the gate refuses a call with no profile or with any other profile (gate tests `test_scrapling_fetch_is_recon_and_runs`, `test_scrapling_needs_a_profile`, `test_scrapling_has_no_stealth_profile_yet`, `test_scrapling_stays_in_the_web_lane`). ATT&CK techniques in the profile: T1594 Search Victim-Owned Websites and T1592 Gather Victim Host Information.

**Inputs.** Every input is typed in the profile and checked before anything runs:

| Input | Type | Default | Meaning |
|-------|------|---------|---------|
| `scheme` | enum: `http`, `https` | `http` | Picks the argument template (`mode_input`) |
| `port` | port, 1 to 65535 | 80 | The one port the crawl uses |
| `max_pages` | int, 5<!--fact:max_pages_min--> to 500<!--fact:page_cap--> | 50<!--fact:max_pages_default--> | Requests the crawl may send, seeds included; at least 5 so robots.txt, sitemap.xml, security.txt and the home page always fit. Blocked answers (429, 503) are not retried, so no request falls outside the budget |

The rate comes from the scope's `limits.requests_per_second_per_target`, never from the call. When the scope sets no limit the harness passes 50<!--fact:default_rate-->, and the crawler caps any rate at 10<!--fact:crawler_rate_cap--> requests a second, so a scope with no limits crawls at 10 a second. A crawl of the lab:

```sh
echo '{"engagement":"lab-001","run_id":"w1","lane":"web","tool":"scrapling","profile":"fetch","target":"juice-shop.lab.test","inputs":{"scheme":"http","port":3000,"max_pages":30}}' > /tmp/crawl.json
knight run --scope /tmp/lab.yaml --pub /tmp/operator.pub --call /tmp/crawl.json
knight pages lab-001 w1
```

**What it records.** The crawler prints one JSON Lines record per page and a closing summary. A page record says `truncated: true` when its body was cut at the 4 MB cap or was still arriving at the 20 second request timeout; the parser refuses a `truncated` that is not true or false. The parser `scrapling_crawl_v1` keeps these fields by name, cleans and caps each, and refuses the whole output if anything is the wrong type, a path is not an absolute printable path with one leading slash and no backslash, a list is longer than 64<!--fact:list_cap--> items, the output holds more than 500<!--fact:page_cap--> pages, or the summary is missing, its page count is not an integer, or it counts a different number of pages. A `location`, form action or script source is kept only when it stays on the origin (no scheme and no host); any other value is dropped. The records go to `pages` in the run record, each with the in-scope target name added, and `knight pages <engagement> <run_id> [--json]` lists them, reading only the run records that engagement's audit chain names (`src/knight/records.py`) and refusing one whose hash or evidence no longer matches.

**A crawl that reaches nothing.** The crawl reached its target when at least one seed got any HTTP status: a 404, 500, 429 or 503 counts as much as a 200, so a site with one page and no links is reached. A seed that fails to connect, is reset or times out before a status line counts for nothing. The seeds go out one at a time, `/robots.txt`, `/sitemap.xml` and `/.well-known/security.txt` before `/`, so the links robots.txt and sitemap.xml name are queued before the home page's links can fill the request budget. Three timeouts in a row stop the crawl only once every seed has been sent, so a site that stalls on its discovery files is still asked for `/`, at the cost of one more request timeout, 20 seconds at most. Only the crawl's own deadline can stop it before every seed is sent. When no seed got a status, the crawler prints its summary with `"reached": false`, writes `no seed got an HTTP status: the target was not reached` to stderr and exits 4, so the call fails: Knight records a failed call whose reason reads `tool exited with 4`, parses no pages and keeps the stdout and the stderr as the call's evidence. The reason does not say what the exit means in words yet; from the crawler, exit 4 means only that no seed got an HTTP status. When a seed did get one, the summary says `"reached": true` and the crawl exits 0 with the same records as before, so a site whose seeds all answered 429 or 503 is a done call with 0 pages, since it answered. Exit 4 is the crawler's own error exit (`tool_exit` in the run record), so it counts toward the two failures after which `web.first-crawl` proposes that origin no more.

**Into the graph and the plan.** Rule `web.first-crawl` (rule set `web-1`) plans one crawl of each open TCP port where nmap found HTTP or HTTPS by probing, with `max_pages` 50, and never again once a crawl of that scheme and port has finished; at most 16 crawls of one target go in one plan, and the rest wait for the next. A crawl of one origin that failed twice for a reason the target caused (the crawler's own error exit, or output the parser refused) is not proposed again, and the plan lists it under skipped with what counted; run it by hand to retry. Docker's own exit codes 125 to 127 for a container that never started or whose State could not be read (or a framed call), Knight's output cap, a kill at Knight's timeout, a parser its sandbox stopped (`sandbox_violation`), a call its egress proxy stopped (`egress_proxy`) and a harness error never count. A crawl costs 4 in `[planner.cost]` (`web/scrapling/http` and `web/scrapling/https` in [config/knight.toml](../../config/knight.toml)), so on equal priority it runs after a `top1000` sweep ([how-knight-decides.md](../how-knight-decides.md#built-today)). A finished crawl's pages become facts in the attack graph: a web app node for the origin, one page node per path (at most 500 per web app across all its crawls, the rest counted), and the technologies the Server and X-Powered-By headers name, each `inferred` ([architecture.md](../architecture.md#7-attack-graph)). No ID holds page text, the graph refuses a crawl record whose pages break the parser's shape, and no page field is ever a rule input: the rule reads nmap's services, the jobs done and the crawls that failed, never a page. The advisor sees a crawled web app as counts and its header technologies as untrusted text. `knight graph <engagement>` prints each web app with its pages under it. In the lab, a plan made after the service scan proposed `web/scrapling/http/juice-shop.lab.test/3000` at rank 2; the crawl found 30 pages, and the next plan held only the wider sweep.

```yaml
action: scrapling.fetch
in:
  target_ref: asset#12
  scheme: http
  port: 3000
  max_pages: 30
out:                              # one record per page
  path: /ftp
  status: 200                     # basis: observed
  content_type: text/html; charset=utf-8
  server: null
  location: null                  # the Location header of a redirect
  title: listing directory /ftp
  forms: []                       # each: action, method (get, post, put, patch, delete or other), input names
  scripts: []                     # script src values
```

In the live lab test the crawl found Juice Shop's exposed `/ftp` directory listing and a KeePass database file inside it, `/ftp/incident-support.kdbx`, which the test asserts by path (`test_real_crawl_of_the_lab_finds_the_exposed_ftp_folder`).

**Safety limits.**

- One origin per call: the address the gate approved, on one port, with the in-scope name sent as the `Host` header. The crawler refuses to queue a URL with another scheme, address or port, a URL with a user name or password in it, a port that does not parse, or a path that starts with `//` or holds a backslash. The egress guard opens only the approved address on that one TCP port (the `fetch` profile is `single_port` in the catalog), and drops every other address, every other port and Domain Name System (DNS) queries too.
- Seeds are `/`, `/robots.txt`, `/sitemap.xml` and `/.well-known/security.txt`. It follows links, script sources, `Location` headers, and the `Allow`, `Disallow` and `Sitemap` lines of `robots.txt` and the entries of `sitemap.xml`, only on the same origin. It reads at most 256<!--fact:crawler_links_per_page--> links from one page. It does not follow redirects on its own.
- `max_pages` caps requests, not only records: the seeds and every queued URL together never exceed it.
- Output is capped at 8<!--fact:crawler_output_cap_mb--> MB in all. When the next record would pass the cap, the crawl records nothing more and queues nothing more. Every field has control and format characters stripped before it is capped at 256<!--fact:field_cap--> characters.
- Compressed responses are allowed, because asking for uncompressed bodies broke real servers (Juice Shop sent a compressed directory listing anyway, with a length that no longer matched). Every body is read through a cap: the crawler keeps at most 4 megabytes (MB) of each decoded response and stops that transfer past it, so a compressed body that inflates to gigabytes (a gzip bomb) ends one request, never the crawl. That page is recorded with `truncated: true`, its fields read from the first 4 MB, and its links are not followed. A page still arriving when curl's 20 second request timeout fires is recorded the same way, and a request that fails for any other reason (a reset connection) is not recorded; the crawl goes on with the rest. The crawl also keeps its own deadline, 60 seconds before the profile's 900 second timeout, which the profile passes as `--timeout` so the two cannot drift: past the deadline, or after 3 timeouts in a row once every seed has been sent, it starts no new request, lets the one in flight finish and prints its summary with the pages it has. A site that answers one byte a second therefore ends a crawl early with a summary, instead of running into Knight's timeout, which kills the container and loses every page. Before this cap, one such body on any path, `/robots.txt` included, ran the crawler out of its 512 MB and lost every page.
- No browser and no disguise: the client does not impersonate a browser's network fingerprint, and the User-Agent reads `knight-crawler (authorized security test)`, so the client can match the traffic to their own logs.
- One request at a time, at the scope's rate (50<!--fact:default_rate--> when the scope sets none), capped at 10<!--fact:crawler_rate_cap--> requests a second. Scrapling's AutoThrottle slows the crawl when the site answers slowly, and any answer outside 2xx (a redirect, 401, 403 or 404 included) doubles the delay, or uses its Retry-After header in place of the doubling, capped at 5 seconds, until 2xx answers bring it down again. Only a 429 or 503 answer that arrives in full counts as the site pushing back: the crawl neither retries nor records that page and moves on. A 401, 403 or 404 is an answer, and the page is recorded.
- The crawler does not verify Transport Layer Security (TLS) certificates, because lab and client test hosts often use self-signed certificates. The connection still goes only to the approved address.
- HTTPS limitation: the crawler connects to the address and sends the in-scope name only in the `Host` header, with no Server Name Indication (SNI) in the TLS handshake. A server that hosts several sites on one address may answer with its default site and certificate. HTTPS crawls of shared hosts are not supported yet.
- The container gets the hardening every Knight tool gets (non-root user, read-only root, no capabilities), and the profile sets 512<!--fact:crawler_memory_mb--> MB of memory, 128<!--fact:crawler_pids--> processes and a 15<!--fact:crawler_timeout_minutes--> minute timeout. There is no shell in the image: the build removes `sh`, `bash`, `dash` and `rbash`, and removes pip as both a command and a package, and ensurepip with the pip wheel it bundles, after the install, and the build fails if any is left (`test_the_crawler_image_has_no_shell_and_no_pip`, and the live `test_each_built_python_image_has_no_shell_no_pip_no_ensurepip_and_no_pip_wheel`).

**Origin and wrapper.** `origin: third_party` with `upstream: https://github.com/D4Vinci/Scrapling`. Knight's own code around it is the `crawler/` folder (`wrapper: crawler/` in the catalog): the crawl script, the Dockerfile and the lock file. The base image is pinned by digest, Scrapling and every dependency by version and hash, and the image is tagged `knight-crawler:<first 16 hexadecimal characters of the folder hash>`, with the full hash in the image label `knight.src`, so any change builds a new image. `knight tools build` builds it ahead of the first call. The image is built from `scrapling[fetchers]`, which also installs the playwright and patchright Python packages and their Node.js drivers, but no browser binaries.

**What is planned.** A `browser` profile with Scrapling's browser fetcher, and a `stealth` profile for disguised traffic against an in-scope target, at exploit class so it needs an approval or the scope's autonomy level. Neither is in the catalog, so the gate refuses both today. Proxy rotation, the Scrapling Model Context Protocol (MCP) server, stealth against sites outside the scope, Completely Automated Public Turing test to tell Computers and Humans Apart (CAPTCHA) solving services and crawl checkpoints stay out, for the reasons in [red-armory.md](../red-armory.md).

### Burp Suite Professional (optional, paid)

Burp Suite Professional is commercial software, and its license bars automated and pipeline use. Knight never drives it and never ships it. The catalog lists `burp` as `proposed` (class `verify`), so the gate refuses it. An operator who owns a license can confirm a finding by hand in Burp and attach the exported request and response as evidence; an import adapter for that is proposed. Automated use needs Burp Suite DAST under its own license. Pricing and license limits are under "Paid alternatives".

### Free verification: replay

**What it does.** `replay` is Knight's own client ([replay/replay.py](../../replay/replay.py), standard library only, in an image built from `replay/` with pip, ensurepip and every shell removed). For one candidate finding it resends the GET or HEAD request ZAP's baseline observed three<!--fact:replay_sends--> times, one second apart, to the one address and port the gate approved, and prints each reply. `knight verify` makes those sends as three calls of the tool that send once each, so each send is its own `call` entry in the audit chain. `knight verify` judges the replies against the criteria table, [catalog/verification.yaml](../../catalog/verification.yaml), with the judge in [src/knight/verify/web.py](../../src/knight/verify/web.py). The replay is the second tool [decision 0019](../decisions/0019-finding-record.md) asks for: it is not the scanner that made the finding, and it never judges anything itself.

**Gate class.** `verify`, tool id `replay`, profile `request` ([profiles/web/replay.request.yaml](../../profiles/web/replay.request.yaml)), one port per call (`single_port`). A replay's class is the higher of verify and the class of the work that found the finding. The harness names that work in the call's `replay_of`, from the finding the audit chain vouches for, and discards any value a caller wrote; the gate allows a replay only of recon or scan work (`replay_ok` in [policy/gate.rego](../../policy/gate.rego), tests in `policy/gate_replay_test.rego`). A replay of exploit class work, such as a finding from ZAP's `active` profile, is refused until M3b.

**Inputs.** `finding` (the id of a candidate the chain vouches for), `scheme` (`http` or `https`, default `http`), `port`, `sends` (how many times the call sends, 1 to 3, default 3) and `ordinal` (which of a request's calls this is, 1 to 3, default 1). A call above ordinal 1 waits the one second gap before its one send, so three calls of one send stay spaced as one call of three sends spaces them, and the ordinal gives each of the three calls its own argument hash. The call never carries a method, a path or a Host header. The harness takes the method and path from the finding (`findings.request`), builds the Host header from the call's target, with `:port` when the port is not the scheme's default, and fills them into slots only it fills, so the argument hash binds the path. It refuses the call, before any send, when the finding is not a candidate the chain vouches for, when ZAP's baseline did not find it, when it was seen with a method other than GET or HEAD, when it was seen on a scheme or port other than the call's, when its host is not the call's target, when the parser cut its path, and when its path or parameter holds a loot placeholder.

**What it sends.** The request line, then exactly `Host`, `User-Agent: knight-replay (authorized security test)`, `Accept: */*` and `Connection: close`: no cookie, no body, and no redirect followed. The path must be in origin form (one leading slash, printable ASCII only, no backslash and no `#`), or the tool exits before any connection. The tool also takes the call's target and exits before any connection when the Host header names neither that target, as the gate spells it, nor the approved address. HTTPS sets Server Name Indication to the Host header's name, or sends none when the Host header is an address, and checks the certificate and that name, or the address, against the bundle `--trust` names; https with no `--trust` exits before any connection, and the tool never turns the check off. The profile opts in to Knight's egress proxy (its `proxy` map), so the call carries `--proxy` and `--trust` and the tool dials only the proxy on loopback, which forwards to the approved address on the call's port. For https it opens a `CONNECT` tunnel to the Host header's name and port, and `--trust` is the call's trust file, which holds the call's own authority and nothing else. For http it writes the request line in absolute form, which the proxy sends on in origin form, and the request hash is taken over the origin form, as the target receives it. The run checks that every request the proxy framed is the one built for the call. Each send is cut at 20<!--fact:replay_send_seconds--> seconds however slowly the target answers, and keeps at most 1<!--fact:replay_body_cap_mib--> mebibyte (MiB) of the reply.

**What it records.** The parser `replay_v1` writes one record per send into the run record's `responses`: `send`, `request_sha256` (the SHA-256 of the request as the target receives it, in origin form, which is the bytes written except for an http request line in absolute form; a send whose hash differs from the request the harness built fails the call, and no reply is kept), `status`, `headers` as lowercase name and value pairs with the value kept, cleaned, only for the header names the table reads and only when it is at most 256<!--fact:field_cap--> characters, and null for every other header and for a longer value, which the judge reads as a value it cannot judge, never as a miss, `body_sha256`, `body_bytes`, `body_truncated`, `markers` (which of the table's fixed body strings the body holds), `started`, `error` and `basis` (`observed`). The body itself never enters the record; the raw output stays in the evidence store.

**The criteria table.** One row per ZAP rule, each checked on 2026-10-29 against ZAP's passive scan rules add-on, release 76, and again on 2026-11-02 against release 77, the release `zap/harden.py` pins now, in which the source, help and messages of the six rules are the same; release 77 adds rule 20020, which the table does not list (`catalog/verification.yaml` says how to check the rows when the add-on moves). A reply meets a row when it meets every criterion of it:

| ZAP rule | Alert judged | A reply meets the row when |
|----------|--------------|----------------------------|
| 10038 Content Security Policy (CSP) header not set | `10038-1` | the status is 2xx and no `Content-Security-Policy` header came back |
| 10098 Cross-domain misconfiguration | `10098` | `Access-Control-Allow-Origin` is exactly `*` |
| 10021 X-Content-Type-Options header missing | `10021`, only when ZAP gave no evidence | no `X-Content-Type-Options` header came back |
| 10035 Strict-Transport-Security header not set | `10035-1`, on HTTPS only | no `Strict-Transport-Security` header came back |
| 10036 Server leaks version information via `Server` | `10036-2` | a `Server` value holds a digit |
| 10037 Server leaks information via `X-Powered-By` | `10037` | an `X-Powered-By` header came back |

The SHA-256 of the table goes into every verdict, so a verdict names the rules it was judged by. The repo checker fails a row without a positive and a negative fixture in `tests/fixtures/replay/`, a criterion kind outside the finding schema, and a pattern that does not compile. Knight reads the table on first use, so a table that does not load stops `knight verify`, the parsing of a replay's output and the reading of a verdict judged on replies, each with the table's problem as the reason, and every other command, `knight halt` included, keeps working.

**Verdicts.** A finding is `reproduced` when all three<!--fact:replay_sends--> replies arrived and each meets its row, `not_reproduced` when they all arrived and none meets it, and `inconclusive` otherwise: a send that failed, a reply that did not arrive, replies that disagree, a truncated body the row needs, or any of the request's three calls refused, failed, halted or never made. So an HTTPS finding on a host whose certificate does not verify (self-signed, expired or for another name) replays as `inconclusive`: the egress proxy refuses that certificate as `certificate` and sends nothing upstream, and each call fails as `proxy_unsent` ([LIMITATIONS.md](../../LIMITATIONS.md#known-gaps)). The judge joins the replies of the three calls in chain order and judges them as it judges one call of three sends (`verify.web.judge_replays`), so no verdict comes from fewer than three finished calls, and no fourth call replaces one that did not finish. `knight verify` appends one chain entry per finding: `finding_replayed` moves it to `verified`, `finding_dropped` to `dropped`, and `finding_replay_inconclusive` moves nothing. Each verdict entry carries `replay_entries`, every call entry of the request that reached the chain, in chain order, and `replay_entry`, the last of them; for an inconclusive verdict on a call that did not finish, `replay_entry` is the first such call, and the verdict gives its reasons and failure word. When that call never reached the chain, `replay_entry` is None, and `replay_entries` names only the calls that did, which may be none. `knight findings` reads a verdict written before `replay_entries` existed through its `replay_entry` alone, as before. `knight findings` judges every verdict again as it reads the chain, fills `reproduce` and `verification` from the verdict that moved the finding, and stops on a verdict that does not hold. `knight verify` writes no verdict on a replay when a ZAP scan of the finding's target, on any port, finished after the first of the request's replay calls, since that scan may have reported the finding again; the finding stays a candidate for the next run, printed as `unrecorded`. On read, a verdict whose first replay entry is older than a source the finding had moves nothing. A dropped finding reopens as a candidate when a later scan reports it again, and the next `knight verify` replays it. `knight audit attempts` lists the verdicts beside the calls.

**Not replayable.** A finding is skipped, with its reason and no chain entry, when its rule has no row (the cookie flag rules 10010, 10011 and 10054, anti-clickjacking 10020, 10109 and the other informational rules, and every rule the table does not list), when its alert is a variant the row does not judge, when it was seen on a scheme the row does not judge or with a method other than GET or HEAD, when the parser cut its path, when its path is not in origin form, and when its path or parameter holds a loot placeholder. These stay candidates.

**Running it.** Three calls of one send cover every finding at one request (scheme, port, method, path and host). `knight verify` runs them in two passes through the dispatcher: ordinal 1 of every request first, then ordinals 2 and 3 only for the requests whose first call finished. A request the gate refuses is refused once, so it counts once toward the dispatcher's injection pause, and a request whose first call failed or halted sends nothing more. One guard decides whether the second pass starts, and reads in this order: the engagement was halted during the first pass; the run id is paused in the audit chain, because the first pass's run credential was revoked or the injection pause stopped it; a first call reached a flagged decoy and stopped its lane; the first pass reported a pause; or a first call was refused in a way the run credential counts, read from its `call` entry with its marks as a renewal reads it, so a refusal marked as a plan claim, a run stop or an untested family holds nothing. Each pass keeps its own lane stops, its own count of refusals and its own run credential, so a second pass would forget them, and on a halted engagement it would only issue a credential the halt then refuses. When the guard holds, each request whose first call finished gets an inconclusive verdict that names the first condition that held as why its second call was not made. Each pass issues its own run credential, so a run with a second pass writes one more `credential_issue` entry to the chain. `--dry-run` prints one `call` line per request, which stands for its three calls, and each skipped finding with its reason, and writes nothing:

```sh
knight verify lab-001 --scope /tmp/lab.yaml --pub /tmp/operator.pub --run-id v1 --dry-run
knight verify lab-001 --scope /tmp/lab.yaml --pub /tmp/operator.pub --run-id v1
knight findings lab-001 --status verified
```

`knight verify` refuses while the engagement is halted or claimed work from a plan is still running. It exits 0 when every finding it replayed got a verdict that is not inconclusive; 1 when any finding is inconclusive or no verdict could be recorded for it (printed as `unrecorded`, with no chain entry, so `knight audit attempts` lists no verdict for it); 2 when it refused before any call; and 3 when the engagement was halted during the run. `knight plan --estimate` counts a replay call's requests from its `sends` input, so one request counts three<!--fact:replay_sends--> requests whether it is one call of three sends or three calls of one; no planner proposes a replay call yet, so no estimate shows one today. `knight lab up --verify` adds the lab's flip service, `flip.lab.test`, which leaves out the Content-Security-Policy header only on each path's first reply, so the live exit test (`tests/test_m3_exit.py`) can show a finding the target showed once being dropped. `knight lab up --tls` adds the lab's TLS responder, `tls.lab.test` on port 443, under a certificate the lab makes at that start ([lab/lure](../../lab/lure/README.md#the-tls-responder)); on the lab network the egress proxy trusts that certificate upstream, and no lane does.

### schemathesis

**What it does.** Generates test requests from an OpenAPI or GraphQL schema and reports server errors and schema violations, each saved with a curl command to reproduce it. Version 4.31.0, MIT license [13][14][15].

**Why this one.** Property-based input generation finds crashes and validation gaps that a scanner's fixed payloads miss. RESTler is the main free alternative and needs more setup.

**Gate class.** `scan`. It is in the catalog as `proposed`, so the gate refuses it until it is promoted.

**Typed action and parsed fields.** In: `target_ref`, `spec_ref`, `methods` (enum: `safe_only`, `all`). Out per failure: `operation` (method and path template), `check` (for example `not_a_server_error`), `status`, `reproduce_sha256`, `basis: observed`.

### graphql-cop and grpcurl

graphql-cop runs 12 checks for common GraphQL misconfigurations, such as introspection left on and batching, and prints curl reproductions; MIT license [16]. Class `scan`. grpcurl lists and calls gRPC services through server reflection; MIT license [17]. Class `recon`, limited to `list` and `describe` so it cannot call methods. Both are in the catalog as `proposed`.

### smugglex and the Web Cache Vulnerability Scanner

smugglex checks for request smuggling, and the Web Cache Vulnerability Scanner, `web-cache-vulnerability-scanner` in the catalog, checks for cache poisoning and cache deception; both are in the catalog as `proposed`, class `exploit`, so the gate refuses them, and neither has a profile or an image yet. Each carries `staging_only` in the catalog, because smuggling can poison other users' requests on a shared front end and a poisoned cache serves real users, so once promoted it will run only against a target the signed scope marks staging under `environments` ([How targets match](../scope.md#how-targets-match)).

### sqlmap

**What it does.** Finds and exploits Structured Query Language (SQL) injection in a web app's parameters, cookies and headers. Once it has an injection point it can fingerprint the database, list its users, privileges and password hashes, read its schema and dump its tables, run SQL of its own, read and write files on the database host, and run commands there. Its license is the GNU General Public License version 2 or later, `GPL-2.0-or-later` in the catalog, "with the clarifications and exceptions described" in its license file, which reads a program that runs sqlmap and parses its results as a derived work; its authors sell alternative licenses [28][29]. Counsel is to confirm how that applies to Knight before any sqlmap profile ships, and the catalog notes carry that to-do.

**Gate class.** It is in the catalog as `proposed`, so the gate refuses it, and no profile, image or pin exists yet. Every catalog profile sends injection payloads, so every one is classed `exploit` and carries `data_change` among its never-auto effects, as ZAP's `active` profile does: no scan-class path sends a payload. The detection profiles are the three test depths of sqlmap's `--risk` option, `detect-risk1` (`data_change`), `detect-risk2` (`data_change`) and `detect-risk3` (`data_change`); the third adds payloads built on `OR`, which can change rows. Every other flag that picks a mode in sqlmap's Target and Techniques groups, its enumeration and takeover groups and its tests for injection other than SQL, with its crawl, form search and parameter hunt, is classed now with its effects and listed under `planned_profiles`, so `knight run` refuses it until it has a profile file of its own; `-u`, the call's own URL, is every profile's, and the flags that only narrow a mode or say how to connect pick no profile:

- `enum-fingerprint` (`data_change`): `--fingerprint`, `--banner`, `--current-user`, `--current-db`, `--hostname`, `--is-dba`, `--audit`, `--links` and `--proof`, which proves an injection point by reading the banner, the current database or the current user through it.
- `enum-users` (`data_change`): `--users`, `--privileges` and `--roles`.
- `enum-passwords` (`data_change`): `--passwords`.
- `enum-schema` (`data_change`): `--dbs`, `--tables`, `--columns`, `--schema`, `--count`, `--comments`, `--statements`, `--procs`, `--common-tables` and `--common-columns`.
- `dump` (`data_change`): `--all`, which runs every enumeration and dumps every table, `--dump`, `--dump-all` and `--search`.
- `sql-query` (`privilege_escalation`, `persistence`, `data_change`): `--sql-query`, `--sql-shell` and `--sql-file`, which run any statement they are given, stacked queries included, so one can grant a role or create a user, or add a trigger, a procedure or a job that stays.
- `file-read` (`data_change`): `--file-read` and `--common-files`.
- `file-write` (`persistence`, `data_change`): `--file-write` and `--file-dest`.
- `os-cmd` (`persistence`, `data_change`): `--os-cmd`, `--os-shell`, `--udf-inject`, `--shared-lib` and `--cleanup`, which drops the functions and tables sqlmap made in the database.
- `os-pwn` (`privilege_escalation`, `credential_use`, `persistence`, `data_change`): `--os-pwn`, `--os-smbrelay` and `--os-bof`.
- `priv-esc` (`privilege_escalation`, `data_change`): `--priv-esc`.
- `registry` (`persistence`, `data_change`): `--reg-read`, `--reg-add` and `--reg-del`.
- `detect-nonsql` (`data_change`): the tests for injection other than SQL, `--graphql`, `--ldap`, `--nosql`, `--xpath`, `--ssti`, `--xslt`, `--xxe`, `--hql`, `--sparql` and `--odata`, with `--oob-server` for blind external entity tests. Each sends payloads as the SQL tests do.
- `jwt-audit` (`credential_use`, `data_change`): `--jwt`, which audits the JSON Web Token a request carries, replays forged copies of it to see which the server accepts, and tries SQL injection in its header and claims.
- `direct` (`credential_use`, `data_change`): `-d`, which connects to the database itself, past the web app, with the user and password its connection string holds.
- `crawl` (`data_change`): `--crawl`, `--forms` and `--mine-params`, which crawl from the call's URL, test the forms they find and hunt for parameters no page links; each target they find is held to the call's origin.
- `target-file` (`data_change`): `-l`, `-m`, `-r` and `--openapi`, which read targets from a proxy log, a file of URLs, a saved request or an OpenAPI description; each target is held to the call's origin.
- `second-order` (`data_change`): `--second-url` and `--second-req`, which read a test's result from another page; that page is held to the call's origin.

The flags no profile may set, which each sqlmap profile file is to list as forbidden, are `-g`, which searches Google for targets no scope approved, `-c`, which loads any option from a file, `--dns-domain`, which sends data out through a domain name server the run does not own, and `--eval`, `--preprocess`, `--postprocess` and `--auth-refresh`, which run code or a script. A profile may set `--safe-url`, `--safe-req` and `--csrf-url`, which send requests to a URL of their own, only to a URL on the call's origin.

**The parser (recordings only).** `sqlmap_json_v1` in [src/knight/parse.py](../../src/knight/parse.py) reads one JSON object holding the two replies of sqlmap's application programming interface server (`sqlmapapi.py`) for one task: `data`, the reply to `/scan/<id>/data`, and `options`, the reply to `/option/<id>/list`. It writes one record per parameter and technique of each `TECHNIQUES` entry to the run record field `injections`: the URL from the `TARGET` entry before it (a scan over several targets, as `--forms`, `--crawl` or a bulk file gives, writes a `TARGET` entry and then a `TECHNIQUES` entry for each, and a `TECHNIQUES` entry with no `TARGET` before it is refused) with `url_truncated`, the place, the parameter, the technique, its title, the payload with its spaces as sent (cut at 256<!--fact:field_cap--> characters, which sets `payload_truncated`), the database sqlmap named (`null` when it named none, never the one the options asked for; a test that fits two databases, such as the stacked queries tests for Microsoft SQL Server and Sybase, names both as a list, which the record keeps joined with `/` as sqlmap prints it), and `tested_level` and `tested_risk` from the options, which say how deep the run tested and are not a severity. It writes no risk or confidence, since sqlmap gives none and confirming a finding is the verify class's work. A reply that does not report success or lists an error, options without a whole level and risk, a value of the wrong kind, and more (parameter, technique) pairs than the parser's cap (`MAX_INJECTIONS` in parse.py, sized so the widest answer stays under the sandbox's wire cap) refuse the whole output; a scan that found nothing gives no records. Its injection corpus family is `exploits`. The run loop routes the field and holds every record's URL to the call's origin, so a URL that names another origin fails the whole call as `foreign_origins`. No profile names the parser yet, so it reads only the recordings under `tests/fixtures/sqlmap/`, made against the lab's Juice Shop. The hit is the search parameter `q`, found once sqlmap was given the boundary (prefix `'))`, suffix `--`). The miss is the parameter `x` on `/rest/languages`, where sqlmap found nothing, and its reply reads the same as a clean target's would. On the lab, sqlmap at level 1 with no boundary also reported nothing on `q`, which was seen and not recorded. So a run that reports nothing may only have tried too little, and the wrapper still to be written is to say which boundary and level each run tried.

### ffuf

**What it does.** A web fuzzer that puts each word of a list in place of `FUZZ` in a request and reports the replies that pass its filters. Knight's use for it is content discovery: guessing the paths an origin serves but does not link. Massachusetts Institute of Technology (MIT) License [30][31].

**Gate class.** It is in the catalog as `proposed`, so the gate refuses it, and no profile, image or pin exists yet. Its one catalog profile, `dir`, guesses directories and files on one origin and is classed `exploit`, so every call needs a signed approval. ffuf's other modes (virtual host, parameter and request body fuzzing) have no catalog profile yet, and the gate refuses a call that names a profile the catalog does not class.

**The parser (recordings only).** `ffuf_json_v1` in [src/knight/parse.py](../../src/knight/parse.py) reads the file ffuf writes with `-of json`, `{commandline, config, results, time}`, and writes one record per result to the run record field `paths`: the URL, the word ffuf put in place of `FUZZ`, the status, the reply's length in bytes, words and lines, its content type and redirect target (`null` where ffuf wrote an empty string), and `calibrated`, ffuf's own `config.autocalibration`. A URL or redirect target longer than 1024<!--fact:zap_path_cap--> characters refuses the output, so the parser cuts neither and writes `url_truncated` and `redirect_location_truncated` as false; the loot scrub sets each when a handle, longer than the session value it replaces, pushes that URL past the cap and it is cut there, and does the same for sqlmap's `url_truncated`. Output that does not give `autocalibration` as true or false, a value of the wrong kind, or more results than the parser's cap (`MAX_PATHS` in parse.py) refuses the whole output; `commandline`, `time` and every other key are never read. ffuf's JSON Lines on standard output (`-json`) encode each word in base64 and are not what the parser reads. Its injection corpus family is `content_discovery`. The run loop routes the field and holds every record's URL to the call's origin, as it does for sqlmap; a redirect target is the target's word about where it sends a client and is kept as said. No profile names the parser yet, so it reads only the recordings under `tests/fixtures/ffuf/`, made against the lab's Juice Shop. They show why `calibrated` matters: Juice Shop answers 200 with its single-page app for any path, so an unfiltered run reads every guess as a found path, and a run with auto calibration (`-ac`) filters those out. A run that matches nothing writes nothing on standard output.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| ZAP, replay | Burp Suite Professional | Scanner, Intruder at full speed, Collaborator for out-of-band bugs, a large extension library | $499 shown on the product page; the billing term is UNVERIFIED [18] | For a human operator's own manual verification. Its license bars use "in connection with any continuous integration and/or continuous development pipelines" and "as part of any automated service offering to third parties" (clauses 2.3(e)(iii) and 2.3(j)) [19]. Knight never drives it |
| ZAP | Burp Suite DAST (formerly Enterprise Edition; DAST is dynamic application security testing) | PortSwigger's product for scheduled and automated scanning | Quote only [20] | When you want Burp's scanner in automation under a license that allows it |
| ZAP | Invicti (Acunetix is now "Invicti Web + API") | Commercial scanner with proof-based confirmation and a REST API | Quote only, except "Agentic Pentest" listed at $500 maximum per pentest [21][22] | When a team needs vendor support and scanning across many apps |
| ZAP, schemathesis | StackHawk | Developer-focused API scanning in pipelines | Public: Wingman $10 per user per month with 50 scans per user; Scale is custom [23] | When developers run API tests on every pull request |
| Playwright with ZAP | Caido | Lighter intercepting proxy with workflows | Basic is free; paid tier prices are not shown publicly (UNVERIFIED) [24] | For manual testers who want a modern proxy alongside Knight |

## Trade-offs

| Factor | Free (ZAP, Playwright, schemathesis, graphql-cop, grpcurl, replay) | Paid (Burp Pro, Burp Suite DAST, Invicti, StackHawk) |
|--------|-------------------------------------------------------------------|------------------------------------------------------|
| Coverage | Strong on common injection and misconfiguration; access control comes from Knight's role replay, not the scanners | Burp Pro and Invicti have deeper scan engines and out-of-band detection |
| Accuracy | ZAP confidence varies by rule; every finding goes through the verifier | Invicti markets proof-based confirmation (vendor claim); Knight still verifies |
| Automation API | ZAP REST API and Automation Framework; others are command line or Python | Burp has a REST API in Pro and Community [25]; DAST and Invicti have APIs |
| License terms for automated use | Apache 2.0 and MIT, no limits | Burp Pro bars pipeline and automated third-party service use [19]; check each vendor's contract |
| Cost | Free | From $10 per user per month to quote-only enterprise pricing |

## Swapping a tool

A tool profile is a YAML file that fixes how a tool runs, one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`. [profiles/web/scrapling.fetch.yaml](../../profiles/web/scrapling.fetch.yaml) and [profiles/web/zap.baseline.yaml](../../profiles/web/zap.baseline.yaml) run today, and [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The ZAP `active` example below is a design sketch in an older format.

```yaml
id: zap.api
tool: zap
lane: web
profile: active                   # the catalog gives this profile class exploit
image: <registry>/knight-zap@sha256:<digest>
version: "2.17.0"
license: Apache-2.0
attack: [T1595.002, T1190]
inputs:
  target_ref: {type: asset_ref, required: true}
  spec_ref: {type: artifact_ref, kind: openapi, required: true}
  account_ref: {type: account_ref, required: false}
automation_plan: zap-api.yaml.j2  # Automation Framework plan filled from typed references
argv: [zap.sh, -cmd, -autorun, "{plan_path}"]
proxy: egress                     # this profile's traffic through the lane's per-call egress proxy
timeout: 2h
parser: zap_json_v1
evidence: [report_json, har]
```

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only. Plans and config files are templates filled from references, never from model text.
2. Pin the image by digest and record version and license. A paid tool is installed and licensed by the user; Knight connects through an adapter, and the license key is a vault handle.
3. Write the parser with a recorded fixture, plus malformed, oversized and hostile fixtures (for example an alert whose evidence field holds a script tag or an instruction to the agent). Name it in the parser registry, `src/knight/parsers.py`, with the fields its records hold and its injection corpus family, as step 4 of [attaching a tool](../maintenance.md#attaching-a-tool) describes: a profile naming a parser the registry does not hold, or an open source intelligence (OSINT) parser, fails at load, and `scripts/check_repo.py` fails a parser with no family. In this lane `scrapling_crawl_v1`'s family is `pages`, `zap_json_v1`'s is `alerts`, `replay_v1`'s is `responses`, and the four parsers no profile names yet, `playwright_har_v1`, `zap_websocket_v1`, `sqlmap_json_v1` and `ffuf_json_v1`, have `har`, `websocket`, `exploits` and `content_discovery`, under `tests/injection/corpus/`.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [web]`, `class` (or `profiles` when modes differ in risk), `status`, `license`, `upstream` and `last_reviewed`. A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`. The allow test passes only after the tool is promoted to `current`:

```rego
replay_call := object.union(recon, {"lane": "web", "tool": "replay"})

test_web_may_run_replay if allowed(replay_call)

test_infra_may_not_run_replay if not allowed(object.union(replay_call, {"lane": "infra"}))

test_replay_class_is_verify if data.catalog.tools.replay.class == "verify"
```

6. Run `opa test policy catalog`. A lane whose tools have no policy test is refused at load ([architecture.md](../architecture.md) section 15).

## Safety notes

- **Active scans change data.** Active scan rules and schemathesis with all methods send POST, PUT and DELETE requests with generated data. That is why ZAP's `active` profile is exploit class. Run them against staging, or limit production to the `baseline` profile and `safe_only` methods. Every change Knight makes goes in the change log for cleanup.
- **Rate and fragility.** Only the web lane's verifier replay (`replay.request`) runs through the egress proxy, which seals every request and reply of that call as evidence and caps its exchanges and bytes; one proxy runs per call, so there is no rate limit across calls. ZAP and Scrapling run behind the per-call egress guard alone, which sees addresses and ports and never reads a request or a reply, so their traffic is not recorded as payload evidence.
- **Pages attack the agent.** Page text, comments and API responses can hold instructions aimed at Knight. Raw content is stored by hash; the planner sees alert ids, status codes and references, and the quarantined reader handles prose.
- **Pages attack the browser.** A hostile page can try to exploit Chromium. Each job gets a fresh browser context with no saved profile, extensions or password manager; downloads and uploads are off unless the scope allows them; the lane runs under `runc` today, since every web profile is guarded: a guarded call of class `gvisor` is refused, `vm` is refused as unavailable and Kata Containers is not built ([architecture.md](../architecture.md) section 24).
- **Off-scope links.** A link or redirect to another domain is tainted target data. The browser and scanner follow it only if the destination is in scope; the per-call egress guard blocks the rest.
- **Test accounts only.** Logins use accounts listed in the scope's `accounts:` block, with credentials as vault handles. Knight never uses real user accounts.
- **Scanner APIs.** ZAP's API must bind to loopback inside the lane container with a per-run key. An operator using Burp by hand should keep its REST API on loopback too; PortSwigger warns against exposing it beyond loopback on untrusted networks [25].

## Sources

1. ZAP download page: https://www.zaproxy.org/download/
2. ZAP license: https://raw.githubusercontent.com/zaproxy/zaproxy/main/LICENSE
3. ZAP joins forces with Checkmarx, 2024-09-24: https://www.zaproxy.org/blog/2024-09-24-zap-has-joined-forces-with-checkmarx/
4. ZAP API: https://www.zaproxy.org/docs/api/
5. ZAP Docker packaged scans and Automation Framework: https://www.zaproxy.org/docs/docker/about/
6. ZAP traditional JSON report: https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/
7. Burp Suite Community Edition: https://portswigger.net/burp/communitydownload
8. ZAP active scan: https://www.zaproxy.org/docs/desktop/start/features/ascan/
9. Playwright releases: https://github.com/microsoft/playwright/releases
10. Playwright license: https://raw.githubusercontent.com/microsoft/playwright/main/LICENSE
11. Playwright HAR recording: https://playwright.dev/docs/mock#recording-a-har-file
12. Playwright trace viewer: https://playwright.dev/docs/trace-viewer
13. schemathesis releases: https://github.com/schemathesis/schemathesis/releases
14. schemathesis repository: https://github.com/schemathesis/schemathesis
15. schemathesis site: https://schemathesis.io/
16. graphql-cop: https://github.com/dolevf/graphql-cop
17. grpcurl: https://github.com/fullstorydev/grpcurl
18. Burp Suite Professional: https://portswigger.net/burp/pro
19. Burp Suite Professional license agreement: https://portswigger.net/burp/eula/pro
20. Burp Suite DAST pricing: https://portswigger.net/burp/dast/pricing
21. Invicti pricing: https://www.invicti.com/pricing/
22. Acunetix: https://www.acunetix.com/
23. StackHawk pricing: https://www.stackhawk.com/pricing/
24. Caido pricing: https://caido.io/pricing
25. Burp REST API settings: https://portswigger.net/burp/documentation/desktop/settings/suite/rest-api
26. Scrapling repository and license: https://github.com/D4Vinci/Scrapling
27. Scrapling on the Python Package Index: https://pypi.org/project/scrapling/
28. sqlmap license: https://github.com/sqlmapproject/sqlmap/blob/master/LICENSE
29. sqlmap repository: https://github.com/sqlmapproject/sqlmap
30. ffuf license: https://github.com/ffuf/ffuf/blob/master/LICENSE
31. ffuf repository: https://github.com/ffuf/ffuf
