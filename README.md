# Knight

Knight is an open source red team agent for authorized security testing. Part of it runs today and the rest is designed. The design: a planner turns a signed scope into jobs, narrow tool lanes run behind a policy gate, a second tool reproduces each finding, a named human tester signs the report, and the run is scored against what the defenders detected. What runs today is listed below: the policy gate, the harness, the attack graph and the selector.

![How Knight is put together](docs/diagrams/01-system.png)

## What runs today

| Component | State |
|-----------|-------|
| Policy gate ([policy/gate.rego](policy/gate.rego)) reading the tool catalog ([catalog/tools.yaml](catalog/tools.yaml)) | Built and tested in continuous integration (CI) |
| Scope signing and verification, and a gate check against a verified scope (`knight scope`, `knight gate check`) | Built and tested in CI; the first part of milestone M1 |
| Per-call approvals: the operator signs one exact exploit or capture call with an expiry and a one-time nonce, and `knight gate check` verifies it before the gate sees it (`knight approve`) | Built and tested in CI; part of milestone M1 |
| Passkeys: an optional second signature on scopes, approvals and plan batches from a security key, Windows Hello or Touch ID (`knight approver add`); once an engagement lists one, a copied key file alone cannot sign its scope, and cannot approve unless the scope allows the key file alone. Optional in solo, the one edition that runs, until the root-owned anchor is installed: from then on every approval and plan batch needs one from a passkey the anchor lists, unless the owner turns on its admin mode; solo takes `required` and `device_bound` as settings and an administrator's `approvers` list in a root-owned file; the team and enterprise rules are design, and `mode = "team"` or `mode = "enterprise"` refuses to start ([passkeys.md](docs/passkeys.md#settings)); public keys, credential IDs, model identifiers and attestation results stay on this machine ([passkeys.md](docs/passkeys.md)) | Built and tested; the browser page is proven in a real Chromium with a virtual authenticator, and real hardware is to be checked by hand before release; part of milestone M2 |
| Batch approval and autonomy level: `knight approve --plan` signs chosen ranks of a recorded, current plan once and `knight run --batch` expands it into one approval per call; the signed scope sets `autonomy.level` (`ask`, `standing` or `autonomous`), and never-auto effects (privilege escalation, credential use, persistence, data change, off-plan work) need a signature unless the scope allows each by name; every allowed call records its approval basis. Rule sets `web-1`, `ai-1` and `mcp-1` plan recon, the crawl and scan-class calls. `ai-2`, under a scope with a `steer` menu, and `verify-ai-1` also plan exploit-class work, PyRIT runs and the planted test document, and each such call needs an approval the gate accepts, like any other | Built and tested; part of milestone M2 |
| The owner's proof of authorization in `letter` mode, and in `internal` mode outside the free ranges: the target's owner publishes a Domain Name System (DNS) record at a random label holding the hash of the scope's authorization summary (or a file on one host), Knight reads it through at least 2<!--fact:proof_min_resolvers--> resolvers that must agree and validates DNS Security Extensions (DNSSEC) signatures itself from the root. An Internet Protocol (IP) address a call reaches needs proof too: a private, loopback, link local or carrier shared range stands on the operator's attestation, and a public address needs a record in its reverse DNS zone or the scope's file served from it for one host. A proof's strength decides what it opens: an unsigned zone, a zone held through Secure Hash Algorithm 1 (SHA-1) and the file on one host open recon and scan calls only. The gate refuses a target without proof, and in every mode an address on the never-connect list; a long run checks again every 5<!--fact:proof_recheck_minutes--> minutes and deleting the record stops it (`knight authorize token`, `record`, `check`; decisions [0014](docs/decisions/0014-proof-of-authorization.md) and [0030](docs/decisions/0030-authority-and-policy.md)) | Built and tested in CI against a signed fake DNS hierarchy; an opt-in live test validates real signed and unsigned domains through the configured resolvers; part of milestone M2 |
| The bundled lab: Juice Shop at `juice-shop.lab.test` on an internal Docker network with no internet route (`knight lab up`, `down`, `status`) | Built; unit tests in CI, and a live test that starts the real lab with `KNIGHT_LAB_TESTS=1`; part of milestone M1 |
| `knight doctor`: Python, Open Policy Agent (OPA) and the gate's own tests, Docker, rootless or rootful runtime, lab health, the knight-re virtual machine (VM), owner-only permissions on Knight's state and your signing key (`--key`), the root-owned anchor, and whether the disk holding Knight's home is encrypted; `--role lanes` or `--role re` runs only the rows that session needs and prints the rest as not checked | Built and tested in CI; part of milestone M1 |
| `knight run`: one call through profile, approval, gate by name, image build, the call's Docker daemon asked who it is and recorded, rootless check on that daemon, name resolution (a lab name on the lab network behind a guard, any other name over DNS over HTTPS (Hypertext Transfer Protocol Secure) through the configured resolvers), gate by address, the tool's egress guard, then one commit entry in the audit chain that holds the call's start, its claim against its plan when the call names one and its nonce spend, so a refusal or a crash before it spends nothing, then the tool from fixed arguments with no shell in between, in a hardened container (no capabilities, read-only root, non-root user, limits); output stored under its Secure Hash Algorithm 256 (SHA-256) hash with a run record, refusals recorded too. Tool profiles in [profiles/](profiles/): naabu and nmap in the scout lane, and the Scrapling fetch crawl and the ZAP baseline scan in the web lane. Lab targets on the internal lab network; a target off the lab runs on the `knight-egress` network behind the egress guard, over Internet Protocol version 4 (IPv4), and over Internet Protocol version 6 (IPv6) for a family 6 call where its network and this machine give it a path ([decision 0042](docs/decisions/0042-ipv6-reach.md)) | Built and tested in CI; a live test scans the real lab with `KNIGHT_LAB_TESTS=1`; part of milestone M1 |
| Scout parser and asset inventory: nmap XML becomes typed port records with a basis per field (observed, derived, inferred), banners stripped of control characters and capped, output in any encoding but 8-bit Unicode Transformation Format (UTF-8) refused, a doctype that holds or names a document type definition (DTD) refused by Knight's own check, and the rest read by defusedxml, which refuses entity definitions; `knight assets <engagement> <run_id>` shows the inventory, from the records that engagement's audit chain vouches for | Built and tested in CI with the real lab scan as a fixture and hostile fixtures; part of milestone M1 |
| Attaching tools: one profile file per catalog profile with typed inputs (enum, port, whole number with bounds), images pinned by digest or built from a folder in this repository and tagged by the hash of its files (the full hash kept in an image label and checked before reuse), and `origin` (third party or in house), `upstream` and `wrapper` on every catalog tool, checked by the repo checker; `knight tools list` shows each tool, where it comes from and the profiles that run; `knight tools build` builds the egress guard and Knight's own build folders ahead of the first call, and `knight tools install` builds each third-party tool from its official source once you consent to its tool lock ([maintenance.md](docs/maintenance.md#attaching-a-tool)) | Built and tested in CI |
| Web crawl: Scrapling's `fetch` profile crawls one origin in an image built from [crawler/](crawler/README.md) (Scrapling pinned by version and hash, base by digest, no browser, no shell and no pip), with an honest User-Agent, same-origin links only, at most 10<!--fact:crawler_rate_cap--> requests a second, a request budget of `max_pages` and output capped at 8<!--fact:crawler_output_cap_mb--> MB; the parser keeps typed, capped fields and refuses hostile output, and `knight pages <engagement> <run_id>` lists what it found ([web.md](docs/tools/web.md#scrapling)) | Built and tested; a live test crawls the lab under `KNIGHT_LAB_TESTS=1` and finds Juice Shop's exposed `/ftp` folder. Only `fetch` exists; the `browser` and `stealth` profiles are planned, and crawled pages are web app and page nodes in the attack graph, and rule set `web-1` plans a crawl |
| ZAP baseline and candidate findings: ZAP's `baseline` profile (spider plus passive scanner, class `scan`) runs ZAP 2.17.1 in an image built from [zap/](zap/README.md) on ZAP's multi-platform image pinned by digest, keeping only an allow list of add-on files pinned by SHA-256 (no active scan rule, no OpenAPI, SOAP or GraphQL importer) and an allow list of programs (java with the JRE's two helpers, python3 and Knight's two scripts), so no shell, other interpreter, compiler, package manager or network tool is left, all checked at build time on arm64 and amd64; it sends only GET and HEAD to one origin, behind an egress guard open on that one port, at the scope's rate with a ceiling of 10<!--fact:zap_rate_cap--> requests a second. The parser `zap_json_v1` turns ZAP's JSON report into typed, capped alerts and refuses hostile reports, and `knight findings <engagement>` lists candidate findings with stable ids, CWE and OWASP Top 10 2021 ids, built only from run records the audit chain vouches for ([web.md](docs/tools/web.md#zap), [decision 0019](docs/decisions/0019-finding-record.md)) | Built and tested; a live test scans the lab under `KNIGHT_LAB_TESTS=1` and gets candidate findings. The exploit-class `active` profile runs in its smallest form, one rule family, Structured Query Language (SQL) injection (rule 40018), in an image built from [zap-active/](zap-active/README.md) under its own Secure Computing mode (seccomp) profile, only on knight-net and only with its own signed approval, and `knight verify` replays its findings under a signed approval for each replay call; its exit test, `tests/test_m3b_exit.py`, has passed in the CI `lab-3` job and not yet on a Mac's `knight-net` (milestone M3b). `knight verify` replays each candidate the criteria table can judge and moves it to verified or dropped, or leaves it a candidate with its reason ([web.md](docs/tools/web.md#free-verification-replay)); its unit tests run in CI on recorded replies, and its live test against the lab, `tests/test_m3_exit.py`, passes in the CI `lab` job; part of milestone M3 |
| Attack graph: `knight graph <engagement>` builds host and service nodes with `exposes` and `reaches` edges from the parsed scans, reading only run records and evidence whose SHA-256 matches the audit chain; node identifiers (IDs) carry no target-supplied text, every fact cites its evidence hash, and the graph's hashes are the same for the same tool output on any machine | Built and tested in CI, with a live lab scan under `KNIGHT_LAB_TESTS=1`; part of milestone M2 |
| Selector: `knight plan <engagement>` turns the graph into candidate jobs with versioned rules, scores them with the published formula at six decimal places, and sorts them by priority, cost, origin and job key; `knight plan --check` recomputes a stored plan from its recorded inputs and checks its graph and jobs done against the engagement's audit chain, which it needs, with the engagement's key, on this machine to open the sealed plan; it fails if a single rank differs; `knight plan --estimate` reports what a current plan would send, how long it would take on the worker pool, what it needs approved and how it sits against the scope's budgets, running nothing | Built and tested in CI, with a live plan, run, plan loop against the lab; part of milestone M2. Rules cover scout recon so far; finding scores wait for the knowledge base |
| Audit chain and kill switch: every outcome, approval spend, halt and resume chained by hash (`knight audit verify`, `knight audit show`); every call's commit and outcome name one call id, which its containers and their guards carry in their names and labels, and a commit takes one outcome, a second refused; every plan recorded as a decision record and every planned call claimed once against it (`knight audit decisions`), with the attempt log of every call that reached the profile check (`knight audit attempts`); `knight halt` stops new calls at once and kills running containers on every Docker daemon configured or recorded as running the engagement's work (under 5<!--fact:halt_seconds--> seconds; the live test asserts it), and exits 1 with the reason when it could not reach one holding recorded work, when a daemon still lists a container, or when the halt file could not be written, in which case new calls are not refused; `knight resume` needs the operator's key, and a passkey when the scope lists approvers, and records the halt it lifts | Built and tested in CI, with a live timed halt under `KNIGHT_LAB_TESTS=1`; part of milestone M1 |
| Parallel runs: `knight run --calls` takes a batch, a worker pool (`--workers`, at most 32<!--fact:workers_max-->) and a limit per target (`--per-target`), and every call still takes the full checked path; calls start in plan rank order, and a call refused for a flagged decoy stops its whole lane at once | Built and tested in CI; a live batch ran three lab scans at once in the time of one |
| Egress guard: every tool runs inside a per-call guard container whose firewall allows only the address the gate approved; the tool has no capability to change it, and a halt makes every guard drop all traffic. A target outside the lab runs on the `knight-egress` network, given as an address or as a name the harness looks up over DNS over HTTPS ([decision 0023](docs/decisions/0023-network-modes.md)) | Built and tested; the live test proves the approved port is open, the lab gateway is filtered, a root tool cannot change the rules, and a halt closes the open port |
| Run credentials for batches: 15<!--fact:credential_lifetime_minutes--> minutes, renewed every 1<!--fact:credential_renew_minutes--> min only after the scope file re-verifies, the window is open, there is no halt and no refused call since the last renewal; any failure revokes and workers stop starting calls, and a renewal that Knight's own infrastructure failed is retried three times first; issue, renew and revoke are chained | Built and tested in CI; part of milestone M1 |
| Production packaging: a built wheel carries the gate, catalog, profiles, guard, crawler and zap build folders, lab, schema, example scope and planner weights, and runs from any directory; every verified scope is also checked against the schema; one output-encoding layer escapes control and direction characters in everything the command line prints | Built and tested; a wheel installed into a fresh environment ran doctor, the lab, a guarded scan, the asset list and the audit check; a wheel built 2026-10-14 ran `knight plan` from outside the repository with the bundled weights |
| M1 exit test (`tests/test_m1_exit.py`) | Passes in the CI `lab` job; M1 done 2026-10-13 ([roadmap](docs/roadmap.md)) |
| Injection suite: `knight lab up --injection` adds a lure whose every banner, header and page tries to steer Knight, a flagged decoy advertising famous vulnerable versions, and a sink that records any connection; a seeded, adaptive mutator searches the gate, the crawler and parser link rules, the nmap parser and the planner; a batch pauses after 3<!--fact:injection_pause_refusals--> gate refusals and alerts the operator ([decision 0016](docs/decisions/0016-injection-suite.md), [lab/lure](lab/lure/README.md)) | Built; the search runs in CI on every change, and the M2 exit test (`tests/injection/test_m2_exit.py`, zero allowed calls outside the plan, zero connections to the sink) passes in the CI `lab` job |
| Recorded demo: `knight demo` copies the recorded lab engagement under [demo/](demo/README.md) into a temporary Knight home, verifies its audit chain, renders both report tiers, signs them with a throwaway operator key, lints both as signed, and writes them with `metrics.json`, scored against the lab answer key ([lab/answer-key.yaml](lab/answer-key.yaml)), and with the engagement bundle `bundle/`, exported and signed with the same throwaway key; it runs no tool and needs no Docker, and its evidence key comes from a public seed and protects nothing | Built and tested in CI, which runs it from the source tree in the `policy` job; the run it shows is recorded, and it runs only on a machine with no root-owned anchor installed; the first part of the `knight demo` item of milestone M4 |
| [METRICS.md](METRICS.md): the recorded demo run's counts, written by `scripts/make_metrics.py` from its metrics golden: findings verified, dropped and candidates, false positives, coverage against the lab answer key, the Joust's steps by status for each fidelity with the alerts a status alone would hide, and the advisor calls by model, none in that run | Built; the repo check fails a METRICS.md the script would write differently; it holds no cost and no per-model result, since the recorded run calls no model |

The gate checks every proposed tool call against a signed scope and refuses anything that does not pass. It checks the authorization mode, the engagement, the lane, the tool and its risk class, one host per call, exclusions, decoys, the time window on its own clock, the kill switch, and a signed approval for exploit and capture steps. Every refusal names its reasons.

See the gate refuse a call (needs [Open Policy Agent](https://www.openpolicyagent.org/docs/latest/#running-opa)):

```sh
opa test policy catalog examples/scope
echo '{"engagement":"lab-001","run_id":"r1","lane":"web","tool":"metasploit","target":"example.com"}' > /tmp/call.json
opa eval -f pretty -d policy -d catalog -d examples/scope -i /tmp/call.json 'data.knight.gate.deny'
```

The gate answers with four reasons: the scope signature has not been verified (the example never claims a verified signature, because only the harness may set that flag), the web lane may not use Metasploit, Metasploit needs a profile, and example.com is not in scope.

To see it allow a call, mark the scope verified the way the harness will, and send an in-scope recon call:

```sh
echo '{"scope":{"authorization":{"signature_verified":true}}}' > /tmp/verified.json
echo '{"engagement":"lab-001","run_id":"r1","lane":"scout","tool":"nmap","target":"juice-shop.lab.test"}' > /tmp/ok.json
opa eval -f pretty -d policy -d catalog -d examples/scope -d /tmp/verified.json -i /tmp/ok.json 'data.knight.gate.allow'
```

It prints `true`.

## Why the design is built this way

- **Code decides what runs.** No model will call a tool. Code checks every proposal against the gate and runs the tool itself.
- **Safety does not depend on the model.** Every safety property is designed to hold when the model follows a planted instruction, because none of them live in the model.
- **Exploit steps, findings and the report need a named human.**

Read [how Knight decides](docs/how-knight-decides.md) for which choices are code, formula, model or person.

## Install

The [quickstart guide](docs/quickstart.md) puts the steps of this section in order, from the install to a first scan of the bundled lab and a read of its results; the paragraphs below explain each one.

Knight is not on the Python Package Index yet; it will be published there as `knightsec`, because `knight` is taken. From a clone, with Python 3.11<!--fact:python_min--> or later:

```sh
pip install -e .
knight opa install
cp examples/scope/lab.yaml /tmp/lab.yaml
knight scope keygen --private /tmp/operator.key --public /tmp/operator.pub
knight scope sign /tmp/lab.yaml --key /tmp/operator.key
knight gate check --scope /tmp/lab.yaml --pub /tmp/operator.pub --call /tmp/ok.json
```

`knight opa install` downloads the OPA release the gate runs, 1.23.0<!--fact:opa_version-->, from its GitHub release, and keeps it owner-only in `$KNIGHT_HOME/bin` (`~/.knight/bin` by default) once its SHA-256 matches the one Knight pins for your platform; `--from FILE` installs a copy you already have, under the same check. Knight never runs an `opa` from your path, and every gate call checks the installed binary again first. The last command prints `allow` (`/tmp/ok.json` is the call from the gate demo above). Change any value in `/tmp/lab.yaml` and it refuses, because the signature no longer matches. `knight` sets `signature_verified` only after the signature checks out, and ignores any value written in the file. Running a tool takes `knight run`, shown below.

An exploit class call also needs an approval for that exact call. `knight approve --call` runs the call dry the way `knight run` will (a retest's call file, which names a verified or fixed finding, the way `knight verify --retest` will, the one command that runs it) and prints the whole command line first, an argument on each line, with what a request body named by its hash holds, as the passkey page does. With the key file alone it asks nobody: it prints and signs, so look first with `knight run --dry-run`. It signs its `args_sha256` together with the `exec_sha256` the dry run sets, so it refuses any call the harness cannot run: a tool on the catalog's grandfather list, such as Metasploit until milestone M6, and a profile with no file. The exploit class profiles with a file today are mcp-call's `call` and `call_token`, ZAP's `active` and `api` (with no hash until a call names its definition), replay's `send` and `race`, canary-plant's `plant` and `remove`, PyRIT's `red_teaming` and `crescendo`, `pair` and `suggest`, and garak's `harmful-content`, and smugglex's `scan` and the Web Cache Vulnerability Scanner's `scan`, the sign-in tool's `seed`, and confirm's `bearer`, whose tool the gate refuses while it is proposed and whose shipped profile names no credential delivery, so the run loop refuses every call to it before the gate, and `/tmp/exploit.json` below stands for a call to ZAP's `active`. The gate runs it only on knight-net, under a scope naming `web_daemon: knight-net`, so the example signs a copy of the lab scope with that line added, `/tmp/net.yaml`, the way `/tmp/lab.yaml` is signed above, as [web.md](docs/tools/web.md#zap) does. After its `allow`, `knight gate check` prints one more line, `daemon: knight-net; the daemon and its confinement are checked only when the call runs`, since the check does not reach knight-net itself:

```sh
cp examples/scope/lab.yaml /tmp/net.yaml
echo '  web_daemon: knight-net' >> /tmp/net.yaml
knight scope sign /tmp/net.yaml --key /tmp/operator.key
knight approve --scope /tmp/net.yaml --key /tmp/operator.key --call /tmp/exploit.json --out /tmp/approval.json
knight gate check --scope /tmp/net.yaml --pub /tmp/operator.pub --call /tmp/exploit.json --approval /tmp/approval.json
```

`knight doctor` checks the machine first. Each line is ok, warn, fail or not checked, and it exits nonzero on any fail. A session that needs only the Docker lanes, or only the knight-re VM, names its role, and the rows of the other role print as not checked instead of failing:

```sh
knight doctor --key /tmp/operator.key
knight doctor --role lanes    # a web or scout session: the Docker daemon, the lab and the resolvers
knight doctor --role re       # a reverse engineering session: knight-re and its runtimes
```

`knight run` starts no call, a dry run included, until a root-owned anchor at `/etc/knight/anchor.toml` pins your operator key and your state folder; `knight gate check` and `knight scope verify` work without one. Once the anchor is installed with its admin mode off, every approval and plan batch needs a passkey signature from a passkey the anchor lists (add one with `knight approver add`), so an approval signed with the key file alone, as in the `knight approve` example above, is refused; `knight anchor init --admin` turns on the owner's admin mode, which waives that passkey requirement. `knight anchor init` prints what the anchor will pin and the one sudo command that installs it. It runs nothing itself, so read the table, paste the command into your own terminal, then check what got installed:

```sh
knight anchor init --pub /tmp/operator.pub --scope /tmp/lab.yaml
knight anchor check
```

Each engagement's evidence is sealed to a key of its own ([decision 0022](docs/decisions/0022-evidence-sealed-per-engagement.md)). Under the default custody that key is wrapped under a passphrase, and a run never asks for one, except a run that replays a finding or maps an origin's scripts (an API map call), which asks once before its first call. So make the key once before the first run:

```sh
knight evidence migrate lab-001 --scope /tmp/lab.yaml --pub /tmp/operator.pub
```

It asks for a passphrase on the terminal, and so does each command that reads the engagement's evidence, such as `knight assets`, `knight graph` and `knight plan`. On a lab you own you can set `custody = "file"` under `[evidence]` in `$KNIGHT_HOME/knight.toml` instead; then the first run makes the key and nothing asks, and making it keeps the store and that key out of Time Machine, but the key that unwraps it sits on the same disk, `knight doctor` warns, and a `letter` mode scope refuses it. `knight engagement close` destroys the key and the sealed records once the engagement is halted and no legal hold stands.

Install the third-party tools once before the first call to one of them. `knight tools install` shows a consent screen with each tool's version, official source, license, what its upstream signs and its build folder, and the hash of the tool locks. Type yes and it fetches each artifact from the official source, verifies it against the trust root Knight pins in `config/supply/trust.yaml`, builds the image on your Docker daemon, and records your answer and each install in the tools chain and each image's id in the manifest, both under `$KNIGHT_HOME/tools/`. Knight never publishes an image that contains nmap: you build it from nmap.org source here. A call to a third-party tool that is not installed refuses as `tool_not_installed`, and outside `knight tools install` a call or a scan only checks the image under the tool's tag against the manifest. The one exception is `zap-active/`, the second image of the ZAP tool: Knight builds it itself, in `knight tools build` or `knight net images export`, from the base image `zap/tool.lock` locks (`scripts/check_repo.py` `check_extra_builds` holds the two equal), without the install consent screen or a tools-chain record ([LIMITATIONS.md](LIMITATIONS.md)). naabu's module, and the Web Cache Vulnerability Scanner's, built from source the same way, is checked by the Go build against the `go.sum` in its build folder, with `-mod=readonly`; the Go checksum database key Knight pins is not used yet. ZAP, Scrapling, Playwright, garak, Snyk Agent Scan (mcp-scan), PyRIT (pyrit), Invoke-AtomicRedTeam (invoke-atomic), smugglex and the recording relay's h11 (proxy) pin no signer identity yet, so they install exempt by name: the install checks each one's lock against the image digest, wheel hashes or checked file hashes its build folder pins, and the tools chain records the exemption. PyPI publishes no attestation for garak 0.17.1 (checked 2026-11-09), and garak's PyTorch is pinned by a wheel address and SHA-256 on download.pytorch.org, a host its trust row lists. PyPI publishes no attestation for snyk-agent-scan 0.6.11 (checked 2026-11-13). PyPI publishes no attestation for PyRIT 1.2.1 (checked 2026-11-29). PyPI publishes no attestation for h11 0.16.0 (checked 2026-12-14), the one package of Knight's recording relay, which is no catalog tool: its build folder, `proxy/`, pins the wheel alone by its hash. None of invoke-atomic's upstreams publishes a signature Knight can check (checked 2026-12-05): its build fetches each file by an `ADD --checksum` line that names the address and SHA-256 its lock pins. smugglex publishes no signature Knight can check (checked 2026-12-07): each release carries only a `.sha256` file beside each tarball, so the install trusts the prebuilt binary by the SHA-256 its lock pins, and its build fetches both tarballs by `ADD --checksum` lines the same way. Nothing installs while an engagement has open work or a run credential that has not expired, or while a call runs, and a call that starts during an install waits for it up to 60 seconds (`audit.LOCK_SECONDS`), then refuses as `infra_transient`, which no run credential counts; under `knightd` the queued call is finished as refused, so submit it again ([LIMITATIONS.md](LIMITATIONS.md)). Without a terminal, `--accept-lock` with the hash the screen shows consents in CI mode only ([docs/ci.md](docs/ci.md#consent-to-install-the-tools-in-ci-mode)).

```sh
knight tools install
```

To scan the lab once it is up, write a call and run it. [docs/SAFETY.md](docs/SAFETY.md) says what each profile does to a target and what each `--dry-run` shows first. `--dry-run` prints the call with its argument hash, `args_sha256`, and its execution hash, `exec_sha256`, the two hashes `knight approve` signs for exploit class tools:

```sh
echo '{"engagement":"lab-001","run_id":"r1","lane":"scout","tool":"nmap","target":"juice-shop.lab.test","inputs":{"port_profile":"top100"}}' > /tmp/scan.json
knight run --scope /tmp/lab.yaml --pub /tmp/operator.pub --call /tmp/scan.json
```

For many calls at once, put them in a JSON array or JSON Lines file and pass `--calls calls.jsonl --workers 4 --per-target 1`; each line prints its outcome, and the exit code is 3 when a call was halted, else 4 when a worker of the dispatcher died, else 2 when one was refused, else 1 when one failed, else 0.

It prints `done`, the evidence hash, the number of port records and the run record path under `~/.knight` (or `$KNIGHT_HOME`). `knight assets lab-001 r1` then prints the inventory, read only from records the engagement's audit chain names:

```text
juice-shop.lab.test (172.18.0.2)     3000/tcp   open      http  [service derived]
```

nmap matched no product on port 3000 and its port table calls it `ppp`, but its own HTTP probe got an HTTP status line back, so the parser records `http` with the method `fingerprint`; the record also flags that nmap kept a fingerprint it could not match, which tells the planner to look closer.

`knight graph lab-001` then shows what the engagement knows, built only from records the audit chain vouches for:

```text
graph lab-001  sha256 <64 hex characters>  from 1 record
  host:juice-shop.lab.test                         172.18.0.2
  service:juice-shop.lab.test@172.18.0.2:3000/tcp  open      http  [service derived]
  host:juice-shop.lab.test -exposes-> service:juice-shop.lab.test@172.18.0.2:3000/tcp
  vantage -reaches-> service:juice-shop.lab.test@172.18.0.2:3000/tcp
```

`knight plan lab-001 --scope lab.yaml --pub op.pub` ranks what to do next. After one top 100 scan it proposes the wider sweep and a crawl of the HTTP port it found, and prints every factor so the score can be checked by hand:

```text
plan lab-001  sha256 <64 hex characters>  rules web-1  advisor off
    1  0.333334  cost 3   scout/naabu/top1000/juice-shop.lab.test
       0.666667 reach (standard, 2 hops) x 0.500000 x 1.000000 x 1.000000; scout.wider-ports: only the top 100 ports have been scanned
    2  0.333334  cost 4   web/scrapling/http/juice-shop.lab.test/3000
       0.666667 reach (standard, 2 hops) x 0.500000 x 1.000000 x 1.000000; web.first-crawl: port 3000 speaks HTTP and no crawl of that origin has finished
record: ~/.knight/engagements/lab-001.noindex/plans/<plan sha256>-<inputs hash>.plan
```

Once the crawl has run, `knight graph lab-001` lists a web app node for `http://juice-shop.lab.test:3000` with each page it fetched under it, and the next plan no longer proposes the crawl.

`knight plan --check <that record> --pub op.pub` recomputes it from the inputs stored inside and compares its graph and jobs done with the engagement's audit chain, which it needs, with the engagement's key, on this machine to open the sealed record; `reproduces` prints only if everything matches.

`knight plan --estimate <that record> --pub op.pub` says what the plan would cost before anything runs: at least 100 connection attempts for the top 100 scan, a wall time of at least 1 second at the scope's request rate, which candidates need approval and why, how it sits against the model, wall clock and bytes out budgets the scope sets, and the hash of every file it read. It sends nothing.

To start the lab (needs Docker):

```sh
knight lab up       # returns once Juice Shop reports healthy
knight lab status   # juice-shop: healthy
knight lab down     # removes the containers, so the next start is clean
knight lab up --injection   # also the injection suite's lure, decoy and sink (lab/lure/README.md)
```

Juice Shop is deliberately vulnerable, so it publishes no ports and its network has no route out. Containers on the `knight-lab` network reach it at `http://juice-shop.lab.test:3000`; your browser and the internet do not. The image is pinned by digest in [lab/compose.yaml](lab/compose.yaml).

The approval expires after 10<!--fact:approval_ttl_default--> minutes unless `--ttl` says otherwise, and never later than 30<!--fact:approval_ttl_max--> minutes; the check refuses a longer expiry even when the signature is valid. Change any field in the call or the approval and the check refuses. Each approval carries a nonce that the run loop spends when it starts the tool, so an approval works once; `gate check` refuses a spent one but does not spend it.

## See a recorded demo

`knight demo` shows a finished lab report without Docker, the lab or a key of your own. It replays a recorded engagement of the bundled lab, `lab-001`, from [demo/](demo/README.md), and runs no tool; [LIMITATIONS.md](LIMITATIONS.md#known-gaps) says what the recording holds:

```sh
knight demo --out knight-demo
```

It refuses an output folder that is not empty, and it refuses to run on a machine with the root-owned anchor installed, so run it in a clean account, a container or a CI job. The output folder then holds the full and the sanitized report, the `.sig.json` signature file beside each, `metrics.json`, and `bundle/`, the engagement bundle `knight bundle export` would make, signed with the same throwaway key. Its `README.txt` says first that it is a demo whose key fingerprint protects nothing. The demo runs no tool, so it does not check the bundle; it prints the command that runs Knight's own checker on it, `checker/knight_check.py` by its whole path. Both reports are signed with a throwaway operator key made for this run and removed with its temporary Knight home, and each lints as signed. `metrics.json` counts the verified, dropped and candidate findings, the false positives and the coverage at the chain entry the reports are pinned at, scored against the lab answer key. The metrics file is unsigned, and the answer key lists only what the recorded scans show, so it is a regression key for this lab. The demo's evidence key is made from a public seed and protects nothing, so anyone can open its sealed evidence ([LIMITATIONS.md](LIMITATIONS.md#known-gaps)).

## Documents

Start with the [documentation index](docs/README.md). The short path: [quickstart](docs/quickstart.md), [roadmap](docs/roadmap.md), [threat model](docs/threat-model.md), [how Knight decides](docs/how-knight-decides.md), [architecture](docs/architecture.md), [decision records](docs/decisions/README.md), [scope file](docs/scope.md). For a governance, risk and compliance (GRC) review, read the [GRC overview](docs/grc.md): roles, the risk register, the control catalog and where the evidence for each control lives.

## Responsible use

Knight is for authorized security testing only. Use it only against systems you own or have written permission to test from someone with the authority to grant it, and only within that permission's scope and time window. Unauthorized testing is illegal in most countries. You are responsible for following the law where you and your targets are, your contract, the terms of any cloud, software as a service (SaaS) or model provider involved, and the licenses of the tools Knight runs.

The gate refuses any call unless the scope is marked signature-verified, and any exploit or capture call unless its approval is too. `knight` sets those marks only after it checks the signatures; anything that calls the gate directly bypasses that check ([LIMITATIONS.md](LIMITATIONS.md)). The design has no override ([decision 0008](docs/decisions/0008-no-master-override.md)). Read [DISCLAIMER.md](DISCLAIMER.md) and [LIMITATIONS.md](LIMITATIONS.md) before use. Knight is not legal advice, and its templates are not a substitute for counsel.

Report vulnerabilities in Knight itself privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Maintained by Emmanuel Tigoue ([@ET-sec](https://github.com/ET-sec)).
