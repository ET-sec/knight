# scout lane

What runs today: nmap built and tested (M1, graph in M2), naabu built and tested (M3); agent-probe, Knight's own fingerprint probe for agent platforms, built and tested, current in the catalog since its live test (M5); the other tools are design. nmap, naabu and agent-probe are the scout tools with `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)), which the gate reads. dnsx and testssl.sh (catalog id `testssl`) are proposed, so the gate refuses them. The nmap service scan runs today through `knight run`: profile [profiles/scout/nmap.yaml](../../profiles/scout/nmap.yaml), parser `nmap_xml_v1` in [src/knight/parse.py](../../src/knight/parse.py), `knight assets <engagement> <run_id>` for the inventory, and `knight graph <engagement>` for the attack graph built from it. Each scan runs behind a per-call egress guard open only to the approved address.

## What this lane tests

The scout lane builds the asset inventory every other lane depends on: which hosts answer, which ports are open, what service and version sits behind each port, which Domain Name System (DNS) names belong to the target, and how each Transport Layer Security (TLS) endpoint is configured. If scout misses a service, nothing downstream tests it, so every field in its output carries a basis, and the lane records what it did not cover.

Coverage maps to MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) tactic TA0043 Reconnaissance (T1595 Active Scanning, T1590.002 Gather Victim Network Information: DNS, T1596.001 Search Open Technical Databases: DNS/Passive DNS, T1596.003 Digital Certificates) and TA0007 Discovery (T1046 Network Service Discovery).

## Default tools

### nmap

**What it does.** Port scanning and service and version detection. Knight runs nmap 7.993<!--fact:nmap_version-->, which it builds itself from nmap.org's signed source in [containers/nmap/](../../containers/nmap/Dockerfile) (`build: nmap` in [profiles/scout/nmap.yaml](../../profiles/scout/nmap.yaml); see [Built images and their pins](#built-images-and-their-pins)). Version 7.993 came out on 2026-10-23 [1]. Its Extensible Markup Language (XML) output (`-oX`) gives each `host` an `address` and `ports`; each `port` has `protocol` and `portid`, a `state`, and a `service` element with `name`, `product`, `version`, `method` and `conf`. `method` is `table` when the name was only looked up from the port number and `probed` when version detection confirmed it; `conf` runs from 1 to 10 [2].

**Why this one.** It is the reference scanner, its XML output is stable and documented, and it tells Knight how sure it is about each service through `method` and `conf`, which maps straight onto Knight's basis labels. masscan and RustScan are faster but report open ports with no service detail, so they would still need nmap afterward.

**License note.** nmap is under the Nmap Public Source License (NPSL) v0.95, not a standard open source license. It forbids use inside proprietary products, and its annotated text says that a program "designed specifically to execute Covered Software and parse the results" is covered [3][4]. A paid Nmap original equipment manufacturer (OEM) license exists for proprietary use [5]. Knight is Apache 2.0 open source and does not ship nmap inside its own package or publish an nmap image; the user's machine builds the image from nmap.org's source. Whether Knight's nmap adapter is itself covered by the NPSL has not been reviewed; it is listed as a known limit in [known-gaps.md](../engineering/known-gaps.md). Anyone building a closed product or hosted service on Knight should read the NPSL and the OEM terms with counsel.

**Gate class.** `recon`.

**Typed action and parsed fields.**

```yaml
action: nmap.service_scan
in:
  target_ref: asset#12            # resolves to an in-scope IP or hostname
  port_profile: top1000           # enum in the real profile: top100, top1000, all (every TCP port), listed (the ports input), and naabu's two modes for UDP ports
out:                              # one record per port
  host: asset#12
  address: 10.20.0.5
  port: 443
  protocol: tcp
  state: open                     # basis: observed
  service: ssl/http               # a service nmap found inside TLS reads ssl/<name>, as nmap prints it
  service_method: probed          # probed and fingerprint give basis derived; table gives basis inferred
  product: nginx
  version: "1.25.3"               # basis: inferred, read from a banner
  conf: 10
  basis: {state: observed, service: derived, version: inferred}
```

Version from a banner is `inferred`, which sets confidence to 0.5 in the priority formula ([how-knight-decides.md](../how-knight-decides.md)).

**How much answered.** The run record also keeps `requests`, how many ports it asked and how many gave no answer, and `extraports`, the state, reason and count of the ports nmap folds together once many share one state (`src/knight/counts.py`). Only `open` and `closed` count as an answer: any other state is a silence or a router's word. A `closed` is not always the target's own: a firewall that rejects looks the same as a closed port, so a host that is down behind one reads as answered in full. A scan whose output names another number of ports than its call asked for keeps no count. One whose counter failed in its sandbox keeps none either, and its record says `count_failed`: that is Knight's fault and says nothing of the scan. In a scan of a real host most ports are often silent, since a firewall that drops packets and a target that stopped answering look the same, so section 7 of the report will usually say that some checks got no answer. A scan nothing answered is done, and the report counts its target as not tested.

When nmap matches no product, it names the port from its port table (`method="table"`) and keeps a fingerprint of the answers its probes got. If one of its own HTTP probes (`GetRequest`, `HTTPOptions` or `FourOhFourRequest`) got an HTTP/1.x status line back, the parser reports the service as `http` (or `ssl/http` when nmap spoke TLS to the port) with `service_method: fingerprint` and basis `derived`: nmap sent an HTTP request and an HTTP server answered. Juice Shop in the lab is such a port; nmap's table calls port 3000 `ppp`. nmap writes every quote and backslash in an answer escaped, so a target cannot write a probe record of its own into another probe's answer. A table guess with no such answer stays `inferred`. Rule `web.first-crawl` reads only services with a `derived` basis ([how-knight-decides.md](../how-knight-decides.md#built-today)).

**What its scripts say.** `-sV` runs nmap's version category scripts on every open port it finds, and each script that has something to say writes a `script` element. The parser keeps each one as a row of its own in the run record's `script_results`, apart from the ports: the script's name, the place it ran (`port`, `host`, or `before` or `after` the scan), the address and port, and what it printed as `lines`, each cleaned like every other field, at most 500 lines of 512 characters, with `cut` true when the record holds less than the script printed. A session value in a line moves to the loot store as one in a page does, and a private key is left out whole. The lines are the target's own text for the most part, so their basis is `inferred`: a script that prints a weakness is a lead to check, no finding, and the planner reads none of it. `knight assets <engagement> <run_id> --scripts` prints them, and the stored output holds every byte. A script result in a place nmap writes none refuses the whole output.

### nmap's look scripts

**What they do.** nmap ships 619 small scripts, each asking one kind of service one question. The catalog's `nmap-scripts` runs those that only look, in the image and with the parser of the service scan, on ports a sweep or a service scan found. It has a row of its own because reading a service this closely is a `scan`, and the port scan is `recon`: `image_of: nmap` in the catalog says whose image it runs in. Rule set `all-1` plans the `look` sets on the ports they fit, by the service nmap named, once the target's quicker jobs are done ([how-knight-decides.md](../how-knight-decides.md#built-today)); `chosen` and `fragile` are a person's to start.

**Which ones.** Knight's authors read nmap 7.993's scripts one by one, since nmap's own label `safe` covers some that sign in or send an attack. 198 of the 210 that only look are on:

| Profile | Scripts | How a call names them |
|---------|---------|-----------------------|
| [`look`](../../profiles/scout/nmap-scripts.look.yaml) | 191 | `script_set`: `web` (86), `tls` (11), `remote_access` (13), `mail_and_chat` (12), `files_and_shares` (21), `databases` (11), `names` (4), `monitoring_and_middleware` (26) or `finished_scan` (7, which read the scan's own results and send nothing) |
| [`chosen`](../../profiles/scout/nmap-scripts.chosen.yaml) | the same 191 | `mode: chosen` and `scripts`: any of them, by name, in the profile's order |
| [`fragile`](../../profiles/scout/nmap-scripts.fragile.yaml) | 7 | `script_set`: `medical` or `industrial`, against a staging target alone |

A fourth profile, [`guest`](../../profiles/scout/nmap-scripts.guest.yaml), signs in, so it is exploit class and runs on a signature (below).

**Nine ask about a known weakness.** `http-vuln-cve2011-3192`, `http-vuln-cve2014-2126`, `http-vuln-cve2014-2127`, `http-vuln-cve2014-2128`, `http-vuln-cve2014-2129`, `rsa-vuln-roca`, `smb2-vuln-uptime`, `ssl-poodle` and `ssl-dh-params` read what a service shows and say whether it is weak. What one says is a lead for a person and makes no finding. The coverage map counts all three profiles among the tools that only find, so a place they reached never reads as tested for weaknesses, though these nine were asked.

**Which look scripts are off, and why.** 12: `dicom-cfind-ls` lists patients by name; `http-vhosts` asks the address for sites the scope does not name; `dns-client-subnet-scan` asks the container's own resolver; `http-fetch` saves files into a container that is thrown away; `iec61850-mms` is not in the image, and its library is broken in this version; `ip-geolocation-maxmind` needs a database the image does not hold; `ip-geolocation-map-kml` writes a file; the four `targets-` scripts make new targets; and `unittest` tests nmap itself.

**What a call sets.** `ports`, the most `pages` a crawling script reads (20), how many scripts work `at_once` (1), the `script_seconds` one script may take on one port (300) and the `minutes` of the whole call (60), each a default the call can raise. The harness tells the scripts the target's own name, so a server with several sites answers for the right one, and a user agent, `knight-nmap-scripts`. No call passes a script an argument of its own.

**When a script does not run.** Each script decides by itself which ports it is for, by nmap's list of usual ports and the service `-sV` named. A web application on an unusual port that nmap cannot name is passed over by every web script, without a word ([known-gaps.md](../engineering/known-gaps.md)).

**What they do not keep to.** `--max-rate` holds nmap's port scan alone. The scripts take turns at `at_once: 1`, which is the brake there is, and the signed requests a second do not bind them ([known-gaps.md](../engineering/known-gaps.md)). A call that asks for more scripts at once than the scope's requests a second is refused.

**Where they send.** A script starts from the ports a call names. Some go on to another port of the same address, over the User Datagram Protocol (UDP) too, and the target's own answer may name that port:

- `nbstat` asks UDP port 137 when port 135, 139 or 445 is open. `smb-protocols`, `smb-security-mode`, `smb2-capabilities`, `smb2-security-mode`, `smb2-time` and `smb2-vuln-uptime` ask it when 139 is open and 445 is not.
- `nfs-ls`, `nfs-showmount` and `nfs-statfs` go to the ports the target's port mapper names, over TCP or UDP.
- `ms-sql-dac`, `ms-sql-info` and `ms-sql-ntlm-info` ask UDP port 1434, and the first then tries the port the answer names.
- `dns-nsec3-enum` asks UDP port 53, and `versant-info` goes to the port the database names.
- `p2p-conficker` tries two TCP and two UDP ports that the worm Conficker would use at that address in that week.
- `http-cross-domain-policy`, `http-mobileversion-checker`, `http-security-headers` and `http-useragent-tester` follow a redirect to whatever port it names, and a script that crawls may follow a link to one.

Knight's guard opens the one approved address, on every port, so a script can reach none but that address: a redirect or a link to another host ends there. Who wants one of them alone names it under `chosen` with its ports. `knight approve --call` signs such a call too, though a scan needs no signature: the signature then binds the scripts and the ports the call names, and the further ports are the ones listed here.

**With no account.** Knight gives no script a user name or a password, and in these three profiles tells nmap not to try the Windows account `guest`. These open a session without an account, which the target may log:

- `iscsi-info` asks for the list of disks, then opens each one to see whether it wants a password. `ldap-rootdse`, `rpcap-info` and `daap-get-library` open a session that gives no name. So do `ncp-serverinfo` and `ncp-enum-users` with a NetWare server, and the second reads the users' names there. `x11-access` asks a screen of the X Window System to let it in, and closes the connection at the first byte of the answer.
- `irc-info` and `irc-botnet-channels` join a chat server under a made up name, and enter no channel.
- `nfs-ls` and `nfs-statfs` mount each folder a file server offers, read it and let it go.
- `ms-sql-dac`, `ms-sql-info` and `ms-sql-ntlm-info` open a nameless session with Windows file sharing when the call also names an open port 139 or 445. The last starts a sign-in to the database and stops before its end.

**The guest account, under a signature.** Left to itself, nmap has the three `ms-sql` scripts sign in to Windows file sharing as `guest` with an empty password, where port 139 or 445 is open, since a database may answer there alone. That is a sign-in, so it stands in a profile of its own: `nmap-scripts` with the profile `guest`, `mode: guest` and the `ports`, 139 or 445 among them. It is exploit class and carries the never-auto effect `credential_use`: a call runs on its own signed approval, or, planned, where the scope's signer allowed the effect. A refused try may count against the account. What the scripts say is kept as any script's; no line says which account was let in, and Knight makes no finding of it. No lab service has met this profile yet.

**Marked by their maker, and on all the same.** nmap sorts its scripts into categories. 29 of the 198 stand in one that says more than a look, `intrusive`, `brute`, `exploit`, `malware` or `external`. Knight read each one: none signs in to an account, changes anything on the target or asks another host as Knight runs it.

- Ask for many addresses, by GET or its like: `http-config-backup`, `http-drupal-enum`, `http-drupal-enum-users`, `http-userdir-enum`, `http-wordpress-enum`, `http-wordpress-users` and `rtsp-url-brute`, whose name means a list of addresses and no password.
- Read page after page, up to `pages`: `http-chrono`, `http-csrf`, `http-devframework`, `http-dombased-xss`, `http-errors`, `http-exif-spider`, `http-feed` and `http-sitemap-generator`.
- Ask a server what it offers, many times or in an odd way: `dns-nsec-enum`, `dns-nsec3-enum`, `dns-zone-transfer`, `http-waf-fingerprint`, `modbus-discover`, `hartip-info`, `nbd-info`, `ssl-enum-ciphers` and `ssh-auth-methods`, which starts a sign in it never finishes and can leave a line in the server's log.
- Look for a known sign once: `auth-spoof`, `http-avaya-ipoffice-users`, `http-malware-host` and `smtp-strangeport`.
- `http-cross-domain-policy` can ask an outside site which domains are for sale, and only when told to; Knight never tells it to.

### naabu

**What it does.** Fast open port discovery, from ProjectDiscovery. Version 2.8.0<!--fact:naabu_version--> (2026-12-02), Massachusetts Institute of Technology (MIT) License [24][25]. It finds which ports answer, and asks an open port for its service and version only when a call says so; its documentation describes it as designed to be used with other tools.

**Why this one.** nmap's Nmap Public Source License is unusual and has not had legal review for Knight (see the nmap license note above), so the lane should not depend on nmap alone. naabu finds open ports and hands them to nmap for service detection, which also shortens nmap runs on wide port lists. It comes from the same maintainer as subfinder and dnsx, so output formats line up. If the NPSL question ever went against Knight, naabu would keep port discovery working while a service detection replacement was chosen. Its own version questions and its packets for UDP (User Datagram Protocol) ports come from one file of nmap's, `nmap-service-probes`, which the build takes from Alpine's nmap package and which carries nmap's license; the sweeps of Transmission Control Protocol (TCP) ports need none of it.

**Gate class.** `recon`, `status: current` in the catalog.

**How it runs.** Profile [profiles/scout/naabu.yaml](../../profiles/scout/naabu.yaml), in an image Knight builds from the same release's source in [containers/naabu/](../../containers/naabu/Dockerfile) (see [Built images and their pins](#built-images-and-their-pins)). A TCP connect scan (`-scan-type c`), so it needs no raw sockets in a rootless container; host discovery off (`-Pn`), update check off (`-duc`), at the scope's per-target rate. Knight's build sends at exactly the rate it is given: naabu itself raises a rate of 1000 to 1500 when it runs without root, as Knight runs it (`pkg/runner/validate.go`, `ValidateOptions`), and `containers/naabu/Dockerfile` removes that branch (see the naabu patch under [Built images and their pins](#built-images-and-their-pins)). Every flag that reads or writes files, reaches a third party, runs nmap, or sends a payload of the call's own is forbidden in the profile. naabu reads both Internet Protocol (IP) versions by default, so a call over IP version 6 (IPv6) runs the same command (`family_args: {"6": []}`), and `-iv` stays forbidden; nmap's profile adds `-6` after the binary for such a call, its list scan included ([maintenance.md](../maintenance.md#attaching-a-tool)).

**Typed action and parsed fields.** In: `target_ref`, `port_profile` (`top100`, `top1000`, `all` for every TCP port, as for nmap, or `listed` for the `ports` a call names, up to 20,000) and, on any sweep of TCP ports, `slice`, one part of the list such as `2/4`, so a full sweep fits several short test windows. Parser `naabu_json_v1` reads one JSON line per port that answered and keeps the open ones alone, with `address`, `port`, `protocol`, `state: open` and a `basis`, each port once, and with versions asked the service too. Rule `scout.identify-services` turns the ports found into the `ports` list of an nmap scan in `listed` mode (`-p` with exactly those ports), so nmap identifies services there and nowhere else. A sweep never erases what nmap recorded about a port: the graph keeps every field the sweep leaves out, unless the port's state changed, in which case nothing said about the old state carries over. Limits: a target that resolves to several addresses has its ports pooled by target, and the service scan runs at whichever address the target resolves to then, so a port found at one address may stay "service not identified yet" at that address. A port named in a finished service scan is not asked about again, even if a later sweep finds it open after nmap saw it closed; it then reads "service not identified yet".

**Not planned (considered).** RustScan (GNU General Public License v3) finds open ports quickly but still calls nmap for service detection, so it removes nothing from the nmap dependency [26]. masscan (GNU Affero General Public License v3) scans at internet scale, which Knight does not need for one host per call [27].

**What its count says.** naabu prints each port that refused as well (`-port-state`), and the record counts them and names none: `requests` holds how many ports the call asked for and how many gave no answer, so an empty sweep of a dead target and one of a target with every port closed are told apart. An open port and a closed one are both an answer. A firewall that drops packets and a target that stopped answering look the same, and a firewall that rejects looks the same as a closed port. Of a `slice` the count holds that part's ports alone. With ports left out of `top100` or `top1000` the record keeps no count, and no word of a cut either, since naabu takes them off its own list and Knight does not know how many were on it. A sweep with no count, an older record among them, is never taken for a test of the target: no plan sends nmap after an empty one, so section 7 says that nmap did not follow it, and `knight report sign` tells the tester to run nmap's `top100` scan by hand.

**Versions by naabu.** With `versions: 1` naabu asks each open port nmap's own questions, and the record names the service, and the product and version when it matched one, in the words nmap's record uses. naabu leaves the banner out of its output. Like nmap, it asks nothing of TCP ports 9100 to 9107, where a printer would print the question. What naabu did not name takes nothing from what nmap recorded of the port. Section 7 of the report says on how many open ports it named none. The three settings below are refused without `versions`. `versions_quick: 1` asks a port only what nmap ties to its number, `versions_wait` says how long one question waits, and `versions_at_once` how many ports are asked at once. naabu's own release opens a connection for each question and holds none of them to `-rate`. Knight's build makes each one take its turn at the scope's rate (`containers/naabu/knight.go`), so on a slow scope a host with many open ports needs more time than the harness reckons: name the call's `minutes`. A port naabu could not name keeps a record with no service, which says nothing of whether one is there.

**UDP ports.** `udp_common` asks the 28 UDP ports a service most often answers on, such as the Domain Name System, the Simple Network Management Protocol and the Network Time Protocol, and `udp_listed` asks the `udp_ports` a call names. naabu goes over the ports up to three times, or as often as `retries` says, and each time sends the next of the packets nmap's file holds for the port, commonest first, so port 500 is asked for a key exchange and port 443 for the web over UDP. naabu's own release sends the commonest one each time. A listed port the file holds no packet for gets an empty one, which few services answer. All of it goes over an ordinary socket, so the call needs no raw packet and its guard holds it as it holds every other. Port 69 is not on the list: a file transfer server answers from another port, which that socket never hears. A UDP port is open when its service answers. Every other one is counted as having given no answer: a port that is shut, one a firewall drops and a service that did not like the packet look the same. These modes refuse `exclude_ports`, `slice` and the version settings, since naabu would pass over each without a word: name the ports to ask in `udp_ports` instead. On a Mac a call off the lab carries TCP alone, so there every UDP port reads as one with no answer. No rule plans a UDP sweep; a person asks for it.

**A time to stop at.** With `stop_after`, from `1m` to `8h`, naabu starts no further question after that long, which can take a second to come to rest, and prints what it found, where a call that runs out of its `minutes` records none of it. The record then says that the sweep was cut (`stopped` in `requests`), and section 7 of the report says that a port with no answer may never have been asked. A sweep that ended by itself is not called cut. The call's own time limit is kept five minutes above it, and a call that names fewer `minutes` than that is refused. It does not end naabu's version questions, so a call sets one of the two. The planner reads no record of a cut, so after a sweep with a time to stop at it names the host as a gap, as it does after one slice.

**What else a call may set.** Both scanners take `exclude_ports`, for a printer or a controller to be left alone, and `retries`. nmap also takes `version_intensity` (0 to 9), its `timing` preset (0 to 4) and how long it waits for an answer (`first_wait`, `least_wait`, `most_wait`); naabu takes `wait_ms` and `pause_seconds`. A setting left out leaves the tool's own default. The advisor is never offered one. More retries, a longer wait or a slow `timing` can need more time than the harness reckons, so such a call also names its `minutes`, up to a week; the signed test window still ends it. nmap's fifth preset is left out, since it gives up on a slow host after 15 minutes and prints nothing it found there. A setting that asks less, fewer retries or a shorter wait, can miss an open port, and the record keeps the command that ran. The planner reads how wide a sweep was and no setting, so after one slice, or a sweep with ports left out, it plans no other sweep of that width: sweep the rest by hand. Until then `knight plan` names the host, and a campaign loop ends with a gap and not as done; a whole sweep of that width or of every port ends that, and so does each slice of one set. A host that answered nothing is named as a gap either way. `least_wait` above `most_wait` is no scan: nmap ends with an error.

**How long a full sweep takes.** At the default 50 requests a second, one pass over 65,535 ports takes about 22 minutes, and naabu makes three passes over the ports that do not answer, about 66 minutes. The time limit of a call follows from that: a profile's `attempts_at_most` says how many connection attempts a mode makes at the most, and the harness adds the time they take at the scope's own rate to `timeout_seconds` (`src/knight/profile.py` `time_limit`), so a scope that names a lower rate gives the sweep more time and one that names a higher rate gets its answer sooner. The hard deadline and the end of the signed window still stop the call. naabu prints its ports as it ends, so a sweep that is stopped records none: a call that names a `slice` records its own part. A host that answers on thousands of ports is better swept by naabu, whose ports then go to nmap's `listed` mode, since nmap's version detection asks each open port several questions on its own clock. The planner's rules propose `top100` and `top1000`; a person asks for `all`.

### Built images and their pins

Knight builds the nmap and naabu images itself, from `containers/nmap/` and `containers/naabu/`, the same way it builds the crawler and ZAP images ([maintenance.md](../maintenance.md#attaching-a-tool)). The upstream images it ran before, `instrumentisto/nmap:7.98-r2` and `projectdiscovery/naabu:v2.6.1`, carried fixable Critical and High vulnerabilities in their Alpine packages and, for naabu, in the Go it was built with: Grype 0.120.1 found 55 in the nmap image and 103 in the naabu image on 2026-10-16, and none in either built image. Both builds run on Alpine 3.24 pinned by digest, install their Alpine packages by exact version, and run as user 65534. Only nmap itself is built from the nmap source (no Zenmap, Ndiff, Nping or Ncat).

To raise a pin:

- **naabu or its Go modules.** Inside the builder image named on the first `FROM` line of `containers/naabu/Dockerfile`, in the `containers/naabu/` folder, run `go get -tool github.com/projectdiscovery/naabu/v2/cmd/naabu@<tag>` and then `go mod tidy`, and commit `go.mod` and `go.sum`. Then edit `containers/naabu/tool.lock`: the module's `version` and `h1` hash as the new `go.sum` line has them, the tool's `version` and the `released` date. The build uses `-mod=readonly`, so a module that `go.sum` does not list fails the build instead of being fetched. Its one Go step with the network is `go mod download` of every module `go.mod` names, from the Go module proxy alone; the step after it holds `go.sum` unchanged and runs `go mod verify`, and every later step but an Alpine package install pinned by version runs with `--network=none`, so `supply.pin_problems` refuses the folder otherwise (`_go_runs`). A dependency raised past naabu's own pin for a fix, such as `golang.org/x/net`, is raised the same way with `go get <module>@<version>`. Change `version` in the profile with the tag. Check that the new release still reads both IP versions when `-iv` is not given (`naabu -h`, the `-ip-version` line): the profile gives a family 6 call no arguments of its own.
- **nmap.** Download the new tarball and its `.asc` signature from nmap.org, check it with `gpg --verify nmap-<version>.tar.bz2.asc nmap-<version>.tar.bz2` against the Nmap Project Signing Key, then edit `containers/nmap/tool.lock`: the artifact's `name`, `url` and `sha256`, the `signature` URL, the `version` and the `released` date. Put the version in the tarball name of the `COPY` line and in the `cd` line of `containers/nmap/Dockerfile`, and in the profile's `version`. `python scripts/facts.py --check` fails until all of them agree. Wait 7 days after a release before pinning it, unless the owner approves an earlier pin.
- **The naabu patch.** naabu 2.7.0 changed `-rate 1000` to 1500 when it ran unprivileged (`pkg/runner/validate.go`, `ValidateOptions`, the branch that sets `DefaultRateConnectScan`). naabu 2.8.0 leaves a rate the command line set alone and raises only its own default. Knight always sets a rate and still removes the branch, so nothing raises it. `containers/naabu/Dockerfile` copies the naabu module out of the read-only module cache, removes that branch with `sed`, and builds the copy through a `replace` in the image's own copy of `go.mod`, so the committed `go.mod` and `go.sum` still pin every other module. With the `replace`, the binary's Go build information names naabu as `v2.8.0 => ./naabu (devel)`, with no module sum, so a scanner that reads it, Grype among them, cannot match naabu's own advisories against the image; every other module keeps its version and sum. `go build -overlay` would keep naabu's entry as it is, but Go refuses an overlay for a file under the module cache. While the patch stays, check naabu's security advisories on GitHub by hand whenever the image is scanned ([known-gaps.md](../engineering/known-gaps.md)). The build fails unless the line matches exactly once, and it fails if any Go file but `pkg/runner/default.go`, which defines `DefaultRateConnectScan`, and `validate.go` names that constant, tests aside, so a second place that raises the rate to it is caught. Neither check sees a raise written another way, so on every naabu bump, whether or not the build passes, read the new release's rate handling (every place that sets `options.Rate`) and change or drop the patch.
- **Two more edits of naabu.** `containers/naabu/knight.go` goes into naabu's package `pkg/runner`, and the build edits two lines of naabu's own that call it: the warning that a sweep was cut becomes a line on standard output, and each connection of the service version engine takes its turn at the sweep's rate. The build fails unless each line stands exactly once and the engine is made in that one place. On every naabu bump read `pkg/fingerprint` for a connection opened another way.
- **The nmap patch.** 7.992 and 7.993 read `errno` after `strtol` and `strtod` in their `--top-ports` and `--port-ratio` checks without clearing it first, so on Alpine's musl every value fails with "--top-ports should be an integer between 1 and 65535". `containers/nmap/Dockerfile` clears `errno` before both calls with `sed`, and the build fails if the source stops matching, so the patch is removed once a release fixes it.
- **The wrapper's Go builder.** Both images also carry the in-image wrapper at `/usr/local/bin/knight-wrapper`, built from [sandbox/wrapper/](../../sandbox/wrapper/README.md) in a stage named `wrapper` on the same `golang` builder digest as the first `FROM` line of `containers/naabu/Dockerfile`, with cgo off, `-mod=readonly`, `GOTOOLCHAIN=local` and `GOPROXY=off`. Raise that digest on the `wrapper` stage of both Dockerfiles, of `containers/zap-active/Dockerfile`, whose image carries the wrapper for ZAP's API scan, of `containers/re-identify/Dockerfile`, `containers/ghidra/Dockerfile` and `containers/rea/Dockerfile`, whose images carry it to be handed a binary, of `containers/directory-paths/Dockerfile`, `containers/tshark/Dockerfile`, `containers/zeek/Dockerfile` and `containers/kubescape/Dockerfile`, whose images carry it for the one file they read or write, and of `tests/live/images/wrapper-probe/Dockerfile`, the lab job's test image, together with naabu's builder and the `build` stage of `containers/nuclei/Dockerfile`, `containers/wcvs/Dockerfile` and `containers/kubescape/Dockerfile`, so the eighteen `FROM` lines that [maintenance.md](../maintenance.md#refreshing-the-builder-digest) lists name one image; Dependabot does not watch the probe, and `tests/test_images.py` fails while its wrapper stage or base differs from nmap's and naabu's. When the Go release itself changes, raise `go-version` of the `actions/setup-go` step in `.github/workflows/ci.yml` and the release check after it in the same commit, and for a new minor release the `go` line of `sandbox/wrapper/go.mod`, so the wrapper's checks run on the release the images build it with. Knight copies `sandbox/wrapper/` into each build context and hashes it with the folder (`src/knight/images.py`, `WRAPPED`), so any wrapper edit gives the image of every folder it names a new tag and moves the `exec_sha256` of every call built from them or resolved through nmap. The commit that makes such an edit, or raises the builder, records `tests/fixtures/binding/exec_sha256.json` again, and each machine then runs `knight tools install` again, `knight tools build` for `zap-active` and `directory-paths`, which install does not build, and `knight tools scan` for all of them; since `zap.api` runs on knight-net, where every build is refused, `knight net images export` and `sandbox/vm/knight-net.sh build` then load the new `zap-active` image there. The entrypoint stays the tool; Knight starts the wrapper only for a call whose profile declares `output`. A build of any of these folders by hand needs `sandbox/wrapper/` copied into the folder's context first.
- **Alpine packages.** Alpine keeps only the newest build of each package in a release branch, so when a fixed package lands the pinned version disappears and the build fails with an `apk` error naming it. Raise the pin to the version the error or `apk policy <package>` shows, in the builder and runtime stages alike. A new Alpine release means a new digest on every `FROM` line, the base of `tests/live/images/wrapper-probe/Dockerfile` included. That test image raises the packages `sandbox/holder/Dockerfile` and `sandbox/guard/Dockerfile` raise, by the same revisions, so raise all three together.

A lock is canonical JSON on one line, keys sorted, with no newline at the end (`supply.canonical_lock_bytes`), and `python scripts/check_repo.py` fails while it disagrees with its trust row or with the pins its folder builds from. An edit to a lock moves the `exec_sha256` of every call built from its folder, so the golden hashes move with it ([maintenance.md](../maintenance.md#attaching-a-tool)).

After any change, `knight tools install` fetches, verifies and builds the new image once you consent to the new lock hash, and the live lab tests (`KNIGHT_LAB_TESTS=1`) run it against Juice Shop under Knight's real flags.

### agent-probe

**What it does.** Knight's own fingerprint probe for exposed agent platforms: n8n, Flowise, Langflow, Ollama, the MCP Inspector, and an origin that publishes OAuth protected resource metadata, as a protected Model Context Protocol (MCP) server does. One small standard library script, [containers/agent-probe/probe.py](../../containers/agent-probe/probe.py), which Knight builds from that folder on the base image the replay tool uses, pinned by digest, with pip and every shell removed. It has no third party code.

**Gate class.** `recon`, catalog profile `fingerprint`, listed under `single_port`. The catalog entry entered as `status: proposed` and is `status: current` since its live test, so the gate allows a call to it that names its one port, and `knight run` runs it; the probe, its profile and its parser are tested in the unit suite and against the agents lab.

**What it sends.** One run sends one GET to each path of a fixed list, in order, on one address and one port: the address the gate approved and the port the call names, which is the one port the egress guard opens. The list is in the profile, [`profiles/scout/agent-probe.fingerprint.yaml`](../../profiles/scout/agent-probe.fingerprint.yaml), and a test holds it to Knight's table: `/`, `/healthz`, `/rest/settings`, `/api/v1/ping`, `/api/v1/version`, `/api/v1/settings`, `/health_check`, `/api/version`, `/sandbox` and `/.well-known/oauth-protected-resource`. A call sets only `scheme` (`http` or `https`) and `port`; no input names a path, a method, a header or a body. It sends GET only, with a fixed header list (Host from the approved target, `User-Agent: knight-agent-probe (authorized security test)`, `Accept: */*`, `Connection: close`), no cookie, no credential and no body, follows no redirect, keeps to the scope's per-target rate, and ends each request and the whole list at a deadline. One list goes to every target, so a path is on it only when it is harmless against every platform in the table: paths that could start work on some platform or disclose more than a fingerprint needs (`/mcp`, `/sse`, `/stdio`, `/api/tags`, `/api/ps`, `/v1/models`, `/metrics`, `/api/v1/config`) are never on it, and no `/api/` path is listed for the Inspector, whose API needs a token the probe never sends.

**What it prints.** The probe judges each reply inside its container: the body's Secure Hash Algorithm 256 (SHA-256) hash and length, which of the path's markers the body holds, and a version read at the path's version key when it is digits and dots of at most 32<!--fact:agent_version_cap--> characters. It prints one JavaScript Object Notation (JSON) line per path with the index, the status, the content type and the authentication challenge as closed words, the hash, the length, a truncated flag, the marker indices and the version, so no body, no header value and no URL leaves the container. An MCP Inspector page can carry its API token; the probe keeps only whether the token's marker was there, never the token.

**Parser.** `agent_platform_v1` in [src/knight/parse.py](../../src/knight/parse.py) names a platform from the status and the marker indices against Knight's table, `AGENT_PLATFORMS`, never from the output: a platform is identified only when a path where it decides answered 2xx with that row's markers. Each row of the table names its source, the project's own documentation or its own repository. A record holds `platform`, `version`, `auth_required` (`yes` when another of the platform's own listed paths answered 401 or 403, a challenge header seen or not, and always for an `mcp-endpoint` record, whose origin publishes an authorization server; `no` when each of the platform's own listed paths, a health or helper page aside (a row of role `supports`), answered a 2xx, a 404 or a 410; `unknown` otherwise, since the path that would have asked for credentials may be the one that failed, was limited or sent the probe elsewhere: no exposure is reported from such a record and no verdict rests on one, and section 7 of the report names its target as not judged), the identifying reply's status, closed words, hash and length, counts of the platform's paths that answered and that matched, `path_statuses`, the status of every path of the probe's list in its order (0 for no whole reply), and, for the Inspector, `token_marker`. Its basis calls the platform `derived`, since the probe confirmed it on a deciding path, the version `inferred`, since the platform wrote it about itself, and `auth_required` `derived` only when a 401 or 403 with a challenge was seen on one of the platform's own paths, and `inferred` when the yes comes from the table or no challenge was seen. The records go in the run record's `platforms` field and never in `assets`. Its injection corpus family is `platforms`. On macOS and Linux the parser runs in a confined child process, and on Linux the run record says `parser_sandbox: seccomp` ([known-gaps.md](../engineering/known-gaps.md)).

**What it does not claim.** The probe makes its one `mcp-endpoint` record from one GET of `/.well-known/oauth-protected-resource` whose 2xx reply holds `authorization_servers`. The record means only that the origin published OAuth protected resource metadata naming an authorization server, as a protected MCP server does, so it asks for credentials. It does not show that the origin speaks MCP, since any OAuth protected resource gives the same record. A GET cannot show an MCP endpoint with no authentication, and listing a server's tools takes a POST, which the probe never sends: the scout lane claims no unauthenticated MCP endpoint and no tool listing ([known-gaps.md](../engineering/known-gaps.md)). An endpoint at a path the operator names is the mcp lane's.

**Lab.** The agents lab, `knight lab up --agents`, holds six static responders for the lab network, one per platform in the table, each answering GET alone from a fixed table and refusing every other method; the MCP one publishes an authorization server. It is tested in the unit suite, each handler driven in process and the compose services checked as a file, and by the probe's live test, `tests/live/test_m5_agents_live.py`, in the continuous integration `lab-4` job, which starts the `agents` profile with the lab's injection profile and removes the six responders after it, since the job's down line leaves the profile out. [`lab/answers/agents.yaml`](../../lab/answers/agents.yaml) says what the probe should identify on each. They answer static strings and claim nothing about any real product's behavior.

### nuclei templates for agent platforms

Knight's six nuclei templates for the platforms the agent probe names run in the infra lane, as part of nuclei's `detect` ([infra.md](infra.md#nuclei-detect)). Each request in them is one row of the probe's table, a GET with redirects off and no payload, which `tests/test_nuclei_templates.py` holds to the table. The agent probe above stays the scout lane's own tool.

### subfinder

**What it does.** Passive subdomain discovery from public sources such as certificate logs and passive DNS. Version 2.17.0 (2026-10-08), MIT license [6][7]. JavaScript Object Notation (JSON) Lines output (`-oJ`) carries `host`, `source` and `input` [8]. Many sources need application programming interface (API) keys, held in a provider config file, including Censys, SecurityTrails, Shodan and VirusTotal [9].

**Why this one.** It queries many sources in one run and never sends traffic to the target. amass covers similar ground with more features and more setup.

**Gate class.** `recon`. It runs in the `osint` lane, since it asks outside services about a name and never the target ([osint.md](osint.md#subfinder)). Which of those services may learn the name is a list in the signed scope ([osint.md](../osint.md#who-may-learn-the-clients-name)).

### dnsx

**What it does.** Bulk DNS resolution with record types and response codes. Version 1.3.1 (2026-08-31), MIT license [10][11]. JSON output carries `host`, `a`, `aaaa`, `cname`, `ns`, `txt`, `mx`, `status_code` and more [12].

**Why this one.** Fast, JSON native, from the same maintainer as subfinder and nuclei, so formats line up. `dig` works for single lookups but needs a custom parser.

**Gate class.** `recon`. It is in the catalog as `proposed`, so the gate refuses it until it is promoted.

### testssl.sh

Catalog id `testssl`.

**What it does.** Checks a TLS endpoint for protocol versions, cipher suites, certificate problems and known TLS flaws. Version 3.2.4 (2026-07-12), GNU General Public License v2 [13][14]. JSON and comma-separated values (CSV) output give a check id, host, port, severity and finding, with Common Vulnerabilities and Exposures (CVE) and Common Weakness Enumeration (CWE) on vulnerability checks; severities run LOW, MEDIUM, HIGH, CRITICAL plus WARN for scan errors [15]. The exact JSON key names are UNVERIFIED and will be fixed by the parser fixture.

**Why this one.** It runs on your own machine, so results never leave it, and it needs no account. sslyze is a solid Python alternative with a library API; testssl.sh covers more legacy checks.

**Gate class.** `scan`, because it makes many handshakes against one port. It is in the catalog as `proposed` (id `testssl`), so the gate refuses it until it is promoted.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| nmap | Nessus Professional | Plugin-based vulnerability checks on top of discovery | $4,790 for one year on the Tenable store, tax included [16] | Not for Knight automation: Tenable's docs say the Nessus scanning API may not be used to configure or launch scans outside its enterprise platforms [17] |
| nmap | Nmap OEM license | Rights to embed nmap in a proprietary product, support and indemnification | Public: from $59,980 perpetual or $9,980 per quarter for small companies [5] | When you build a closed product or hosted service on top of Knight |
| nmap, subfinder | Shodan | Internet-wide scan data without touching the target; API at one request per second | Public: $49 one-time membership, $69 a month Freelancer, $359 a month Small Business [18] | When you need external exposure history or must stay fully passive |
| subfinder | Censys | Certificate and host search data with an enrichment API | Free tier and credit packs; paid tiers quote only [19] | When subfinder keyless sources miss names you know exist |
| subfinder | ProjectDiscovery Cloud | Hosted discovery and scanning from subfinder's maintainer | Public: $200, $400 or $800 per seat per month, pay as you go [20] | When a team wants continuous attack surface monitoring outside engagements |
| testssl.sh | Qualys Secure Sockets Layer (SSL) Labs API | Hosted TLS grading | Free, but its terms forbid commercial use, allow only sites whose owner gave permission, and forbid offering it to others [21][22] | Rarely. A consultancy running Knight for clients cannot rely on it without permission from Qualys |

## Trade-offs

| Factor | Free (nmap, subfinder, dnsx, testssl.sh) | Paid (Nessus Professional, Shodan, Censys, ProjectDiscovery Cloud) |
|--------|----------------------------------------|---------------------------------------------------------------------|
| Coverage | What your machine can reach now | Adds historical and internet-wide data (Shodan, Censys) or vulnerability plugins (Nessus) |
| Accuracy | Live and current; version detection can still be wrong | Third-party data can be stale; Nessus checks are vendor maintained |
| Automation API | Command line with JSON or XML output | Shodan, Censys and ProjectDiscovery have APIs; Nessus Professional scan automation is restricted [17] |
| License terms for automated use | NPSL for nmap needs review for products [3]; MIT for subfinder and dnsx; GPLv2 for testssl.sh | Per vendor terms; SSL Labs bars commercial use [21] |
| Cost | Free; subfinder keys may cost money per source | From $49 one-time to several thousand dollars a year |

## Swapping a tool

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes how a tool runs, one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. nmap has no catalog profiles, so its file is [profiles/scout/nmap.yaml](../../profiles/scout/nmap.yaml), and that is the profile that runs today. It offers `top100` (the default), `top1000`, `all` and `listed`, each a TCP connect scan. The example below is a design sketch in an older format; it shows planned `all_tcp` and `udp_top50` modes that the real profile does not have.

```yaml
id: nmap.service_scan
tool: nmap
lane: scout
class: recon
image: <registry>/knight-nmap@sha256:<digest>
version: "7.993"
license: NPSL-0.95
attack: [T1046, T1595.001]
inputs:
  target_ref: {type: asset_ref, required: true}
  port_profile: {type: enum, values: [top100, top1000]}
argv_by_profile:
  top1000: [nmap, -n, -Pn, -sT, -sV, --reason, --top-ports, "1000", --max-rate, "{limits.requests_per_second_per_target}", -oX, "-", "{resolved_ip}"]
forbidden_flags: [--script, -sC, -A, --script-args, -iL, -iR, -oN, -oG, -oA, --resume, --datadir, --proxies, --data, --data-string, --stylesheet, -o, -oM, -oS, -m, -i, --servicedb, --versiondb, --excludefile, --script-args-file, --script-help, --script-updatedb, --resolve-all, --proxy, -b, -sI, --dns-servers, --ip-options]
capabilities: []                  # top1000 is a TCP connect scan and needs none
timeout: 30m
parser: nmap_xml_v1
evidence: [stdout_xml]
```

The real nmap and naabu profiles end with an `output` key the sketch leaves out: the one member the in-image wrapper fills from the tool's stdout, its name and its `max_bytes` cap. nmap declares `scan.xml` under 16<!--fact:scout_nmap_member_mib--> mebibytes (MiB) and naabu `ports.jsonl` under 16<!--fact:scout_naabu_member_mib--> MiB, which naabu alone marks `may_be_empty: true`, since a sweep that finds no open port writes nothing. A call to either runs under the wrapper and its run record says `framed`, with the member's name, Secure Hash Algorithm 256 (SHA-256) hash and size; while it runs the harness sends the wrapper a heartbeat every 1<!--fact:heartbeat_interval_seconds--> second, and the wrapper kills the tool once none has come for 10<!--fact:loss_window_seconds--> seconds (`wire.INTERVAL_SECONDS` and `wire.LOSS_WINDOW_SECONDS`); the parser reads the member as it read the whole output before. The capture hands the wrapper's stdout to the frame reader as it arrives; the wrapper writes the member only after the tool exits, then a final frame with the tool's exit status, or in its place, when it killed the tool, a kill frame that names why, such as the member's cap or its deadline, and the member takes its keyed name only once the final frame matches the exit. The lab name lookup runs nmap's list scan in resolve mode with the same profile, without the wrapper, and reads its plain XML. A profile with a parser declares exactly one member, and only a profile whose image carries the wrapper (nmap's, naabu's and ZAP's API scan, `zap.api`) declares `output` at all.

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only. List flags that must never appear under `forbidden_flags`.
2. Pin the image by digest, or name a build folder in this repository that pins its own sources, and record version and license.
3. Write the parser with a recorded fixture, plus malformed, oversized and hostile fixtures (for example a banner containing instructions or control characters) that it must reject or neutralize. Name it in the parser registry, `src/knight/parsers.py`, with the fields its records hold and its injection corpus family, as step 4 of [attaching a tool](../maintenance.md#attaching-a-tool) describes: a profile naming a parser the registry does not hold, or an open source intelligence (OSINT) parser, fails at load, and `scripts/check_repo.py` fails a parser with no family. In this lane `nmap_xml_v1`'s family is `banners`, `naabu_json_v1`'s is `ports` and `agent_platform_v1`'s is `platforms`, under `tests/injection/corpus/`.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [scout]`, `class` (or `profiles` when modes differ in risk), `status`, `license`, `upstream` and `last_reviewed`. A new tool enters as `proposed`. `current` means the gate may allow it; `knight run` also needs its profile file, and `scripts/check_repo.py` fails a current tool in the scout lane without one. In this lane nmap and naabu are current and each has its profile. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`. The allow test passes only after the tool is promoted to `current`:

```rego
dnsx_call := object.union(recon, {"tool": "dnsx"})

test_scout_may_run_dnsx if allowed(dnsx_call)

test_web_lane_may_not_run_dnsx if not allowed(object.union(dnsx_call, {"lane": "web"}))

test_dnsx_refused_out_of_scope if not allowed(object.union(dnsx_call, {"target": "example.com"}))

test_dnsx_class_is_recon if data.catalog.tools.dnsx.class == "recon"
```

6. Run `opa test policy catalog`.

## Before you scan a client

- nmap's version check sends its probes at nmap's own pace, faster than the rate you signed when a host has many open ports.
- Put printers, medical devices and machine controllers under `excluded`.
- A server can hide what it runs from nmap, and Knight then tests no website on that port. `knight plan` names the open ports it passed over, so look at those by hand.

## Safety notes

- **Fragile hosts.** Printers, building controllers, medical devices and industrial gear can hang or reboot under version probes. The port scan runs at the scope's `requests_per_second_per_target` through `--max-rate`, but nmap applies that limit only to its port scan and host discovery: the version probes `-sV` sends to each open port, and the version scripts it runs there, keep nmap's own timing and are not held to the scope's rate (nmap's manual, under `--max-rate`; [known-gaps.md](../engineering/known-gaps.md)). Version intensity stays at the default, and fragile hosts go in the scope's exclusions or get a Transmission Control Protocol (TCP) connect, top-100 profile only. Signs of distress are a stop condition.
- **No scripts chosen by a call of `nmap`.** The scripts that only look run under a tool row of their own, [`nmap-scripts`](#nmaps-look-scripts), from lists fixed in its profiles. The Nmap Scripting Engine has `intrusive`, `vuln`, `exploit` and `dos` categories; `dos` scripts "may cause a denial of service" [23]. The `nmap` profile forbids `--script`, `-sC` and `-A`, so no call of it adds a script. Version detection (`-sV`), which every nmap profile runs, does run the scripts in nmap's `version` category against the open ports it finds: nmap 7.993 fixed a regression that had kept most of them from running (nmap issue 3557 on GitHub). No version script that is also `intrusive`, `vuln`, `dos`, `exploit` or `brute` ships in Knight's image: `containers/nmap/Dockerfile` removes the two 7.993 has, with their `script.db` lines, `iec61850-mms` (`intrusive`, TCP port 102) and `wdb-version` (`vuln`, User Datagram Protocol (UDP) port 17185, which no profile's `-sV` reaches), and the build fails when a release brings another, unless the Dockerfile's allowlist names it; the list is empty. The version scripts left still query the services they find, some industrial ones among them that nmap does not class `safe`, such as `s7-info` on TCP port 102, `enip-info` and `fox-info`.
- **Discovered names are not scope.** A name found by an OSINT lookup is a candidate. It stays out of every lane until the operator adds it to the signed scope. This stops a planted DNS record from pointing Knight at a third party.
- **One host per call.** Every call names exactly one host: a hostname or a single Internet Protocol (IP) address. Classless Inter-Domain Routing (CIDR) ranges belong in the scope only, and an IP target matches scope, exclusion and decoy entries as a network, so the same address written two ways still matches. The gate has no wildcard domains, so each in-scope name is listed.
- **Excluded names and their addresses.** The addresses of excluded and decoy hostnames are listed under `resolved` in the signed scope, and the gate refuses them as well as the names, so a call to an excluded host's IP inside an in-scope range is refused. A scope that lists such a name with no key there is refused whole. Nothing in Knight writes `resolved` yet ([scope.md](../scope.md)).
- **Hostile output.** Banners, certificate fields and text (TXT) records are attacker controlled. Parsers cap field lengths and strip control characters. nmap's XML is refused in any encoding but 8-bit Unicode Transformation Format (UTF-8), the only one nmap writes. Knight's own doctype check lets through only a bare doctype, such as the `<!DOCTYPE nmaprun>` nmap writes: it refuses an internal document type definition (DTD) subset, since an attribute default there can write attributes the scan never did, and a doctype that names an external DTD, since under one the parser drops an undeclared entity reference in an attribute without a word. defusedxml reads the rest and refuses any entity definition. testssl.sh's Hypertext Markup Language (HTML) output had a cross-site scripting bug fixed in 3.2.4 [13]; Knight reads only its JSON.
- **No raw sockets.** nmap and naabu open full connections. Knight has no SYN scan and no operating system detection. UDP ports are asked by naabu alone, when a person asks for it (`udp_common`, `udp_listed`), and only a service that answers is found; the scripts and versions of nmap's that need UDP do not run.
- **Name resolution.** The harness resolves the target and checks the address against the scope before the call: a lab name on the lab network, any other name over DNS over HTTPS (Hypertext Transfer Protocol Secure) through every configured resolver, with DNS Security Extensions (DNSSEC) validated where signed ([decision 0023](../decisions/0023-network-modes.md)). Profiles pass that address (`{resolved_ip}`) with `-n`, so nmap does no DNS lookups of its own and a short time to live or a rebinding answer cannot point the scan elsewhere. `-Pn` scans every listed host instead of trusting unprivileged host discovery, which probes only ports 80 and 443 and would mark a host down silently. `--max-rate` counts packets, so for nmap's port scan the scope's per-target rate acts as a packet ceiling; version detection is not held to it (**Fragile hosts** above).

## Sources

1. Nmap changelog: https://nmap.org/changelog.html
2. Nmap XML output: https://nmap.org/book/output-formats-xml-output.html
3. Nmap Public Source License: https://nmap.org/npsl/
4. NPSL annotated: https://nmap.org/npsl/npsl-annotated.html
5. Nmap OEM: https://nmap.org/oem/
6. subfinder latest release: https://api.github.com/repos/projectdiscovery/subfinder/releases/latest
7. subfinder repository metadata: https://api.github.com/repos/projectdiscovery/subfinder
8. subfinder README: https://raw.githubusercontent.com/projectdiscovery/subfinder/dev/README.md
9. subfinder install and provider keys: https://docs.projectdiscovery.io/opensource/subfinder/install
10. dnsx latest release: https://api.github.com/repos/projectdiscovery/dnsx/releases/latest
11. dnsx repository metadata: https://api.github.com/repos/projectdiscovery/dnsx
12. dnsx README: https://raw.githubusercontent.com/projectdiscovery/dnsx/dev/README.md
13. testssl.sh releases: https://api.github.com/repos/testssl/testssl.sh/releases?per_page=3
14. testssl.sh repository: https://github.com/testssl/testssl.sh
15. testssl.sh manual: https://raw.githubusercontent.com/testssl/testssl.sh/3.2/doc/testssl.1.md
16. Tenable store: https://www.tenable.com/buy
17. Tenable Nessus API key documentation: https://docs.tenable.com/nessus/Content/GenerateAnAPIKey.htm
18. Shodan plans: https://account.shodan.io/billing
19. Censys pricing: https://censys.com/pricing/
20. ProjectDiscovery pricing: https://projectdiscovery.io/pricing
21. Qualys SSL Labs terms of use: https://www.ssllabs.com/downloads/Qualys_SSL_Labs_Terms_of_Use.pdf
22. SSL Labs API v4 documentation: https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md
23. Nmap Scripting Engine usage and categories: https://nmap.org/book/nse-usage.html
24. naabu repository and license: https://github.com/projectdiscovery/naabu and https://github.com/projectdiscovery/naabu/blob/main/LICENSE.md
25. naabu releases (v2.8.0, 2026-12-02): https://github.com/projectdiscovery/naabu/releases
26. RustScan repository and license: https://github.com/bee-san/RustScan
27. masscan repository and license: https://github.com/robertdavidgraham/masscan
