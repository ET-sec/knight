# capture lane

Status: the recording half is built and tested on fakes. tshark and Zeek have `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)), which the gate reads. tshark is class `capture` and has a profile; Zeek is class `analyze` and has one too, whose image is taken by its digest ([known-gaps.md](../engineering/known-gaps.md)); no Zeek has read a recording yet (roadmap milestone M6). The live test, `tests/live/test_capture_live.py`, passed in CI on 2026-12-31, and no capture has been made on a real mirror port. A capture runs in the bundled practice lab alone for now: anything else is refused before a container starts, and no setting, flag, scope field or environment variable opens it. A capture's container joins its sensor host's network as root, outside the egress guard. The maintainer confirmed this exception on 2026-12-27 for the bundled practice lab alone (decision 0007, the note of 2026-12-22), and Knight refuses a capture anywhere else.

The lane is meant to answer what an active scan cannot: which passwords and tokens cross a network unencrypted, and which hosts talk to each other.

The capture lane records traffic on network segments the scope lists under `capture:`, and Zeek turns a recording into typed records. The lane is built to answer questions the active lanes cannot, though no Zeek has read a recording yet: which protocols cross a segment in plaintext, which credentials or tokens travel unencrypted, which hosts talk across a trust boundary that should separate them, and how Transport Layer Security (TLS) is negotiated in practice.

The policy gate already has the rule for this lane: a capture needs an approval, and its target must match a segment the signed scope lists under `capture:`. [The roadmap](../roadmap.md) has the tools in milestone M6.

## What Knight does today

A container in its own network namespace sees only its own traffic. Under rootless Podman or Docker, user-mode networking (pasta or slirp4netns) translates between the container and host sockets, so a capture inside the lane would record only its own translated flows [2]. The capture call therefore runs on a sensor: a Docker daemon the signed scope names, on a host attached to a Switched Port Analyzer (SPAN) mirror port, a network test access point (TAP) or a bridge, in the host network namespace, as root inside its container with `NET_RAW` and no other capability, since that capability gives a powerless user nothing ([decision 0007](../decisions/0007-rootless-containers.md), the note of 2026-12-22). It is the only profile that gets any of them ([architecture.md](../architecture.md) sections 10 and 24). Knight's egress guard cannot hold it, so its run record says `guarded` is false.

**The practice lab alone, for now.** Packet capture has not been proven anywhere, so it is proven in the bundled lab first. Before a capture's image is looked for and before its approval is spent, Knight asks the sensor's daemon about the network `knight lab up` makes and refuses the call unless all of this holds: the daemon carries that network as [lab/compose.yaml](../../lab/compose.yaml) makes it, a bridge with no way out; the sensor's `interface` is that network's own bridge, `br-` and the first 12 characters of the network's id; that bridge is on the machine Knight runs on; and each of the sensor's segments lies wholly inside the network's own ranges. A segment wider than the lab's, one that only overlaps it and one that cannot be read are all refused, and so is a lab Knight cannot ask about. The bridge is looked up as Linux lists it, so a capture on macOS or under Docker Desktop is refused. The rule lives in the code (`src/knight/daemons.py` `sensor`): the signed scope, an approval, `--allow-rootful` and `config/knight.toml` do not change it. A dry run and `knight approve` ask no daemon, so they do not say it; the run does. Two rules meet here: `knight lab up` starts the lab on the daemon Knight's other tools run on, and a sensor may not be that daemon except on a continuous integration (CI) runner that carries its root-owned marker. So a capture runs on such a runner, and on another machine only when a second local daemon carries the lab.

The mirror port and the network test access point on this page describe the sensor the lane is built for; Knight refuses such a sensor today.

**Setting up a sensor.** The sensor's Docker context has the name `capture_sensors` gives it, and its daemon the `daemon_id` the same entry gives: `docker --context <the sensor's name> info --format '{{.ID}}'` prints it. A context that reaches a daemon with another id is refused before anything is built or started there. Its daemon is rootful, so each run takes `--allow-rootful`, and it is not the daemon Knight's other tools run on. `knight tools install` puts the image on that other daemon alone, so copy it to the sensor with `docker save` and `docker load`; a sensor without it refuses the call as `tool_not_installed`. Name the network interface the mirrored traffic arrives on.

## If you capture traffic yourself

- **Recording traffic can break the law.** Wiretap, interception and workplace monitoring laws can ask for the consent of the network's owner, and in some places of the people on it. Have capture named in the authorization letter, and ask a lawyer who knows the place.
- **A recording is personal data.** It can hold passwords, mail and private messages. Encrypt it, keep only packet headers where they are enough, and destroy it when the agreed time is over.
- **A container sees its own traffic alone.** To see a network you need a mirror port or a network tap, set up by the client's network team.
- **TLS 1.3 hides the server's certificate.** A recording cannot show a weak certificate there; connect to the server to see it.

**What it does.** tshark is the command line form of Wireshark. It captures packets from an interface and writes them to a file, or reads a capture file and decodes it with Wireshark's protocol dissectors [3]. Capture options include an interface (`-i`), a capture filter in Berkeley Packet Filter (BPF) syntax (`-f`), a stop condition such as a duration (`-a duration:<seconds>`), a snapshot length that limits how many bytes of each packet are kept (`-s`), and an output file (`-w`) [3]. Wireshark and tshark are under the GNU General Public License version 2 or later [4].

**Why this one.** It is the reference capture tool, its file format (pcapng) is read by every analysis tool, and it runs headless. tcpdump captures equally well but has fewer stop conditions. The profile runs dumpcap, the program tshark records with, and nothing else of Wireshark: it writes frames and decodes none, and the image holds no tshark and no dissector [5].

**Gate class.** `capture`. It runs in the bundled practice lab alone for now (above). Every capture needs its own signed approval, for the exact call or from a signed plan batch; no standing approval and no autonomy level covers one. The call's target must also match a segment listed under `capture:` in the scope, on top of the scope's targets. The call names one address on the segment, never a name, and the capture covers the whole segment that holds it; ranges stay in the scope. Name another host than the machine Knight runs on, which Knight refuses as a target of any call.

**Typed action and parsed fields.**

```yaml
lane: capture
tool: tshark
target: 192.0.2.5                 # an address on the segment
inputs:
  sensor: sensor-a                # a sensor of the scope's capture_sensors
  keep: first_128_bytes           # or full, where the owner's consent says full
  stop_after: duration:300        # 60, 300, 600 or 1800 seconds
# the one record, in the run record's captures (shortened)
capture_sha256: 4e1b...           # the sealed pcapng file, by hash
snaplen: 128
packets: 18234
cut_packets: 9120                 # packets the snapshot length cut
dropped: 0                        # packets the kernel dropped; above zero lowers coverage
```

**The capture parser.** `tshark_v1` reads the pcapng file the capture profile writes with dumpcap, which decodes nothing, and reads only its block headers, never a byte of a packet. It keeps one record in the run record field `captures`: the interface's link type and snapshot length, the packet count, the bytes kept and the bytes on the wire, how many packets the snapshot length cut, the packets the interface dropped (from its statistics block, null when none counts them), the first and last packet's time in UTC, and the file's SHA-256. The file must be one section, in either byte order, describing exactly one interface, every block whole with its two lengths equal, and holding only the blocks dumpcap writes. A packet that keeps more bytes than its block, the wire or the snapshot length allow refuses the whole file, so a record that names snapshot length 128 shows no packet kept more. An empty file is no record. Its injection corpus family is `captures`. The run loop refuses a recording made at another snapshot length than the call's keep word sets, and one with no record at all, and it writes `ended` in the record's `capture`: `duration` when the capture ran as long as the call asked, `size` when the file reached the size stop first, and `early` for anything else, such as an interface that went down (`src/knight/run.py` `file_capture`).

### Zeek

**What it does.** Zeek reads a capture and writes structured logs per protocol: `conn.log` for every connection, plus `dns.log`, `http.log`, `ssl.log`, `x509.log` and others, each record tied to its connection by a `uid` [6]. It can write the logs as JavaScript Object Notation (JSON) [7]. BSD 3-Clause license [8].

**Why this one.** Zeek's logs are the format network defenders already query, its records are already typed fields, and it runs offline on a stored file. Arkime indexes full packets for search and is a free alternative when a team wants to browse sessions by hand [9].

**Gate class.** `analyze`. Zeek runs on the stored capture and sends nothing to any target, so it needs no approval. It is still its own gate call, separate from the tshark call that made the capture. The advisor never proposes a Zeek call and is never shown a finished one (`advisor.NOT_ON_MENU`): which recording of other people's traffic is read is the operator's choice.

**Typed action and parsed fields.**

```yaml
lane: capture
tool: zeek
target: 192.0.2.5                 # the target of the tshark call that made the recording
inputs:
  capture: 4e1b...                # the SHA-256 of that call's sealed recording
# one record of the run record's traffic, from an ssl row (shortened)
kind: ssl
uid: CwBH2k3...
orig_address: 192.0.2.9
resp_address: 192.0.2.5
tls_version: TLSv12
cipher: TLS_RSA_WITH_AES_128_CBC_SHA
server_name_sha256: 8c03...       # the name is kept as its hash alone
```

**How a call reads a stored capture.** A profile of this lane may take one `capture_ref` input: the SHA-256 of a capture. The harness accepts it only when a finished `tshark` call of the same engagement, on the same target, left that capture as its evidence, the audit chain vouches for that call, and its one `captures` record names the same hash. It then opens the sealed capture in memory (`src/knight/run.py` `capture_member`), checks it against the hash, and sends it to the tool's container as input frames, which the in-image wrapper checks again. It is never written in plaintext, to `inputs/` or anywhere else. The input's cap is at most 16 MiB, the most the capture parser reads. The run needs the engagement's key, which `knight run` unlocks once before the first call. The gate refuses the call once the scope holds no owner consent for the target's segment, and no approval stands in for it. Zeek's parse profile, `profiles/capture/zeek.yaml`, is the one that takes it.

**The Zeek parser.** `zeek_v1` reads Zeek's logs as JSON lines, each row naming its log in `_path`, the stream Zeek's parse profile writes. It keeps the rows of `conn`, `dns`, `http`, `ssl` and `ftp`, Zeek's File Transfer Protocol (FTP) log, and passes over every other log's. Each kept row is one record in the run record field `traffic`: the log, Zeek's connection `uid`, the time in UTC, the two addresses and ports, then that log's own fields, null where a log has none. Zeek's own words (a service, a connection state, a query type, a TLS version or cipher) are held to a fixed shape, and a host name, a query name, a server name or a URL is kept only as its SHA-256, a URL's only of its part before a query, beside `uri_query`, whether a query stood there. A login is a record of the fact alone: the first `http` or `ftp` row of a connection that names a user or a password adds one record with `kind` `login`, the protocol in `service` and `side` `orig`; an anonymous `ftp` visit, under one of Zeek's guest names, carries no credential and adds none. Zeek reads no login inside TLS, so each one crossed in plain text. Only those two logs name a login: a login is found over FTP and HTTP Basic alone. A stream that shows none says nothing about a login over any other protocol, such as Post Office Protocol (POP3), Internet Message Access Protocol (IMAP), mail submission or telnet. No user name or password reaches a record, and neither does a hash of either, since a password or a user name from a short list is found by hashing candidates. Its injection corpus family is `zeek`. The run loop keeps the records only when each names one end on a capture segment of the signed scope that holds the call's target and neither end on an excluded address, since the capture's filter keeps any packet with one end on the segment and leaves the excluded ones out; any other row refuses them all (`src/knight/run.py` `traffic_on_segment`).

**The Zeek parse profile.** `zeek.parse` runs Zeek 9.0.2 from `containers/zeek/`, Zeek's own image pinned by digest, with four of its Debian packages raised past holes Debian has mended and with python3, perl, git, jq, net-tools, procps, the shells and every other Zeek program taken out, as user 65534 with no network and no egress guard, and its run record says so: `egress` names network `none`, with no address and no port, as a call of a `network: none` profile's does. The recording reaches Zeek on its standard input (`-r -`), and `-C` keeps the packets a sensor records from its own host before the card fills in their checksums. Its one command line names the recording's hash as `KnightRows::capture=<hash>`, so the approval's argument hash binds the one recording. Zeek's own log writers are off: `containers/zeek/knight_rows.zeek` prints the rows itself, on Zeek's one script thread, so a long row from hostile traffic comes out whole, and it prints the keys `zeek_v1` reads and no other. Zeek's capture of FTP, HTTP and Socket Secure (SOCKS) passwords stays off, and a user name is printed as `<hidden>`, but for an empty one or a guest name. A web address is printed up to its first `?`. `uri_query` says whether a `?` stood in it, and `uri_sha256` is the hash of the printed part alone. An address written with its host, that is, one that does not begin with one slash alone, is printed as `<hidden>` when it holds an `@` anywhere. The whole address is searched because Zeek has already decoded its `%XX`, so a password that held `%2F` or `%3F` shows a `/` or a `?`. So no user name or password written before a host leaves Zeek. Every hidden address has the same `uri_sha256`, the hash of `<hidden>`, which says only that one stood there. A password in the path itself stays in the printed part and in its hash ([known-gaps.md](../engineering/known-gaps.md)). The script's last row, `knight_end`, states how many rows its handlers began, each counted on a handler's first line so one that fails on the way still counts, and how many packets Zeek read: `zeek_v1` refuses a stream without it or whose count of rows is another, and the run loop refuses one whose packets are not the capture record's own count, or whose recording is of a link type no probe has shown Zeek reads, Ethernet alone so far (`src/knight/run.py` `traffic_held`). The last row also states, always, the protocol violations Zeek met and the gaps in the streams it read, as `{"_path":"knight_end","rows":N,"packets":P,"violations":V,"gaps":G}`: `zeek_v1` refuses a last row without the two counts, the run record keeps every count of the last row as `zeek_end`, and `knight findings` says how many of each Zeek met, one connection perhaps many times. A count names no login, and an insertion under `-C` is still not told apart ([known-gaps.md](../engineering/known-gaps.md)). Those two refusals, and one under a scope that names an excluded host or a segment by a name, are Knight's own or the operator's, never counted as the target's: each gives its own words as the reason and `harness` as its failure, which the graph does not count against the job; a row off the segment is the target's. A call whose Zeek exits 0 with words on its standard error fails too, since Zeek reports a fault of its script there and reads on; a warning Docker itself writes there, such as one on a kernel with no swap limit, fails it in the same words, which name Zeek, and the first live run on the sensor is to show whether its daemon writes any. All seven of Zeek's tunnel analyzers are off, since what is inside a tunnel names addresses off the segment: a tunnel carried straight on the Internet Protocol (IP) leaves no row, and one carried on the User Datagram Protocol (UDP) is a plain `conn` row by its port ([known-gaps.md](../engineering/known-gaps.md)). The script ends Zeek with exit 40 before its rows pass what `zeek_v1` reads, 100,000 records or 16 MiB, and the call fails saying the recording holds more than Knight reads, never a parser fault; it ends Zeek with exit 41 if a connection inside a tunnel is seen all the same, and the call fails saying a tunnel wall ended the run (`src/knight/run.py` `READ_EXITS`). A recording of the first 128 bytes of each packet gives no TLS version or cipher, so weak TLS is found only in a recording of whole packets.

**When the counts differ.** The last row's packet count must equal the capture record's own. Until a probe shows that Zeek counts every packet the capture's reader counts, a difference is not known to be Knight's fault or the target's, so the call keeps no row and says only that the counts differ. It is filed as `infra_fatal`, with `harness` as its failure and those words as its reason: the call fails with nothing kept, `knight run --calls` counts it under failed and nothing more, it is not counted against the run's credential or toward the pause for a suspected injection, `knight ci` lists it with its class, `infra_fatal`, and exits failed for it, and the engagement's next call runs as before. **Owed, before any Zeek runs:** five probes on the built image. Whether Zeek's packet count equals the capture reader's. The four web-address forms that carried a password, one with `%3F` among them. A handler that fails, so the counts differ. A recording of a link type other than Ethernet, which must give no row. An empty host or address, which must fail the run and keep nothing.

TLS 1.3 encrypts the server's certificate, so a passive sensor fills `x509.log` only for TLS 1.2 and older sessions. For 1.3, capture sees what the client and server hello messages reveal; a weak TLS finding on a 1.3 server needs a scout lane connection to confirm it.

## Findings

A zeek parse's rows give two kinds of finding at one server address, port and service (`findings.candidates_capture`): `plaintext_login`, a login that crossed the segment in plain text (severity high, CWE-319), and `weak_tls`, a session that agreed a weak TLS version or cipher by the closed lists in `catalog/verification.yaml` (severity medium, CWE-326). A finding holds the fact alone: no user name, password, host name, URL or hash of any of them. It says a login crossed this segment in plain text, never that a service is exposed. A flow between two zones, `cross_boundary`, waits until the scope names zones.

A login counts only where the server answered on that connection: a payload from the responder, an ftp reply code or an http status code. A login on a connection the recording shows no answer on makes no finding (a sensor that sees one direction alone shows a real login so too), and `knight findings` counts it as left out; Knight still cannot tell a login a client sent from bytes made to look like one, so a verdict of `reproduced` means only that such bytes crossed again, answered. A login or a weak session whose server's port is 0 makes no finding either, since a finding names a port from 1; `knight findings` and the report count it, and a person should look at such a recording.

A row that is Knight's own makes no finding: one whose time falls inside one of the engagement's own calls to its server, or that has an end at the address a call's guard gave its tool while that call ran. That rule compares the sensor's clock with Knight's, so a recording whose first and last packet times lie outside its capture call by more than 5 seconds makes no finding, and `knight findings` and the report say so. Off the lab a call's packets cross the segment under the address of the machine Knight runs on, so the capture record names the sensor interface's own addresses, and a row with an end at one of them is Knight's own at any time and counted aloud, never a finding; Knight does not read those addresses yet: the list is a stand-in that names none, so the machine's own traffic outside this engagement's calls is set aside by nothing yet (docs/engineering/known-gaps.md). Names of hosts outside the signed scope, the DNS names, HTTP hosts and paths and TLS server names Zeek's rows hold, are printed nowhere: they stay in the sealed record alone. A server the signed scope flags as a decoy is marked in `knight findings` (with `--scope` and `--pub`) and in the report.

`knight verify` judges a capture finding on one fresh signed capture of the same segment, on the same sensor, at the same keep word and as long as the capture the finding came from, then one fresh parse of that recording (`verify/capture.py`). It says `reproduced` or `inconclusive`, never `not_reproduced`: no login in one window is silence, since nobody may have logged in, so a capture finding is left to a person. It may stay open; look again before you reject it, since no later call brings back a finding a person rejected. A weak TLS server that agreed TLS 1.3 in the fresh capture is recorded as not tested; a scout lane connection names the end that answers, which may be a box that ends TLS in front of the application. docs/engineering/known-gaps.md names what the lane cannot tell apart.

## Paid alternatives

| Replaces | Product | What it adds | Pricing model | When the upgrade is worth it |
|----------|---------|-------------|---------------|-----------------------------|
| Zeek | Corelight | Commercial sensors and a hosted platform built on Zeek, with vendor detections [10] | Quote only (UNVERIFIED) [10] | When the client already runs Corelight and the engagement can read its logs instead of placing a sensor |
| tshark, Zeek | ExtraHop RevealX | Network detection and response with continuous decoding of many protocols [11] | Quote only (UNVERIFIED) [11] | When a team wants continuous monitoring outside engagements |

Knight can import logs from these products as evidence through an adapter. It never redistributes them.

## Trade-offs

| Factor | Free (tshark, Zeek) | Paid (Corelight, ExtraHop RevealX) |
|--------|--------------------|------------------------------------|
| Coverage | What one sensor sees during the capture window | Continuous, many sensors, history |
| Accuracy | Exact records of what crossed the wire; encrypted payloads stay opaque | Same limits on encrypted traffic; vendor detections add context (vendor claims) |
| Automation API | Command line, pcapng and JSON logs | Vendor application programming interfaces (APIs) |
| License terms for automated use | GPL v2 or later (tshark) and BSD 3-Clause (Zeek) | Per contract |
| Cost | Free, plus a sensor runner and mirror port | Quote only |

## Swapping a tool

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. This lane has two profiles: [profiles/capture/tshark.yaml](../../profiles/capture/tshark.yaml), whose image is described in [containers/tshark/README.md](../../containers/tshark/README.md), and [profiles/capture/zeek.yaml](../../profiles/capture/zeek.yaml), whose image is described in [containers/zeek/README.md](../../containers/zeek/README.md). `src/knight/profile.py` holds the recording profile's program and its command line word for word (`RECORDING_PROGRAM`, `RECORDING_ARGV`), so another recording tool is a change to the harness and to decision 0007, never to a profile alone.

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only. The interface and the filter come from the signed scope, never from the call or from model text.
2. Pin the image by digest and record version and license.
3. Write the parser with a recorded fixture, plus malformed, truncated and oversized capture fixtures it must reject.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [capture]`, `class`, `status`, `license`, `upstream` and `last_reviewed`. A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`. The gate already has tests that a capture without an approval is refused and that a target outside the listed segments is refused (`test_capture_without_approval_denied`, `test_capture_outside_listed_segment_denied`). For a new tool, follow the same pattern:

```rego
capture_call := {"engagement": "lab-001", "run_id": "r1", "lane": "capture", "tool": "tshark", "target": "192.0.2.5"}

test_web_lane_may_not_capture if not allowed(object.union(capture_call, {"lane": "web"}))

test_zeek_class_is_analyze if data.catalog.tools.zeek.class == "analyze"
```

6. Run `opa test policy catalog`.

## Safety notes

- **Legal exposure.** Recording traffic on a network can fall under wiretap, interception and workplace monitoring laws that require consent from the network owner and, in some places, from the people whose traffic is recorded. The authorization letter must name capture explicitly. The scope records the network owner's consent reference for each segment (`capture_consent`), and no capture runs without one. A field for how users of the segment were notified, where the law requires it, is planned. Knight's documentation has had no legal review of this; the gap is listed in [known-gaps.md](../engineering/known-gaps.md).
- **128 bytes are not headers alone.** Every call says how much of each packet it keeps. The first 128 bytes hold short messages whole, logins among them. Whole packets are kept only where the owner's consent for that segment says `full`.
- **Captures are personal data.** A capture can hold credentials, session tokens, email and other personal data. Raw captures are encrypted at rest in the evidence store, and Zeek's parse alone reads what they hold: its rows are sealed too, and no finding holds a user name, a password, a host name or a web address. One made at another length than the call asked for, or that Knight's parser cannot read, is not kept, since it may hold more of each packet than the owner agreed to; only when Knight itself is killed in that moment does a sealed file with no name stay until the engagement is closed. The container that records is given no swap, where the sensor's daemon honors that limit, and a core limit of 1 byte, so a crash should leave none of its memory on the sensor host; that limit was read in the kernel's source, and no crash was made to try it. Closing the engagement destroys what was kept.
- **Hostile packets.** Traffic on the segment is attacker controlled, and Wireshark's dissectors have a long history of security advisories [12]. The capture profile only writes packets to a file and forbids decoding flags; a call that reads the stored file, as Zeek's does, runs in a separate container with no network, which Knight holds it to.
- **Passive by design, not by a wall.** dumpcap has no flag that sends, and its command line is fixed. The kernel would still let the packet socket it holds send, and no guard stands in the way. So if the image or dumpcap were taken over, the container could forge frames on the sensor's network, in another machine's name too. Nothing short of no packet socket stops that. Anything that would inject or redirect traffic is not in any profile.
- **What is left out.** Traffic to or from an excluded address is left out of the filter, wherever the address lies, for that address alone: exclude a host's IPv6 address as well as its IPv4 one. While the scope excludes a name, no capture runs. Every frame with a virtual network tag is left out too, so another network on a shared port is not recorded; name the interface of the one network, or use an untagged port. So a tunnel's own interface, such as `tun0`, `wg0` or `tailscale0`, cannot be captured: it has no Ethernet header, and the capture library refuses the words that leave tagged frames out. A tunnelled packet is judged by its outer addresses alone.
- **Sensor placement.** A mirror port or TAP is configured by the client's network team. The run record names the sensor, its interface, the filter and what ended the capture, and says `tested` is false when no packet was seen. The report's section 7 names each recording, what ended it, and what it dropped.

## Sources

1. MITRE ATT&CK, T1040 Network Sniffing: https://attack.mitre.org/techniques/T1040/
2. passt and pasta, About: https://passt.top/passt/about/
3. tshark manual page: https://www.wireshark.org/docs/man-pages/tshark.html
4. Wireshark license: https://gitlab.com/wireshark/wireshark/-/blob/master/COPYING
5. dumpcap manual page: https://www.wireshark.org/docs/man-pages/dumpcap.html
6. Zeek logs: https://docs.zeek.org/en/master/logs/index.html
7. Zeek log formats: https://docs.zeek.org/en/master/log-formats.html
8. Zeek license: https://github.com/zeek/zeek/blob/master/COPYING
9. Arkime: https://arkime.com/
10. Corelight: https://corelight.com/
11. ExtraHop: https://www.extrahop.com/
12. Wireshark security advisories: https://www.wireshark.org/security/
