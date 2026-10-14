# capture lane

Status: design. tshark and Zeek have `status: current` in the tool catalog ([catalog/tools.yaml](../../catalog/tools.yaml)), which the gate reads. tshark is class `capture` and Zeek is class `analyze`. The sensor runner, profiles and parsers are planned (roadmap milestone M6) and do not run yet.

## What this lane tests

The capture lane records traffic on network segments the scope lists under `capture:` and turns it into typed records. It answers questions the active lanes cannot: which protocols cross a segment in plaintext, which credentials or tokens travel unencrypted, which hosts talk across a trust boundary that should separate them, and how Transport Layer Security (TLS) is negotiated in practice. It also records Knight's own traffic for the evidence chain.

Coverage maps to MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) technique T1040 Network Sniffing, under tactics TA0006 Credential Access and TA0007 Discovery [1]. The lane is passive: it never injects, spoofs or redirects traffic, so adversary-in-the-middle techniques such as Address Resolution Protocol (ARP) spoofing are out of scope.

## How the lane sees traffic

A container in its own network namespace sees only its own traffic. Under rootless Podman or Docker, user-mode networking (pasta or slirp4netns) translates between the container and host sockets, so a capture inside the lane would record only its own translated flows [2]. The capture lane therefore runs on a dedicated sensor runner attached to a mirror port (switch port analyzer, SPAN), a network test access point (TAP) or a bridge, in the host network namespace, with `NET_RAW` and `NET_ADMIN`. It is the only lane allowed host networking for capture, and only on runners the scope names ([architecture.md](../architecture.md) sections 10 and 24).

## Default tools

### tshark

**What it does.** tshark is the command line form of Wireshark. It captures packets from an interface and writes them to a file, or reads a capture file and decodes it with Wireshark's protocol dissectors [3]. Capture options include an interface (`-i`), a capture filter in Berkeley Packet Filter (BPF) syntax (`-f`), a stop condition such as a duration (`-a duration:<seconds>`), a snapshot length that limits how many bytes of each packet are kept (`-s`), and an output file (`-w`) [3]. Wireshark and tshark are under the GNU General Public License version 2 or later [4].

**Why this one.** It is the reference capture tool, its file format (pcapng) is read by every analysis tool, and it runs headless. tcpdump captures equally well but has fewer stop conditions; dumpcap, which tshark uses underneath, can be called directly if a profile needs only the raw capture [5].

**Gate class.** `capture`. Every capture needs an approval (a signed approval for the exact call or a batch approval over a plan; for a planned call, a standing approval in the signed scope at autonomy level `standing` or `autonomous`, or level `autonomous` itself, also covers it), and the call's target must match a segment listed under `capture:` in the scope as well as the scope's targets. The call names one host on the segment, usually the sensor's own address on the mirrored network; ranges stay in the scope.

**Typed action and parsed fields.**

```yaml
action: tshark.capture
in:
  segment_ref: segment#2          # a segment from the scope's capture block
  sensor_ref: runner#4            # a sensor runner the scope names for this segment
  duration: 10m                   # enum: 5m, 10m, 30m
  keep: headers                   # enum: headers (short snapshot length), full (needs the scope to allow payload capture)
out:
  capture_ref: capture#7          # the stored pcapng file, by hash
  capture_sha256: 4e1b...
  packets: 182340
  bytes: 96331210
  dropped: 0                      # packets the kernel dropped; above zero lowers coverage
  started_at: 2026-10-15T14:00:00Z
  ended_at: 2026-10-15T14:10:00Z
  basis: observed
```

### Zeek

**What it does.** Zeek reads a capture and writes structured logs per protocol: `conn.log` for every connection, plus `dns.log`, `http.log`, `ssl.log`, `x509.log` and others, each record tied to its connection by a `uid` [6]. It can write the logs as JavaScript Object Notation (JSON) [7]. BSD 3-Clause license [8].

**Why this one.** Zeek's logs are the format network defenders already query, its records are already typed fields, and it runs offline on a stored file. Arkime indexes full packets for search and is a free alternative when a team wants to browse sessions by hand [9].

**Gate class.** `analyze`. Zeek runs on the stored capture and sends nothing to any target, so it needs no approval. It is still its own gate call, separate from the tshark call that made the capture.

**Typed action and parsed fields.**

```yaml
action: zeek.parse
in:
  capture_ref: capture#7
  log_set: core                   # enum: core (conn, dns, http, ssl, x509), full
out:                              # one record per log entry, for example from ssl.log
  uid: CwBH2k3...
  orig_ref: asset#14              # resolved from the address; raw addresses stay in the evidence store
  resp_ref: asset#22
  service: ssl
  version: TLSv12
  cipher: TLS_RSA_WITH_AES_128_CBC_SHA
  server_name_sha256: 8c03...     # names and URLs are stored, the planner sees references
  basis: observed
```

TLS 1.3 encrypts the server's certificate, so a passive sensor fills `x509.log` only for TLS 1.2 and older sessions. For 1.3, capture sees what the client and server hello messages reveal; a weak TLS finding on a 1.3 server needs a scout lane connection to confirm it.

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

A tool profile is a YAML Ain't Markup Language (YAML) file that fixes how a tool runs. Each tool has one file per catalog profile at `profiles/<lane>/<tool>.<profile>.yaml`, or `profiles/<lane>/<tool>.yaml` for a tool with no catalog profiles. [maintenance.md](../maintenance.md#attaching-a-tool) walks through every field. The example below is a design sketch in an older format.

```yaml
id: tshark.capture
tool: tshark
lane: capture
class: capture
image: <registry>/knight-tshark@sha256:<digest>
license: GPL-2.0-or-later
attack: [T1040]
inputs:
  segment_ref: {type: segment_ref, required: true}
  sensor_ref: {type: runner_ref, kind: sensor, required: true}
  duration: {type: enum, values: [5m, 10m, 30m]}
  keep: {type: enum, values: [headers, full]}
argv_by_keep:
  headers: [tshark, -i, "{sensor.interface}", -s, "128", -a, "duration:{duration_seconds}", -w, "{out_path}"]
  full: [tshark, -i, "{sensor.interface}", -a, "duration:{duration_seconds}", -w, "{out_path}"]
forbidden_flags: [-r, -T, -V, -X, -o, -z]   # capture only; decoding happens in Zeek on the stored file
runner: sensor                    # host network namespace, mirror port or TAP
capabilities: [NET_RAW, NET_ADMIN]
timeout: 35m
parser: pcapng_summary_v1
evidence: [pcapng]
```

To add or replace a tool:

1. Write the profile with fixed arguments and typed slots only. The interface comes from the sensor runner the scope names, never from model text.
2. Pin the image by digest and record version and license.
3. Write the parser with a recorded fixture, plus malformed, truncated and oversized capture fixtures it must reject.
4. Add or change the tool's entry in `catalog/tools.yaml`: `lanes: [capture]`, `class`, `status`, `license`, `upstream` and `last_reviewed`. A new tool enters as `proposed` and is promoted to `current` once its profile, parser, policy test and lab fixture exist. The gate reads lanes and class from the catalog, so `policy/gate.rego` itself does not change ([maintenance.md](../maintenance.md)).
5. Add policy tests to `policy/gate_test.rego`. The gate already has tests that a capture without an approval is refused and that a target outside the listed segments is refused (`test_capture_without_approval_denied`, `test_capture_outside_listed_segment_denied`). For a new tool, follow the same pattern:

```rego
capture_call := {"engagement": "lab-001", "run_id": "r1", "lane": "capture", "tool": "tshark", "target": "10.20.0.5"}

test_web_lane_may_not_capture if not allowed(object.union(capture_call, {"lane": "web"}))

test_zeek_class_is_analyze if data.catalog.tools.zeek.class == "analyze"
```

6. Run `opa test policy catalog`.

## Safety notes

- **Legal exposure.** Recording traffic on a network can fall under wiretap, interception and workplace monitoring laws that require consent from the network owner and, in some places, from the people whose traffic is recorded. The authorization letter must name capture explicitly. A scope field that records the network owner's consent reference, and how users of the segment were notified where the law requires it, is planned. Knight's documentation has had no legal review of this; the gap is listed in [LIMITATIONS.md](../../LIMITATIONS.md).
- **Headers by default.** The default profile keeps a short snapshot of each packet, enough for protocol headers and handshakes. Full payload capture runs only when the scope allows it for that segment.
- **Captures are personal data.** A capture can hold credentials, session tokens, email and other personal data. Raw captures are encrypted at rest in the evidence store, captured secrets are loot (vault only, never shown to a model), personal data is redacted from reports, and raw captures are destroyed at the end of retention.
- **Hostile packets.** Traffic on the segment is attacker controlled, and Wireshark's dissectors have a long history of security advisories [12]. The capture profile only writes packets to a file and forbids decoding flags; Zeek parses the stored file in a separate container with no network.
- **Passive only.** The lane never sends packets onto the segment. Anything that would inject or redirect traffic is not in any profile.
- **Sensor placement.** A mirror port or TAP is configured by the client's network team. Knight records which sensor saw which segment and for how long, and the report states what the sensor could not see.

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
