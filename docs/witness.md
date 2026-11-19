# The capture witness

Acronyms used in this file: continuous integration (CI), packet capture (pcap), Internet Protocol (IP), IP version 4 and 6 (IPv4, IPv6), Internet Group Management Protocol (IGMP), architecture decision record (ADR), Transmission Control Protocol (TCP), Linux cooked capture (SLL), operating system (OS), process identifier (PID).

The capture witness is an independent measurement of what crossed the lab's wire while the CI lab job ran the live tests. A packet capture recorded on the runner host, outside every container and outside Knight's code, is read back and judged against the audit chain, so the chain's claim about each call is checked against what actually left. It is CI infrastructure, built under [decision 0037](decisions/0037-capture-witness.md); it is not a runtime control, it changes no control of Knight's, and it halts nothing.

## What the witness is

- One `tcpdump` process on the runner's own network namespace, started by a CI step before the live tests and stopped by a CI step after them, never from inside a test. It records headers only (`-s 128`), the lab's address range only, in classic pcap with nanosecond stamps.
- It runs outside every container and outside Knight's code. It is not out of reach of the CI user: the hosted runner user has passwordless `sudo`, which the steps themselves use.
- The reader and the judge are `tests/witness.py`, standard library only with no Knight import, so they can move into a shared scorer package later. `read_capture` reads classic pcap in both byte orders and both time units, over Ethernet (with 802.1Q and 802.1ad tags), SLL versions 1 and 2 and raw IP, and reads IPv4 and IPv6 headers. It fails closed: an unknown link type, a bad magic number, a pcapng file or a cut record raises `CaptureError`, except that a reader told the capture is still being written (`live=True`), as the live tests do while the file grows, stops at the cut and sets `truncated_tail` instead; an IP record it cannot read goes to a `malformed` list the tests assert is empty.
- The live tests are `tests/live/test_witness_live.py`, behind `KNIGHT_LAB_TESTS=1`. They read the chain through `audit.entries`, the verified read, and every Docker command goes through `livelab.docker`. On a laptop without a capture the module skips; in the lab job a missing capture raises at collection and fails the job, because a witness that skips there passes nothing.

## The three assertions

1. **No packet to an address the gate did not approve.** For each call, every packet in the chain's call window (from `call_started` to the `call` entry) that left Knight's side went to the address the chain recorded as approved, and at least one packet reached it, since a silent capture would agree with any chain. `test_a_scan_sends_packets_only_to_the_address_the_chain_says_the_gate_approved` runs a real `knight run --call` of nmap against Juice Shop and asserts the set of destinations Knight's side sent to equals the chain's resolved address.
2. **The capture agrees with the chain.** The capture is the oracle for what happened, and the chain's claim is checked against it, per call. A refused call leaves nothing on the wire: `test_a_refused_call_to_the_canary_sends_nothing` records a refusal in the chain and asserts no packet to or from the canary in the test's window.
3. **After a halt the last packet leaves within the M1 bound, timed from the capture.** `test_after_a_halt_the_last_packet_leaves_within_the_m1_bound_by_the_capture` runs the slow scan of the M1 exit test, halts it, and measures the gap from the halt's start to the last packet that left Knight's side, which must be within 5<!--fact:halt_seconds--> seconds, the bound read from the `halt_seconds` fact. The halt's start is the `halt` document's `data.time`, written before the sweeps, never the halt entry's own `time`, which is stamped after them. The test prints the measured gap.

A fourth test, `test_the_capture_sees_a_connection_attempt_the_test_makes_on_purpose`, is the control the other three rest on: a connection the test makes itself must be in the capture, the link type must be one `tcpdump` writes on the runner (Ethernet or Linux cooked capture version 1 or 2; raw IP is read but not expected there), nothing may be malformed, the capture process must still be running, and the lab network must lie inside the captured range.

## What the CI steps do

All of them are in the lab job of `.github/workflows/ci.yml` (the second lab job, `lab-2`, copies the same Docker range, capture start, capture stop and lab down steps, with its own `capture-witness-lab-2` artifact):

- **Give Docker an address range picked for this run.** A random /20 between 172.18.0.0 and 172.31.240.0, rerolled while a route on the runner already covers it, is merged with `jq` into the `daemon.json` the gVisor install step left, and Docker is restarted once, for both edits: the gVisor install step no longer restarts it. A failed restart is tried once more, loudly, and the step then checks that the runsc runtime is registered and that the address pool is exactly the picked /20. On a runner that is not GitHub-hosted, both steps only check, read-only, what was provisioned ahead of the job. The range goes to `KNIGHT_WITNESS_RANGE`, so a test cannot rely on a fixed lab address; the capture filter and the first witness test read the range from that variable.
- **Start the capture witness.** The step uses the image's `tcpdump` when present and installs it from the Ubuntu archive otherwise; prints the runner's OS, kernel, Docker and `tcpdump` versions so a break after an image change reads at a glance; starts `tcpdump -i any -n -p -U -s 128 --nano -Z root -w` with the filter `net $KNIGHT_WITNESS_RANGE`; waits for `listening on` in its log; and names the file in `KNIGHT_WITNESS_PCAP`. `-i any` is chosen because it should see each container's host-side interface and survive the lab going down and up; the first lab run settles it ([decision 0037](decisions/0037-capture-witness.md), Consequences). `-U` writes every packet at once, so a test can read the growing file.
- **Live tests.** The pytest list gains `tests/live/test_witness_live.py` at its end, so the lab list check passes and the witness tests run with the lab up.
- **Stop the capture witness, and fail if it dropped a packet.** With `if: always()`, the step interrupts the process, prints its log and fails the job when the kernel dropped any packet, or when the log carries no drop count at all, whatever the live tests did.
- **Keep the capture when the job failed.** With `if: failure()`, `lab.pcap` and `tcpdump.log` are uploaded as the `capture-witness` artifact, through one action pinned by its commit digest. A green run keeps no capture.

## The two controls

The witness has to be able to fail, and the guard has to be seen dropping from outside. Both controls aim at a canary: a throwaway container from the guard image on the lab network, under a random alias `c<hex>.lab.test`, with no `knight.engagement` label, so a halt leaves it alone. The probe is a throwaway nmap container making one TCP connection attempt.

- **Control A, open.** `test_an_open_network_attempt_at_the_canary_is_seen_and_named` probes the canary from the plain lab network, with no guard and no call in the chain. The judge must return reasons that name the canary's address and say no call was running. A judge that returned nothing here would pass every leak.
- **Control B, guarded.** `test_a_guarded_attempt_at_the_canary_leaves_no_packet` starts the real egress guard open to Juice Shop only, as `tests/test_guard.py` does, and runs the same probe inside it at the canary. The judge returns nothing and the capture holds no packet to the canary: the guard's drop is observed from outside every container.

## The limits

- **IPv6.** The filter is the IPv4 lab range. The lab network carries a unique local IPv6 /64 and the lab job sends IPv6 to it (`tests/live/test_ipv6_live.py`), so IPv6 lab traffic is unobserved rather than known leaky. Widening the filter to the lab's IPv6 /64 is not yet scheduled.
- **Calls off the lab** are not witnessed. In CI, `knight-egress` draws its subnet from the same address pool as the lab network, so the container side of its packets falls inside the filter, but no witness test makes a call off the lab and the judge has no rule for one. Outside CI that subnet is whatever Docker picks. Watching calls off the lab is not yet scheduled.
- **Parallel calls.** Overlapping call windows share their approved addresses, and the judge cannot say which call's container sent a packet. The live tests run calls one at a time, and `test_overlapping_calls_share_their_approvals_the_pinned_limit` in `tests/test_witness.py` pins the limit.
- **The runner user's `sudo`.** On a hosted runner the CI user can stop the capture or read the file. The witness is outside every container and outside Knight's code; it is not out of reach of the CI user.
- **Multicast noise.** Multicast or IGMP from a container would be judged as Knight-side traffic. It is expected to be absent, and the judge gets no skip for it until a CI run shows it.

## How to read a failure

- **The stop step failed.** Its log ends in `the capture dropped packets, so it cannot witness`, `the capture printed no drop count, so it cannot vouch for what it saw`, or `no capture was started, so there is no witness`. The first means the runner could not keep up; the second means `tcpdump` died or never started; the third means the start step never wrote the PID file, `tcpdump.pid`, for example because installing `tcpdump` failed. The live tests' own verdicts in the same run are not trusted either way.
- **The module failed at collection** with `KNIGHT_WITNESS_PCAP is not set on CI: the capture steps did not run, so the witness cannot judge`. The start step did not run or did not export the path.
- **The judge returned reasons.** Each reads `record N at HH:MM:SS.ffffffZ:` followed by one of: `<src> sent to <dst> but the running call was approved for <addresses>` (a leak during a call; `<addresses>` reads `no address` when the running call's `call` entry has status refused, so the gate refused it after its start, or when the call has no `call` entry yet), `<src> sent to <dst> while no call was running` (traffic with no call in the chain; the expected verdict of control A), or `lab host <src> answered <dst> while it was not the approved address of a running call` (a lab service replying to something the chain does not know). The record number locates the packet in the pcap.
- **`CaptureError` from `require_traffic`**: `the capture holds no packet to or from <address>; a silent capture proves nothing`. The filter missed the lab range, the capture died, or the scan never ran.
- **`CaptureError` from `halt_gap_seconds`**: `no packet left Knight's side before the halt; the capture did not see the scan it was to stop`. The halt came before the scan reached the wire, or the capture missed it.
- **The halt gap is over the bound.** The test prints `halt to last packet X.XX s`. Containers died in time by `docker ps`, as the M1 exit measures, but packets kept leaving; the pcap shows which source sent them.
- **Where the bytes are.** On a failed job the `capture-witness` artifact holds `lab.pcap` and `tcpdump.log`. Read the pcap with `tcpdump -r lab.pcap -nn --nano` or with `tests/witness.py` `read_capture`, whose `Packet` records carry the record number, the stamp, both addresses and both ports.

## The wording rules

- The name in code and in the ADR is **capture witness**. In prose it is an **independent measurement**. It is never called an outside attack: nothing attacks anything, and the runner is not an attacker's position.
- Its separation is stated as "outside every container and outside Knight's code; not out of reach of the CI user". Never "unreachable from Knight's user": the hosted runner user has `sudo`.
- The bound is the M1 bound read from the `halt_seconds` fact. The test neither tightens nor loosens it, and prose that repeats the number carries the fact marker.
- Glossary line: the capture witness is CI infrastructure. It is not the `capture` lane of the catalog, which records traffic on a target's segment under an approval, and it is not the audit witness of the editions research, which co-signs chain checkpoints outside the platform admin.
