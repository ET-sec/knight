# The Joust

The Joust compares the calls Knight made with one file of the defender's alerts, and says of each call whether it was noticed. The practice lab has a sensor to try it with, Falco, started only by a live test. The live Joust test runs in the continuous integration (CI) lab job and passes there. Every limit below is a row of [known-gaps.md](engineering/known-gaps.md).

The Joust compares what Knight did with what a defender's sensor saw, one step at a time. It reads a sensor's alerts from a file, judges each finished call against them, and writes one verdict per call into the engagement's audit chain. It starts no tool and sends nothing.

## A step and its window

A step is a `call` entry that committed and whose tool started: one that finished `done`, or failed in a way only a tool that ran can fail. Its window, the commit-to-outcome window, runs from the time of its `call_started` entry to the time of its `call` entry, both written by the chain's clock.

A call the Joust cannot speak for is not judged, and `knight joust show` lists it with a fixed reason: refused before its commit, so it has no window; started with no outcome entry, closed by `knight reconcile` as abandoned, or with containers not confirmed stopped, so its window has no end its tool set; refused after its commit, or failed before its tool started, so it sent nothing; halted while its tool ran, or failed in a way that does not say whether its tool started, so whether it sent anything is not known; its address is not an IP address; or its call entry records no source address its guard gave it.

## A pull

`knight joust ingest ENGAGEMENT --falco FILE --scope SCOPE --pub KEY` verifies the signed scope, reads one Falco output file, parses it in the parser's child process (confined on macOS, with limits alone on Linux) and seals its bytes in the engagement's evidence. It then writes one `joust_pull` entry, the pull, whatever it goes on to judge: the file's SHA-256, how many alerts it held, the times of its first and last alert, the threshold, the hash of the scope the threshold came from, and how many of its alerts came from a source address a call of the chain used. Then it writes one `joust_verdict` entry for each step it judges, each naming the pull.

No text from an alert reaches the chain: a verdict holds fixed words, whole numbers, canonical addresses, hashes and what the step's own chain entries already hold. The planner and the advisor never read a pull or a verdict, so the Joust cannot rank which steps went unseen for the next plan.

`knight joust show ENGAGEMENT` lists the newest verdict of each step and the calls not judged, with why; `--json` prints the same as data.

## The three verdicts

An alert matches a step when its time is inside the step's window, both ends inclusive, its destination address is the step's address, and its source address is the one the step's guard gave the tool. The scope's `joust.alert_priority`, one of Falco's eight priority names, is the threshold.

| Verdict | Meaning |
|---------|---------|
| `alerted` | At least one alert matched the step, and the most severe of them, the verdict's `highest_priority`, is at or above the threshold |
| `logged_silent` | Alerts matched the step, all below the threshold: the sensor saw it and raised nothing a defender is set to act on |
| `invisible` | No alert matched the step, though the pull shows the sensor watching the step's address before and after it |

Each verdict also names its fidelity: how the step's traffic was made. Every runnable profile runs a real tool, so every verdict written today is `tool_signature`; `behavior` and `emulated` are reserved for steps whose traffic is made to look like a tool's.

Three counts sit beside the status, and none of them changes it:

- `shared`: the matched alerts another judged step of the same pull matched too. It can be above 0 only when calls ran at once against one target, and it says the attribution is not certain.
- `unattributed`: the alerts in the window whose source or destination address is missing or not an address, such as one from a process or file rule, with the most severe priority among them. So a verdict never hides that an alert fired during its step.
- `one_address`: the alerts in the window that name the step's address with another source, or the step's source with another destination, with the most severe priority among them. A sensor behind address translation logs a step's own traffic this way.

## When a pull judges a step

A pull judges every step it matched an alert to. It judges a step it matched none to only when it shows the sensor watching that step's address: an alert whose destination is the address at or before the step's start, and one at or after its outcome, from any source. Otherwise the step is not judged: under NOT_COVERED when its window lies outside the span of the pull's alerts, and under NOT_WATCHED when it lies inside it. An alert dated after the pull's own time counts on neither side, so a sensor clock that runs ahead cannot stretch a file over a step.

A pull with no alert from a source address the engagement's calls used judges no step (NO_KNOWN_SOURCE): a sensor that sees the traffic only after address translation cannot say a step went unseen. A file with no alert is refused.

## A newer verdict

A newer verdict for a step names the older one in `supersedes`, and nothing is edited. A pull never lowers a step's verdict: one that would put `invisible` under `logged_silent` or `alerted`, or `logged_silent` under `alerted`, or a quieter verdict at an equal status, is not written (WOULD_LOWER), and the older one stands. A verdict equal to the step's newest one is not written either (NO_CHANGE), and a step that already holds a verdict from the same file, by its hash, is not judged from it again (ALREADY_PULLED).

## The lab's Falco

The bundled lab carries one sensor, declared in `catalog/sensors.yaml`: Falco 0.45.2, pinned by tag and digest, built from `lab/falco/` under the compose profile `joust`. It is test only. The live Joust test (`tests/live/test_joust_live.py`) starts it through `lab.up(joust=True)`; `knight lab up` never names the profile, and no command an operator runs starts it. `knight lab down` and `knight lab status` reach it.

What it holds. `scripts/check_repo.py` `check_sensors` holds each value below to its catalog row, apart from the memory and process limits: it requires the service to set both, and nothing holds what they are set to.

| Setting | Value |
|---------|-------|
| Network | none: it can reach nothing, and nothing can reach it |
| Capabilities | every one dropped, then `BPF`, `PERFMON`, `SYS_RESOURCE` and `SYS_PTRACE` added |
| Host mounts | `/proc` at `/host/proc` and `/sys/kernel/tracing`, both read only; no container socket |
| Security options | `no-new-privileges` and AppArmor's `docker-default` profile; never privileged |
| Limits | 1 GiB of memory, 128 processes, no restart, no Docker log |

Falco watches the system calls of the kernel the lab's Docker daemon runs on, through its modern extended Berkeley Packet Filter (eBPF) probe, and reads the host's process table through `/host/proc`. The probe needs the BPF ring buffer, which every kernel from 5.8 has, and BPF Type Format (BTF), which is a kernel build option: so a kernel from 5.8 built with BTF. So the sensor runs only on a rootful Linux daemon: `lab.up` refuses the `joust` profile, before any compose command, on a daemon that runs rootless or whose `docker info` it cannot read. Whether it loads in Docker Desktop's virtual machine is unproven. The Falco service has a healthcheck, which `scripts/check_repo.py` holds whole: it reads healthy while Falco's first process holds at least one BPF link file descriptor. That is all healthy says: not that every probe attached, and not that events flow. Under the `joust` profile `lab.up` brings the lab up as it does without it, then starts Falco alone and waits up to 90 seconds (`FALCO_ATTACH_SECONDS`) for that healthcheck, and fails in Falco's name when it does not pass; a lab without the profile comes up exactly as before. `knight lab status` judges Falco like every other service, so a Falco that is not healthy, an exited one left behind among them, makes it exit 1. `knight doctor`'s joust sensor row reads the daemon and the lab's services and starts nothing: it says whether Falco reports healthy, with what that proves, whether it is still starting, or whether this daemon could host it and why not.

What it sees: one rule, `lab/falco/knight_lab_rules.yaml`, and none of Falco's default rules. The rule fires once for each Transmission Control Protocol (TCP) connection Juice Shop accepts on its port, 3000, from an address other than its own, at priority Notice, and prints both addresses, which reach the parser as the alert's source and destination. It loads no plugin and reads no container field. So Falco records accepted connections and nothing else: no failed or refused connection, no packet the target dropped, no process, file or other port. A scan that the target never accepted leaves no alert, and its step can read `invisible` or not be judged at all.

Where its alerts go: Falco writes one JSON object per line to a file in its own container's writable layer, with standard output off. `lab.alerts` copies that file out, owner only, refusing anything but a regular file within the parser's size cap; the file goes away with the container.

How a live run goes: before Falco starts, a walls canary runs a busybox container with the Falco service's security settings, read from `lab/compose.yaml`, and makes five tries that must each fail: remount `/host/proc` read and write, enter the host's network namespace, read the host's `/etc/shadow` through `/host/proc/1/root`, write `tracing_on`, and remount the tracing folder read and write. Any try that works fails the test before Falco starts. The test then makes one known connection to Juice Shop before the first step and one after the last, so the pull can show the sensor watching; runs nmap's scan and ZAP's baseline on Juice Shop through `knight run`; copies the alert file out; and ingests it through the real `knight joust ingest`, holding that every step gets one newest verdict and at least one reads `alerted`. The test runs only with `KNIGHT_LAB_TESTS=1` and `KNIGHT_JOUST_TESTS=1`, which CI's lab job sets on its live step; a failed lab job keeps Falco's alert file beside its capture.

## Limits

The rows that bound what a verdict means are in [known-gaps.md](engineering/known-gaps.md): the sensor's clock and Knight's must agree, two alerts around a step do not prove the sensor ran through it, a mistaken pull cannot be withdrawn, and the rows on the lab's Falco itself: where it can run, the one wall between it and the host's files, and what it can see.
