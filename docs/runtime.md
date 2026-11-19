# knight-re: the VM every artifact call runs in

Status: slice 3.1 of the build plan ([06-build-review.md](research/06-build-review.md#phase-3-one-pipeline-re-can-use)) is built on macOS: the template, the sandbox profiles, the VM wrapper (`vm/knight-re.sh`, the shell script that creates, builds, starts and stops the VM), doctor's confinement checks and the live tests. The in-image wrapper that runs inside nmap's and naabu's containers ([wrapper/](../wrapper/README.md)) is a different program, which this page does not describe. [Decision 0020](decisions/0020-knight-re-confined-vm.md) records why it is shaped this way and what it does not cover.

Acronyms: reverse engineering (RE), virtual machine (VM), Internet Protocol (IP), Transmission Control Protocol (TCP), User Datagram Protocol (UDP), Domain Name System (DNS), Secure Shell (SSH), central processing unit (CPU), random access memory (RAM), gibibyte (GiB), American Fuzzy Lop plus plus (AFL++), Advanced Encryption Standard (AES), Apple File System (APFS), continuous integration (CI), architecture decision record (ADR), Common Vulnerabilities and Exposures (CVE), Kernel-based Virtual Machine (KVM), cross-process communication on macOS (XPC), Linux Unified Key Setup (LUKS), uniform resource locator (URL), JavaScript Object Notation (JSON).

## 1. What runs where

Every call whose input is an artifact (a binary, firmware, a sample) runs in `knight-re`, a Lima VM on the Mac that runs nothing else. The harness, the signing keys, the policy gate, the audit chain and the evidence store stay on macOS outside it. The design assumes a tool inside a container escapes to root in the VM, so the VM boundary carries the weight and gVisor (`runsc`) inside it is the first wall, not the last.

| Layer | What it stops |
|---|---|
| gVisor `runsc` (systrap) per call | The tool reaching the VM's Linux kernel directly. Measured: the kernel reports `4.19.0-gvisor`, `CapEff` is 0, `--memory` and `--pids-limit` kill the sandbox. |
| The VM (Apple Virtualization framework, `vz`) | A root shell in the guest reaching the Mac's kernel, files or processes. |
| The Lima config (`vm/knight-re.yaml`) | Lima opening channels to the Mac: no mounts, no extra networks, no forwarded guest ports, no host resolver, no display, SSH agent and X11 off. |
| The sandbox profile around the whole `limactl` tree (`vm/sandbox-*.sb`) | The guest using Lima's own host process as a way out: no IP route, no DNS, no Mac listener but SSH, no home folder, no other programs, no outside sockets. VM root cannot change it, because it is applied on the Mac before `limactl` starts. |
| `knight doctor` (`re_vm`, `re_runtimes`) | Running any of the above wrongly: it checks the live host agent, not only the files. |

## 2. Requirements

- An Apple silicon Mac with FileVault on, Lima 2.2.1 or later (`brew install lima`), and the CyberLab volume open (`cyberlab open`). The VM disk, its images and its Docker data live on that encrypted APFS volume (AES-256), never on the internal disk.
- 5 GiB of the Mac's 8 GiB go to the VM. Docker Desktop's VM and `knight-re` never run together; the VM wrapper and doctor refuse it. Stop `knight-re` before starting another VM such as the Kali practice VM.
- The Ubuntu 24.04 arm64 cloud image at `/Volumes/CyberLab/images/ubuntu/`, checked against Ubuntu's `SHA256SUMS`; the template pins its digest.

## 3. Use

```
vm/knight-re.sh create     # once: the instance from vm/knight-re.yaml
vm/knight-re.sh build      # once per instance: Docker and gVisor from their signed apt repositories, under the build profile
vm/knight-re.sh start      # under the run profile: no IP route at all
knight doctor --role re    # knight-re and re runtimes must both read ok before an artifact call
vm/knight-re.sh stop       # graceful, then forced after 60 s; waits for the host agent to exit
vm/knight-re.sh update     # after editing vm/knight-re.yaml: copies it over the stopped instance's config
vm/knight-re.sh delete     # the instance and its disk
```

Doctor's rows run by role. A reverse engineering session runs with Docker Desktop off, so `knight doctor` alone failed its docker, rootless runtime and lab rows every time; `--role re` runs the machine rows and the two knight-re rows, prints every lanes row as "not checked", and exits 0 when its own rows pass. `--role lanes` is the mirror image for a web or scout session, and the default, `all`, runs every row. Section 6 lists which rows belong to which role.

`build` stops the VM on every exit (success, failure, timeout or Ctrl-C), because the build profile allows the internet, and it refuses an instance that has booted under the run profile since it was created: a disk that ran artifact calls never gets the internet again. The record of that boot lives in `~/.knight/knight-re/`, outside every profile's reach, keyed on the instance's path. `build` also pulls the one test image, `alpine:3.24` pinned by digest, while it still has the internet. `start` refuses when Lima's shared `_config/override.yaml` or `default.yaml` exists (Lima merges them into every instance), or when the instance's config differs from `vm/knight-re.yaml`.

Only the VM wrapper starts the VM inside a profile. `limactl start knight-re` by hand starts it unconfined, and doctor then fails `re_vm` with "its host agent is not sandboxed"; `cyberlab start knight-re` refuses and points here.

The VM is recreated from the pinned image per engagement, and after any exploit-class call. Nothing the guest reports about itself, its Docker daemon included, counts as proof that it was not changed by an earlier call.

## 4. The template

| Setting | Why |
|---|---|
| `vmType: vz`, Ubuntu 24.04 arm64 | Apple's hypervisor; Ubuntu boots cleanly where Lima issue #5651 hangs Amazon Linux kernels on this macOS build. |
| `mounts: []` | Lima's default shares the home folder, which would expose `~/.ssh`, the token of a secrets manager and Knight's signing key. |
| `ssh.localPort: 60022`, `forwardAgent: false`, `forwardX11: false`, `loadDotSSHPubKeys: false`, `overVsock: true` | One fixed port the profiles can name; no agent, no display, no Mac keys in the guest. |
| `portForwards`: the Docker socket, then ignore rules for guest `127.0.0.1` and for `0.0.0.0` with `guestIPMustBeZero: false`, all ports, TCP and UDP | The Docker socket is the only host channel. Lima fills a `0.0.0.0` rule with `guestIPMustBeZero: true`, which matches only a `0.0.0.0` bind, and its built-in rule then forwards guest `127.0.0.1` and `::1` listeners to the Mac (found 2026-10-23, section 8). |
| `hostResolver.enabled: false`, `dns: [1.1.1.1, 9.9.9.9]` | The host resolver answers guest DNS through macOS and opens Mac listeners. The named servers are reached over plain IP: answered while the build profile allows the internet, refused under the run profile. |
| `propagateProxyEnv: false` | The caller's proxy variables stay on the Mac. |
| `video.display: none` | No VNC listener and no window. |

## 5. The sandbox profiles

`vm/knight-re.sh` starts `limactl` through `sandbox-exec` with a scrubbed environment (`HOME`, `PATH`, `LIMA_HOME`, and `TMPDIR` set to a private `tmp` folder inside the instance), from `/`, with every path parameter resolved. The host agent, the SSH client and every helper inherit the profile. `sandbox-common.sb` holds the rules both phases share; `sandbox-run.sb` and `sandbox-build.sb` add the network rules for each phase.

| Rule | Closes |
|---|---|
| Deny every outbound IP connection except TCP `localhost:60022` (run) | The guest reaching the Mac's loopback services (Ollama, other local gateways), the LAN or the internet through Lima's user-mode network, which dials from the host agent. |
| Deny outbound IP to `localhost:*` except TCP 60022 (build) | The guest reaching the Mac's services while packages download. |
| Deny every listener except TCP `localhost:60022`, and inbound connections on any other port | The host agent opening a Mac listener for a guest port, which would let VM root stand in for a Mac service. Second layer behind the ignore rules; tested alone with the rules removed. The inbound rule covers `listen()` on a socket that was never bound, which picks a port without a bind check. |
| Deny Unix sockets outside the instance folder, and mDNSResponder's socket explicitly | DNS through macOS (a data leak in names), the SSH agent, Docker Desktop's socket and every other local daemon socket. |
| Deny reading anything under `HOME` (except `~/.CFUserTextEncoding`) and `/Users/Shared` | SSH keys, the token of a secrets manager, Knight's state, shell history. Lima's own key lives under `LIMA_HOME`. |
| Deny reading other volumes, except `LIMA_HOME`'s listing, its `_config` and this instance's folder | The rest of the drive the VM lives on, and every other volume. |
| Deny writing anywhere but this instance's folder, and the instance's own `lima.yaml` | LaunchAgents and shell startup files, which run at the next login outside the profile; other programs' sockets in the shared temp folder; Lima's shared `_config`, which Lima merges into every instance (Kali included); and the config the next boot reads. |
| Deny running anything but `limactl`, `ssh`, `sw_vers` and `system_profiler` | A shell or any other program. `limactl` asks `sw_vers` for the macOS version and `system_profiler` for the proxy settings it writes into cloud-init. |
| Deny preference writes, Apple Events, and the Mach services of `nsurlsessiond`, `trustd`, `ocspd`, `networkserviceproxy`, the clipboard, LaunchServices (`coreservicesd`, `quarantine-resolver`, `lsd.*`), RunningBoard and the window server | Asking something outside the profile to act for the tree: fetch a URL, launch an app under launchd (proven possible under the first profile, refused now), read the clipboard, or set another app's preferences (Terminal's shell runs outside the profile). |
| Each profile denies reading its own marker file | Doctor names the loaded profile with `sandbox_check`. |

`localhost` in a sandbox network filter means every address the Mac owns, not only `127.0.0.1`; the filter cannot name one address. So the VM wrapper refuses to start, and doctor fails, when anything but the host agent uses port 60022 on any address, TCP or UDP.

To debug a profile change, watch the denials while the VM boots:

```
log stream --style compact --predicate 'sender == "Sandbox"' | grep -E 'Sandbox: (limactl|ssh|sw_vers|system_profiler)\('
```

## 6. What doctor checks

`knight doctor --role {all,lanes,re}` groups its rows. The machine rows run in every role: python, opa, gate tests, trust, state, event log, heartbeat, dead man's switch, anchor, disk encryption, passkeys, internal ranges, vm neighbours, custody, backups, evidence, closed chains, and signing key when `--key` names one. The lanes rows run under `lanes` and `all`: resolvers, docker, docker variables, rootless runtime, image scans, lab and joust sensor. The re rows run under `re` and `all`: knight-re and re runtimes. A row outside the chosen role prints "not checked" and never changes the exit code, which depends only on failed rows. Off macOS the re rows and vm neighbours read "not checked" too, since there is no knight-re to look at; they never read ok having checked nothing.

The disk encryption row looks at the volume holding Knight's home, since the audit chain, plans and reports there are plaintext files and the sealed store's key is wrapped on the same disk: it reads ok only when that volume is confirmed encrypted (FileVault on the macOS boot volume group; on Linux, LUKS or another dm-crypt cipher on every device the volume is stacked on, where dm-integrity and dm-verity do not count) and otherwise warns, never fails, that the home belongs on an encrypted disk; a Windows host or any other macOS volume reads "cannot tell". Update, 2026-10-31: plans are sealed now, so the warning names as plaintext the audit chains, rendered reports, approval ledger, passkey pins, halt files, writer cards and configuration under the home, any plan written before Knight sealed plans, the key encryption key of file custody, and the signed scope, the catalog and the planner configuration wherever they are kept.

The custody row names how evidence keys are kept ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md)) and warns under file custody, where the key that unwraps them sits on the same disk. The backups row reads `tmutil isexcluded` for the sealed store and the file custody key, and `tmutil listlocalsnapshotdates` for a local snapshot taken before an engagement's migration; off macOS it reads that it cannot tell. The evidence row warns for each engagement whose records are not yet sealed and names `knight evidence migrate`. All three warn and never fail, except custody when `knight.toml` names a kind Knight does not have.

The vm neighbours row fails in every role when knight-re is running and Docker Desktop's VM runs beside it, since the two do not fit in memory together; the knight-re row below repeats that check for a reverse engineering session, and adds FileVault.

For the two re rows, `knight doctor` reads `limactl list --json knight-re`, then asks the live host agent:

| Check | Fails when |
|---|---|
| Config | a VM type other than `vz`, mounts, extra networks, `copyToHost`, additional disks, a display, Rosetta, Lima's own containerd, the caller's proxy settings copied in, a forwarded SSH agent or X11, a reverse socket forward, any forward besides the Docker socket, the host resolver on, no ignore rule covering every guest address on every port for TCP and UDP, or a shared `override.yaml` or `default.yaml` in Lima's `_config`. |
| Identity | `hostAgentPID` is not a `limactl hostagent` whose pidfile is this instance's, read from the kernel's process arguments. |
| Environment | the host agent carries any variable besides `HOME`, `PATH`, `LIMA_HOME`, `TMPDIR`. |
| Profile | the agent is unsandboxed, runs the build profile, or may read the home folder or another VM's folder, run `/bin/sh`, reach mDNSResponder, write `~/Library/LaunchAgents`, Lima's `_config` or its own `lima.yaml`, or look up the clipboard, `trustd`, `nsurlsessiond`, Apple Events or LaunchServices. |
| Listeners | the host agent tree holds any listener but TCP `127.0.0.1:60022`, or another process holds port 60022. |
| ssh master | any process besides the host agent that holds a socket in the instance folder (Lima's ssh ControlMaster, which launchd adopts and which carries the Docker socket forward) is unsandboxed, or fails the same profile probes. |
| Logs | the instance's logs pass 1 GiB: the guest writes its console into `serialv.log` and drives what the host agent logs. |
| Liveness | the guest's Docker daemon does not answer `/_ping` (limactl reported Running after the VM died on 2026-10-23). |
| Neighbours | Docker Desktop's VM runs, or FileVault is off. |
| Its own tools | `lsof` or `pgrep` cannot run or time out: a check that cannot look fails, never reads as "nothing found". |
| Runtimes | `runsc` is missing, is not exactly `/usr/bin/runsc --platform=systrap`, the daemon is rootless, or container logs are on. This is what the guest's daemon reports, so it catches drift, never a compromised guest. |

Every Docker call to `knight-re` runs with only `PATH`, `HOME` and a `DOCKER_CONFIG` folder holding one placeholder auth entry. An empty folder is not enough: with no auths the Docker command line falls back to the platform's credential helper (the keychain's, on a Mac with Docker Desktop) and sends what it returns to the daemon, which VM root controls. `tests/test_confine.py` pulls through a stand-in daemon with a credential helper that would hand over a password, and asserts none arrives.

`knight halt` reaches `knight-re` by the socket Lima forwards into its instance folder, whatever Docker context the shell names, and so does every other Docker call Knight makes to it (`src/knight/daemons.py`). Each call records the daemon id `knight-re` reports before its first container, so a halt also finds work there after the socket moved, and says the halt is incomplete when the daemon behind the socket is a new one. The halt takes what the guest's daemon answers at its word and does not stop the VM; it sends no guard drop there, since no guard runs on `knight-re`, and reads each reply only to a size cap. After an incomplete halt, `vm/knight-re.sh stop` is the stop VM root cannot fake.

## 7. Operator rules

- Start, stop and change `knight-re` only through `vm/knight-re.sh`. Edit `vm/knight-re.yaml`, review the diff, then `update`.
- Never open an interactive `limactl shell knight-re` and never `limactl copy` from it. Both run outside the profile: guest bytes reach the terminal raw (escape sequences, and an OSC 52 query can read the Mac's clipboard through some terminals), and `copy` recreates guest symlinks on the Mac. Artifacts leave the VM only as framed, hashed output.
- Never `docker build`, `docker login` or a registry pull against `knight-re`'s socket from a shell that has registry credentials. Knight's own calls carry an empty `DOCKER_CONFIG` and no Docker variables; BuildKit fetches whatever token URL a hostile registry names, so Knight refuses a plain build on `knight-re`, and the bake path below is the only way it will make images there.
- Stop `knight-re` before unplugging the external drive (`vm/knight-re.sh stop`, then `cyberlab close`).

The bake path (`images.bake` in `src/knight/images.py`) is a library function with no caller yet: `images.ensure` does not call it, and it takes a `bound` parameter for the caller a later change wires in. Until then every image build on `knight-re` is refused. Once called, it builds a tool folder on `knight-re` only when its Dockerfile gives the build nothing to run and nothing to fetch. The only instructions allowed are `FROM`, `COPY`, `USER`, `LABEL` and `ENTRYPOINT`; blank lines and comments may sit between them. There is exactly one `FROM`, the first instruction, of the form `FROM <name>@sha256:<64 hexadecimal characters>` with no flag and no stage name. `COPY` takes no flag (so no `--from`, `--chown`, `--chmod` or `--link`), and each source is a relative path to a regular file inside the folder, which the folder hash covers: no `..`, no absolute path, no URL, no glob. `ENTRYPOINT` is in exec form, a JSON array of strings, and `LABEL` never sets `knight.src`. `RUN`, `ADD`, `ARG`, `ENV`, `ONBUILD`, `CMD`, `WORKDIR` and every other instruction are refused, and so are parser directives such as `# syntax=` (which makes BuildKit fetch a frontend image), line continuations and heredocs; each refusal names the line. The base image must already be on `knight-re`'s daemon, and a bake whose base is missing or carries `ONBUILD` triggers is refused before any build; Knight never pulls it. Getting the base there is a later change to the VM wrapper. The build itself runs with `--pull=false`, `--network none` and the same `knight-<folder>:<hash>` tag and `knight.src` label as every other Knight image.

## 8. Found by live probes, 2026-10-23

Live probes showed that guest listeners on `127.0.0.1` and `::1` became Mac `127.0.0.1` listeners. Another program on the Mac retries a gateway on `127.0.0.1:17890` every ten seconds, so VM root listening on 17890 would have become its gateway; the probes showed every step up to the node's connection reaching VM root and sent no command. Knight's advisor default, Ollama on `127.0.0.1:11434`, was exposed the same way. Both layers now stop it, each proven alone (`tests/live/test_isolation_live.py`).

The same day all 44 findings were probed again, live, on the fixed build: 13 closed, 14 partly closed, 17 open, and about 30 new ones, nearly all of which need code running in the limactl tree first. A second round closed the ones that mattered: Lima's shared settings and the instance config out of the tree's reach, a private temp folder, LaunchServices, the clipboard, preference writes and Apple Events denied, other volumes unreadable, inbound connections refused, the ssh master and the logs checked by doctor, and `build` refused on a used disk. Section 10 lists what remains.

## 9. Measured

| Measure | Result |
|---|---|
| gVisor kernel, capabilities | `4.19.0-gvisor`; PID 1's effective, permitted and bounding sets all 0 |
| `--memory 64m` with 256 MiB allocated | killed, exit 137 |
| Docker's record of a memory kill (`State.OOMKilled`) under `runsc` | not run, since no call reaches `runsc` yet. Under `runc` a child killed for its memory while the tool exits 0 (case B) reads true, and Knight's reader (`container.Docker._memory`) fails a tool call on it, refuses a lab name lookup's address and fails an osint lookup with no facts kept; a record it cannot read fails the call closed with failure `docker`, and an osint lookup with class `infra_transient` ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). `docker run`'s own exit, 125, 126 or 127, is the one place a record the reader cannot read does not change the reason: the daemon failed before the tool ran, so a tool call keeps "tool exited with N" with failure `docker`, and an osint lookup with no reply Knight can read (none, or one it refuses) keeps the reason `src/knight/osint.py` `_record` gives it. Neither ends done, and nothing the tool wrote is parsed. `tests/live/test_memory_record_live.py` runs case B, the other two over-limit cases and a clean one under `runsc` in CI's lab-2 job, asserts that no over-limit tool ends as a clean success and that the reader refuses no clean tool, and prints what State reads. A reading that differs from `runc`'s goes to the owner before any call reaches `runsc`, and the reader is not loosened for it. The egress guard, the key broker, the lab's services and the live test fixtures are other `docker run` sites the reader does not read, each for the reason [LIMITATIONS.md](../LIMITATIONS.md#known-gaps) gives |
| `--pids-limit` under `runsc` | the whole sandbox ends at the limit (exit 2); gVisor holds about 29 host pids idle, so a limit of 20 never starts |
| AFL++ persistent mode, `runsc` over `runc` | 25.3% over 4 pairs (3,662 against 14,463 executions per second, toy target): a borderline pass of the 25% bar, to re-measure on Xpdf |
| Guarded network calls under `runsc` | the egress guard's iptables rules fail ("Protocol not supported"), so guarded calls under `runsc` stay refused |
| Boot under the run profile | 28 s to READY from a stopped instance on the external drive |

## 10. Residual risks

Each needs code already running in the limactl tree (a bug in its network stack, guest agent handling or ssh client) unless it says "VM root".

| Risk | Why it stays | What would close it |
|---|---|---|
| The tree can read other processes' arguments and environment, as the same macOS user; a long-running process may carry a token there | No sandbox rule stops a same-user `KERN_PROCARGS2` read without breaking `limactl` | Run the limactl tree as its own macOS user; keep tokens out of long-running processes' environments |
| Apple's VM process (`com.apple.Virtualization.VirtualMachine`) runs outside the profile, with the networking entitlement | launchd starts it; the profile cannot follow it | A virtio device escape lands there; this rests on Apple's hypervisor boundary |
| TCP to port 60022 on any Mac address is allowed | A sandbox filter cannot name `127.0.0.1` alone | SSH over vsock with no TCP forwarder, then deny every IP connection; until then the VM wrapper and doctor check the port's holders (as the user, so they cannot see another user's or root's sockets) |
| The markers that name the profile sit in the instance folder, which the tree may write | The tree needs that folder | Markers outside it; today the content probes catch a profile missing the common rules, but not a build profile wearing the run marker |
| VM root can fill the volume through the console and host agent logs | Lima writes them without a cap | Doctor fails past 1 GiB; a size-capped log in Lima |
| VM root sends unbounded replies to the docker command line on the Mac | The command line reads what the daemon returns | Bounded reads through Knight's own client |
| VM root can change what dockerd reports about its runtimes, and write UEFI variables that persist in `vz-efi` | Anything the guest says is the guest's | Recreate after every exploit-class call; `delete` removes `vz-efi` with the disk |
| VM root can answer a halt's `docker ps` and `docker kill` falsely, so a halt reads as complete while a container runs | A halt asks the guest's daemon, which VM root controls; ids from it are checked for shape and passed after `--`, which stops a flag, not a lie | A halt that also force-stops the VM from the Mac's side, which is not planned; until then `vm/knight-re.sh stop` after an incomplete halt |
| The guest learns the Mac account's name, uid, full name and time zone from cloud-init | Lima's defaults | A fixed user and `UTC` in the template at the next recreate |
| A Lima start outside the VM wrapper is unconfined | Lima itself has no profile | The VM wrapper, `cyberlab` refusing, and doctor failing an unsandboxed host agent |
| A guest vsock flood crashed Apple's VM process once (VM root) | An Apple bug, denial of service only | Doctor's liveness check notices; recreate |

## 11. Linux hosts

The later Linux RE hosts (an x86 detonation box, a second cloud runner) would run VMs on a Linux kernel. PwnEscape (CVE-2026-99999, announced 2026-10-15) lets a KVM guest read host memory through the host kernel's networking and reach code execution on the host. Any Linux host that runs Knight's VMs must run a kernel with that fix, and doctor must check the host kernel version there. It does not apply to this Mac: the host is macOS, and the guest's packets are handled in Lima's process on the Mac, which is why that process sits inside the sandbox profile.
