# knight-re: the VM every artifact call runs in

Status: slice 3.1 of the build plan ([06-build-review.md](research/06-build-review.md#phase-3-one-pipeline-re-can-use)) is built on macOS: the template, the sandbox profiles, the VM wrapper (`vm/knight-re.sh`, the shell script that creates, builds, starts and stops the VM), doctor's confinement checks and the live tests. The in-image wrapper that runs inside nmap's and naabu's containers ([wrapper/](../wrapper/README.md)) is a different program, which this page does not describe. [Decision 0020](decisions/0020-knight-re-confined-vm.md) records why it is shaped this way and what it does not cover. There is also knight-net, a second confined VM built from the same template and profiles for web calls, which section 12 describes.

Acronyms: reverse engineering (RE), virtual machine (VM), Internet Protocol (IP), Transmission Control Protocol (TCP), User Datagram Protocol (UDP), Domain Name System (DNS), Secure Shell (SSH), central processing unit (CPU), random access memory (RAM), gibibyte (GiB), gigabyte (GB), American Fuzzy Lop (AFL), American Fuzzy Lop plus plus (AFL++), Advanced Encryption Standard (AES), Apple File System (APFS), continuous integration (CI), architecture decision record (ADR), Common Vulnerabilities and Exposures (CVE), Kernel-based Virtual Machine (KVM), cross-process communication on macOS (XPC), Linux Unified Key Setup (LUKS), uniform resource locator (URL), JavaScript Object Notation (JSON), Secure Hash Algorithm 256 (SHA-256), Zed Attack Proxy (ZAP), Secure Computing mode (seccomp).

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
| Deny reading the Mac's resolver files, `/etc/resolv.conf`, `/private/etc/resolv.conf` and `/private/var/run/resolv.conf` | Lima's Dynamic Host Configuration Protocol (DHCP) server handing the guest the Mac's DNS search domain, which names the operator's network. Found 2026-11-14 on knight-net's first bring-up, and measured passing in both phases there: a full build and start, with no search domain of the Mac's in the guest. |
| Deny writing anywhere but this instance's folder, and the instance's own `lima.yaml` | LaunchAgents and shell startup files, which run at the next login outside the profile; other programs' sockets in the shared temp folder; Lima's shared `_config`, which Lima merges into every instance (Kali included); and the config the next boot reads. |
| Deny running anything but `limactl`, `ssh`, `sw_vers` and `system_profiler` | A shell or any other program. `limactl` asks `sw_vers` for the macOS version and `system_profiler` for the proxy settings it writes into cloud-init. |
| Deny preference writes, Apple Events, and the Mach services of `nsurlsessiond`, `trustd`, `ocspd`, `networkserviceproxy`, the clipboard, LaunchServices (`coreservicesd`, `quarantine-resolver`, `lsd.*`), RunningBoard and the window server | Asking something outside the profile to act for the tree: fetch a URL, launch an app under launchd (proven possible under the first profile, refused now), read the clipboard, or set another app's preferences (Terminal's shell runs outside the profile). |
| Each profile denies reading its own marker file | Doctor names the loaded profile with `sandbox_check`. |

`localhost` in a sandbox network filter means every address the Mac owns, not only `127.0.0.1`; the filter cannot name one address. So the VM wrapper refuses to start, and doctor fails, when anything but the host agent uses port 60022 on any address, TCP or UDP.

With the resolver files denied, Lima logs one error line at each start, `[hostagent] open file error: open /etc/resolv.conf: operation not permitted`, and carries on. That line is expected and not a fault. If a later Lima will not start without the file, the start fails loudly, which is the closed side. knight-re shares `sandbox-common.sb`, so it has the deny and gets the line too, but knight-re has not been started under it yet; its own live proof is a later row.

To debug a profile change, watch the denials while the VM boots:

```
log stream --style compact --predicate 'sender == "Sandbox"' | grep -E 'Sandbox: (limactl|ssh|sw_vers|system_profiler)\('
```

## 6. What doctor checks

`knight doctor --role {all,lanes,re,net}` groups its rows. The machine rows run in every role: python, opa, gate tests, trust, state, event log, heartbeat, dead man's switch, anchor, disk encryption, passkeys, internal ranges, vm neighbours, custody, backups, evidence, closed chains, broker keys, and signing key when `--key` names one. The lanes rows run under `lanes` and `all`: resolvers, docker, docker variables, rootless runtime, image scans, tools, lab and joust sensor. The re rows run under `re` and `all`: knight-re and re runtimes. The net rows run under `net` and `all`: knight-net, net runtimes and net images (section 12). A row outside the chosen role prints "not checked" and never changes the exit code, which depends only on failed rows. Off macOS the re rows, the net rows and vm neighbours read "not checked" too, since there is no knight-re or knight-net to look at; they never read ok having checked nothing.

The disk encryption row looks at the volume holding Knight's home, since the audit chain, plans and reports there are plaintext files and the sealed store's key is wrapped on the same disk: it reads ok only when that volume is confirmed encrypted (FileVault on the macOS boot volume group; on Linux, LUKS or another dm-crypt cipher on every device the volume is stacked on, where dm-integrity and dm-verity do not count) and otherwise warns, never fails, that the home belongs on an encrypted disk; a Windows host or any other macOS volume reads "cannot tell". Update, 2026-10-31: plans are sealed now, so the warning names as plaintext the audit chains, rendered reports, approval ledger, passkey pins, halt files, writer cards and configuration under the home, any plan written before Knight sealed plans, the key encryption key of file custody, and the signed scope, the catalog and the planner configuration wherever they are kept.

The custody row names how evidence keys are kept ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md)) and warns under file custody, where the key that unwraps them sits on the same disk. The backups row reads `tmutil isexcluded` for the sealed store and the file custody key, and `tmutil listlocalsnapshotdates` for a local snapshot taken before an engagement's migration; off macOS it reads that it cannot tell. The evidence row warns for each engagement whose records are not yet sealed and names `knight evidence migrate`. All three warn and never fail, except custody when `knight.toml` names a kind Knight does not have.

The vm neighbours row fails in every role when any two of Docker Desktop's VM, knight-re and knight-net run together, since no two of them fit in memory together; the knight-re row below repeats that check for a reverse engineering session, and adds FileVault, and the knight-net row does the same for a knight-net session.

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
| Docker's record of a memory kill (`State.OOMKilled`) under `runsc` | not run, since no call reaches `runsc` yet. Under `runc` a child killed for its memory while the tool exits 0 (case B) reads true, and Knight's reader (`container.Docker._memory`) fails a tool call on it, refuses a lab name lookup's address and fails an osint lookup with no facts kept; a record it cannot read fails the call closed with failure `docker`, and an osint lookup with class `infra_transient` ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). `docker run`'s own exit, 125, 126 or 127, with a container that never started, is the one place a record the reader cannot read does not change the reason: the daemon could not create or start the container, so a tool call keeps "tool exited with N" with failure `docker`; on an unwrapped call, where the tool is the container's process 1, a container that started and exited one of these codes itself with a clean verdict is the tool's own exit, counted as `tool_exit`, while a framed call's process 1 is the in-image wrapper, which also exits these codes itself, so a framed 125 to 127 is the tool's own exit only when the frame stream proves it and stays `docker` otherwise. An osint lookup with no reply Knight can read (none, or one it refuses) keeps the reason `src/knight/osint.py` `_record` gives it. Neither ends done, and nothing the tool wrote is parsed. `tests/live/test_memory_record_live.py` runs case B, the other two over-limit cases and a clean one under `runsc` in CI's lab-2 job, asserts that no over-limit tool ends as a clean success and that the reader refuses no clean tool, and prints what State reads. A reading that differs from `runc`'s goes to the owner before any call reaches `runsc`, and the reader is not loosened for it. The egress guard, the key broker, the lab's services and the live test fixtures are other `docker run` sites the reader does not read, each for the reason [LIMITATIONS.md](../LIMITATIONS.md#known-gaps) gives |
| `--pids-limit` under `runsc` | the whole sandbox ends at the limit (exit 2); gVisor holds about 29 host pids idle, so a limit of 20 never starts |
| AFL++ persistent mode, `runsc` over `runc` | 25.3% over 4 pairs (3,662 against 14,463 executions per second, toy target): a borderline pass of the 25% bar, to re-measure on Xpdf |
| Guarded network calls under `runsc` | the egress guard's iptables rules fail ("Protocol not supported"), so guarded calls under `runsc` stay refused. That error came from the guard itself run under `runsc`, which Knight never does, and the refusal is structural whatever the guard runs under: a guard's rules live in the network namespace, and a gVisor tool's frames and loopback never pass through it ([decision 0020](decisions/0020-knight-re-confined-vm.md), point 6 as amended). |
| Boot under the run profile | 28 s to READY from a stopped instance on the external drive |

### knight-net

The rows below are what `tests/live/test_net_isolation_live.py` measures on knight-net (section 12), run on the Mac with knight-net started and `KNIGHT_NET_TESTS=1`. They stay empty until the owner's bring-up run records each one. A measurement that fails and cannot be fixed inside the VM is recorded here, and knight-net's daemon is made rootful by a later fix commit: it switches `vm/provision-net.sh` to rootful and changes `confine.net_runtime_problems` and doctor's `net runtimes` row to expect rootful (section 12).

| Measure | Result |
|---|---|
| Daemon rootless, as `docker info` reports it | not measured yet; the bring-up records it |
| cgroup version 2, with cpu, cpuset, io, memory and pids delegated to the VM's user | not measured yet; the bring-up records it |
| `--memory` with more allocated than the limit | not measured yet; the bring-up records it |
| `--pids-limit` | not measured yet; the bring-up records it |
| `--cpus`, read back from the tool's own cgroup | not measured yet; the bring-up records it |
| The egress guard's live tests on the rootless daemon | not measured yet; the bring-up records it |
| The broker's owner rule: which user a brokered call's connection shows in the daemon's user namespace | not measured yet; the bring-up records it |
| The five root probes of `vm/knight-net.sh probe` | not measured yet; the bring-up records it |
| Juice Shop healthy on knight-net's lab network | not measured yet; the bring-up records it |
| ZAP's image, loaded by the build, passes its own check | not measured yet; the bring-up records it |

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

## 12. knight-net: the VM a knight-net engagement's web calls run in

knight-net runs on macOS: a third Lima VM on the Mac, beside Docker Desktop's VM and knight-re, that every web call of a scope naming `web_daemon: knight-net` runs in ([decision 0020](decisions/0020-knight-re-confined-vm.md), as amended). Every other call, and every call of a scope with no `web_daemon`, runs on the lanes daemon as before. knight-net confines from the Mac's side exactly as knight-re does, under a rootless Docker daemon with no gVisor and no `runsc`, each call behind its own egress guard, with the basis and the environment recorded per call. The reasons and the residuals are in decision 0020 and in the table at the end of this section.

### What runs

| Layer | What it is |
|---|---|
| Docker's `runc` per call, under a rootless daemon | Each tool container runs on the guest's Linux kernel as the VM's unprivileged user, with the limits and the egress guard every lane call has. gVisor is absent, because a gVisor tool's frames never pass through the guard's network namespace (section 9). An exploit class profile runs under its own seccomp profile from `seccomp/`: ZAP's `active` profile under `seccomp/zap-active.json`, which is Docker's default less `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp` and `perf_event_open`, with its SHA-256 bound into `exec_sha256`. The mcp-call client's `call` and `call_token` profiles run under `seccomp/mcp-call.json`, the canary-plant tool's `plant` and `remove` profiles under `seccomp/canary.json`, and PyRIT's `red_teaming` profile under `seccomp/pyrit.json`, each cut by the same names. Every replay, a replay of exploit class work among them, runs the verify class `replay` profile under `seccomp/replay.json`, cut from Docker's default by the same names, with its SHA-256 bound into `exec_sha256` too. |
| The VM | knight-re's: Apple's Virtualization framework (`vz`), Ubuntu 24.04 arm64, the same pinned image. |
| The Lima config (`vm/knight-net.yaml`) | knight-re's template with two changes, listed below. |
| The sandbox profile around the whole `limactl` tree | knight-re's `vm/sandbox-*.sb`, unchanged: no IP route, no DNS, no Mac listener but SSH, no home folder, no other programs, no outside sockets (section 5). |
| `knight doctor` (`net_vm`, `net_runtimes`) | The confinement and the daemon, read inside every knight-net call as well. |

### The template

`vm/knight-net.yaml` is `vm/knight-re.yaml` with its header comment and one line changed. The Docker socket forward names the rootless daemon's socket, `/run/user/{{.UID}}/docker.sock`, in place of `/var/run/docker.sock`, and Lima still forwards it to `sock/docker.sock` in the instance folder. Every other setting in section 4 holds as written, the SSH port 60022 included, so knight-re and knight-net never run together, and the VM wrapper and doctor refuse it.

### The rootless daemon

`vm/provision-net.sh` runs as root in the guest under the build profile, during `build`. It installs `docker-ce`, `docker-ce-cli`, `containerd.io`, `docker-ce-rootless-extras`, `uidmap` and `dbus-user-session` from Docker's signed apt repository exactly as `vm/provision.sh` sets it up, with no gVisor repository and no `runsc`. It disables every rootful `docker` and `containerd` unit systemd has a file for (`containerd.io` 2.x ships no `containerd.socket`), each socket before its service, and the build stops if one will not disable. It masks all four, then stops the build unless each reads as masked and inactive, every system unit file named `docker*` or `containerd*` reads as masked in a listing that shows each of the four as masked, `ss` and `pgrep` are there, no listening Unix socket is at `/run/docker.sock` or `/run/containerd/containerd.sock` or has an address holding `docker` or `containerd`, `pgrep` finds `systemd` running as root, and no `dockerd` or `containerd` runs as root. It prints the listing it judged, before its verdict, so the log of a build that stops there shows the rows too. On a machine whose rootful daemon runs containers, the pattern also lists transient scope units, one for each container. None is expected in the guest, where the rootful daemon never runs a container and the rootless one keeps its scopes in the user's own systemd, and one would stop the build. A second build of the same instance stops at that socket check, since the rootless daemon's own socket under `/run/user/` holds `docker`, and says that build runs once per instance. That message rests on a listing measured on the Mac in run 3: in that third run of knight-net's bring-up proof, `ss -Hlx` in a built guest with the rootless daemon up listed `/run/user/501/docker.sock` and `/run/systemd/private`, and nothing at either rootful path. Its 40 lines are kept as `tests/fixtures/vm/ss-Hlx-knight-net-472855e5-run3.txt`, whose header says where it was read, and `tests/test_vm_wrappers.py` replays them byte for byte through the build's checks; when a listing shows only other names holding `docker`, such as rootlesskit's `/run/user/<uid>/dockerd-rootless/api.sock`, the build still stops, with the generic message. A stopped socket unit leaves its file, so it then removes the two files, prints them, `ss -Hlx` and `pgrep -u root -x systemd` for the build log, and at the end of the build stops if either path is back or a `dockerd` or `containerd` runs as root. It also delegates the cpu, cpuset, io, memory and pids controllers to the VM's user (`Delegate=cpu cpuset io memory pids`), turns on lingering for that user, writes `{"log-driver": "none"}` as the user's daemon config, installs and starts the rootless daemon with `dockerd-rootless-setuptool.sh`, pulls `alpine:3.24` and Juice Shop at the digests `vm/provision.sh` and `lab/compose.yaml` pin, and prints the daemon's `docker info` fields. The daemon is rootless because decision 0007's default applies again once gVisor is gone, so a container escape lands as the VM's unprivileged user and VM root needs a second bug. Section 9 lists what is still to be measured on it; a measurement that fails and cannot be fixed inside the VM leaves the daemon rootful, recorded there.

### Use

```
knight tools install       # once per Knight home, typed at the operator's own terminal; the export refuses with tool_not_installed until it has run
knight net images export   # with Docker Desktop on and knight-net stopped: the images knight-net runs, into knight-net-images beside LIMA_HOME
vm/knight-net.sh create    # once: the instance from vm/knight-net.yaml
vm/knight-net.sh build     # under the build profile: vm/provision-net.sh, then load the exported images; build runs once per instance: vm/knight-net.sh delete, then create
vm/knight-net.sh start     # under knight-net's own run profile: no IP route but the net relay's one loopback port
knight doctor --role net   # knight-net, net runtimes and net images must each read ok before a knight-net call
knight lab up --net        # Juice Shop on knight-net's lab network
vm/knight-net.sh probe no-route   # one of the fixed root probes in vm/probes; prints pass or fail
vm/knight-net.sh status    # instance state and the host agent's pid; knight doctor --role net reads the loaded profile
vm/knight-net.sh stop      # graceful, then forced; waits for the host agent to exit
vm/knight-net.sh update    # after editing vm/knight-net.yaml: copies it over the stopped instance's config
vm/knight-net.sh delete    # the instance and its disk
```

`vm/knight-net.sh` is `vm/knight-re.sh` with knight-net's name, template and build script, and blocks of its own. Its boot refuses while knight-re's host agent runs, as knight-re's refuses while knight-net's runs. Its `start` boots under a run profile of its own, `vm/sandbox-net-run.sb`: knight-re's run profile imported whole, then one allow, TCP to `localhost:60023`, the port of the net relay ([decision 0020](decisions/0020-knight-re-confined-vm.md), point 6). Because `localhost` there matches every address the Mac owns, its boot refuses while anything uses that port, as for 60022; with no call open nothing listens there, so the port reaches nothing. Its `build` loads the exported images after `vm/provision-net.sh`. Its `probe` runs one of the fixed root probes. Everything section 3 says of `build` and `start` holds for it: `build` stops the VM on every exit and refuses an instance that has booted under the run profile, the record of that boot lives in `~/.knight/knight-net/`, and `start` refuses a shared Lima config or an instance config that differs from `vm/knight-net.yaml`. Only `vm/knight-net.sh` starts knight-net inside a profile, and the operator rules of section 7 apply to it word for word.

### Image export and load

Every image build on knight-net is refused, and the run phase has no internet, so the images a knight-net call runs reach the VM only through the build phase. `knight net images export` runs on the lanes daemon, with Docker Desktop on and knight-net stopped. It saves every web profile's image, the resolver image a web profile with no resolver of its own uses, the egress guard's image, and the holder image every call with an id runs its tool under, into one tar each, by default in `knight-net-images` beside `LIMA_HOME`, in its parent folder (`/Volumes/CyberLab/knight-net-images` for the default `LIMA_HOME`), and writes a `manifest` there with one line per image: the tar's SHA-256, its file name and its image id. `vm/knight-net.sh build` loads the images after `vm/provision-net.sh`. The load waits for knight-net's Docker socket before it checks anything, then reads the manifest once, into a private copy both of its passes read, and checks every tar against its line before it loads the first one. It then loads each tar from a private copy, one tar at a time, in a temporary folder only the operator can read, and hashes that copy again before `docker load` reads it, so a manifest or a tar changed in the export folder after its check is never what is loaded. The load needs free space in the operator's temporary folder for the largest tar (about 1.2 GB today): that folder is `TMPDIR`, or `/tmp` when it is unset or empty, on the Mac as on Linux, since the load names it in the template it gives `mktemp` (its private folder there is `knight-net-load.` and eight random characters), and a copy that finds no room there stops the build with a refusal that names the folder and says so. It runs `docker load` through knight-net's socket with only `PATH`, `HOME` and a `DOCKER_CONFIG` folder holding one placeholder auth, so no registry credential reaches a daemon VM root controls. `vm/knight-net.sh build` loads only that folder, so `--to`, which names another folder for the export, is for inspection or for a different `LIMA_HOME`; a `--to` inside `LIMA_HOME` is refused, and the export compares the folders on the disk, so a spelling of `LIMA_HOME` in another case or through a firmlink is refused as well. The export checks this again once the folder is made, before it writes a tar, so a folder on the way that became a link into `LIMA_HOME` meanwhile is refused too, and it refuses any folder, `--to` or its own, while it cannot read `LIMA_HOME`, naming it. The folder sits outside `LIMA_HOME` because Lima reads every folder there as an instance, and one it cannot read lists as broken. The export, the load and doctor's `net images` row each refuse a `LIMA_HOME` whose parent is `/`, is not the operator's own or is writable by its group or by everyone, naming the folder. The build trusts the manifest it finds, so the three also refuse an export folder that is a symbolic link, is not a folder, is not the operator's own or is writable by its group or by everyone: whoever could write it could swap the manifest and the tars together. The load and doctor's row hold the manifest and each tar it names the same way, and refuse one that is a symbolic link, is not the operator's own or is writable by its group or by everyone, naming the file; the export writes each of them owner-only. The folder is on the operator's volume, which the guest has no mount of, and no sandbox profile lets the limactl tree read it. The load checks each tar's SHA-256 alone; doctor's `net images` row reads each image's id back from knight-net afterwards.

When an exported image changes, the holder's or the guard's build folder edited or a web profile's image rebuilt, run `knight net images export` and `vm/knight-net.sh build` again to load the new one; until they do, a knight-net call that would run the changed image is refused before its claim, the refusal naming that the image was not built there (`images._net_refusal`), and doctor's `net images` row names it too.

### The lab on knight-net

`knight lab up --net` starts Juice Shop on knight-net with plain Docker commands, since the placeholder `DOCKER_CONFIG` holds no Compose plugin: an internal `knight-lab` network, then one `docker run` built from the `juice-shop` service of `lab/compose.yaml`, which stays the one source of its digest, alias, limits and health check. `--injection`, `--verify` and `--tls` are refused with `--net`.

### The probes

Under a rootless daemon a privileged container is root only in the daemon's user namespace, so knight-net's live tests reach VM root through `vm/knight-net.sh probe <name>`. It runs one file of `vm/probes/` as root in the guest through `limactl shell`, itself inside the run profile with the scrubbed environment, discards the probe's output and prints only pass or fail. It refuses a name that is not one of the files, and an instance with no run stamp. Only a run boot writes that stamp, and build refuses once it is there, so the stamp proves the instance was booted under the run profile once since it was created, not that the current boot was; doctor's `knight-net` row is the check for the current boot.

| Probe | Passes when |
|---|---|
| `no-dns` | no name resolves, through the servers `vm/knight-net.yaml` names or anything else the guest's resolver tries |
| `no-host-folder` | the guest holds none of the Mac's folders, by path or by a shared folder mount |
| `no-listener` | the guest holds TCP and UDP listeners on its loopback and wildcard addresses, including the two ports found exposed on 2026-10-23, and the live test sees none of them become a Mac listener |
| `no-route` | no TCP connection leaves the guest, to the Mac through Lima's gateway or its host name, or to the internet by address or by name |
| `no-udp` | a name question sent past the guest's resolver gets no reply from 1.1.1.1, 9.9.9.9 or 192.168.5.3, and every reply Lima's gateway gives, over UDP or TCP, takes one of the forms below |

`no-udp` asks each of the four servers over UDP, from a socket of its own for each question, for the IPv4 and the IPv6 address of `example.com`, `github.com`, `host.lima.internal` and `lima-knight-net.internal`, and asks the gateway the same eight questions over TCP port 53. The three servers past the gateway, 1.1.1.1, 9.9.9.9 and 192.168.5.3, must give no reply at all. Lima's gateway, 192.168.5.2 port 53, is a DNS stub inside Lima's host agent that answers at once (residual R12 below), so each reply it gives must come from 192.168.5.2 port 53, carry the query's id and the response bit, not be marked truncated, and hold one question equal to the query's and no authority or additional record. Then it must take one of these forms, as knight-net's first bring-up needs them (measured on a Mac on 2026-11-14):

| The question | The reply may be |
|---|---|
| The IPv4 address of `example.com` or `github.com` | A failure code (2, 3 or 5), no answer, and the query's length |
| The IPv6 address of any of the four names | That failure form, or code 0 with no answer and the query's length |
| The IPv4 address of `host.lima.internal` | The failure form, or code 0 with exactly one IPv4 address record for that name, holding 192.168.5.2 |
| The IPv4 address of `lima-knight-net.internal` | The failure form, or code 0 with exactly one IPv4 address record for that name, holding the guest's own address on its one interface, which the probe reads in the guest from `ip -4 -o addr show scope global` and which must lie inside 192.168.5.0/24 |

Over TCP a refused connection passes, and so does one the gateway resets or closes before it sends a byte, the TCP form of a refusal. A connection the gateway accepts and leaves open with no whole answer at the end of the probe's five second wait fails, since an answer may still be on its way. An answer must be exactly one message in its two-byte length frame, held to the same forms. Anything else fails the probe, a code 0 reply with no answer to an IPv4 question included, since that says the name exists. The checks are the Python in `vm/probes/no-udp.sh`, which `tests/test_vm_wrappers.py` loads and feeds the Mac's own replies and crafted ones. On the Mac's side, `test_vm_root_udp_reaches_nothing` asserts that the host agent logged a refused dial to 1.1.1.1 and to 9.9.9.9 during the probe, and that every dial it logged then was refused.

### What doctor checks

`knight doctor --role net` runs the machine rows and the three net rows, `knight-net`, `net runtimes` and `net images`, and prints every other row as "not checked". The `knight-net` row reads the same checks as knight-re's row in section 6 against `limactl list --json knight-net` and the live host agent: the config, the identity and environment of the host agent, its profile, the listeners, the ssh master, the logs, the guest's liveness, Docker Desktop's VM and knight-re's host agent off, and FileVault on. The `net runtimes` row reads the daemon's `docker info` and fails a daemon that is not rootless, reports a cgroup version other than 2, has container logs on, registers `runsc`, or is Docker Desktop's. That is the guest's own word, so it catches drift, never a compromised guest. The `net images` row maps each line of the manifest in `knight-net-images` beside `LIMA_HOME` back to the image a call runs by its tar's name, and fails when knight-net does not have that image under that name, has it with an id other than the one the export recorded, or the manifest and the images the profiles name now differ; it is the guest's word too. An old export folder still under `LIMA_HOME` is named in the row, which then reads at best as a warning, and its manifest is never read. A knight-net created but stopped, or not created, reads as a warning, and every knight-net call is refused until it runs; off macOS the three rows read "not checked".

### What a knight-net call checks

A call on knight-net's daemon, by name or by socket, is judged inside the call, on the daemon's reply and before the run stop, the claim and the start. Its record and its `call` entry carry the `isolation_basis` it ran on.

- `confined_vm_runc`: on macOS, when every knight-net row reads ok inside the call. Exploit class work needs no rootful override there because knight-net's daemon is rootless, and the `net runtimes` row refuses one that is not. If section 9's measurements force the rootful fallback, a later fix commit switches `vm/provision-net.sh` to rootful and changes `confine.net_runtime_problems` and that row to expect rootful; only then does this basis let exploit class work run on a rootful knight-net with no override.
- `ci_stand_in`: off macOS, where there is no knight-net, the call runs on the CI runner's own daemon only beside the runner's root owned marker, and an exploit class call there needs the rootful override as on any rootful daemon. It is test evidence only. On macOS a marker never makes a stand-in.
- Anything else is refused. A daemon whose reply does not say it is not Docker Desktop's is refused as Docker Desktop's, which never runs knight-net's work, and either refusal stops the run.

knight-net has no route off the lab before M3b pull request 13, so a knight-net call whose network is not `knight-lab` is refused, as policy, and the refusal stops the run ([decision 0023](decisions/0023-network-modes.md), note of 2026-11-07). The route M3b pull request 13 is to build is decided and not built: a net relay on the Mac, outside the VM and its sandbox, that dials only the call's approved address and port, reached through one static loopback allow in a run profile of knight-net's own, with a turn in the guest as the inner layer ([decision 0020](decisions/0020-knight-re-confined-vm.md), point 6, and [decision 0023](decisions/0023-network-modes.md), note of 2026-12-20).

One daemon serves one engagement. The first call binds knight-net's daemon id to its engagement in a stamp under `$KNIGHT_HOME/knight-net/`; a call of another engagement on that daemon is refused, and so is every call once the daemon is marked spent, which happens when a call on it ends `unstopped` or its rows fail inside a call. The way back is to recreate it with `vm/knight-net.sh delete`, `create`, `build` and `start`, which gives a new daemon id. A stamp that cannot be read refuses.

The stamp is the fast path, and the refusal stands on the engagement's audit chain. A spent mark can fail to be written, as when `$KNIGHT_HOME/knight-net/` cannot be written while the rest of the home can. Before a call on knight-net's daemon the run loop also reads the engagement's verified chain and refuses the call when an earlier `call` entry of the engagement ended `unstopped` on knight-net's daemon with this daemon's id, or was refused there because the rows failed; the reason names that entry. It also refuses the call when the chain holds the start of a call on this daemon that no outcome names and whose lease no live process holds, as when the call's run record or its `call` entry could not be written either, or its process died after its commit. The error of an unstopped call whose `call` entry could not be written names `knight halt`, then gives the lines the terminal of a recorded unstopped call prints, which the next paragraph lists. A call that wrote no start, as one whose name lookup failed before its commit, leaves the chain nothing to refuse by: when its mark could not be written either, that error says that nothing refuses the next call of the engagement on that daemon, and to recreate it before any further call ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). The check writes nothing, so a later `knight run` refuses as this one does, and a release by `knight reconcile` does not clear it. Nor does its abandon of such a start. While `knight reconcile` settles a start it holds the start's lease, so a call checked then reads the start as a live call's; the call's commit reads the chain once more under its write lock and refuses on the `call` entries and on a start that an abandon names, with no lease asked. A start that no outcome names is asked about only before the claim. A call the chain refuses on an entry or a start that names this daemon's id writes the spent mark again, and its reasons say so when the mark still cannot be written. A chain that cannot be read and verified refuses, and writes no mark. So does an `unstopped` or failed-rows knight-net entry whose daemon id is missing or is not a string, and so does such a start. It cannot be matched, so it refuses every knight-net call of the engagement on any daemon, and a recreate does not clear it. This version has no way back for that engagement; another engagement runs on a recreated daemon. Unstopped calls on the ordinary daemon, and entries written before the `daemon` field, refuse nothing here. The chain covers only the engagement that wrote it. Rows that fail in a call on a daemon no stamp names yet, with the mark unwritten, leave no stamp, so a call of another engagement on that daemon runs once the folder can be written and the rows pass ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)). When that call's own `call` entry cannot be written either, nothing refuses the next call on that daemon once the rows pass, and the error `knight run` prints for the call gives its reasons and names the daemon and the recreate. The daemon id is the one the guest reports for its own daemon, so the stamp and the chain catch the operator's mistakes, and the profile on the Mac carries the boundary.

A call that ends `unstopped` on knight-net's daemon prints on the terminal of `knight run` the record's `cleanup` text when it has one, the daemon, and that a guard or container of the call may still stand and that this daemon takes no further call until it is recreated with `vm/knight-net.sh delete`, then `create`, `build` and `start`. Its exit status is unchanged, so a done call exits 0 ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)).

### Residual risks

What knight-net's design leaves open. Section 10's residuals of the limactl tree apply to knight-net as written, since it builds under the same build profile and its run profile is knight-re's plus one loopback port.

| Residual | Risk | What bounds it | What would close it |
|---|---|---|---|
| R1 | A Linux kernel bug lets a tool out of its container, as the VM's unprivileged user | The Mac-side profile, recreate per engagement, and an exploit class profile runs under its own seccomp profile (ZAP's `active` under `seccomp/zap-active.json`); the mcp-call `call` and `call_token` run under `seccomp/mcp-call.json`; the canary-plant `plant` and `remove` run under `seccomp/canary.json`; the PyRIT `red_teaming` attack runs under `seccomp/pyrit.json`; every replay, a replay of exploit class work among them, runs the verify class `replay` profile under `seccomp/replay.json`; a seccomp profile per lane for every other profile is a later pull request | gVisor under a guard that sees its frames |
| R2 | VM root reads the engagement's data inside the guest | Evidence sealed per engagement ([decision 0022](decisions/0022-evidence-sealed-per-engagement.md)), one engagement per daemon, recreate | Nothing in this design; it is bounded |
| R3 | After M3b pull request 13, VM root can send to the approved address and port | The egress boundary outside the guest that M3b pull request 13 plans; before it, no route off the lab | That boundary |
| R4 | The docker command line on the Mac parses replies from a daemon VM root controls | The placeholder `DOCKER_CONFIG`, so no credential reaches it, and no Compose plugin on that path | Bounded reads through Knight's own client |
| R5 | The limactl tree runs as the same macOS user, and Apple's VM process runs outside the profile | Section 10's rows | Section 10's rows |
| R6 | Chromium's own sandbox, for the browser image | The browser image's own checks, in a later pull request | That pull request |
| R7 | The rootless daemon may not hold a limit or the guard the way a rootful one does | The live measurements of section 9, with a fallback to rootful, made by a later fix commit, and the basis recorded | The owner's bring-up run |
| R8 | The lab's images are trusted by their digest | The lab images are pulled by digest by `vm/provision-net.sh` during the build phase, Juice Shop's at the digest `lab/compose.yaml` pins, which `tests/test_vm_wrappers.py` holds equal to the one the script pulls; the tool, resolver and guard images are checked against the export manifest's SHA-256 at load | Nothing in this design; it is bounded |
| R9 | The guest can lie to doctor and to the live tests | The Mac's side of each probe, recreate per engagement | Attestation, which Apple's Virtualization framework does not offer |
| R10 | knight-net's boundary is inherited from knight-re, not proven for knight-net | An escape hunt on knight-net before the road off the lab opens | That hunt, with no open high finding |
| R11 | Every environment but this Mac | Refused off macOS, except the CI stand-in, which is test evidence | Each environment built and hunted in its own right |
| R12 | The host agent's DNS stub at the gateway answers the guest. For every name but Lima's own two it gives no record: "no such name" for an IPv4 question and an empty answer for an IPv6 one. It answers Lima's two names with addresses of the VM's own network. It asks macOS nothing that succeeds, and the Mac's hosts file cannot be read through it (measured 2026-11-14). | The run profile denies the host agent every IP connection out and mDNSResponder's socket, so the stub has nothing to ask macOS through; the stub runs in the host agent, which already parses every byte the guest sends, under the same profile; `no-udp` fails any reply outside the forms of the probes table above | A Lima whose host agent holds no DNS stub at the gateway, or a switch that turns it off; Lima's config has none today |
