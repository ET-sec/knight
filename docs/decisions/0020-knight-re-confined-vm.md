# 0020: Artifact calls run only in knight-re, a Knight-only Lima VM confined from the Mac's side

Status: proposed, 2026-10-23. Slice 3.1 is built: the template, the host-side boundary, doctor's checks and the live tests ([runtime.md](../runtime.md)). Slice 3.3 pull request 1 built the gate's isolation classes (see the Notes). Slice 4.1 adds the artifact subject, lineage, the three paths for executable code and tool licensing to this record, and amends the documents it supersedes, before it is accepted.

Acronyms: architecture decision record (ADR), reverse engineering (RE), virtual machine (VM), Kernel-based Virtual Machine (KVM), Internet Protocol (IP), Domain Name System (DNS), Secure Shell (SSH), Oracle Cloud Infrastructure (OCI), central processing unit (CPU), gibibyte (GiB), American Fuzzy Lop plus plus (AFL++), Common Vulnerabilities and Exposures (CVE), Apple File System (APFS).

## Context

Track C runs tools against hostile input: binaries, firmware and samples Knight did not write. The plan of record ([06-build-review.md](../research/06-build-review.md#where-hostile-code-runs)) fixed where that may happen and left one question open for slice 3.1: what stops a guest that reaches root in the VM from reaching the Mac.

- Docker Desktop shares `/Users` into its VM and its daemon is rootful, so it never runs artifact calls.
- A shared cloud host runs production services; a shared production host never runs hostile work.
- Neither machine has `/dev/kvm`, so Firecracker and Kata are out.
- gVisor issue #12575 breaks `runsc` under rootless Docker, and its workaround (`--ignore-cgroups`) drops every resource limit Knight passes, so the daemon in the VM is rootful and [ADR 0007](0007-rootless-containers.md) needs a basis for that.
- A guest firewall does not hold, because VM root removes it.
- Lima's user-mode network runs inside `limactl hostagent` on the Mac: every connection the guest makes is dialed by that Mac process. The same process forwards guest listeners to the Mac and answers the guest's DNS through macOS.

The escape hunt of 2026-10-23, live probes against the first version, showed eleven holes in it. The same day all 44 findings were probed again on the fixed build, which gave the second round of fixes this record also covers. The worst: Lima filled the template's `0.0.0.0` ignore rule with `guestIPMustBeZero: true`, so its built-in rule forwarded guest `127.0.0.1` and `::1` listeners to the Mac's `127.0.0.1`. Another program on the Mac dials a gateway on `127.0.0.1:17890` every ten seconds, so VM root listening on 17890 would have become its gateway. The probes showed every step up to the node's connection reaching VM root and sent no command.

## Decision

1. **Every artifact call runs in `knight-re`, and `knight-re` runs nothing else.** A Lima VM under Apple's hypervisor (`vz`), Ubuntu 24.04 arm64 from a pinned image digest, 4 CPUs and 5 GiB, its disk and Docker data on the encrypted CyberLab APFS volume. Never Docker Desktop, never a shared production host, no Firecracker or Kata until a host with `/dev/kvm` exists.

2. **The boundary is enforced from the Mac's side.** `vm/knight-re.sh` starts the whole `limactl` process tree inside a macOS sandbox profile, with a scrubbed environment, a private temp folder and from `/`. The guest cannot change a profile applied on the Mac before `limactl` starts. The run profile denies every outbound IP connection except Lima's SSH forwarder (TCP `localhost:60022`), every listener and inbound connection except that forwarder, mDNSResponder's socket and every Unix socket outside the instance folder, reading the home folder, `/Users/Shared` and other volumes, writing anywhere but the instance folder (and its own `lima.yaml` there), running anything but `limactl`, `ssh`, `sw_vers` and `system_profiler`, preference writes, Apple Events, and the Mach services that fetch, launch or read the clipboard for a caller. The build profile is the same with the internet open, except the Mac's own loopback services, and is used only to provision a fresh instance. The wrapper refuses to start when Lima's shared settings would merge into the instance or its config differs from the template in the repository.

3. **Two independent layers stop a guest listener reaching the Mac:** ignore rules in the template that cover every guest address, every port, TCP and UDP (`guestIPMustBeZero: false`), and the profile's listener denial. Each is tested alone.

4. **No channel besides the Docker socket.** No mounts, no extra networks, no host resolver (the guest's DNS servers are named and reached over IP, so they answer only under the build profile), no display, no forwarded SSH agent or X11, no `~/.ssh` keys in the guest, no reverse socket forwards. Every Docker call to the VM runs with a `DOCKER_CONFIG` holding one placeholder auth and no Docker variables, so the command line never asks a credential helper and hands its answer to a daemon VM root controls.

5. **Doctor checks what runs, not what the files say.** `re_vm` fails unless the live host agent is this instance's, carries only the four expected environment variables, runs the run profile (named by a marker the profile denies, and checked for its content with `sandbox_check`), Lima's ssh master runs the same profile, the tree holds no listener but `127.0.0.1:60022` while nothing else holds port 60022, the instance's logs stay under 1 GiB and the guest answers; and unless Docker Desktop's VM is stopped and FileVault is on. A failing check refuses artifact calls.

6. **ADR 0007 gains the `confined_vm` basis.** Exploit and capture class may run on a rootful daemon only inside a Knight-only VM that passes `re_vm`, and only under `runsc` (systrap) registered exactly as provisioned. The basis is written to the run record the way `rootful_override` is today.

7. **Recreated, never repaired.** `knight-re` is recreated from the pinned image per engagement and after every exploit-class call, whether it succeeded or not, because an escape can let its call finish normally and nothing the guest reports about itself is proof. Its disk is never opened or checked by Mac tools; a VM that did not shut down cleanly is booted and lets its own file system recover, or is recreated.

8. **The fuzz minimum stays `runsc`.** AFL++ persistent mode under `runsc` measured 25.3% of `runc`, a borderline pass of the 25% bar. It is measured again on Xpdf in Phase 5; below 25% the minimum becomes `runc` inside `knight-re` with per-lane seccomp and network none, and slice 8.5 moves up.

9. **Any Linux host that runs Knight's VMs runs a kernel with the PwnEscape fix** (CVE-2026-99999), and doctor checks the host kernel there. The macOS host is not affected: the guest's packets are handled in Lima's process on the Mac, which is inside the profile.

10. **Fallback, not triggered:** had the boundary failed, network-none artifact calls would have moved to the `vm` class (Apple `container`, one VM per call).

## Alternatives considered

- **A guest firewall.** VM root removes it.
- **Lima's `vzNAT` or `socket_vmnet` networks.** The guest's traffic would leave through Apple's vmnet or a root daemon outside the profile, so the profile would no longer be the boundary.
- **A deny-by-default profile.** Stronger on paper, but it must list every Mach service and file Virtualization.framework needs, which change with macOS updates and fail in ways that look like VM bugs. The deny rules here close each path the hunt found and the ones it named next; a deny-by-default profile is worth a measured spike once the denial log of a full engagement is in hand.
- **Apple `container` for every artifact call.** One VM per call is stronger isolation, but it needs macOS 26, offers no rootful daemon for `runsc`, and runs only network-none calls; kept as the fallback.
- **Docker Desktop with gVisor.** It shares `/Users` into its VM, so a guest escape lands next to the Mac's files.
- **Firecracker or Kata.** No `/dev/kvm` on either machine.
- **One VM per run.** The architecture promised it; at a 28 s boot from the external drive and 5 GiB per VM on an 8 GiB Mac it would make every call slow and leave no room for anything else. Per engagement plus after every exploit-class call is the trade.

## Consequences

- The guest has no route to the Mac's services, the LAN or the internet while artifact calls run, and no DNS; tools that need the network do not run in `knight-re`.
- Guarded network calls stay refused under `runsc`: the egress guard's iptables rules fail there ("Protocol not supported").
- macOS updates can change what the profile needs. A boot that fails after an update is debugged with the denial log in [runtime.md](../runtime.md#5-the-sandbox-profiles), and the live tests run before artifact calls resume.
- `localhost` in a sandbox network filter means every address the Mac owns. The profile cannot narrow port 60022 to `127.0.0.1`, so the wrapper and doctor refuse when anything but the host agent uses that port.
- Starting the VM with `limactl` by hand starts it unconfined. Doctor catches it, but only when doctor runs; the wrapper is the only supported way in.
- `runtime_problems` reads what the guest's daemon says. It catches drift and mistakes, never a compromised guest; decision 7 carries that risk.
- One VM per engagement replaces the promised VM per run, and freed blocks stay inside the sparse VM disk until the VM is deleted.
- The Docker command line on the Mac still parses replies from a daemon a compromised VM controls; it runs outside the profile, with a placeholder-only `DOCKER_CONFIG`, no Docker variables, and no build contexts beyond the files a bake names.
- The profile runs as the operator's macOS user, so a compromised tree can still read other same-user processes' arguments and environment, and Apple's VM process runs outside the profile with the networking entitlement. The next hardening step is a dedicated macOS user for the limactl tree; [runtime.md](../runtime.md#10-residual-risks) lists every residual with what would close it.

## Notes

- Note, 2026-10-24: point 4 holds, and it settles how every Docker command names its daemon. Slice 3.2's plan of record said Knight would pass `--context` from `knight.toml` on every Docker call ([06-build-review.md](../research/06-build-review.md)). The placeholder `DOCKER_CONFIG` point 4 requires has no context store, so `--context knight-re` could never resolve there. Every Docker command Knight runs now passes `--host` with a `unix://` socket before its subcommand, built in one place ([daemons.py](../../src/knight/daemons.py)): knight-re's forwarded socket under the `LIMA_HOME` confine.py reads, with `confine.docker_env()` and nothing else; and the lanes daemon, the Docker context `[docker] context` names in the operator's `$KNIGHT_HOME/knight.toml`, turned into its socket once per call with `docker context inspect`, or the Docker command line's current context when no table names one (doctor warns). `--host` also wins over `DOCKER_HOST` and `DOCKER_CONTEXT`, and a socket is something a halt can still dial after `knight.toml` changes. Lanes commands run with the shell's `DOCKER_`, `BUILDX_`, `BUILDKIT_` and `COMPOSE_` variables stripped, except `DOCKER_CONFIG`, which holds the operator's contexts and the compose and buildx plugins. Image builds on knight-re are refused until slice 3.6's bake path.
- Note, 2026-10-31: the gate's isolation classes landed in slice 3.3, not in slice 4.1, with the build review ([06-build-review.md](../research/06-build-review.md)) as the source. A profile names its class under `isolation` (`runc`, `gvisor` or `vm`); a catalog entry may name a weakest class under `isolation_min`; the gate refuses a call whose class is below that minimum, and marks the refusal run-wide, so the injection pause does not count it. `gvisor` runs with network `none` only, as the Consequences say: a guarded or resolve spec of that class is refused. `vm` parses and is refused as unavailable. On knight-re's daemon the `runsc` entry must equal the one `confine.RUNSC` provisions. The `confined_vm` basis and the call-time `re_vm` gate are not built; slice 4.1 still owns the second and the artifact subject. This note changes no other point above.
