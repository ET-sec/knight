# 0007: Rootless containers by default, Kubernetes for team mode only

Status: accepted, 2026-10-13

Acronyms: virtual machine (VM), central processing unit (CPU), secure computing mode (seccomp), Windows Subsystem for Linux 2 (WSL2).

## Context

Knight's runner starts one container per lane, and lanes handle hostile content from targets. Docker's own documentation says the daemon "requires root privileges unless you opt-in to Rootless mode" and that "only trusted users should be allowed to control your Docker daemon" ([Docker engine security](https://docs.docker.com/engine/security/)). Anything that can reach a rootful Docker socket can become root on the host.

## Decision

- **Rootless by default.** Solo mode runs on rootless Podman or rootless Docker ([Podman rootless tutorial](https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md), [Docker rootless mode](https://docs.docker.com/engine/security/rootless/)). The runner and every lane run as an unprivileged user, so a container escape lands as that user.
- **The container socket is never mounted into a container.** Lanes cannot start other containers.
- **Every lane container** runs as a non-root user with a read-only root filesystem, all Linux capabilities dropped, no privileged mode, no host network, a seccomp profile, and memory, CPU and process limits. ~~The scout lane alone receives `NET_RAW` and `NET_ADMIN`, and only when the scope allows raw scans.~~ (Replaced 2026-10-13; the first note below holds the rule now.) Each also keeps no container log (added 2026-10-27; see the last note below).
- **Stronger isolation on request:** gVisor or Kata Containers for lanes that touch hostile content (web, ai, mcp); a disposable VM for the reverse engineering lane.
- **Kubernetes only in team mode,** through a Helm chart with Pod Security Standards at `restricted` ([Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)), one namespace per engagement, NetworkPolicies generated from the scope, and a RuntimeClass for gVisor.
- `knight doctor` reports whether the runtime is rootless. `knight run` refuses exploit and capture class work on a rootful runtime unless the operator passes `--allow-rootful`, and that choice is written to the run record and the audit chain as `rootful_override` (see the third note below).

## Alternatives considered

**Rootful Docker as the default.** It is what most people have installed. Why not: a lane escape would become host root on the operator's machine, which may hold client evidence and keys. The cost of rootless (some setup, slower raw networking on some hosts) is smaller than that risk.

**Kubernetes as a requirement.** Why not: it adds a cluster to a first run that should take 15 minutes, and a single host gets the important properties (unprivileged user, dropped capabilities, egress rules) without it. Teams that already run Kubernetes get scheduling and namespace isolation from the chart.

**VMs for every lane.** Why not: strong isolation but slow to start and heavy on a laptop. Knight uses a VM where the content is most dangerous (binaries under reverse engineering) and offers gVisor or Kata elsewhere.

## Consequences

- Install documentation covers rootless setup on Linux, macOS (through the Podman machine or Docker Desktop VM) and WSL2 on a best-effort basis.
- Some raw scan features behave differently under rootless networking; the scout lane documents the limits and `knight doctor` checks them.
- The `--allow-rootful` escape hatch exists because some lab hosts cannot run rootless; it is visible in every run record that used it.

## Notes

- Note, 2026-10-13: the capture lane also needs raw network access, so the rule in the Decision section is replaced by: only the scout and capture lanes may receive `NET_RAW` (and `NET_ADMIN` for capture), scout only when the scope allows raw scans and capture only on segments listed under `capture:`. Under rootless user-mode networking `NET_RAW` has no effect on traffic leaving the host, so raw scan profiles run on a runner marked `raw_scan: true` with host networking, and capture runs on a sensor runner attached to a mirror port or test access point (TAP). See [architecture.md section 24](../architecture.md#24-container-privileges).
- Note, 2026-10-13: the Kubernetes and gVisor details are kept in [team-mode.md](../team-mode.md#kubernetes-and-stronger-isolation).
- Note, 2026-10-14: [decision 0011](0011-editions-one-package-three-modes.md) moves the Helm chart from team mode to enterprise mode. Team mode runs on Docker Compose, and the container rules above apply in every mode.
- Note, 2026-10-14: the rootful refusal is in the run loop (`src/knight/run.py`) and covers capture class work as well as exploit class work; `knight doctor` only reports the runtime.
- Note, 2026-10-26: the raw scan runner and the sensor runner that the first note describes come in milestone M6 only, so until then no profile names `NET_RAW` or `NET_ADMIN`. `scripts/check_repo.py` `check_profiles` refuses a profile that adds either of them, `SYS_ADMIN` or `ALL`, in any spelling Docker accepts, or any capability outside its tool's `capabilities_allowed` in the catalog. Validation of a profile's capabilities in the harness and the gate check land in slice 3.3.
- Note, 2026-10-27: every container Knight starts for a call, the tool's, the name lookup's, the OSINT fetcher's and each egress guard's, runs with `--log-driver none`, so Docker keeps no copy of its output under the daemon's data root and the output lives only in `$KNIGHT_HOME`. The guard reports ready through the exit code of `guard.sh ready`, which the harness runs with `docker exec`, so nothing reads a container log. `scripts/check_repo.py` `check_container_logs` fails on a `docker run` built without the flag. The bundled lab's own services keep their logs, since they hold no Knight evidence ([architecture.md section 24](../architecture.md#24-container-privileges)).
- Note, 2026-11-07: [decision 0020](0020-knight-re-confined-vm.md) point 6, as amended for `knight-net`, gives a call on `knight-net` an isolation basis, `isolation_basis`, written to the run record and to the audit chain's `call` entry beside `rootful_override`, and only on a call that has one, so every other call's record and entry keep their shape. It reads `confined_vm_runc` on the Mac, written only when doctor's knight-net rows passed inside the call, or `ci_stand_in` on a continuous integration (CI) runner that stands in for `knight-net` in tests, accepted off macOS only beside the root-owned CI runner marker. Exploit class work on `knight-net` passes `rootless_refusal` with no override because its daemon is rootless, this record's default. The `confined_vm_runc` path in `rootless_refusal` is there for the rootful fallback, a later fix commit that switches `sandbox/vm/provision-net.sh` to rootful and changes `confine.net_runtime_problems` and doctor's net runtimes row to expect rootful; it cannot be reached while the net runtimes row requires rootless. `ci_stand_in` lifts nothing: a stand-in call on the runner's rootful daemon still needs `--allow-rootful`, and its record says `rootful_override: true`. On every other daemon the rule above is unchanged.
- Note, 2026-12-31: the Decision names rootless Podman first, and no tool has been run on Podman yet. Knight's watch for a tool killed for memory (`src/knight/container.py` `second_source_unavailable`) has been tried under `runc` alone, so a call on an engine whose default runtime is another one, such as `crun`, the first Podman looks for, ends before its tool starts, and `knight doctor` fails that engine and says why. Rootless Docker is what runs today; Podman stays the aim until the watch has been tried under `crun` and each lane has run there.
