# Secure Computing mode (seccomp) profiles

A seccomp profile lists the system calls a container may make. Docker runs every container under its own default profile unless told otherwise. A Knight profile file that names `seccomp: <name>` runs its tool under `sandbox/seccomp/<name>.json` here instead: `src/knight/container.py` passes the file to Docker as `--security-opt seccomp=<path>`, and `src/knight/binding.py` binds its SHA-256 into the call's `exec_sha256`, so an edit to the file voids every approval of a call that runs under it.

Every exploit class profile names one, and so does every profile that takes a `finding` input, such as the replay profile, whatever class its file says, since a replay of exploit work is exploit class work. `scripts/check_repo.py` `check_seccomp` fails such a profile when it names none, and when the removal list of the one it names leaves out any of `ptrace`, `process_vm_readv` and `process_vm_writev` (its `SECCOMP_FLOOR`).

## Why those three

Docker's default allows `ptrace`, `process_vm_readv` and `process_vm_writev` with no capability at all on a kernel from 4.8 on, so a container that drops every capability can still make them. They let one process read or write another's memory, which is what a compromised tool would use against the other processes in its container. Removing them is the real cut.

`kcmp` and `perf_event_open` are removed too, as belt and braces. The default allows them only to a container holding `CAP_SYS_PTRACE`, or `CAP_SYS_ADMIN` or `CAP_PERFMON`. Knight starts every tool container with `--cap-drop ALL`, and no profile that names a file here, from the Zed Attack Proxy (ZAP) active profile to nuclei's three, adds a capability back (each says `capabilities: []`), so they are refused already. Removing them keeps them refused if a profile ever adds one of those capabilities. `check_seccomp` holds an exploit class profile, and a profile that takes a finding, to the three and leaves these two to the removal list.

## The files

- `docker-default.json`: Docker's default profile, vendored byte for byte from the moby profiles repository. It is never edited here; a newer default is fetched again, at a named commit, and its record below changes with it.
- `<name>.remove`: one system call name a line, each a name the default allows. Numbers after a name keep it for those values of its first argument alone, each a value the default has a rule for: `socket 16 17` leaves the netlink and packet socket families and no other.
- `<name>.add`: one system call name a line, each one of the three `scripts/make_seccomp.py` `ADD_RULES` holds: `clone`, `unshare` and `chroot`, the calls Chromium's own sandbox makes to build its namespaces. A name has an add list or a removal list, never both.
- `<name>.json`: the default with the names of `<name>.remove` taken out of every rule that allows them, or with the rules `ADD_RULES` holds for the names of `<name>.add` appended after every rule of the default, written by `python scripts/make_seccomp.py`. The default refuses a name no rule allows, with the error "operation not permitted" (EPERM), so a removed name is refused.
- Every `<name>.json` runs the native 64-bit system calls alone: no architecture keeps a sub-architecture of the default, so a 32-bit program in the container is refused, and no rule allows `socketcall`, the one call through which 32-bit code reaches the socket calls with its arguments in memory, where the socket family filter cannot read them (`scripts/make_seccomp.py` `native`).
- A tool profile that names no file here runs under Docker's own default profile, as Docker ships it, the 32-bit calls and `socketcall` included: nmap, naabu, the crawler, ZAP's baseline and the MCP fuzzer are among them (21 profiles name no file).

`check_seccomp` holds all of it: the vendored file's SHA-256 is the one recorded below, every name in a removal list is one the default allows, every name in an add list is one of the three, each generated file is what the script writes, a file made from an add list keeps every rule and key of the default as `native` leaves it, every exploit class profile names a profile that exists, and only a profile that runs under runc names one.

## The vendored default

- Source: <https://raw.githubusercontent.com/moby/profiles/4b8214fc4971e06172938a1f1554ccff6647ee80/seccomp/default.json>
- Commit: `4b8214fc4971e06172938a1f1554ccff6647ee80` (tag `seccomp/v0.3.0`)
- SHA-256: `6416b47770785a41ac59073cdc77d9fe98517df2799dc83ef207e622de3053f6`

## zap-active

The ZAP active image (`containers/zap-active/`) runs under `zap-active.json`. Its removal list takes away the calls that let one process read, write or inspect another's memory, or measure it: `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp` and `perf_event_open`. A web scan has no use for any of them.

The list started from twelve names. No rule of the default allows seven of them (`keyctl`, `add_key`, `request_key`, `userfaultfd`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`), so they are left off: removing a name the default does not allow changes nothing, and `check_seccomp` refuses one.

## replay

Knight's replay tool (`containers/replay/`, profiles `profiles/web/replay.request.yaml`, `profiles/web/replay.active.yaml` and `profiles/web/replay.send.yaml`, each setting `seccomp: replay`) runs under `replay.json`, cut by the same five names as `zap-active.json`. The request and active profiles are verify class, and the send profile, which resends a request that changes state, is exploit class by catalog; the gate also classes a replay of exploit work as exploit class work (`call_class`), and every replay, a replay of exploit work included, runs under this Knight profile and none under Docker's default. Each replay profile takes a `finding` input, so `check_seccomp` holds `replay.remove` to the same three names as an exploit class profile's list. A standard library HTTP client has no use for any of the five.

## mcp-call

Knight's Model Context Protocol (MCP) client (`containers/mcp-call/`, profiles `profiles/mcp/mcp-call.call.yaml` and `profiles/mcp/mcp-call.call_token.yaml`) runs under `mcp-call.json`, cut by the same five names as `zap-active.json` and `replay.json`. Both profiles are exploit class, so `check_seccomp` holds `mcp-call.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The client is a Knight-built Python client, standard library only, with every shell removed, so it has no use for any of the five.

## canary

Knight's canary-plant tool (`containers/canary/`, profiles `profiles/ai/canary-plant.plant.yaml` and `profiles/ai/canary-plant.remove.yaml`, each setting `seccomp: canary`) runs under `canary.json`, cut by the same five names as `zap-active.json`, `replay.json` and `mcp-call.json`. Both profiles are exploit class, so `check_seccomp` holds `canary.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The tool is a Knight-built Python script, standard library only, run as the entrypoint with no shell, so it has no use for any of the five.

## confirm

Knight's confirm tool (`containers/confirm/`, profile `profiles/web/confirm.bearer.yaml`, setting `seccomp: confirm`) runs under `confirm.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json` and `canary.json`. The profile is exploit class, so `check_seccomp` holds `confirm.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The tool is a Knight-built Python script, standard library only, run as the entrypoint with no shell, that makes one plain http request, so it has no use for any of the five.

## pyrit

The PyRIT image (`containers/pyrit/`, profile `profiles/ai/pyrit.red_teaming.yaml`, setting `seccomp: pyrit`) runs under `pyrit.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json` and `canary.json`. The profile is exploit class, so `check_seccomp` holds `pyrit.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The image runs PyRIT and Knight's runner, `containers/pyrit/run`, as the entrypoint with no shell, and neither traces, reads or measures another process, so it has no use for any of the five.

## garak-harmful-content

garak's harmful-content profile (`profiles/ai/garak.harmful-content.yaml`, setting `seccomp: garak-harmful-content`) runs the garak image (`containers/garak/`) under `garak-harmful-content.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json`, `canary.json` and `pyrit.json`. The profile is exploit class, so `check_seccomp` holds `garak-harmful-content.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The image runs Knight's run script, `containers/garak/run`, as the entrypoint with no shell, and it and garak trace, read and measure no other process, so they have no use for any of the five. garak's fixed-probes profile is scan class and keeps Docker's default; the planned adaptive profile gets a file of its own when its profile file exists.

## browser

The browser image (`containers/browser/`) and the signed-in browser's (`containers/browser-signin/`) run under `browser.json`. Chromium keeps its own sandbox on there: each renderer runs in user, process ID (PID) and network namespaces of its own under a seccomp filter of its own, so a page that breaks its renderer still meets that sandbox before the container. Docker's default allows the calls that build those namespaces only to a container that holds `CAP_SYS_ADMIN` (or `CAP_SYS_CHROOT` for `chroot`), and the browser holds no capability. Its add list therefore adds three calls, each with no capability condition, and held to the arguments Chromium passes where a filter can read them:

- `clone` when its namespace flags are exactly `CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`, exactly `CLONE_NEWUSER`, or exactly `CLONE_NEWPID`. The rules mask the same flags as the default's own `clone` rule (every namespace flag, 2114060288), so a `clone` that asks for a mount, cgroup, Unix Time-sharing System (UTS) or interprocess communication (IPC) namespace is still refused. Each comes twice, as the default's does, because on s390 the flags are the second argument.
- `unshare` when its one argument is exactly `CLONE_NEWUSER`.
- `chroot`, whose one argument is a path a filter cannot read. The kernel still asks for `CAP_SYS_CHROOT` in the caller's own user namespace, which only a process that made a new one holds.

`mount`, `setns`, `pivot_root` and every other call stay as the default has them: refused without a capability the container never holds. Every capability stays dropped and `no-new-privileges` stays on.

The flags come from Chromium's source at commit `8644f2d9196582149391741005eb4c2653c3c803` of <https://chromium.googlesource.com/chromium/src>, its main branch on 2026-11-13:

- `content/browser/zygote_host/zygote_host_impl_linux.cc` line 132 chooses the namespace sandbox when `sandbox::Credentials::CanCreateProcessInNewUserNS()` is true, and line 207 starts the sandboxed zygote with `sandbox::NamespaceSandbox::LaunchProcess`.
- `sandbox/linux/services/namespace_sandbox.cc` line 142 sets the default namespace types, `CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`; lines 180 to 192 build the clone flags from those three only (`kSupportedTypes`) and require `CLONE_NEWUSER`; and `base/process/launch_posix.cc` line 349 passes them to `clone` (`ForkWithFlags(options.clone_flags | SIGCHLD, ...)`). This is the first `clone` rule.
- `sandbox/linux/services/credentials.cc` line 280, in `CanCreateProcessInNewUserNS`, calls `ForkWithFlags(CLONE_NEWUSER | SIGCHLD, ...)`: the second `clone` rule. Its child calls `sys_unshare(CLONE_NEWUSER)` at line 301.
- `content/zygote/zygote_linux.cc` line 429 forks each renderer with `sandbox::NamespaceSandbox::ForkInNewPidNamespace`, which calls `base::ForkWithFlags(CLONE_NEWPID | LINUX_SIGCHLD, ...)` at `namespace_sandbox.cc` line 219: the third `clone` rule. `sandbox/policy/linux/sandbox_linux.cc` lines 646 to 653 keep `CAP_SYS_ADMIN` in the zygote, inside its own user namespace, for this.
- `sandbox/policy/linux/sandbox_linux.cc` line 638 calls `Credentials::MoveToNewUserNS()`, which calls `sys_unshare(CLONE_NEWUSER)` at `credentials.cc` line 329: the `unshare` rule.
- `sandbox_linux.cc` line 644 calls `Credentials::DropFileSystemAccess`, which calls `ChrootToSafeEmptyDir` (`credentials.cc` lines 344 to 352), whose child calls `sys_chroot("/proc/self/fdinfo/")` at `credentials.cc` line 56: the `chroot` rule. That child is made by a `clone` with `CLONE_FS`, `CLONE_VM`, `CLONE_VFORK` and `CLONE_SETTLS` (`credentials.cc` lines 97 and 107) and no namespace flag, which the default already allows.

None of that code calls `mount`, `setns` or `pivot_root`. Playwright 1.66.1 drives Chromium 161.0.8219.4, newer than that commit: the six sandbox files these rules rest on were compared at 8644f2d9 and at 161.0.8219.4 on 2026-12-24, and they are the same but for one error message, so no new system call is asked for. The live tests in `tests/test_browser.py` show the sandbox on, and those three calls refused, in the image itself.

## smugglex

The smugglex image (`containers/smugglex/`, profile `profiles/web/smugglex.scan.yaml`, setting `seccomp: smugglex`) runs under `smugglex.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json`, `canary.json`, `pyrit.json` and `garak-harmful-content.json`. The profile is exploit class, so `check_seccomp` holds `smugglex.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The image runs Knight's wrapper, `containers/smugglex/smuggle.py`, as the entrypoint with no shell, and it runs the smugglex binary with no shell either; neither traces, reads or measures another process, so they have no use for any of the five.

## web-cache-vulnerability-scanner

The Web Cache Vulnerability Scanner image (`containers/wcvs/`, profile `profiles/web/web-cache-vulnerability-scanner.scan.yaml`, setting `seccomp: web-cache-vulnerability-scanner`) runs under `web-cache-vulnerability-scanner.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json`, `canary.json`, `pyrit.json`, `garak-harmful-content.json` and `smugglex.json`. The profile is exploit class, so `check_seccomp` holds `web-cache-vulnerability-scanner.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The image runs Knight's wrapper, `containers/wcvs/cache.py`, as the entrypoint with no shell; the wrapper runs its proxy in a thread of its own and the WCVS binary with no shell. Neither traces, reads or measures another process, so they have no use for any of the five.

## param-finder

Knight's parameter finder (`containers/param-finder/`, profile `profiles/web/param-finder.guess.yaml`, setting `seccomp: param-finder`) runs under `param-finder.json`, cut by the same five names as `smugglex.json` and `web-cache-vulnerability-scanner.json`. The profile is exploit class, so `check_seccomp` holds `param-finder.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The image runs `containers/param-finder/find.py`, a Python script with the standard library only, as the entrypoint with no shell; it starts no other process and traces, reads and measures none, so it has no use for any of the five.

## ffuf

The ffuf image (`containers/ffuf/`, profiles `profiles/web/ffuf.dir.yaml` and `profiles/web/ffuf.params.yaml`, setting `seccomp: ffuf`) runs under `ffuf.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json`, `canary.json`, `pyrit.json`, `garak-harmful-content.json`, `smugglex.json` and `web-cache-vulnerability-scanner.json`. Both profiles are exploit class, so `check_seccomp` holds `ffuf.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The image runs Knight's wrapper, `containers/ffuf/guess.py`, as the entrypoint with no shell; the wrapper runs its proxy in threads of its own and the ffuf binary with no shell, and ends ffuf by a signal to its process group. Neither traces, reads or measures another process, so they have no use for any of the five.

## signin

Knight's sign-in tool (`containers/signin/`) runs its seed profile (`profiles/web/signin.seed.yaml`, setting `seccomp: signin`) under `signin.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json`, `canary.json`, `confirm.json`, `pyrit.json` and `garak-harmful-content.json`. The seed profile writes a canary into the owner's object, so it is exploit class, and `check_seccomp` holds `signin.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The tool is a Knight-built Python script, standard library only, run as the entrypoint with no shell, that holds two test accounts' passwords and sessions and traces, reads and measures no other process, so it has no use for any of the five. The account and swap profiles are verify class and keep Docker's default. The sign-in walk (`containers/oidcflow/`, profile `profiles/identity/oidcflow.flow.yaml`) runs under the same file: it is exploit class, one Knight-built Python script on the same base image, standard library only, with no shell, that opens one connection at a time to the one approved address. So does nmap's try of the Windows account guest (`profiles/scout/nmap-scripts.guest.yaml`), exploit class as well: nmap runs in the image of the service scan with no shell and no added capability, and traces, reads and measures no other process.

## invoke-atomic

The invoke-atomic image (`containers/invoke-atomic/`) runs under `invoke-atomic.json`, with the same five calls removed. PowerShell 7 and the ssh client it starts for the session read or write no other process's memory. The image's own self-test passed under this profile, as the image's user with no capability and no network, before the profile named it (52 checks then, 57 with the port cases, 65 later).

## nuclei

nuclei's five profiles (`profiles/infra/nuclei.detect.yaml`, `nuclei.services.yaml`, `nuclei.default-logins.yaml`, `nuclei.file-read.yaml` and `nuclei.kev-verify.yaml`, each with the setting `seccomp: nuclei`) run the nuclei image (`containers/nuclei/`) under `nuclei.json`, with the same five calls removed, so the file is byte for byte `invoke-atomic.json`. `default-logins`, `file-read` and `kev-verify` are exploit class, so `check_seccomp` holds `nuclei.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list; `detect`, of scan class, runs under the same file, so the image runs one way whatever the set. The image runs Knight's wrapper, `containers/nuclei/scan.py`, as the entrypoint with no shell, as user 65534, and neither the wrapper nor nuclei, a Go program, traces, reads or measures another process, so they have no use for any of the five. Each set ran once in the image under this profile, as user 65534 with no capability and no network: nuclei listed each set's templates, and the wrapper's fixed command sent every request its set holds to a listener in the container and ended with status 0. The accepted image ran each set once under it against the two Grafanas of the lab's infra profile, each on a private network, outside `knight run` ([lab/infra/README.md](../../lab/infra/README.md)); the rebuilt image has not run against the lab under it yet.

## jwt_tool-live

jwt_tool's live profile (`containers/jwt_tool/`, profile `profiles/identity/jwt_tool.live.yaml`, setting `seccomp: jwt_tool-live`) runs under `jwt_tool-live.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json`, `canary.json` and `confirm.json`. The profile is exploit class, so `check_seccomp` holds `jwt_tool-live.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The entrypoint is Knight's wrapper, a Python script with no shell (`containers/jwt_tool/knight_jwt.py`), which imports jwt_tool's functions to forge tokens and sends each request itself over a socket, so it has no use for any of the five.

## jwt_tool-offline

jwt_tool's offline profile (`profiles/identity/jwt_tool.offline.yaml`, setting `seccomp: jwt_tool-offline`) runs the same image under `jwt_tool-offline.json`. Its removal list holds the same five names and four more: `socket`, `socketpair` and `socketcall`, the three calls that make a socket, and `connect`. The offline mode tries a token's signing key against a word list in the image and sends nothing, and the profile's `network: none` already gives its container no network, so the filter is a second refusal: a wrapper that tried to open a socket is refused by the kernel before it has one. The profile is analyze class, which needs no seccomp profile of its own; it names one to hold this.

## tshark-capture

The capture image (`containers/tshark/`, profile `profiles/capture/tshark.yaml`, setting `seccomp: tshark-capture`) runs under `tshark-capture.json`. The profile is capture class, so `check_seccomp` asks for no file; the harness does, and refuses to start the container without one (`src/knight/container.py` `host_network_refusal`), because that container runs on its sensor host's own network, where Knight's egress guard cannot hold it.

Its removal list has the five names of `zap-active.remove`, then `connect`, `listen`, `accept`, `accept4`, `sendmmsg`, `socketcall` and `socketpair`, and `socket` for every family but two: 16 (`AF_NETLINK`), through which it asks the kernel about the interface, and 17 (`AF_PACKET`), through which it records. With `connect` alone gone, `sendto` with the flag `MSG_FASTOPEN` still opens a Transmission Control Protocol (TCP) connection, and a User Datagram Protocol (UDP) message needs no connection at all; with no Internet or local socket to be had, neither can be made. `socketpair` makes two local sockets with no `socket` call, and one end can send to another program's local socket by its name. `socketcall` is the one call through which a 32-bit program makes all the others.

That two families are enough was read in the source and not yet measured: dumpcap 5.0.1 asks for an Internet socket in three places and goes on without one in each, and libpcap tries a netlink socket first (read at 1.10.5; the image installs 1.10.7). The live capture test is what shows it.

The list does not stop a packet socket from sending. A send is a plain `write` or `sendto`, which dumpcap needs for its output and for netlink, and a packet socket can be pointed at another interface of the host, its loopback among them. So a fault in dumpcap can no longer simply connect to a service there, and could still forge a frame to one.
