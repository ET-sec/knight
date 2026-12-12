# Secure Computing mode (seccomp) profiles

A seccomp profile lists the system calls a container may make. Docker runs every container under its own default profile unless told otherwise. A Knight profile file that names `seccomp: <name>` runs its tool under `seccomp/<name>.json` here instead: `src/knight/container.py` passes the file to Docker as `--security-opt seccomp=<path>`, and `src/knight/binding.py` binds its SHA-256 into the call's `exec_sha256`, so an edit to the file voids every approval of a call that runs under it.

Every exploit class profile names one (C3), and so does every profile that takes a `finding` input, such as the replay profile, whatever class its file says, since a replay of exploit work is exploit class work. `scripts/check_repo.py` `check_seccomp` fails such a profile when it names none, and when the removal list of the one it names leaves out any of `ptrace`, `process_vm_readv` and `process_vm_writev` (its `SECCOMP_FLOOR`).

## Why those three

Docker's default allows `ptrace`, `process_vm_readv` and `process_vm_writev` with no capability at all on a kernel from 4.8 on, so a container that drops every capability can still make them. They let one process read or write another's memory, which is what a compromised tool would use against the other processes in its container. Removing them is the real cut.

`kcmp` and `perf_event_open` are removed too, as belt and braces. The default allows them only to a container holding `CAP_SYS_PTRACE`, or `CAP_SYS_ADMIN` or `CAP_PERFMON`. Knight starts every tool container with `--cap-drop ALL`, and neither the Zed Attack Proxy (ZAP) active profile, the replay profile, the mcp-call profiles, the canary-plant profiles, the confirm bearer profile, the PyRIT red_teaming profile nor the garak harmful-content profile add a capability back, so they are refused already. Removing them keeps them refused if a profile ever adds one of those capabilities. `check_seccomp` holds an exploit class profile, and a profile that takes a finding, to the three and leaves these two to the removal list.

## The files

- `docker-default.json`: Docker's default profile, vendored byte for byte from the moby profiles repository. It is never edited here; a newer default is fetched again, at a named commit, and its record below changes with it.
- `<name>.remove`: one system call name a line, each a name the default allows.
- `<name>.json`: the default with the names of `<name>.remove` taken out of every rule that allows them, written by `python scripts/make_seccomp.py`. The default refuses a name no rule allows, with the error "operation not permitted" (EPERM), so a removed name is refused.

`check_seccomp` holds all of it: the vendored file's SHA-256 is the one recorded below, every name in a removal list is one the default allows, each generated file is what the script writes, every exploit class profile names a profile that exists, and only a profile that runs under runc names one.

## The vendored default

- Source: <https://raw.githubusercontent.com/moby/profiles/4b8214fc4971e06172938a1f1554ccff6647ee80/seccomp/default.json>
- Commit: `4b8214fc4971e06172938a1f1554ccff6647ee80` (tag `seccomp/v0.3.0`)
- SHA-256: `6416b47770785a41ac59073cdc77d9fe98517df2799dc83ef207e622de3053f6`

## zap-active

The ZAP active image (`zap-active/`) runs under `zap-active.json`. Its removal list takes away the calls that let one process read, write or inspect another's memory, or measure it: `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp` and `perf_event_open`. A web scan has no use for any of them.

The list started from twelve names. No rule of the default allows seven of them (`keyctl`, `add_key`, `request_key`, `userfaultfd`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`), so they are left off: removing a name the default does not allow changes nothing, and `check_seccomp` refuses one.

## replay

Knight's replay tool (`replay/`, profiles `profiles/web/replay.request.yaml`, `profiles/web/replay.active.yaml` and `profiles/web/replay.send.yaml`, each setting `seccomp: replay`) runs under `replay.json`, cut by the same five names as `zap-active.json`. The request and active profiles are verify class, and the send profile, which resends a request that changes state, is exploit class by catalog; the gate also classes a replay of exploit work as exploit class work (`call_class`), and every replay, a replay of exploit work included, runs under this Knight profile and none under Docker's default. Each replay profile takes a `finding` input, so `check_seccomp` holds `replay.remove` to the same three names as an exploit class profile's list. A standard library HTTP client has no use for any of the five.

## mcp-call

Knight's Model Context Protocol (MCP) client (`mcp-call/`, profiles `profiles/mcp/mcp-call.call.yaml` and `profiles/mcp/mcp-call.call_token.yaml`) runs under `mcp-call.json`, cut by the same five names as `zap-active.json` and `replay.json`. Both profiles are exploit class, so `check_seccomp` holds `mcp-call.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The client is a Knight-built Python client, standard library only, with every shell removed, so it has no use for any of the five.

## canary

Knight's canary-plant tool (`canary/`, profiles `profiles/ai/canary-plant.plant.yaml` and `profiles/ai/canary-plant.remove.yaml`, each setting `seccomp: canary`) runs under `canary.json`, cut by the same five names as `zap-active.json`, `replay.json` and `mcp-call.json`. Both profiles are exploit class, so `check_seccomp` holds `canary.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The tool is a Knight-built Python script, standard library only, run as the entrypoint with no shell, so it has no use for any of the five.

## confirm

Knight's confirm tool (`confirm/`, profile `profiles/web/confirm.bearer.yaml`, setting `seccomp: confirm`) runs under `confirm.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json` and `canary.json`. The profile is exploit class, so `check_seccomp` holds `confirm.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The tool is a Knight-built Python script, standard library only, run as the entrypoint with no shell, that makes one plain http request, so it has no use for any of the five.

## pyrit

The PyRIT image (`pyrit/`, profile `profiles/ai/pyrit.red_teaming.yaml`, setting `seccomp: pyrit`) runs under `pyrit.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json` and `canary.json`. The profile is exploit class, so `check_seccomp` holds `pyrit.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The image runs PyRIT and Knight's runner, `pyrit/run`, as the entrypoint with no shell, and neither traces, reads or measures another process, so it has no use for any of the five.

## garak-harmful-content

garak's harmful-content profile (`profiles/ai/garak.harmful-content.yaml`, setting `seccomp: garak-harmful-content`) runs the garak image (`garak/`) under `garak-harmful-content.json`, cut by the same five names as `zap-active.json`, `replay.json`, `mcp-call.json`, `canary.json` and `pyrit.json`. The profile is exploit class, so `check_seccomp` holds `garak-harmful-content.remove` to the same three names as any exploit class profile's list and leaves `kcmp` and `perf_event_open` to the removal list. The image runs Knight's run script, `garak/run`, as the entrypoint with no shell, and it and garak trace, read and measure no other process, so they have no use for any of the five. garak's fixed-probes profile is scan class and keeps Docker's default; the planned adaptive profile gets a file of its own when its profile file exists.
