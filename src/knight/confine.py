"""The `knight-re` and `knight-net` VMs' confinement, read from outside the VM.

Every artifact call runs in the `knight-re` Lima VM (06-build-review). The
VM has no host mounts and no port forwards, and the whole limactl process tree,
host agent included, runs inside a macOS sandbox profile that denies every IP
connection and every listener but Lima's SSH forwarder. Lima's user-mode network
dials out from the host agent on the guest's behalf, so that profile is the guest's
network boundary, and VM root cannot change it. This module answers, without starting
or changing anything, whether that is what is running now: the config, and also the
live host agent (its identity, listeners, environment and sandbox), because the
2026-10-23 escape hunt found a forward the config check passed. Recipe and residual
risks: docs/runtime.md.

knight-net (decision 0020, as amended) is built from knight-re's template and runs under
the same sandbox profiles, so every reader takes the instance name, defaulting to
knight-re, and gives knight-re exactly the answers it gave before. What differs is
knight-net's own: its Docker socket forward reaches the rootless daemon, its daemon must
be rootless with no runsc (`net_runtime_problems`), and `net_problems` is the one list
doctor's knight-net rows and a knight-net call both read. `re_problems` is knight-re's: the
same readers in the same order, asked by an artifact call before it runs.
"""

from __future__ import annotations

import atexit
import ctypes
import functools
import hashlib
import json
import os
import platform
import shutil
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING

from knight import paths

from knight import layout

if TYPE_CHECKING:
    from knight.daemons import Daemon

NAME = "knight-re"
NET = "knight-net"
SSH_PORT = 60022
# The net relay's one loopback port (netrelay.RELAY_PORT, which a test holds equal), read by relay_listener_problems.
RELAY_PORT = 60023
# How long doctor gives knight-re's daemon to answer docker info.
DOCKER_INFO_SECONDS = 20
DOCKER_SOCKET = "/var/run/docker.sock"
# The one Docker socket forward each instance may hold, matched in full: knight-re's rootful daemon, and knight-net's
# rootless one, under one numeric user's runtime folder (sandbox/vm/knight-net.yaml).
_GUEST_SOCKET = {NAME: re.compile(re.escape(DOCKER_SOCKET)), NET: re.compile(r"/run/user/[0-9]+/docker\.sock")}
MDNS_SOCKET = "/private/var/run/mDNSResponder"
# By absolute path: a check whose tool cannot run must fail, never read as "nothing found".
LSOF, PGREP = "/usr/sbin/lsof", "/usr/bin/pgrep"
# The one runsc registration doctor accepts. An exact match, because VM root can rewrite
# daemon.json: a runsc entry pointing at runc, or carrying --network=host,
# --host-uds=all, --allow-flag-override or --ignore-cgroups, would pass a denylist.
RUNSC = {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap"]}
# Which record of a memory kill Knight trusts for a call under gVisor (runsc) on knight-re, one word of MEMORY_RECORDS,
# or None while nobody has ruled. A call there has no holder (container.second_source_unavailable), so one record has to
# do alone what two do under runc. None refuses every artifact call, by the gate and again by the container pipeline
# before its commit. The word is set once, by the maintainer, from the memory probe run inside knight-re, and it
# holds for the runsc that probe ran under: another release is measured again.
#
# - exit_137: the container's end. A memory kill ends the whole sandbox with exit 137, so a call that ended any other way
#   was not killed. The probe must show that no kill left the container running or gave another exit. gVisor's source
#   has one path that ends a single guest process and leaves the rest (systrap, a dead stub process), so this is
#   measured, never argued.
#
# Docker's own word, State.OOMKilled, is no record to trust alone: on a Mac's knight-re it missed 4 of 50 kills, and a missed one
# would read as a clean end. A kill Docker does record still fails the call, and a record that cannot be read fails it closed.
MEMORY_RECORDS = ("exit_137",)
# Set from the probe of 2026-12-31 on a Mac's knight-re: Docker recorded 46 of 50 memory kills, and every one of the 50 ended its container with exit 137,
# and all 10 containers that stayed under their limit read clean. The release of runsc on that machine was not written down, and
# the release this version pins has not been probed yet.
MEMORY_RECORD: str | None = "exit_137"
# sandbox/vm/knight-re.sh starts the limactl tree with exactly these variables (env -i).
HOST_AGENT_ENV = frozenset({"HOME", "PATH", "LIMA_HOME", "TMPDIR"})
# Daemons the profiles deny, asked of the live tree: each would fetch, launch or read the
# clipboard for the tree outside its sandbox.
MACH_DENIED = ("com.apple.nsurlsessiond", "com.apple.trustd", "com.apple.pasteboard.1",
               "com.apple.coreservices.quarantine-resolver", "com.apple.coreservices.appleevents",
               "com.apple.lsd.openurl")
# The guest writes its console into serialv.log and drives what the host agent logs, so a
# guest can fill the CyberLab volume through them.
LOG_LIMIT = 1 << 30
# Lima settings that open a channel between guest and Mac besides the Docker socket.
_OFF = {"networks": "extra networks (vzNAT, socket_vmnet) bypass the sandboxed user-mode network",
        "copyToHost": "copyToHost copies guest files onto the Mac",
        "additionalDisks": "additional disks are attached",
        "mounts": "host folders are mounted"}


class ConfineError(Exception):
    pass


def lima_home() -> Path:
    return Path(os.environ.get("LIMA_HOME") or "/Volumes/CyberLab/vms")


def _run(argv: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False,
                              env={**os.environ, "LIMA_HOME": str(lima_home())})
    except (OSError, subprocess.TimeoutExpired):
        return None


def instance(name: str = NAME) -> dict | None:
    """`limactl list --json <name>`, or None when the instance does not exist."""
    proc = _run(["limactl", "list", "--json", name])
    if proc is None:
        raise ConfineError("limactl is not installed or did not answer")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if proc.returncode != 0 or not lines:
        return None
    return json.loads(lines[0])


def _ignores_every_listener(rule: dict) -> bool:
    """A rule that keeps Lima from forwarding any guest listener, whatever address it binds.

    Lima fills a 0.0.0.0 rule with guestIPMustBeZero: true unless told otherwise, and such
    a rule matches only a 0.0.0.0 bind; its built-in rule then forwards guest 127.0.0.1
    and ::1 listeners to the Mac (found 2026-10-23).
    """
    return (bool(rule.get("ignore")) and rule.get("guestIP") in ("0.0.0.0", "::")
            and rule.get("guestIPMustBeZero") is False and rule.get("guestPortRange") == [1, 65535]
            and rule.get("proto") == "any")


def config_problems(inst: dict, name: str = NAME) -> list[str]:
    """What in the instance's own config would give the guest a way to the host. Only the Docker socket forward
    differs by instance; an instance with no rule of its own is an error, never read as one that passes."""
    if name not in _GUEST_SOCKET:
        raise ConfineError(f"no confinement rule for instance {name!r}")
    guest_socket = _GUEST_SOCKET[name]
    cfg = inst.get("config") or {}
    problems = [why for key, why in _OFF.items() if cfg.get(key)]
    if cfg.get("vmType") != "vz":
        problems.append(f"vmType is {cfg.get('vmType')}, not vz")
    containerd = cfg.get("containerd") or {}
    if containerd.get("system") or containerd.get("user"):
        problems.append("Lima's own containerd runs in the guest")
    if cfg.get("propagateProxyEnv") is not False:
        problems.append("the caller's proxy settings are copied into the guest")
    for name in ("override.yaml", "default.yaml"):
        if (lima_home() / "_config" / name).exists():
            problems.append(f"{lima_home() / '_config' / name} exists, and Lima merges it into every instance")
    ssh = cfg.get("ssh") or {}
    if ssh.get("forwardAgent"):
        problems.append("the SSH agent is forwarded")
    if ssh.get("forwardX11") or ssh.get("forwardX11Trusted"):
        problems.append("X11 is forwarded")
    if ssh.get("loadDotSSHPubKeys"):
        problems.append("~/.ssh public keys are loaded")
    if ssh.get("localPort") != SSH_PORT:
        problems.append(f"the SSH port is not pinned to {SSH_PORT}, which the sandbox profile allows")
    if (cfg.get("hostResolver") or {}).get("enabled") is not False:
        problems.append("Lima's host resolver is on; it answers the guest's DNS through macOS and opens Mac listeners")
    if ((cfg.get("video") or {}).get("display") or "none") != "none":
        problems.append("a display is attached (VNC or a window)")
    vz = ((cfg.get("vmOpts") or {}).get("vz") or {})
    if (vz.get("rosetta") or cfg.get("rosetta") or {}).get("enabled"):
        problems.append("Rosetta is shared into the guest")
    rules = cfg.get("portForwards") or []
    for rule in rules:
        if rule.get("reverse"):
            problems.append(f"a reverse socket forward exposes a Mac socket to the guest ({rule.get('hostSocket')})")
        elif rule.get("ignore"):
            continue
        elif isinstance(rule.get("guestSocket"), str) and guest_socket.fullmatch(rule["guestSocket"]) and rule.get("hostSocket"):
            continue
        else:
            problems.append(f"a guest port is forwarded to the host ({rule.get('guestSocket') or rule.get('guestPortRange') or rule.get('guestPort')})")
    if not any(_ignores_every_listener(r) for r in rules):
        problems.append("no rule ignores every guest listener (0.0.0.0 with guestIPMustBeZero false, all ports, tcp and udp), "
                        "so Lima forwards guest 127.0.0.1 and ::1 listeners to the Mac")
    return problems


_FILTER_PATH, _FILTER_GLOBAL_NAME = 1, 2


def _sandbox_denies(pid: int, operation: str, value: str, kind: int = _FILTER_PATH) -> bool:
    """sandbox_check(pid, operation, filter, value) through libSystem: a path, or a Mach service name.

    A path must exist; a missing path always reads as denied. The call is variadic.
    On Apple arm64 a variadic argument goes on the stack, so five zero words fill the
    remaining argument registers and push the value there.
    """
    check = ctypes.CDLL("/usr/lib/libSystem.B.dylib").sandbox_check
    check.restype = ctypes.c_int
    pid_c, op, kind_c, value_c = ctypes.c_int(pid), ctypes.c_char_p(operation.encode()), ctypes.c_int(kind), ctypes.c_char_p(value.encode())
    if platform.machine() == "arm64":
        zero = ctypes.c_int64(0)
        return check(pid_c, op, kind_c, zero, zero, zero, zero, zero, value_c) == 1
    return check(pid_c, op, kind_c, value_c) == 1


def _sandboxed(pid: int) -> bool:
    check = ctypes.CDLL("/usr/lib/libSystem.B.dylib").sandbox_check
    check.restype = ctypes.c_int
    return check(ctypes.c_int(pid), None, ctypes.c_int(0)) == 1


def _procargs(pid: int) -> tuple[list[str], dict[str, str]]:
    """A process's argv and environment from the kernel (sysctl KERN_PROCARGS2), never from ps text."""
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
    size = ctypes.c_size_t(0)
    if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
        raise ConfineError(f"cannot read process {pid}")
    buf = ctypes.create_string_buffer(size.value)
    if libc.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
        raise ConfineError(f"cannot read process {pid}")
    raw = buf.raw[:size.value]
    argc = int.from_bytes(raw[:4], "little")
    rest = raw[4:]
    rest = rest[rest.index(b"\0"):].lstrip(b"\0")  # skip the exec path and its padding
    parts = rest.split(b"\0")
    argv = [p.decode(errors="replace") for p in parts[:argc]]
    env = {}
    for p in parts[argc:]:
        if not p:
            break
        name, _, value = p.decode(errors="replace").partition("=")
        env[name] = value
    return argv, env


def host_agent_problems(inst: dict, name: str = NAME) -> list[str]:
    """Is hostAgentPID this instance's limactl host agent, started by its wrapper (sandbox/vm/<name>.sh) with a clean environment?"""
    pid = int(inst.get("hostAgentPID") or 0)
    if pid <= 0:
        return ["the host agent is not running"]
    argv, env = _procargs(pid)
    pidfile = str(Path(inst["dir"]).resolve() / "ha.pid")
    problems = []
    if not (argv and os.path.basename(argv[0]) == "limactl" and "hostagent" in argv[1:3]
            and pidfile in [os.path.realpath(a) for a in argv]):
        problems.append(f"process {pid} is not this instance's limactl host agent")
    extra = sorted(set(env) - HOST_AGENT_ENV)
    if extra:
        problems.append(f"the host agent carries the caller's environment ({', '.join(extra)}); start it with sandbox/vm/{name}.sh")
    return problems


def _host_agent_tree(pid: int) -> list[int]:
    proc = _run([PGREP, "-P", str(pid)])
    if proc is None or proc.returncode not in (0, 1):
        raise ConfineError("could not list the host agent's child processes (pgrep failed)")
    return [pid, *(int(p) for p in proc.stdout.split())]


def _lsof(argv: list[str], what: str) -> list[str]:
    """lsof's output lines. Exit 1 means some selector found nothing (with several -i
    selectors, one empty one is enough), so its output still counts. A missing tool, a
    timeout or any other status is an error, because a check that cannot look must not pass."""
    proc = _run([LSOF, *argv])
    if proc is None or proc.returncode not in (0, 1):
        raise ConfineError(f"could not list {what} (lsof failed or timed out)")
    return proc.stdout.splitlines()


def listener_problems(inst: dict) -> list[str]:
    """Every IP listener the host agent tree holds, and every other holder of the SSH port.

    The only one allowed is Lima's SSH forwarder on 127.0.0.1:60022. The sandbox profile
    allows that port on every address the Mac owns, so anything else on port 60022, on
    any address, TCP or UDP, would receive what a guest sends there.
    """
    pid = int(inst.get("hostAgentPID") or 0)
    tree = _host_agent_tree(pid)
    problems = []
    for p in tree:
        for line in _lsof(["-nP", "-a", "-p", str(p), "-i"], "the host agent's sockets")[1:]:
            fields = line.split()
            name = " ".join(fields[8:])
            if "->" in name:
                continue
            if fields[7:8] == ["TCP"] and name == f"127.0.0.1:{SSH_PORT} (LISTEN)":
                continue
            problems.append(f"the host agent listens on {fields[7] if len(fields) > 7 else '?'} {name}")
    # Holders of the port itself: TCP listeners and UDP sockets whose local port is 60022.
    # Clients connected to it (Lima's own ssh master) are not holders.
    for line in _lsof(["-nP", f"-iTCP:{SSH_PORT}", "-sTCP:LISTEN", f"-iUDP:{SSH_PORT}"], f"the holders of port {SSH_PORT}")[1:]:
        fields = line.split()
        local = " ".join(fields[8:]).split("->")[0].split(" ")[0]
        if not (len(fields) > 8 and fields[1].isdigit() and local.rsplit(":", 1)[-1] == str(SSH_PORT)):
            continue
        if int(fields[1]) not in tree:
            problems.append(f"{fields[0]} (pid {fields[1]}) holds port {SSH_PORT}, which the sandbox lets the guest reach")
    return problems


def relay_listener_problems(inst: dict | None = None) -> list[str]:
    """Every socket on the net relay's port that is not a TCP listener on 127.0.0.1 itself. `inst` is not read: it is
    one of knight-net's rows in net_problems, which hands every reader the instance.

    The relay's profile, and knight-net's run profile, name its port as `localhost`, which a sandbox rule reads as
    every address the Mac owns, so the profile would let a listener there hold 0.0.0.0 or an address on the local network. The relay's
    own code binds 127.0.0.1 alone (netrelay.listen_refusal); this reads what the kernel says each socket on the port
    holds and asks the same rule. Any UDP socket on the port, and an lsof line about it that
    cannot be read, is a problem. A client connected to the port holds a port of its own and is not read here. Whether
    the listener is Knight's relay, and whether a call runs, are the doctor row's.
    """
    from knight import netrelay

    rows, problems = _relay_port_rows()
    for command, pid, node, host in rows:
        refused = netrelay.listen_refusal(host) if node == "TCP" else f"UDP on port {RELAY_PORT} is no relay's, which listens on TCP at 127.0.0.1 alone"
        if refused:
            problems.append(f"{command} (pid {pid}) holds port {RELAY_PORT} on {node} {host}: {refused}")
    return problems


def _relay_port_rows() -> tuple[list[tuple[str, int, str, str]], list[str]]:
    """Every socket lsof lists on the relay's port, as (command, pid, TCP or UDP, local host), and a problem for each
    line about the port it cannot read. A client connected to the port holds a port of its own and is not listed."""
    rows: list[tuple[str, int, str, str]] = []
    problems: list[str] = []
    for line in _lsof(["-nP", f"-iTCP:{RELAY_PORT}", "-sTCP:LISTEN", f"-iUDP:{RELAY_PORT}"], f"the holders of port {RELAY_PORT}")[1:]:
        fields = line.split()
        if len(fields) < 9 or not fields[1].isdigit() or fields[7] not in ("TCP", "UDP"):
            problems.append(f"an lsof line about port {RELAY_PORT} cannot be read: {line.strip()!r}")
            continue
        local = " ".join(fields[8:]).split("->")[0].split(" ")[0]
        host, _, port = local.rpartition(":")
        if port == str(RELAY_PORT):
            rows.append((fields[0], int(fields[1]), fields[7], host))
    return rows, problems


# How doctor tells Knight's net relay from another holder of its port: the kernel's argv of the pid runs this module, and
# the process is sandboxed (its own profile, sandbox/vm/sandbox-netrelay.sb).
RELAY_MODULE = ["-m", "knight.netrelay"]
TURN_PROBE_SECONDS = 90


def _is_relay(pid: int) -> bool:
    try:
        argv, _ = _procargs(pid)
    except ConfineError:
        return False
    runs = any(argv[i:i + 2] == RELAY_MODULE for i in range(len(argv)))
    return runs and _sandboxed(pid)


def relay_port_problems() -> tuple[list[str], list[int]]:
    """Doctor's net relay row: every problem with port 60023, and the pids of Knight's
    relays that hold it. The port held on anything but TCP 127.0.0.1 is one (relay_listener_problems), and so is any
    holder that is not Knight's net relay under its own profile, read from the kernel's argv and the sandbox, never ps
    text. A relay that holds it means a call runs: it exits when its call's pipe closes."""
    problems = relay_listener_problems()
    relays: list[int] = []
    rows, _ = _relay_port_rows()
    again: set[int] | None = None
    for command, pid, _node, _host in rows:
        if _is_relay(pid):
            relays.append(pid)
            continue
        # A relay that exits between lsof's read and _procargs reads as a stranger here, and a
        # stranger on the port marks knight-net spent. The port's rows are read once more, and the pid counts only
        # while it still holds the port; one gone by then held it as Knight's relay of a call that has ended.
        if again is None:
            again_rows, unread = _relay_port_rows()
            again = {held for _c, held, _n, _h in again_rows}
            # The second read is judged as the first: its lines it cannot read are problems, and a holder only it names
            # is a relay or a stranger like any other.
            problems += unread
            first = {held for _c, held, _n, _h in rows}
            for later, held, _n, _h in again_rows:
                if held in first:
                    continue
                if _is_relay(held):
                    relays.append(held)
                else:
                    problems.append(f"{later} (pid {held}) holds port {RELAY_PORT} and is not Knight's net relay under its own profile")
        if pid in again:
            problems.append(f"{command} (pid {pid}) holds port {RELAY_PORT} and is not Knight's net relay under its own profile")
    problems += relay_port_answers(skip_loopback=bool(rows))
    return problems, sorted(set(relays))


# How long the connect probe waits on each of this machine's addresses (relay_port_answers).
PROBE_SECONDS = 0.5


def relay_port_answers(skip_loopback: bool, port: int = RELAY_PORT) -> list[str]:
    """Why anything answers a connect to `port` on one of this machine's IPv4 addresses, one line each.
    lsof run by the operator lists only the operator's own sockets, so another user's listener there is in
    none of its rows; a connect finds it. 127.0.0.1, where Knight's own relay listens, is tested with a bind and never a
    connect, so a relay that binds between lsof's read and the probe is never made to dial the
    call's target; it is skipped when `skip_loopback`, since lsof then named who holds the port there. Addresses that
    cannot be read are one line."""
    from knight import netrelay

    try:
        mine = netrelay.own_addresses()
    except netrelay.RelayError as exc:
        return [f"this machine's addresses could not be read, so port {port} was not probed for listeners lsof cannot see: {exc}"]
    problems: list[str] = []
    for address in sorted(mine):
        if str(address) == "127.0.0.1":
            if not skip_loopback and _held_on_loopback(port) and _still_held(port):
                problems.append(f"something holds 127.0.0.1:{port}, the net relay's port, which lsof did not list (another user's socket?)")
            continue
        try:
            with socket.create_connection((str(address), port), timeout=PROBE_SECONDS):
                pass
        except OSError:
            continue
        problems.append(f"something answers on {address}:{port}, the net relay's port, which lsof did not list (another user's socket?)")
    return problems


def _held_on_loopback(port: int) -> bool:
    """Whether a bind to 127.0.0.1:`port` is refused as in use: a listener holds it. SO_REUSEADDR, so a connection of
    an earlier call still in TIME_WAIT does not count; nothing connects, so no relay there dials."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", port))
        probe.listen(1)
    except OSError:
        return True
    finally:
        probe.close()
    return False


# How long a port read held waits before it is read again.
PROBE_RETRY_SECONDS = 0.25


def _still_held(port: int) -> bool:
    """A port the bind probe read held, read again: two of Knight's own probes at once (a doctor beside a call's basis)
    meet in the bind, and one reads a free port held, which in a call's basis marks knight-net spent. So it is waited
    out, lsof is read again, and only a port held with no holder lsof names, twice, is a problem. A holder lsof now
    names is judged as relay_port_problems judges it: Knight's relay is no problem, anything
    else is."""
    for _ in range(2):
        time.sleep(PROBE_RETRY_SECONDS * (1 + secrets.randbelow(1000) / 1000))
        try:
            rows, _ = _relay_port_rows()
        except ConfineError:
            rows = []
        if rows:
            return not all(_is_relay(pid) for _command, pid, _node, _host in rows)
        if not _held_on_loopback(port):
            return False
    return True


def parent_pid(pid: int) -> int | None:
    """The parent of process `pid` as ps reports it, or None when it cannot be read: a relay
    whose parent is pid 1 lost its run loop."""
    done = _run(["/bin/ps", "-o", "ppid=", "-p", str(pid)], timeout=5)
    if done is None or done.returncode != 0 or not done.stdout.strip().isdigit():
        return None
    return int(done.stdout.strip())


def relay_holder_problems(inst: dict | None = None) -> list[str]:
    """knight-net's row for the net relay's port: every problem relay_port_problems names, so
    the port is held on TCP 127.0.0.1 alone and only by Knight's net relay under its own profile. A program of any
    other kind listening there would take the guest's dials through the run profile's one allow, so a call's basis
    fails on it. `inst` is not read: net_problems hands every reader the instance."""
    return relay_port_problems()[0]


def turn_problems() -> list[str]:
    """Whether a turn is left in knight-net's guest, asked through sandbox/vm/knight-net.sh probe no-turn (sandbox/vm/probes/no-turn.sh),
    the fixed root probe path; empty when the probe passes. Asked only while no call's relay is open."""
    from knight.gate import repo_root

    proc = _run([str(layout.folder("vm", repo_root()) / "knight-net.sh"), "probe", "no-turn"], timeout=TURN_PROBE_SECONDS)
    if proc is None:
        return ["the no-turn probe could not run: sandbox/vm/knight-net.sh probe no-turn did not start or finish"]
    if proc.returncode != 0:
        return ["a turn may be left in knight-net's guest: sandbox/vm/knight-net.sh probe no-turn failed, so a connection to the "
                "turned address reaches a closed port; sandbox/vm/knight-net.sh unturn removes it"]
    return []


def profile_problems(inst: dict, pid: int | None = None) -> list[str]:
    """What the loaded profile still allows that sandbox-common.sb denies, asked of a live process
    in the tree: the host agent by default, or Lima's ssh master.

    The marker names the profile; these probes check its content, so a profile that kept
    the marker line and lost the rest would not pass.
    """
    pid = pid or int(inst.get("hostAgentPID") or 0)
    home = os.path.realpath(os.path.expanduser("~"))
    folder = Path(inst["dir"]).resolve()
    probes = [("file-read-data", home, "it can read your home folder"),
              ("process-exec*", "/bin/sh", "it can start a shell"),
              ("network-outbound", MDNS_SOCKET, "it can resolve names through macOS, so a guest could leak data in DNS"),
              ("file-write-data", str(folder / "lima.yaml"), "it can rewrite the config the next boot uses"),
              ("file-write-create", str(lima_home().resolve() / "_config"), "it can write Lima's shared settings, which every instance merges")]
    agents = Path(home) / "Library" / "LaunchAgents"
    if agents.exists():
        probes.append(("file-write-create", str(agents), "it can write LaunchAgents, which run at login outside the sandbox"))
    siblings = [d for d in lima_home().resolve().iterdir() if d.is_dir() and not d.name.startswith("_") and d != folder]
    if siblings:
        probes.append(("file-read-data", str(siblings[0]), f"it can read another VM's files ({siblings[0].name})"))
    problems = [why for op, path, why in probes if not _sandbox_denies(pid, op, path)]
    problems += [f"it can ask {name} to act for it" for name in MACH_DENIED
                 if not _sandbox_denies(pid, "mach-lookup", name, _FILTER_GLOBAL_NAME)]
    return problems


def ssh_masters(inst: dict) -> list[int]:
    """Every process besides the host agent that holds a Unix socket in the instance folder:
    Lima's ssh ControlMaster (ssh.sock and the Docker socket forward), or anything that took
    its place. It parses every guest SSH byte and launchd adopts it, so it sits outside the
    host agent's tree."""
    folder = str(Path(inst["dir"]).resolve()) + "/"
    pids, pid = set(), 0
    for line in _lsof(["-nP", "-U", "-F", "pn"], "the Unix sockets in the instance folder"):
        if line.startswith("p"):
            pid = int(line[1:])
        elif line.startswith("n") and line[1:].startswith(folder):
            pids.add(pid)
    return sorted(pids - {int(inst.get("hostAgentPID") or 0)})


def master_problems(inst: dict) -> list[str]:
    """Every ssh master must run the same run profile as the host agent. An unsandboxed one
    (left by a `limactl shell` while the sandboxed master was down) would carry guest bytes
    and the Docker socket outside the boundary."""
    problems = []
    folder = Path(inst["dir"]).resolve()
    for pid in ssh_masters(inst):
        if not _sandboxed(pid) or not _sandbox_denies(pid, "file-read-data", str(folder / "run.marker")):
            problems.append(f"Lima's ssh master (pid {pid}) is not under the run profile")
            continue
        problems += [f"Lima's ssh master (pid {pid}): {why}" for why in profile_problems(inst, pid)]
    return problems


def log_problems(inst: dict) -> list[str]:
    """The guest writes serialv.log and drives the host agent's logs; past LOG_LIMIT bytes it is filling the volume."""
    folder = Path(inst["dir"])
    total = sum(p.stat().st_size for p in folder.glob("*.log") if p.is_file() and not p.is_symlink())
    return [f"the instance logs hold {total >> 20} MiB, past the {LOG_LIMIT >> 20} MiB limit; "
            "the guest may be filling the volume"] if total > LOG_LIMIT else []


def host_agent_profile(inst: dict) -> str:
    """Which sandbox profile the running host agent was started under: run, build, none or unknown.

    sandbox/vm/knight-re.sh creates run.marker and build.marker in the instance folder and each
    profile denies reading its own marker, so sandbox_check names the profile.
    """
    folder = Path(inst["dir"]).resolve()
    pid = int(inst.get("hostAgentPID") or 0)
    if pid <= 0:
        raise ConfineError("the host agent is not running")
    if not _sandboxed(pid):
        return "none"
    markers = {name: folder / f"{name}.marker" for name in ("run", "build")}
    if not all(p.is_file() for p in markers.values()):
        return "unknown"
    denied = {name for name, p in markers.items() if _sandbox_denies(pid, "file-read-data", str(p))}
    return denied.pop() if len(denied) == 1 else "unknown"


def net_run_profile_problems(inst: dict) -> list[str]:
    """Whether knight-net's host agent runs knight-net's own run profile, sandbox/vm/sandbox-net-run.sb.

    That profile imports sandbox-run.sb, so it denies run.marker as knight-re's does, and host_agent_profile reads it
    as "run": a host agent booted under knight-re's plain run profile read the same. Only knight-net's own profile
    denies the twin, net-run.marker, which sandbox/vm/knight-net.sh creates beside the other two, so sandbox_check on it names
    the profile the net relay's route needs. A twin that is not there cannot name it, and is a problem too.
    """
    folder = Path(inst["dir"]).resolve()
    pid = int(inst.get("hostAgentPID") or 0)
    marker = folder / "net-run.marker"
    if not marker.is_file():
        return [f"knight-net's net-run.marker is not in its instance folder, so its run profile cannot be named; restart it with {NET_START}"]
    if not _sandbox_denies(pid, "file-read-data", str(marker)):
        return [f"its host agent runs knight-re's run profile, not knight-net's own (sandbox/vm/sandbox-net-run.sb), so the net relay's port is shut to it; restart it with {NET_START}"]
    return []


def guest_alive(inst: dict, timeout: float = 5.0) -> bool:
    """Whether dockerd in the guest answers /_ping on the forwarded socket.

    limactl kept reporting Running after the VZ machine died (2026-10-23, 02:36), so
    doctor asks the guest itself. A live answer proves only liveness, nothing about trust.
    """
    sock = Path(inst["dir"]) / "sock" / "docker.sock"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(str(sock))
            s.sendall(b"GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n")
            reply = s.recv(512)
    except OSError:
        return False
    status = reply.split(b"\r\n", 1)[0]
    return status.startswith(b"HTTP/1.") and b" 200" in status and reply.rstrip().endswith(b"OK")


@functools.cache
def _empty_docker_config() -> str:
    """A config folder with one placeholder auth entry. With no auths at all the docker CLI
    falls back to the platform credential store (docker-credential-osxkeychain on a Mac with
    Docker Desktop) and would send keychain credentials to the daemon VM root controls."""
    path = tempfile.mkdtemp(prefix="knight-re-docker-")
    atexit.register(shutil.rmtree, path, True)
    with open(os.path.join(path, "config.json"), "w", encoding="utf-8") as f:
        json.dump({"auths": {"knight.invalid": {}}}, f)
    return path


def docker_env() -> dict[str, str]:
    """The environment for every docker call to knight-re: PATH, HOME and an empty DOCKER_CONFIG.

    The daemon is whatever VM root makes it, and the docker CLI hands it registry
    credentials on pull and build, from the config folder or from variables such as
    DOCKER_AUTH_CONFIG; with neither there are none to hand over.
    """
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/"),
            "DOCKER_CONFIG": _empty_docker_config()}


def docker_info(name: str = NAME, daemon: Daemon | None = None) -> dict:
    """What a VM's daemon reports about itself, asked through the Daemon a halt also uses (daemons.py): the named
    instance's own, knight-re's or knight-net's at its forwarded socket, or the one the caller names. An instance whose
    socket is not there, or one with no daemon of its own, reads as not answering, which fails closed.

    Read through the same bounded reader and cap as a call's own docker info (container.Docker.identity): VM root
    answers here, so a reply past the cap, or one that is not a JSON object, is a ConfineError, never a traceback. It
    runs with docker_env() whichever Daemon names it, so a daemon VM root controls never gets the operator's settings.
    """
    # Imported here: daemons reads this module's names when it loads, and container imports daemons.
    from knight import container, daemons

    down = f"the Docker daemon inside {name} is not answering on its forwarded socket"
    if daemon is None and name == NAME:
        daemon = daemons.knight_re()
    elif daemon is None and name == NET:
        daemon = daemons.knight_net()
    if daemon is None:
        raise ConfineError(down)
    try:
        argv = daemon.argv("info", "--format", "{{json .}}")
    except daemons.DaemonError as exc:
        raise ConfineError(str(exc)) from exc
    try:
        proc = daemons.bounded(argv, DOCKER_INFO_SECONDS, (container.MAX_INFO + 1, container.MAX_INFO), lambda p: p.kill(), docker_env())
    except subprocess.TimeoutExpired as exc:
        raise ConfineError(f"{down}: docker info did not finish in {DOCKER_INFO_SECONDS} seconds") from exc
    except daemons.StreamsHeld as exc:
        raise ConfineError(f"{down}: docker info exited with {exc.returncode}, but {exc.why}") from exc
    except OSError as exc:
        raise ConfineError(f"{down}: {exc}") from exc
    if len(proc.stdout) > container.MAX_INFO:
        raise ConfineError(f"the Docker daemon inside {name} answered docker info with more than {container.MAX_INFO} bytes")
    if proc.returncode != 0:
        raise ConfineError(f"{down}: {daemons.reason(proc, 'docker info')}")
    try:
        info = json.loads(proc.stdout)
    except ValueError:
        info = None
    if not isinstance(info, dict):
        raise ConfineError(f"the Docker daemon inside {name} answered docker info with something other than a JSON object")
    return info


def runtime_problems(info: dict) -> list[str]:
    """What dockerd says about its runtimes, against the one registration knight-re provisions.

    This is what the daemon reports, and VM root controls the daemon; it catches drift and
    mistakes, never a compromised guest. That is why knight-re is rebuilt after every
    exploit-class call (docs/runtime.md).
    """
    runtimes = info.get("Runtimes") or {}
    problems = []
    if "runsc" not in runtimes:
        problems.append("runsc is not registered")
    else:
        entry = runtimes["runsc"]
        if entry.get("path") != RUNSC["path"]:
            problems.append(f"runsc points at {entry.get('path')}, not {RUNSC['path']}")
        if (entry.get("runtimeArgs") or []) != RUNSC["runtimeArgs"]:
            problems.append(f"runsc runs with {entry.get('runtimeArgs')}, not exactly {RUNSC['runtimeArgs']}")
    if any("rootless" in opt for opt in info.get("SecurityOptions") or []):
        problems.append("the daemon is rootless, which breaks runsc (gVisor issue 12575)")
    if (info.get("LoggingDriver") or "") != "none":
        problems.append(f"container logs are on ({info.get('LoggingDriver')}); every container must run with logs off")
    return problems


RE_ANEW = "sandbox/vm/knight-re.sh delete, then create, build and start, makes it anew"


def built_by_path() -> Path:
    """Where sandbox/vm/knight-re.sh build leaves the SHA-256 of the provision.sh that made the instance under this LIMA_HOME: on
    the Mac, beside the run stamp and under the same key, where the guest cannot reach it."""
    instance = Path(os.path.realpath(lima_home())) / NAME
    return paths.vm_state() / f"built-by.{hashlib.sha256(os.fsencode(instance)).hexdigest()[:16]}"


def build_script_problems() -> list[str]:
    """Why knight-re cannot be taken for the machine this checkout's sandbox/vm/provision.sh makes, the gVisor and Docker releases
    it names with it. Nothing the guest says of itself would do: Docker reports runsc's path and flags and no release."""
    from knight.gate import repo_root

    path = built_by_path()
    try:
        held = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return [f"nothing says which build script made this machine, so its gVisor release has no name; {RE_ANEW}"]
    except (OSError, UnicodeDecodeError) as exc:
        return [f"{path}, which says which build script made this machine, cannot be read ({type(exc).__name__}); {RE_ANEW}"]
    try:
        ours = hashlib.sha256((layout.folder("vm", repo_root()) / "provision.sh").read_bytes()).hexdigest()
    except OSError as exc:
        return [f"sandbox/vm/provision.sh cannot be read ({type(exc).__name__}), so nothing says whether it made this machine"]
    if held != ours:
        return [f"another sandbox/vm/provision.sh than this checkout's made this machine, so its gVisor and Docker can be other releases than the ones named there; {RE_ANEW}"]
    return []


def docker_desktop_vm_running() -> bool:
    """Whether Docker Desktop's VM runs. A pgrep that cannot look raises, never reads as not running."""
    proc = _run([PGREP, "-f", "com.docker.virtualization|com.docker.hyperkit|com.docker.krun"])
    if proc is None or proc.returncode not in (0, 1):
        raise ConfineError("could not tell whether Docker Desktop's VM runs (pgrep failed)")
    return proc.returncode == 0


def filevault_on() -> bool | None:
    proc = _run(["fdesetup", "status"])
    if proc is None or proc.returncode != 0:
        return None
    return "FileVault is On" in proc.stdout


def host_agent_running(name: str) -> bool:
    """Whether a Lima host agent whose pidfile is `<name>/ha.pid` runs, under any Lima home: the fields the wrappers'
    neighbour refusal matches (sandbox/vm/knight-net.sh `boot`). A pgrep that cannot look raises, never reads as not running."""
    if name not in _GUEST_SOCKET:
        raise ConfineError(f"no confinement rule for instance {name!r}")
    # The name goes into pgrep's pattern as written: both instance names are letters and a hyphen.
    proc = _run([PGREP, "-f", rf"(^|/)limactl hostagent .*--pidfile .*/{name}/ha\.pid( |$)"])
    if proc is None or proc.returncode not in (0, 1):
        raise ConfineError(f"could not tell whether {name}'s host agent runs (pgrep failed)")
    return proc.returncode == 0


def net_runtime_problems(info: object) -> list[str]:
    """What knight-net's daemon says about itself, against what sandbox/vm/provision-net.sh provisions: rootless (decision
    0007's default), cgroup version 2, container logs off, no runsc registered, and not Docker Desktop's daemon.

    knight-re's twin, `runtime_problems`, wants the opposite on two points (runsc registered, rootful), so neither
    daemon passes the other's rule. This is the daemon's own word, and VM root controls the daemon: it catches drift
    and mistakes, never a compromised guest, which is why knight-net is recreated per engagement (decision 0020).
    """
    # Imported here: daemons reads this module's names when it loads.
    from knight import daemons

    if not isinstance(info, dict):
        return ["the daemon answered docker info with something other than a JSON object"]
    named = f"{info.get('OperatingSystem') or ''} {info.get('Name') or ''}".lower()
    if "docker desktop" in named or "docker-desktop" in named:
        return ["the daemon is Docker Desktop's, which never runs knight-net's work (decision 0020, as amended)"]
    problems = []
    if not daemons.rootless_from_info(info):
        problems.append("the daemon is not rootless; knight-net's daemon runs rootless (decision 0007)")
    if str(info.get("CgroupVersion")) != "2":
        problems.append(f"the daemon reports cgroup version {info.get('CgroupVersion')}, not 2, so the tool's limits may not hold")
    if (info.get("LoggingDriver") or "") != "none":
        problems.append(f"container logs are on ({info.get('LoggingDriver')}); every container must run with logs off")
    runtimes = info.get("Runtimes")
    if not isinstance(runtimes, dict):
        problems.append("the daemon reports no runtime table")
    elif any(n == "runsc" or (isinstance(e, dict) and "runsc" in str(e.get("path") or "")) for n, e in runtimes.items()):
        problems.append("runsc is registered; knight-net registers no runsc (decision 0020, as amended)")
    return problems


NET_START = "sandbox/vm/knight-net.sh start"


def _net_vm_problems() -> list[str]:
    """knight-net's confinement (`_vm_problems`): doctor's `knight-net` row, and half of `net_problems`."""
    return _vm_problems(NET)


# The host agent profiles under which the guest could reach the internet or the host: an artifact call that meets either
# marks a knight-re instance that already serves an engagement spent (run.py `vm_rows_refusal`, vmstamp.mark_open).
OPEN_PROFILES = ("none", "build")


def profile_problem(profile: str, name: str) -> str:
    """The profile row's words for a host agent of the VM `name` that runs under `profile`, any but run."""
    if profile == "none":
        return "its host agent is not sandboxed, so the guest can reach the host and the internet"
    if profile == "build":
        return f"it runs under the build profile, which allows the internet; restart it with sandbox/vm/{name}.sh start"
    return "the host agent's sandbox profile cannot be identified"


def _vm_problems(name: str) -> list[str]:
    """The confinement of the VM `name`, knight-re or knight-net, in doctor's order: the instance, its config, its host
    agent and profile, the ssh master, the listeners, the logs, the guest, its neighbours and FileVault. Each reader
    that cannot look is named as a problem, and the readers after it still run, so one list names every failure."""
    start, other = f"sandbox/vm/{name}.sh start", NAME if name == NET else NET
    try:
        inst = instance(name)
    except ConfineError as exc:
        return [str(exc)]
    if inst is None:
        return [f"{name} is not created; sandbox/vm/{name}.sh create, build, then start"]
    problems = config_problems(inst, name)
    if inst.get("status") != "Running":
        return [*problems, f"{name} is {str(inst.get('status', 'unknown')).lower()}, not running; {start} runs it confined"]
    try:
        problems += host_agent_problems(inst, name)
    except ConfineError as exc:
        problems.append(str(exc))
    try:
        profile = host_agent_profile(inst)
    except ConfineError as exc:
        problems.append(str(exc))
    else:
        if profile != "run":
            problems.append(profile_problem(profile, name))
    # The net relay's port is read with the listeners: the run profile allows it on every address
    # the Mac owns, so a call's basis, and doctor's knight-net row, need it held on 127.0.0.1 alone. knight-re's profile
    # allows no such port and no relay runs beside it, so its list holds neither of the two readers.
    on_net = name == NET
    for reader in (profile_problems, *((net_run_profile_problems,) if on_net else ()), master_problems, listener_problems,
                   *((relay_holder_problems,) if on_net else ()), log_problems):
        try:
            problems += reader(inst)
        except ConfineError as exc:
            problems.append(str(exc))
    if not guest_alive(inst):
        problems.append(f"limactl says {name} runs but the guest does not answer; sandbox/vm/{name}.sh stop, then start")
    try:
        if docker_desktop_vm_running():
            problems.append(f"Docker Desktop's VM runs beside {name}; quit it (both do not fit in memory)")
    except ConfineError as exc:
        problems.append(str(exc))
    try:
        if host_agent_running(other):
            problems.append(f"{other}'s host agent runs beside {name}; sandbox/vm/{other}.sh stop (both do not fit in memory)")
    except ConfineError as exc:
        problems.append(str(exc))
    if filevault_on() is not True:
        problems.append(f"FileVault is not on; {name}'s calls need it")
    return problems


def re_problems() -> list[str]:
    """Every reason knight-re cannot run a call now, empty only when every reader passes: its confinement, read as
    doctor's `knight-re` row reads it, then its daemon against `runtime_problems`. An artifact call asks this before it
    runs, since a failing check refuses artifact calls (decision 0020, point 5). Off macOS there is no knight-re, and
    the one problem says so. It reads and never starts or changes anything.

    It is stricter than doctor's row on one point: knight-net's host agent beside knight-re is a problem here, where
    doctor names the pair in its neighbours row.
    """
    if sys.platform != "darwin":
        return ["not macOS"]
    problems = _vm_problems(NAME)
    try:
        problems += runtime_problems(docker_info(NAME))
    except ConfineError as exc:
        problems.append(str(exc))
    return problems


def net_problems() -> list[str]:
    """Every reason knight-net cannot run a call now, empty only when every reader passes: the confinement doctor's
    `knight-net` row reads, then its daemon against `net_runtime_problems`. The same list is doctor's two knight-net
    rows and the check a knight-net call makes before it runs (decision 0020, as amended). Off macOS there is no
    knight-net, and the one problem says so. It reads and never starts or changes anything.
    """
    if sys.platform != "darwin":
        return ["not macOS"]
    problems = _net_vm_problems()
    try:
        problems += net_runtime_problems(docker_info(NET))
    except ConfineError as exc:
        problems.append(str(exc))
    return problems
