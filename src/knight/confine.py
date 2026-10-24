"""The `knight-re` VM's confinement, read from outside the VM.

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
"""

from __future__ import annotations

import atexit
import ctypes
import functools
import json
import os
import platform
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path

NAME = "knight-re"
SSH_PORT = 60022
# How long doctor gives knight-re's daemon to answer docker info.
DOCKER_INFO_SECONDS = 20
DOCKER_SOCKET = "/var/run/docker.sock"
MDNS_SOCKET = "/private/var/run/mDNSResponder"
# By absolute path: a check whose tool cannot run must fail, never read as "nothing found".
LSOF, PGREP = "/usr/sbin/lsof", "/usr/bin/pgrep"
# The one runsc registration doctor accepts. An exact match, because VM root can rewrite
# daemon.json: a runsc entry pointing at runc, or carrying --network=host,
# --host-uds=all, --allow-flag-override or --ignore-cgroups, would pass a denylist.
RUNSC = {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap"]}
# vm/knight-re.sh starts the limactl tree with exactly these variables (env -i).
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


def instance() -> dict | None:
    """`limactl list --json knight-re`, or None when the instance does not exist."""
    proc = _run(["limactl", "list", "--json", NAME])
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


def config_problems(inst: dict) -> list[str]:
    """What in the instance's own config would give the guest a way to the host."""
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
        elif rule.get("guestSocket") == DOCKER_SOCKET and rule.get("hostSocket"):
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


def host_agent_problems(inst: dict) -> list[str]:
    """Is hostAgentPID this instance's limactl host agent, started by vm/knight-re.sh with a clean environment?"""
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
        problems.append(f"the host agent carries the caller's environment ({', '.join(extra)}); start it with vm/knight-re.sh")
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

    vm/knight-re.sh creates run.marker and build.marker in the instance folder and each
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


def docker_info() -> dict:
    """What knight-re's daemon reports about itself, asked through the Daemon a halt also uses (daemons.py).

    Read through the same bounded reader and cap as a call's own docker info (container.Docker.identity): VM root
    answers here, so a reply past the cap, or one that is not a JSON object, is a ConfineError, never a traceback.
    """
    # Imported here: daemons reads this module's names when it loads, and container imports daemons.
    from knight import container, daemons

    down = "the Docker daemon inside knight-re is not answering on its forwarded socket"
    daemon = daemons.knight_re()
    if daemon is None:
        raise ConfineError(down)
    try:
        argv = daemon.argv("info", "--format", "{{json .}}")
    except daemons.DaemonError as exc:
        raise ConfineError(str(exc)) from exc
    try:
        proc = daemons.bounded(argv, DOCKER_INFO_SECONDS, (container.MAX_INFO + 1, container.MAX_INFO), lambda p: p.kill(), daemon.env())
    except subprocess.TimeoutExpired as exc:
        raise ConfineError(f"{down}: docker info did not finish in {DOCKER_INFO_SECONDS} seconds") from exc
    except OSError as exc:
        raise ConfineError(f"{down}: {exc}") from exc
    if len(proc.stdout) > container.MAX_INFO:
        raise ConfineError(f"the Docker daemon inside knight-re answered docker info with more than {container.MAX_INFO} bytes")
    if proc.returncode != 0:
        raise ConfineError(f"{down}: {daemons.reason(proc, 'docker info')}")
    try:
        info = json.loads(proc.stdout)
    except ValueError:
        info = None
    if not isinstance(info, dict):
        raise ConfineError("the Docker daemon inside knight-re answered docker info with something other than a JSON object")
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


def docker_desktop_vm_running() -> bool:
    proc = _run([PGREP, "-f", "com.docker.virtualization|com.docker.hyperkit|com.docker.krun"])
    return bool(proc and proc.returncode == 0 and proc.stdout.strip())


def filevault_on() -> bool | None:
    proc = _run(["fdesetup", "status"])
    if proc is None or proc.returncode != 0:
        return None
    return "FileVault is On" in proc.stdout
