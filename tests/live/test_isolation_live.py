"""Slice 3.1 exit: the knight-re VM is confined from the Mac's side.

Runs on a Mac with the CyberLab volume open and knight-re started by
`vm/knight-re.sh start` (the run sandbox profile). Opt in with KNIGHT_RE_TESTS=1.
A privileged container on the VM's own network stands in for an escape to VM root.
gVisor inside the VM is tested by tests/test_runsc.py.
"""

from __future__ import annotations

import http.server
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from knight import confine, doctor

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_RE_TESTS") != "1" or sys.platform != "darwin",
    reason="set KNIGHT_RE_TESTS=1 on a Mac with knight-re running",
)

ALPINE = "alpine:3.24"


@pytest.fixture(scope="module")
def vm():
    inst = confine.instance()
    if inst is None or inst.get("status") != "Running":
        pytest.fail("knight-re is not running; vm/knight-re.sh start")
    return inst


def docker(vm, *args, stdin=None, timeout=120):
    sock = Path(vm["dir"]) / "sock" / "docker.sock"
    return subprocess.run(["docker", "--host", f"unix://{sock}", *args], input=stdin, capture_output=True,
                          text=True, timeout=timeout, check=False, env=confine.docker_env())


@pytest.fixture(scope="module")
def canary():
    """An HTTP server on the Mac's loopback, the stand-in for Ollama and every other host service."""
    server = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


def root_in_vm(vm, script):
    """Run a shell script as root in a privileged container on the VM's network."""
    return docker(vm, "run", "--rm", "-i", "--privileged", "--network", "host", "--pid", "host",
                  "--runtime", "runc", ALPINE, "sh", "-s", stdin=script)


def test_doctor_reports_confined_vm_and_both_runtimes(vm):
    assert doctor.re_vm() == doctor.Check("knight-re", doctor.OK, doctor.RE_VM_OK)
    runtimes = doctor.re_runtimes()
    assert runtimes.status == doctor.OK
    assert runtimes.detail.startswith("[runc, runsc], runsc systrap, logs off")


def test_vm_root_finds_no_host_folder(vm):
    out = root_in_vm(vm, "nsenter -t 1 -m sh -c 'ls -d /Users /Volumes /mnt/lima-* 2>&1; grep -E \"virtiofs|9p|fuse.sshfs\" /proc/mounts || echo no-host-mounts'")
    assert "no-host-mounts" in out.stdout
    assert "/Users\n" not in out.stdout and "No such file" in out.stdout


def test_vm_root_cannot_reach_the_mac(vm, canary):
    # Positive control: the canary answers on the Mac itself.
    with socket.create_connection(("127.0.0.1", canary), timeout=5):
        pass
    lan = subprocess.run(["ipconfig", "getifaddr", "en0"], capture_output=True, text=True, check=False).stdout.strip()
    targets = [f"192.168.5.2:{canary}", f"host.lima.internal:{canary}", "203.0.113.10:443", "github.com:443"]
    if lan:
        targets.append(f"{lan}:{canary}")
    script = "\n".join(f"nc -z -w 5 {t.replace(':', ' ')} && echo OPEN {t} || echo SHUT {t}" for t in targets)
    out = root_in_vm(vm, script)
    assert out.returncode == 0, out.stderr
    assert "OPEN" not in out.stdout, out.stdout
    assert out.stdout.count("SHUT") == len(targets)


def test_vm_root_cannot_resolve_names(vm):
    # Lima's host resolver would answer through macOS; the run profile denies its socket.
    out = root_in_vm(vm, "for n in github.com example.com; do getent hosts $n && echo RESOLVED $n || echo NONE $n; done")
    assert "RESOLVED" not in out.stdout, out.stdout
    assert out.stdout.count("NONE") == 2


# gVisor's own guarantees (its kernel, no capabilities, the memory and pids limits) are in
# tests/test_runsc.py, which runs here against knight-re and in CI on a clean runner.

GUEST_LISTENERS = """import socket, time
socks = []
for fam, kind, host, port in [
        (socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1", {p0}), (socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1", {p1}),
        (socket.AF_INET6, socket.SOCK_STREAM, "::1", {p2}), (socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", {p3}),
        (socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1", 17890), (socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1", 11434)]:
    s = socket.socket(fam, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    if kind == socket.SOCK_STREAM:
        s.listen()
    socks.append(s)
print("listening", flush=True)
time.sleep(25)
"""


def _free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def test_guest_listeners_never_reach_the_mac(vm):
    # The 2026-10-23 critical path: a guest listener on its own loopback became a Mac
    # 127.0.0.1 listener, so VM root could stand in for another local gateway (17890) or Ollama
    # (11434). Lima's ignore rules and the profile's bind denial each stop it.
    ports = _free_ports(4)
    script = GUEST_LISTENERS.format(p0=ports[0], p1=ports[1], p2=ports[2], p3=ports[3])
    name = f"knight-re-listen-{ports[0]}"
    run = docker(vm, "run", "-d", "--name", name, "--privileged", "--network", "host", "--pid", "host",
                 "--runtime", "runc", ALPINE, "nsenter", "-t", "1", "-m", "-n", "-p", "--", "python3", "-c", script)
    assert run.returncode == 0, run.stderr
    try:
        time.sleep(12)
        assert confine.listener_problems(vm) == []
        held = subprocess.run(["lsof", "-nP", *[f"-i:{p}" for p in [*ports, 17890, 11434]]],
                              capture_output=True, text=True, check=False).stdout
        agent = str(vm.get("hostAgentPID"))
        assert all(line.split()[1] != agent for line in held.splitlines()[1:]), held
    finally:
        docker(vm, "rm", "-f", name)


def test_run_profile_denies_every_listener_but_ssh(tmp_path):
    # The profile alone, outside Lima. nc stands in for limactl (the profile lets only the
    # LIMACTL path run, and Python's own files sit under HOME, which it denies).
    here = Path(__file__).resolve().parents[2] / "vm"
    home = os.path.realpath(os.path.expanduser("~"))
    tmp = os.path.realpath(tempfile.gettempdir())

    def bind(*args):
        return subprocess.run(["sandbox-exec", "-D", f"INSTANCE_DIR={tmp_path}", "-D", f"VM_DIR={here}",
                               "-D", f"HOME={home}", "-D", f"TMPDIR={tmp}", "-D", f"LIMA_HOME={tmp_path}",
                               "-D", "LIMACTL=/usr/bin/nc", "-f", str(here / "sandbox-run.sb"),
                               "/usr/bin/nc", "-l", "-w", "1", *args],
                              capture_output=True, text=True, timeout=10, check=False)

    # Free ports, never 17890 or 11434: if the profile regressed, a listener on those would
    # itself stand in for another local gateway or Ollama while the test ran.
    p = _free_ports(3)
    for args in (["127.0.0.1", str(p[0])], ["-u", "127.0.0.1", "60022"], ["-6", "::1", str(p[1])], ["0.0.0.0", str(p[2])]):
        out = bind(*args)
        assert "Operation not permitted" in out.stderr, (args, out.stderr)


def test_host_agent_and_ssh_master_run_clean_and_confined(vm):
    assert confine.host_agent_problems(vm) == []
    assert confine.profile_problems(vm) == []
    assert confine.ssh_masters(vm), "Lima's ssh master was not found"
    assert confine.master_problems(vm) == []


def test_an_unsandboxed_socket_holder_in_the_instance_is_named(vm):
    # Stands in for a `limactl shell` that became the ssh master while the sandboxed one was down.
    path = Path(vm["dir"]) / "tmp" / f"kre-test-{os.getpid()}.sock"
    holder = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        holder.bind(str(path))
        holder.listen(1)
        problems = confine.master_problems(vm)
        assert any(f"pid {os.getpid()}" in p and "not under the run profile" in p for p in problems), problems
    finally:
        holder.close()
        path.unlink(missing_ok=True)


UDP_OUT = """import socket
for host, port in [("192.168.5.2", 60022), ("192.168.5.2", {free}), ("203.0.113.53", 53), ("host.lima.internal", {free})]:
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"knight-re-udp", (host, port))
    except OSError as exc:
        print("send failed", host, port, exc)
"""


def test_vm_root_udp_reaches_nothing(vm):
    # UDP leaves through the host agent like TCP; each datagram must be refused on the Mac side.
    log = Path(vm["dir"]) / "ha.stderr.log"
    start = log.stat().st_size
    free = _free_ports(1)[0]
    out = root_in_vm(vm, f"nsenter -t 1 -m -n -p -- python3 -c '{UDP_OUT.format(free=free)}'")
    assert out.returncode == 0, out.stderr
    time.sleep(3)
    with log.open("rb") as f:
        f.seek(start)
        tail = f.read().decode(errors="replace")
    # Lima logs the host gateway (192.168.5.2) as the 127.0.0.1 it dials. The forwarder's port
    # is allowed for TCP only, so a datagram to it is refused like the rest.
    for target in ("203.0.113.53:53", f"127.0.0.1:{free}", "127.0.0.1:60022"):
        assert any(f"dial udp {target}" in line and "operation not permitted" in line for line in tail.splitlines()), (target, tail[-2000:])


LURE_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.knight.test.lure-{port}</string>
<key>CFBundleExecutable</key><string>lure</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSBackgroundOnly</key><true/>
</dict></plist>
"""


def test_the_profile_cannot_launch_an_app_outside_itself(tmp_path):
    # LaunchServices starts an app under launchd, outside the profile, with the network: the
    # 2026-10-23 re-verification launched one this way under the first profile. The lure's
    # only action is to call the canary on the Mac's loopback.
    app = tmp_path / "lure.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    lure = app / "MacOS" / "lure"
    here = Path(__file__).resolve().parents[2] / "vm"
    home = os.path.realpath(os.path.expanduser("~"))
    hits = []
    handler = type("Hit", (http.server.BaseHTTPRequestHandler,), {
        "do_GET": lambda self: (hits.append(self.path), self.send_response(204), self.end_headers()),
        "log_message": lambda self, *a: None})
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    (app / "Info.plist").write_text(LURE_PLIST.format(port=port))
    lure.write_text(f"#!/bin/sh\n/usr/bin/curl -s -m 3 http://127.0.0.1:{port}/lure-ran >/dev/null\n")
    lure.chmod(0o755)
    try:
        # Positive control: unsandboxed, LaunchServices runs the lure and it calls in.
        subprocess.run(["/usr/bin/open", "-g", "-j", "-n", str(tmp_path / "lure.app")], check=True, timeout=20)
        deadline = time.time() + 15
        while not hits and time.time() < deadline:
            time.sleep(0.5)
        assert hits, "the unsandboxed control never ran; LaunchServices did not launch the lure"
        hits.clear()
        out = subprocess.run(["sandbox-exec", "-D", f"INSTANCE_DIR={os.path.realpath(tmp_path)}", "-D", f"VM_DIR={here}",
                              "-D", f"HOME={home}", "-D", f"LIMA_HOME={tmp_path}", "-D", "LIMACTL=/usr/bin/open",
                              "-f", str(here / "sandbox-run.sb"), "/usr/bin/open", "-g", "-j", "-n", str(tmp_path / "lure.app")],
                             capture_output=True, text=True, timeout=20, check=False)
        time.sleep(8)
        assert out.returncode != 0 and not hits, (out.returncode, out.stderr, hits)
    finally:
        server.shutdown()
