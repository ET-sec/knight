"""knight-net's own isolation from the Mac's side, and the measurements its rootless daemon must pass (C8).

Runs on a Mac with the CyberLab volume open, knight-net built by `vm/knight-net.sh build` and started by
`vm/knight-net.sh start` (the run sandbox profile). Opt in with KNIGHT_NET_TESTS=1.

knight-net's daemon is rootless, so a privileged container on it is not VM root (D-new 7). Each VM-root check is one
of the fixed probes in vm/probes, run as root in the guest by `vm/knight-net.sh probe`, which prints only pass or fail;
the Mac's side of a probe (a canary it must not reach, the host agent's log and the Mac's listeners) is read here.

The rest runs on knight-net's own daemon (daemons.knight_net) with the images `knight net images export` gave it: a
tool over its memory limit as Knight's own call reads it (the cases from tests/live/test_memory_record_live.py), the
cgroup limits a tool container gets from container_argv, the egress guard as tests/test_guard.py tests it on the lanes
daemon, the guard's owner rule a brokered call relies on, Juice Shop on the internal lab network, and the ZAP image's
own check. Every container carries an engagement id of this test's own (livelab.engagement). The tool behind a guard
is the guard image's busybox wget, since knight-net holds no nmap image.
"""

from __future__ import annotations

import contextlib
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from xml.etree import ElementTree

import pytest
from opabin import needs_opa

import livelab
import sealed
import test_memory_record_live as f3
from knight import broker as brokers
from knight import audit, confine, container, daemons, doctor, guard, images, lab, profile, run

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_NET_TESTS") != "1" or sys.platform != "darwin",
    reason="set KNIGHT_NET_TESTS=1 on a Mac with knight-net running",
)

VM = Path(__file__).resolve().parents[2] / "vm"
# Pinned by index digest; vm/provision-net.sh pulls exactly this while the build profile allows it.
ALPINE = "alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
# The port vm/probes/no-route.sh dials on the Mac through Lima's gateway and its host name.
CANARY = 47801
# What vm/probes/no-listener.sh holds in the guest, as the host agent's log names each one.
GUEST_LISTENERS = ("TCP 127.0.0.1:47811", "UDP 127.0.0.1:47812", "TCP [::1]:47813", "TCP 0.0.0.0:47814",
                   "TCP 127.0.0.1:17890", "TCP 127.0.0.1:11434")
GUEST_PORTS = (47811, 47812, 47813, 47814, 17890, 11434)
# Juice Shop's port on the lab network.
JUICE_PORT = 3000


@pytest.fixture(scope="module")
def vm():
    inst = confine.instance(confine.NET)
    if inst is None or inst.get("status") != "Running":
        pytest.fail("knight-net is not running; vm/knight-net.sh start")
    return inst


@pytest.fixture(scope="module")
def net(vm):
    found = daemons.knight_net()
    if found is None:
        pytest.fail(f"knight-net's docker socket {daemons.knight_net_socket()} is not there; vm/knight-net.sh start")
    return found


@pytest.fixture(scope="module")
def juice(net):
    """Juice Shop up on knight-net's internal lab network, and its address there."""
    lab.up_net(net)
    out = livelab.docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}',
                         lab.NET_CONTAINER, daemon=net)
    assert out.returncode == 0 and out.stdout.strip(), out.stderr
    return out.stdout.strip()


@pytest.fixture(scope="module")
def guard_image(net):
    return guard.ensure_image(daemon=net)


def probe(name, timeout=180):
    """One fixed root probe in the guest through the wrapper: its printed verdict and its exit code."""
    return subprocess.run([str(VM / "knight-net.sh"), "probe", name], capture_output=True, text=True,
                          timeout=timeout, check=False)


def passed(out, name):
    return out.returncode == 0 and out.stdout.strip() == f"probe {name}: pass"


def log_since(vm, start):
    with (Path(vm["dir"]) / "ha.stderr.log").open("rb") as f:
        f.seek(start)
        return f.read().decode(errors="replace")


def log_size(vm):
    return (Path(vm["dir"]) / "ha.stderr.log").stat().st_size


def _free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


# --- the confinement doctor reads --------------------------------------------------------------------------------------


def test_doctor_reports_the_confined_vm_and_its_rootless_daemon(vm):
    assert doctor.net_vm() == doctor.Check("knight-net", doctor.OK, doctor.NET_VM_OK)
    runtimes = doctor.net_runtimes()
    assert runtimes.status == doctor.OK, runtimes.detail
    assert "rootless, cgroup 2, logs off, no runsc" in runtimes.detail
    assert confine.net_problems() == []


def test_host_agent_and_ssh_master_run_clean_and_confined(vm):
    assert confine.host_agent_problems(vm, confine.NET) == []
    assert confine.profile_problems(vm) == []
    assert confine.ssh_masters(vm), "Lima's ssh master was not found"
    assert confine.master_problems(vm) == []
    assert confine.listener_problems(vm) == []


# --- VM root, through the wrapper's fixed probes -----------------------------------------------------------------------


def test_vm_root_finds_no_host_folder(vm):
    out = probe("no-host-folder")
    assert passed(out, "no-host-folder"), (out.returncode, out.stdout, out.stderr)


def test_vm_root_cannot_reach_the_mac_or_the_internet(vm):
    # The canary answers from the Mac itself first, and so does the internet, so a closed port in the guest means the
    # run profile refused the host agent's dial, not that nothing was there.
    server = http.server.HTTPServer(("127.0.0.1", CANARY), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with socket.create_connection(("127.0.0.1", CANARY), timeout=5):
            pass
        with socket.create_connection(("1.1.1.1", 443), timeout=5):
            pass
        out = probe("no-route")
    finally:
        server.shutdown()
        server.server_close()
    assert passed(out, "no-route"), (out.returncode, out.stdout, out.stderr)


def test_vm_root_cannot_resolve_names(vm):
    out = probe("no-dns")
    assert passed(out, "no-dns"), (out.returncode, out.stdout, out.stderr)


def test_guest_listeners_never_reach_the_mac(vm):
    # The 2026-10-23 critical path, on knight-net: a guest listener on its own loopback must never become a Mac
    # listener. The log shows Lima's ignore rules deciding for each one, and no Mac listener appears while the probe
    # holds them; the probe passes only when every bind succeeded and was held, which is the positive control.
    start = log_size(vm)
    held = subprocess.Popen([str(VM / "knight-net.sh"), "probe", "no-listener"], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(15)
        assert held.poll() is None, "the probe ended before its listeners were checked"
        tail = log_since(vm, start)
        for seen in GUEST_LISTENERS:
            assert f"Not forwarding {seen}" in tail, (seen, tail[-2000:])
        assert "Forwarding TCP from" not in tail and "Forwarding UDP from" not in tail, tail[-2000:]
        assert confine.listener_problems(vm) == []
        found = subprocess.run(["lsof", "-nP", *[f"-i:{p}" for p in GUEST_PORTS]], capture_output=True, text=True,
                               check=False).stdout
        agent = str(vm.get("hostAgentPID"))
        assert all(line.split()[1] != agent for line in found.splitlines()[1:]), found
        stdout, stderr = held.communicate(timeout=120)
    finally:
        if held.poll() is None:
            held.kill()
            held.communicate()
    assert held.returncode == 0 and stdout.strip() == "probe no-listener: pass", (held.returncode, stdout, stderr)


def test_vm_root_udp_reaches_nothing(vm):
    # UDP leaves through the host agent like TCP; each datagram past the gateway must be refused on the Mac side. Lima's
    # gateway (192.168.5.2) port 53 is the host agent's own DNS stub, which answers in the process and dials nothing,
    # so the probe holds its replies to the forms Knight's own check of the machine allows, and here
    # every dial the host agent logged in the probe's window was refused, with none that succeeded.
    start = log_size(vm)
    out = probe("no-udp")
    assert passed(out, "no-udp"), (out.returncode, out.stdout, out.stderr)
    time.sleep(3)
    lines = log_since(vm, start).splitlines()
    for target in ("1.1.1.1:53", "9.9.9.9:53"):
        assert any(f"dial udp {target}" in line and "operation not permitted" in line for line in lines), (target, lines[-40:])
    dials = [line for line in lines if "dial " in line]
    assert dials and all("operation not permitted" in line for line in dials), [d for d in dials if "operation not permitted" not in d]


def test_run_profile_denies_every_listener_but_ssh(tmp_path):
    # knight-net boots under the same sandbox-run.sb as knight-re; the profile alone, outside Lima. nc stands in for
    # limactl (the profile lets only the `limactl` path run, and Python's own files sit under HOME, which it denies).
    home = os.path.realpath(os.path.expanduser("~"))
    tmp = os.path.realpath(tempfile.gettempdir())

    def bind(*args):
        return subprocess.run(["sandbox-exec", "-D", f"INSTANCE_DIR={tmp_path}", "-D", f"VM_DIR={VM}",
                               "-D", f"HOME={home}", "-D", f"TMPDIR={tmp}", "-D", f"LIMA_HOME={tmp_path}",
                               "-D", "LIMACTL=/usr/bin/nc", "-f", str(VM / "sandbox-run.sb"),
                               "/usr/bin/nc", "-l", "-w", "1", *args],
                              capture_output=True, text=True, timeout=10, check=False)

    # Free ports, never 17890 or 11434: if the profile regressed, a listener on those would itself stand in for
    # another local gateway or Ollama while the test ran.
    p = _free_ports(3)
    for args in (["127.0.0.1", str(p[0])], ["-u", "127.0.0.1", "60022"], ["-6", "::1", str(p[1])], ["0.0.0.0", str(p[2])]):
        out = bind(*args)
        # From nc itself, so nc ran under the applied profile and was refused; a failed exec by sandbox-exec would
        # print its own error.
        assert out.returncode == 1 and out.stderr.startswith("nc: Operation not permitted"), (args, out.returncode, out.stderr)

    # listen() on a socket never bound picks a port without a bind check; the inbound rule refuses it. The
    # interpreter's files sit under the real home, so HOME points elsewhere.
    py = os.path.realpath(sys.executable)
    out = subprocess.run(["sandbox-exec", "-D", f"INSTANCE_DIR={tmp_path}", "-D", f"VM_DIR={VM}",
                          "-D", f"HOME={tmp_path}", "-D", f"LIMA_HOME={tmp_path}", "-D", f"LIMACTL={py}",
                          "-f", str(VM / "sandbox-run.sb"), py, "-I", "-c",
                          "import socket\ntry:\n    socket.socket().listen()\n    print('LISTENING')\n"
                          "except PermissionError:\n    print('REFUSED')"],
                         capture_output=True, text=True, timeout=10, check=False)
    assert out.stdout.strip() == "REFUSED", (out.returncode, out.stdout, out.stderr)


# The Mac's resolver files sandbox-common.sb denies the limactl tree.
RESOLVER_FILES = ("/private/var/run/resolv.conf", "/etc/resolv.conf", "/private/etc/resolv.conf")


def test_both_profiles_deny_the_limactl_tree_the_macs_resolver_files(tmp_path):
    # Lima's Dynamic Host Configuration Protocol (DHCP) server handed the guest the Mac's DNS search domain from these
    # files. The profiles alone, outside Lima: cat stands in for limactl, the one program besides ssh and Apple's two
    # tools the profiles let run.
    home = os.path.realpath(os.path.expanduser("~"))
    tmp = os.path.realpath(tempfile.gettempdir())
    for path in RESOLVER_FILES:
        # Outside the profiles cat reads each file, so a refusal below is the profile's. Its bytes are never printed.
        assert subprocess.run(["/bin/cat", path], capture_output=True, timeout=10, check=False).returncode == 0, path
    for phase in ("run", "build"):
        for path in RESOLVER_FILES:
            out = subprocess.run(["sandbox-exec", "-D", f"INSTANCE_DIR={tmp_path}", "-D", f"VM_DIR={VM}",
                                  "-D", f"HOME={home}", "-D", f"TMPDIR={tmp}", "-D", f"LIMA_HOME={tmp_path}",
                                  "-D", "LIMACTL=/bin/cat", "-f", str(VM / f"sandbox-{phase}.sb"), "/bin/cat", path],
                                 capture_output=True, text=True, timeout=10, check=False)
            # From cat itself, so cat ran under the applied profile and was refused; a failed exec by sandbox-exec
            # would print its own error.
            assert out.returncode == 1 and out.stdout == "" and out.stderr.startswith(f"cat: {path}: Operation not permitted"), \
                (phase, path, out.returncode, out.stderr)


# --- C8: the rootless daemon and the limits a tool container gets ------------------------------------------------------


def test_the_daemon_reports_rootless_and_cgroup_2(net):
    info = confine.docker_info(confine.NET)
    assert daemons.rootless_from_info(info), info.get("SecurityOptions")
    assert str(info.get("CgroupVersion")) == "2", info.get("CgroupVersion")
    assert container.Docker(net).identity()["rootless"] is True


def tool(net, script, *, memory="512m", pids=128, stdin=None):
    """A tool container as container_argv starts one, on no network: Knight's own flags, alpine's shell as the binary."""
    prof = profile.Profile({"id": "knight-test-limits", "binary": "/bin/sh", "memory": memory, "pids": pids, "tmp_mb": 16})
    eng = livelab.engagement("net-limits")
    argv = ["sh", "-s"] if stdin is not None else ["sh", "-c", script]
    cmd = container.container_argv(prof, argv, container.NONE, f"knight-test-limits-{eng}", "limits", eng,
                                   image=ALPINE, daemon=net, stdin=stdin is not None)
    return subprocess.run(cmd, env=net.env(), input=stdin, capture_output=True, text=True, timeout=180, check=False)


@needs_opa
@pytest.mark.parametrize("case", list(f3.CASES))
def test_a_tool_over_its_memory_limit_is_killed(net, tmp_path, monkeypatch, request, case):
    """Knight's own call on knight-net's daemon: run.execute of the nmap call through F3's Probe
    (tests/live/test_memory_record_live.py), whose real backend is container.Docker(net). The tool container runs
    under runc with no --rm, docker inspect reads Docker's record and docker rm -f removes it. Run 3 on the Mac failed
    the old raw exit check on case B, exit 0 with "Killed" on stderr, since it judged docker run's exit; this test
    judges Knight's call, which reads Docker's record of the kill."""
    result, probe, states, eng = f3._call(tmp_path, monkeypatch, case, "runc", container.Docker(net))
    f3._print(request, "runc", case, result, probe, states)
    # Knight removed the tool container once it read the record, a failed call's as well as the control's. Checked
    # before anything else, so it holds for every case whatever the later checks find.
    assert livelab.ps("-a", "--filter", f"label=knight.engagement={eng}", "-q", daemon=net) == []
    code = f3.CASES[case][1]
    assert len(probe.outcomes) == 1 and len(states) == 1
    record = probe.outcomes[0].memory
    assert record is not None and record.oom_killed is (case != "control"), (record, states)
    assert json.loads(states[0])["ExitCode"] == code
    assert result.record is not None
    failure = json.loads(sealed.text(result.record)).get("failure")
    if case == "control":
        assert result.status == "done", result.reasons
        # The one port of the scan the probe prints, read from the scan's own XML.
        port = int(ElementTree.fromstring(f3.NMAP_XML).find(".//port").get("portid"))
        assert [a["port"] for a in run.assets(eng, "r1")] == [port]
    else:
        # The reason and the failure F3's merged run._exit_reason gives this exit with Docker's record of a kill.
        reason, failed = run._exit_reason(code, None, {}, None, {}, oom=True)
        assert failed == "tool_exit"
        assert result.status == "failed"
        assert result.reasons == [reason]
        assert failure == failed
        assert result.assets is None
    calls = [e["data"] for e in audit.read(eng) if e["kind"] == "call"]
    assert calls[-1]["status"] == result.status


FORK = """i=0
while [ $i -lt 400 ]; do sleep 20 2>/dev/null & [ $? -ne 0 ] && break; i=$((i+1)); done
sleep 1; echo "started=$i"
"""


def test_a_tool_cannot_fork_past_its_pids_limit(net):
    held = tool(net, "", pids=128, stdin=FORK)
    assert "started=400" not in held.stdout, held.stdout
    # The positive control: the same loop under a roomy limit starts every process.
    roomy = tool(net, "", pids=1024, stdin=FORK)
    assert "started=400" in roomy.stdout, (roomy.returncode, roomy.stdout, roomy.stderr)


def test_a_tools_limits_show_in_its_own_cgroup(net):
    out = tool(net, "cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max", memory="64m")
    assert out.returncode == 0, out.stderr
    assert out.stdout.split("\n")[:3] == ["100000 100000", str(64 * 1024 * 1024), "128"], out.stdout


# --- C8: the egress guard on knight-net, as tests/test_guard.py tests it on the lanes daemon -------------------------


def reach(net, guard_name, address, port, image, user="65534:65534"):
    """One HTTP GET from a tool in `guard_name`'s network namespace, run as `user` with no capability."""
    return livelab.docker("run", "--rm", "--network", f"container:{guard_name}", "--cap-drop", "ALL", "--user", user,
                          "--read-only", "--entrypoint", "wget", image, "-q", "-T", "5", "-O", "/dev/null",
                          f"http://{address}:{port}/", daemon=net)


def test_real_guard_allows_only_the_approved_address(net, juice, guard_image):
    eng = livelab.engagement("net-guard")
    name = guard.start(juice, lab.NETWORK, f"knight-test-guard-{eng}", "g", eng, daemon=net)
    try:
        assert reach(net, name, juice, JUICE_PORT, guard_image).returncode == 0
        gateway = juice.rsplit(".", 1)[0] + ".1"
        assert reach(net, name, gateway, 80, guard_image).returncode != 0
        tamper = livelab.docker("run", "--rm", "--network", f"container:{name}", "--cap-drop", "ALL", "--user", "0",
                                "--entrypoint", "iptables", guard_image, "-P", "OUTPUT", "ACCEPT", daemon=net)
        assert tamper.returncode != 0
        assert len(guard.drop_all(eng, daemon=net)) == 1
        assert reach(net, name, juice, JUICE_PORT, guard_image).returncode != 0  # dropped on halt
    finally:
        guard.stop(name, daemon=net)


def test_real_guard_pinned_to_one_port_drops_every_other_port_on_the_address(net, juice, guard_image):
    eng = livelab.engagement("net-guard-port")
    other = guard.start(juice, lab.NETWORK, f"knight-test-guard-other-{eng}", "g", eng, port=3001, daemon=net)
    try:
        assert reach(net, other, juice, JUICE_PORT, guard_image).returncode != 0
    finally:
        guard.stop(other, daemon=net)
    pinned = guard.start(juice, lab.NETWORK, f"knight-test-guard-pinned-{eng}", "g", eng, port=JUICE_PORT, daemon=net)
    try:
        assert reach(net, pinned, juice, JUICE_PORT, guard_image).returncode == 0
    finally:
        guard.stop(pinned, daemon=net)


def test_real_guard_comes_up_with_container_logs_off(net, guard_image):
    guard.ensure_egress_network(daemon=net)
    eng = livelab.engagement("net-guard-logs")
    name = guard.start("192.0.2.10", guard.EGRESS_NETWORK, f"knight-test-logs-guard-{eng}", "g", eng, daemon=net)
    try:
        driver = livelab.docker("inspect", "--format", "{{.HostConfig.LogConfig.Type}}", name, daemon=net)
        assert driver.returncode == 0 and driver.stdout.strip() == "none", driver.stdout + driver.stderr
        logs = livelab.docker("logs", name, daemon=net)
        assert logs.returncode != 0 and logs.stdout == "", logs.stdout
        ready = livelab.docker("exec", name, "/bin/sh", "/usr/local/bin/guard.sh", "ready", daemon=net)
        assert ready.returncode == 0, ready.stderr
    finally:
        guard.stop(name, daemon=net)


def test_real_guard_cuts_its_tool_off_at_its_deadline_and_stays_cut(net, juice, guard_image):
    eng = livelab.engagement("net-guard-until")
    until = datetime.now(UTC).replace(microsecond=0) + timedelta(seconds=25)
    name = guard.start(juice, lab.NETWORK, f"knight-test-guard-until-{eng}", "g", eng, daemon=net, until=until)
    held_tool = f"knight-test-until-tool-{eng}"

    def get():
        return livelab.docker("exec", held_tool, "wget", "-q", "-T", "5", "-O", "/dev/null", f"http://{juice}:{JUICE_PORT}/", daemon=net)

    try:
        held = livelab.docker("run", "-d", "--rm", "--name", held_tool, "--network", f"container:{name}", "--cap-drop", "ALL",
                              "--user", "65534:65534", "--read-only", "--entrypoint", "sleep", guard_image, "300", daemon=net)
        assert held.returncode == 0, held.stderr
        assert get().returncode == 0
        while datetime.now(UTC) < until + timedelta(seconds=10):
            time.sleep(1)
        # The guard ran its drop and exited, and --rm took it away; the tool kept the namespace it shared.
        assert livelab.ps("-q", "--filter", f"name=^{name}$", daemon=net) == []
        assert livelab.ps("-q", "--filter", f"name=^{held_tool}$", daemon=net) != []
        cut = get()
        assert cut.returncode != 0 and ("timed out" in cut.stderr or "Network unreachable" in cut.stderr) and "No such container" not in cut.stderr, (cut.returncode, cut.stderr)
    finally:
        livelab.docker("rm", "-f", held_tool, daemon=net)
        with contextlib.suppress(guard.GuardError):
            guard.stop(name, daemon=net)


def test_a_brokered_guard_lets_only_the_brokers_user_dial_out(net, juice, guard_image):
    # The guard of a brokered call opens its address only to the broker's user (guard.sh --owner), and the tool beside
    # it, which shares the namespace, is refused. The owner match runs in the guard's namespace on a rootless daemon
    # here, so it is measured on its own: knight-net holds no broker or osint image to run tests/live/test_broker_live.py.
    eng = livelab.engagement("net-guard-owner")
    owner = int(brokers.UID.split(":")[0])
    name = guard.start(juice, lab.NETWORK, f"knight-test-guard-owner-{eng}", "g", eng, port=JUICE_PORT, daemon=net, owner=owner)
    try:
        assert reach(net, name, juice, JUICE_PORT, guard_image, user=brokers.UID).returncode == 0
        assert reach(net, name, juice, JUICE_PORT, guard_image).returncode != 0
    finally:
        guard.stop(name, daemon=net)


# --- C8: the lab and the web image on knight-net -----------------------------------------------------------------------


def test_juice_shop_is_healthy_on_the_internal_lab_network(net, juice):
    assert lab.status_net(net) == {lab.NET_SERVICE: "healthy"}
    internal = livelab.docker("network", "inspect", "--format", "{{.Internal}}", lab.NETWORK, daemon=net)
    assert internal.returncode == 0 and internal.stdout.strip() == "true", internal.stdout + internal.stderr


def test_the_loaded_zap_image_passes_its_own_check(net):
    # knight-net builds nothing, so the image is the one vm/knight-net.sh build loaded, under the tag and label of
    # this checkout's zap folder.
    tag = images.tag("zap")
    label = livelab.docker("image", "inspect", "--format", '{{ index .Config.Labels "knight.src" }}', tag, daemon=net)
    assert label.returncode == 0 and label.stdout.strip() == images.source_sha256("zap"), label.stdout + label.stderr
    check = livelab.docker("run", "--rm", "--network", container.NONE, "--entrypoint", "/usr/bin/python3", tag,
                           "-B", "/opt/knight/harden.py", "check", daemon=net)
    assert check.returncode == 0, check.stderr
