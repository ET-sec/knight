import copy
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

import ipaddress
import time
import pytest
from pathlib import Path

from knight import confine

GOOD = {
    "dir": "/Volumes/CyberLab/vms/knight-re",
    "config": {
        "vmType": "vz",
        "propagateProxyEnv": False,
        "containerd": {"system": False, "user": False},
        "mounts": None,
        "networks": None,
        "ssh": {"localPort": 60022, "forwardAgent": False, "forwardX11": False, "loadDotSSHPubKeys": False},
        "hostResolver": {"enabled": False},
        "video": {"display": "none"},
        "portForwards": [
            {"guestSocket": "/var/run/docker.sock", "hostSocket": "/Volumes/CyberLab/vms/knight-re/sock/docker.sock",
             "guestIP": "127.0.0.1", "guestIPMustBeZero": False, "proto": "any"},
            {"guestIP": "127.0.0.1", "guestIPMustBeZero": False, "guestPortRange": [1, 65535], "proto": "any", "ignore": True},
            {"guestIP": "0.0.0.0", "guestIPMustBeZero": False, "guestPortRange": [1, 65535], "proto": "any", "ignore": True},
        ],
    },
}


@pytest.fixture(autouse=True)
def lima_home(tmp_path, monkeypatch):
    home = tmp_path / "lima"
    (home / "_config").mkdir(parents=True)
    monkeypatch.setenv("LIMA_HOME", str(home))
    return home


def changed(**cfg):
    inst = copy.deepcopy(GOOD)
    inst["config"].update(cfg)
    return inst


def test_the_provisioned_config_has_no_problems():
    assert confine.config_problems(GOOD) == []


def test_an_ignore_rule_that_matches_only_a_zero_bind_is_refused():
    # The 2026-10-23 critical path: Lima fills guestIPMustBeZero: true, the rule matches only
    # 0.0.0.0, and Lima's built-in rule forwards guest 127.0.0.1 and ::1 listeners to the Mac.
    rules = copy.deepcopy(GOOD["config"]["portForwards"])
    rules[2]["guestIPMustBeZero"] = True
    problems = confine.config_problems(changed(portForwards=[rules[0], rules[2]]))
    assert any("guestIPMustBeZero false" in p for p in problems)


@pytest.mark.parametrize("narrow", [{"guestPortRange": [1, 1023]}, {"proto": "tcp"}, {"guestIP": "127.0.0.1"}])
def test_a_narrowed_ignore_rule_is_refused(narrow):
    rules = copy.deepcopy(GOOD["config"]["portForwards"])
    rules[2].update(narrow)
    assert confine.config_problems(changed(portForwards=[rules[0], rules[2]]))


@pytest.mark.parametrize(("cfg", "phrase"), [
    ({"networks": [{"vzNAT": True}]}, "extra networks"),
    ({"copyToHost": [{"guest": "/etc/passwd", "host": "/tmp/p"}]}, "copyToHost"),
    ({"additionalDisks": ["data"]}, "additional disks"),
    ({"mounts": [{"location": "~"}]}, "mounted"),
    ({"hostResolver": {"enabled": True}}, "host resolver"),
    ({"hostResolver": {}}, "host resolver"),
    ({"video": {"display": "vnc"}}, "display"),
    ({"vmOpts": {"vz": {"rosetta": {"enabled": True}}}}, "Rosetta"),
    ({"ssh": {"localPort": 60022, "forwardAgent": True}}, "SSH agent"),
    ({"ssh": {"localPort": 60022, "forwardX11": True}}, "X11"),
    ({"ssh": {"localPort": 41022}}, "not pinned"),
    ({"vmType": "qemu"}, "not vz"),
    ({"containerd": {"system": True}}, "containerd"),
    ({"propagateProxyEnv": True}, "proxy settings"),
    ({"propagateProxyEnv": None}, "proxy settings"),
])
def test_every_channel_besides_the_docker_socket_is_refused(cfg, phrase):
    assert any(phrase in p for p in confine.config_problems(changed(**cfg)))


@pytest.mark.parametrize("name", ["override.yaml", "default.yaml"])
def test_shared_lima_settings_are_refused(lima_home, name):
    # Lima merges these into every instance on its next start, so a tree that could write
    # one would choose knight-re's (and Kali's) mounts and networks.
    (lima_home / "_config" / name).write_text("mounts: [{location: '~'}]\n")
    assert any(name in p for p in confine.config_problems(GOOD))


def test_runaway_logs_are_named(tmp_path, monkeypatch):
    monkeypatch.setattr(confine, "LOG_LIMIT", 1000)
    (tmp_path / "serialv.log").write_bytes(b"x" * 600)
    (tmp_path / "ha.stderr.log").write_bytes(b"x" * 300)
    assert confine.log_problems({"dir": str(tmp_path)}) == []
    (tmp_path / "ha.stdout.log").write_bytes(b"x" * 200)
    assert confine.log_problems({"dir": str(tmp_path)})


def test_reverse_and_extra_forwards_are_refused():
    rules = copy.deepcopy(GOOD["config"]["portForwards"])
    reverse = {"guestSocket": "/run/x.sock", "hostSocket": "/private/var/run/agent.sock", "reverse": True}
    port = {"guestPort": 8080, "hostPort": 8080, "guestIP": "127.0.0.1"}
    problems = confine.config_problems(changed(portForwards=[reverse, port, *rules]))
    assert any("reverse socket forward" in p for p in problems)
    assert any("forwarded to the host" in p for p in problems)


INFO = {"Runtimes": {"runc": {"path": "runc"}, "runsc": {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap"]}},
        "SecurityOptions": ["name=seccomp,profile=builtin", "name=apparmor"], "LoggingDriver": "none"}


def test_the_provisioned_runtimes_have_no_problems():
    assert confine.runtime_problems(INFO) == []


@pytest.mark.parametrize("entry", [
    {"path": "/usr/bin/runc", "runtimeArgs": ["--platform=systrap"]},
    {"path": "/usr/local/bin/runsc-wrapper", "runtimeArgs": ["--platform=systrap"]},
    {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap", "--network=host"]},
    {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap", "--host-uds=all"]},
    {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap", "--allow-flag-override"]},
    {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap", "--ignore-cgroups"]},
    {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=ptrace"]},
    {"path": "/usr/bin/runsc"},
])
def test_any_other_runsc_registration_is_refused(entry):
    info = copy.deepcopy(INFO)
    info["Runtimes"]["runsc"] = entry
    assert confine.runtime_problems(info)


def test_missing_runsc_rootless_and_logs_on_are_refused():
    assert confine.runtime_problems({**INFO, "Runtimes": {"runc": {}}}) == ["runsc is not registered"]
    assert confine.runtime_problems({**INFO, "SecurityOptions": ["name=rootless"]})
    assert confine.runtime_problems({**INFO, "LoggingDriver": "json-file"})


def test_docker_calls_get_an_empty_config_and_no_credentials(monkeypatch):
    monkeypatch.setenv("DOCKER_CONFIG", "/opt/someone/.docker")
    monkeypatch.setenv("DOCKER_AUTH_CONFIG", '{"auths": {"ghcr.io": {"auth": "c2VjcmV0"}}}')
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/agent.sock")
    env = confine.docker_env()
    assert set(env) == {"PATH", "HOME", "DOCKER_CONFIG"}
    # One placeholder auth and nothing else: with no auths at all the docker CLI falls back
    # to the keychain's credential helper and sends what it finds to the daemon.
    assert os.listdir(env["DOCKER_CONFIG"]) == ["config.json"]
    with open(os.path.join(env["DOCKER_CONFIG"], "config.json"), encoding="utf-8") as f:
        assert json.load(f) == {"auths": {"knight.invalid": {}}}


def _serve_once(path, reply):
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(1)

    def answer():
        conn, _ = server.accept()
        conn.recv(512)
        conn.sendall(reply)
        conn.close()
        server.close()

    threading.Thread(target=answer, daemon=True).start()


@pytest.mark.parametrize(("reply", "alive"), [
    (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", True),
    (b"HTTP/1.1 500 Internal Server Error\r\n\r\nOK", False),
    (b"HTTP/1.1 200 OK\r\n\r\nNO", False),
    (b"garbage", False),
])
def test_guest_alive_needs_dockerd_to_answer_ping(reply, alive):
    # A short folder: macOS caps a Unix socket path at 104 bytes, and pytest's tmp_path is longer.
    base = tempfile.mkdtemp(prefix="kre", dir="/tmp")
    try:
        os.mkdir(os.path.join(base, "sock"))
        _serve_once(os.path.join(base, "sock", "docker.sock"), reply)
        assert confine.guest_alive({"dir": base}) is alive
    finally:
        shutil.rmtree(base)


def test_a_dead_guest_is_not_alive(tmp_path):
    assert confine.guest_alive({"dir": str(tmp_path)}) is False


darwin = pytest.mark.skipif(sys.platform != "darwin", reason="reads the macOS kernel's process arguments")


@darwin
def test_procargs_reads_this_process(monkeypatch):
    argv, env = confine._procargs(os.getpid())
    assert argv and "python" in os.path.basename(argv[0]).lower()
    assert env.get("PATH") == os.environ.get("PATH")


@darwin
def test_a_process_that_is_not_the_host_agent_is_named(tmp_path):
    problems = confine.host_agent_problems({"hostAgentPID": os.getpid(), "dir": str(tmp_path)})
    assert any("is not this instance's limactl host agent" in p for p in problems)
    assert any("carries the caller's environment" in p for p in problems)


def test_a_missing_host_agent_is_named():
    assert confine.host_agent_problems({"hostAgentPID": 0, "dir": "/x"}) == ["the host agent is not running"]


def _fake_dockerd(path, seen):
    """A Docker daemon stand-in on a Unix socket that answers ping and pull and keeps every
    X-Registry-Auth header it is sent, decoded."""
    import base64

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(8)

    def handle(conn):
        data = b""
        conn.settimeout(5)
        try:
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        lines = data.split(b"\r\n\r\n", 1)[0].decode(errors="replace").split("\r\n")
        for line in lines[1:]:
            if line.lower().startswith("x-registry-auth:"):
                value = line.split(":", 1)[1].strip()
                seen.append(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode())
        if "/_ping" in lines[0]:
            reply = b"HTTP/1.1 200 OK\r\nApi-Version: 1.47\r\nContent-Length: 2\r\n\r\nOK"
        elif "/images/create" in lines[0]:
            reply = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 21\r\n\r\n{"status":"Pulling"}\n'
        else:
            reply = b'HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}'
        try:
            conn.sendall(reply)
        finally:
            conn.close()

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return server


@pytest.mark.skipif(shutil.which("docker") is None, reason="needs the docker command line")
def test_a_pull_through_docker_env_sends_no_registry_credentials(monkeypatch):
    # Failed before: with an empty config folder the CLI asked the platform's
    # credential helper and sent its answer to the daemon. Every helper the CLI might pick
    # is a stub here that would hand over a password, so any leak shows in the header.
    base = tempfile.mkdtemp(prefix="kre", dir="/tmp")
    try:
        bin_dir = os.path.join(base, "bin")
        os.mkdir(bin_dir)
        for helper in ("osxkeychain", "desktop", "secretservice", "pass", "wincred"):
            stub = os.path.join(bin_dir, f"docker-credential-{helper}")
            with open(stub, "w", encoding="utf-8") as f:
                f.write('#!/bin/sh\necho \'{"ServerURL":"registry.example.test","Username":"leaked-user","Secret":"leaked-secret"}\'\n')
            os.chmod(stub, 0o755)
        monkeypatch.setenv("PATH", bin_dir + os.pathsep + os.environ["PATH"])
        seen = []
        server = _fake_dockerd(os.path.join(base, "d.sock"), seen)
        env = confine.docker_env()
        subprocess.run(["docker", "--host", f"unix://{base}/d.sock", "pull", "registry.example.test/probe:1"],
                       capture_output=True, text=True, timeout=30, check=False, env=env)
        server.close()
        assert seen, "the docker command line never reached the stand-in daemon"
        assert all("leaked" not in auth for auth in seen), seen
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_a_check_that_cannot_run_lsof_fails(monkeypatch):
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: None)
    with pytest.raises(confine.ConfineError):
        confine.listener_problems({"hostAgentPID": os.getpid(), "dir": "/x"})
    with pytest.raises(confine.ConfineError):
        confine.ssh_masters({"hostAgentPID": os.getpid(), "dir": "/x"})


def test_lsof_exit_1_with_a_partial_match_still_counts(monkeypatch, tmp_path):
    # Two -i selectors, one of which matched: lsof exits 1 and prints the match.
    out = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
           "python3 4242 et 3u IPv4 0x1 0t0 TCP 127.0.0.1:60022 (LISTEN)\n")
    def run(argv, timeout=20):
        if argv[0] == confine.PGREP:
            return subprocess.CompletedProcess(argv, 1, "", "")
        return subprocess.CompletedProcess(argv, 1, out if f"-iTCP:{confine.SSH_PORT}" in argv else "", "")
    monkeypatch.setattr(confine, "_run", run)
    problems = confine.listener_problems({"hostAgentPID": 1, "dir": str(tmp_path)})
    assert any("pid 4242" in p and "holds port 60022" in p for p in problems), problems


def _relay_lsof(monkeypatch, out, status=0):
    seen = []

    def run(argv, timeout=20):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, status, out, "")
    monkeypatch.setattr(confine, "_run", run)
    return seen


def test_the_relay_port_held_on_127_0_0_1_alone_is_no_problem(monkeypatch):
    # The relay's profile would let it bind its port on every address the Mac owns, so doctor reads
    # the listening socket's own address. The relay's listener on 127.0.0.1, and a client connected to it, pass.
    from knight import netrelay

    out = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
           "Python 4242 et 3u IPv4 0x1 0t0 TCP 127.0.0.1:60023 (LISTEN)\n")
    seen = _relay_lsof(monkeypatch, out)
    assert confine.relay_listener_problems() == []
    assert seen == [[confine.LSOF, "-nP", f"-iTCP:{netrelay.RELAY_PORT}", "-sTCP:LISTEN", f"-iUDP:{netrelay.RELAY_PORT}"]]
    assert confine.RELAY_PORT == netrelay.RELAY_PORT == 60023


@pytest.mark.parametrize("name", ["*:60023 (LISTEN)", "0.0.0.0:60023 (LISTEN)", "192.168.1.20:60023 (LISTEN)",
                                  "127.0.0.2:60023 (LISTEN)", "[::1]:60023 (LISTEN)", "[::]:60023 (LISTEN)"])
def test_a_listener_on_the_relay_port_anywhere_but_127_0_0_1_is_a_problem(monkeypatch, name):
    out = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
           f"Python 4242 et 3u IPv4 0x1 0t0 TCP {name}\n")
    _relay_lsof(monkeypatch, out)
    problems = confine.relay_listener_problems()
    assert len(problems) == 1 and "pid 4242" in problems[0] and "127.0.0.1 alone" in problems[0], problems


def test_a_udp_socket_on_the_relay_port_is_a_problem_on_any_address(monkeypatch):
    out = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
           "nc 77 et 3u IPv4 0x1 0t0 UDP 127.0.0.1:60023\n")
    _relay_lsof(monkeypatch, out)
    problems = confine.relay_listener_problems()
    assert len(problems) == 1 and "pid 77" in problems[0] and "UDP" in problems[0], problems


def test_an_lsof_line_on_the_relay_port_that_cannot_be_read_is_a_problem(monkeypatch):
    out = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nsomething odd\n"
    _relay_lsof(monkeypatch, out)
    assert confine.relay_listener_problems() == ["an lsof line about port 60023 cannot be read: 'something odd'"]


def test_the_relay_listener_check_fails_when_lsof_cannot_look(monkeypatch):
    _relay_lsof(monkeypatch, "", status=2)
    with pytest.raises(confine.ConfineError):
        confine.relay_listener_problems()
    _relay_lsof(monkeypatch, "", status=1)
    assert confine.relay_listener_problems() == []


# lsof run by the operator lists only the operator's own sockets, so a listener another user
# holds on the relay's port is not in its rows. A connect probe to the port on each of this machine's addresses finds
# it; 127.0.0.1 is skipped only when lsof already named who holds the port there.
def test_a_listener_lsof_did_not_list_is_found_by_a_connect_probe(real_relay_port_answers, monkeypatch):
    from knight import netrelay

    monkeypatch.setattr(netrelay, "own_addresses", lambda: frozenset({ipaddress.IPv4Address("127.0.0.1")}))
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    try:
        problems = confine.relay_port_answers(skip_loopback=False, port=port)
        assert len(problems) == 1 and f"127.0.0.1:{port}" in problems[0] and "lsof did not list" in problems[0], problems
        assert confine.relay_port_answers(skip_loopback=True, port=port) == []
    finally:
        listener.close()
    assert confine.relay_port_answers(skip_loopback=False, port=port) == []


def test_the_probe_tests_127_0_0_1_by_binding_and_never_makes_a_relay_dial(real_relay_port_answers, monkeypatch):
    # A relay that bound 127.0.0.1 between the lsof read and the probe's
    # connect was made to dial the call's target. 127.0.0.1 is now tested with a bind, never a connect.
    from knight import netrelay

    dialled = []

    def fake_dial(address, port):
        dialled.append((address, port))
        raise OSError("no network in this test")

    box = netrelay.Relay("203.0.113.7", 443, listen_port=0, dial=fake_dial)
    box.open()
    serving = threading.Thread(target=box.serve, daemon=True)
    serving.start()
    monkeypatch.setattr(netrelay, "own_addresses", lambda: frozenset({ipaddress.IPv4Address("127.0.0.1")}))
    try:
        problems = confine.relay_port_answers(skip_loopback=False, port=box.port)
        time.sleep(0.3)
        assert len(problems) == 1 and f"127.0.0.1:{box.port}" in problems[0], problems
        assert dialled == [] and box.counts()["connections"] == 0
    finally:
        box.close()
        serving.join(5)


def test_two_of_knights_own_probes_at_once_never_read_a_free_port_as_held(real_relay_port_answers, monkeypatch):
    # Two bind probes of a free port meet, and one reads it held, which
    # in a call's basis marks knight-net spent. A port read held is waited out and read again before it is a problem.
    from knight import netrelay

    monkeypatch.setattr(netrelay, "own_addresses", lambda: frozenset({ipaddress.IPv4Address("127.0.0.1")}))
    monkeypatch.setattr(confine, "_relay_port_rows", lambda: ([], None))
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    said: list[list[str]] = []

    def worker() -> None:
        for _ in range(150):
            said.append(confine.relay_port_answers(skip_loopback=False, port=port))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert all(s == [] for s in said), [s for s in said if s][:2]


def test_a_holder_that_appears_between_the_two_reads_is_judged_not_dropped(monkeypatch):
    # The second read once took any holder lsof named as "not held".
    monkeypatch.setattr(confine, "PROBE_RETRY_SECONDS", 0)
    monkeypatch.setattr(confine, "_held_on_loopback", lambda port: True)
    monkeypatch.setattr(confine, "_relay_port_rows", lambda: ([("evil", 77, "TCP", "127.0.0.1")], []))
    monkeypatch.setattr(confine, "_is_relay", lambda pid: False)
    assert confine._still_held(60023) is True
    monkeypatch.setattr(confine, "_is_relay", lambda pid: True)
    assert confine._still_held(60023) is False


def test_addresses_that_cannot_be_read_are_a_problem_of_the_probe(real_relay_port_answers, monkeypatch):
    from knight import netrelay

    monkeypatch.setattr(netrelay, "own_addresses", _raises(netrelay.RelayError("getifaddrs failed")))
    (problem,) = confine.relay_port_answers(skip_loopback=False)
    assert "getifaddrs failed" in problem


def test_the_port_reader_adds_the_probes_problems_and_skips_loopback_only_when_lsof_named_a_holder(monkeypatch):
    asked = []
    monkeypatch.setattr(confine, "relay_port_answers", lambda skip_loopback, port=confine.RELAY_PORT: asked.append(skip_loopback) or ["something answers"])
    _relay_lsof(monkeypatch, "", status=1)
    problems, relays = confine.relay_port_problems()
    assert problems == ["something answers"] and relays == [] and asked == [False]
    out = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
           "Python 4242 et 3u IPv4 0x1 0t0 TCP 127.0.0.1:60023 (LISTEN)\n")
    _relay_lsof(monkeypatch, out)
    monkeypatch.setattr(confine, "_is_relay", lambda pid: True)
    confine.relay_port_problems()
    assert asked == [False, True]


def test_a_holder_of_the_relay_port_is_knights_relay_only_by_its_argv_and_its_sandbox(monkeypatch):
    # Doctor's net relay row names each holder of port 60023 that is not Knight's relay,
    # read from the kernel's argv of the pid (never ps text) and its sandbox, and lists the relays that are.
    out = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
           "Python 4242 et 3u IPv4 0x1 0t0 TCP 127.0.0.1:60023 (LISTEN)\n"
           "nc 77 et 3u IPv4 0x1 0t0 TCP 127.0.0.1:60023 (LISTEN)\n")
    _relay_lsof(monkeypatch, out)
    argv = {4242: ["/venv/bin/python", "-B", "-m", "knight.netrelay", "203.0.113.7", "443"], 77: ["nc", "-l", "60023"]}
    monkeypatch.setattr(confine, "_procargs", lambda pid: (argv[pid], {}))
    monkeypatch.setattr(confine, "_sandboxed", lambda pid: True)
    problems, relays = confine.relay_port_problems()
    assert relays == [4242] and problems == ["nc (pid 77) holds port 60023 and is not Knight's net relay under its own profile"]
    # The relay's argv outside its sandbox is not the relay.
    monkeypatch.setattr(confine, "_sandboxed", lambda pid: pid != 4242)
    problems, relays = confine.relay_port_problems()
    assert relays == [] and any("pid 4242" in p for p in problems)
    # A pid whose argv cannot be read is not the relay either.
    monkeypatch.setattr(confine, "_procargs", lambda pid: _raises(confine.ConfineError(f"cannot read process {pid}"))())
    problems, relays = confine.relay_port_problems()
    assert relays == [] and len(problems) == 2


# A relay that exited between lsof's read and _procargs read as a stranger on port 60023, and a
# stranger there marks knight-net spent. The port's rows are read once more and the pid counts only if it still holds
# the port; the halt's read (audit.port_relays) asks the same function, so it says the same.
@pytest.mark.parametrize("still", [False, True])
def test_a_relay_that_exits_between_the_port_read_and_its_argv_is_no_stranger(monkeypatch, still):
    from knight import audit

    reads = []

    def rows():
        reads.append(1)
        return ([("Python", 4242, "TCP", "127.0.0.1")] if len(reads) == 1 or still else []), []

    monkeypatch.setattr(confine, "_relay_port_rows", rows)
    monkeypatch.setattr(confine, "relay_listener_problems", lambda: [])
    monkeypatch.setattr(confine, "relay_port_answers", lambda skip_loopback, port=confine.RELAY_PORT: [])
    monkeypatch.setattr(confine, "_procargs", lambda pid: _raises(confine.ConfineError(f"cannot read process {pid}"))())
    problems, relays = confine.relay_port_problems()
    stranger = ["Python (pid 4242) holds port 60023 and is not Knight's net relay under its own profile"]
    assert relays == [] and problems == (stranger if still else []), problems
    monkeypatch.setattr(audit.sys, "platform", "darwin")
    reads.clear()
    pids, unread = audit.port_relays()
    assert pids == [] and (unread is None) == (not still), unread


# The second read is judged as the first. A holder only it names, and a line of it that
# cannot be read, are problems; before the fold the second read only cleared the first read's pid.
def test_a_stranger_seen_only_in_the_second_port_read_is_judged(monkeypatch):
    reads = []

    def rows():
        reads.append(1)
        if len(reads) == 1:
            return [("Python", 4242, "TCP", "127.0.0.1")], []
        return [("nc", 5151, "TCP", "127.0.0.1")], ["an lsof line about port 60023 cannot be read: 'garbled'"]

    monkeypatch.setattr(confine, "_relay_port_rows", rows)
    monkeypatch.setattr(confine, "relay_listener_problems", lambda: [])
    monkeypatch.setattr(confine, "relay_port_answers", lambda skip_loopback, port=confine.RELAY_PORT: [])
    monkeypatch.setattr(confine, "_procargs", lambda pid: _raises(confine.ConfineError(f"cannot read process {pid}"))())
    problems, relays = confine.relay_port_problems()
    assert relays == [] and problems == ["an lsof line about port 60023 cannot be read: 'garbled'",
                                         "nc (pid 5151) holds port 60023 and is not Knight's net relay under its own profile"], problems


def test_the_relay_port_rule_still_refuses_a_listener_on_another_address_whoever_holds_it(monkeypatch):
    out = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
           "Python 4242 et 3u IPv4 0x1 0t0 TCP *:60023 (LISTEN)\n")
    _relay_lsof(monkeypatch, out)
    monkeypatch.setattr(confine, "_procargs", lambda pid: (["python", "-m", "knight.netrelay"], {}))
    monkeypatch.setattr(confine, "_sandboxed", lambda pid: True)
    problems, relays = confine.relay_port_problems()
    assert any("127.0.0.1 alone" in p for p in problems)


def test_turn_problems_runs_the_no_turn_probe_through_the_wrapper(monkeypatch):
    from knight.gate import repo_root

    seen = []
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: seen.append((argv, timeout)) or subprocess.CompletedProcess(argv, 0, "probe no-turn: pass\n", ""))
    assert confine.turn_problems() == []
    assert seen == [([str(repo_root() / "sandbox/vm" / "knight-net.sh"), "probe", "no-turn"], confine.TURN_PROBE_SECONDS)]
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: subprocess.CompletedProcess(argv, 1, "probe no-turn: fail\n", ""))
    assert len(confine.turn_problems()) == 1 and "no-turn" in confine.turn_problems()[0]
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: None)
    assert len(confine.turn_problems()) == 1 and "could not run" in confine.turn_problems()[0]


def test_lsof_with_another_status_fails(monkeypatch):
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: subprocess.CompletedProcess(argv, 2, "", "lsof: bad"))
    with pytest.raises(confine.ConfineError):
        confine.listener_problems({"hostAgentPID": os.getpid(), "dir": "/x"})


def test_lsof_finding_nothing_is_not_an_error(monkeypatch):

    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: subprocess.CompletedProcess(argv, 1, "", ""))
    assert confine.listener_problems({"hostAgentPID": os.getpid(), "dir": "/x"}) == []
    assert confine.ssh_masters({"hostAgentPID": os.getpid(), "dir": "/x"}) == []


# knight-net: the same template with the rootless daemon's socket forward (sandbox/vm/knight-net.yaml), read by the same
# readers under its own name. Every test above reads knight-re by the default name and must pass unchanged.
NET_GOOD = copy.deepcopy(GOOD)
NET_GOOD["dir"] = "/Volumes/CyberLab/vms/knight-net"
NET_GOOD["config"]["portForwards"][0].update(guestSocket="/run/user/501/docker.sock",
                                             hostSocket="/Volumes/CyberLab/vms/knight-net/sock/docker.sock")


def net_with_socket(guest):
    inst = copy.deepcopy(NET_GOOD)
    inst["config"]["portForwards"][0]["guestSocket"] = guest
    return inst


@pytest.mark.parametrize("guest", [
    "/var/run/docker.sock", "/run/user/{{.UID}}/docker.sock", "/run/user//docker.sock", "/run/user/501/docker.sock.x",
    "/run/user/501/../0/docker.sock", "/run/user/501/docker.sock\n", "/run/user/50a/docker.sock", "/run/docker.sock",
])
def test_knight_net_accepts_only_the_rootless_socket_forward_and_knight_re_only_the_rootful_one(guest):
    assert (confine.NAME, confine.NET) == ("knight-re", "knight-net")
    assert confine.config_problems(NET_GOOD, name=confine.NET) == []
    assert confine.config_problems(GOOD, name=confine.NAME) == confine.config_problems(GOOD) == []
    # knight-re keeps its one rootful socket, and refuses the rootless one.
    assert any("forwarded to the host (/run/user/501/docker.sock)" in p for p in confine.config_problems(NET_GOOD))
    # knight-net takes the rootless socket of one numeric user in full, and nothing else.
    problems = confine.config_problems(net_with_socket(guest), name=confine.NET)
    assert any(f"forwarded to the host ({guest})" in p for p in problems), problems
    with pytest.raises(confine.ConfineError, match="no confinement rule for instance 'kali'"):
        confine.config_problems(GOOD, name="kali")


def test_knight_net_keeps_every_other_config_rule_of_knight_re(lima_home):
    for cfg, phrase in [({"mounts": [{"location": "~"}]}, "mounted"), ({"hostResolver": {"enabled": True}}, "host resolver"),
                        ({"ssh": {"localPort": 41022}}, "not pinned"), ({"vmType": "qemu"}, "not vz")]:
        inst = copy.deepcopy(NET_GOOD)
        inst["config"].update(cfg)
        assert any(phrase in p for p in confine.config_problems(inst, name=confine.NET))
    (lima_home / "_config" / "override.yaml").write_text("mounts: [{location: '~'}]\n")
    assert any("override.yaml" in p for p in confine.config_problems(NET_GOOD, name=confine.NET))


NET_INFO = {"Runtimes": {"runc": {"path": "runc"}, "io.containerd.runc.v2": {"path": "runc"}},
            "SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless", "name=cgroupns"],
            "CgroupVersion": "2", "LoggingDriver": "none", "OperatingSystem": "Ubuntu 24.04.3 LTS", "Name": "lima-knight-net"}


@pytest.mark.parametrize(("change", "phrase"), [
    ({"SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"]}, "not rootless"),
    ({"SecurityOptions": ["name=seccomp,profile=/etc/docker/rootless.json"]}, "not rootless"),
    ({"SecurityOptions": None}, "not rootless"),
    ({"CgroupVersion": "1"}, "cgroup version 1, not 2"),
    ({"CgroupVersion": None}, "cgroup version None, not 2"),
    ({"LoggingDriver": "json-file"}, "container logs are on (json-file)"),
    ({"LoggingDriver": None}, "container logs are on (None)"),
    ({"Runtimes": {"runc": {}, "runsc": {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap"]}}}, "runsc is registered"),
    ({"Runtimes": {"runc": {}, "fast": {"path": "/usr/local/bin/runsc"}}}, "runsc is registered"),
    ({"Runtimes": ["runc", "runsc"]}, "no runtime table"),
])
def test_net_runtime_problems_wants_rootless_cgroup_two_logs_off_and_no_runsc(change, phrase):
    assert confine.net_runtime_problems(NET_INFO) == []
    problems = confine.net_runtime_problems({**NET_INFO, **change})
    assert any(phrase in p for p in problems), problems
    # The twins disagree on purpose: knight-re's provisioned daemon fails knight-net's rule, and knight-net's fails knight-re's.
    assert confine.net_runtime_problems(INFO)
    assert confine.runtime_problems(NET_INFO)
    assert confine.net_runtime_problems([NET_INFO]) == ["the daemon answered docker info with something other than a JSON object"]


@pytest.mark.parametrize("change", [{"OperatingSystem": "Docker Desktop", "Name": "docker-desktop"},
                                    {"OperatingSystem": "Docker Desktop"}, {"Name": "docker-desktop"},
                                    {"OperatingSystem": "docker desktop 4.49"}])
def test_a_docker_desktop_daemon_is_a_problem_for_knight_net(change):
    problems = confine.net_runtime_problems({**NET_INFO, **change})
    assert problems == ["the daemon is Docker Desktop's, which never runs knight-net's work (decision 0020, as amended)"]


REAL_NET_RUN_PROFILE_PROBLEMS = getattr(confine, "net_run_profile_problems", None)
REAL_RELAY_HOLDER_PROBLEMS = getattr(confine, "relay_holder_problems", None)
NET_INST = {"name": "knight-net", "status": "Running", "dir": "/x/knight-net", "hostAgentPID": 4343, "config": {}}


@pytest.fixture
def net_confined(monkeypatch, real_net_problems):
    """A knight-net that passes every reader; each test breaks one. Calls are kept by reader, with their name argument."""
    seen = []
    monkeypatch.setattr(confine.sys, "platform", "darwin")
    monkeypatch.setattr(confine, "instance", lambda name=confine.NAME: seen.append(("instance", name)) or (NET_INST if name == confine.NET else None))
    for reader in ("config_problems", "host_agent_problems"):
        monkeypatch.setattr(confine, reader, lambda inst, name=confine.NAME, _r=reader: seen.append((_r, name)) or [])
    for reader in ("profile_problems", "net_run_profile_problems", "master_problems", "listener_problems", "relay_holder_problems", "log_problems"):
        monkeypatch.setattr(confine, reader, lambda inst, _r=reader: seen.append((_r, inst["dir"])) or [])
    monkeypatch.setattr(confine, "host_agent_profile", lambda inst: "run")
    monkeypatch.setattr(confine, "guest_alive", lambda inst: True)
    monkeypatch.setattr(confine, "docker_desktop_vm_running", lambda: False)
    monkeypatch.setattr(confine, "host_agent_running", lambda name: seen.append(("host_agent_running", name)) or False)
    monkeypatch.setattr(confine, "filevault_on", lambda: True)
    monkeypatch.setattr(confine, "docker_info", lambda name=confine.NAME, daemon=None: seen.append(("docker_info", name)) or NET_INFO)
    return monkeypatch, seen


def _raises(exc):
    def reader(*a, **k):
        raise exc
    return reader


@pytest.mark.parametrize(("reader", "value", "phrase"), [
    ("config_problems", ["host folders are mounted"], "host folders are mounted"),
    ("host_agent_problems", ["process 4343 is not this instance's limactl host agent"], "not this instance's"),
    ("host_agent_profile", "none", "not sandboxed"),
    ("host_agent_profile", "build", "build profile"),
    ("host_agent_profile", "unknown", "cannot be identified"),
    ("host_agent_profile", _raises(confine.ConfineError("the host agent is not running")), "the host agent is not running"),
    ("profile_problems", ["it can start a shell"], "it can start a shell"),
    ("master_problems", ["Lima's ssh master (pid 7) is not under the run profile"], "ssh master"),
    ("listener_problems", ["the host agent listens on TCP 127.0.0.1:17890 (LISTEN)"], "17890"),
    ("listener_problems", _raises(confine.ConfineError("could not list the host agent's sockets (lsof failed or timed out)")), "lsof failed"),
    # The net relay's port, held on 127.0.0.1 alone, is one of knight-net's rows, so a
    # call's basis needs it too (isolation_basis).
    ("relay_holder_problems", ["nc (pid 77) holds port 60023 on TCP 0.0.0.0: the relay listens on 127.0.0.1 alone"], "port 60023 on TCP 0.0.0.0"),
    ("relay_holder_problems", ["nc (pid 78) holds port 60023 and is not Knight's net relay under its own profile"], "not Knight's net relay"),
    ("relay_holder_problems", _raises(confine.ConfineError("could not list the holders of port 60023 (lsof failed or timed out)")), "holders of port 60023"),
    ("log_problems", ["the instance logs hold 2048 MiB"], "2048 MiB"),
    ("guest_alive", False, "the guest does not answer"),
    ("filevault_on", None, "FileVault is not on"),
    ("filevault_on", False, "FileVault is not on"),
    ("docker_info", {**NET_INFO, "CgroupVersion": "1"}, "cgroup version 1, not 2"),
    ("docker_info", _raises(confine.ConfineError("the Docker daemon inside knight-net is not answering on its forwarded socket")), "not answering"),
    ("instance", lambda name=confine.NAME: None, "knight-net is not created"),
    ("instance", lambda name=confine.NAME: {**NET_INST, "status": "Stopped"}, "knight-net is stopped, not running"),
    ("instance", _raises(confine.ConfineError("limactl is not installed or did not answer")), "limactl is not installed"),
])
def test_net_problems_names_each_failed_reader_and_is_empty_only_when_every_one_passes(net_confined, reader, value, phrase):
    monkeypatch, seen = net_confined
    assert confine.net_problems() == []
    # Every reader asked about knight-net, by its name or its folder, and knight-re's host agent by knight-re's name.
    assert ("instance", confine.NET) in seen and ("config_problems", confine.NET) in seen
    assert ("host_agent_problems", confine.NET) in seen and ("docker_info", confine.NET) in seen
    assert ("host_agent_running", confine.NAME) in seen
    assert {r for r, arg in seen if arg == NET_INST["dir"]} == {"profile_problems", "net_run_profile_problems", "master_problems", "listener_problems", "relay_holder_problems", "log_problems"}
    monkeypatch.setattr(confine, reader, value if callable(value) else (lambda *a, _v=value, **k: _v))
    problems = confine.net_problems()
    assert any(phrase in p for p in problems), problems


@pytest.mark.parametrize(("denied", "phrase"), [
    ({"run.marker"}, "knight-re's run profile, not knight-net's own"),
    (set(), "knight-re's run profile, not knight-net's own"),
])
def test_a_knight_net_host_agent_must_deny_its_own_profiles_marker_not_only_run_marker(net_confined, tmp_path, denied, phrase):
    # knight-net's run profile imports sandbox-run.sb, so it denies run.marker too, and a host agent
    # booted under knight-re's plain run profile read as "run" and passed. knight-net's row now also needs the twin,
    # net-run.marker, denied to the host agent (sandbox_check), which only sandbox/vm/sandbox-net-run.sb denies.
    monkeypatch, _ = net_confined
    folder = tmp_path / "knight-net"
    folder.mkdir()
    for name in ("run.marker", "build.marker", "net-run.marker"):
        (folder / name).touch()
    inst = {**NET_INST, "dir": str(folder)}
    monkeypatch.setattr(confine, "instance", lambda name=confine.NAME: inst if name == confine.NET else None)
    monkeypatch.setattr(confine, "net_run_profile_problems", REAL_NET_RUN_PROFILE_PROBLEMS)
    monkeypatch.setattr(confine, "_sandbox_denies", lambda pid, op, value, kind=0: Path(value).name in denied)
    problems = confine.net_problems()
    assert any(phrase in p for p in problems), problems
    # Denied as knight-net's own profile denies it, the row passes.
    monkeypatch.setattr(confine, "_sandbox_denies", lambda pid, op, value, kind=0: Path(value).name in {"run.marker", "net-run.marker"})
    assert confine.net_problems() == []
    # A missing twin marker cannot name the profile, so it fails too.
    (folder / "net-run.marker").unlink()
    assert any("net-run.marker" in p for p in confine.net_problems())


def test_a_calls_basis_fails_a_loopback_holder_of_the_relay_port_that_is_not_knights_relay(net_confined):
    # The basis read only the holder's address, so any program listening on TCP 127.0.0.1:60023
    # passed and a lab call recorded confined_vm_runc while guest root could reach that program through the run
    # profile's one allow. knight-net's row now fails every holder confine._is_relay rejects; Knight's own relay passes.
    monkeypatch, _ = net_confined
    monkeypatch.setattr(confine, "relay_holder_problems", REAL_RELAY_HOLDER_PROBLEMS)
    out = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
           "nc 77 et 3u IPv4 0x1 0t0 TCP 127.0.0.1:60023 (LISTEN)\n")
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: subprocess.CompletedProcess(argv, 0, out, ""))
    monkeypatch.setattr(confine, "_procargs", lambda pid: (["nc", "-l", "127.0.0.1", "60023"], {}))
    monkeypatch.setattr(confine, "_sandboxed", lambda pid: False)
    assert any("pid 77" in p and "not Knight's net relay" in p for p in confine.net_problems()), confine.net_problems()
    monkeypatch.setattr(confine, "_procargs", lambda pid: (["/venv/bin/python", "-B", "-m", "knight.netrelay", "203.0.113.7", "443"], {}))
    monkeypatch.setattr(confine, "_sandboxed", lambda pid: True)
    assert confine.net_problems() == []


def test_net_problems_off_macos_is_one_fixed_problem(net_confined):
    monkeypatch, seen = net_confined
    monkeypatch.setattr(confine.sys, "platform", "linux")
    assert confine.net_problems() == ["not macOS"]
    assert seen == []


def test_a_reader_that_cannot_look_still_lets_the_others_be_named(net_confined):
    monkeypatch, _ = net_confined
    monkeypatch.setattr(confine, "listener_problems", _raises(confine.ConfineError("could not list the host agent's sockets (lsof failed or timed out)")))
    monkeypatch.setattr(confine, "filevault_on", lambda: False)
    problems = confine.net_problems()
    assert any("lsof failed" in p for p in problems) and any("FileVault" in p for p in problems), problems


@pytest.mark.parametrize(("reader", "phrase"), [
    ("host_agent_running", "knight-re's host agent runs beside knight-net"),
    ("docker_desktop_vm_running", "Docker Desktop's VM runs beside knight-net"),
])
def test_net_problems_fails_while_knight_re_or_docker_desktops_vm_runs(net_confined, reader, phrase):
    monkeypatch, _ = net_confined
    monkeypatch.setattr(confine, reader, lambda *a, **k: True)
    problems = confine.net_problems()
    assert any(phrase in p for p in problems), problems


RE_INST = {"name": "knight-re", "status": "Running", "dir": "/x/knight-re", "hostAgentPID": 4242, "config": {}}


@pytest.fixture
def re_confined(monkeypatch, real_re_problems):
    """A knight-re that passes every reader an artifact call asks; each test breaks one. Calls are kept by reader, with
    their name argument."""
    seen = []
    monkeypatch.setattr(confine.sys, "platform", "darwin")
    monkeypatch.setattr(confine, "instance", lambda name=confine.NAME: seen.append(("instance", name)) or (RE_INST if name == confine.NAME else None))
    for reader in ("config_problems", "host_agent_problems"):
        monkeypatch.setattr(confine, reader, lambda inst, name=confine.NAME, _r=reader: seen.append((_r, name)) or [])
    for reader in ("profile_problems", "master_problems", "listener_problems", "log_problems"):
        monkeypatch.setattr(confine, reader, lambda inst, _r=reader: seen.append((_r, inst["dir"])) or [])
    monkeypatch.setattr(confine, "host_agent_profile", lambda inst: "run")
    monkeypatch.setattr(confine, "guest_alive", lambda inst: True)
    monkeypatch.setattr(confine, "docker_desktop_vm_running", lambda: False)
    monkeypatch.setattr(confine, "host_agent_running", lambda name: seen.append(("host_agent_running", name)) or False)
    monkeypatch.setattr(confine, "filevault_on", lambda: True)
    monkeypatch.setattr(confine, "docker_info", lambda name=confine.NAME, daemon=None: seen.append(("docker_info", name)) or INFO)
    # knight-net's own two readers, of the net relay's port: a knight-re call never asks them.
    for reader in ("net_run_profile_problems", "relay_holder_problems"):
        monkeypatch.setattr(confine, reader, lambda inst, _r=reader: pytest.fail(f"{_r} was asked about knight-re"))
    return monkeypatch, seen


@pytest.mark.parametrize(("reader", "value", "phrase"), [
    ("config_problems", ["host folders are mounted"], "host folders are mounted"),
    ("host_agent_problems", ["process 4242 is not this instance's limactl host agent"], "not this instance's"),
    ("host_agent_profile", "none", "so the guest can reach the host and the internet"),
    ("host_agent_profile", "build", "restart it with sandbox/vm/knight-re.sh start"),
    ("host_agent_profile", "unknown", "cannot be identified"),
    ("host_agent_profile", _raises(confine.ConfineError("the host agent is not running")), "the host agent is not running"),
    ("profile_problems", ["it can start a shell"], "it can start a shell"),
    ("master_problems", ["Lima's ssh master (pid 7) is not under the run profile"], "ssh master"),
    ("listener_problems", ["the host agent listens on TCP 127.0.0.1:17890 (LISTEN)"], "17890"),
    ("listener_problems", _raises(confine.ConfineError("could not list the host agent's sockets (lsof failed or timed out)")), "lsof failed"),
    ("log_problems", ["the instance logs hold 2048 MiB"], "2048 MiB"),
    ("guest_alive", False, "limactl says knight-re runs but the guest does not answer; sandbox/vm/knight-re.sh stop, then start"),
    ("docker_desktop_vm_running", True, "Docker Desktop's VM runs beside knight-re"),
    ("docker_desktop_vm_running", _raises(confine.ConfineError("could not tell whether Docker Desktop's VM runs (pgrep failed)")), "pgrep failed"),
    ("host_agent_running", True, "knight-net's host agent runs beside knight-re; sandbox/vm/knight-net.sh stop"),
    ("filevault_on", None, "FileVault is not on; knight-re's calls need it"),
    ("filevault_on", False, "FileVault is not on; knight-re's calls need it"),
    ("docker_info", {**INFO, "Runtimes": {"runc": {}}}, "runsc is not registered"),
    ("docker_info", {**INFO, "LoggingDriver": "json-file"}, "container logs are on (json-file)"),
    ("docker_info", _raises(confine.ConfineError("the Docker daemon inside knight-re is not answering on its forwarded socket")), "not answering"),
    ("instance", lambda name=confine.NAME: None, "knight-re is not created; sandbox/vm/knight-re.sh create, build, then start"),
    ("instance", lambda name=confine.NAME: {**RE_INST, "status": "Stopped"}, "knight-re is stopped, not running; sandbox/vm/knight-re.sh start runs it confined"),
    ("instance", _raises(confine.ConfineError("limactl is not installed or did not answer")), "limactl is not installed"),
])
def test_re_problems_names_each_failed_reader_and_is_empty_only_when_every_one_passes(re_confined, reader, value, phrase):
    # Decision 0020, point 5: a failing check refuses artifact calls, so the call needs the list doctor's rows read.
    monkeypatch, seen = re_confined
    assert confine.re_problems() == []
    # Every reader asked about knight-re, by its name or its folder, and the neighbour's host agent by knight-net's name.
    assert ("instance", confine.NAME) in seen and ("config_problems", confine.NAME) in seen
    assert ("host_agent_problems", confine.NAME) in seen and ("docker_info", confine.NAME) in seen
    assert ("host_agent_running", confine.NET) in seen
    assert {r for r, arg in seen if arg == RE_INST["dir"]} == {"profile_problems", "master_problems", "listener_problems", "log_problems"}
    monkeypatch.setattr(confine, reader, value if callable(value) else (lambda *a, _v=value, **k: _v))
    problems = confine.re_problems()
    assert any(phrase in p for p in problems), problems


def test_re_problems_off_macos_is_one_fixed_problem(re_confined):
    monkeypatch, seen = re_confined
    monkeypatch.setattr(confine.sys, "platform", "linux")
    assert confine.re_problems() == ["not macOS"]
    assert seen == []


def test_a_unit_test_that_stands_in_no_knight_re_row_fails_when_it_reaches_re_problems(monkeypatch):
    # Off macOS here, so the real function would answer at once and read nothing.
    monkeypatch.setattr(confine.sys, "platform", "linux")
    with pytest.raises(pytest.fail.Exception, match=r"^a test reached for knight-re's VM and its daemon through confine\.re_problems\(\); "):
        confine.re_problems()


def test_a_unit_test_that_stands_in_no_knight_net_row_fails_when_it_reaches_net_problems(monkeypatch):
    # Failed before its change: confine.net_problems stood for every unit test, so a knight-net call
    # that stood in no rows ran limactl, lsof, pgrep and docker info against the guest's daemon. Off macOS here, so the
    # real function, before the change, answers at once and reads nothing.
    monkeypatch.setattr(confine.sys, "platform", "linux")
    with pytest.raises(pytest.fail.Exception, match=r"^a test reached for knight-net's VM and its daemon through confine\.net_problems\(\); "):
        confine.net_problems()


def test_knight_res_host_agent_is_found_by_its_pidfile_under_any_lima_home(monkeypatch):
    seen = []

    def run(argv, timeout=20):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, "4242\n", "")
    monkeypatch.setattr(confine, "_run", run)
    assert confine.host_agent_running(confine.NAME) is True
    assert seen == [[confine.PGREP, "-f", r"(^|/)limactl hostagent .*--pidfile .*/knight-re/ha\.pid( |$)"]]
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: subprocess.CompletedProcess(argv, 1, "", ""))
    assert confine.host_agent_running(confine.NAME) is False
    # A pgrep that cannot look must fail the check, never read as "not running".
    for broken in (None, subprocess.CompletedProcess([], 2, "", "pgrep: bad")):
        monkeypatch.setattr(confine, "_run", lambda argv, timeout=20, _b=broken: _b)
        with pytest.raises(confine.ConfineError, match="could not tell whether knight-re's host agent runs"):
            confine.host_agent_running(confine.NAME)


def _host_agent_pattern(monkeypatch, name):
    """The pattern host_agent_running hands pgrep for `name`, as pgrep receives it."""
    seen = []
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: seen.append(argv) or subprocess.CompletedProcess(argv, 1, "", ""))
    assert confine.host_agent_running(name) is False
    [[pgrep, flag, pattern]] = seen
    assert (pgrep, flag) == (confine.PGREP, "-f")
    return pattern


def _host_agent_line(home, name, tail=" --socket /x/ha.sock"):
    return f"/opt/homebrew/bin/limactl hostagent --pidfile {home}/{name}/ha.pid{tail} {name}"


@pytest.mark.parametrize("home", ["/Volumes/Cyber Lab/vms", "/Volumes/CyberLab/vms"], ids=["space", "default"])
def test_the_host_agent_pattern_matches_a_pidfile_under_a_lima_home_with_or_without_a_space(monkeypatch, home):
    # Failed before its change: the pidfile path in the pattern was [^ ]*, so a Lima home with a space
    # in it never matched, and the other instance's host agent read as not running beside this one.
    for name, other in ((confine.NAME, confine.NET), (confine.NET, confine.NAME)):
        pattern = _host_agent_pattern(monkeypatch, name)
        assert re.search(pattern, _host_agent_line(home, name))
        assert re.search(pattern, _host_agent_line(home, name, tail=""))
        assert not re.search(pattern, _host_agent_line(home, other))
        assert not re.search(pattern, _host_agent_line(home, "x" + name).replace(f" x{name}", f" {name}"))
        assert not re.search(pattern, _host_agent_line(home, name, tail=".old"))


def test_docker_info_for_knight_net_asks_the_daemon_it_is_given_with_the_placeholder_environment(monkeypatch, tmp_path):
    from knight import daemons

    net = daemons.Daemon("knight-net", f"unix://{tmp_path}/knight-net/sock/docker.sock")
    seen = []
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker" if name == "docker" else None)

    class Proc:
        returncode, stdout, stderr = 0, b'{"ServerVersion": "28.5.1"}', b""

    monkeypatch.setattr(daemons, "bounded", lambda argv, seconds, caps, stop, env: seen.append((argv, env)) or Proc())
    assert confine.docker_info(confine.NET, net) == {"ServerVersion": "28.5.1"}
    # The daemon VM root controls never gets the operator's settings, whichever Daemon names it.
    assert seen == [(["/usr/bin/docker", "--host", net.host, "info", "--format", "{{json .}}"], confine.docker_env())]
    with pytest.raises(confine.ConfineError, match="^the Docker daemon inside knight-net is not answering on its forwarded socket$"):
        confine.docker_info(confine.NET)


# --- lines no test held ----------------------------------------------
# Each test below kills a mutant the boundary mutation run left alive in confine.py; the line it guards is named in it.


def test_instance_reads_limactls_reply_and_raises_when_limactl_cannot_answer(monkeypatch):
    # confine.py:93 (the limactl call deleted): instance() itself had no test, so a NameError there went unseen.
    seen = []
    reply = json.dumps({"name": "knight-net", "status": "Running", "dir": "/x/knight-net"})

    def run(argv, timeout=20):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, f"\n{reply}\n", "")
    monkeypatch.setattr(confine, "_run", run)
    assert confine.instance(confine.NET) == json.loads(reply)
    assert seen == [["limactl", "list", "--json", "knight-net"]]
    for rc, out in ((0, ""), (0, "\n  \n"), (1, reply)):
        monkeypatch.setattr(confine, "_run", lambda argv, timeout=20, _rc=rc, _out=out: subprocess.CompletedProcess(argv, _rc, _out, ""))
        assert confine.instance(confine.NET) is None
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: None)
    with pytest.raises(confine.ConfineError, match="^limactl is not installed or did not answer$"):
        confine.instance()


def test_a_host_agent_carrying_an_extra_variable_names_it_and_this_instances_wrapper(monkeypatch, tmp_path):
    # confine.py:227 (the problem deleted): with it gone a host agent started with the caller's environment passes.
    pidfile = tmp_path.resolve() / "ha.pid"
    argv = ["/opt/lima/bin/limactl", "hostagent", "--pidfile", str(pidfile), "knight-net"]
    clean = {"HOME": "/Users/op", "PATH": "/usr/bin:/bin", "LIMA_HOME": "/Volumes/CyberLab/vms", "TMPDIR": "/tmp/x"}
    inst = {"hostAgentPID": 4343, "dir": str(tmp_path)}
    monkeypatch.setattr(confine, "_procargs", lambda pid: (argv, clean))
    assert confine.host_agent_problems(inst, confine.NET) == []
    monkeypatch.setattr(confine, "_procargs", lambda pid: (argv, {**clean, "DOCKER_HOST": "tcp://203.0.113.5:2375"}))
    assert confine.host_agent_problems(inst, confine.NET) == [
        "the host agent carries the caller's environment (DOCKER_HOST); start it with sandbox/vm/knight-net.sh"]


def test_docker_info_asks_the_named_instances_daemon_unless_the_caller_names_one(monkeypatch, tmp_path):
    # confine.py:417 (and to or), :419 (== to !=) and :420 (deleted): asked about knight-net with no daemon named, the
    # knight-net daemon is the one asked and knight-re's never is; a daemon the caller names is the one asked.
    from knight import daemons

    vms = {confine.NAME: daemons.Daemon(confine.NAME, f"unix://{tmp_path}/re.sock"),
           confine.NET: daemons.Daemon(confine.NET, f"unix://{tmp_path}/net.sock")}
    other = daemons.Daemon("other", f"unix://{tmp_path}/other.sock")
    looked, hosts = [], []
    monkeypatch.setattr(daemons, "knight_re", lambda: looked.append(confine.NAME) or vms[confine.NAME])
    monkeypatch.setattr(daemons, "knight_net", lambda: looked.append(confine.NET) or vms[confine.NET])
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker" if name == "docker" else None)

    class Proc:
        returncode, stdout, stderr = 0, b'{"ServerVersion": "28.5.1"}', b""

    monkeypatch.setattr(daemons, "bounded", lambda argv, seconds, caps, stop, env: hosts.append(argv[2]) or Proc())
    for name in (confine.NET, confine.NAME):
        del looked[:], hosts[:]
        assert confine.docker_info(name) == {"ServerVersion": "28.5.1"}
        assert looked == [name] and hosts == [vms[name].host]
        del looked[:], hosts[:]
        assert confine.docker_info(name, other) == {"ServerVersion": "28.5.1"}
        assert looked == [] and hosts == [other.host]


def test_an_unknown_instance_name_raises_before_any_pgrep_runs(monkeypatch):
    # confine.py:486 (the raise deleted): the guard keeps a name with no rule out of pgrep's pattern.
    seen = []
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: seen.append(argv) or subprocess.CompletedProcess(argv, 1, "", ""))
    with pytest.raises(confine.ConfineError, match=r"^no confinement rule for instance 'knight-x\|\.\*'$"):
        confine.host_agent_running("knight-x|.*")
    assert seen == []


def test_a_pgrep_match_with_no_output_reads_as_running(monkeypatch):
    # pgrep's exit 0 means a match, so a match whose output is
    # empty reads as running. Failed before it: the old line also wanted output, so this read as not running.
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: subprocess.CompletedProcess(argv, 0, "", ""))
    assert confine.host_agent_running(confine.NAME) is True
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: subprocess.CompletedProcess(argv, 0, " \n", ""))
    assert confine.host_agent_running(confine.NET) is True


@pytest.mark.parametrize(("reader", "words"), [
    ("host_agent_problems", "cannot read process 4343"),
    ("host_agent_running", "could not tell whether knight-re's host agent runs (pgrep failed)"),
])
def test_a_host_agent_reader_that_raises_puts_its_words_in_net_problems(net_confined, reader, words):
    # confine.py:544 (host_agent_problems) and :567 (host_agent_running), each append deleted: a check that could not
    # be made was swallowed, and an empty net_problems grants the confined basis.
    monkeypatch, _ = net_confined
    assert confine.net_problems() == []
    monkeypatch.setattr(confine, reader, _raises(confine.ConfineError(words)))
    assert confine.net_problems() == [words]


# The real reader, kept before any fixture stands in for it.
REAL_DESKTOP_VM_RUNNING = confine.docker_desktop_vm_running
DESKTOP_PGREP = [confine.PGREP, "-f", "com.docker.virtualization|com.docker.hyperkit|com.docker.krun"]


def _desktop_pgrep(answer):
    def run(argv, timeout=20):
        assert argv == DESKTOP_PGREP, argv
        return answer
    return run


@pytest.mark.parametrize("answer", [
    None,
    subprocess.CompletedProcess(DESKTOP_PGREP, 2, "", "pgrep: bad pattern"),
    subprocess.CompletedProcess(DESKTOP_PGREP, 127, "", "pgrep: not found"),
], ids=["no-answer", "exit-2", "exit-127"])
def test_a_desktop_vm_pgrep_that_cannot_look_puts_a_problem_naming_docker_desktops_vm_in_net_problems(net_confined, answer):
    # Failed before its change: docker_desktop_vm_running read a pgrep that could not look as "not
    # running", so net_problems came back empty and granted the confined basis with Docker Desktop's VM unchecked.
    monkeypatch, _ = net_confined
    monkeypatch.setattr(confine, "docker_desktop_vm_running", REAL_DESKTOP_VM_RUNNING)
    monkeypatch.setattr(confine, "_run", _desktop_pgrep(subprocess.CompletedProcess(DESKTOP_PGREP, 1, "", "")))
    assert confine.docker_desktop_vm_running() is False
    assert confine.net_problems() == []
    monkeypatch.setattr(confine, "_run", _desktop_pgrep(answer))
    with pytest.raises(confine.ConfineError, match=r"^could not tell whether Docker Desktop's VM runs \(pgrep failed\)$"):
        confine.docker_desktop_vm_running()
    assert confine.net_problems() == ["could not tell whether Docker Desktop's VM runs (pgrep failed)"]


def test_a_desktop_vm_pgrep_match_with_no_output_reads_as_running(net_confined):
    # The same shape as host_agent_running: pgrep's exit 0 means a match. Failed before its change: the
    # old line also wanted output, so a match with none read as not running.
    monkeypatch, _ = net_confined
    monkeypatch.setattr(confine, "docker_desktop_vm_running", REAL_DESKTOP_VM_RUNNING)
    for out in ("", " \n", "4242\n"):
        monkeypatch.setattr(confine, "_run", _desktop_pgrep(subprocess.CompletedProcess(DESKTOP_PGREP, 0, out, "")))
        assert confine.docker_desktop_vm_running() is True
        assert confine.net_problems() == ["Docker Desktop's VM runs beside knight-net; quit it (both do not fit in memory)"]


def test_docker_info_whose_pipe_was_held_is_a_confine_error(monkeypatch, tmp_path):
    # Failed before the fix: StreamsHeld left docker_info as it was.
    from knight import daemons

    net = daemons.Daemon("knight-net", f"unix://{tmp_path}/knight-net/sock/docker.sock")
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker" if name == "docker" else None)

    def held(cmd, timeout, limits, over, env, **kwargs):
        raise daemons.StreamsHeld(cmd, 0, b"{}", b"", ("stdout",), False)

    monkeypatch.setattr(daemons, "bounded", held)
    with pytest.raises(confine.ConfineError, match=r": docker info exited with 0, but its stdout stayed open \d+ seconds after"):
        confine.docker_info(confine.NET, net)
