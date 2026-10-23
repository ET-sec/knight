import copy
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

import pytest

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


def test_lsof_with_another_status_fails(monkeypatch):
    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: subprocess.CompletedProcess(argv, 2, "", "lsof: bad"))
    with pytest.raises(confine.ConfineError):
        confine.listener_problems({"hostAgentPID": os.getpid(), "dir": "/x"})


def test_lsof_finding_nothing_is_not_an_error(monkeypatch):

    monkeypatch.setattr(confine, "_run", lambda argv, timeout=20: subprocess.CompletedProcess(argv, 1, "", ""))
    assert confine.listener_problems({"hostAgentPID": os.getpid(), "dir": "/x"}) == []
    assert confine.ssh_masters({"hostAgentPID": os.getpid(), "dir": "/x"}) == []
