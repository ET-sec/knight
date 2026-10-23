import copy
import os
import shutil
import socket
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
    assert os.path.isdir(env["DOCKER_CONFIG"]) and os.listdir(env["DOCKER_CONFIG"]) == []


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
