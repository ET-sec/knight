import json
import subprocess

import pytest

from knight import approval, cli, doctor, lab


def proc(stdout="", returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout, "")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def test_missing_opa_fails(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: None)
    assert doctor.opa().status == doctor.FAIL
    assert doctor.gate_tests().status == doctor.FAIL


def test_gate_tests_report_the_summary(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/bin/opa")
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30: proc("PASS: 121/121\n"))
    assert doctor.gate_tests() == doctor.Check("gate tests", doctor.OK, "PASS: 121/121")
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30: proc("FAIL: 1/121\n", 1))
    assert doctor.gate_tests().status == doctor.FAIL


def test_docker_daemon_down_fails(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30: proc("", 1))
    assert doctor.docker().status == doctor.FAIL
    assert doctor.rootless().status == doctor.FAIL


def test_docker_missing_fails(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: None)
    assert doctor.docker().status == doctor.FAIL
    assert doctor.rootless().status == doctor.FAIL


@pytest.mark.parametrize(
    ("options", "status"),
    [(["name=seccomp,profile=builtin", "name=rootless"], doctor.OK), (["name=seccomp,profile=builtin"], doctor.WARN)],
)
def test_rootless_detection(monkeypatch, options, status):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30: proc(json.dumps(options)))
    assert doctor.rootless().status == status


@pytest.mark.parametrize(
    ("services", "status"),
    [({}, doctor.WARN), ({"juice-shop": "healthy"}, doctor.OK), ({"juice-shop": "unhealthy"}, doctor.FAIL)],
)
def test_lab_health(monkeypatch, services, status):
    monkeypatch.setattr(lab, "status", lambda: services)
    assert doctor.lab_health().status == status


def test_lab_error_fails(monkeypatch):
    def broken():
        raise lab.LabError("`docker` is not on PATH")

    monkeypatch.setattr(lab, "status", broken)
    assert doctor.lab_health().status == doctor.FAIL


def test_state_not_created_yet_is_ok(home):
    assert doctor.state_dir().status == doctor.OK


def test_ledger_is_created_owner_only(home):
    approval.Ledger(approval.default_ledger()).close()
    assert doctor.state_dir().status == doctor.OK


def test_loose_state_fails(home):
    approval.Ledger(approval.default_ledger()).close()
    approval.default_ledger().chmod(0o644)
    check = doctor.state_dir()
    assert check.status == doctor.FAIL
    assert "approvals.db" in check.detail


def test_signing_key_permissions(tmp_path):
    key = tmp_path / "op.key"
    assert doctor.signing_key(key).status == doctor.FAIL
    key.touch(mode=0o600)
    assert doctor.signing_key(key).status == doctor.OK
    key.chmod(0o640)
    assert doctor.signing_key(key).status == doctor.FAIL


def test_cli_exit_code_follows_failures(monkeypatch, capsys):
    monkeypatch.setattr(doctor, "run_all", lambda key=None: [doctor.Check("a", doctor.OK, "x"), doctor.Check("b", doctor.WARN, "y")])
    assert cli.main(["doctor"]) == 0
    assert "0 failed, 1 warnings" in capsys.readouterr().out
    monkeypatch.setattr(doctor, "run_all", lambda key=None: [doctor.Check("a", doctor.FAIL, "x")])
    assert cli.main(["doctor"]) == 1


def test_run_all_includes_the_key_only_when_asked(monkeypatch, tmp_path):
    for name in ("python", "opa", "gate_tests", "docker", "rootless", "lab_health", "state_dir", "passkeys", "re_vm", "re_runtimes"):
        monkeypatch.setattr(doctor, name, lambda n=name: doctor.Check(n, doctor.OK, ""))
    assert [c.name for c in doctor.run_all()][-1] == "re_runtimes"
    assert doctor.run_all(tmp_path / "k")[-1].name == "signing key"


INST = {"status": "Running", "dir": "/x/knight-re", "hostAgentPID": 4242, "config": {}}


@pytest.fixture
def confined(monkeypatch):
    """A knight-re that passes every check; each test breaks one."""
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.confine, "instance", lambda: INST)
    for name in ("config_problems", "host_agent_problems", "profile_problems", "master_problems",
                 "listener_problems", "log_problems"):
        monkeypatch.setattr(doctor.confine, name, lambda *a, **k: [])
    monkeypatch.setattr(doctor.confine, "host_agent_profile", lambda inst: "run")
    monkeypatch.setattr(doctor.confine, "guest_alive", lambda inst: True)
    monkeypatch.setattr(doctor.confine, "docker_desktop_vm_running", lambda: False)
    monkeypatch.setattr(doctor.confine, "filevault_on", lambda: True)
    return monkeypatch


def test_a_confined_knight_re_is_ok(confined):
    assert doctor.re_vm() == doctor.Check("knight-re", doctor.OK, doctor.RE_VM_OK)


@pytest.mark.parametrize(("name", "value", "phrase"), [
    ("config_problems", ["host folders are mounted"], "mounted"),
    ("host_agent_problems", ["process 4242 is not this instance's limactl host agent"], "not this instance's"),
    ("host_agent_profile", "none", "not sandboxed"),
    ("host_agent_profile", "build", "build profile"),
    ("host_agent_profile", "unknown", "cannot be identified"),
    ("profile_problems", ["it can start a shell"], "start a shell"),
    ("master_problems", ["Lima's ssh master (pid 7) is not under the run profile"], "ssh master"),
    ("listener_problems", ["the host agent listens on TCP 127.0.0.1:17890 (LISTEN)"], "17890"),
    ("log_problems", ["the instance logs hold 2048 MiB"], "2048 MiB"),
    ("guest_alive", False, "does not answer"),
    ("docker_desktop_vm_running", True, "Docker Desktop"),
    ("filevault_on", False, "FileVault"),
])
def test_every_broken_check_fails_knight_re(confined, name, value, phrase):
    confined.setattr(doctor.confine, name, lambda *a, **k: value)
    check = doctor.re_vm()
    assert check.status == doctor.FAIL and phrase in check.detail, check
