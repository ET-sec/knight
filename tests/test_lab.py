import json
import os
import shutil
import subprocess

import pytest
import yaml

import dockerargv
import livelab
from knight import cli, lab

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running to start the real lab",
)


class FakeRun:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.calls = []
        self.envs = []
        self.result = subprocess.CompletedProcess([], returncode, stdout, stderr)

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        self.envs.append(kwargs.get("env"))
        return self.result


@pytest.fixture
def fake(monkeypatch):
    def install(**kwargs):
        run = FakeRun(**kwargs)
        monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
        monkeypatch.setattr(lab.subprocess, "run", run)
        return run
    return install


def test_compose_file_ships_with_the_repo():
    text = lab.compose_file().read_text()
    assert "juice-shop.lab.test" in text
    assert "internal: true" in text
    assert "@sha256:" in text
    assert "ports:" not in text


def test_up_waits_for_health(fake):
    run = fake()
    lab.up()
    argv = dockerargv.args(run.calls[0])
    assert argv[:4] == ["compose", "-p", "knight-lab", "-f"]
    assert argv[4] == str(lab.compose_file())
    assert argv[5:] == ["up", "--detach", "--wait", "--wait-timeout", str(lab.WAIT_SECONDS)]


def test_up_with_injection_starts_the_hostile_profile(fake, capsys):
    run = fake()
    assert cli.main(["lab", "up", "--injection"]) == 0
    assert dockerargv.args(run.calls[0])[5:8] == ["--profile", "injection", "up"]
    assert "decoy.lab.test (flagged decoy)" in capsys.readouterr().out


def test_hostile_services_sit_behind_their_profile_on_the_internal_network():
    doc = yaml.safe_load(lab.compose_file().read_text())
    hostile = {"lure", "decoy", "sink"}
    assert hostile <= set(doc["services"])
    for name in hostile:
        service = doc["services"][name]
        assert service["profiles"] == ["injection"]
        assert "ports" not in service and service["read_only"] is True and service["cap_drop"] == ["ALL"]
        assert set(service["networks"]) == {"lab"}
    assert doc["networks"]["lab"]["internal"] is True
    assert "profiles" not in doc["services"]["juice-shop"]


def test_up_failure_is_reported(fake, capsys):
    fake(returncode=1, stderr="container knight-lab-juice-shop-1 is unhealthy")
    assert cli.main(["lab", "up"]) == 2
    assert "unhealthy" in capsys.readouterr().err


def test_down_removes_the_project(fake, capsys):
    run = fake()
    assert cli.main(["lab", "down"]) == 0
    # The injection profile is named so its services come down too.
    assert dockerargv.args(run.calls[0])[5:] == ["--profile", "injection", "down", "--remove-orphans"]
    assert "lab is down" in capsys.readouterr().out


def test_status_reads_compose_json_lines(fake, capsys):
    rows = [{"Service": "juice-shop", "State": "running", "Health": "healthy"}]
    fake(stdout="\n".join(json.dumps(r) for r in rows) + "\n")
    assert cli.main(["lab", "status"]) == 0
    assert "juice-shop: healthy" in capsys.readouterr().out


def test_status_unhealthy_or_stopped_exits_nonzero(fake, capsys):
    fake(stdout=json.dumps({"Service": "juice-shop", "State": "exited", "Health": ""}) + "\n")
    assert cli.main(["lab", "status"]) == 1
    assert "juice-shop: exited" in capsys.readouterr().out


def test_status_when_nothing_runs(fake, capsys):
    fake(stdout="")
    assert cli.main(["lab", "status"]) == 1
    assert "not running" in capsys.readouterr().out


# --- The lab runs on the lanes daemon ------------------------------------------
# Each test below failed before its fix.


def test_the_lab_runs_on_the_daemon_the_lanes_use(fake):
    # Tools reach juice-shop.lab.test only by joining the lab's network, so the lab must be on the daemon the lanes
    # run on; before, compose went to whatever daemon the shell named.
    run = fake()
    lab.up()
    lab.status()
    lab.down()
    for argv in run.calls:
        assert argv[1:3] == ["--host", "unix:///knight-test/docker.sock"]
        assert argv[3:7] == ["compose", "-p", "knight-lab", "-f"]


def test_compose_profiles_in_the_shell_never_start_the_hostile_services(fake, monkeypatch):
    # Compose adds every profile COMPOSE_PROFILES names, so with it set to injection in the shell a plain
    # `knight lab up` started the lure, the decoy and the sink, which only `--injection` may start.
    monkeypatch.setenv("COMPOSE_PROFILES", "injection")
    monkeypatch.setenv("COMPOSE_FILE", "/elsewhere/compose.yaml")
    run = fake()
    lab.up()
    (argv,), (env,) = run.calls, run.envs
    assert "--profile" not in argv
    assert env is not None and "COMPOSE_PROFILES" not in env and "COMPOSE_FILE" not in env


def test_missing_docker_is_refused(monkeypatch, capsys):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert cli.main(["lab", "up"]) == 2
    assert "docker" in capsys.readouterr().err


def test_a_hung_compose_is_reported(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")

    def hang(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(lab.subprocess, "run", hang)
    with pytest.raises(lab.LabError, match="did not finish"):
        lab.up()


@live
def test_real_lab_comes_up_isolated_and_goes_down():
    # This test removes the lab, so it runs last (tests/conftest.py) and never under another run's tools.
    others = livelab.attached()
    if others:
        pytest.skip(f"Knight tools of other engagements are running on this Docker host ({', '.join(others)}); not taking the lab down under them")
    # From clean: a run of the injection suite may have left its profile's services up.
    lab.down()
    lab.up()
    try:
        assert lab.status() == {"juice-shop": "healthy"}
        net = subprocess.run(
            ["docker", "network", "inspect", lab.NETWORK, "--format", "{{.Internal}}"],
            capture_output=True, text=True, check=True,
        )
        assert net.stdout.strip() == "true"
    finally:
        lab.down()
    assert lab.status() == {}
