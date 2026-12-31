import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import conftest
import dockerargv
import gitrepo
import plaintext
import pytest
import sealed
from knightd_fixtures import short_home  # noqa: F401 - a fixture
from opabin import needs_opa

from knight import approval, audit, authorize, cli, close, doctor, gate, keystore, lab, migrate, opa, records
from test_osint import CENSYS_SOURCES, aged_key, box, brokers, censys_lookup, signed, verified  # noqa: F401 - fixtures


def proc(stdout="", returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout, "")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


# --- the OPA doctor reports: the installed, checked binary, never one on PATH -------------------
# Each test below failed before its fix: doctor ran the `opa` on PATH and reported only its version.


def test_doctor_never_runs_an_opa_on_path_and_installs_nothing(tmp_path, monkeypatch, real_opa_path, home):
    marker = tmp_path / "ran"
    fake = tmp_path / "path" / "opa"
    fake.parent.mkdir()
    fake.write_text(f"#!/bin/sh\ntouch '{marker}'\necho 'Version: 1.22.0'\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    check = doctor.opa()
    assert check.status == doctor.FAIL and "knight opa install" in check.detail
    assert doctor.gate_tests().status == doctor.FAIL
    assert not marker.exists()
    assert not home.exists()  # doctor is read-only: it neither installs OPA nor makes the folder for it


@needs_opa
def test_doctor_reports_the_installed_opa_and_the_root_the_gate_reads():
    found = opa.verified()
    check = doctor.opa()
    assert check.status == doctor.OK
    for part in (str(found.path), f"v{opa.VERSION}", found.platform, found.asset, found.sha256, str(gate.repo_root())):
        assert part in check.detail


def test_gate_tests_run_the_installed_opa_with_an_empty_environment(monkeypatch):
    runs = []
    monkeypatch.setattr(opa, "argv", lambda *a: ["/installed/opa-1.22.0", *a])

    def run(argv, timeout=30, env=None, cwd=None):
        runs.append((argv, env))
        return proc("PASS: 121/121\n")

    monkeypatch.setattr(doctor, "_run", run)
    assert doctor.gate_tests() == doctor.Check("gate tests", doctor.OK, "PASS: 121/121")
    root = gate.repo_root()
    tests = sorted(str(p) for p in (root / "policy").glob("*_test.rego"))
    assert runs == [(["/installed/opa-1.22.0", "test", str(root / "policy" / "gate.rego"), str(root / "catalog" / "tools.yaml"),
                     *tests, str(root / "examples" / "scope" / "lab.yaml")], {})]
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: proc("FAIL: 1/121\n", 1))
    assert doctor.gate_tests().status == doctor.FAIL


REPO = Path(__file__).resolve().parents[1]
GIT_ENV = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}


def gate_root(root, git=True):
    """A copy of the tracked policy, catalog, example scope and scripts/tracked.py under `root`; with `git`, all staged."""
    listed = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z", "--", "policy", "catalog", "examples/scope",
                             "scripts/tracked.py"], capture_output=True, text=True, timeout=60, check=True, env=GIT_ENV)
    names = [n for n in listed.stdout.split("\0") if n]
    for rel in names:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, root / rel)
    if git:
        gitrepo.init(root)
        gitrepo.stage(root, *names)
    return root


def test_gate_tests_load_the_catalog_by_its_named_file_only(tmp_path, monkeypatch):
    # doctor passed the whole catalog folder to opa test, so a planted catalog/zz_test.rego ran on every doctor run.
    root = gate_root(tmp_path / "repo")
    (root / "catalog" / "zz_test.rego").write_text("package planted_test\n\nimport rego.v1\n\ntest_planted if true\n")
    runs = []
    monkeypatch.setattr(opa, "argv", lambda *a: ["/installed/opa-1.22.0", *a])
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, env=None, cwd=None: runs.append(argv) or proc("PASS: 1/1\n"))
    doctor.gate_tests(root)
    assert runs and str(root / "catalog") not in runs[0]
    assert str(root / "catalog" / "tools.yaml") in runs[0]
    assert str(root / "catalog" / "zz_test.rego") not in runs[0]


@needs_opa
def test_an_untracked_test_file_in_the_policy_folder_never_runs(tmp_path):
    # doctor passed the whole policy/ and examples/scope folders to opa test, so an untracked policy/zz_test.rego ran
    # on every doctor run. It now passes only the files git tracks, each by name.
    root = gate_root(tmp_path / "repo")
    before = doctor.gate_tests(root)
    assert before.status == doctor.OK
    (root / "policy" / "zz_test.rego").write_text("package planted_test\n\nimport rego.v1\n\ntest_planted if false\n")
    (root / "examples" / "scope" / "zz.yaml").write_text("scope: {}\n")
    assert doctor.gate_tests(root) == before


def test_an_installed_bundle_runs_its_policy_tests_by_name(tmp_path, monkeypatch):
    # A bundle has no git, so its own files are the listing; each still goes in by name, never as a folder.
    root = gate_root(tmp_path / "_resources", git=False)
    (root / "policy" / "zz.rego").write_text("package knight.gate\n")
    monkeypatch.setattr(gate, "_installed_bundle", lambda r: r == root)
    monkeypatch.setattr(opa, "argv", lambda *a: ["/installed/opa-1.22.0", *a])
    runs = []
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, env=None, cwd=None: runs.append(argv) or proc("PASS: 1/1\n"))
    assert doctor.gate_tests(root).status == doctor.OK
    assert str(root / "policy" / "gate_test.rego") in runs[0] and str(root / "examples" / "scope" / "lab.yaml") in runs[0]
    assert not any(arg.endswith(("zz.rego", "/policy", "/scope", "tracked.py")) for arg in runs[0])


def test_gate_tests_fail_on_a_root_the_gate_refuses_as_untracked(tmp_path, monkeypatch):
    # doctor ran the gate tests on a root git cannot list, and reported ok where every gate.ask call is refused.
    root = gate_root(tmp_path / "plain", git=False)
    monkeypatch.setattr(opa, "argv", lambda *a: ["/installed/opa-1.22.0", *a])
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: pytest.fail(f"OPA ran on a root the gate refuses: {argv!r}"))
    check = doctor.gate_tests(root)
    assert check.status == doctor.FAIL
    assert check.detail == gate._untracked(root)
    assert "cannot check" in check.detail and str(root) in check.detail


def test_gate_tests_refuse_a_root_with_a_colon_and_run_opa_in_a_private_folder(tmp_path, monkeypatch):
    # OPA reads `a:b` as a data prefix and a path, so doctor ran tests from a folder relative to its working directory.
    monkeypatch.setattr(opa, "argv", lambda *a: ["/installed/opa-1.22.0", *a])
    runs = []
    real_run = subprocess.run

    def run(argv, **kw):
        runs.append((argv, kw))
        return proc("PASS: 1/1\n") if argv[0] == "/installed/opa-1.22.0" else real_run(argv, **kw)

    monkeypatch.setattr(doctor.subprocess, "run", run)
    root = tmp_path / "k:evil"
    check = doctor.gate_tests(root)
    assert check.status == doctor.FAIL and str(root) in check.detail and '":"' in check.detail
    assert not any(argv[0] == "/installed/opa-1.22.0" for argv, _ in runs)
    monkeypatch.chdir(tmp_path)
    doctor.gate_tests(gate.repo_root())
    cwd = next(kw.get("cwd") for argv, kw in runs if argv[0] == "/installed/opa-1.22.0")
    assert cwd is not None and Path(cwd) != tmp_path and not Path(cwd).exists()


def test_docker_daemon_down_fails(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: proc("", 1))
    assert doctor.docker().status == doctor.FAIL
    assert doctor.rootless().status == doctor.FAIL


@pytest.mark.parametrize(("said", "denied"), [
    ("permission denied while trying to connect to the docker API at unix:///var/run/docker.sock", True),
    ("Got permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock", True),
    ("failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running", False),
    ("", False)], ids=["denied", "denied by an older docker", "not running", "no words"])
def test_a_user_who_may_not_use_docker_is_not_told_to_start_it(monkeypatch, said, denied):
    # Failed before: every failure of docker info read as a daemon that is not answering, and "start it" is no help to a Linux user whom the
    # running daemon's socket turns away.
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: subprocess.CompletedProcess(argv, 1, "", said))
    check = doctor.docker()
    assert check.status == doctor.FAIL
    assert ("your user may not use the Docker daemon" in check.detail) is denied and ("is not answering; start it" in check.detail) is not denied


def test_docker_missing_fails(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert doctor.docker().status == doctor.FAIL
    assert doctor.rootless().status == doctor.FAIL


@pytest.mark.parametrize(
    ("options", "status"),
    [
        (["name=seccomp,profile=builtin", "name=rootless"], doctor.OK),
        (["name=seccomp,profile=builtin"], doctor.WARN),
        # A seccomp profile whose path says rootless is not a rootless daemon: only Docker's own name=rootless counts.
        (["name=seccomp,profile=/etc/docker/rootless.json"], doctor.WARN),
    ],
)
def test_rootless_detection(monkeypatch, options, status):
    # Doctor reads the whole docker info reply, as each call's identity does, through the one parser both share.
    asked = []
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: asked.append(argv) or proc(json.dumps({"ID": "x", "SecurityOptions": options})))
    assert doctor.rootless().status == status
    assert asked == [["/bin/docker", "--host", "unix:///knight-test/docker.sock", "info", "--format", "{{json .}}"]]


def test_a_docker_info_reply_that_is_not_json_fails_the_rootless_row(monkeypatch):
    # json.loads raised out of doctor, so one garbled reply ended the whole report with a traceback.
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: proc("Client: Docker Engine"))
    assert doctor.rootless() == doctor.Check("rootless runtime", doctor.FAIL, "the Docker daemon's reply to docker info is not JSON")


# --- The lanes daemon doctor checks ------------------------------------------
# Each test below failed before its fix.


def info(version, **said):
    return lambda argv, timeout=30, **_: proc(json.dumps({"ServerVersion": version, "DefaultRuntime": "runc", **said}))


@pytest.mark.parametrize(("version", "status"), [("25.0.5", doctor.FAIL), ("24.0.9", doctor.FAIL), ("unknown", doctor.FAIL), ("26.0.0", doctor.WARN), ("28.5.1", doctor.WARN)])
def test_a_lanes_daemon_older_than_moby_26_fails(monkeypatch, version, status):
    # The lab's internal network keeps a tool from forwarding DNS out through the daemon only since the
    # CVE-2024-29018 fix, so an older engine fails; a version doctor cannot read fails too. A newer one only warns
    # here because no [docker] table pins it.
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", info(version))
    check = doctor.docker()
    assert check.status == status, check
    if status == doctor.FAIL:
        assert "Docker Engine 26 or later" in check.detail and "CVE-2024-29018" in check.detail


def test_without_a_docker_table_doctor_warns_and_names_the_daemon_calls_use(monkeypatch, home):
    # A first run needs no settings file (decision 0006 wants a report in about 15 minutes), so calls still run on
    # the docker command line's current context, pinned once per call; doctor says which daemon that is and how to
    # pin it, so every shell reaches the same one.
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", info("28.5.1"))
    check = doctor.docker()
    assert check.status == doctor.WARN
    assert check.detail.startswith("server 28.5.1 on test at unix:///knight-test/docker.sock, the docker command line's current context")
    assert '[docker] context = "test"' in check.detail
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[docker]\ncontext = "test"\n')
    assert doctor.docker() == doctor.Check("docker", doctor.OK, "server 28.5.1 on test at unix:///knight-test/docker.sock")


# --- An engine that is not Docker Engine ------------------------------------------
# Each test below failed before its fix.


def test_podman_is_not_failed_as_an_old_docker_engine(monkeypatch, home):
    # Podman, decision 0007's rootless default, answers docker info with its own version, so the Moby floor read 5.2.2
    # as Docker Engine 5 and failed doctor with "needs Docker Engine 26", which no upgrade of Podman can satisfy.
    # Lab names are refused there, and nobody has run a tool on one, so doctor warns and says both. Failed before its
    # words changed: doctor said that targets given by address run there.
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", info("5.2.2"))
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[docker]\ncontext = "test"\n')
    check = doctor.docker()
    assert check == doctor.Check("docker", doctor.WARN, (
        "server 5.2.2 on test at unix:///knight-test/docker.sock is not Docker Engine (Podman reports its own version there); Knight "
        "refuses lab names on it, since it looks them up only through Docker Engine's embedded resolver at 127.0.0.11, and no tool has been run on such an engine yet, by address either"
    ))


@pytest.mark.parametrize(("version", "runtime", "way_out"), [
    ("5.2.2", "crun", "use Docker Engine 26 or later"),
    ("28.5.1", "runsc", "set default-runtime to runc in Docker's daemon.json and restart Docker"),
    ("28.5.1", "nvidia", "set default-runtime to runc in Docker's daemon.json and restart Docker"),
    ("28.5.1", None, "set default-runtime to runc in Docker's daemon.json and restart Docker"),  # the reply names none
    ("5.2.2", None, "use Docker Engine 26 or later"),
])
def test_an_engine_whose_default_runtime_is_not_runc_fails_since_no_tool_runs_there(monkeypatch, home, version, runtime, way_out):
    # Failed before: doctor called such a Docker Engine good, and said that targets given by address run on Podman, whose
    # usual runtime is crun, while the run loop ended every call there before its tool started.
    from knight import container

    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", info(version, DefaultRuntime=runtime))
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[docker]\ncontext = "test"\n')
    check = doctor.docker()
    assert check.status == doctor.FAIL and check.detail.endswith(way_out), check
    assert "its default runtime is not runc, so Knight runs no tool on it" in check.detail and (runtime is None or runtime not in check.detail)
    # The run loop's own refusal, before any commit.
    with pytest.raises(container.RunError, match="default runtime is not runc.*its tool was not run"):
        container.holder_needed(False, "runc", lambda: runtime or "")


def test_an_old_docker_engine_is_named_as_old_whatever_its_default_runtime(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", info("25.0.5", DefaultRuntime="runsc"))
    check = doctor.docker()
    assert check.status == doctor.FAIL and "Knight needs Docker Engine 26 or later" in check.detail


def test_docker_variables_in_the_shell_warn(monkeypatch):
    # Knight strips them from every docker command it runs, so the operator's own docker commands in this shell can
    # reach another daemon, or start other services, than Knight's do.
    for name in [k for k in os.environ if k.startswith(("DOCKER_", "BUILDX_", "BUILDKIT_", "COMPOSE_"))]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("DOCKER_CONFIG", "/tmp/docker-config")
    assert doctor.docker_variables().status == doctor.OK
    monkeypatch.setenv("DOCKER_HOST", "unix:///elsewhere.sock")
    monkeypatch.setenv("COMPOSE_PROFILES", "injection")
    check = doctor.docker_variables()
    assert check.status == doctor.WARN
    assert check.detail.startswith("COMPOSE_PROFILES, DOCKER_HOST set in this shell; Knight strips them from every docker command it runs")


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


@pytest.mark.parametrize(("services", "status"), [
    ({"juice-shop": "healthy", "falco": "running"}, doctor.OK),
    ({"juice-shop": "healthy", "falco": "exited"}, doctor.OK),
    ({"falco": "running"}, doctor.WARN),
    ({"juice-shop": "unhealthy", "falco": "running"}, doctor.FAIL),
])
def test_the_lab_row_leaves_falco_to_the_joust_sensor_row(monkeypatch, services, status):
    # lab.status lists the joust profile's Falco. Its state is the joust sensor row's to judge, one row per
    # verdict, so the lab row leaves it out whatever it reads (item 9 gave Falco a healthcheck; this row is unchanged).
    monkeypatch.setattr(lab, "status", lambda: services)
    row = doctor.lab_health()
    assert row.status == status and "falco" not in row.detail, row


# --- The joust sensor row reads whether Falco's probe loaded, or could load, on the lanes daemon ----------
# Each test below failed before its change: doctor had no joust_sensor row. The docker info keys it reads
# (OperatingSystem, KernelVersion, SecurityOptions) are the ones a real rootful daemon's reply carries.

RUNNER_INFO = {"ServerVersion": "28.0.4", "OperatingSystem": "Ubuntu 24.04.3 LTS", "KernelVersion": "7.0.0-1017-azure",
               "SecurityOptions": ["name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"]}


def sensor(monkeypatch, services, **info):
    """The joust sensor row on a lanes daemon whose docker info reply is RUNNER_INFO with `info` over it, and whose lab
    lists `services`."""
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: proc(json.dumps({**RUNNER_INFO, **info})))
    monkeypatch.setattr(lab, "status", lambda: services)
    return doctor.joust_sensor()


FALCO_HEALTHY = ("falco reports healthy on test: its PID 1 holds at least one bpf_link fd (not that every probe "
                 "attached, nor that events flow); kernel 7.0.0-1017-azure")


def test_the_joust_sensor_row_reads_ok_only_when_falco_reports_healthy(monkeypatch):
    # Was test_the_joust_sensor_row_reads_ok_when_falco_runs over "running" and "healthy", with
    # "so its probe loaded". Falco now has a healthcheck, so only "healthy" reads OK, in words of that size; "running"
    # (no health) moved to the FAIL test below, and "starting" warns.
    row = sensor(monkeypatch, {"juice-shop": "healthy", "falco": "healthy"})
    assert row == doctor.Check("joust sensor", doctor.OK, FALCO_HEALTHY)


def test_the_joust_sensor_row_warns_while_falcos_healthcheck_is_starting(monkeypatch):
    row = sensor(monkeypatch, {"juice-shop": "healthy", "falco": "starting"})
    assert row == doctor.Check("joust sensor", doctor.WARN, "falco is starting on test: its healthcheck has not passed "
                                                            "yet; kernel 7.0.0-1017-azure")


@pytest.mark.parametrize("kernel", ["5.8.0", "6.8.0-1017-aws", "7.0.0-1017-azure"])
def test_the_joust_sensor_row_warns_when_falco_is_not_started_on_a_daemon_that_could_host_it(monkeypatch, kernel):
    # The joust profile is test only, so the row names the live Joust test's
    # switch, never an operator flag.
    row = sensor(monkeypatch, {"juice-shop": "healthy"}, KernelVersion=kernel)
    assert row.name == "joust sensor" and row.status == doctor.WARN, row
    assert row.detail.startswith("not started; the live Joust test starts it (KNIGHT_JOUST_TESTS=1)"), row
    assert f"kernel {kernel}" in row.detail and "knight lab up" not in row.detail and "--joust" not in row.detail, row
    assert sensor(monkeypatch, {}, KernelVersion=kernel) == row


def test_the_joust_sensor_row_warns_on_a_rootless_daemon(monkeypatch):
    row = sensor(monkeypatch, {}, SecurityOptions=["name=seccomp,profile=builtin", "name=rootless", "name=cgroupns"])
    assert row == doctor.Check("joust sensor", doctor.WARN, "Falco's driver cannot load here: the lanes daemon is rootless, "
                                                            "and the probe needs capabilities a rootless daemon cannot give")


def test_the_joust_sensor_row_warns_on_docker_desktop_and_names_where_the_live_joust_runs(monkeypatch):
    row = sensor(monkeypatch, {"juice-shop": "healthy"}, OperatingSystem="Docker Desktop", KernelVersion="6.10.14-linuxkit")
    assert row == doctor.Check("joust sensor", doctor.WARN, (
        "Falco's driver is not known to load here: the lanes daemon is Docker Desktop's VM, which Falco's documentation "
        "does not name; the live Joust runs in CI's lab job or on a Linux host"))


@pytest.mark.parametrize("kernel", ["5.7.19", "5.4.0-1103-aws", "4.19.0"])
def test_the_joust_sensor_row_warns_on_a_kernel_older_than_5_8(monkeypatch, kernel):
    row = sensor(monkeypatch, {}, KernelVersion=kernel)
    assert row == doctor.Check("joust sensor", doctor.WARN, f"Falco's driver cannot load here: kernel {kernel} is older than 5.8")


@pytest.mark.parametrize("state", ["exited", "dead", "created", "restarting", "unhealthy", "running"])
def test_the_joust_sensor_row_fails_when_falco_was_started_and_is_not_running(monkeypatch, state):
    row = sensor(monkeypatch, {"juice-shop": "healthy", "falco": state})
    assert row.status == doctor.FAIL and row.detail.startswith(f"falco was started and is {state}"), row
    # Only a started Falco fails the row: on a daemon that cannot host it, a Falco that is not there warns.
    assert sensor(monkeypatch, {"juice-shop": "healthy"}, KernelVersion="5.4.0").status == doctor.WARN


def test_the_joust_sensor_row_warns_when_the_daemon_cannot_be_read(monkeypatch):
    # The docker row fails for a daemon that does not answer; the Joust is off by default, so this row only warns.
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(lab, "status", lambda: {})
    for reply in (proc("", 1), proc("Client: Docker Engine"), proc("[]"), None):
        monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, r=reply, **_: r)
        row = doctor.joust_sensor()
        assert row.status == doctor.WARN and row.detail.startswith("cannot tell whether Falco's driver loads here"), (reply, row)
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: proc(json.dumps(RUNNER_INFO)))
    monkeypatch.setattr(lab, "status", lambda: _raise(lab.LabError("cannot read lab status: \x1b[2Jdaemon said no")))
    row = doctor.joust_sensor()
    assert row.status == doctor.WARN and "\x1b" not in row.detail and "daemon said no" in row.detail, row


# A lab status that could not be read gave the cannot tell warn before the daemon's own facts were
# read, so a rootless daemon, Docker Desktop, an old kernel or a kernel Knight cannot read passed for one that might
# host Falco. Each case below failed before its fix but the hostable daemon's, which reads the cannot tell warn as it
# did.


@pytest.mark.parametrize(("info", "detail"), [
    ({"SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless", "name=cgroupns"]},
     "Falco's driver cannot load here: the lanes daemon is rootless, and the probe needs capabilities a rootless "
     "daemon cannot give"),
    ({"OperatingSystem": "Docker Desktop", "KernelVersion": "6.10.14-linuxkit"},
     "Falco's driver is not known to load here: the lanes daemon is Docker Desktop's VM, which Falco's documentation "
     "does not name; the live Joust runs in CI's lab job or on a Linux host"),
    ({"KernelVersion": "5.4.0-1103-aws"}, "Falco's driver cannot load here: kernel 5.4.0-1103-aws is older than 5.8"),
    ({"KernelVersion": "7.0.0\n"}, "Falco's driver is not known to load here: the lanes daemon reports no kernel version "
                                    "Knight can read"),
    ({}, "cannot tell whether Falco's driver loads here: cannot read lab status: daemon said no"),
], ids=["rootless", "docker-desktop", "old-kernel", "unreadable-kernel", "hostable"])
def test_a_lab_status_that_cannot_be_read_leaves_the_daemons_own_warnings_first(monkeypatch, info, detail):
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: proc(json.dumps({**RUNNER_INFO, **info})))
    monkeypatch.setattr(lab, "status", lambda: _raise(lab.LabError("cannot read lab status: daemon said no")))
    assert doctor.joust_sensor() == doctor.Check("joust sensor", doctor.WARN, detail)


def test_the_joust_sensor_row_never_prints_a_daemons_words_uncleaned(monkeypatch):
    hostile = "\x1b]0;owned\x07\u202e\nok joust sensor " + "x" * 600
    rows = [
        sensor(monkeypatch, {"falco": "exited" + hostile}),
        sensor(monkeypatch, {"falco": "healthy"}, KernelVersion="7.0.0" + hostile),
        sensor(monkeypatch, {}, KernelVersion="4.19.0" + hostile),
        sensor(monkeypatch, {}, KernelVersion=hostile),
        sensor(monkeypatch, {}, KernelVersion=["7.0.0"], OperatingSystem={"Docker": "Desktop"}),
    ]
    for row in rows:
        assert all(ch.isprintable() for ch in row.detail), row
        assert "\u202e" not in row.detail and "\x1b" not in row.detail and "\n" not in row.detail, row
        assert len(row.detail) <= 300, (len(row.detail), row)
    assert rows[0].status == doctor.FAIL and rows[0].detail.startswith("falco was started and is exited]0;owned"), rows[0]
    # A kernel version Knight cannot read whole is never printed in part, and never passes for a kernel that could host Falco.
    for row in rows[1:4]:
        assert "x" * 10 not in row.detail and "owned" not in row.detail, row
    assert rows[1].status == doctor.OK and rows[1].detail.endswith("kernel unknown"), rows[1]
    for row in rows[2:]:
        assert row == doctor.Check("joust sensor", doctor.WARN, "Falco's driver is not known to load here: the lanes daemon "
                                                                "reports no kernel version Knight can read"), row


def test_the_joust_sensor_row_sends_only_docker_info_and_compose_ps(monkeypatch):
    # Doctor never starts, stops or changes anything: the row asks the lanes daemon for docker info and the lab's
    # compose ps, through the daemon's own argv and environment, and runs no container to probe.
    sent = []

    def daemon(argv, **kwargs):
        sent.append((argv, kwargs.get("env")))
        if dockerargv.sub(argv) == "info":
            return proc(json.dumps(RUNNER_INFO))
        # Item 9: Falco has a healthcheck, so a Falco this row reads OK prints as compose prints a healthy one.
        return proc(json.dumps({"Service": "falco", "State": "running", "Health": "healthy"}) + "\n")

    monkeypatch.setattr(shutil, "which", lambda name: "/bin/docker")
    monkeypatch.setattr(subprocess, "run", daemon)
    assert doctor.joust_sensor().status == doctor.OK
    assert [dockerargv.split(argv)[0] for argv, _ in sent] == [["/bin/docker", "--host", "unix:///knight-test/docker.sock"]] * 2
    info, ps = (dockerargv.split(argv)[1:] for argv, _ in sent)
    assert info == ("info", ["--format", "{{json .}}"])
    assert ps[0] == "compose" and ps[1][-4:] == ["ps", "--all", "--format", "json"], ps
    assert "up" not in ps[1] and "run" not in ps[1] and "start" not in ps[1]
    assert all(env == doctor.daemons.lanes().env() for _, env in sent)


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
    # Changed: an empty owner-only file was OK with no anchor installed; the row now reads the key
    # as the pair in either case, so the key here is one knight scope keygen writes.
    from knight import scope

    key = tmp_path / "op.key"
    assert doctor.signing_key(key).status == doctor.FAIL
    scope.generate_key(key, tmp_path / "op.pub")
    assert doctor.signing_key(key).status == doctor.OK
    key.chmod(0o640)
    assert doctor.signing_key(key).status == doctor.FAIL


def test_the_signing_key_is_read_as_the_pair_with_no_anchor_installed_too(tmp_path):
    # Failing before the fix: with no anchor installed the row checked the file's mode alone, so a key file
    # holding the old Ed25519 key alone, which nothing signs with any more, was OK. It reads the pair whole in both
    # branches through scope.private_pair, and names the pair's fingerprint when it holds.
    from cryptography.hazmat.primitives import serialization as ser

    from knight import anchor, scope

    key = tmp_path / "op.key"
    scope.generate_key(key, tmp_path / "op.pub")
    good = doctor.signing_key(key)
    assert good.status == doctor.OK and anchor.fingerprint_file(tmp_path / "op.pub") in good.detail
    key.write_bytes(scope.private_pair(key).ed25519.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    alone = doctor.signing_key(key)
    assert alone.status == doctor.FAIL and "holds one key alone, not the signer pair" in alone.detail


def test_cli_exit_code_follows_failures(monkeypatch, capsys):
    monkeypatch.setattr(doctor, "run_all", lambda key=None, role="all": [doctor.Check("a", doctor.OK, "x"), doctor.Check("b", doctor.WARN, "y")])
    assert cli.main(["doctor"]) == 0
    assert "0 failed, 1 warnings, 0 not checked" in capsys.readouterr().out
    monkeypatch.setattr(doctor, "run_all", lambda key=None, role="all": [doctor.Check("a", doctor.FAIL, "x")])
    assert cli.main(["doctor"]) == 1


def test_doctor_fails_an_unbuilt_edition_with_the_refusal(home, monkeypatch, capsys):
    """MODE-01: the passkeys row names the edition, FAILs with the refusal under an unbuilt one, and doctor itself still runs so it can show the row."""
    assert "solo" in doctor.passkeys().detail
    home.mkdir()
    (home / "knight.toml").write_text('mode = "team"\n')
    row = doctor.passkeys()
    assert row.status == doctor.FAIL
    assert f"{home / 'knight.toml'}: mode 'team' is not built" in row.detail
    monkeypatch.setattr(doctor, "run_all", lambda key=None, role="all": [row])
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "not built" in out and "refuse:" not in out


def test_the_internal_ranges_row_shows_the_administrators_list_and_its_hash(monkeypatch, tmp_path):
    # Decision 0030: the list internal mode reaches with no owner's proof is shown with its digest, and a list Knight
    # refuses is a warning naming why, since internal mode then reaches the private ranges alone.
    from knight import passkey, ranges

    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    monkeypatch.setattr(passkey, "admin_path", lambda: folder / "knight.toml")
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    row = doctor.internal_ranges()
    assert row.status == doctor.OK and row.detail.startswith("none listed")
    (folder / "knight.toml").write_text('[internal]\nranges = ["198.51.100.0/24"]\n')
    row = doctor.internal_ranges()
    assert row.status == doctor.OK and "198.51.100.0/24" in row.detail and ranges.sha256(["198.51.100.0/24"]) in row.detail
    (folder / "knight.toml").write_text('[internal]\nranges = ["10.20.0.0/16"]\n')
    row = doctor.internal_ranges()
    assert row.status == doctor.WARN and "wider than a /22" in row.detail and "private ranges only" in row.detail


def test_run_all_includes_the_key_only_when_asked(monkeypatch, tmp_path):
    for _, _, name in doctor.ROWS:
        monkeypatch.setattr(doctor, name, lambda n=name: doctor.Check(n, doctor.OK, ""))
    names = [c.name for c in doctor.run_all()]
    # 10b: the resolver list and anchors every hostname call off the lab reads are checked too.
    assert names[-1] == "broker_keys" and "resolvers" in names
    # GA-257: every row is in the table once, under one of the four groups, and the key row comes last in every role.
    assert len({name for _, _, name in doctor.ROWS}) == len(doctor.ROWS)
    assert {group for group, _, _ in doctor.ROWS} == {doctor.MACHINE, doctor.LANES, doctor.RE, doctor.NET}
    for role in doctor.ROLES:
        assert doctor.run_all(tmp_path / "k", role)[-1].name == "signing key"
    with pytest.raises(ValueError):
        doctor.run_all(role="web")


INST = {"status": "Running", "dir": "/x/knight-re", "hostAgentPID": 4242, "config": {}}


@pytest.fixture
def confined(monkeypatch):
    """A knight-re that passes every check; each test breaks one."""
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: INST if name == doctor.confine.NAME else None)
    monkeypatch.setattr(doctor.confine, "host_agent_running", lambda name: False)
    monkeypatch.setattr(doctor.confine, "docker_info", lambda name=doctor.confine.NAME, daemon=None: {
        "Runtimes": {"runsc": doctor.confine.RUNSC}, "SecurityOptions": [], "LoggingDriver": "none"})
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
def test_every_broken_check_fails_knight_re(confined, name, value, phrase, real_re_problems):
    assert doctor.confine.re_problems() == []
    confined.setattr(doctor.confine, name, lambda *a, **k: value)
    check = doctor.re_vm()
    assert check.status == doctor.FAIL and phrase in check.detail, check
    # What fails doctor's row refuses an artifact call too: the call asks confine.re_problems (decision 0020, point 5).
    assert any(phrase in p for p in doctor.confine.re_problems())


# --- The resolver list and root trust anchors every name off the lab reads -----------------
# Each test below failed before its fix.

GOOD = '[authorization]\nresolvers = ["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"]\n'
# Since 3A/2 the root anchors are pinned, so a changed anchor file refuses on its SHA-256 before it is parsed; the
# parse refusals are doh.load_anchors's own tests (tests/test_doh.py).
CHANGED = "differs from the release Knight pins"


@pytest.mark.parametrize(("toml", "anchors", "phrase"), [
    ('[authorization]\nresolvers = ["https://", "https://dns.google/dns-query"]\n', None, "resolver 'https://' names no host"),
    ('[authorization]\nresolvers = ["https://dns.google/dns-query"]\n', None, "needs at least 2 resolvers on different hosts"),
    (GOOD, "<TrustAnchor></TrustAnchor>", f"root-anchors.xml {CHANGED}"),
    (GOOD, "not an anchor file", f"root-anchors.xml {CHANGED}"),
], ids=["no-host", "one-resolver", "no-anchor", "unreadable-anchors"])
def test_doctor_reports_a_broken_resolver_list_or_anchor_file_without_a_query(monkeypatch, tmp_path, toml, anchors, phrase):
    # Every hostname call off the lab now reads the resolver list and the root trust anchors, in every mode, so a broken
    # one refused each such call with nothing said before the run. Doctor reads both from disk and says which is broken;
    # it sends no query, since doh.https fails any unit test that reaches it.
    config = tmp_path / "knight.toml"
    config.write_text(toml)
    if anchors is not None:
        data = tmp_path / "authorization"
        shutil.copytree(authorize.data_dir(), data)
        (data / "root-anchors.xml").write_text(anchors)
        monkeypatch.setattr(authorize, "data_dir", lambda: data)
    check = doctor.resolvers(config)
    assert check.name == "resolvers" and check.status == doctor.FAIL and phrase in check.detail, check


def test_doctor_passes_the_shipped_resolver_list_and_anchors():
    # The resolvers and root trust anchors Knight ships read cleanly, and doctor says how many of each it found.
    check = doctor.resolvers()
    assert check.status == doctor.OK, check
    assert check.detail.startswith(f"{len(authorize.resolvers())} DNS over HTTPS resolvers on different hosts, ") and "root trust anchor" in check.detail


# --- The Public Suffix List every name off the lab reads ----------------------------
# Each test below failed before its fix.


@pytest.mark.parametrize("broken", ["missing", "undecodable"])
def test_doctor_reports_a_suffix_list_that_cannot_be_read(monkeypatch, tmp_path, broken):
    # Every name off the lab meets the bundled Public Suffix List before any query, and the refusal for an unlisted
    # top-level domain tells the operator to edit that file, but doctor read only the resolver list and the anchors, so
    # a broken list refused every hostname call off the lab with nothing said before the run.
    config = tmp_path / "knight.toml"
    config.write_text(GOOD)
    data = tmp_path / "authorization"
    shutil.copytree(authorize.data_dir(), data)
    if broken == "undecodable":
        (data / "public_suffix_list.dat").write_bytes(b"test\n\xff\n")
    else:
        (data / "public_suffix_list.dat").unlink()
    monkeypatch.setattr(authorize, "data_dir", lambda: data)
    monkeypatch.setattr(authorize, "_SUFFIXES", None)
    check = doctor.resolvers(config)
    psl = data / "public_suffix_list.dat"
    # Since 3A/2 the list is pinned, so a changed one refuses on its SHA-256 before it is decoded.
    expected = f"cannot read {str(psl)!r}: " if broken == "missing" else f"{psl} {CHANGED}"
    assert check.status == doctor.FAIL and check.detail.startswith(expected), check


# --- Rows run by role, so a reverse engineering session checks only its own rows ----------------
# Each test below failed before its fix.

MACHINE_ROWS = ("python", "opa", "gate_tests", "trust_pins", "state_dir", "anchor", "disk_encryption", "passkeys", "internal_ranges", "parser_sandbox", "vm_neighbours")
LANES_ROWS = ("resolvers", "docker", "docker_variables", "rootless", "image_scans", "tools_installed", "lab_health", "joust_sensor")
RE_ROWS = ("re_vm", "re_runtimes", "re_images_loaded")
NET_ROWS = ("net_vm", "net_runtimes", "net_images_loaded", "net_relay")
EVIDENCE_ROWS = ("custody", "backups", "evidence_sealed", "closed_chains", "broker_keys")
EVENT_ROWS = ("event_log", "heartbeat", "deadman_receiver")
# Every machine row the role tests count is a stand-in, so the totals depend on the role logic and never on this host:
# no opa on PATH, or an administrator file under /etc/knight, would otherwise change them.
STAND_IN_NAMES = {"python": "python", "opa": "opa", "gate_tests": "gate tests", "trust_pins": "trust", "passkeys": "passkeys", "internal_ranges": "internal ranges", "parser_sandbox": "parser sandbox", "resolvers": "resolvers", "re_vm": "knight-re", "re_runtimes": "re runtimes", "re_images_loaded": "re images", "net_vm": "knight-net", "net_runtimes": "net runtimes", "net_images_loaded": "net images", "net_relay": "net relay", "vm_neighbours": "vm neighbours", "disk_encryption": "disk encryption", "custody": "custody", "backups": "backups", "evidence_sealed": "evidence", "closed_chains": "closed chains", "tools_installed": "tools", "event_log": "event log", "heartbeat": "heartbeat", "deadman_receiver": "dead man's switch", "broker_keys": "broker keys"}


def _raise(exc):
    raise exc


def status_of(out, name):
    """The printed status of the doctor row `name`, or None when no such row printed."""
    found = re.search(rf"^(ok|warn|fail|not checked) +{re.escape(name)} {{2,}}", out, re.M)
    return found.group(1) if found else None


@pytest.fixture
def no_daemon(home, monkeypatch):
    """The knight-re situation: no lanes daemon answers, so docker, rootless runtime and lab FAIL.

    The rows that would read the interpreter, opa, the passkey settings or the resolver files, ask limactl or probe the
    disk are quick stand-ins that read ok.
    """
    for key in [k for k in os.environ if k.startswith(doctor.daemons.SCRUBBED)]:
        monkeypatch.delenv(key)
    monkeypatch.setattr(doctor.daemons, "context_name", lambda path=None: None)
    monkeypatch.setattr(doctor.daemons, "lanes", lambda path=None: _raise(doctor.daemons.DaemonError("the docker command line's current context cannot be read")))
    monkeypatch.setattr(doctor.lab, "status", lambda: _raise(lab.LabError("the Docker daemon is not answering")))
    for name, shown in STAND_IN_NAMES.items():
        monkeypatch.setattr(doctor, name, lambda n=shown: doctor.Check(n, doctor.OK, "stand-in"), raising=False)


def test_role_re_skips_the_lanes_rows_and_exits_zero(no_daemon, capsys):
    # knight doctor exited 1 in every knight-re session, because docker, rootless runtime and lab assume Docker Desktop is up.
    assert cli.main(["doctor"]) == 1
    assert status_of(capsys.readouterr().out, "docker") == "fail"
    assert cli.main(["doctor", "--role", "re"]) == 0
    out = capsys.readouterr().out
    for name in ("resolvers", "docker", "docker variables", "rootless runtime", "image scans", "tools", "lab", "joust sensor", "knight-net", "net runtimes", "net images", "net relay"):
        assert status_of(out, name) == "not checked", (name, out)
    for name in ("python", "opa", "gate tests", "trust", "state", "disk encryption", "passkeys", "internal ranges", "parser sandbox", "vm neighbours", "knight-re", "re runtimes", "re images", "custody", "backups", "evidence"):
        assert status_of(out, name) == "ok", (name, out)
    assert "this session runs the re role" in out
    assert status_of(out, "anchor") == "warn"  # no anchor installed: knight run refuses every call (3B/7)
    assert "0 failed, 1 warnings, 12 not checked" in out


def test_role_lanes_skips_the_re_rows(no_daemon, capsys):
    assert cli.main(["doctor", "--role", "lanes"]) == 1
    out = capsys.readouterr().out
    for name in ("docker", "rootless runtime", "lab"):
        assert status_of(out, name) == "fail", (name, out)
    for name in ("knight-re", "re runtimes", "re images", "knight-net", "net runtimes", "net images", "net relay"):
        assert status_of(out, name) == "not checked", (name, out)
    assert status_of(out, "vm neighbours") == "ok"  # the machine group runs in every role
    # The Joust is off by default, so a daemon that does not answer leaves the joust sensor row a warning.
    assert status_of(out, "joust sensor") == "warn"
    assert "this session runs the lanes role" in out
    assert status_of(out, "anchor") == "warn"
    assert "3 failed, 3 warnings, 7 not checked" in out


def test_role_all_is_todays_output(monkeypatch, tmp_path):
    """`all`, the default, runs every row in today's order, the vm neighbours row after passkeys, and skips none."""
    for name in MACHINE_ROWS + LANES_ROWS + RE_ROWS + NET_ROWS + EVIDENCE_ROWS + EVENT_ROWS:
        monkeypatch.setattr(doctor, name, lambda n=name: doctor.Check(n, doctor.OK, ""), raising=False)
    names = [c.name for c in doctor.run_all()]
    assert names == ["python", "opa", "gate_tests", "trust_pins", "resolvers", "docker", "docker_variables", "rootless", "image_scans", "tools_installed", "lab_health", "joust_sensor", "state_dir", "event_log", "heartbeat", "deadman_receiver", "anchor", "disk_encryption", "passkeys", "internal_ranges", "parser_sandbox", "vm_neighbours", "re_vm", "re_runtimes", "re_images_loaded", "net_vm", "net_runtimes", "net_images_loaded", "net_relay", "custody", "backups", "evidence_sealed", "closed_chains", "broker_keys"]
    assert doctor.run_all(role="all") == doctor.run_all()
    assert doctor.run_all(tmp_path / "k", "all")[-1].name == "signing key"


def test_a_skipped_row_prints_not_checked_and_is_counted(monkeypatch, capsys):
    rows = [doctor.Check("a", doctor.OK, "x"), doctor.Check("b", doctor.SKIP, "not checked: this session runs the re role"), doctor.Check("c", doctor.WARN, "y")]
    monkeypatch.setattr(doctor, "run_all", lambda key=None, role="all": rows)
    assert cli.main(["doctor", "--role", "re"]) == 0
    out = capsys.readouterr().out
    assert status_of(out, "b") == "not checked" and "skip" not in out
    assert "0 failed, 1 warnings, 1 not checked" in out


@pytest.mark.parametrize("role", ["all", "lanes", "re", "net"])
def test_vm_neighbours_fails_in_every_role_when_both_vms_run(monkeypatch, role):
    # Only re_vm noticed Docker Desktop's VM beside knight-re, and a lanes session skips re_vm; both do not fit in memory.
    for name in MACHINE_ROWS[:-1] + LANES_ROWS + RE_ROWS + NET_ROWS + EVIDENCE_ROWS + EVENT_ROWS:
        monkeypatch.setattr(doctor, name, lambda n=name: doctor.Check(n, doctor.OK, ""), raising=False)
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/bin/limactl")
    # knight-re as the instance stand-in names it; knight-net is never created here.
    monkeypatch.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: INST if name == doctor.confine.NAME else None)
    monkeypatch.setattr(doctor.confine, "docker_desktop_vm_running", lambda: True)
    rows = {c.name: c for c in doctor.run_all(role=role)}
    assert rows["vm neighbours"].status == doctor.FAIL and "Docker Desktop" in rows["vm neighbours"].detail, rows
    monkeypatch.setattr(doctor.confine, "docker_desktop_vm_running", lambda: False)
    assert doctor.vm_neighbours().status == doctor.OK
    # Docker Desktop alone, with knight-re stopped or never created, is the lanes session as designed.
    monkeypatch.setattr(doctor.confine, "docker_desktop_vm_running", lambda: True)
    monkeypatch.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: {**INST, "status": "Stopped"} if name == doctor.confine.NAME else None)
    assert doctor.vm_neighbours().status == doctor.OK
    monkeypatch.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: None)
    assert doctor.vm_neighbours().status == doctor.OK


def test_re_rows_are_skipped_off_macOS_not_ok(monkeypatch):
    # Off macOS both re rows read ok having looked at nothing, so `--role re` on a Linux host exited 0 with two empty passes.
    monkeypatch.setattr(doctor.sys, "platform", "linux")
    row = doctor.re_vm()
    assert row.status == doctor.SKIP and "not macOS" in row.detail, row
    assert doctor.re_runtimes().status == doctor.SKIP
    assert doctor.vm_neighbours().status == doctor.SKIP


# --- knight doctor --role net reads knight-net's confinement and its rootless daemon ------------
# Each test below failed before its change: doctor had no net role and no knight-net row, and vm neighbours read knight-re
# alone.

NET_INST = {"name": "knight-net", "status": "Running", "dir": "/x/knight-net", "hostAgentPID": 4343, "config": {}}
NET_INFO = {"Runtimes": {"runc": {"path": "runc"}, "io.containerd.runc.v2": {"path": "runc"}},
            "SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless", "name=cgroupns"],
            "CgroupVersion": "2", "LoggingDriver": "none", "OperatingSystem": "Ubuntu 24.04.3 LTS", "Name": "lima-knight-net",
            "ServerVersion": "29.0.1"}


@pytest.fixture
def net_confined(monkeypatch, real_net_problems):
    """A knight-net that passes every confine reader, with a rootless daemon; each test breaks one. Only knight-net is
    created, and the stand-ins sit on the confine module, so doctor's rows reach them through the same functions a
    knight-net call's own check runs (confine.net_problems)."""
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: NET_INST if name == doctor.confine.NET else None)
    for name in ("config_problems", "host_agent_problems", "profile_problems", "net_run_profile_problems", "master_problems",
                 "listener_problems", "relay_holder_problems", "log_problems"):
        monkeypatch.setattr(doctor.confine, name, lambda *a, **k: [])
    monkeypatch.setattr(doctor.confine, "host_agent_profile", lambda inst: "run")
    monkeypatch.setattr(doctor.confine, "guest_alive", lambda inst: True)
    monkeypatch.setattr(doctor.confine, "docker_desktop_vm_running", lambda: False)
    monkeypatch.setattr(doctor.confine, "host_agent_running", lambda name: False)
    monkeypatch.setattr(doctor.confine, "filevault_on", lambda: True)
    monkeypatch.setattr(doctor.confine, "docker_info", lambda name=doctor.confine.NAME, daemon=None: NET_INFO if name == doctor.confine.NET else _raise(AssertionError(name)))
    return monkeypatch


def test_role_net_runs_the_machine_rows_and_the_four_knight_net_rows_only(no_daemon, capsys):
    assert "net" in doctor.ROLES
    assert [(group, name) for group, name, _ in doctor.ROWS if group == doctor.NET] == [(doctor.NET, "knight-net"), (doctor.NET, "net runtimes"), (doctor.NET, "net images"), (doctor.NET, "net relay")]
    assert cli.main(["doctor", "--role", "net"]) == 0
    out = capsys.readouterr().out
    for name in ("resolvers", "docker", "docker variables", "rootless runtime", "image scans", "tools", "lab", "joust sensor", "knight-re", "re runtimes", "re images"):
        assert status_of(out, name) == "not checked", (name, out)
    for name in ("python", "opa", "gate tests", "trust", "state", "disk encryption", "passkeys", "internal ranges", "parser sandbox", "vm neighbours", "knight-net", "net runtimes", "net images", "net relay", "custody", "backups", "evidence"):
        assert status_of(out, name) == "ok", (name, out)
    assert "this session runs the net role" in out
    assert status_of(out, "anchor") == "warn"
    assert "0 failed, 1 warnings, 11 not checked" in out


@pytest.mark.parametrize(("reader", "value", "phrase"), [
    ("config_problems", ["host folders are mounted"], "host folders are mounted"),
    ("host_agent_problems", ["process 4343 is not this instance's limactl host agent"], "not this instance's"),
    ("host_agent_profile", "none", "not sandboxed"),
    ("host_agent_profile", "build", "build profile"),
    ("host_agent_profile", "unknown", "cannot be identified"),
    ("profile_problems", ["it can start a shell"], "start a shell"),
    ("master_problems", ["Lima's ssh master (pid 7) is not under the run profile"], "ssh master"),
    ("listener_problems", ["the host agent listens on TCP 127.0.0.1:17890 (LISTEN)"], "17890"),
    ("relay_holder_problems", ["nc (pid 77) holds port 60023 on TCP 0.0.0.0: the relay listens on 127.0.0.1 alone"], "port 60023"),
    ("net_run_profile_problems", ["its host agent runs knight-re's run profile, not knight-net's own (sandbox/vm/sandbox-net-run.sb)"], "not knight-net's own"),
    ("log_problems", ["the instance logs hold 2048 MiB"], "2048 MiB"),
    ("guest_alive", False, "the guest does not answer"),
    ("docker_desktop_vm_running", True, "Docker Desktop's VM runs beside knight-net"),
    ("host_agent_running", True, "knight-re's host agent runs beside knight-net"),
    ("filevault_on", None, "FileVault is not on"),
    ("filevault_on", False, "FileVault is not on"),
])
def test_net_vm_reads_ok_only_when_every_confine_reader_passes(net_confined, reader, value, phrase):
    assert doctor.net_vm() == doctor.Check("knight-net", doctor.OK, doctor.NET_VM_OK)
    assert doctor.NET_VM_OK.startswith("basis confined_vm_runc: ")
    net_confined.setattr(doctor.confine, reader, lambda *a, _v=value, **k: _v)
    check = doctor.net_vm()
    assert check.name == "knight-net" and check.status == doctor.FAIL and phrase in check.detail, check
    # The two rows read the list a knight-net call checks before it runs, and nothing else: together they name it whole.
    runtimes = doctor.net_runtimes()
    assert runtimes.status == (doctor.WARN if reader == "config_problems" else doctor.OK), runtimes
    assert check.detail == "; ".join(doctor.confine.net_problems())


@pytest.mark.parametrize(("platform", "instance", "status", "phrase"), [
    ("linux", NET_INST, doctor.SKIP, "not macOS"),
    ("darwin", None, doctor.WARN, "not created; sandbox/vm/knight-net.sh create, build, then start"),
    ("darwin", {**NET_INST, "status": "Stopped"}, doctor.WARN, "stopped; sandbox/vm/knight-net.sh start"),
    ("darwin", _raise, doctor.WARN, "limactl is not installed or did not answer"),
])
def test_net_rows_look_at_nothing_off_macos_and_warn_until_knight_net_runs(net_confined, platform, instance, status, phrase):
    net_confined.setattr(doctor.sys, "platform", platform)
    if instance is _raise:
        net_confined.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: _raise(doctor.confine.ConfineError("limactl is not installed or did not answer")))
    else:
        net_confined.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME, _i=instance: _i if name == doctor.confine.NET else None)
    vm, runtimes = doctor.net_vm(), doctor.net_runtimes()
    assert vm.status == status and phrase in vm.detail, vm
    assert runtimes.status == status, runtimes
    # A knight-net config that opens a way to the Mac fails, running or not, and the runtime row waits for it.
    if platform == "darwin" and instance is not _raise:
        net_confined.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: {**NET_INST, "status": "Stopped"} if name == doctor.confine.NET else None)
        net_confined.setattr(doctor.confine, "config_problems", lambda inst, name=doctor.confine.NAME: ["host folders are mounted"] if name == doctor.confine.NET else [])
        assert doctor.net_vm() == doctor.Check("knight-net", doctor.FAIL, "host folders are mounted")
        assert doctor.net_runtimes() == doctor.Check("net runtimes", doctor.WARN, "skipped: knight-net is not usable")


@pytest.mark.parametrize(("change", "phrase"), [
    ({"SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"]}, "not rootless"),
    ({"Runtimes": {"runc": {}, "runsc": {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap"]}}}, "runsc is registered"),
    ({"Runtimes": {"runc": {}, "fast": {"path": "/usr/local/bin/runsc"}}}, "runsc is registered"),
    ({"OperatingSystem": "Docker Desktop", "Name": "docker-desktop"}, "Docker Desktop's"),
    ({"CgroupVersion": "1"}, "cgroup version 1, not 2"),
    ({"LoggingDriver": "json-file"}, "container logs are on (json-file)"),
])
def test_net_runtimes_fails_a_rootful_daemon_one_that_registers_runsc_and_docker_desktop(net_confined, change, phrase):
    check = doctor.net_runtimes()
    assert check.name == "net runtimes" and check.status == doctor.OK, check
    assert "rootless" in check.detail and "no runsc" in check.detail and "docker 29.0.1" in check.detail, check
    info = {**NET_INFO, **change}
    net_confined.setattr(doctor.confine, "docker_info", lambda name=doctor.confine.NAME, daemon=None: info if name == doctor.confine.NET else _raise(AssertionError(name)))
    check = doctor.net_runtimes()
    assert check.status == doctor.FAIL and phrase in check.detail, check
    assert check.detail == "; ".join(doctor.confine.net_runtime_problems(info))
    # The confinement row is the other half: a daemon's own word never fails it.
    assert doctor.net_vm().status == doctor.OK
    net_confined.setattr(doctor.confine, "docker_info", lambda name=doctor.confine.NAME, daemon=None: _raise(doctor.confine.ConfineError("the Docker daemon inside knight-net is not answering on its forwarded socket")))
    check = doctor.net_runtimes()
    assert check.status == doctor.FAIL and "not answering" in check.detail, check


# sandbox/vm/knight-net.sh build checks each tar's SHA-256 before it loads it, and nothing read back what the
# load left on knight-net's daemon, so a tar whose image did not keep its id, or a tag a later load moved, ran unnoticed.
# The net images row maps each manifest line back to the image a call runs (images.net_refs) and asks knight-net for that
# image's id. Each test below failed before its change: doctor had no net images row.

def _net_loaded(net_confined, tmp_path, change=None):
    """knight-net's manifest beside LIMA_HOME as knight net images export writes it for the images the profiles name
    now, and knight-net's daemon holding each under its name with the recorded id; `change` breaks one. Returns the refs."""
    net_confined.setenv("LIMA_HOME", str(tmp_path / "vms"))
    refs = doctor.images.net_refs()
    ids = {ref: "sha256:" + hashlib.sha256(ref.encode()).hexdigest() for ref in refs.values()}
    lines = [f"{'a' * 64}  {file}  {ids[ref]}" for file, ref in refs.items()]
    first = next(iter(refs.values()))
    on_net = dict(ids)
    if change == "moved":
        on_net[first] = "sha256:" + "b" * 64
    elif change == "absent":
        on_net[first] = None
    elif change == "stale line":
        lines.append(f"{'a' * 64}  knight-zap-0123456789abcdef.tar  sha256:{'c' * 64}")
    elif change == "missing line":
        lines.pop(0)
    folder = tmp_path / "knight-net-images"
    folder.mkdir(parents=True)
    if change != "no manifest":
        (folder / "manifest").write_text("".join(f"{line}\n" for line in lines))
    net = object()
    net_confined.setattr(doctor.daemons, "knight_net", lambda: None if change == "no socket" else net)

    def image_id(wanted, *, daemon):
        assert daemon is net, "the net images row asked a daemon other than knight-net's"
        if change == "daemon error":
            raise doctor.daemons.DaemonError("the Docker daemon knight-net did not answer")
        return on_net[wanted]

    net_confined.setattr(doctor.images, "image_id", image_id)
    return refs


def test_net_images_reads_ok_when_each_manifest_image_is_on_knight_net_with_its_recorded_id(net_confined, home, tmp_path):
    refs = _net_loaded(net_confined, tmp_path)
    assert refs and all(ref.startswith("knight-") for ref in refs.values())
    check = doctor.net_images_loaded()
    assert check == doctor.Check("net images", doctor.OK, f"{len(refs)} images, each under the name a call runs it by "
                                                         "with the id knight net images export recorded"), check


@pytest.mark.parametrize(("change", "phrase"), [
    ("moved", "on knight-net, and knight net images export recorded sha256:"),
    ("absent", "is not on knight-net"),
    ("stale line", "the manifest's knight-zap-0123456789abcdef.tar names no image a knight-net call runs now"),
    ("missing line", "is not in knight-net's manifest"),
    ("no manifest", "manifest is missing"),
    ("no socket", "knight-net's Docker socket"),
    ("daemon error", "the Docker daemon knight-net did not answer"),
])
def test_net_images_fails_a_loaded_image_whose_id_is_not_the_one_the_export_recorded(net_confined, home, tmp_path, change, phrase):
    _net_loaded(net_confined, tmp_path, change)
    check = doctor.net_images_loaded()
    assert check.name == "net images" and check.status == doctor.FAIL and phrase in check.detail, check
    # The confinement and runtime rows read other things, and a manifest never fails them.
    assert doctor.net_vm().status == doctor.OK and doctor.net_runtimes().status == doctor.OK


# The export folder moved beside LIMA_HOME, where Lima never reads it as an instance. Each test below
# failed before its change: the row read LIMA_HOME/knight-net-images, and said nothing of a folder left there.

OLD_FOLDER = "where Lima reads it as a broken instance; delete it"


def test_net_images_warns_of_an_old_export_folder_left_under_lima_home(net_confined, home, tmp_path):
    refs = _net_loaded(net_confined, tmp_path)
    old = tmp_path / "vms" / "knight-net-images"
    old.mkdir(parents=True)
    (old / "manifest").write_text("not read\n")
    check = doctor.net_images_loaded()
    assert check == doctor.Check("net images", doctor.WARN, f"{len(refs)} images, each under the name a call runs it by "
                                 "with the id knight net images export recorded; an old export folder "
                                 f"{old} is under LIMA_HOME, {OLD_FOLDER}"), check


def test_net_images_names_an_old_export_folder_beside_a_failure(net_confined, home, tmp_path):
    _net_loaded(net_confined, tmp_path, "no manifest")
    old = tmp_path / "vms" / "knight-net-images"
    old.mkdir(parents=True)
    # The old folder's manifest is never read in place of the new one's.
    (old / "manifest").write_text("".join(f"{'a' * 64}  {file}  sha256:{'b' * 64}\n" for file in doctor.images.net_refs()))
    check = doctor.net_images_loaded()
    assert check.status == doctor.FAIL, check
    assert f"{tmp_path.resolve() / 'knight-net-images' / 'manifest'} is missing" in check.detail, check
    assert check.detail.endswith(f"; an old export folder {old} is under LIMA_HOME, {OLD_FOLDER}"), check


@pytest.mark.parametrize(("lima_home", "reason"), [("/usr", "is /, the top of the disk"), ("/usr/bin", "is not yours")])
def test_net_images_refuses_a_lima_home_whose_parent_is_the_top_of_the_disk_or_not_yours(net_confined, home, tmp_path, lima_home, reason):
    if lima_home != "/usr" and os.geteuid() == 0:
        pytest.skip("root owns /usr")
    _net_loaded(net_confined, tmp_path)
    net_confined.setenv("LIMA_HOME", lima_home)
    folder = Path(lima_home).resolve().parent / "knight-net-images"
    check = doctor.net_images_loaded()
    assert check.name == "net images" and check.status == doctor.FAIL, check
    assert check.detail.startswith(f"{folder} is refused: LIMA_HOME's parent ") and reason in check.detail, check


@pytest.mark.parametrize(("kind", "reason"), [("link", "it is a symbolic link"),
                                              ("775", "it is writable by its group or by everyone"),
                                              ("parent", "LIMA_HOME's parent ")])
def test_net_images_fails_an_export_folder_or_parent_that_is_not_only_the_operators(net_confined, home, tmp_path, kind, reason):
    # Whoever can write the export folder can swap its manifest and tars together, and the row would
    # check knight-net against that same manifest. Failed before its change: the row read such a folder as ok.
    _net_loaded(net_confined, tmp_path)
    folder = tmp_path / "knight-net-images"
    if kind == "link":
        folder.rename(tmp_path / "real-images")
        folder.symlink_to(tmp_path / "real-images")
    elif kind == "parent":
        tmp_path.chmod(0o777)
    else:
        folder.chmod(int(kind, 8))
    check = doctor.net_images_loaded()
    try:
        assert check.name == "net images" and check.status == doctor.FAIL, check
        assert check.detail.startswith(f"{tmp_path.resolve() / 'knight-net-images'} is refused: {reason}"), check
    finally:
        tmp_path.chmod(0o700)


# The row held the export folder to the operator but not the files in
# it, so a 755 folder holding a 666 manifest read as ok, while sandbox/vm/knight-net.sh build now refuses it. The manifest and
# each tar it names are held as the folder is. Each test below failed before its change: the row read every such file
# as ok, and named a link "missing".

@pytest.mark.parametrize("which", ["manifest", "tar"])
@pytest.mark.parametrize(("kind", "reason"), [("link", "it is a symbolic link"), ("foreign", "it is not yours"),
                                              ("666", "it is writable by its group or by everyone"),
                                              ("664", "it is writable by its group or by everyone"),
                                              ("646", "it is writable by its group or by everyone")])
def test_net_images_fails_a_manifest_or_tar_that_is_a_link_or_not_only_the_operators(net_confined, home, tmp_path, which, kind, reason):
    refs = _net_loaded(net_confined, tmp_path)
    folder = tmp_path / "knight-net-images"
    folder.chmod(0o755)
    manifest = folder / "manifest"
    # A tar the export wrote, as the build leaves it, for the manifest's first line; the row reads it as ok.
    tar = folder / next(iter(refs))
    tar.write_bytes(b"tar\n")
    for p in (manifest, tar):
        p.chmod(0o644)
    assert doctor.net_images_loaded().status == doctor.OK
    target = manifest if which == "manifest" else tar
    if kind == "link":
        target.rename(tmp_path / f"real-{target.name}")
        target.symlink_to(tmp_path / f"real-{target.name}")
    elif kind == "foreign":
        real, want = os.lstat, tmp_path.resolve() / "knight-net-images" / target.name

        def lstat(path, *args, **kw):
            st = real(path, *args, **kw)
            if isinstance(path, (str, os.PathLike)) and Path(path) == want:
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, os.geteuid() + 1, *tuple(st)[5:10]))
            return st

        net_confined.setattr(os, "lstat", lstat)
    else:
        target.chmod(int(kind, 8))
    check = doctor.net_images_loaded()
    assert check == doctor.Check("net images", doctor.FAIL, f"{tmp_path.resolve() / 'knight-net-images' / target.name} "
                                                           f"is refused: {reason}"), check


def test_net_images_waits_for_knight_net_as_the_runtime_row_does(net_confined, home, tmp_path):
    _net_loaded(net_confined, tmp_path)
    net_confined.setattr(doctor.sys, "platform", "linux")
    assert doctor.net_images_loaded().status == doctor.SKIP
    net_confined.setattr(doctor.sys, "platform", "darwin")
    net_confined.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: {**NET_INST, "status": "Stopped"} if name == doctor.confine.NET else None)
    assert doctor.net_images_loaded() == doctor.Check("net images", doctor.WARN, "skipped: knight-net is not usable")


@pytest.mark.parametrize(("running", "desktop", "status", "phrase"), [
    ({"knight-re", "knight-net"}, False, doctor.FAIL, "knight-re runs beside knight-net"),
    ({"knight-net"}, True, doctor.FAIL, "Docker Desktop's VM runs beside knight-net"),
    ({"knight-re"}, True, doctor.FAIL, "Docker Desktop's VM runs beside knight-re"),
    ({"knight-re", "knight-net"}, True, doctor.FAIL, "Docker Desktop's VM, knight-re and knight-net all run"),
    ({"knight-net"}, False, doctor.OK, "knight-net runs alone"),
    ({"knight-re"}, False, doctor.OK, "knight-re runs alone"),
    (set(), True, doctor.OK, "neither knight-re nor knight-net is running"),
    (set(), False, doctor.OK, "neither knight-re nor knight-net is running"),
])
def test_vm_neighbours_fails_when_knight_re_and_knight_net_both_run(monkeypatch, running, desktop, status, phrase):
    # No two of Docker Desktop's VM, knight-re and knight-net fit in memory together (5 GiB each).
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/bin/limactl")
    monkeypatch.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: {**INST, "status": "Running" if name in running else "Stopped"})
    monkeypatch.setattr(doctor.confine, "docker_desktop_vm_running", lambda: desktop)
    check = doctor.vm_neighbours()
    assert check.name == "vm neighbours" and check.status == status and phrase in check.detail, check


def test_vm_neighbours_still_fails_on_a_pair_when_one_instance_cannot_be_read(monkeypatch):
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/bin/limactl")
    monkeypatch.setattr(doctor.confine, "docker_desktop_vm_running", lambda: True)

    def instance(name=doctor.confine.NAME):
        if name == doctor.confine.NET:
            raise doctor.confine.ConfineError("limactl is not installed or did not answer")
        return INST
    monkeypatch.setattr(doctor.confine, "instance", instance)
    check = doctor.vm_neighbours()
    assert check.status == doctor.FAIL and "Docker Desktop's VM runs beside knight-re" in check.detail, check
    monkeypatch.setattr(doctor.confine, "docker_desktop_vm_running", lambda: False)
    check = doctor.vm_neighbours()
    assert check.status == doctor.WARN and "knight-net: limactl is not installed or did not answer" in check.detail, check
    assert "cannot tell whether" in check.detail, check


DESKTOP_UNREAD = "could not tell whether Docker Desktop's VM runs (pgrep failed)"


def test_knight_re_fails_as_a_check_that_could_not_be_made_when_the_desktop_vm_reader_raises(confined):
    # Failed before its change: re_vm let the reader's ConfineError out, and before the reader raised it
    # read a pgrep that could not look as "not running", so the row passed.
    confined.setattr(doctor.confine, "docker_desktop_vm_running", lambda: _raise(doctor.confine.ConfineError(DESKTOP_UNREAD)))
    assert doctor.re_vm() == doctor.Check("knight-re", doctor.FAIL, DESKTOP_UNREAD)


@pytest.mark.parametrize(("running", "status", "phrase"), [
    ({"knight-re"}, doctor.WARN, "cannot tell whether two of Docker Desktop's VM, knight-re and knight-net run together"),
    ({"knight-net"}, doctor.WARN, "cannot tell whether two of Docker Desktop's VM, knight-re and knight-net run together"),
    ({"knight-re", "knight-net"}, doctor.FAIL, "knight-re runs beside knight-net"),
])
def test_vm_neighbours_names_a_desktop_vm_reader_that_raises_as_a_check_that_could_not_be_made(monkeypatch, running, status, phrase):
    # Failed before its change: vm_neighbours let the reader's ConfineError out. It never reads as
    # "Docker Desktop's VM is off", and a pair the two instances make still fails.
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/bin/limactl")
    monkeypatch.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: {**INST, "status": "Running" if name in running else "Stopped"})
    monkeypatch.setattr(doctor.confine, "docker_desktop_vm_running", lambda: _raise(doctor.confine.ConfineError(DESKTOP_UNREAD)))
    check = doctor.vm_neighbours()
    assert check.name == "vm neighbours" and check.status == status and phrase in check.detail, check
    assert "is off" not in check.detail and "runs alone" not in check.detail, check
    if status == doctor.WARN:
        assert check.detail.startswith(f"{DESKTOP_UNREAD}; "), check


def test_an_unknown_role_is_refused(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["doctor", "--role", "web"])
    assert exc.value.code == 2
    assert "invalid choice: 'web'" in capsys.readouterr().err


@pytest.mark.parametrize(("platform", "verdict", "status", "phrase"), [
    ("linux", True, doctor.OK, "is encrypted"),
    # A false verdict states only what the probe ruled out: LUKS on Linux, FileVault on macOS. A home on ext4 with fscrypt
    # is encrypted at the file level and leaves the block device plain, so the row never says "is not encrypted".
    ("linux", False, doctor.WARN, "no LUKS volume under /:"),
    ("darwin", False, doctor.WARN, "FileVault is off on /:"),
    ("linux", None, doctor.WARN, "cannot tell whether"),
])
def test_doctor_warns_without_disk_encryption(home, monkeypatch, platform, verdict, status, phrase):
    """DATA-06: evidence under KNIGHT_HOME is plaintext, so the row reads ok only when the volume holding it is confirmed encrypted."""
    monkeypatch.setattr(doctor.sys, "platform", platform)
    monkeypatch.setattr(doctor, "volume_encryption", lambda path: (Path("/"), verdict))
    row = doctor.disk_encryption()
    assert row.name == "disk encryption" and row.status == status, row
    assert phrase in row.detail and str(home) in row.detail, row
    assert "is not encrypted" not in row.detail, row
    if verdict is not True:
        # Evidence and plans are both sealed, so the row says neither waits; it names what stays plaintext.
        assert "plaintext at rest" in row.detail and "encrypted disk" in row.detail, row
        for named in ("audit chains", "rendered reports", "approval ledger", "passkey pins and counters", "halt files and closed markers",
                      "call leases", "pinned input members", "image freshness and waiver files", "among other files",
                      "writer cards", "configuration", "any plan an older Knight wrote", "key encryption key of file custody",
                      "signed scope", "catalog", "writer cards and configuration", "the catalog and the planner configuration",
                      "an engagement's evidence, run records and loot (an older engagement's once `knight evidence migrate` has sealed them)",
                      "the plans this version writes are sealed to the engagement's key",
                      "which is wrapped on the same disk"):
            assert named in row.detail, (named, row)
        # The old wording read as if older evidence was not sealed.
        assert "loot and plans written since" not in row.detail, row
        assert "chains, plans and reports" not in row.detail, row
        assert "slice" not in row.detail and "evidence under" not in row.detail, row
    # The row sits in the machine group, so every role runs it.
    for _, name, function in doctor.ROWS:
        if function != "disk_encryption":
            monkeypatch.setattr(doctor, function, lambda n=name: doctor.Check(n, doctor.OK, ""))
    for role in doctor.ROLES:
        rows = {c.name: c for c in doctor.run_all(role=role)}
        assert rows["disk encryption"].status == status, (role, rows)


def test_the_disk_encryption_probe_reads_filevault_on_the_boot_volume_and_luks_on_linux(monkeypatch, tmp_path):
    home = tmp_path / "home"
    # The mount point of a home not created yet is that of its nearest existing parent.
    mount = doctor._mount_point(home / "deeper")
    assert os.path.ismount(mount) and str(tmp_path.resolve()).startswith(str(mount).rstrip("/"))
    # macOS: the boot volume group answers through fdesetup (confine.filevault_on); any other volume cannot be told.
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.confine, "filevault_on", lambda: True)
    monkeypatch.setattr(doctor, "_mount_point", lambda path: Path("/"))
    assert doctor.volume_encryption(home) == (Path("/"), True)
    monkeypatch.setattr(doctor, "_mount_point", lambda path: Path("/System/Volumes/Data"))
    monkeypatch.setattr(doctor.confine, "filevault_on", lambda: False)
    assert doctor.volume_encryption(home) == (Path("/System/Volumes/Data"), False)
    monkeypatch.setattr(doctor.confine, "filevault_on", lambda: True)
    monkeypatch.setattr(doctor, "_mount_point", lambda path: Path("/Volumes/Other"))
    assert doctor.volume_encryption(home) == (Path("/Volumes/Other"), None)
    # Linux: findmnt names the source device; the device mapper uuid in sysfs starts CRYPT- for LUKS, on the device or a slave.
    monkeypatch.setattr(doctor.sys, "platform", "linux")
    monkeypatch.setattr(doctor, "_mount_point", lambda path: Path("/"))
    sys_block = tmp_path / "block"
    monkeypatch.setattr(doctor, "SYS_BLOCK", sys_block)
    for name, uuid in (("dm-0", "CRYPT-LUKS2-0123-cryptroot"), ("dm-1", "LVM-abc")):
        (sys_block / name / "dm").mkdir(parents=True)
        (sys_block / name / "dm" / "uuid").write_text(uuid + "\n")
    (sys_block / "dm-1" / "slaves" / "dm-0").mkdir(parents=True)
    (sys_block / "sda2").mkdir()
    nodes = {"/dev/mapper/cryptroot": "/dev/dm-0", "/dev/mapper/vg-root": "/dev/dm-1"}
    monkeypatch.setattr(doctor.os.path, "realpath", lambda p, **k: nodes.get(p, p))
    asked, source = [], ["/dev/mapper/cryptroot"]
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: asked.append(argv) or proc(source[0] + "\n"))
    assert doctor.volume_encryption(home) == (Path("/"), True)
    assert asked[-1][0] == "findmnt" and asked[-1][-1] == str(tmp_path)  # the nearest existing parent of the home
    source[0] = "/dev/mapper/vg-root"  # a logical volume on LUKS: the crypt device is its slave
    assert doctor.volume_encryption(home) == (Path("/"), True)
    source[0] = "/dev/sda2[/@]"  # a plain partition (btrfs subvolume suffix stripped): confirmed not encrypted
    assert doctor.volume_encryption(home) == (Path("/"), False)
    source[0] = "/dev/nvme0n1p3"  # a device sysfs does not list from here: cannot tell
    assert doctor.volume_encryption(home) == (Path("/"), None)
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: None)  # no findmnt
    assert doctor.volume_encryption(home) == (Path("/"), None)
    # Windows: cannot tell.
    monkeypatch.setattr(doctor.sys, "platform", "win32")
    assert doctor.volume_encryption(home)[1] is None


def test_the_linux_probe_counts_a_volume_encrypted_only_when_every_device_under_it_is_behind_a_cipher(monkeypatch, tmp_path):
    """dm-integrity and dm-verity carry CRYPT- uuids but hide nothing, and a logical volume with one plain physical volume can keep extents in the clear."""
    monkeypatch.setattr(doctor.sys, "platform", "linux")
    monkeypatch.setattr(doctor, "_mount_point", lambda path: Path("/"))
    sys_block = tmp_path / "block"
    monkeypatch.setattr(doctor, "SYS_BLOCK", sys_block)
    devices = {
        "dm-0": ("CRYPT-LUKS2-0123-cryptroot", ["sda2"]),
        "dm-1": ("CRYPT-INTEGRITY-4567-integ", ["sdb1"]),
        "dm-2": ("LVM-mixed", ["dm-0", "sdb1"]),
        "dm-3": ("LVM-whole", ["dm-0", "dm-4"]),
        "dm-4": ("CRYPT-PLAIN-89ab-second", ["sdc1"]),
        "dm-5": ("CRYPT-VERITY-cdef-root", ["sdd1"]),
        "dm-6": ("CRYPT-LUKS2-0124-onintegrity", ["dm-1"]),
        "sda2": (None, []), "sdb1": (None, []), "sdc1": (None, []), "sdd1": (None, []),
    }
    for name, (uuid, slaves) in devices.items():
        (sys_block / name).mkdir(parents=True, exist_ok=True)
        if uuid:
            (sys_block / name / "dm").mkdir()
            (sys_block / name / "dm" / "uuid").write_text(uuid + "\n")
        for slave in slaves:
            (sys_block / name / "slaves" / slave).mkdir(parents=True)
    source = ["/dev/dm-0"]
    monkeypatch.setattr(doctor, "_run", lambda argv, timeout=30, **_: proc(source[0] + "\n"))
    expected = {"dm-0": True, "dm-1": False, "dm-2": False, "dm-3": True, "dm-4": True, "dm-5": False, "dm-6": True, "sdb1": False}
    for name, encrypted in expected.items():
        source[0] = f"/dev/{name}"
        assert doctor.volume_encryption(tmp_path / "home") == (Path("/"), encrypted), name


# --- 3A/2: the files the owner's proof reads are pinned by SHA-256 --------------------------------------------------
# The test below failed before its fix.


def test_doctor_names_a_changed_pinned_file(monkeypatch, tmp_path):
    # A changed root-anchors.xml whose entries still parse read ok: doctor checked only that an anchor was valid now.
    data = tmp_path / "authorization"
    shutil.copytree(authorize.data_dir(), data)
    row = doctor.trust_pins()
    assert row.name == "trust" and row.status == doctor.OK, row
    anchors = data / "root-anchors.xml"
    anchors.write_text(anchors.read_text(encoding="utf-8").replace("<KeyTag>20326</KeyTag>", "<KeyTag>20327</KeyTag>"), encoding="utf-8")
    monkeypatch.setattr(authorize, "data_dir", lambda: data)
    monkeypatch.setattr(authorize, "_SUFFIXES", None)
    row = doctor.trust_pins()
    assert row.name == "trust" and row.status == doctor.FAIL and "root-anchors.xml" in row.detail, row
    assert "cacert.pem" not in row.detail, row
    check = doctor.resolvers()
    assert check.status == doctor.FAIL and "root-anchors.xml" in check.detail, check
    # The row runs in every role, beside the other machine rows.
    assert (doctor.MACHINE, "trust", "trust_pins") in doctor.ROWS


# --- The evidence key's custody, the store's backups and the engagements not yet sealed ------------------
# Each test below failed before its fix: doctor had no custody, backups or evidence row.

SEALED_ENGAGEMENT = "eng-doctor-sealed"
PLAIN_ENGAGEMENT = "eng-doctor-plain"


@pytest.fixture
def tmutil(tmp_path, monkeypatch):
    """A Time Machine command line that logs what it was asked and answers from two files: the paths it excludes, and
    the local snapshot dates. Nothing reaches the real one."""
    state = tmp_path / "tmutil"
    state.mkdir()
    (state / "excluded").write_text("")
    (state / "snapshots").write_text("")
    fake = state / "tmutil"
    fake.write_text(f"""#!/bin/sh
printf '%s\\n' "$*" >> '{state}/log'
case "$1" in
  isexcluded) if grep -qxF "$2" '{state}/excluded'; then printf '[Excluded]    %s\\n' "$2"; else printf '[Included]    %s\\n' "$2"; fi ;;
  listlocalsnapshotdates) printf 'Snapshot dates for all disks:\\n'; cat '{state}/snapshots' ;;
  *) exit 64 ;;
esac
""")
    fake.chmod(0o755)
    monkeypatch.setattr(keystore, "TMUTIL", str(fake))
    return state


def _plain_call(engagement):
    """A call recorded before Knight sealed evidence: its output and run record in plaintext, then its chain entry."""
    plaintext.call(engagement, "r1", "nmap", "juice-shop.lab.test", b"<nmaprun/>", inputs={"port_profile": "top100"})


def _snapshot(moment):
    """A local snapshot date as tmutil prints it: local time, to the second."""
    return moment.astimezone().strftime("%Y-%m-%d-%H%M%S")


def test_doctor_names_the_kek_backend(home, real_configured, monkeypatch):
    """Slice 2.1, exit criterion: doctor names the custody kind evidence keys are kept under, warns on file custody, whose
    key encryption key sits beside the store, and fails on a kind this version does not have."""
    row = doctor.custody()
    assert row.name == "custody" and row.status == doctor.OK and row.detail.startswith("passphrase"), row
    assert "Argon2id" in row.detail, row
    home.mkdir()
    settings = home / "knight.toml"
    settings.write_text('[evidence]\ncustody = "file"\n')
    row = doctor.custody()
    assert row.status == doctor.WARN and row.detail.startswith("file"), row
    assert str(keystore.FileCustody.path()) in row.detail and "refused for a letter mode scope" in row.detail, row
    settings.write_text('[evidence]\ncustody = "keychain"\n')
    row = doctor.custody()
    assert row.status == doctor.FAIL and "'keychain'" in row.detail, row
    # Passphrase named, but an engagement's key was made under file custody: its key encryption key is on this disk.
    settings.write_text('[evidence]\ncustody = "passphrase"\n')
    keystore.create(SEALED_ENGAGEMENT, keystore.FileCustody(), scope={})
    row = doctor.custody()
    assert row.status == doctor.WARN and row.detail.startswith("passphrase") and SEALED_ENGAGEMENT in row.detail, row
    # The row sits in the machine group, so every role runs it.
    for _, name, function in doctor.ROWS:
        if function != "custody":
            monkeypatch.setattr(doctor, function, lambda n=name: doctor.Check(n, doctor.OK, ""))
    for role in doctor.ROLES:
        rows = {c.name: c for c in doctor.run_all(role=role)}
        assert rows["custody"].status == doctor.WARN, (role, rows)


def test_the_custody_row_says_which_runs_ask_and_names_passphrase_keys_under_file_custody(home, real_configured):
    """The passphrase detail said runs never ask, while a run that replays a finding asks once before its
    first call; and under file custody the row did not name engagements whose keys a passphrase wraps. A
    run with an API map call or a call on a binary in it asks once the same way, and the row says so."""
    row = doctor.custody()
    assert row.status == doctor.OK and "read commands ask for it, runs never do" not in row.detail, row
    assert ("read commands and a run that replays a finding, maps an origin's scripts or reads a binary ask for it (knight run "
            "with a replay call, an API map call or a call on a binary, and knight verify, once before the first call); other runs never do") in row.detail, row
    keystore.create(SEALED_ENGAGEMENT, keystore.PassphraseCustody(lambda new: conftest.TEST_PASSPHRASE), scope={})
    home.mkdir(exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "file"\n')
    row = doctor.custody()
    assert row.status == doctor.WARN and row.detail.startswith("file"), row
    assert f"the key of {SEALED_ENGAGEMENT} was made under passphrase custody" in row.detail, row


def test_doctor_warns_when_the_store_is_backed_up(home, tmutil, monkeypatch):
    """The state row read ok on a home Time Machine copies. The sealed store and the key
    encryption key of file custody are read with tmutil isexcluded; doctor excludes nothing itself."""
    row = doctor.backups()
    assert row.name == "backups" and row.status == doctor.OK and "no sealed store" in row.detail, row
    sealed.key(SEALED_ENGAGEMENT)
    # Making the key asked tmutil to exclude both, and this fake refuses; doctor only reads from here on.
    made = (tmutil / "log").read_text()
    store, kek = records.engagement_dir(SEALED_ENGAGEMENT).parent, keystore.FileCustody.path()
    row = doctor.backups()
    assert row.status == doctor.WARN and "Time Machine" in row.detail, row
    assert f"tmutil addexclusion {store}" in row.detail and f"tmutil addexclusion {kek}" in row.detail, row
    (tmutil / "excluded").write_text(f"{store}\n")
    row = doctor.backups()
    assert row.status == doctor.WARN and str(kek) in row.detail and f"addexclusion {store}" not in row.detail, row
    # An engagement sealed from its first call has no plaintext a snapshot could hold.
    (tmutil / "excluded").write_text(f"{store}\n{kek}\n")
    (tmutil / "snapshots").write_text(_snapshot(datetime.now(UTC) - timedelta(hours=1)) + "\n")
    row = doctor.backups()
    assert row.status == doctor.OK and str(store) in row.detail, row
    assert "addexclusion" not in (tmutil / "log").read_text().removeprefix(made)
    # Off macOS there is no Time Machine, and other backups cannot be told.
    monkeypatch.setattr(keystore, "TMUTIL", None)
    row = doctor.backups()
    assert row.status == doctor.WARN and "cannot tell" in row.detail and str(store) in row.detail, row


def test_doctor_warns_on_a_snapshot_older_than_the_migration(home, tmutil):
    """Slice 2.1: a local snapshot taken before an engagement was migrated holds the plaintext the migration replaced."""
    _plain_call(PLAIN_ENGAGEMENT)
    migrate.migrate(PLAIN_ENGAGEMENT, keystore.FileCustody(), scope={})
    store, kek = records.engagement_dir(PLAIN_ENGAGEMENT).parent, keystore.FileCustody.path()
    (tmutil / "excluded").write_text(f"{store}\n{kek}\n")
    moved = next(e for e in audit.read(PLAIN_ENGAGEMENT) if e["kind"] == records.MIGRATED)
    when = datetime.strptime(moved["time"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    (tmutil / "snapshots").write_text(_snapshot(when + timedelta(hours=1)) + "\n")
    assert doctor.backups().status == doctor.OK
    older = _snapshot(when - timedelta(minutes=1))
    (tmutil / "snapshots").write_text(f"{older}\n{_snapshot(when + timedelta(hours=1))}\n")
    row = doctor.backups()
    assert row.status == doctor.WARN and older in row.detail and PLAIN_ENGAGEMENT in row.detail, row


def test_doctor_names_the_engagements_whose_evidence_is_not_sealed(home, tmutil):
    """Slice 2.1: an engagement whose chain names records written before sealing is refused by runs and reads until it
    is migrated, so doctor names each one with its command; a chain that does not verify is named too."""
    row = doctor.evidence_sealed()
    assert row.name == "evidence" and row.status == doctor.OK, row
    _plain_call(PLAIN_ENGAGEMENT)
    sealed.key(SEALED_ENGAGEMENT)
    row = doctor.evidence_sealed()
    assert row.status == doctor.WARN and f"knight evidence migrate {PLAIN_ENGAGEMENT} --scope <its signed scope> --pub <the operator's public key>" in row.detail, row
    assert SEALED_ENGAGEMENT not in row.detail, row
    migrate.migrate(PLAIN_ENGAGEMENT, keystore.FileCustody(), scope={})
    row = doctor.evidence_sealed()
    assert row.status == doctor.OK and "2 engagements" in row.detail, row
    audit.chain_path("eng-doctor-broken").write_text("not a chain\n")
    row = doctor.evidence_sealed()
    assert row.status == doctor.WARN and "eng-doctor-broken" in row.detail and "does not verify" in row.detail, row


def test_the_tools_row_names_a_missing_gpgv_an_uninstalled_tool_and_a_moved_id(tmp_path, monkeypatch):
    from knight import daemons, images, paths, supply
    from test_supply_lock import copy_repo, lock

    repo = copy_repo(tmp_path / "repo")
    daemon = daemons.lanes()
    held: dict[str, str] = {}
    monkeypatch.setattr(images, "image_id", lambda wanted, *, daemon: held.get(wanted))
    monkeypatch.setattr(supply, "on_a_mac", lambda: False)
    # gpgv on PATH and at none of the fixed places the install looks.
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: f"/usr/bin/{name}")
    monkeypatch.setattr(supply, "GPGV_PATHS", (str(tmp_path / "bin" / "gpgv"),), raising=False)
    row = doctor.tools_installed(repo, daemon)
    assert (row.name, row.status) == ("tools", doctor.FAIL), row
    assert f"gpgv is not at any of {tmp_path / 'bin' / 'gpgv'}, where knight tools install looks for it" in row.detail
    # ZAP, Playwright, Scrapling, garak, PyRIT and mcp-scan pin no identity and install as the tools exempt by name
    # (default D-A), so the row wants every one. smugglex and jwt_tool
    # install exempt by name too, and grpcurl, the Web Cache Vulnerability Scanner and ffuf install as naabu does,
    # each by its go.sum. No call can use rea, ghidra and re-identify on a machine that is no Mac, so the row wants none of them there and says how to ask for one.
    later = "left out of the install: rea, ghidra, re-identify, which no call can use on this machine; knight tools install --also NAME takes one"
    assert "not installed: nmap, naabu, zap, playwright, stealth, scrapling, jwt_tool, garak, pyrit, mcp-scan, nuclei, tshark, zeek, subfinder, s3scanner, dnsx, graphql-cop, " \
           "grpcurl, smugglex, web-cache-vulnerability-scanner, sqlmap, ffuf, invoke-atomic, kubescape, proxy; run knight tools install" in row.detail
    assert later in row.detail
    # gpgv found, and each tool installed with the id the daemon still holds.
    gpgv = tmp_path / "bin" / "gpgv"
    gpgv.parent.mkdir()
    gpgv.write_text("#!/bin/sh\nexit 0\n")
    gpgv.chmod(0o755)
    rows = {}
    for folder, tool in supply.locked_folders(repo).items():
        entry = lock(repo, folder)
        context = images.source_sha256(folder, repo, lock=supply.canonical_lock_bytes(entry))
        tag = f"knight-{folder}:{context[:16]}"
        held[tag] = "sha256:" + hashlib.sha256(tool.encode()).hexdigest()
        rows[tool] = {"tool": tool, "version": entry["version"], "lock_entry_sha256": supply.lock_sha256(entry),
                      "context_sha256": context, "tag": tag, "image_id": held[tag],
                      "daemon": {"name": daemon.name, "host": daemon.host}, "built": "2026-11-03T09:00:00+00:00"}
    paths.private_dir(supply.manifest_path().parent)
    paths.replace_private(supply.manifest_path(), json.dumps(rows).encode())
    row = doctor.tools_installed(repo, daemon)
    assert row.status == doctor.OK, row
    assert "nmap, naabu, zap, playwright, stealth, scrapling, jwt_tool, garak, pyrit, mcp-scan, nuclei, rea, ghidra, re-identify, tshark, zeek, subfinder, s3scanner, dnsx, graphql-cop, grpcurl, " \
           "smugglex, web-cache-vulnerability-scanner, sqlmap, ffuf, invoke-atomic, kubescape, proxy installed" in row.detail
    # A tool with no identity that is off the exempt list is named as not installable yet, and asked nothing of; naabu,
    # nuclei, subfinder, S3Scanner, dnsx and grpcurl, the Web Cache Vulnerability Scanner and ffuf pin the checksum database's key, so they install.
    with monkeypatch.context() as off:
        off.setattr(supply, "NO_IDENTITY_EXEMPT", frozenset({"zap"}))
        off.setattr(supply, "ORDERED", {})
        row = doctor.tools_installed(repo, daemon)
    assert "nmap, naabu, zap, nuclei, tshark, subfinder, s3scanner, dnsx, grpcurl, web-cache-vulnerability-scanner, ffuf, kubescape installed" in row.detail \
        and "not installable yet: playwright, stealth, scrapling" in row.detail, row
    # The daemon now gives nmap's tag another id: the image under it is not the one installed.
    held[rows["nmap"]["tag"]] = "sha256:" + "f" * 64
    row = doctor.tools_installed(repo, daemon)
    assert row.status == doctor.FAIL, row
    assert f"nmap's image {rows['nmap']['tag']} has id {'sha256:' + 'f' * 12}" in row.detail
    assert "run knight tools install" in row.detail


def test_the_tools_row_warns_for_an_image_the_daemon_lacks_and_fails_for_one_with_another_id(tmp_path, monkeypatch):
    # A call refuses a missing image as tool_not_installed, operator and uncounted (findings-C row
    # 15), so the row warns for it as for a tool not installed, naming the prune and the install. An image present
    # under the tag with another id is still not the one built, and still fails.
    from knight import daemons, images, paths, supply
    from test_supply_lock import copy_repo, lock

    repo = copy_repo(tmp_path / "repo")
    daemon = daemons.lanes()
    held: dict[str, str] = {}
    monkeypatch.setattr(images, "image_id", lambda wanted, *, daemon: held.get(wanted))
    gpgv = tmp_path / "bin" / "gpgv"
    gpgv.parent.mkdir()
    gpgv.write_text("#!/bin/sh\nexit 0\n")
    gpgv.chmod(0o755)
    monkeypatch.setattr(supply, "GPGV_PATHS", (str(gpgv),))
    rows = {}
    for folder, tool in supply.locked_folders(repo).items():
        entry = lock(repo, folder)
        context = images.source_sha256(folder, repo, lock=supply.effective_lock(folder, repo))
        tag = f"knight-{folder}:{context[:16]}"
        held[tag] = "sha256:" + hashlib.sha256(tool.encode()).hexdigest()
        rows[tool] = {"tool": tool, "version": entry["version"], "lock_entry_sha256": supply.lock_sha256(entry),
                      "context_sha256": context, "tag": tag, "image_id": held[tag],
                      "daemon": {"name": daemon.name, "host": daemon.host}, "built": "2026-11-03T09:00:00+00:00"}
    paths.private_dir(supply.manifest_path().parent)
    paths.replace_private(supply.manifest_path(), json.dumps(rows).encode())
    del held[rows["nmap"]["tag"]]
    row = doctor.tools_installed(repo, daemon)
    assert row.status == doctor.WARN, row
    assert (f"the daemon holds no image under nmap's tag {rows['nmap']['tag']}, as after a prune or a Docker reset, "
            "so its calls refuse tool_not_installed; run knight tools install to build it again") in row.detail, row
    assert "has id" not in row.detail and "naabu, zap, playwright, stealth, scrapling, jwt_tool, garak, pyrit, mcp-scan, nuclei, rea, ghidra, re-identify, tshark, zeek, subfinder, s3scanner, dnsx, graphql-cop, grpcurl, smugglex, web-cache-vulnerability-scanner, sqlmap, ffuf, invoke-atomic, kubescape, proxy installed" in row.detail, row
    held[rows["nmap"]["tag"]] = "sha256:" + "f" * 64
    row = doctor.tools_installed(repo, daemon)
    assert row.status == doctor.FAIL, row
    assert f"nmap's image {rows['nmap']['tag']} has id {'sha256:' + 'f' * 12}" in row.detail, row
    assert "no image under" not in row.detail, row


def test_the_tools_row_counts_an_install_only_at_the_build_context_in_force(tmp_path, monkeypatch):
    # A call runs a third-party tool only when the manifest holds a row at the context the folder
    # hashes to now (supply.installed_refusal), so the row counts an install the same way: a row for nmap at another
    # context, an install of an older nmap folder, is not installed, though its tag still has the recorded id.
    from knight import daemons, images, paths, supply
    from test_supply_lock import copy_repo, lock

    repo = copy_repo(tmp_path / "repo")
    daemon = daemons.lanes()
    held: dict[str, str] = {}
    monkeypatch.setattr(images, "image_id", lambda wanted, *, daemon: held.get(wanted))
    gpgv = tmp_path / "bin" / "gpgv"
    gpgv.parent.mkdir()
    gpgv.write_text("#!/bin/sh\nexit 0\n")
    gpgv.chmod(0o755)
    monkeypatch.setattr(supply, "GPGV_PATHS", (str(gpgv),))
    rows = {}
    for folder, tool in supply.locked_folders(repo).items():
        entry = lock(repo, folder)
        context = images.source_sha256(folder, repo, lock=supply.effective_lock(folder, repo))
        if tool == "nmap":
            context = "0" * 64
        tag = f"knight-{folder}:{context[:16]}"
        held[tag] = "sha256:" + hashlib.sha256(tool.encode()).hexdigest()
        rows[tool] = {"tool": tool, "version": entry["version"], "lock_entry_sha256": supply.lock_sha256(entry),
                      "context_sha256": context, "tag": tag, "image_id": held[tag],
                      "daemon": {"name": daemon.name, "host": daemon.host}, "built": "2026-11-03T09:00:00+00:00"}
    paths.private_dir(supply.manifest_path().parent)
    paths.replace_private(supply.manifest_path(), json.dumps(rows).encode())
    row = doctor.tools_installed(repo, daemon)
    assert row.status == doctor.WARN, row
    assert "not installed: nmap; run knight tools install" in row.detail, row
    assert "naabu, zap, playwright, stealth, scrapling, jwt_tool, garak, pyrit, mcp-scan, nuclei, rea, ghidra, re-identify, tshark, zeek, subfinder, s3scanner, dnsx, graphql-cop, grpcurl, smugglex, web-cache-vulnerability-scanner, sqlmap, ffuf, invoke-atomic, kubescape, proxy installed" in row.detail, row


def test_the_tools_row_warns_when_the_checkouts_lock_moved_under_an_installed_machine_lock_row(tmp_path, monkeypatch):
    # The machine lock's row wins over the committed tool.lock (the documented design), so a pull
    # that moves nmap's lock left the old lock in force with nothing said. The row now warns, and refuses nothing.
    from knight import daemons, images, paths, supply
    from test_supply_lock import copy_repo, edit_lock, lock

    repo = copy_repo(tmp_path / "repo")
    daemon = daemons.lanes()
    held: dict[str, str] = {}
    monkeypatch.setattr(images, "image_id", lambda wanted, *, daemon: held.get(wanted))
    gpgv = tmp_path / "bin" / "gpgv"
    gpgv.parent.mkdir()
    gpgv.write_text("#!/bin/sh\nexit 0\n")
    gpgv.chmod(0o755)
    monkeypatch.setattr(supply, "GPGV_PATHS", (str(gpgv),))
    supply.write_machine_lock({"nmap": lock(repo, "nmap")})
    rows = {}
    for folder, tool in supply.locked_folders(repo).items():
        entry = lock(repo, folder)
        context = images.source_sha256(folder, repo, lock=supply.effective_lock(folder, repo))
        tag = f"knight-{folder}:{context[:16]}"
        held[tag] = "sha256:" + hashlib.sha256(tool.encode()).hexdigest()
        rows[tool] = {"tool": tool, "version": entry["version"], "lock_entry_sha256": supply.lock_sha256(entry),
                      "context_sha256": context, "tag": tag, "image_id": held[tag],
                      "daemon": {"name": daemon.name, "host": daemon.host}, "built": "2026-11-03T09:00:00+00:00"}
    paths.replace_private(supply.manifest_path(), json.dumps(rows).encode())
    row = doctor.tools_installed(repo, daemon)
    assert row.status == doctor.OK and "moved" not in row.detail, row
    edit_lock(repo, "nmap", lambda entry: entry["artifacts"][0].update(sha256="e" * 64))
    row = doctor.tools_installed(repo, daemon)
    assert row.status == doctor.WARN, row
    assert "the checkout's lock for nmap moved; run knight tools install" in row.detail, row
    assert "nmap, naabu, zap, playwright, stealth, scrapling, jwt_tool, garak, pyrit, mcp-scan, nuclei, rea, ghidra, re-identify, tshark, zeek, subfinder, s3scanner, dnsx, graphql-cop, grpcurl, smugglex, web-cache-vulnerability-scanner, sqlmap, ffuf, invoke-atomic, kubescape, proxy installed" in row.detail, row


# --- The event log folder, knightd's heartbeat and the dead man's switch receiver ----------
# Each test below failed before its change: doctor had no event_log, heartbeat or deadman_receiver row.

DOCTOR_ENG = "doctor-check"
CANARY_HOST = "receiver.example.com"
CANARY_PATH = "ping-canary-5c1d"


def _tree(root):
    """Every part under `root`, not following a link, with what a write would change: its type and mode, size, inode
    and modification time."""
    if not root.exists():
        return {}
    found = {}
    for part in sorted(root.rglob("*")):
        st = os.lstat(part)
        found[str(part.relative_to(root))] = (st.st_mode, st.st_size, st.st_ino, st.st_mtime_ns)
    return found


def test_doctor_reports_the_event_log_folder_state(home, monkeypatch):
    """The event log row reads ok with no log yet and makes no folder; ok once events are written, owner-only and
    under the cap; and warns, never fails, for a folder or file others can read, a file past the cap, and a link or a
    part that is not this user's folder or regular file, which it never follows."""
    from knight import eventlog

    folder = home / eventlog.FOLDER
    row = doctor.event_log()
    assert row.name == "event log" and row.status == doctor.OK and "no event log yet" in row.detail, row
    assert not folder.exists() and not home.exists()
    home.mkdir(mode=0o700)
    assert eventlog.emit("heartbeat") and eventlog.emit("run_started", engagement=DOCTOR_ENG, calls=1)
    row = doctor.event_log()
    assert row.status == doctor.OK and f"{folder} is owner-only" in row.detail, row
    engaged = folder / eventlog.ENGAGEMENTS / DOCTOR_ENG / eventlog.ENGAGEMENT_FILE
    for part, mode in ((folder, 0o755), (engaged, 0o644)):
        part.chmod(mode)
        row = doctor.event_log()
        assert row.status == doctor.WARN and f"readable by others: {part}" in row.detail, (part, row)
        part.chmod(0o700 if part.is_dir() else 0o600)
    assert doctor.event_log().status == doctor.OK
    cap = eventlog.MAX_FILE_BYTES
    monkeypatch.setattr(eventlog, "MAX_FILE_BYTES", 16)
    row = doctor.event_log()
    assert row.status == doctor.WARN and "past the cap" in row.detail and str(engaged) in row.detail, row
    monkeypatch.setattr(eventlog, "MAX_FILE_BYTES", cap)
    outside = home.parent / "outside.jsonl"
    outside.write_bytes(b"x")
    outside.chmod(0o644)
    engaged.unlink()
    engaged.symlink_to(outside)
    row = doctor.event_log()
    assert row.status == doctor.WARN and f"not the folder or regular file of this user the event log keeps there: {engaged}" in row.detail, row
    assert outside.read_bytes() == b"x" and stat.S_IMODE(outside.stat().st_mode) == 0o644
    engaged.unlink()
    shutil.rmtree(folder)
    folder.write_bytes(b"")
    row = doctor.event_log()
    assert row.status == doctor.WARN and f"not the folder or regular file of this user the event log keeps there: {folder}" in row.detail, row


def test_doctor_reports_a_stale_heartbeat_for_a_running_knightd(short_home, threads_end_with_their_test, monkeypatch):
    """The heartbeat row, by the same lock holder check as knight status: ok with knightd down; for a running knightd,
    ok with the age of a heartbeat that is its own and recent, and a warning for none yet, for one older than
    STALE_HEARTBEATS heartbeat periods, for one that is not the running knightd's, and when the lock file cannot be
    read."""
    import knightd_fixtures as kf

    from knight import intake, knightd, observe, paths

    now = [1000.0]
    monkeypatch.setattr(observe, "clock", lambda: now[0])
    me = os.getpid()
    row = doctor.heartbeat()
    assert row.name == "heartbeat" and row.status == doctor.OK and row.detail == "knightd is down", row
    stale_after = doctor.STALE_HEARTBEATS * knightd.HEARTBEAT_SECONDS
    with kf.running() as daemon:
        row = doctor.heartbeat()
        assert row.status == doctor.WARN and f"knightd (pid {me}) runs and has written no heartbeat" in row.detail, row
        daemon.beat(True, 0.0)
        now[0] = 1003.0
        row = doctor.heartbeat()
        assert row.status == doctor.OK and row.detail == f"knightd (pid {me}) made a healthy pass 3s ago", row
        now[0] = 1000.0 + stale_after
        assert doctor.heartbeat().status == doctor.OK
        now[0] = 1000.0 + stale_after + 1
        row = doctor.heartbeat()
        assert row.status == doctor.WARN and f"knightd (pid {me}) last made a healthy pass {int(stale_after) + 1}s ago" in row.detail, row
        record = {"v": 1, "pid": os.getppid(), "started": knightd.process_started(os.getppid()), "time": now[0]}
        paths.replace_volatile(paths.home() / "run" / observe.HEARTBEAT_FILE, json.dumps(record).encode("ascii"))
        row = doctor.heartbeat()
        assert row.status == doctor.WARN and f"is not the running knightd's (pid {me})" in row.detail, row
        # The running knightd's pid with another start time, or none, is a process that had its pid
        # before it, so that heartbeat is stale too.
        for started in (knightd.process_started(me) + 1, None):
            record = {"v": 1, "pid": me, "started": started, "time": now[0]}
            paths.replace_volatile(paths.home() / "run" / observe.HEARTBEAT_FILE, json.dumps(record).encode("ascii"))
            assert observe.read_heartbeat() == record
            row = doctor.heartbeat()
            assert row.status == doctor.WARN and f"is not the running knightd's (pid {me})" in row.detail, row

        def unreadable(self):
            raise intake.ClientError(f"{self.folder / 'knightd.pid'} is not a file this user owns")

        with monkeypatch.context() as m:
            m.setattr(intake.Client, "holder", unreadable)
            row = doctor.heartbeat()
        assert row.status == doctor.WARN and "not known whether knightd runs" in row.detail, row
    assert doctor.heartbeat().detail == "knightd is down"


def _alerts(home, body, mode=0o600):
    home.mkdir(mode=0o700, exist_ok=True)
    path = home / "alerts.toml"
    path.write_text(body, encoding="utf-8")
    path.chmod(mode)
    return path


def test_doctor_reports_the_receiver_state_and_never_the_address(home, monkeypatch):
    """The receiver row reads alerts.toml through deadman.load: ok when the switch is on, and a warning naming why it
    is off otherwise, with no receiver set among them; no detail holds the receiver's host or path, and no sender is
    made."""
    from knight import deadman

    monkeypatch.setattr(deadman, "https_sender", lambda *a, **k: pytest.fail("doctor made a sender"))
    row = doctor.deadman_receiver()
    assert row.name == "dead man's switch" and row.status == doctor.WARN and row.detail.startswith(deadman.NO_RECEIVER), row
    url = f"https://{CANARY_HOST}/{CANARY_PATH}"
    rows = []
    path = _alerts(home, f'[deadman]\nurl = "{url}"\nend_url = "{url}/end"\n')
    rows.append(doctor.deadman_receiver())
    assert rows[-1].status == doctor.OK and rows[-1].detail.startswith(deadman.ON + ":"), rows[-1]
    path.chmod(0o644)
    rows.append(doctor.deadman_receiver())
    assert rows[-1].status == doctor.WARN and "make it owner-only" in rows[-1].detail, rows[-1]
    _alerts(home, f'[deadman]\nurl = "http://{CANARY_HOST}/{CANARY_PATH}"\n')
    rows.append(doctor.deadman_receiver())
    assert rows[-1].status == doctor.WARN and "is not an https address" in rows[-1].detail, rows[-1]
    _alerts(home, f'[deadman]\nurl = "{url}"\nsecret = "{CANARY_PATH}"\n')
    rows.append(doctor.deadman_receiver())
    assert rows[-1].status == doctor.WARN, rows[-1]
    for row in rows:
        assert CANARY_HOST not in row.detail and CANARY_PATH not in row.detail, row


def test_doctor_makes_no_network_call_and_writes_nothing(home, monkeypatch):
    """The three rows open no socket, run no command and send nothing, and leave every part of the Knight home as it
    was, with a running knightd's fresh heartbeat, an event log and a receiver set; with no event log they make none."""
    import socket
    import urllib.request

    from knight import deadman, eventlog, intake, knightd, observe, paths

    tried = []

    def refused(*args, **kwargs):
        tried.append(args)
        raise AssertionError(f"doctor reached out: {args!r}")

    for name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, name, refused)
    monkeypatch.setattr(socket, "create_connection", refused)
    monkeypatch.setattr(urllib.request, "urlopen", refused)
    monkeypatch.setattr(deadman, "https_sender", refused)
    monkeypatch.setattr(doctor, "_run", refused)
    monkeypatch.setattr(doctor.subprocess, "run", refused)

    def rows():
        return [doctor.event_log(), doctor.heartbeat(), doctor.deadman_receiver()]

    assert [r.status for r in rows()] == [doctor.OK, doctor.OK, doctor.WARN]
    assert not home.exists()
    _alerts(home, f'[deadman]\nurl = "https://{CANARY_HOST}/{CANARY_PATH}"\n')
    assert eventlog.emit("heartbeat") and eventlog.emit("run_started", engagement=DOCTOR_ENG, calls=1)
    me = os.getpid()
    monkeypatch.setattr(intake.Client, "holder", lambda self: me)
    record = {"v": 1, "pid": me, "started": knightd.process_started(me), "time": observe.clock()}
    paths.replace_volatile(paths.private_dir(home / "run") / observe.HEARTBEAT_FILE, json.dumps(record).encode("ascii"))
    before = _tree(home)

    def no_write(*args, **kwargs):
        tried.append(args)
        raise AssertionError(f"doctor wrote: {args!r}")

    with monkeypatch.context() as m:
        for name in ("write_private", "replace_private", "replace_volatile", "private_dir"):
            m.setattr(paths, name, no_write)
        m.setattr(eventlog, "emit", no_write)
        assert [r.status for r in rows()] == [doctor.OK, doctor.OK, doctor.OK]
    assert not tried
    assert _tree(home) == before
    shutil.rmtree(home / eventlog.FOLDER)
    assert rows()[0].status == doctor.OK and not (home / eventlog.FOLDER).exists()


# --- The broker keys row, read from each engagement's verified audit chain ------------------------------
# Each test below failed before its change: doctor had no broker keys row.

BROKER_ENGAGEMENT = "eng-doctor-broker"
BROKER_KEY_ID = "0123456789abcdef"
BROKER_CALL = "a" * 32


def at_days_ago(monkeypatch, days, kind, data, engagement=BROKER_ENGAGEMENT):
    """One chain entry of `kind` written as if `days` days ago."""
    stamp = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with monkeypatch.context() as m:
        m.setattr(audit, "_now", lambda: stamp)
        audit.append(engagement, kind, data)


def key_added(monkeypatch, days=1, source="censys", key_id=BROKER_KEY_ID):
    at_days_ago(monkeypatch, days, "tool_key", {"op": "added", "source": source, "key_id": key_id, "replaced": None})


def brokered_query(call_id=BROKER_CALL, source="censys", key_id=BROKER_KEY_ID, **counts):
    audit.append(BROKER_ENGAGEMENT, "osint_query", {"call_id": call_id, "source": source, "status": "done", "sent": True, "key_id": key_id, **counts})


def test_the_broker_keys_row_is_ok_with_no_engagement_and_comes_last(home):
    row = doctor.broker_keys()
    assert row.name == "broker keys" and row.status == doctor.OK, row
    assert doctor.ROWS[-1] == (doctor.MACHINE, "broker keys", "broker_keys")
    # A chain that does not verify is left to the evidence row.
    broken = audit.chain_path("eng-doctor-broken")
    broken.parent.mkdir(parents=True, exist_ok=True)
    broken.write_text("not a chain\n")
    row = doctor.broker_keys()
    assert row.status == doctor.OK and "eng-doctor-broken" not in row.detail, row


def test_the_broker_keys_row_names_a_keyed_source_the_chain_asked_with_no_key_stored(home, monkeypatch):
    # The chain asked censys, whose lookups run through a broker, and names no key for it: each of those lookups is
    # refused tool_key_missing until one is added. A source with no broker, crtsh, takes no key and is never named.
    audit.append(BROKER_ENGAGEMENT, "osint_query", {"call_id": BROKER_CALL, "source": "crtsh", "status": "done", "sent": True})
    assert doctor.broker_keys().status == doctor.OK
    audit.append(BROKER_ENGAGEMENT, "osint_query", {"call_id": "b" * 32, "source": "censys", "status": "refused", "sent": False, "reason_code": "tool_key_missing"})
    row = doctor.broker_keys()
    assert row.status == doctor.WARN and "source censys" in row.detail and BROKER_ENGAGEMENT in row.detail, row
    assert "knight osint key add" in row.detail and "crtsh" not in row.detail
    key_added(monkeypatch)
    assert doctor.broker_keys().status == doctor.OK
    audit.append(BROKER_ENGAGEMENT, "tool_key", {"op": "removed", "source": "censys", "key_id": BROKER_KEY_ID})
    assert doctor.broker_keys().status == doctor.WARN


def test_the_broker_keys_row_names_a_source_whose_brokers_refused_or_lost_a_report(home, monkeypatch):
    key_added(monkeypatch)
    brokered_query(broker_requests=1, broker_refused={})
    assert doctor.broker_keys().status == doctor.OK
    # Two queries of one call carry the same counts, so the call is counted once.
    brokered_query(call_id="c" * 32, broker_requests=3, broker_refused={"path": 2, "body": 1})
    brokered_query(call_id="c" * 32, broker_requests=3, broker_refused={"path": 2, "body": 1})
    row = doctor.broker_keys()
    assert row.status == doctor.WARN and "refused 3 requests (body 1, path 2)" in row.detail and "source censys" in row.detail, row
    assert "lost" not in row.detail
    brokered_query(call_id="d" * 32, broker_report="lost", broker_requests=None, broker_refused=None)
    row = doctor.broker_keys()
    assert f"the broker report of 1 lookup of source censys in engagement {BROKER_ENGAGEMENT} was lost" in row.detail, row


@needs_opa
@pytest.mark.parametrize(("days", "max_days", "status", "words"), [
    (59, None, "ok", None), (60, None, "warn", "60 days old"), (89, None, "warn", "refused from 90 days"),
    (90, None, "warn", "past its max age of 90 days"), (19, 30, "ok", None), (20, 30, "warn", "refused from 30 days"),
    (30, 30, "warn", "past its max age of 30 days"),
])
def test_the_broker_keys_row_warns_of_a_key_60_days_old_or_two_thirds_of_its_max(signed, box, brokers, monkeypatch, days, max_days, status, words):
    # The age runs from the chain's tool_key entry, as the lookup's refusal reads it. The max is the one the key's last
    # brokered lookup was held to: the key_max_age_days of its start, or of its key_too_old refusal when the lookup was
    # refused before any start, and 90 days when neither names one. The warning
    # comes at 60 days, or two thirds of a lower max. The key and the lookup are written by osint.add_key and a real
    # censys lookup, so doctor reads the entries Knight writes (the start was written by hand).
    doc = verified(signed, sources=CENSYS_SOURCES, **({} if max_days is None else {"key_max_age_days": max_days}))
    key_id = aged_key(monkeypatch, doc, days)
    if max_days is not None:
        result = censys_lookup(box, doc)
        assert result.status == ("refused" if days >= max_days else "done"), result.reasons
    row = doctor.broker_keys()
    assert row.status == status, row
    if words is not None:
        assert words in row.detail and key_id in row.detail and "knight osint key add" in row.detail, row


def test_the_broker_keys_row_skips_a_closed_engagement(signed, idle_daemons, monkeypatch):
    # Close destroyed the engagement's keys with the rest of its store and it takes no new one, so a key that was due
    # for replacing is never named once the engagement is closed (it was).
    path, public = signed
    doc = verified(signed, sources=CENSYS_SOURCES)
    aged_key(monkeypatch, doc, 89)
    row = doctor.broker_keys()
    assert row.status == doctor.WARN and "lab-001" in row.detail, row
    sealed.key("lab-001", doc)
    audit.halt("lab-001", "the test is over", "operator")
    close.close("lab-001", doc["operator"], path.parent / "op.key", public, verified_scope=doc)
    assert audit.closed_entry(audit.entries("lab-001")) is not None
    row = doctor.broker_keys()
    assert row.status == doctor.OK and "lab-001" not in row.detail, row


# --- Mutation coverage for the knight-net doctor rows and vm neighbours ------------------------
# Each test below pins detail or status a surviving mutant changed.


def test_net_runtimes_skip_detail_names_why_it_was_skipped(net_confined):
    # 642: off macOS the net runtimes row carries the knight-net SKIP reason, not the generic skipped line.
    net_confined.setattr(doctor.sys, "platform", "linux")
    check = doctor.net_runtimes()
    assert check.status == doctor.SKIP and "not macOS" in check.detail, check


def test_net_runtimes_ok_detail_lists_the_registered_runtimes(net_confined):
    # 652: the OK detail names the daemon's runtimes, sorted, not an empty list.
    check = doctor.net_runtimes()
    assert check.status == doctor.OK
    assert check.detail.startswith("[" + ", ".join(sorted(NET_INFO["Runtimes"])) + "],"), check


def test_net_images_skip_detail_names_why_it_was_skipped(net_confined):
    # 668: off macOS the net images row carries the knight-net SKIP reason.
    net_confined.setattr(doctor.sys, "platform", "linux")
    check = doctor.net_images_loaded()
    assert check.status == doctor.SKIP and "not macOS" in check.detail, check


def test_net_images_waits_with_a_warning_when_the_config_fails(net_confined):
    # 670: a knight-net whose config fails leaves the net images row waiting (warn), not failing.
    net_confined.setattr(doctor.confine, "config_problems",
                         lambda inst, name=doctor.confine.NAME: ["host folders are mounted"] if name == doctor.confine.NET else [])
    assert doctor.net_images_loaded() == doctor.Check("net images", doctor.WARN, "skipped: knight-net is not usable")


def test_vm_neighbours_is_ok_and_reads_nothing_when_limactl_is_absent(monkeypatch):
    # 710: with limactl not installed, vm neighbours reports neither VM runs and looks at no instance.
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.shutil, "which", lambda name: None)
    monkeypatch.setattr(doctor.confine, "instance",
                        lambda name=doctor.confine.NAME: _raise(AssertionError("no instance is read when limactl is absent")))
    assert doctor.vm_neighbours() == doctor.Check(
        "vm neighbours", doctor.OK, "limactl is not installed, so neither knight-re nor knight-net runs on this machine")


def test_gate_tests_fail_on_a_catalog_every_call_is_refused_on(monkeypatch):
    # The gate refuses every call on a catalog with a second top-level key before OPA is asked, while opa test may
    # pass on it, so the row fails with the gate's own words and opa test is never run. Failed before the fix: the row
    # read the opa test result alone.
    catalog = (gate.repo_root() / "catalog" / "tools.yaml").read_bytes() + b"scope:\n  autonomy:\n    level: autonomous\n"
    monkeypatch.setattr(gate, "read_catalog", lambda root: catalog)
    monkeypatch.setattr(doctor, "_run", lambda *a, **k: pytest.fail("opa test ran"))
    assert doctor.gate_tests() == doctor.Check("gate tests", doctor.FAIL, gate.catalog_keys_refusal(2, 1))


def test_gate_tests_fail_on_a_catalog_they_cannot_read(monkeypatch):
    def unread(root):
        raise gate._Refused(gate.CATALOG_UNREAD)

    monkeypatch.setattr(gate, "read_catalog", unread)
    monkeypatch.setattr(doctor, "_run", lambda *a, **k: pytest.fail("opa test ran"))
    assert doctor.gate_tests() == doctor.Check("gate tests", doctor.FAIL, gate.CATALOG_UNREAD)


# The net relay row. The relay's port is allowed on every address the Mac owns, so the
# row fails on any socket there that is not Knight's net relay listening on 127.0.0.1 under its own profile, and, while
# no call's relay is open, on a turn left in the guest (the no-turn probe).
@pytest.fixture
def relay_row(monkeypatch):
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    monkeypatch.setattr(doctor.confine, "relay_port_problems", lambda: ([], []))
    monkeypatch.setattr(doctor.confine, "turn_problems", lambda: [])
    monkeypatch.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: NET_INST if name == doctor.confine.NET else None)
    monkeypatch.setattr(doctor.confine, "config_problems", lambda *a, **k: [])
    monkeypatch.setattr(doctor.confine, "parent_pid", lambda pid: 9000)
    return monkeypatch


def test_the_net_relay_row_is_ok_with_the_port_free_and_no_turn(relay_row):
    assert doctor.net_relay() == doctor.Check("net relay", doctor.OK, doctor.NET_RELAY_OK)


def test_the_net_relay_row_fails_on_anything_on_the_port_but_knights_relay(relay_row):
    said = "nc (pid 77) holds port 60023 and is not Knight's net relay under its own profile"
    relay_row.setattr(doctor.confine, "relay_port_problems", lambda: ([said], []))
    check = doctor.net_relay()
    assert check.status == doctor.FAIL and said in check.detail


def test_the_net_relay_row_fails_on_a_turn_left_while_no_relay_is_open(relay_row):
    left = "a turn may be left in knight-net's guest: sandbox/vm/knight-net.sh probe no-turn failed"
    relay_row.setattr(doctor.confine, "turn_problems", lambda: [left])
    check = doctor.net_relay()
    assert check.status == doctor.FAIL and left in check.detail


def test_the_net_relay_row_reads_no_turn_while_a_calls_relay_is_open(relay_row):
    asked = []
    relay_row.setattr(doctor.confine, "relay_port_problems", lambda: ([], [4242]))
    relay_row.setattr(doctor.confine, "turn_problems", lambda: asked.append(True) or ["never asked"])
    check = doctor.net_relay()
    assert check.status == doctor.OK and "pid 4242" in check.detail and asked == []


def test_the_net_relay_row_fails_when_the_port_cannot_be_read_and_skips_off_macos(relay_row):
    relay_row.setattr(doctor.confine, "relay_port_problems", lambda: _raise(doctor.confine.ConfineError("could not list the holders of port 60023 (lsof failed or timed out)")))
    assert doctor.net_relay().status == doctor.FAIL
    relay_row.setattr(doctor.sys, "platform", "linux")
    assert doctor.net_relay().status == doctor.SKIP


def test_the_net_relay_row_reads_no_turn_when_knight_net_is_not_running(relay_row):
    asked = []
    relay_row.setattr(doctor.confine, "turn_problems", lambda: asked.append(True) or ["never asked"])
    relay_row.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: {**NET_INST, "status": "Stopped"} if name == doctor.confine.NET else None)
    check = doctor.net_relay()
    assert check.status == doctor.OK and "not running" in check.detail and asked == []


# The row read "not running" on any answer _net_instance gave, a config problem or an unreadable
# instance included, and read any relay on the port as a running call's. It now decides on knight-net's status alone,
# and warns on anything else; a relay whose run loop is gone (its parent is pid 1 or unreadable) is an orphan.
@pytest.mark.parametrize("found", [lambda name=None: _raise(doctor.confine.ConfineError("limactl list failed")),
                                   lambda name=None: {**NET_INST, "status": "Broken"}])
def test_the_net_relay_row_warns_when_knight_nets_status_says_neither_running_nor_stopped(relay_row, found):
    asked = []
    relay_row.setattr(doctor.confine, "turn_problems", lambda: asked.append(True) or [])
    relay_row.setattr(doctor.confine, "instance", found)
    check = doctor.net_relay()
    assert check.status == doctor.WARN and "not running" not in check.detail and asked == [], check


def test_the_net_relay_row_reads_the_turn_of_a_running_knight_net_whose_config_fails(relay_row):
    left = "a turn may be left in knight-net's guest: sandbox/vm/knight-net.sh probe no-turn failed"
    relay_row.setattr(doctor.confine, "config_problems", lambda *a, **k: ["vmType is qemu"])
    relay_row.setattr(doctor.confine, "turn_problems", lambda: [left])
    check = doctor.net_relay()
    assert check.status == doctor.FAIL and left in check.detail


def test_the_net_relay_row_is_ok_when_knight_net_is_not_created(relay_row):
    relay_row.setattr(doctor.confine, "instance", lambda name=None: None)
    assert doctor.net_relay().status == doctor.OK


@pytest.mark.parametrize("parent", [1, None])
def test_the_net_relay_row_warns_on_a_relay_whose_run_loop_is_gone(relay_row, parent):
    relay_row.setattr(doctor.confine, "relay_port_problems", lambda: ([], [4242]))
    relay_row.setattr(doctor.confine, "parent_pid", lambda pid: parent)
    check = doctor.net_relay()
    assert check.status == doctor.WARN and "orphan" in check.detail and "4242" in check.detail, check


@pytest.mark.parametrize(("made_with", "read_with"), [("1", None), (None, "1")])
def test_the_net_images_row_reads_the_same_whatever_the_lab_tests_switch(net_confined, home, tmp_path, made_with, read_with):
    # An export made under the lab tests' switch carries the lab page's image, and one
    # made without it does not; doctor's row reads either the same, whatever the switch says when it runs.
    switch = doctor.images.NET_LAB_SWITCH
    if made_with is None:
        net_confined.delenv(switch, raising=False)
    else:
        net_confined.setenv(switch, made_with)
    refs = _net_loaded(net_confined, tmp_path)
    if read_with is None:
        net_confined.delenv(switch, raising=False)
    else:
        net_confined.setenv(switch, read_with)
    check = doctor.net_images_loaded()
    assert check.status == doctor.OK and check.detail.startswith(f"{len(refs)} images"), check


# --- Doctor's re images row --------------------------------
# sandbox/vm/knight-re.sh build loads knight re images export's tars and checks each id as it loads, and a call asks knight-re for
# its own image's id (images._re_loaded); nothing asked for all of them before the first call, so a build that left
# another set was found one refused call later. The re images row is the net images row for knight-re: the manifest
# beside LIMA_HOME, each line mapped back to its image by its tar's name (images.re_refs), and knight-re's daemon asked
# for ids alone. Each test below failed before its change: doctor had no re images row, and images had no re_refs.

def _re_loaded(confined, tmp_path, change=None):
    """knight-re's manifest beside LIMA_HOME as knight re images export writes it for the images profiles/re names now,
    and knight-re's daemon holding each under its name with the recorded id; `change` breaks one. Returns the refs."""
    confined.setenv("LIMA_HOME", str(tmp_path / "vms"))
    refs = doctor.images.re_refs()
    ids = {ref: "sha256:" + hashlib.sha256(ref.encode()).hexdigest() for ref in refs.values()}
    lines = [f"{'a' * 64}  {file}  {ids[ref]}" for file, ref in refs.items()]
    first = next(iter(refs.values()))
    on_re = dict(ids)
    if change == "moved":
        on_re[first] = "sha256:" + "b" * 64
    elif change == "absent":
        on_re[first] = None
    elif change == "stale line":
        lines.append(f"{'a' * 64}  knight-ghidra-0123456789abcdef.tar  sha256:{'c' * 64}")
    elif change == "missing line":
        # Another file's line in its place, never the line alone taken away: with one profile in profiles/re the
        # manifest would be empty, which has words of its own (05:05).
        lines[0] = f"{'a' * 64}  knight-other-0123456789abcdef.tar  sha256:{'d' * 64}"
    folder = tmp_path / "knight-re-images"
    folder.mkdir(parents=True)
    if change != "no manifest":
        (folder / "manifest").write_text("".join(f"{line}\n" for line in lines))
    knight_re = object()
    confined.setattr(doctor.daemons, "knight_re", lambda: None if change == "no socket" else knight_re)

    def image_id(wanted, *, daemon):
        assert daemon is knight_re, "the re images row asked a daemon other than knight-re's"
        if change == "daemon error":
            raise doctor.daemons.DaemonError("the Docker daemon knight-re did not answer")
        return on_re[wanted]

    confined.setattr(doctor.images, "image_id", image_id)
    # A tool of others' install record is held by the row as by a call; a home with no record has none, so these
    # tests stand it in, and the tests below use the real one.
    confined.setattr(doctor.supply, "installed_refusal", lambda bound, image_id, root=None: None)
    return refs


def test_the_re_role_runs_knight_re_re_runtimes_and_re_images():
    assert [name for group, name, _ in doctor.ROWS if group == doctor.RE] == ["knight-re", "re runtimes", "re images"]


def test_re_refs_names_each_tar_as_the_export_names_it_for_the_images_profiles_re_builds():
    refs = doctor.images.re_refs()
    builds = [name for kind, name in doctor.images.re_images()]
    assert builds and all(kind == "build" for kind, _ in doctor.images.re_images())
    assert sorted(ref.split(":")[0] for ref in refs.values()) == sorted(f"knight-{name}" for name in builds)
    assert all(file == doctor.images._net_file(ref) for file, ref in refs.items())


def test_re_images_reads_ok_when_each_manifest_image_is_on_knight_re_with_its_recorded_id(confined, home, tmp_path):
    refs = _re_loaded(confined, tmp_path)
    assert refs and all(ref.startswith("knight-") for ref in refs.values())
    check = doctor.re_images_loaded()
    assert check == doctor.Check("re images", doctor.OK, f"{len(refs)} images, each under the name a call runs it by "
                                                        "with the id knight re images export recorded"), check


@pytest.mark.parametrize(("change", "phrase"), [
    ("moved", "on knight-re, and knight re images export recorded sha256:"),
    ("absent", "is not on knight-re"),
    ("stale line", "the manifest's knight-ghidra-0123456789abcdef.tar names no image a knight-re call runs now"),
    ("missing line", "is not in knight-re's manifest"),
    ("no manifest", "manifest is missing"),
    ("no socket", "knight-re's Docker socket"),
    ("daemon error", "the Docker daemon knight-re did not answer"),
])
def test_re_images_fails_a_loaded_image_whose_id_is_not_the_one_the_export_recorded(confined, home, tmp_path, change, phrase):
    _re_loaded(confined, tmp_path, change)
    check = doctor.re_images_loaded()
    assert check.name == "re images" and check.status == doctor.FAIL and phrase in check.detail, check
    if change in ("moved", "absent", "stale line", "missing line"):
        # The words a call's own refusal ends with: build alone on a knight-re that has run no call.
        assert check.detail.endswith(doctor.images.RE_RELOAD), check
    # The confinement row reads other things, and a manifest never fails it.
    assert doctor.re_vm().status == doctor.OK


def test_re_images_fails_an_export_folder_that_others_may_write(confined, home, tmp_path):
    _re_loaded(confined, tmp_path)
    (tmp_path / "knight-re-images").chmod(0o775)
    check = doctor.re_images_loaded()
    assert check.name == "re images" and check.status == doctor.FAIL, check
    assert check.detail.startswith(f"{tmp_path.resolve() / 'knight-re-images'} is refused: it is writable by its group or by everyone"), check


@pytest.mark.parametrize(("platform", "status", "said"), [
    ("linux", doctor.SKIP, "not macOS"), ("darwin", doctor.WARN, "skipped: knight-re is not usable")])
def test_re_images_is_not_checked_off_macos_and_a_warning_while_knight_re_is_stopped(confined, home, tmp_path, platform, status, said):
    _re_loaded(confined, tmp_path)
    confined.setattr(doctor.sys, "platform", platform)
    confined.setattr(doctor.confine, "instance", lambda name=doctor.confine.NAME: {**INST, "status": "Stopped"} if name == doctor.confine.NAME else None)
    check = doctor.re_images_loaded()
    assert (check.name, check.status) == ("re images", status) and said in check.detail, check


# A call holds a tool of others to its install record as well
# (images._re_loaded), and re-identify, Ghidra and REA are all tools of others; the row asked for the id alone, so it read
# ok in a home where every call is refused. An answer that is no image id raised ImageError through the row, and
# run_all catches nothing, so doctor ended with no row printed; the net images row shares the check. Each test below
# failed before its change.
REAL_INSTALLED_REFUSAL = doctor.supply.installed_refusal


def test_re_images_fails_a_tool_of_others_that_has_no_install_record_as_its_call_would(confined, home, tmp_path):
    refs = _re_loaded(confined, tmp_path)
    confined.setattr(doctor.supply, "installed_refusal", REAL_INSTALLED_REFUSAL)
    others = [ref for ref in refs.values() if doctor.images.third_party(ref.split(":")[0].removeprefix("knight-"))]
    assert others, "profiles/re names no tool of others, so this test shows nothing"
    check = doctor.re_images_loaded()
    assert check.name == "re images" and check.status == doctor.FAIL, check
    assert check.detail.count(f"{doctor.supply.NOT_INSTALLED}: build folder ") == len(others), check
    assert "run knight tools install" in check.detail, check


def test_re_images_holds_each_image_to_its_install_record_with_the_id_knight_re_gives(confined, home, tmp_path):
    refs = _re_loaded(confined, tmp_path)
    asked = []

    def installed_refusal(bound, image_id, root=None):
        asked.append((bound, image_id))
        return f"{doctor.supply.ID_MOVED}: stand-in for {bound}" if len(asked) == 1 else None

    confined.setattr(doctor.supply, "installed_refusal", installed_refusal)
    check = doctor.re_images_loaded()
    # Asked as a call asks it: the folder's exec_sha256 name at the hash its tag carries, and the id knight-re gave.
    assert [(bound.partition("@")[0], bound.partition("@")[2][:16], found) for bound, found in asked] == [
        (f"build:{ref.split(':')[0].removeprefix('knight-')}", ref.split(":")[1], "sha256:" + hashlib.sha256(ref.encode()).hexdigest())
        for ref in refs.values()]
    assert check == doctor.Check("re images", doctor.FAIL, f"{doctor.supply.ID_MOVED}: stand-in for {asked[0][0]}"), check


def _not_an_id(wanted, *, daemon):
    raise doctor.images.ImageError(f"the Docker daemon gave {wanted} the id 'x', which is not sha256:<64 hexadecimal characters>")


def test_re_images_fails_on_an_answer_that_is_no_image_id_and_never_ends_doctor(confined, home, tmp_path):
    _re_loaded(confined, tmp_path)
    confined.setattr(doctor.images, "image_id", _not_an_id)
    check = doctor.re_images_loaded()
    assert check.name == "re images" and check.status == doctor.FAIL and "which is not sha256:<64 hexadecimal" in check.detail, check


def test_net_images_fails_on_an_answer_that_is_no_image_id_and_never_ends_doctor(net_confined, home, tmp_path):
    _net_loaded(net_confined, tmp_path)
    net_confined.setattr(doctor.images, "image_id", _not_an_id)
    check = doctor.net_images_loaded()
    assert check.name == "net images" and check.status == doctor.FAIL and "which is not sha256:<64 hexadecimal" in check.detail, check


RE_INFO = {"Runtimes": {"runc": {"path": "runc"}, "runsc": {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap"]}},
           "SecurityOptions": [], "LoggingDriver": "none", "ServerVersion": "29.9.3"}


@pytest.mark.parametrize(("mark", "said"), [
    ("ours", None), (None, "nothing says which build script made this machine"), ("0" * 64, "another sandbox/vm/provision.sh than this checkout's made this machine"),
    ("", "another sandbox/vm/provision.sh than this checkout's made this machine"), (b"\xff", "cannot be read"),
], ids=["ours", "none", "another", "empty", "unread"])
def test_a_machine_another_build_script_made_never_reads_ok(confined, mark, said):
    # A machine made before keeps the gVisor of that day, and doctor said ok. Failed before.
    confined.setattr(doctor.confine, "docker_info", lambda: RE_INFO)
    path = doctor.confine.built_by_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if mark == "ours":
        mark = hashlib.sha256((doctor.repo_root() / "sandbox" / "vm" / "provision.sh").read_bytes()).hexdigest() + "\n"
    if mark is not None:
        path.write_bytes(mark if isinstance(mark, bytes) else mark.encode())
    check = doctor.re_runtimes()
    if said is None:
        assert check.status == doctor.OK and "made by this checkout's build script" in check.detail, check
    else:
        assert check.status == doctor.WARN and said in check.detail and "sandbox/vm/knight-re.sh delete, then create, build and start" in check.detail, check
    # What the daemon itself gets wrong is still a failure, whatever the mark says.
    confined.setattr(doctor.confine, "docker_info", lambda: RE_INFO | {"LoggingDriver": "json-file"})
    assert doctor.re_runtimes().status == doctor.FAIL
