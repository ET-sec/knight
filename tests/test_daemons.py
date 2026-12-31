"""Every docker command Knight runs names its daemon with --host, and the lanes daemon comes from the operator's knight.toml.

At first no docker command named a daemon, so
each went to whatever daemon the shell picked through DOCKER_HOST,
DOCKER_CONTEXT or the config's current context. A halt, a lane stop or a
timeout kill then reached that daemon, not the one the call's containers ran
on, and COMPOSE_PROFILES or BUILDX_BUILDER in the shell changed what the lab
started and where images were built. src/knight/daemons.py now builds every
docker command as `docker --host <socket> <subcommand> ...` with the shell's
Docker variables stripped. tests/conftest.py names the lanes daemon
unix:///knight-test/docker.sock for every unit test.

The two tests that drive every path go through public entry points only,
so they ran against the code before the change and failed on their
assertions, not on a missing name.
"""

from __future__ import annotations

import base64
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from opabin import needs_opa

import childenv
import conftest
import dockerargv
import dockerinfo
import fakebackend
from knight import audit, cli, confine, container, daemons, doctor, failure, images, lab, osint, run, scope, supply, tools

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
HOST = "unix:///knight-test/docker.sock"
REAL_RUN = subprocess.run
REAL_POPEN = subprocess.Popen
REAL_WHICH = shutil.which
# Every kind of docker command Knight sends, so a path that stopped reaching the fake would show as a missing one.
SUBCOMMANDS = {"build", "compose", "exec", "image", "info", "inspect", "kill", "network", "ps", "rm", "run"}
SCAN = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}
ADDRESS = b'<address addr="172.18.0.2" addrtype="ipv4"/>'
NMAP_XML = b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="3000"><state state="open"/><service name="ppp" method="table" conf="3"/></port></ports></host></nmaprun>'
# A global unicast IPv6 address stands in for crt.sh's (tests/test_osint.py says why).
PUBLIC = "2606:2800:220:1::1"
INFO = json.dumps({"ID": "4f1e7c0a-9a1b-4c2d-8e3f-5a6b7c8d9e0f", "ServerVersion": "28.5.1", "SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless"]}).encode()


class Container:
    """What subprocess.Popen hands the bounded reader for one tool container.

    `stdin` is the Popen keyword the stand-in was given: with subprocess.PIPE, as a wrapped tool's docker run asks,
    the container has a stdin for the feed to write (dockerinfo.Sink); with anything else it has none, as a real Popen.
    """

    def __init__(self, cmd, out: bytes, hang: bool, stdin=None) -> None:
        self.args = cmd
        self.stdin = dockerinfo.Sink() if stdin is subprocess.PIPE else None
        self.stdout, self.stderr = io.BytesIO(out), io.BytesIO(b"")
        self.hang = hang

    def wait(self, timeout=None):
        if self.hang:
            raise subprocess.TimeoutExpired(self.args, timeout)
        return 0

    def kill(self) -> None:
        pass


class FakeDaemon:
    """Answers every docker command, through subprocess.run and subprocess.Popen, and keeps each with the environment it was given.

    Anything that is not a docker command (the gate's opa call) runs for real. `env` is None when a command was
    started with no environment of its own, which hands the docker command line the shell's whole environment.
    """

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], dict | None]] = []
        self.probed: set[str] = set()
        # The id of each image knight tools install built, by tag, as its manifest row holds it.
        self.ids: dict[str, str] = {}
        # The control headers built for wrapped runs (fakebackend.control_headers), which drive keeps here.
        self.built: list = []

    def run(self, cmd, **kwargs):
        if Path(str(cmd[0])).name != "docker":
            return REAL_RUN(cmd, **kwargs)
        self.calls.append((list(cmd), kwargs.get("env")))
        args = dockerargv.args(cmd)
        code, out, err = 0, "", ""
        if args == ["network", "inspect", "knight-lab", "--format", "{{.Internal}}"]:
            # The lab network is internal, which a name lookup's guard asks before it starts.
            out = "true\n"
        elif args[:4] == ["image", "inspect", "--format", "{{.Id}}"] and args[-1] in self.ids:
            # An installed third-party image answers with its id, which a call holds against the manifest (GA-305a).
            out = self.ids[args[-1]] + "\n"
        elif args[:2] in (["image", "inspect"], ["network", "inspect"]):
            # No image and no egress network yet, so each is built or created. For an image Docker says so in its
            # own words, which images.image_id reads as no id rather than as a daemon that failed.
            code = 1
            err = f"Error: No such image: {args[-1]}\n" if args[0] == "image" else ""
        elif args[0] == "info":
            # doctor's two checks read the same reply a call's identity does.
            out = INFO.decode()
        elif args[0] == "exec" and str(args[1]).endswith("-holder"):
            # OOM-FC: the holder reads its parent cgroup, a clean fresh parent (counted False), through the same bounded
            # reader a tool container uses; the before and after reads give the same answer here.
            out = "oom_kill 0\noom 0\nprocs 1\nlocalevents 0\n"
        elif args[0] == "exec" and args[2:] == ["/bin/sh", "/usr/local/bin/guard.sh", "ready"]:
            # A guard's ready probe exits 1 on the first look and 0 on the second, so the start loop also asks whether
            # it is still there.
            code = 0 if args[1] in self.probed else 1
            self.probed.add(args[1])
        elif args[0] == "ps":
            # One container, its id shaped as docker ps -q prints it, so the kill and the guard drop both follow.
            out = "0123456789ab\n"
        elif args[0] == "run":
            out = "guard\n"
        if not kwargs.get("text"):
            out, err = out.encode(), err.encode()
        return subprocess.CompletedProcess(cmd, code, out, err)

    def popen(self, cmd, **kwargs):
        if Path(str(cmd[0])).name != "docker":
            return REAL_POPEN(cmd, **kwargs)
        if dockerargv.args(cmd)[0] in ("ps", "kill", "exec"):
            # A halt reads these through the bounded reader; they get the answers run gives them.
            done = self.run(cmd, env=kwargs.get("env"))
            return Container(cmd, done.stdout, False)
        self.calls.append((list(cmd), kwargs.get("env")))
        if dockerargv.args(cmd)[0] == "info":
            # Each call asks its daemon who it is, through the same bounded reader a tool container uses. The
            # default-runtime read (OOM-FC, _default_runtime) is answered runc, so a holder-path call is not refused
            # on this daemon, as every other info fake answers it (dockerinfo, test_run, test_reconcile).
            return Container(cmd, b"runc\n" if "{{.DefaultRuntime}}" in cmd else INFO, False)
        if dockerargv.args(cmd)[0] in ("inspect", "rm"):
            # Each tool container that returned has its State read and is then removed; every one of them exited 0.
            answered = dockerinfo.after_run(list(cmd))
            assert answered is not None, cmd
            return Container(cmd, answered.stdout.getvalue(), False)
        if dockerargv.args(cmd)[0] == "run" and any(str(w).endswith("-holder") for w in cmd):
            # OOM-FC: the holder's own docker run (--detach), started before the tool. It carries the call's labels, so it
            # must be answered here, before the hang and flood branches below that match those labels on the tool.
            return Container(cmd, b"", False)
        if "-sL" in cmd:
            return Container(cmd, ADDRESS, False)
        if "/opt/knight/fetch.py" in cmd:
            body = (ROOT / "tests" / "fixtures" / "osint" / "crtsh_example.json").read_bytes()
            doc = {"question": "certificates for %.example.com", "method": "GET", "path": "/", "started": "2026-10-16T00:00:00.000000Z", "status": 200, "request_bytes": 120, "response_bytes": len(body), "body_b64": base64.b64encode(body).decode()}
            return Container(cmd, (json.dumps(doc) + "\n").encode(), False)
        if "knight.run=flood" in cmd:
            return Container(cmd, b"x" * (128 * 1024), False)
        out = NMAP_XML
        if container.WRAPPER in cmd and "knight.run=hang" not in cmd:
            # nmap runs under the in-image wrapper, which frames what it wrote under the cap its header carries.
            prof, _, header = self.built[-1]
            _, out = fakebackend.wrapper_output(fakebackend.header_caps(header, prof.output_manifest), 0, NMAP_XML, b"")
        return Container(cmd, out, "knight.run=hang" in cmd, stdin=kwargs.get("stdin"))


@pytest.fixture
def verified(tmp_path):
    path = tmp_path / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), public


def drive(monkeypatch, verified) -> FakeDaemon:
    """Send every kind of docker command Knight sends, through the public entry points, and keep what reached the fake.

    Three scans (one that finishes, one Knight kills at its timeout, one killed for output over the cap), a crt.sh
    lookup, knight tools build, the lab's up, status and down, doctor's two daemon checks and a halt, with the guard,
    the backend, each call's question to its daemon and the halt's sweeps left real (the caller asks for
    real_identity, real_stop_containers and real_drop_all).
    """
    fake = FakeDaemon()
    # nmap installed through knight tools install: the daemon gives its image the id the manifest recorded.
    fakebackend.installed("nmap")
    fake.ids = {row.tag: row.image_id for row in supply.manifest().values()}
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker" if name == "docker" else REAL_WHICH(name, *a, **k))
    monkeypatch.setattr(subprocess, "run", fake.run)
    monkeypatch.setattr(subprocess, "Popen", fake.popen)
    monkeypatch.setattr(container, "MAX_OUTPUT", 64 * 1024)
    fake.built = fakebackend.control_headers(monkeypatch)
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    # The lookup screens its destination against this machine's own networks; no unit test reads the interfaces.
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [])
    doc, public = verified
    results = [run.execute(dict(SCAN, run_id=r), doc, public) for r in ("r1", "hang", "flood")]
    assert [r.status for r in results] == ["done", "failed", "failed"], [r.reasons for r in results]
    lookup = {"engagement": "lab-001", "run_id": "o1", "lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": "example.com"}
    found = osint.execute(lookup, doc, resolver=lambda host: PUBLIC, sleep=lambda seconds: None)
    assert found.status == "done", found.reasons
    tools.build()
    lab.up()
    lab.status()
    lab.down()
    doctor.docker()
    doctor.rootless()
    audit.halt("lab-001", "drill", "tester")
    return fake


# --- every docker command names its daemon ----------------------------------------------
# Each test below failed before its fix.


@needs_opa
def test_every_docker_command_names_its_daemon_before_the_subcommand(verified, monkeypatch, real_identity, real_stop_containers, real_drop_all):
    # Without the flag each command reached the shell's daemon: a halt from a shell on Docker Desktop never reached a
    # container on another daemon, and a kill by name at the timeout went wherever the shell pointed.
    fake = drive(monkeypatch, verified)
    sent = [cmd for cmd, _ in fake.calls]
    for cmd in sent:
        assert cmd[1:3] == ["--host", HOST], cmd
        assert cmd[3] in SUBCOMMANDS, cmd
    assert {cmd[3] for cmd in sent} == SUBCOMMANDS


@needs_opa
def test_docker_host_and_docker_context_never_reach_a_docker_command(verified, monkeypatch, tmp_path, real_identity, real_stop_containers, real_drop_all):
    # --host already beats DOCKER_HOST and DOCKER_CONTEXT; stripping them too means no variable can pick the daemon,
    # and COMPOSE_PROFILES or BUILDX_BUILDER cannot start the lab's hostile services or send a build elsewhere.
    # DOCKER_CONFIG stays: it holds the operator's compose and buildx plugins.
    shell = {"DOCKER_HOST": "unix:///nonexistent.sock", "DOCKER_CONTEXT": "elsewhere", "DOCKER_API_VERSION": "1.12",
             "COMPOSE_PROFILES": "injection", "BUILDX_BUILDER": "elsewhere", "BUILDKIT_PROGRESS": "plain"}
    for name, value in shell.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / "docker-config"))
    fake = drive(monkeypatch, verified)
    assert fake.calls
    for cmd, env in fake.calls:
        # No environment of its own would hand the command the shell's, every variable above included.
        assert env is not None, cmd
        assert not set(shell) & set(env), cmd
        assert env["DOCKER_CONFIG"] == str(tmp_path / "docker-config"), cmd


@needs_opa
def test_every_container_knight_starts_keeps_no_log(verified, monkeypatch, real_identity, real_stop_containers, real_drop_all):
    # Failed before its fix: every tool, name lookup, fetcher and guard container kept a Docker log of its
    # output under the daemon's data root. Each docker run in the full drive now has --log-driver none after its
    # leading flags: -d --rm for a guard, and nothing for a tool, whose container Knight removes itself once it has
    # read its State.
    fake = drive(monkeypatch, verified)
    runs = [dockerargv.args(cmd) for cmd, _ in fake.calls if dockerargv.sub(cmd) == "run"]
    assert any("-d" in args for args in runs) and any("-d" not in args for args in runs)
    for args in runs:
        driver = args.index("--log-driver")
        # OOM-FC: the holder's run leads with --detach (no --rm; Knight removes it itself, as it does a tool's container).
        assert args[driver + 1] == "none" and args[:driver] in (["run"], ["run", "-d", "--rm"], ["run", "-i", "--rm"], ["run", "--detach"]), args


# --- the lanes daemon, from the operator's knight.toml ------------------------------------


class Inspect:
    """Answers `docker context inspect` with one context, and keeps each argv with its environment."""

    def __init__(self, name="desktop-linux", host="unix:///run/knight-test/desktop.sock", code=0, stderr=""):
        self.reply = json.dumps({"Name": name, "Metadata": {}, "Endpoints": {"docker": {"Host": host, "SkipTLSVerify": False}}})
        self.code, self.stderr = code, stderr
        self.calls: list[tuple[list[str], dict | None]] = []

    def __call__(self, cmd, **kwargs):
        self.calls.append((list(cmd), kwargs.get("env")))
        assert dockerargv.args(cmd)[:2] == ["context", "inspect"], cmd
        return subprocess.CompletedProcess(cmd, self.code, self.reply if self.code == 0 else "", self.stderr)


@pytest.fixture
def operator(monkeypatch, real_lanes):
    """The operator's knight.toml, written by each test, and a docker command line that answers context inspect."""
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker" if name == "docker" else REAL_WHICH(name, *a, **k))

    def write(text: str | None, inspect: Inspect | None = None) -> Inspect:
        if text is not None:
            daemons.config_path().parent.mkdir(parents=True, exist_ok=True)
            daemons.config_path().write_text(text)
        inspect = inspect or Inspect()
        monkeypatch.setattr(subprocess, "run", inspect)
        return inspect

    return write


def test_the_lanes_context_comes_from_the_operators_knight_toml(operator, monkeypatch, tmp_path):
    # The daemon is a fact about one machine, so it is the operator's setting, turned into its socket once per call.
    monkeypatch.setenv("DOCKER_HOST", "unix:///nonexistent.sock")
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / "docker-config"))
    inspect = operator('mode = "solo"\n\n[docker]\ncontext = "desktop-linux"\n')
    lanes = daemons.lanes()
    assert lanes == daemons.Daemon("desktop-linux", "unix:///run/knight-test/desktop.sock")
    assert lanes.argv("ps") == ["/usr/bin/docker", "--host", "unix:///run/knight-test/desktop.sock", "ps"]
    ((cmd, env),) = inspect.calls
    assert cmd == ["/usr/bin/docker", "context", "inspect", "desktop-linux", "--format", "{{json .}}"]
    # The named context is read from the operator's context store, with no shell variable in the way.
    assert "DOCKER_HOST" not in env and env["DOCKER_CONFIG"] == str(tmp_path / "docker-config")


def test_without_a_docker_table_the_command_lines_own_choice_is_pinned_for_the_call(operator, monkeypatch):
    # A first run needs no settings file (decision 0006 wants a report in about 15 minutes), so the docker command
    # line's current context is read once, the way a docker command typed in this shell would pick it, and every
    # command of the call then names it.
    monkeypatch.setenv("DOCKER_CONTEXT", "colima")
    inspect = operator(None, Inspect("colima", "unix:///run/knight-test/colima.sock"))
    assert daemons.lanes() == daemons.Daemon("colima", "unix:///run/knight-test/colima.sock")
    ((cmd, env),) = inspect.calls
    assert cmd == ["/usr/bin/docker", "context", "inspect", "--format", "{{json .}}"]
    assert env["DOCKER_CONTEXT"] == "colima"
    assert daemons.context_name() is None


@pytest.mark.parametrize(("text", "message"), [
    ('[docker]\ncontext = "a b"\n', r"\[docker\] context must be a docker context name \(letters, digits and \. _ \+ -\), not 'a b'$"),
    ("[docker]\ncontext = 3\n", r"\[docker\] context must be a docker context name \(letters, digits and \. _ \+ -\), not 3$"),
    ('[docker]\ncontext = "-x"\n', r"not '-x'$"),
    ('[docker]\nhost = "unix:///var/run/docker.sock"\n', r"\[docker\] holds unknown keys \['host'\]; it takes \['context'\]$"),
    ('docker = "desktop-linux"\n', r"\[docker\] must be a table holding context, not 'desktop-linux'$"),
    ("[docker\n", r"^cannot read .*knight\.toml: "),
])
def test_a_bad_or_unknown_docker_key_is_refused(operator, text, message):
    # Unknown keys are refused, never ignored (plan.py's rule), so a misspelt setting never falls back to the shell.
    inspect = operator(text)
    with pytest.raises(daemons.DaemonError, match=message):
        daemons.lanes()
    assert inspect.calls == []


@pytest.mark.parametrize("host", ["tcp://10.0.0.5:2375", "ssh://ops@example.com", "npipe:////./pipe/docker_engine", ""])
def test_a_context_that_is_not_a_local_socket_is_refused(operator, host):
    # A daemon on another machine (the production host over ssh, a TCP socket) is never where a lane runs.
    operator('[docker]\ncontext = "remote"\n', Inspect("remote", host))
    with pytest.raises(daemons.DaemonError, match=r"^docker context 'remote' is not a unix:// socket; Knight reaches only local daemons$"):
        daemons.lanes()
    with pytest.raises(daemons.DaemonError, match="is not a unix:// socket"):
        daemons.Daemon("remote", host)


def test_a_context_the_docker_command_line_cannot_read_is_refused_with_its_words(operator):
    # A context named in knight.toml that no longer exists must stop the call, never fall back to the shell's choice,
    # and the operator reads the docker command line's own reason beside the file that named it.
    operator('[docker]\ncontext = "gone"\n', Inspect(code=1, stderr="context \"gone\" does not exist\n"))
    with pytest.raises(daemons.DaemonError, match=r"^cannot read docker context 'gone' named in .*knight\.toml: context \"gone\" does not exist$"):
        daemons.lanes()


def test_no_docker_command_line_is_refused_before_anything_runs(operator, monkeypatch):
    # Without the binary every later step would fail with an OSError somewhere else; naming it once, before any
    # command, gives one reason an operator can act on.
    inspect = operator('[docker]\ncontext = "desktop-linux"\n')
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None)
    with pytest.raises(daemons.DaemonError, match=r"^`docker` is not on PATH; install Docker or start Docker Desktop, then run knight doctor$"):
        daemons.lanes()
    assert inspect.calls == []


# --- knight-re: derived from confine, never configured ---------------------------------------


def test_knight_re_is_its_forwarded_socket_reached_with_the_placeholder_config(monkeypatch, tmp_path, real_knight_re):
    # Decision 0020 point 4: every docker command to knight-re carries a DOCKER_CONFIG with one placeholder auth and
    # no Docker variables; the socket is where Lima forwards it, under the one LIMA_HOME confine.py reads.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path))
    monkeypatch.setenv("DOCKER_HOST", "unix:///nonexistent.sock")
    assert daemons.knight_re() is None
    sock = tmp_path / "knight-re" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    re_daemon = daemons.knight_re()
    assert re_daemon == daemons.Daemon("knight-re", f"unix://{sock}")
    assert re_daemon.env() == confine.docker_env()
    assert set(re_daemon.env()) == {"PATH", "HOME", "DOCKER_CONFIG"}


def test_doctor_reads_knight_res_runtimes_through_its_daemon(monkeypatch, tmp_path):
    # a bare `docker` once ran here; it now goes through the same Daemon a halt will use, flag and environment both.
    re_daemon = daemons.Daemon("knight-re", f"unix://{tmp_path}/knight-re/sock/docker.sock")
    monkeypatch.setattr(daemons, "knight_re", lambda: re_daemon)
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker" if name == "docker" else REAL_WHICH(name, *a, **k))
    seen = []

    def popen(cmd, **k):
        seen.append((cmd, k.get("env")))
        return Container(cmd, b'{"ServerVersion": "28.5.1"}', False)

    # Read through the bounded reader, so it reaches Popen; nothing reads it whole.
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"docker info was read whole through subprocess.run: {cmd!r}"))
    monkeypatch.setattr(subprocess, "Popen", popen)
    assert confine.docker_info() == {"ServerVersion": "28.5.1"}
    assert seen == [(["/usr/bin/docker", "--host", re_daemon.host, "info", "--format", "{{json .}}"], confine.docker_env())]
    monkeypatch.setattr(daemons, "knight_re", lambda: None)
    with pytest.raises(confine.ConfineError, match="not answering on its forwarded socket"):
        confine.docker_info()


@pytest.mark.parametrize(("out", "err", "code", "hang", "why"), [
    (b"x" * (2 * 1024 * 1024), b"", 0, False, "the Docker daemon inside knight-re answered docker info with more than 1048576 bytes"),
    (b"not json", b"", 0, False, "the Docker daemon inside knight-re answered docker info with something other than a JSON object"),
    (b"[1, 2]", b"", 0, False, "the Docker daemon inside knight-re answered docker info with something other than a JSON object"),
    (b"", b"", 0, True, "the Docker daemon inside knight-re is not answering on its forwarded socket: docker info did not finish in 20 seconds"),
    (b"", b"Cannot connect to the Docker daemon\n", 1, False, "the Docker daemon inside knight-re is not answering on its forwarded socket: Cannot connect to the Docker daemon"),
], ids=["oversized", "not-json", "not-an-object", "hang", "down"])
def test_doctor_reads_knight_res_docker_info_only_to_its_cap(monkeypatch, tmp_path, out, err, code, hang, why):
    # The other replies knight-re sends were bounded, but doctor's runtime check still read its docker info whole
    # through subprocess.run and json.loads: VM root could make doctor hold gigabytes for 20 seconds, and a reply that
    # is not a JSON object ended doctor in a traceback instead of a FAIL line.
    import dockerinfo

    re_daemon = daemons.Daemon("knight-re", f"unix://{tmp_path}/knight-re/sock/docker.sock")
    monkeypatch.setattr(daemons, "knight_re", lambda: re_daemon)
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker" if name == "docker" else REAL_WHICH(name, *a, **k))
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"docker info was read whole through subprocess.run: {cmd!r}"))
    procs = []

    def popen(cmd, **k):
        proc = dockerinfo.Process(list(cmd), out, err, code, hang)
        procs.append(proc)
        return proc

    monkeypatch.setattr(subprocess, "Popen", popen)
    with pytest.raises(confine.ConfineError, match=rf"^{re.escape(why)}$"):
        confine.docker_info()
    # A reply past the cap stops the docker command line, and so does one past its time limit.
    assert procs[0].killed is (hang or len(out) > container.MAX_INFO) and procs[0].waited == confine.DOCKER_INFO_SECONDS == 20


def test_a_plain_image_build_on_knight_re_is_refused_and_the_export_is_the_path(monkeypatch, tmp_path):
    # BuildKit fetches whatever token URL a hostile registry names (docs/runtime.md section 7), so a plain
    # build never runs on knight-re. Its images come from knight re images export and sandbox/vm/knight-re.sh build,
    # and with no manifest beside LIMA_HOME the refusal comes before any docker command.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    (tmp_path / "vms").mkdir()
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    with pytest.raises(images.ImageError, match=r"^image builds on knight-re are refused: its images come from knight re images export on the lanes daemon, loaded by sandbox/vm/knight-re\.sh build; guard cannot be used there: .*/knight-re-images/manifest is missing; run knight re images export, then sandbox/vm/knight-re\.sh build$"):
        images.ensure("guard", daemon=daemons.Daemon("knight-re", "unix:///x/knight-re/sock/docker.sock"))


# --- knight-re is known by its socket, not only by its name -------------------
# Each test below failed before its fix.


@pytest.fixture
def re_socket(monkeypatch, tmp_path):
    """knight-re's forwarded socket under a LIMA_HOME of the test's own, and a second spelling of the same path."""
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    sock = tmp_path / "vms" / "knight-re" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    (tmp_path / "alias").symlink_to(tmp_path / "vms")
    return sock, tmp_path / "alias" / "knight-re" / "sock" / "docker.sock"


# --- a capture sensor's daemon, from the signed scope --------------------------------------------------
# Each test below failed before: daemons.py knew no sensor.
LAB_ID = "0a1b2c3d4e5f" + "6" * 52
LAB_BRIDGE = f"br-{LAB_ID[:12]}"
SENSOR = {"name": "sensor-a", "host": "localhost", "daemon_id": "sensor-1", "interface": LAB_BRIDGE, "segments": ["172.18.0.0/24"]}
# What docker prints of the bundled lab's network for daemons.LAB_FORMAT, field by field.
LAB = {"name": "knight-lab", "id": LAB_ID, "driver": "bridge", "internal": True,
       "labels": {"com.docker.compose.project": "knight-lab", "com.docker.compose.network": "lab"}, "options": {},
       "config": [{"Subnet": "172.18.0.0/16", "Gateway": "172.18.0.1"}, {"Subnet": "fd7c:25d:384a:1::/64", "Gateway": "fd7c:25d:384a:1::1"}]}


class LabNetwork:
    """Answers the one bounded `docker network inspect` a sensor's daemon is asked, and keeps each command with its environment."""

    def __init__(self, reply: object = None, code: int = 0, raises: Exception | None = None, **change: object) -> None:
        self.reply = json.dumps(list({**LAB, **change}.values())) if reply is None else reply
        self.code, self.raises = code, raises
        self.calls: list[tuple[list[str], dict | None]] = []

    def __call__(self, cmd, timeout, limits, env):
        self.calls.append((list(cmd), env))
        assert dockerargv.args(cmd)[:2] == ["network", "inspect"] and timeout <= 10 and max(limits) <= daemons.MAX_REPLY + 1, cmd
        if self.raises:
            raise self.raises
        return subprocess.CompletedProcess(cmd, self.code, str(self.reply).encode(), b"" if self.code == 0 else b"Error response from daemon: network knight-lab not found")


@pytest.fixture
def practice(monkeypatch, tmp_path, operator):
    """A sensor whose daemon says what the test gives it of the lab's network, on a machine that has the lab's bridge."""
    links = tmp_path / "links"
    (links / LAB_BRIDGE / "bridge").mkdir(parents=True)
    (links / "eth1").mkdir()
    monkeypatch.setattr(daemons, "HOST_LINKS", links, raising=False)
    operator(None, Inspect("sensor-a", "unix:///run/sensor-a.sock"))

    def answer(network: LabNetwork | None = None) -> LabNetwork:
        network = network or LabNetwork()
        monkeypatch.setattr(daemons, "short", network)
        return network

    answer()
    return SimpleNamespace(answer=answer, links=links)


def refused_off_the_lab(entry: dict) -> str:
    with pytest.raises(daemons.DaemonError, match="^packet capture runs in the bundled practice lab alone for now, since it has not been proven anywhere else") as refused:
        daemons.sensor("sensor-a", {"capture_sensors": [entry]})
    return str(refused.value)


def test_a_sensors_daemon_and_interface_come_from_its_one_scope_entry(operator, practice):
    asked, lab_asked = operator(None, Inspect("sensor-a", "unix:///run/sensor-a.sock")), practice.answer()
    found = daemons.sensor("sensor-a", {"capture_sensors": [dict(SENSOR, name="sensor-b", interface="eth9"), SENSOR]})
    assert found == daemons.Sensor("sensor-a", daemons.Daemon("sensor-a", "unix:///run/sensor-a.sock"), LAB_BRIDGE, ("172.18.0.0/24",), "sensor-1")
    ((cmd, env),) = asked.calls
    assert dockerargv.args(cmd)[:3] == ["context", "inspect", "sensor-a"] and env == daemons.lanes_env()
    # The sensor's own daemon is the one asked about the lab, by its socket, and it is asked once.
    ((cmd, env),) = lab_asked.calls
    assert cmd == ["/usr/bin/docker", "--host", "unix:///run/sensor-a.sock", "network", "inspect", "--format", daemons.LAB_FORMAT, "knight-lab"]
    assert env == daemons.lanes_env()


# --- packet capture in the bundled practice lab alone ----------------------------------------------------------------
# Each refusal below failed before the wall: daemons.sensor asked for a signed entry and handed any network's sensor on.


@pytest.mark.parametrize("segments", [
    ["172.18.0.0/16"], ["172.18.4.0/24"], ["172.18.0.5/32"], ["fd7c:25d:384a:1::/64"], ["172.18.0.0/24", "fd7c:25d:384a:1::/120"],
], ids=["whole", "part", "one-address", "ipv6", "both"])
def test_a_sensor_on_the_labs_own_bridge_and_ranges_is_taken(practice, segments):
    assert daemons.sensor("sensor-a", {"capture_sensors": [dict(SENSOR, segments=segments)]}).segments == tuple(segments)


@pytest.mark.parametrize("segments", [
    ["10.20.0.0/24"], ["172.18.0.0/15"], ["172.16.0.0/12"], ["0.0.0.0/0"], ["172.18.0.0/24", "10.20.0.0/24"], ["2001:db8::/64"], ["fd7c:25d:384a::/48"], ["::/0"],
    ["segment-a.example"], ["172.18.0.9/24"], [""], ["::ffff:172.18.0.0/112"],
], ids=["another", "wider", "wider-still", "everything", "one-of-two", "ipv6-another", "ipv6-wider", "ipv6-everything", "a-name", "host-bits", "blank", "mapped"])
def test_a_segment_that_is_not_wholly_the_labs_own_is_refused(practice, segments):
    assert "is not wholly inside the lab network's own ranges" in refused_off_the_lab(dict(SENSOR, segments=segments))


@pytest.mark.parametrize("interface", ["eth1", "any", "br-ffffffffffff", "docker0", LAB_BRIDGE + "0", LAB_BRIDGE.upper()])
def test_an_interface_that_is_not_the_labs_own_bridge_is_refused(practice, interface):
    # A client's port may carry a range that reads like the lab's, since private ranges repeat between networks.
    assert f"is not the lab network's own bridge {LAB_BRIDGE!r}" in refused_off_the_lab(dict(SENSOR, interface=interface))


@pytest.mark.parametrize("network", [
    lambda: LabNetwork(code=1), lambda: LabNetwork(raises=subprocess.TimeoutExpired("docker", 10)), lambda: LabNetwork(raises=OSError(2, "gone")),
    lambda: LabNetwork(raises=daemons.DaemonError("held")), lambda: LabNetwork(reply=""), lambda: LabNetwork(reply="null"), lambda: LabNetwork(reply="[]"),
    lambda: LabNetwork(reply="{" * 70000), lambda: LabNetwork(reply=json.dumps(list(LAB.values())) + " " * 70000),
], ids=["absent", "timeout", "no-docker", "held", "empty", "null", "short-list", "broken", "too-long"])
def test_a_lab_network_that_cannot_be_read_is_refused(practice, network):
    practice.answer(network())
    assert "its daemon does not say it carries the lab's network" in refused_off_the_lab(SENSOR)


@pytest.mark.parametrize("change", [
    {"name": "knight-lab-2"}, {"id": LAB_ID[:12]}, {"id": None}, {"driver": "macvlan"}, {"internal": False}, {"internal": "true"}, {"labels": None}, {"labels": {}},
    {"labels": {**LAB["labels"], "com.docker.compose.project": "other"}}, {"labels": {**LAB["labels"], "com.docker.compose.network": "other"}},
    {"options": {"com.docker.network.bridge.name": "eth1"}}, {"options": "x"}, {"config": None}, {"config": []}, {"config": [{"Subnet": "none"}]}, {"config": [{}]}, {"config": ["172.18.0.0/16"]},
], ids=repr)
def test_a_network_that_is_not_the_one_the_labs_compose_file_makes_is_refused(practice, change):
    practice.answer(LabNetwork(**change))
    assert "its daemon does not say it carries the lab's network" in refused_off_the_lab(SENSOR)


def test_a_daemon_whose_lab_bridge_is_not_on_this_machine_is_refused(practice):
    # A socket forwarded from another machine answers as a local one does, and its lab is not this one's.
    (practice.links / LAB_BRIDGE / "bridge").rmdir()
    assert "is not on this machine" in refused_off_the_lab(SENSOR)
    (practice.links / LAB_BRIDGE).rmdir()
    assert "is not on this machine" in refused_off_the_lab(SENSOR)


def test_nothing_an_operator_sets_opens_capture_off_the_lab(practice, monkeypatch):
    client = dict(SENSOR, interface="eth1", segments=["10.20.0.0/24"])
    daemons.config_path().parent.mkdir(parents=True, exist_ok=True)
    daemons.config_path().write_text('mode = "solo"\n\n[docker]\ncontext = "sensor-a"\n\n[capture]\nlab_only = false\nallow = true\n')
    for name in ("KNIGHT_CAPTURE", "KNIGHT_LAB_TESTS", "KNIGHT_CAPTURE_ALLOW", "COMPOSE_PROJECT_NAME", "KNIGHT_LAB_NETWORK"):
        monkeypatch.setenv(name, "1")
    fields = {"lab": True, "practice": True, "network": "knight-lab", "allow_off_lab": True}
    with pytest.raises(daemons.DaemonError, match="^packet capture runs in the bundled practice lab alone for now"):
        daemons.sensor("sensor-a", {**fields, "capture_sensors": [{**client, **fields}], "capture": ["10.20.0.0/24"]})


def test_the_pages_say_a_capture_runs_in_the_bundled_practice_lab_alone():
    """The tool page and decision 0007's note say what sensor() holds a capture to, and the maintainer's yes there is for that lab alone."""
    page = (ROOT / "docs" / "tools" / "capture.md").read_text(encoding="utf-8")
    assert "A capture runs in the bundled practice lab alone for now" in page and "no setting, flag, scope field or environment variable opens it" in page
    (note,) = [line for line in (ROOT / "docs" / "decisions" / "0007-rootless-containers.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("- Note, 2026-12-22,")]
    assert note.startswith("- Note, 2026-12-22, confirmed by the maintainer on 2026-12-27. The yes is for the bundled practice lab alone; a capture at a client is asked again")
    assert "It runs in that lab alone" in note and "no setting, flag, scope field or environment variable opens it" in note


def test_the_names_the_capture_wall_knows_the_lab_by_are_the_labs_own():
    # daemons.py cannot import lab.py, which imports it, so the two hold the names apart and this holds them together.
    assert (daemons.LAB_NETWORK, daemons.LAB_PROJECT) == (lab.NETWORK, lab.PROJECT)
    made = yaml.safe_load((ROOT / "lab" / "compose.yaml").read_text(encoding="utf-8"))
    # One network, internal, with no driver and no option of its own: Docker's bridge, its interface named by its id.
    assert made["name"] == daemons.LAB_PROJECT and made["networks"] == {daemons.LAB_KEY: {"name": daemons.LAB_NETWORK, "internal": True}}
    six = yaml.safe_load((ROOT / "lab" / "compose.ipv6.yaml").read_text(encoding="utf-8"))["networks"]
    assert set(six) == {daemons.LAB_KEY} and set(six[daemons.LAB_KEY]) == {"internal", "enable_ipv6", "ipam"}
    assert Path("/sys/class/net") == daemons.HOST_LINKS


@pytest.mark.parametrize("scope", [
    {}, {"capture_sensors": []}, {"capture_sensors": None}, {"capture_sensors": [dict(SENSOR, name="sensor-b")]},
    {"capture_sensors": [SENSOR, dict(SENSOR, interface="eth2")]},
], ids=["no-list", "empty", "null", "another-name", "twice"])
def test_a_sensor_the_scope_does_not_name_once_reaches_no_daemon(operator, scope):
    # There is no fallback: no other daemon, the lanes daemon least of all, stands in for a sensor.
    asked = operator(None, Inspect("sensor-a"))
    with pytest.raises(daemons.DaemonError, match="is not one entry of the signed scope's capture_sensors"):
        daemons.sensor("sensor-a", scope)
    for name in (None, 7, ["sensor-a"]):
        with pytest.raises(daemons.DaemonError, match="is not one entry of the signed scope's capture_sensors"):
            daemons.sensor(name, {"capture_sensors": [SENSOR]})
    assert asked.calls == []


@pytest.mark.parametrize("change", [{"interface": ""}, {"interface": None}, {"segments": []}, {"segments": "172.18.0.0/24"}, {"segments": [7]}])
def test_a_sensor_with_no_interface_or_segment_records_nothing(operator, change):
    asked = operator(None, Inspect("sensor-a"))
    with pytest.raises(daemons.DaemonError, match="names no interface or no segment"):
        daemons.sensor("sensor-a", {"capture_sensors": [dict(SENSOR, **change)]})
    assert asked.calls == []


@pytest.mark.parametrize("daemon_id", [None, "", 7])
def test_a_sensor_whose_entry_names_no_daemon_id_reaches_no_daemon(operator, daemon_id):
    # Signing refuses such an entry too (scope.capture_problem).
    asked = operator(None, Inspect("sensor-a"))
    with pytest.raises(daemons.DaemonError, match="names no daemon_id, so nothing says which machine it is"):
        daemons.sensor("sensor-a", {"capture_sensors": [dict(SENSOR, daemon_id=daemon_id)]})
    assert asked.calls == []


def test_the_first_ask_names_a_capture_calls_sensor_and_every_other_calls_planned_daemon():
    # Failed before: every first ask named planned_role's daemon, so a capture call read "lanes" and the
    # gate refused it on every scope.
    call = {"lane": "capture", "tool": "tshark", "inputs": {"sensor": "sensor-a"}}
    assert daemons.planned_daemon(call, {}) == "sensor-a"
    for inputs in ({}, None, {"sensor": 7}, "sensor-a"):
        assert daemons.planned_daemon(dict(call, inputs=inputs), {}) == "lanes", inputs
    for other in (dict(call, tool="zeek"), dict(call, lane="scout")):
        assert daemons.planned_daemon(other, {}) == "lanes", other
    assert daemons.planned_daemon({"lane": "web", "tool": "zap"}, {"web_daemon": "knight-net"}) == "knight-net"


def test_two_endpoints_are_one_socket_however_they_are_spelt(re_socket):
    sock, alias = re_socket
    assert daemons.one_socket(f"unix://{sock}", f"unix://{alias}") and not daemons.one_socket(f"unix://{sock}", "unix:///run/other.sock")
    assert not daemons.one_socket(f"unix://{sock}", "tcp://198.51.100.7:2375")


def test_a_sensors_context_must_be_a_local_socket_and_never_a_vms(operator, re_socket):
    scope = {"capture_sensors": [SENSOR]}
    operator(None, Inspect("sensor-a", "ssh://root@10.20.0.2"))
    with pytest.raises(daemons.DaemonError, match="is not a unix:// socket"):
        daemons.sensor("sensor-a", scope)
    operator(None, Inspect("sensor-a", f"unix://{re_socket[0]}"))
    with pytest.raises(daemons.DaemonError, match="reaches knight-re's daemon, which is no sensor"):
        daemons.sensor("sensor-a", scope)
    operator(None, Inspect("sensor-a", code=1, stderr="context not found"))
    with pytest.raises(daemons.DaemonError, match="the docker context 'sensor-a' of the capture sensor cannot be read"):
        daemons.sensor("sensor-a", scope)


@pytest.mark.parametrize("spelling", ["same", "alias"])
@pytest.mark.parametrize("named", [True, False])
def test_a_lanes_context_that_reaches_knight_res_socket_is_refused(operator, re_socket, spelling, named):
    # Lima suggests a context such as lima-knight-re for its docker template. With it current, or named in knight.toml,
    # the lanes daemon was knight-re under another name: every call, build and halt went to the daemon VM root
    # controls with the operator's DOCKER_CONFIG and its credential helper, and builds were not refused there.
    sock = re_socket[0] if spelling == "same" else re_socket[1]
    operator('[docker]\ncontext = "lima-knight-re"\n' if named else None, Inspect("lima-knight-re", f"unix://{sock}"))
    with pytest.raises(daemons.DaemonError, match=r"^docker context 'lima-knight-re' reaches knight-re's daemon at unix://.*docker\.sock; the lanes, their images and the lab never run on knight-re \(decision 0020\), so name the lanes daemon's context in \[docker\] context in .*knight\.toml$"):
        daemons.lanes()


def test_a_daemon_at_knight_res_socket_is_knight_re_whatever_its_name(re_socket, monkeypatch):
    # A recorded daemon, or one built any other way, at knight-re's socket ran with the lanes environment and could
    # build there, because only the name "knight-re" was recognised.
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    for sock in re_socket:
        other = daemons.Daemon("lima-knight-re", f"unix://{sock}")
        assert other.on_knight_re and other.env() == confine.docker_env()
        with pytest.raises(images.ImageError, match=r"^image builds on knight-re are refused: "):
            images.ensure("guard", daemon=other)
    assert not daemons.Daemon("desktop-linux", "unix:///run/knight-test/desktop.sock").on_knight_re


def test_a_sweep_reaches_knight_res_socket_as_knight_re_whatever_named_it_first(re_socket, monkeypatch, real_knight_re, real_sweep):
    # The sweep kept the first Daemon it met for a socket, and it meets the lanes daemon first, so a lanes daemon at
    # knight-re's socket (one named before lanes() refused it, here patched in as conftest patches the test daemon)
    # stood in for knight-re and dialled it with the lanes environment. knight_re() now wins its socket.
    host = f"unix://{re_socket[0]}"
    monkeypatch.setattr(daemons, "lanes", lambda path=None: daemons.Daemon("lima-knight-re", host))
    seen = []

    def backend(daemon=None):
        seen.append(daemon)
        raise daemons.DaemonError("not dialled in this test")

    monkeypatch.setattr(container, "backend", backend)
    audit.sweep("lab-001", entries=[])
    assert [d.name for d in seen if d.host == host] == ["knight-re"]


# --- knight-net, a third daemon known by its socket ----------------------
# Each test below failed before the change: no knight-net name existed in daemons.py.


@pytest.fixture
def net_socket(monkeypatch, tmp_path):
    """knight-net's forwarded socket under a LIMA_HOME of the test's own, and a second spelling of the same path."""
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    (tmp_path / "alias").symlink_to(tmp_path / "vms")
    return sock, tmp_path / "alias" / "knight-net" / "sock" / "docker.sock"


def test_a_daemon_at_knight_nets_socket_is_knight_net_whatever_its_name(net_socket, monkeypatch):
    # A daemon VM root controls is known by where it is, so one at knight-net's socket under any name gets knight-net's
    # environment and role; only knight-net's name or socket makes one, and neither makes it knight-re.
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    for sock in net_socket:
        other = daemons.Daemon("lima-knight-net", f"unix://{sock}")
        assert other.on_knight_net and not other.on_knight_re
        assert other.env() == confine.docker_env() and daemons.role(other) == "knight-net"
    named = daemons.Daemon("knight-net", "unix:///run/knight-test/elsewhere.sock")
    assert named.on_knight_net and named.env() == confine.docker_env() and daemons.role(named) == "knight-net"
    lanes = daemons.Daemon("desktop-linux", "unix:///run/knight-test/desktop.sock")
    assert not lanes.on_knight_net and daemons.role(lanes) == "lanes" and lanes.env() == daemons.lanes_env()
    assert daemons.role(daemons.Daemon("knight-re", "unix:///x/knight-re/sock/docker.sock")) == "knight-re"


def test_the_role_of_a_daemon_at_knight_res_socket_is_knight_re_whatever_its_name(monkeypatch, tmp_path):
    # Named apart from main's test above: under one name this definition replaced that one, which then never ran.
    # With the return in daemons.py deleted: the test above named knight-re's
    # daemon by its name alone, so a daemon at knight-re's socket under another name read as the lanes daemon unseen.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    sock = tmp_path / "vms" / "knight-re" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    (tmp_path / "alias").symlink_to(tmp_path / "vms")
    for where in (sock, tmp_path / "alias" / "knight-re" / "sock" / "docker.sock"):
        for name in ("lima-knight-re", "desktop-linux", "lanes"):
            assert daemons.role(daemons.Daemon(name, f"unix://{where}")) == "knight-re"


def test_a_unit_test_reaches_no_knight_net_unless_it_asks_for_real_knight_net(net_socket):
    # Failed before its change: tests/conftest.py held knight-re to None for every unit test but left
    # daemons.knight_net real, so a unit test that found knight-net's socket under LIMA_HOME, as the owner's Mac has it
    # while knight-net runs, got the real Daemon there and could send it docker commands.
    assert daemons.knight_net() is None


def test_knight_net_is_reached_with_the_placeholder_config(monkeypatch, tmp_path, real_knight_net):
    # Decision 0020 point 4 holds for knight-net too: its daemon is whatever VM root makes it, so every docker command
    # to it carries one placeholder auth and no Docker variable, at the socket Lima forwards under LIMA_HOME.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path))
    monkeypatch.setenv("DOCKER_HOST", "unix:///nonexistent.sock")
    assert daemons.knight_net() is None
    sock = tmp_path / "knight-net" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    net = daemons.knight_net()
    assert net == daemons.Daemon("knight-net", f"unix://{sock}") and daemons.knight_net_socket() == sock
    assert net.env() == confine.docker_env()
    assert set(net.env()) == {"PATH", "HOME", "DOCKER_CONFIG"}
    assert daemons.is_knight_net(net.host) and not daemons.is_knight_re(net.host)


@pytest.mark.parametrize("spelling", ["same", "alias"])
@pytest.mark.parametrize("named", [True, False])
def test_a_lanes_context_that_reaches_knight_nets_socket_is_refused(operator, net_socket, spelling, named):
    # A context such as lima-knight-net, current or named in knight.toml, would make knight-net the lanes daemon: every
    # lanes call, image build and lab command would reach the daemon VM root controls through a path no gate rule reads.
    sock = net_socket[0] if spelling == "same" else net_socket[1]
    operator('[docker]\ncontext = "lima-knight-net"\n' if named else None, Inspect("lima-knight-net", f"unix://{sock}"))
    with pytest.raises(daemons.DaemonError, match=r"^docker context 'lima-knight-net' reaches knight-net's daemon at unix://.*docker\.sock; the lanes, their images and the lab never run on knight-net through a lanes context \(decision 0020, as amended\), so name the lanes daemon's context in \[docker\] context in .*knight\.toml$"):
        daemons.lanes()


@pytest.mark.parametrize("by", ["socket", "name"])
def test_gvisor_on_knight_net_is_refused(net_socket, by):
    # knight-net registers no runsc (decision 0020, as amended): a runsc entry it reports is drift or a guest's word, so
    # even knight-re's exact entry on a rootful daemon is refused there.
    where = {"host": f"unix://{net_socket[1]}", "name": "lima-knight-net"} if by == "socket" else {"host": HOST, "name": "knight-net"}
    why = "isolation gvisor unavailable: knight-net registers no runsc (decision 0020, as amended)"
    assert daemons.runtime_refusal(ident(RUNSC_ENTRY, rootless=False, **where), "gvisor") == why
    assert daemons.runtime_refusal(ident(None, rootless=True, **where), "gvisor") == why
    assert daemons.runtime_refusal(ident(None, rootless=True, **where), "runc") is None


def test_a_sweep_reaches_knight_net_and_drops_its_guards(net_socket, monkeypatch, real_sweep, real_knight_net):
    # knight-net's calls run guards, so a halt drops them and kills the call's containers there, as it does on the
    # lanes daemon; only knight-re, which runs no guard, is skipped for the drop. knight_net() wins its socket.
    host = f"unix://{net_socket[0]}"
    desktop = fakebackend.FakeBackend(daemon=daemons.Daemon("desktop-linux", "unix:///knight-test/desktop.sock"), daemon_id="desktop-1")
    net = fakebackend.FakeBackend(daemon=daemons.Daemon("knight-net", host), daemon_id="net-1")
    fakebackend.install(monkeypatch, desktop, net)
    monkeypatch.setattr(daemons, "lanes", lambda path=None: desktop.daemon)
    guard_box, tool_box = net.place("lab-001", "web", role="guard"), net.place("lab-001", "web")
    rows = {r["host"]: r for r in audit.sweep("lab-001", entries=[])}
    assert rows[host]["name"] == "knight-net" and rows[host]["reached"] is True and rows[host]["id"] == "net-1"
    assert rows[host]["guards_dropped"] == [guard_box.id] and guard_box.dropped
    assert sorted(rows[host]["killed"]) == sorted([guard_box.id, tool_box.id])


def test_planned_role_reads_the_signed_scope_alone_and_only_a_web_call_goes_to_knight_net(monkeypatch):
    # The gate's first ask needs the daemon before any Docker command runs, so the role comes from the signed scope, the
    # lane and, for identity work, the class alone. An absent web_daemon reads lanes, and with no class
    # named no lane but web ever reads knight-net.
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    monkeypatch.setattr(daemons, "lanes", lambda path=None: pytest.fail("planned_role asked for the lanes daemon"))
    net, plain = {"engagement": "lab-001", "web_daemon": "knight-net"}, {"engagement": "lab-001"}
    assert daemons.planned_role("web", net) == "knight-net"
    for lane in ("scout", "osint", "infra", "identity", "artifact"):
        assert daemons.planned_role(lane, net) == "lanes"
    for lane in ("web", "scout"):
        assert daemons.planned_role(lane, plain) == "lanes"
        assert daemons.planned_role(lane, {**plain, "web_daemon": "lanes"}) == "lanes"


# The gate wants knight-re for every call of lane re, and planned_role answered
# lanes, so the first ask about one was refused for the daemon Knight itself named. Failed before: it read lanes.
def test_a_re_call_plans_knight_re_whatever_the_scope_names_and_no_other_lane_does(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    for sc in ({"engagement": "lab-001"}, {"engagement": "lab-001", "web_daemon": "knight-net"}, {"engagement": "lab-001", "web_daemon": "lanes"}):
        assert daemons.planned_role("re", sc) == "knight-re"
        assert not [lane for lane in ("web", "scout", "osint", "infra", "identity", "ai", "mcp", "emulate", "capture")
                    if daemons.planned_role(lane, sc) == "knight-re"]


def test_for_call_gives_knight_re_for_a_re_call_and_refuses_it_when_the_socket_is_not_there(monkeypatch, tmp_path):
    # Never the lanes daemon in its place: an artifact call runs on knight-re or not at all.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    monkeypatch.setattr(daemons, "lanes", lambda path=None: pytest.fail("a re call fell back to the lanes daemon"))
    here = daemons.Daemon("knight-re", "unix:///knight-test/re.sock")
    monkeypatch.setattr(daemons, "knight_re", lambda: here)
    assert daemons.for_call("re", {"engagement": "lab-001", "web_daemon": "knight-net"}) == here
    monkeypatch.setattr(daemons, "knight_re", lambda: None)
    sock = tmp_path / "vms" / "knight-re" / "sock" / "docker.sock"
    with pytest.raises(daemons.DaemonError) as refused:
        daemons.for_call("re", {"engagement": "lab-001"})
    assert str(refused.value) == f"knight-re is not running: its socket {sock} is not there; sandbox/vm/knight-re.sh start"


def test_for_call_gives_knight_net_for_a_web_call_under_its_scope_and_lanes_for_every_other(net_socket, monkeypatch, real_knight_net):
    lanes = daemons.Daemon("desktop-linux", "unix:///knight-test/desktop.sock")
    monkeypatch.setattr(daemons, "lanes", lambda path=None: lanes)
    net = {"engagement": "lab-001", "web_daemon": "knight-net"}
    assert daemons.for_call("web", net) == daemons.Daemon("knight-net", f"unix://{net_socket[0]}")
    assert daemons.for_call("scout", net) == lanes
    assert daemons.for_call("web", {"engagement": "lab-001"}) == lanes


def test_for_call_refuses_a_knight_net_scope_when_knight_nets_socket_is_not_there(monkeypatch, tmp_path, real_knight_net):
    # Never the lanes daemon in its place: a web call of a knight-net engagement runs on knight-net or not at all.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    monkeypatch.setattr(daemons, "lanes", lambda path=None: pytest.fail("a knight-net call fell back to the lanes daemon"))
    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    with pytest.raises(daemons.DaemonError) as refused:
        daemons.for_call("web", {"engagement": "lab-001", "web_daemon": "knight-net"})
    assert str(refused.value) == f"knight-net is not running: its socket {sock} is not there; sandbox/vm/knight-net.sh start"


# --- Identity exploit work is planned on knight-net under a knight-net scope ------
# The gate wants knight-net for identity exploit work as for web exploit work. The planner takes the call's class and
# plans identity exploit work on knight-net when the signed scope names knight-net as its web_daemon, the operator's
# signed word that the engagement uses the VM; under any other scope it plans lanes, where the gate
# refuses the call. Each test below failed before: planned_role and for_call took no class.
def test_planned_role_plans_identity_exploit_work_on_knight_net_under_a_knight_net_scope_alone(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    monkeypatch.setattr(daemons, "lanes", lambda path=None: pytest.fail("planned_role asked for the lanes daemon"))
    net, plain = {"engagement": "lab-001", "web_daemon": "knight-net"}, {"engagement": "lab-001"}
    assert daemons.planned_role("identity", net, "exploit") == "knight-net"
    # Identity work below exploit stays on lanes, and a caller that names no class gets lanes: the gate then refuses
    # identity exploit work there, so a planner slip fails closed.
    for cls in ("analyze", "scan", "recon", "verify", ""):
        assert daemons.planned_role("identity", net, cls) == "lanes"
    assert daemons.planned_role("identity", net) == "lanes"
    for other in (plain, {**plain, "web_daemon": "lanes"}):
        assert daemons.planned_role("identity", other, "exploit") == "lanes"
    # The class moves identity work alone: web keeps its rule whatever the class, and no other lane moves.
    for cls in ("exploit", "scan", ""):
        assert daemons.planned_role("web", net, cls) == "knight-net"
        assert daemons.planned_role("web", plain, cls) == "lanes"
    for lane in ("scout", "osint", "infra", "artifact", "mcp", "ai", "capture"):
        assert daemons.planned_role(lane, net, "exploit") == "lanes"


def test_for_call_gives_knight_net_for_identity_exploit_work_under_its_scope_and_lanes_below_exploit(net_socket, monkeypatch, real_knight_net):
    lanes = daemons.Daemon("desktop-linux", "unix:///knight-test/desktop.sock")
    monkeypatch.setattr(daemons, "lanes", lambda path=None: lanes)
    net = {"engagement": "lab-001", "web_daemon": "knight-net"}
    assert daemons.for_call("identity", net, "exploit") == daemons.Daemon("knight-net", f"unix://{net_socket[0]}")
    assert daemons.for_call("identity", net, "analyze") == lanes
    assert daemons.for_call("identity", net) == lanes
    assert daemons.for_call("identity", {"engagement": "lab-001"}, "exploit") == lanes


def test_for_call_refuses_identity_exploit_work_of_a_knight_net_scope_when_knight_nets_socket_is_not_there(monkeypatch, tmp_path, real_knight_net):
    # Never the lanes daemon in its place, as for a web call.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    monkeypatch.setattr(daemons, "lanes", lambda path=None: pytest.fail("a knight-net call fell back to the lanes daemon"))
    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    with pytest.raises(daemons.DaemonError) as refused:
        daemons.for_call("identity", {"engagement": "lab-001", "web_daemon": "knight-net"}, "exploit")
    assert str(refused.value) == f"knight-net is not running: its socket {sock} is not there; sandbox/vm/knight-net.sh start"


def test_created_lists_with_all_and_a_status_filter(monkeypatch):
    # Slice 1.6: a halt listed containers with docker ps -q alone, which leaves out one docker run has made and not
    # yet started. daemons.created asks with -a and status=created, on the daemon's own socket, within PS_SECONDS,
    # and keeps only words shaped like container ids.
    import dockercli

    seen = []

    def fake(cmd, **kwargs):
        seen.append((cmd, kwargs.get("env")))
        return subprocess.CompletedProcess(cmd, 0, "0123456789ab\n--signal=0\nfedcba987654\n", "")

    procs = []
    popen = dockercli.popen_from(fake)

    def kept(cmd, **kwargs):
        procs.append(popen(cmd, **kwargs))
        return procs[-1]

    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker" if name == "docker" else REAL_WHICH(name, *a, **k))
    monkeypatch.setattr(subprocess, "Popen", kept)
    daemon = daemons.Daemon("test", HOST)
    found = daemons.created(daemon, "--filter", "label=knight.engagement=lab-001")
    assert list(found) == ["0123456789ab", "fedcba987654"] and found.more is False
    ((cmd, env),) = seen
    assert cmd[1:3] == ["--host", HOST]
    assert dockerargv.args(cmd) == ["ps", "-a", "-q", "--filter", "status=created", "--filter", "label=knight.engagement=lab-001"]
    assert env == daemon.env() and [p.waited for p in procs] == [daemons.PS_SECONDS]


def test_labelled_lists_every_state_and_reads_each_call_id_or_none(monkeypatch):
    # Reconcile finds a call's containers through this listing alone, and every unit test of it had
    # reached the fake backend's own. A label shaped like no call id reads as none, so it can never name a lease file.
    import dockercli

    seen = []
    call = "0123456789abcdef" * 2
    lines = [f"0123456789ab={call}", "fedcba987654=", "0a0b0c0d0e0f=../../etc/passwd", f"0f0f0f0f0f0f={call.upper()}", f"0e0e0e0e0e0e={call}0", f"not-an-id={call}"]

    def fake(cmd, **kwargs):
        seen.append((cmd, kwargs.get("env")))
        return subprocess.CompletedProcess(cmd, 0, "\n".join(lines) + "\n", "")

    procs = []
    popen = dockercli.popen_from(fake)

    def kept(cmd, **kwargs):
        procs.append(popen(cmd, **kwargs))
        return procs[-1]

    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker" if name == "docker" else REAL_WHICH(name, *a, **k))
    monkeypatch.setattr(subprocess, "Popen", kept)
    daemon = daemons.Daemon("test", HOST)
    found = daemons.labelled(daemon, "--filter", "label=knight.engagement=lab-001")
    assert found.calls == {"0123456789ab": call, "fedcba987654": "", "0a0b0c0d0e0f": "", "0f0f0f0f0f0f": "", "0e0e0e0e0e0e": ""}
    assert list(found) == list(found.calls) and found.more is False
    ((cmd, env),) = seen
    assert cmd[1:3] == ["--host", HOST]
    assert dockerargv.args(cmd) == ["ps", "-a", "--format", dockercli.CALL_FORMAT, "--filter", "label=knight.engagement=lab-001"]
    assert env == daemon.env() and [p.waited for p in procs] == [daemons.PS_SECONDS]


def test_labelled_on_a_daemon_that_does_not_answer_raises_its_reason(monkeypatch):
    import dockercli

    docker = dockercli.DockerCLI(dockercli.Engine(HOST, "test-daemon", up=False)).install(monkeypatch)
    with pytest.raises(daemons.DaemonError, match=rf"^the Docker daemon test at {re.escape(HOST)} did not answer: "):
        daemons.labelled(daemons.Daemon("test", HOST), "--filter", "label=knight.call=" + "a" * 32)
    assert [dockerargv.sub(c) for c in docker.argvs] == ["ps"]


# --- a daemon Knight cannot name refuses the work --------------------------------------------


def test_a_daemon_knight_cannot_name_ends_a_command_with_its_reason(monkeypatch, capsys):
    # A knight.toml Knight cannot read raises daemons.DaemonError; left out of the errors the command line reports, it
    # would end `knight tools build` with a traceback instead of the refusal every other Knight error gives.
    def broken(path=None):
        raise daemons.DaemonError("knight.toml [docker] holds unknown keys ['host']; it takes ['context']")

    monkeypatch.setattr(daemons, "lanes", broken)
    assert cli.main(["tools", "build"]) == 2
    assert "refuse: knight.toml [docker] holds unknown keys ['host']" in capsys.readouterr().err


def test_a_guard_error_ends_a_command_with_its_reason_not_a_traceback(monkeypatch, capsys):
    # guard.GuardError was missing from the errors the command line reports, so one that reached it surfaced as a
    # traceback instead of ending the command like every other Knight error.
    def broken(root=None, **_):
        raise run.guard.GuardError("cannot build the egress guard: no network")

    monkeypatch.setattr(tools, "build", broken)
    assert cli.main(["tools", "build"]) == 2
    assert "refuse: cannot build the egress guard: no network" in capsys.readouterr().err


def test_the_scrubbed_environment_keeps_everything_but_docker_variables(monkeypatch, tmp_path):
    # Stripping too much would lose PATH or the operator's compose and buildx plugins in DOCKER_CONFIG; stripping too
    # little lets DOCKER_TLS_VERIFY or COMPOSE_FILE change which daemon or which services a command reaches.
    monkeypatch.setenv("DOCKER_TLS_VERIFY", "1")
    monkeypatch.setenv("COMPOSE_FILE", "/elsewhere/compose.yaml")
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))
    monkeypatch.setenv("KEEP_ME", "1")
    env = daemons.Daemon("test", HOST).env()
    assert env["KEEP_ME"] == "1" and env["DOCKER_CONFIG"] == str(tmp_path) and env["PATH"]
    assert "DOCKER_TLS_VERIFY" not in env and "COMPOSE_FILE" not in env



# --- The runtime judge ------------------------------------------------------------------
# Each test below failed before its fix; test_runc_needs_no_runtime_entry is the pin.

RUNSC_ENTRY = {"path": "/usr/bin/runsc", "args": ["--platform=systrap"]}
AT = f"the Docker daemon test at {HOST}"


def ident(runsc=RUNSC_ENTRY, *, host=HOST, name="test", rootless=False, **more):
    """What Backend.identity reports of a daemon that registers runc and, unless `runsc` is None, this runsc entry."""
    runtimes = {"runc": {"path": "runc", "args": []}, **({"runsc": runsc} if runsc is not None else {})}
    return {"name": name, "host": host, "id": "test-daemon", "rootless": rootless, "version": "28.5.1", "runtimes": runtimes, **more}


@pytest.mark.parametrize("entry", [
    {"path": "/usr/bin/runc", "args": ["--platform=systrap"]},
    {"path": "/usr/local/bin/runsc", "args": ["--platform=systrap"]},
    {"path": "/usr/bin/runsc", "args": []},
    {"path": "/usr/bin/runsc", "args": ["--platform=ptrace"]},
    {"path": "/usr/bin/runsc", "args": ["--platform=systrap", "--debug"]},
    {"path": None, "args": ["--platform=systrap"]},
    {"path": "/usr/bin/runsc", "args": None},
], ids=["runc", "other-path", "no-args", "ptrace", "extra-arg", "no-path", "unread-args"])
@pytest.mark.parametrize("by", ["socket", "name"])
def test_the_runtime_judge_on_knight_re_needs_the_exact_runsc_entry(re_socket, entry, by):
    # VM root can rewrite knight-re's daemon.json, and a denylist passes what it does not name, so on knight-re's
    # daemon, known by its socket or its name, only the one registration knight-re provisions (confine.RUNSC) is
    # gvisor. Several rows here pass the rule for any other daemon: a judge that lost the knight-re branch passes them.
    where = {"host": f"unix://{re_socket[1]}", "name": "lima-knight-re"} if by == "socket" else {"host": HOST, "name": "knight-re"}
    assert daemons.runtime_refusal(ident(RUNSC_ENTRY, **where), "gvisor") is None
    why = (
        f"isolation gvisor unavailable: knight-re's daemon registers runsc at {entry['path']!r} with {entry['args']!r}, "
        f"not exactly {confine.RUNSC['path']!r} with {confine.RUNSC['runtimeArgs']!r}"
    )
    assert daemons.runtime_refusal(ident(entry, **where), "gvisor") == why


@pytest.mark.parametrize("args", [
    ["--ignore-cgroups"], ["--ignore-cgroups=true"], ["-ignore-cgroups"],
    ["--host-uds=all"], ["--host-uds", "open"],
    ["--network=host"], ["--network", "host"], ["-network=host"],
    ["--allow-flag-override"], ["--allow-flag-override=true"],
    ["--TESTONLY-unsafe-nonroot"], ["--TESTONLY-test-name-env=X"],
], ids=lambda args: " ".join(args))
def test_the_runtime_judge_elsewhere_refuses_each_unsafe_flag(args):
    # On a daemon that is not knight-re the runsc entry may differ (another path, another platform), but never with a
    # flag that ignores cgroup limits, reaches the host's sockets or network, lets a call override the daemon's flags,
    # or that gVisor marks for its tests alone, however runsc's flag parser would read it.
    flag = args[0] if len(args) == 1 or args[0] != "--network" else "--network host"
    why = f"isolation gvisor unavailable: {AT} runs runsc with {flag}, which undoes what the gvisor class promises"
    assert daemons.runtime_refusal(ident({"path": "/usr/bin/runsc", "args": ["--platform=systrap", *args]}), "gvisor") == why


@pytest.mark.parametrize(("entry", "why"), [
    ({"path": "/usr/bin/runc", "args": []}, "registers runsc at '/usr/bin/runc', which is not a runsc binary"),
    ({"path": "/usr/bin/runsc-wrapper", "args": []}, "registers runsc at '/usr/bin/runsc-wrapper', which is not a runsc binary"),
    ({"path": "/opt/bin/not-runsc", "args": []}, "registers runsc at '/opt/bin/not-runsc', which is not a runsc binary"),
    ({"path": None, "args": []}, "registers runsc at None, which is not a runsc binary"),
    ({"path": "/usr/bin/runsc", "args": None}, "runs runsc with arguments Knight cannot read"),
    ({"path": "/usr/bin/runsc", "args": ["--platform=systrap", None]}, "runs runsc with arguments Knight cannot read"),
    ("not an entry", "has no runsc runtime registered"),
], ids=["runc", "wrapper", "suffix", "no-path", "unread-args", "unread-arg", "not-an-entry"])
def test_the_runtime_judge_elsewhere_refuses_a_runsc_entry_it_cannot_trust(entry, why):
    assert daemons.runtime_refusal(ident(entry), "gvisor") == f"isolation gvisor unavailable: {AT} {why}"


@pytest.mark.parametrize("runtimes", ["missing", None, {}, {"runc": {"path": "runc", "args": []}}, ["runsc"]])
def test_the_runtime_judge_refuses_gvisor_where_no_runsc_is_registered(runtimes):
    # conftest's TEST_IDENTITY names no runtimes at all: a missing key is no runsc, never one taken on trust.
    found = ident(None)
    if runtimes == "missing":
        del found["runtimes"]
    else:
        found["runtimes"] = runtimes
    assert daemons.runtime_refusal(found, "gvisor") == f"isolation gvisor unavailable: {AT} has no runsc runtime registered"


def test_the_runtime_judge_elsewhere_takes_another_sound_runsc_entry():
    # A pin: away from knight-re the rule is the denylist above, not knight-re's exact entry, so a runner with runsc
    # installed elsewhere or on another platform runs gvisor calls.
    for entry in ({"path": "/usr/local/bin/runsc", "args": ["--platform=ptrace", "--debug"]}, {"path": "runsc", "args": []}, RUNSC_ENTRY):
        assert daemons.runtime_refusal(ident(entry), "gvisor") is None


@pytest.mark.parametrize("rootless", [True, None, "false"])
@pytest.mark.parametrize("on_knight_re", [False, True])
def test_a_rootless_daemon_refuses_gvisor(re_socket, rootless, on_knight_re):
    # runsc does not run under a rootless daemon (gVisor issue 12575), so the right runsc entry is not enough; a daemon
    # that does not say it is rootful is read as one that may be rootless.
    where = {"host": f"unix://{re_socket[0]}", "name": "knight-re"} if on_knight_re else {}
    shown = f"the Docker daemon knight-re at unix://{re_socket[0]}" if on_knight_re else AT
    why = f"isolation gvisor unavailable: {shown} does not report a rootful daemon, and runsc does not run under a rootless one (gVisor issue 12575)"
    assert daemons.runtime_refusal(ident(rootless=rootless, **where), "gvisor") == why
    assert daemons.runtime_refusal(ident(rootless=False, **where), "gvisor") is None


def test_runc_needs_no_runtime_entry():
    # A pin: runc is the class every shipped profile runs, so it needs no runtime entry, no runsc and no rootful daemon.
    bare = ident(None, rootless=True)
    del bare["runtimes"]
    assert daemons.runtime_refusal(bare, "runc") is None
    assert daemons.runtime_refusal(ident(None), "runc") is None


@pytest.mark.parametrize("isolation", ["vm", "kata", None])
def test_the_runtime_judge_refuses_vm_and_any_class_it_does_not_know(isolation):
    # vm parses and is refused as unavailable; a class the judge does not know is never judged as runc.
    said = daemons.runtime_refusal(ident(), isolation)
    if isolation == "vm":
        assert said == "isolation vm unavailable: Knight runs no virtual machine backend yet, so a call that needs one is refused and never run under a weaker class"
    else:
        assert said == f"isolation class {isolation!r} is not one Knight knows a runtime for"


def test_the_runtimes_a_daemon_reports_are_capped():
    # A daemon VM root controls can register any number of runtimes with paths of any length: Knight keeps at most
    # MAX_RUNTIMES, and a path past the field cap reads None, never a cut copy.
    many = {f"r{i:02}": {"path": f"/usr/bin/r{i:02}"} for i in range(daemons.MAX_RUNTIMES + 4)}
    kept = daemons.runtimes_from_info({"Runtimes": many})
    assert list(kept) == [f"r{i:02}" for i in range(daemons.MAX_RUNTIMES)]
    assert daemons.runtimes_from_info({"Runtimes": {"runsc": {"path": "/" + "a" * 300}}})["runsc"]["path"] is None
    assert daemons.runtimes_from_info({"Runtimes": "runsc"}) == daemons.runtimes_from_info(None) == {}


# --- pins for lines no test held -------------------------------------
# Each test below pins behavior the code already has, with the bound written as a literal, so a changed constant,
# regex or branch fails here.


def test_at_most_sixteen_runtimes_are_kept():
    many = {f"r{i:02}": {"path": f"/usr/bin/r{i:02}"} for i in range(17)}
    assert list(daemons.runtimes_from_info({"Runtimes": many})) == [f"r{i:02}" for i in range(16)]
    sixteen = {f"r{i:02}": {"path": f"/usr/bin/r{i:02}"} for i in range(16)}
    assert list(daemons.runtimes_from_info({"Runtimes": sixteen})) == list(sixteen)


def test_a_runtime_keeps_thirty_two_arguments_and_reads_thirty_three_as_none():
    thirty_two = [f"--flag{i}" for i in range(32)]
    kept = daemons.runtimes_from_info({"Runtimes": {"runsc": {"path": "/usr/bin/runsc", "runtimeArgs": thirty_two}}})
    assert kept["runsc"]["args"] == thirty_two
    over = daemons.runtimes_from_info({"Runtimes": {"runsc": {"path": "/usr/bin/runsc", "runtimeArgs": [*thirty_two, "--flag32"]}}})
    assert over["runsc"] == {"path": "/usr/bin/runsc", "args": None}


def test_a_runtime_name_of_sixty_four_characters_is_kept_and_one_of_sixty_five_is_dropped():
    # RUNTIME_NAME is one leading letter or digit and at most 63 more.
    at, past = "r" + "a" * 63, "r" + "a" * 64
    assert (len(at), len(past)) == (64, 65)
    kept = daemons.runtimes_from_info({"Runtimes": {at: {"path": "/usr/bin/runsc"}, past: {"path": "/usr/bin/runsc"}, "r": {"path": "/usr/bin/runsc"}}})
    assert list(kept) == [at, "r"]


@pytest.mark.parametrize("arg", ["--testonly-x", "--TestOnly-x", "-testonly-unsafe-nonroot=true"])
def test_a_testonly_flag_in_any_case_is_refused(arg):
    # The TESTONLY check reads the flag name in any case, so a lowercase or mixed case spelling is refused too.
    why = f"isolation gvisor unavailable: {AT} runs runsc with {arg}, which undoes what the gvisor class promises"
    assert daemons.runtime_refusal(ident({"path": "/usr/bin/runsc", "args": ["--platform=systrap", arg]}), "gvisor") == why


@pytest.mark.parametrize("args", [
    ["--debug-log", "host-uds"],
    ["--debug-log", "ignore-cgroups"],
    ["--debug-log", "network=host"],
    ["--debug-log", "TESTONLY-x"],
], ids=lambda args: " ".join(args))
def test_a_bare_value_is_never_read_as_a_flag(args):
    # A pin: an argument with no leading dash is a value, never a flag, so a value that spells an unsafe flag's name
    # does not refuse a sound runsc entry.
    assert daemons.runtime_refusal(ident({"path": "/usr/bin/runsc", "args": ["--platform=systrap", *args]}), "gvisor") is None


@pytest.mark.parametrize("on_knight_re", [False, True])
def test_an_identity_with_no_rootless_key_refuses_gvisor(on_knight_re):
    # Backend.identity always sets rootless, but an identity without the key is not read as rootful.
    where = {"name": "knight-re"} if on_knight_re else {}
    shown = f"the Docker daemon knight-re at {HOST}" if on_knight_re else AT
    found = ident(**where)
    assert daemons.runtime_refusal(found, "gvisor") is None
    del found["rootless"]
    why = f"isolation gvisor unavailable: {shown} does not report a rootful daemon, and runsc does not run under a rootless one (gVisor issue 12575)"
    assert daemons.runtime_refusal(found, "gvisor") == why


@pytest.mark.parametrize("name", ["io.containerd.runc.v2", "kata-qemu", "my_rt", "rt+x", "9lives", "R"])
def test_a_runtime_name_a_daemon_json_can_carry_is_kept(name):
    assert list(daemons.runtimes_from_info({"Runtimes": {name: {"path": "/usr/bin/x"}}})) == [name]


@pytest.mark.parametrize("name", ["-x", ".x", "_x", "+x", "a b", "a/b", "", "\u00e9", "runc\n"])
def test_a_runtime_name_a_daemon_json_cannot_carry_is_dropped(name):
    assert daemons.runtimes_from_info({"Runtimes": {name: {"path": "/usr/bin/x"}}}) == {}


def test_runtimes_dropped_for_their_names_do_not_count_toward_the_cap():
    junk = {f"bad name {i}!": {"path": "/usr/bin/x"} for i in range(16)}
    kept = daemons.runtimes_from_info({"Runtimes": {**junk, "runsc": {"path": "/usr/bin/runsc"}}})
    assert list(kept) == ["runsc"]


@pytest.mark.parametrize("args", [["--network=sandbox"], ["--network=none"], ["--network", "none"], ["--network"]], ids=" ".join)
def test_a_network_flag_that_is_not_host_is_not_refused(args):
    assert daemons.runtime_refusal(ident({"path": "/usr/bin/runsc", "args": ["--platform=systrap", *args]}), "gvisor") is None


class Recorded:
    """subprocess.Popen that keeps how it was called and hands back a process that ended at once with no output."""

    def __init__(self) -> None:
        self.calls: list[tuple[tuple, dict]] = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        proc = dockerinfo.Process(list(args[0]), b"", b"", 0, False)
        proc.stdin = io.BytesIO()
        return proc


def test_bounded_with_no_feed_calls_popen_as_before(monkeypatch):
    # bounded has a stdin feed for the wrapper's control stream. Every caller that passes none
    # (every docker command but a wrapped tool's) reaches Popen as it did: no stdin pipe, the same words, the same env.
    popen = Recorded()
    monkeypatch.setattr(subprocess, "Popen", popen)
    env = {"PATH": "/usr/bin"}
    daemons.bounded(["docker", "ps"], 5, (10, 10), lambda proc: None, env)
    assert popen.calls == [((["docker", "ps"],), {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "env": env})]
    # A feed adds the stdin pipe and nothing else.
    daemons.bounded(["docker", "run"], 5, (10, 10), lambda proc: None, env, feed=lambda pipe, ended: None)
    assert popen.calls[1] == ((["docker", "run"],), {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "env": env})


def feeder(seen: dict):
    """A feed that writes a byte each hundredth of a second until the process ends, keeping its thread and event."""

    def feed(pipe, ended: threading.Event) -> None:
        seen["thread"], seen["ended"] = threading.current_thread(), ended
        pipe.write(b"H")
        pipe.flush()
        while not ended.wait(0.01):
            pipe.write(b"\x01")
            pipe.flush()

    return feed


def test_the_feed_stops_when_the_process_ends():
    # The feed runs beside the capture and stops once the process ends, so no writer thread outlives the call.
    seen: dict = {}
    proc = daemons.bounded(["/bin/sh", "-c", "head -c 1; sleep 0.2"], 10, (100, 100), lambda proc: None, None, feed=feeder(seen))
    assert proc.returncode == 0
    assert proc.stdout == b"H"
    assert seen["ended"].is_set()
    assert not seen["thread"].is_alive()


def test_the_feed_stops_when_the_process_is_killed_at_its_timeout():
    seen: dict = {}
    with pytest.raises(subprocess.TimeoutExpired):
        daemons.bounded(["/bin/sh", "-c", "exec sleep 30"], 0.3, (100, 100), lambda proc: None, None, feed=feeder(seen))
    assert seen["ended"].is_set()
    assert not seen["thread"].is_alive()


def test_a_closed_stdin_pipe_never_fails_the_call(monkeypatch):
    # A process that closes its stdin (a wrapper that ended, or one that never read) leaves the feed writing into a
    # broken pipe. The call is the process's: its exit and output stand, and the feed's thread raises nothing.
    raised: list = []
    monkeypatch.setattr(threading, "excepthook", raised.append)
    seen: dict = {}
    proc = daemons.bounded(["/bin/sh", "-c", "exec 0<&-; sleep 0.3; echo done"], 10, (100, 100), lambda proc: None, None, feed=feeder(seen))
    assert (proc.returncode, proc.stdout) == (0, b"done\n")
    assert not seen["thread"].is_alive()
    assert raised == []


# Bounded can hand a process's stdout to a consumer as it arrives, in place of the buffer. Each test
# below failed before its change: bounded took no `consume` keyword.


def test_bounded_in_consumer_mode_still_kills_at_the_cap():
    # A consumer that reads everything it is handed: the stream ends for it at the limit, `over` is called once at the
    # cap as the buffer's reader calls it, and what comes after is read and dropped so the command can finish.
    killed: list = []
    handed: list[int] = []
    seen: dict = {}

    def consume(stream) -> None:
        seen["stream"] = stream
        while chunk := stream.read(7):
            handed.append(len(chunk))

    proc = daemons.bounded(["/bin/sh", "-c", "head -c 5000 /dev/zero; echo done >&2"], 10, (100, 100), killed.append, None, consume=consume)
    assert len(killed) == 1 and killed[0].args == ["/bin/sh", "-c", "head -c 5000 /dev/zero; echo done >&2"]
    assert sum(handed) == 100 and max(handed) <= 7
    # Every byte the process wrote was read, so the call can finish, and only the limit's worth was handed on.
    assert seen["stream"].seen == 5000
    # The buffer stays empty in this mode; stderr is kept as before.
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"", b"done\n")


def test_bounded_in_consumer_mode_hands_reads_of_at_most_one_chunk():
    sizes: list[int] = []

    def consume(stream) -> None:
        while chunk := stream.read(10 * daemons.HAND_CHUNK):
            sizes.append(len(chunk))

    proc = daemons.bounded(["/bin/sh", "-c", "head -c 300000 /dev/zero"], 10, (400000, 100), lambda p: pytest.fail("under the cap"), None, consume=consume)
    assert proc.returncode == 0 and proc.stdout == b""
    assert sum(sizes) == 300000 and max(sizes) <= daemons.HAND_CHUNK


def test_a_consumer_that_stops_early_leaves_the_rest_drained_and_what_it_raised_is_raised():
    # A consumer that gives up still lets the command finish: the rest is read and dropped, and its error is the call's.
    def consume(stream) -> None:
        stream.read(3)
        raise ValueError("the consumer gave up")

    with pytest.raises(ValueError, match="gave up"):
        daemons.bounded(["/bin/sh", "-c", "head -c 200000 /dev/zero"], 10, (400000, 100), lambda p: pytest.fail("under the cap"), None, consume=consume)


# --- Mutant pass: hand and Handed on their own, the buffer reader's single `over`, and readers
# that never keep the interpreter from exiting. Each test below fails on a mutant of the line it names.


def test_a_handed_stream_is_cut_once_by_the_time_its_consumer_reads_the_end():
    # The pull at the limit tells the consumer's end from a stream over the cap (Handed.read), the cut is called once
    # however much the drain reads past it (Handed._pull), and hand returns the Handed so its count can be read.
    cuts: list[int] = []
    at_end: list[int] = []

    def consume(stream) -> None:
        while stream.read(7):
            pass
        at_end.append(len(cuts))

    handed = daemons.hand(io.BytesIO(b"x" * (3 * daemons.HAND_CHUNK)), 100, lambda: cuts.append(1), consume)
    assert at_end == [1] and cuts == [1]
    assert handed.seen == 3 * daemons.HAND_CHUNK


class _Asked(io.BytesIO):
    """A stream that keeps the size of every read asked of it."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.asked: list[int | None] = []

    def read(self, n: int | None = -1) -> bytes:
        self.asked.append(n)
        return super().read(n)


def test_a_read_past_the_end_of_a_cut_stream_never_reads_the_pipe_again():
    # Once the stream is over its cap the consumer reads its end at once: a read then would wait on a pipe the cut is
    # still closing.
    stream = _Asked(b"x" * 1000)

    def consume(handed) -> None:
        while handed.read():
            pass
        asked = len(stream.asked)
        assert handed.read() == b"" and handed.read(5) == b""
        assert len(stream.asked) == asked

    daemons.hand(stream, 100, lambda: None, consume)


def test_a_read_of_no_size_or_none_hands_one_chunk_at_most():
    sizes: list[int] = []

    def consume(handed) -> None:
        sizes.append(len(handed.read(None)))
        while chunk := handed.read():
            sizes.append(len(chunk))

    daemons.hand(io.BytesIO(b"x" * (3 * daemons.HAND_CHUNK)), 4 * daemons.HAND_CHUNK, lambda: pytest.fail("under the limit"), consume)
    assert sizes == [daemons.HAND_CHUNK] * 3


class _Generous(io.BytesIO):
    """A stream that gives all it holds whatever size is asked."""

    def read(self, n: int | None = -1) -> bytes:
        return super().read()


def test_a_stream_that_gives_more_than_it_is_asked_for_hands_nothing_past_the_limit():
    got: list[bytes] = []
    cuts: list[int] = []

    def consume(handed) -> None:
        while chunk := handed.read(10):
            got.append(chunk)

    handed = daemons.hand(_Generous(b"x" * 500), 100, lambda: cuts.append(1), consume)
    assert (got, cuts, handed.seen) == ([], [1], 500)


def test_the_buffer_reader_calls_over_once_when_over_leaves_the_process_running():
    # An `over` whose kill does not take leaves the command writing; the chunks after the cap call no second `over`.
    calls: list = []
    proc = daemons.bounded(["/bin/sh", "-c", "head -c 300000 /dev/zero"], 10, (10, 100), calls.append, None)
    assert len(calls) == 1
    assert (proc.returncode, proc.stdout) == (0, b"\x00" * 10)


def test_a_timed_out_call_whose_pipes_a_child_holds_open_never_keeps_python_from_exiting(tmp_path):
    # bounded raises on its timeout without joining its readers. A child the kill missed still holds stdout and stderr
    # open, and a reader that was not a daemon thread would keep the interpreter from exiting until that child ended.
    code = (
        "import subprocess, sys\n"
        "from knight import daemons\n"
        "try:\n"
        "    daemons.bounded(['/bin/sh', '-c', 'sleep 60 & sleep 60'], 0.5, (100, 100), lambda p: None, None)\n"
        "except subprocess.TimeoutExpired:\n"
        "    sys.exit(0)\n"
        "sys.exit(3)\n"
    )
    # child_env puts src and tests/noanchor on the child's import path, so it loads the no-anchor shim and reads no
    # real anchor (check_repo refuses a sys.executable child built any other way).
    env = childenv.child_env(tmp_path)
    proc = subprocess.Popen([sys.executable, "-c", code], cwd=tmp_path, env=env, start_new_session=True)
    try:
        assert proc.wait(timeout=20) == 0
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()


# --- The reader join: once a command exits, bounded waits READER_END_SECONDS for its pipes to end. A
# process the command left behind can hold a pipe open; past the bound bounded stops its readers, each of which closes its own pipe, and
# raises StreamsHeld with what was read. Each test below hung or failed before the bound: bounded joined its readers
# with no time limit.


def _held(tmp_path, script: str, timeout: float = 30, **kwargs):
    """Run bounded on `script` in a thread joined for 20 s; the pid file names the process left holding a pipe, which
    is killed after. Returns what bounded returned or raised, and the seconds it took."""
    pid_file = tmp_path / "held.pid"
    got: dict = {}

    def run() -> None:
        started = time.monotonic()
        try:
            got["value"] = daemons.bounded(["/bin/sh", "-c", script.replace("PIDFILE", str(pid_file))], timeout, (100, 100), lambda p: None, None, **kwargs)
        except Exception as exc:  # noqa: BLE001 - the test reads what was raised
            got["value"] = exc
        got["seconds"] = time.monotonic() - started

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        thread.join(20)
        assert not thread.is_alive(), "bounded did not return after its command exited, while another process held its pipe"
    finally:
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text()), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass
        thread.join(5)
    return got["value"], got["seconds"]


def test_a_pipe_another_process_holds_after_the_command_exits_is_closed_at_the_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1, raising=False)
    value, seconds = _held(tmp_path, "sleep 30 & echo $! > PIDFILE; printf out; printf err >&2; exit 3")
    assert isinstance(value, daemons.StreamsHeld)
    # The exit code, what each pipe gave before the bound, and which pipes stayed open are kept.
    assert (value.returncode, value.stdout, value.stderr, value.held) == (3, b"out", b"err", ("stdout", "stderr"))
    assert "exited with 3" in str(value) and "stdout and stderr" in str(value)
    assert 1 <= seconds < 5


def test_a_pipe_held_alone_is_the_one_named(tmp_path, monkeypatch):
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    value, _ = _held(tmp_path, "sleep 30 >/dev/null & echo $! > PIDFILE; printf out")
    assert isinstance(value, daemons.StreamsHeld)
    assert (value.held, value.consumer, value.stdout) == (("stderr",), False, b"out")
    assert "its stderr stayed open 1 seconds after" in str(value)


def test_both_pipes_are_closed_once_the_bound_has_passed(tmp_path, monkeypatch):
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    made: list = []
    real = subprocess.Popen

    def popen(*args, **kwargs):
        made.append(real(*args, **kwargs))
        return made[-1]

    monkeypatch.setattr(subprocess, "Popen", popen)
    value, _ = _held(tmp_path, "sleep 30 & echo $! > PIDFILE")
    assert isinstance(value, daemons.StreamsHeld)
    assert made[0].stdout.closed and made[0].stderr.closed


def test_a_pipe_that_ends_before_the_bound_is_read_whole(tmp_path, monkeypatch):
    # A child that writes after the command exited, then ends, inside the bound: nothing is cut and nothing raised.
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 3)
    value, seconds = _held(tmp_path, "(sleep 1; printf late; printf tail >&2) & printf early")
    assert isinstance(value, subprocess.CompletedProcess)
    assert (value.returncode, value.stdout, value.stderr) == (0, b"earlylate", b"tail")
    assert seconds < 3


def test_a_held_pipe_reaches_a_consumer_as_its_end_and_what_the_consumer_raised_is_not_the_call_s(tmp_path, monkeypatch):
    # The consumer reads the stream's end at the bound, so a frame reader that then finds its stream cut short raises; the
    # call is the held pipe's, never a parse error on an incomplete stream.
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    read: list[bytes] = []

    def consume(stream) -> None:
        while chunk := stream.read(10):
            read.append(chunk)
        raise ValueError("the stream ended inside a frame")

    value, _ = _held(tmp_path, "sleep 30 & echo $! > PIDFILE; printf framed", consume=consume)
    assert isinstance(value, daemons.StreamsHeld)
    assert b"".join(read) == b"framed"
    assert (value.held, value.stdout, value.consumer) == (("stdout", "stderr"), b"", False)


def test_a_consumer_still_working_after_its_pipe_ended_has_what_the_timeout_left(tmp_path, monkeypatch):
    # Both pipes ended, but the consumer is busy with what it read: it gets the seconds the timeout had left at the exit,
    # never less than the bound, and is then left running while the call reads incomplete.
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    release = threading.Event()

    def consume(stream) -> None:
        while stream.read(10):
            pass
        release.wait(30)

    try:
        value, seconds = _held(tmp_path, "printf done", timeout=3, consume=consume)
    finally:
        release.set()
    assert isinstance(value, daemons.StreamsHeld)
    assert (value.held, value.consumer) == ((), True)
    assert "the reader of its output was still running" in str(value)
    assert 3 <= seconds < 6


def test_a_consumer_that_finishes_inside_what_the_timeout_left_is_the_call_s(tmp_path, monkeypatch):
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    got: list[bytes] = []

    def consume(stream) -> None:
        while chunk := stream.read(10):
            got.append(chunk)
        time.sleep(2)

    value, _ = _held(tmp_path, "printf done", timeout=10, consume=consume)
    assert isinstance(value, subprocess.CompletedProcess) and b"".join(got) == b"done"


# A docker command of Knight's own whose pipe was held reads as a daemon that did not answer cleanly.
# Each test below failed before the fix: StreamsHeld reached the caller as it was, an error no caller named.


def _held_bounded(cmd, timeout, limits, over, env, **kwargs):
    raise daemons.StreamsHeld(cmd, 0, b"0123456789ab\n", b"", ("stdout",), False)


def test_streams_held_is_a_daemon_error_so_every_reader_that_catches_one_catches_it():
    assert issubclass(daemons.StreamsHeld, daemons.DaemonError)


def test_a_docker_ps_whose_pipe_was_held_and_that_failed_is_a_daemon_that_did_not_answer_cleanly(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")

    def held(cmd, timeout, limits, over, env, **kwargs):
        raise daemons.StreamsHeld(cmd, 1, b"0123456789ab\n", b"", ("stdout",), False)

    monkeypatch.setattr(daemons, "bounded", held)
    with pytest.raises(daemons.DaemonError, match=r"did not answer cleanly: docker ps exited with 1, but its stdout stayed open \d+ seconds after") as raised:
        daemons.running(conftest.TEST_DAEMON, "--filter", "label=knight.engagement=lab-001")
    assert not isinstance(raised.value, daemons.StreamsHeld)


def test_a_docker_ps_whose_pipe_was_held_after_it_exited_0_lists_the_ids_it_read_as_a_cut_reply(monkeypatch):
    # A listing is acted on in part and never in none, as one cut at its cap is. The ids read whole
    # come back with `more` set, so a halt kills them and lists again; a last word the hold may have cut is dropped.
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")

    def held(cmd, timeout, limits, over, env, **kwargs):
        raise daemons.StreamsHeld(cmd, 0, b"0123456789ab\nfedcba987654\n0123", b"", ("stdout",), False)

    monkeypatch.setattr(daemons, "bounded", held)
    listed = daemons.running(conftest.TEST_DAEMON, "--filter", "label=knight.engagement=lab-001")
    assert list(listed) == ["0123456789ab", "fedcba987654"] and listed.more and listed.held
    # Never worded as a reply past the cap.
    assert "holding the output of docker ps" in daemons.cut(listed, "running containers") and "bytes" not in daemons.cut(listed, "running containers")


def test_a_halt_against_a_daemon_whose_listing_leaves_a_pipe_holder_still_kills_what_it_read(monkeypatch):
    # The halt's docker ps exits 0 and a plugin child holds its stdout; the ids it read are killed, and the halt
    # lists again, here a clean listing that shows none.
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")
    killed: list[list[str]] = []
    listings = iter([True, False])

    def bounded(cmd, timeout, limits, over, env, **kwargs):
        args = dockerargv.args(cmd)
        if args[0] == "ps":
            if next(listings):
                raise daemons.StreamsHeld(cmd, 0, b"0123456789ab\n", b"", ("stdout",), False)
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        if args[0] == "kill":
            killed.append(args[2:])
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        raise AssertionError(args)

    monkeypatch.setattr(daemons, "bounded", bounded)
    assert container.Docker(conftest.TEST_DAEMON).kill("lab-001") == ["0123456789ab"]
    assert killed == [["0123456789ab"]]


@pytest.mark.parametrize("code", [0, 1])
def test_a_docker_kill_whose_pipe_was_held_is_judged_by_its_own_exit(monkeypatch, code):
    # A held docker kill that exited 0 did its work (the exit is the docker command line's own, and
    # the holder is a child it left); one that failed is a failure the caller confirms by a listing.
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")

    def held(cmd, timeout, limits, over, env, **kwargs):
        raise daemons.StreamsHeld(cmd, code, b"0123456789ab\n", b"", ("stdout",), False)

    monkeypatch.setattr(daemons, "bounded", held)
    said = daemons.failure(conftest.TEST_DAEMON, "kill", "--", "0123456789ab")
    if code == 0:
        assert said is None
    else:
        assert said is not None and said.startswith("docker kill exited with 1, but its stdout stayed open")


# --- No thread closes a descriptor another thread may still read. Each of bounded's readers owns its
# pipe: it alone reads it and it alone closes it, at its end, at a stop or on an error; bounded only tells it to stop.
# The first test below failed before the rework: bounded closed both pipes from its own thread.


class _Watched:
    """A pipe of a real process that keeps which thread closed it."""

    def __init__(self, stream, closers: dict, name: str) -> None:
        self._stream, self._closers, self._name = stream, closers, name
        # The descriptor number, kept while it is open, so a test can see the kernel hand it out again once closed.
        self.number = stream.fileno()

    def fileno(self) -> int:
        return self._stream.fileno()

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(n)

    def close(self) -> None:
        self._closers[self._name] = threading.current_thread()
        self._stream.close()

    @property
    def closed(self) -> bool:
        return self._stream.closed


def _watched_popen(monkeypatch, closers: dict, made: list):
    real = subprocess.Popen

    def popen(*args, **kwargs):
        proc = real(*args, **kwargs)
        made.append((proc, threading.current_thread()))
        proc.stdout, proc.stderr = _Watched(proc.stdout, closers, "stdout"), _Watched(proc.stderr, closers, "stderr")
        return proc

    monkeypatch.setattr(subprocess, "Popen", popen)


@pytest.mark.parametrize("script", ["sleep 30 & echo $! > PIDFILE; printf out", "printf out; printf err >&2"], ids=["held", "ended"])
def test_each_reader_closes_its_own_pipe_and_bounded_closes_none(tmp_path, monkeypatch, script):
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    closers: dict = {}
    made: list = []
    _watched_popen(monkeypatch, closers, made)
    _held(tmp_path, script)
    ((_proc, caller),) = made
    deadline = time.monotonic() + 5
    while len(closers) < 2 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert set(closers) == {"stdout", "stderr"}
    assert all(thread is not caller for thread in closers.values()), closers


def test_a_number_a_held_pipe_gave_up_goes_whole_to_the_new_pipe_that_takes_it(tmp_path, monkeypatch):
    # A reader held past the bound; new pipes are opened so the kernel hands out the numbers the call's pipes gave up;
    # the new pipe's bytes arrive whole at its own reader, and the old readers read none of them.
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    late: list[bytes] = []
    release = threading.Event()

    def consume(stream) -> None:
        while chunk := stream.read(10):
            late.append(chunk)
        release.wait(10)
        # A read after the call ended: its pipe is its own, so it reads only its own end.
        late.append(stream.read(10))

    pid_file = tmp_path / "held.pid"
    closers: dict = {}
    made: list = []
    _watched_popen(monkeypatch, closers, made)
    try:
        value, _ = _held(tmp_path, "sleep 30 & echo $! > PIDFILE; printf out", consume=consume)
        assert isinstance(value, daemons.StreamsHeld)
        ((proc, _caller),) = made
        # stderr's reader has ended and closed its own pipe; stdout's consumer waits on `release` with its pipe still its
        # own, so stderr's number is the one free, and a new pipe must take it (proven, never
        # passing by luck on a slow host).
        deadline = time.monotonic() + 2
        while "stderr" not in closers and time.monotonic() < deadline:
            time.sleep(0.05)
        assert "stderr" in closers and not closers["stderr"].is_alive()
        pipes = [os.pipe() for _ in range(8)]
        assert proc.stderr.number in {n for pair in pipes for n in pair}, "no new pipe took the number stderr gave up"
        try:
            release.set()
            for _r, w in pipes:
                os.write(w, b"new bytes for the new pipe")
            time.sleep(0.5)
            for r, _w in pipes:
                assert os.read(r, 100) == b"new bytes for the new pipe"
        finally:
            for r, w in pipes:
                os.close(r)
                os.close(w)
    finally:
        release.set()
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text()), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass
    assert b"".join(late) == b"out"


# --- More on the bounded reader. Each test below failed before its fix.


def test_a_timed_out_call_whose_pipes_a_child_holds_leaves_no_reader_and_no_open_pipe(tmp_path, monkeypatch):
    # M1: the timeout path raised without telling its readers to stop, so both polled for as long as the holder lived.
    closers: dict = {}
    made: list = []
    _watched_popen(monkeypatch, closers, made)
    pid_file = tmp_path / "held.pid"
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            daemons.bounded(["/bin/sh", "-c", f"sleep 30 & echo $! > {pid_file}; exec sleep 30"], 0.5, (100, 100), lambda p: None, None)
        deadline = time.monotonic() + 2
        while len(closers) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        ((proc, caller),) = made
        assert set(closers) == {"stdout", "stderr"} and all(t is not caller for t in closers.values()), closers
        assert proc.stdout.closed and proc.stderr.closed
        assert all(not t.is_alive() for t in closers.values())
    finally:
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text()), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass


@pytest.mark.parametrize("busy_at", ["mid-stream", "before-the-end"])
def test_a_consumer_busy_with_its_own_work_at_the_bound_is_no_held_pipe(tmp_path, monkeypatch, busy_at):
    # M3: a model pipe's consumer inside a provider exchange, or a framed consumer sealing a large last member, has not
    # read its pipe's end at exit plus the bound. No other process holds the pipe: it is the consumer's own work, which
    # gets what the timeout left, and the stream is read whole.
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    got: list[bytes] = []

    def consume(stream) -> None:
        got.append(stream.read(3))
        if busy_at == "mid-stream":
            time.sleep(2)
        while chunk := stream.read(10):
            got.append(chunk)
            if busy_at == "before-the-end":
                time.sleep(2)

    value, seconds = _held(tmp_path, "printf abcdef", timeout=10, consume=consume)
    assert isinstance(value, subprocess.CompletedProcess), value
    assert b"".join(got) == b"abcdef" and 2 <= seconds < 8


def test_a_consumer_busy_past_what_the_timeout_left_is_named_as_the_consumer_not_a_held_pipe(tmp_path, monkeypatch):
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    release = threading.Event()

    def consume(stream) -> None:
        stream.read(3)
        release.wait(30)

    try:
        value, seconds = _held(tmp_path, "printf abcdef", timeout=3, consume=consume)
    finally:
        release.set()
    assert isinstance(value, daemons.StreamsHeld)
    assert (value.held, value.consumer) == ((), True) and 3 <= seconds < 6


def _second_start_fails(monkeypatch, nth: int = 2) -> list:
    """threading.Thread.start that raises RuntimeError from its `nth` call on, as a host out of threads does."""
    real = threading.Thread.start
    calls: list = []

    def start(self):
        calls.append(self)
        if len(calls) >= nth:
            raise RuntimeError("can't start new thread")
        return real(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    return calls


def test_a_reader_that_cannot_start_stops_the_other_and_kills_the_command(tmp_path, monkeypatch):
    # The start of the second reading thread raised and the docker command line ran on, with the first reader polling its pipe.
    closers: dict = {}
    made: list = []
    _watched_popen(monkeypatch, closers, made)
    calls = _second_start_fails(monkeypatch)
    with pytest.raises(RuntimeError, match="can't start new thread"):
        daemons.bounded(["/bin/sh", "-c", "exec sleep 30"], 30, (100, 100), lambda p: None, None)
    ((proc, _caller),) = made
    assert proc.wait(timeout=5) is not None
    calls[0].join(5)
    assert not calls[0].is_alive() and set(closers) == {"stdout", "stderr"}, closers


def test_a_holder_that_trickles_a_byte_per_slice_with_no_consumer_ends_at_the_bound_with_the_held_words(tmp_path, monkeypatch):
    # The M3 rule applied to every reader, so a holder writing one byte in each slice was never
    # held(), and a call with no consumer ran to its full timeout under the consumer's words. Only stdout with a
    # consumer is judged by its waits; stderr, and stdout with no consumer, are held when not ended at exit plus the bound.
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 1)
    value, seconds = _held(tmp_path, "(while :; do printf x; sleep 0.1; done) 2>/dev/null & echo $! > PIDFILE; printf out", timeout=8)
    assert isinstance(value, daemons.StreamsHeld)
    assert (value.held, value.consumer) == (("stdout",), False) and "its stdout stayed open" in str(value)
    assert 1 <= seconds < 5


def test_a_halt_on_a_daemon_whose_every_listing_is_held_kills_what_it_read_and_says_the_reply_was_held(monkeypatch):
    # Every docker command line of this daemon leaves a holder. The halt kills what it read, its
    # held kill exited 0 so it is no doubt, and the halt ends unconfirmed in the words of a held reply, never "did not
    # kill" those and never a reply past the 64 KiB cap.
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")
    listed = iter([b"0123456789ab\n"] + [b""] * 10)

    def bounded(cmd, timeout, limits, over, env, **kwargs):
        args = dockerargv.args(cmd)
        out = next(listed) if args[0] == "ps" else b""
        raise daemons.StreamsHeld(cmd, 0, out, b"", ("stdout",), False)

    monkeypatch.setattr(daemons, "bounded", bounded)
    with pytest.raises(daemons.UnconfirmedError) as raised:
        container.Docker(conftest.TEST_DAEMON).kill("lab-001")
    said = str(raised.value)
    assert "holding the output of docker ps" in said and "did not kill" not in said and f"{daemons.MAX_PS} bytes" not in said, said
    assert raised.value.done == ["0123456789ab"]


def test_a_feeder_that_cannot_start_stops_both_readers_and_kills_the_command(monkeypatch):
    # The branch where feeder.start raises, after both readers started.
    closers: dict = {}
    made: list = []
    _watched_popen(monkeypatch, closers, made)
    calls = _second_start_fails(monkeypatch, nth=3)
    with pytest.raises(RuntimeError, match="can't start new thread"):
        daemons.bounded(["/bin/sh", "-c", "exec sleep 30"], 30, (100, 100), lambda p: None, None, feed=lambda pipe, ended: None)
    ((proc, _caller),) = made
    assert proc.wait(timeout=5) is not None
    for reader in calls[:2]:
        reader.join(5)
    assert not any(r.is_alive() for r in calls[:2]) and set(closers) == {"stdout", "stderr"}, closers


def test_userns_from_info_reads_the_daemons_own_word_and_a_list_that_says_nothing_as_unsaid():
    """17B's relay wiring, W3b: run.relay_held holds a knight-net daemon unless it says it remaps into no user
    namespace, and Docker says a remap as its own `name=userns` entry, read as `name=rootless` is (a path that holds
    the words is no entry). No list of options, or an empty one, says nothing."""
    assert daemons.userns_from_info({"SecurityOptions": [*dockerinfo.ROOTFUL, "name=userns"]}) is True
    assert daemons.userns_from_info({"SecurityOptions": dockerinfo.ROOTFUL}) is False
    assert daemons.userns_from_info({"SecurityOptions": ["name=seccomp,profile=/etc/name=userns"]}) is False
    for unsaid in ({"SecurityOptions": []}, {}, {"SecurityOptions": "name=userns"}, None, ["name=userns"]):
        assert daemons.userns_from_info(unsaid) is None, unsaid


# An off-lab knight-net call's route out, the net relay on the Mac and the turn in the
# guest, built and started here and nowhere else. The relay and the wrapper are stood in by small programs
# that speak their protocols: the relay's ready, refused and closed lines on its standard output, its close line on
# its standard input, and the wrapper's exit code; each writes what it did to one log, in order.
REAL_RELAY_COMMAND = daemons.relay_command
RELAY_STUB = r"""
import json, os, sys, time
log = open(os.environ["ROUTE_LOG"], "a", buffering=1)
mode = os.environ.get("RELAY_MODE", "ok")
log.write(f"relay {' '.join(sys.argv[1:])}\n")
# Its pid, for the wrapper of "dies" to wait on.
open(os.environ["ROUTE_LOG"] + ".pid", "w").write(str(os.getpid()))
if mode == "refused":
    print(json.dumps({"event": "refused", "reason": "203.0.113.7 is this machine's default gateway"}), flush=True); sys.exit(2)
if mode == "taken":
    print(json.dumps({"event": "refused", "reason": "127.0.0.1:60023 is taken"}), flush=True); sys.exit(3)
if mode == "mute":
    time.sleep(60); sys.exit(0)
if mode in ("graceful", "deadline"):
    # As the real relay does (netrelay.closed_line): a signal, or its own deadline, ends it with its reason said.
    # Set before the ready line, so a signal sent as soon as the route is open finds it; and written past print's buffer, which
    # refuses a second write while a signal lands inside the first.
    import signal
    said = {"graceful": "signalled", "deadline": "deadline"}[mode]
    def end(signum, frame):
        os.write(1, (json.dumps({"event": "closed", "connections": 0, "refused": 0, "to_target": 0, "from_target": 0, "ended": said}) + "\n").encode())
        os._exit(0)
    signal.signal(signal.SIGTERM, end)
print(json.dumps({"event": "ready", "listen": "127.0.0.1:60023", "port": 60023, "to": "203.0.113.7:443"}), flush=True)
def turned_in():
    # Wait until open_route has returned: the test says so in the log. A wait of half a second
    # after the turn's line can lose to a loaded machine, where open_route had not yet asked whether the relay still ran.
    until = time.monotonic() + 30
    while "test: the route is open" not in open(os.environ["ROUTE_LOG"]).read().splitlines() and time.monotonic() < until:
        time.sleep(0.02)
if mode == "ended":
    turned_in()
    log.write("relay ended\n")
    print(json.dumps({"event": "closed", "connections": 1, "refused": 0, "to_target": 3, "from_target": 0, "ended": "its listener failed (EINVAL)"}), flush=True)
    sys.exit(0)
if mode == "dies":
    os._exit(1)
if mode == "dies-late":
    turned_in()
    os._exit(1)
if mode == "deaf":
    import signal
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    time.sleep(60)
for line in sys.stdin:
    if line.strip() == "close":
        break
log.write("relay closed\n")
print(json.dumps({"event": "closed", "connections": 2, "refused": 0, "to_target": 10, "from_target": 20}), flush=True)
"""


@pytest.fixture
def route(tmp_path, monkeypatch):
    """The route's two commands stood in: the relay by RELAY_STUB, the wrapper by a shell script whose exit code each
    test sets, both logging to one file."""
    stub = tmp_path / "relay.py"
    stub.write_text(RELAY_STUB)
    log = tmp_path / "route.log"
    log.write_text("")
    wrapper = tmp_path / "knight-net.sh"
    # In "dies" the turn returns once the relay has exited, a zombie or gone, so open_route finds it ended;
    # half a second's sleep can lose to a loaded machine. ps reads a process's state on Linux and macOS alike.
    gone = '_gone() { n=0; while s=$(ps -o stat= -p "$1" 2>/dev/null) && [ "${s#Z}" = "$s" ] && [ $n -lt 1500 ]; do sleep 0.02; n=$((n+1)); done; }\n'
    wrapper.write_text('#!/bin/sh\n' + gone + 'echo "wrapper $*" >>"$ROUTE_LOG"\ncase "$1" in\n  turn) [ "$RELAY_MODE" = dies ] && _gone "$(cat "$ROUTE_LOG.pid")"; exit "${TURN_EXIT:-0}" ;;\n  unturn) exit "${UNTURN_EXIT:-0}" ;;\nesac\nexit 9\n')
    wrapper.chmod(0o755)
    monkeypatch.setenv("ROUTE_LOG", str(log))
    monkeypatch.setattr(daemons, "relay_command", lambda address, port, deadline=None: [sys.executable, "-B", str(stub), address, str(port)])
    monkeypatch.setattr(daemons, "turn_command", lambda address, port: [str(wrapper), "turn", address, str(port)])
    monkeypatch.setattr(daemons, "unturn_command", lambda: [str(wrapper), "unturn"])
    # The port's holders, read after the relay is ready: this relay alone, unless a test says else.
    monkeypatch.setattr(daemons, "relay_port_refusal", lambda pid: None)
    # The stand-ins read their modes from the environment the route hands them.
    monkeypatch.setattr(daemons, "ROUTE_ENV_KEPT", (*daemons.ROUTE_ENV_KEPT, "ROUTE_LOG", "RELAY_MODE", "TURN_EXIT", "UNTURN_EXIT"))
    return lambda: log.read_text().splitlines()


def test_the_route_starts_the_relay_then_the_turn_and_names_the_relay_by_pid_and_start_time(route):
    from knight import knightd

    net = daemons.open_route("203.0.113.7", 443)
    try:
        assert route() == ["relay 203.0.113.7 443", "wrapper turn 203.0.113.7 443"]
        assert net.record() == {"pid": net.proc.pid, "started": knightd.process_started(net.proc.pid)} and net.record()["started"] is not None
    finally:
        counts, problems = daemons.close_route(net)
    # The relay closes first, so nothing is carried while the turn is removed, then the turn goes.
    assert route()[2:] == ["relay closed", "wrapper unturn"]
    assert counts == {"connections": 2, "refused": 0, "to_target": 10, "from_target": 20} and problems == []
    assert net.proc.poll() is not None


def test_the_relay_alone_is_given_what_its_interpreter_needs_to_find_its_packages(route, monkeypatch):
    # The stand-ins read their modes from their environment, so the relay refuses only if launcher_env's variable reaches
    # it, and the second route would fail to open or to close if the wrapper were given TURN_EXIT or UNTURN_EXIT.
    from knight import netrelay

    monkeypatch.setattr(netrelay, "launcher_env", lambda: {"RELAY_MODE": "refused"})
    with pytest.raises(daemons.RouteError, match="default gateway"):
        daemons.open_route("203.0.113.7", 443)
    monkeypatch.setattr(netrelay, "launcher_env", lambda: {"TURN_EXIT": "1", "UNTURN_EXIT": "1"})
    assert daemons.close_route(daemons.open_route("203.0.113.7", 443))[1] == []


@pytest.mark.parametrize(("mode", "cls", "said"), [("refused", failure.POLICY, "default gateway"),
                                                   ("taken", failure.INFRA_TRANSIENT, "is taken")])
def test_a_relay_that_refuses_ends_the_route_before_any_turn(route, monkeypatch, mode, cls, said):
    monkeypatch.setenv("RELAY_MODE", mode)
    with pytest.raises(daemons.RouteError, match=said) as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.failure_class == cls and caught.value.left is False
    assert route() == ["relay 203.0.113.7 443"]


def test_a_halt_found_once_the_relay_is_ready_ends_it_before_any_turn(route):
    # The engagement's halt is asked again after the relay's ready line; halted, the relay ends
    # and no turn is made.
    with pytest.raises(daemons.RouteError, match="halted") as caught:
        daemons.open_route("203.0.113.7", 443, halted=lambda: True)
    assert caught.value.failure_class == failure.POLICY and caught.value.left is False
    assert route() == ["relay 203.0.113.7 443", "relay closed"]


def test_a_halt_question_that_fails_closes_the_relay(route):
    # An error asking the halt left the relay up; it is refused and the relay ends.
    def broken():
        raise OSError(5, "Input/output error")

    with pytest.raises(daemons.RouteError, match="halt") as caught:
        daemons.open_route("203.0.113.7", 443, halted=broken)
    assert caught.value.left is False and route() == ["relay 203.0.113.7 443", "relay closed"]


def test_the_relay_is_armed_at_its_ready_line_so_a_deadline_inside_the_turn_ends_it(route, monkeypatch):
    # The timer was armed only once open_route returned, so a deadline
    # that fell while guest root stalled the turn left the relay carrying. It is armed right after the ready line, and
    # a route whose deadline passed while it opened is refused.
    from datetime import UTC, datetime, timedelta

    seen = {}
    real = daemons._wrapped

    def wrapped(argv):
        if argv[1] == "turn":
            time.sleep(2.5)
            seen["alive"] = seen["proc"].poll() is None
            return None
        return real(argv)

    popen = subprocess.Popen

    def recording(*a, **k):
        proc = popen(*a, **k)
        seen.setdefault("proc", proc)
        return proc

    monkeypatch.setattr(daemons, "_wrapped", wrapped)
    monkeypatch.setattr(daemons.subprocess, "Popen", recording)
    with pytest.raises(daemons.RouteError, match="deadline"):
        daemons.open_route("203.0.113.7", 443, deadline=datetime.now(UTC) + timedelta(seconds=1))
    assert seen["alive"] is False


def test_a_relay_that_never_says_ready_is_killed_and_refused(route, monkeypatch):
    monkeypatch.setenv("RELAY_MODE", "mute")
    monkeypatch.setattr(daemons, "RELAY_READY_SECONDS", 1)
    started = time.monotonic()
    with pytest.raises(daemons.RouteError, match="did not say it was ready") as caught:
        daemons.open_route("203.0.113.7", 443)
    assert time.monotonic() - started < 15 and caught.value.failure_class == failure.INFRA_FATAL
    assert route() == ["relay 203.0.113.7 443"]


def test_a_turn_that_fails_closes_the_relay_and_removes_what_it_can(route, monkeypatch):
    monkeypatch.setenv("TURN_EXIT", "1")
    with pytest.raises(daemons.RouteError, match="turn") as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.failure_class == failure.INFRA_FATAL and caught.value.left is False
    assert route() == ["relay 203.0.113.7 443", "wrapper turn 203.0.113.7 443", "relay closed", "wrapper unturn"]


def test_a_turn_that_fails_and_cannot_be_removed_says_something_may_be_left(route, monkeypatch):
    monkeypatch.setenv("TURN_EXIT", "1")
    monkeypatch.setenv("UNTURN_EXIT", "1")
    with pytest.raises(daemons.RouteError) as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.left is True and "could not be confirmed removed" in str(caught.value)


def test_a_close_that_cannot_remove_the_turn_is_not_confirmed(route, monkeypatch):
    net = daemons.open_route("203.0.113.7", 443)
    monkeypatch.setenv("UNTURN_EXIT", "1")
    _, problems = daemons.close_route(net)
    assert len(problems) == 1 and "turn" in problems[0]
    # The relay is closed all the same.
    assert route()[-2:] == ["relay closed", "wrapper unturn"] and net.proc.poll() is not None


def test_a_relay_that_ignores_its_close_is_killed_and_its_end_is_confirmed(route, monkeypatch):
    monkeypatch.setenv("RELAY_MODE", "deaf")
    monkeypatch.setattr(daemons, "RELAY_CLOSE_SECONDS", 1)
    net = daemons.open_route("203.0.113.7", 443)
    counts, problems = daemons.close_route(net)
    assert net.proc.poll() is not None and problems == [] and counts == {}


# A relay that ended before it was told to close, whether it said why or was killed with no word,
# is said on the route, so the run loop fails the call (run.through_route) rather than record a dead target. Both
# cases kept. A relay that dies before its turn is in is refused by open_route in its own words (the
# 1943 (1) low); one that dies or ends after the turn is in is still said by close_route, which is what this test is for.
@pytest.mark.parametrize(("mode", "said"), [("ended", "its listener failed (EINVAL)"), ("dies-late", "exited with 1 before it was told to close")])
def test_a_relay_that_ended_before_its_close_is_said_on_the_route(route, monkeypatch, mode, said):
    monkeypatch.setenv("RELAY_MODE", mode)
    net = daemons.open_route("203.0.113.7", 443)
    with open(os.environ["ROUTE_LOG"], "a") as log:
        log.write("test: the route is open\n")
    net.proc.wait(10)
    counts, problems = daemons.close_route(net)
    assert net.ended is not None and said in net.ended, net.ended
    assert problems == [] and route()[-1] == "wrapper unturn"
    assert counts == ({"connections": 1, "refused": 0, "to_target": 3, "from_target": 0} if mode == "ended" else {})


def test_a_relay_that_dies_before_its_turn_is_in_is_refused_in_open_routes_own_words(route, monkeypatch):
    monkeypatch.setenv("RELAY_MODE", "dies")
    with pytest.raises(daemons.RouteError, match="the net relay exited") as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.failure_class == failure.INFRA_FATAL and route()[-1] == "wrapper unturn"


def test_a_relay_told_to_close_or_closed_by_a_halt_has_not_ended_early(route, monkeypatch):
    net = daemons.open_route("203.0.113.7", 443)
    daemons.close_route(net)
    assert net.ended is None
    # A relay a halt signalled before its call closed it has ended early, said on the
    # route, so the run loop fails the call unless its own engagement was halted (run.through_route).
    # A stub that dies on the signal sets `ended` by its exit alone, which held nothing of the
    # closed line's reason; this one says `ended: signalled` as the real relay does, and only that reason passes.
    monkeypatch.setenv("RELAY_MODE", "graceful")
    halted = daemons.open_route("203.0.113.7", 443)
    halted.proc.send_signal(signal.SIGTERM)
    halted.proc.wait(10)
    daemons.close_route(halted)
    assert halted.ended == "signalled" and halted.expired is False


# A turn past TURN_SECONDS killed only its wrapper, so the wrapper's child went on and could
# still land the turn after the unturn passed. The wrapper now runs in its own session and its whole group is killed,
# and a turn that timed out is treated as possibly left.
def test_a_wrapper_past_its_time_is_killed_with_every_process_it_started(tmp_path, monkeypatch):
    marker = tmp_path / "landed"
    wrapper = tmp_path / "slow.sh"
    wrapper.write_text(f'#!/bin/sh\n(sleep 3; touch {marker}) &\nwait\n')
    wrapper.chmod(0o755)
    monkeypatch.setattr(daemons, "TURN_SECONDS", 1)
    said = daemons._wrapped([str(wrapper), "turn"])
    assert said is not None and daemons.TIMED_OUT in said
    time.sleep(4)
    assert not marker.exists(), "the wrapper's child went on after its time"


def test_a_turn_that_timed_out_is_said_left_even_when_the_unturn_passes(route, monkeypatch):
    real = daemons._wrapped
    monkeypatch.setattr(daemons, "_wrapped", lambda argv: f"turn {daemons.TIMED_OUT} 120 s" if argv[1] == "turn" else real(argv))
    with pytest.raises(daemons.RouteError) as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.left is True and "may still land" in str(caught.value)


def test_an_interrupted_wrapper_is_killed_with_every_process_it_started(tmp_path, monkeypatch):
    # In its own session the wrapper no longer gets the terminal's Ctrl-C, so any exception
    # while it runs now kills its group before it is raised again.
    marker = tmp_path / "landed"
    wrapper = tmp_path / "slow.sh"
    wrapper.write_text(f'#!/bin/sh\n(sleep 2; touch {marker}) &\nwait\n')
    wrapper.chmod(0o755)
    real_wait = subprocess.Popen.wait
    fired = []

    def wait(self, timeout=None):
        if timeout is not None and not fired:
            fired.append(1)
            time.sleep(0.3)
            raise KeyboardInterrupt
        return real_wait(self, timeout)

    monkeypatch.setattr(subprocess.Popen, "wait", wait)
    with pytest.raises(KeyboardInterrupt):
        daemons._wrapped([str(wrapper), "turn"])
    time.sleep(3)
    assert not marker.exists(), "the wrapper's child went on after the interrupt"


def test_close_routes_doc_says_a_signalled_relay_has_ended_early(route, monkeypatch):
    # The 5.6 follow-up's G: the docstring said a relay a halt signalled has not ended early.
    doc = " ".join(daemons.close_route.__doc__.split())
    assert "so it has not ended early" not in doc and "`ended: signalled`" in doc
    # A doc check alone cannot fail on the code, so the deadline's reason is read too: a relay
    # that ended at its own deadline is expired, never ended early.
    monkeypatch.setenv("RELAY_MODE", "deadline")
    net = daemons.open_route("203.0.113.7", 443)
    net.proc.send_signal(signal.SIGTERM)
    net.proc.wait(10)
    daemons.close_route(net)
    assert net.expired is True and net.ended is None


def test_a_relay_that_exits_while_the_turn_goes_in_is_refused(route, monkeypatch):
    # A turn to a relay that is gone reaches a closed port; the route is refused and unturned.
    real = daemons._wrapped
    seen = {}
    popen = subprocess.Popen

    def recording(*a, **k):
        proc = popen(*a, **k)
        seen.setdefault("proc", proc)
        return proc

    def wrapped(argv):
        if argv[1] == "turn":
            seen["proc"].kill()
            seen["proc"].wait(10)
            return None
        return real(argv)

    monkeypatch.setattr(daemons.subprocess, "Popen", recording)
    monkeypatch.setattr(daemons, "_wrapped", wrapped)
    with pytest.raises(daemons.RouteError, match="exited") as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.failure_class == failure.INFRA_FATAL and route()[-1] == "wrapper unturn"


def test_any_fault_of_the_ports_read_ends_the_relay_before_any_turn(route, monkeypatch):
    # An exception other than ConfineError from the port's read left the relay up.
    monkeypatch.setattr(daemons, "relay_port_refusal", lambda pid: (_ for _ in ()).throw(RuntimeError("lsof's output was odd")))
    with pytest.raises(daemons.RouteError, match="could not be read"):
        daemons.open_route("203.0.113.7", 443)
    assert route() == ["relay 203.0.113.7 443", "relay closed"]


def test_the_deadline_reaches_the_relays_command_line(route, monkeypatch):
    # The wall-clock deadline, tested at each hop: open_route hands it to relay_command, which
    # puts it on the relay's command line (netrelay's main reads it: test_netrelay).
    from datetime import UTC, datetime, timedelta

    from knight import netrelay

    asked = []
    stand_in = daemons.relay_command  # the route fixture's, which starts RELAY_STUB
    monkeypatch.setattr(daemons, "relay_command", lambda address, port, deadline=None: asked.append(deadline) or stand_in(address, port, deadline))
    hard = datetime.now(UTC) + timedelta(minutes=5)
    daemons.close_route(daemons.open_route("203.0.113.7", 443, deadline=hard), deadline=hard)
    assert asked == [hard]
    argv = REAL_RELAY_COMMAND("203.0.113.7", 443, hard)
    assert argv[-2:] == ["--deadline", repr(hard.timestamp())] and argv[:-2] == netrelay.sandboxed_argv("203.0.113.7", 443)


def test_an_interrupt_while_the_turn_goes_in_ends_the_relay_and_unturns(route, monkeypatch):
    # Ctrl-C during the turn once left the turn; the relay now ends, unturn runs, and it is raised.
    real = daemons._wrapped

    def wrapped(argv):
        if argv[1] == "turn":
            raise KeyboardInterrupt
        return real(argv)

    monkeypatch.setattr(daemons, "_wrapped", wrapped)
    with pytest.raises(KeyboardInterrupt):
        daemons.open_route("203.0.113.7", 443)
    assert route() == ["relay 203.0.113.7 443", "relay closed", "wrapper unturn"]


@pytest.mark.parametrize("words", ["not run: the caller held the batch before this call's commit", "lane web stopped: a decoy answered"])
def test_a_stop_landing_while_the_real_route_opens_keeps_its_own_words(route, words, monkeypatch):
    # Inside the real open_route: the relay is ended before any turn, and the stop's own words
    # come back as the call's outcome, never "the engagement was halted".
    from knight import run

    # knight-net with a generation of its own, its two marks stood in as test_run's _route does. On
    # macOS route_waits refuses every off-lab route on a knight-net with no generation, and conftest hands out None.
    monkeypatch.setattr(run, "net_generation", lambda: "0123456789abcdef0123456789abcdef")
    monkeypatch.setattr(run, "mark_generation_spent", lambda generation, why: None)
    monkeypatch.setattr(run, "mark_generation_touched", lambda why: None)

    # Asked before the marks, twice in the route lock's wait, once before the route opens, then at the ready line.
    answers = iter([None, None, None, None, words])
    out = run.through_route(True, "lab-001", "203.0.113.7", 443, {}, lambda: pytest.fail("no tool"), stopped=lambda guard_up: next(answers), daemon_id="net-1")
    assert out.stopped == words and route() == ["relay 203.0.113.7 443", "relay closed"]


def test_the_routes_commands_are_the_relays_sandboxed_one_and_the_wrappers_turn(monkeypatch):
    from knight import gate, netrelay

    assert daemons.relay_command("203.0.113.7", 443) == netrelay.sandboxed_argv("203.0.113.7", 443)
    wrapper = str(gate.repo_root() / "sandbox/vm" / "knight-net.sh")
    assert daemons.turn_command("203.0.113.7", 443) == [wrapper, "turn", "203.0.113.7", "443"]
    assert daemons.unturn_command() == [wrapper, "unturn"]


def test_the_route_hands_its_commands_no_more_of_the_environment_than_they_need(monkeypatch):
    from knight import confine

    monkeypatch.setenv("SOME_TOKEN", "never")
    monkeypatch.setenv("HOME", "/home/x")
    env = daemons.route_env()
    # No import path of the caller's: the relay imports Knight from the interpreter it runs.
    assert "SOME_TOKEN" not in env and "PYTHONPATH" not in daemons.ROUTE_ENV_KEPT and env["HOME"] == "/home/x" and env["LIMA_HOME"] == str(confine.lima_home())
    assert set(env) <= {*daemons.ROUTE_ENV_KEPT, "LIMA_HOME"}


def test_a_route_whose_relay_port_has_another_holder_is_refused_before_the_turn(route, monkeypatch):
    # With SO_REUSEADDR the relay's bind to 127.0.0.1:60023 can sit beside a live wildcard holder on
    # macOS, so the port's holders are read once the relay is ready and before any turn, and anything but this relay
    # refuses the call: no turn is made and the relay is closed.
    said = "python (pid 9) holds port 60023 on TCP 0.0.0.0: the relay listens on 127.0.0.1 alone"
    asked = []
    monkeypatch.setattr(daemons, "relay_port_refusal", lambda pid: asked.append(pid) or said)
    with pytest.raises(daemons.RouteError, match="0.0.0.0") as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.failure_class == failure.INFRA_FATAL and len(asked) == 1
    assert route() == ["relay 203.0.113.7 443", "relay closed"]


def test_the_relay_port_refusal_needs_this_relay_alone_on_the_port(monkeypatch):
    wildcard = "python (pid 9) holds port 60023 on TCP 0.0.0.0: the relay listens on 127.0.0.1 alone"
    monkeypatch.setattr(confine, "relay_port_problems", lambda: ([], [4242]))
    assert daemons.relay_port_refusal(4242) is None
    # A wildcard holder beside the relay, as SO_REUSEADDR allows on macOS.
    monkeypatch.setattr(confine, "relay_port_problems", lambda: ([wildcard], [4242]))
    assert wildcard in daemons.relay_port_refusal(4242)
    # Another relay, or none at all where this one should be.
    monkeypatch.setattr(confine, "relay_port_problems", lambda: ([], [4242, 5151]))
    assert "5151" in daemons.relay_port_refusal(4242)
    monkeypatch.setattr(confine, "relay_port_problems", lambda: ([], []))
    assert daemons.relay_port_refusal(4242) is not None
    # A read that cannot look refuses.
    monkeypatch.setattr(confine, "relay_port_problems", lambda: (_ for _ in ()).throw(confine.ConfineError("could not list the holders of port 60023 (lsof failed or timed out)")))
    assert "lsof failed" in daemons.relay_port_refusal(4242)


def test_a_route_past_its_hard_deadline_ends_its_relay_at_once_before_the_turn(route, monkeypatch):
    # The relay is closed first and under the call's hard deadline, so guest root cannot reach
    # the approved address past it while the turn is removed: a deadline already passed kills a relay that ignores its
    # close at once, never after RELAY_CLOSE_SECONDS, and only then does the unturn run.
    from datetime import UTC, datetime, timedelta

    monkeypatch.setenv("RELAY_MODE", "deaf")
    monkeypatch.setattr(daemons, "RELAY_CLOSE_SECONDS", 30)
    net = daemons.open_route("203.0.113.7", 443)
    started = time.monotonic()
    counts, problems = daemons.close_route(net, deadline=datetime.now(UTC) - timedelta(seconds=1))
    assert time.monotonic() - started < 10 and net.proc.poll() is not None
    assert counts == {} and problems == []
    assert route()[-1] == "wrapper unturn"


# Two knight runs on the one VM, where A's late unturn
# removed C's turn, since nothing on the Mac held one route at a time. knight-net's route lock is taken before the
# relay starts and given up once the unturn returns (run.through_route does both); here A is a second
# process, as a second knight run is, holding the lock around its route as the run loop does.
ROUTE_HOLDER = r"""
import os, sys, time
from pathlib import Path
from knight import daemons, paths
shared = Path(os.environ["SHARED"])
paths.net_shared_dir = lambda: shared
stub, wrapper = os.environ["RELAY_STUB_PATH"], os.environ["HOLDER_WRAPPER"]
daemons.relay_command = lambda address, port, deadline=None: [sys.executable, "-B", stub, address, str(port)]
daemons.turn_command = lambda address, port: [wrapper, "turn", address, str(port)]
daemons.unturn_command = lambda: [wrapper, "unturn"]
daemons.relay_port_refusal = lambda pid: None
daemons.ROUTE_ENV_KEPT = (*daemons.ROUTE_ENV_KEPT, "ROUTE_LOG")
lock = daemons.route_lock()
net = daemons.open_route("203.0.113.7", 443)
go = Path(os.environ["GO"])
while not go.exists():
    time.sleep(0.05)
daemons.close_route(net)
daemons.release_route_lock(lock)
"""
HOLDER_WRAPPER = '#!/bin/sh\necho "holder $*" >>"$ROUTE_LOG"\ncase "$1" in\n  unturn) sleep 1; echo "holder unturn returned" >>"$ROUTE_LOG" ;;\nesac\nexit 0\n'


def _held_elsewhere():
    """knight-net's route lock held on a descriptor of its own, as another knight run holds it: closed by the caller."""
    import fcntl

    fd = os.open(daemons.net_shared_private() / daemons.ROUTE_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def test_a_second_process_route_waits_for_the_first_ones_unturn_before_its_relay_starts(route, tmp_path):
    from datetime import UTC, datetime, timedelta

    from knight import paths

    wrapper = tmp_path / "holder.sh"
    wrapper.write_text(HOLDER_WRAPPER)
    wrapper.chmod(0o755)
    (tmp_path / "holder.py").write_text(ROUTE_HOLDER)
    go = tmp_path / "go"
    env = childenv.child_env(os.environ["KNIGHT_HOME"], ROUTE_LOG=os.environ["ROUTE_LOG"], SHARED=str(paths.net_shared_dir()),
                             RELAY_STUB_PATH=str(tmp_path / "relay.py"), HOLDER_WRAPPER=str(wrapper), GO=str(go))
    holder = subprocess.Popen([sys.executable, "-B", str(tmp_path / "holder.py")], env=env)
    opened: list = []

    def second():
        lock = daemons.route_lock(datetime.now(UTC) + timedelta(seconds=30))
        opened.append((lock, daemons.open_route("203.0.113.7", 443)))

    try:
        until = time.monotonic() + 20
        while "holder turn 203.0.113.7 443" not in route():
            assert holder.poll() is None and time.monotonic() < until, route()
            time.sleep(0.05)
        waiting = threading.Thread(target=second)
        waiting.start()
        time.sleep(1.0)
        # The second route waits on the lock: no relay of its own has started while the first route stands.
        assert route().count("relay 203.0.113.7 443") == 1, route()
        go.write_text("")
        waiting.join(30)
        assert holder.wait(timeout=30) == 0 and opened, route()
    finally:
        go.write_text("")
        if holder.poll() is None:
            holder.kill()
            holder.wait()
    try:
        lines = route()
        returned = lines.index("holder unturn returned")
        relays = [i for i, line in enumerate(lines) if line == "relay 203.0.113.7 443"]
        assert len(relays) == 2 and relays[1] > returned and lines.index("wrapper turn 203.0.113.7 443") > returned, lines
    finally:
        if opened:
            daemons.close_route(opened[0][1])
            daemons.release_route_lock(opened[0][0])


def test_a_wait_for_the_route_lock_that_runs_out_is_refused_infra_transient():
    from datetime import UTC, datetime, timedelta

    fd = _held_elsewhere()
    try:
        started = time.monotonic()
        with pytest.raises(daemons.RouteError) as caught:
            daemons.route_lock(datetime.now(UTC) + timedelta(seconds=1))
        assert caught.value.failure_class == failure.INFRA_TRANSIENT and str(caught.value) == daemons.ROUTE_LOCK_WAITED
        assert time.monotonic() - started < 10
    finally:
        os.close(fd)


# A call waiting for the route lock was deaf
# to a halt until its relay was up. The stop question is asked on every poll and once more with the lock held.
def test_a_stop_that_lands_while_a_call_waits_for_the_route_lock_ends_the_wait_in_its_own_words():
    from datetime import UTC, datetime, timedelta

    asks: list = []

    def halted():
        asks.append(1)
        return "lane L-x stopped" if len(asks) >= 3 else None

    fd = _held_elsewhere()
    try:
        started = time.monotonic()
        with pytest.raises(daemons.RouteStopped) as caught:
            daemons.route_lock(datetime.now(UTC) + timedelta(seconds=30), halted=halted)
        assert caught.value.words == "lane L-x stopped" and time.monotonic() - started < 10 and len(asks) == 3
    finally:
        os.close(fd)


def test_the_stop_is_asked_once_more_with_the_lock_held_and_a_stop_then_gives_it_up():
    from datetime import UTC, datetime

    asks: list = []

    def halted():
        asks.append(1)
        return True if len(asks) == 2 else None

    with pytest.raises(daemons.RouteStopped, match="halted while this call waited"):
        daemons.route_lock(halted=halted)
    assert len(asks) == 2
    daemons.release_route_lock(daemons.route_lock(datetime.now(UTC)))  # given up: free at once


def test_a_stop_question_that_fails_while_waiting_for_the_route_lock_starts_nothing():
    def broken():
        raise OSError(5, "Input/output error")

    with pytest.raises(daemons.RouteError, match="halt could not be read") as caught:
        daemons.route_lock(halted=broken)
    assert caught.value.failure_class == failure.INFRA_TRANSIENT and not isinstance(caught.value, daemons.RouteStopped)


# The lock was given up by closing its descriptor alone, so a child forked
# while it was held (an osint parse) held it on. It is unlocked first.
def test_the_route_lock_is_unlocked_not_only_closed():
    from datetime import UTC, datetime

    fd = daemons.route_lock()
    inherited = os.dup(fd)  # as a forked child's copy of it is
    try:
        daemons.release_route_lock(fd)
        daemons.release_route_lock(daemons.route_lock(datetime.now(UTC)))
    finally:
        os.close(inherited)


# The shared folder the wrapper made may be open to others.
def test_the_shared_folder_is_held_owner_only_and_a_link_there_is_refused(tmp_path, monkeypatch):
    from knight import paths

    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)
    monkeypatch.setattr(paths, "net_shared_dir", lambda: shared)
    assert daemons.net_shared_private() == shared and shared.stat().st_mode & 0o777 == 0o700
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    linked = tmp_path / "linked"
    linked.symlink_to(elsewhere)
    monkeypatch.setattr(paths, "net_shared_dir", lambda: linked)
    with pytest.raises(OSError, match="not a folder of user"):
        daemons.net_shared_private()


# A relay whose command cannot be built is a RouteError, infra_fatal,
# never a RelayError out of open_route.
def test_a_relay_whose_command_cannot_be_built_is_a_route_error(route, monkeypatch):
    from knight import netrelay

    def missing(address, port, deadline=None):
        raise netrelay.RelayError("the relay's sandbox profile /x/vm/sandbox-netrelay.sb is not there, and the relay never runs without it")

    monkeypatch.setattr(daemons, "relay_command", missing)
    with pytest.raises(daemons.RouteError, match="sandbox profile") as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.failure_class == failure.INFRA_FATAL and route() == []


# A fault once the relay started (its start time's read, its timer)
# was outside any try and left the relay up; and a relay not seen to exit on a failure path was not said left.
def test_a_fault_once_the_relay_started_ends_it_and_refuses(route, monkeypatch):
    from knight import knightd

    monkeypatch.setattr(knightd, "process_started", lambda pid: (_ for _ in ()).throw(OSError(5, "Input/output error")))
    with pytest.raises(daemons.RouteError, match="could not be opened") as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.failure_class == failure.INFRA_FATAL and caught.value.left is False
    assert route() == ["relay 203.0.113.7 443", "relay closed"]


def test_a_relay_not_seen_to_exit_on_a_failure_path_is_left(route, monkeypatch):
    real = daemons._end_relay

    def stuck(proc, seconds):
        real(proc, seconds)
        return False

    monkeypatch.setattr(daemons, "_end_relay", stuck)
    with pytest.raises(daemons.RouteError, match="could not be seen to exit") as caught:
        daemons.open_route("203.0.113.7", 443, halted=lambda: (_ for _ in ()).throw(OSError(5, "Input/output error")))
    assert caught.value.left is True
    with pytest.raises(daemons.RouteStopped) as stopped:
        daemons.open_route("203.0.113.7", 443, halted=lambda: "held")
    assert stopped.value.left is True and stopped.value.words == "held"


# A turn whose wrapper raised an ordinary error dropped what the unturn
# answered, and said no turn was made, `left` false.
def test_a_turn_that_raises_keeps_what_the_unturn_answered(route, monkeypatch):
    real = daemons._wrapped

    def wrapped(argv):
        if argv[1] == "turn":
            raise RuntimeError("the wrapper's pipe broke")
        real(argv)
        return "unturn exited 1"

    monkeypatch.setattr(daemons, "_wrapped", wrapped)
    with pytest.raises(daemons.RouteError, match="could not be confirmed removed") as caught:
        daemons.open_route("203.0.113.7", 443)
    assert caught.value.failure_class == failure.INFRA_FATAL and caught.value.left is True
    assert "RuntimeError" in str(caught.value) and route()[-1] == "wrapper unturn"


# Past its deadline a relay was given a second to close, carrying all the while. It is killed first, never told to
# close, and only then read.
def test_a_route_closed_past_its_deadline_kills_its_relay_before_reading_it(route):
    from datetime import UTC, datetime, timedelta

    net = daemons.open_route("203.0.113.7", 443)
    counts, problems = daemons.close_route(net, deadline=datetime.now(UTC) - timedelta(seconds=1))
    assert "relay closed" not in route() and counts == {} and problems == [] and net.expired is True
    assert route()[-1] == "wrapper unturn" and net.proc.poll() is not None


# A call that ended less than the read floor before its deadline had its
# relay told to close and read for what was left, and failed as counts never read. It is an expiry, the relay killed.
def test_a_route_closed_less_than_the_read_floor_before_its_deadline_is_expired(route):
    from datetime import UTC, datetime, timedelta

    net = daemons.open_route("203.0.113.7", 443)
    counts, problems = daemons.close_route(net, deadline=datetime.now(UTC) + timedelta(seconds=daemons.RELAY_CLOSED_READ_FLOOR / 2))
    assert net.expired is True and counts == {} and problems == [] and "relay closed" not in route()


# The halt is asked before the port's read, which may take lsof's limit.
def test_the_halt_is_asked_before_the_relay_port_is_read(route, monkeypatch):
    order: list = []
    monkeypatch.setattr(daemons, "relay_port_refusal", lambda pid: order.append("port"))
    with pytest.raises(daemons.RouteStopped):
        daemons.open_route("203.0.113.7", 443, halted=lambda: order.append("halt") or "held")
    assert order == ["halt"]
