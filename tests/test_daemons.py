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
from pathlib import Path

import pytest
from opabin import needs_opa

import childenv
import dockerargv
import dockerinfo
import fakebackend
from knight import audit, cli, confine, container, daemons, doctor, images, lab, osint, run, scope, supply, tools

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
            # default-runtime read (OOM-FC M1, _default_runtime) is answered runc, so a holder-path call is not refused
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


def test_a_plain_image_build_on_knight_re_is_refused_and_the_bake_is_the_path(monkeypatch):
    # BuildKit fetches whatever token URL a hostile registry names (docs/runtime.md section 7), so a plain
    # build never runs on knight-re. images.bake will be the only way to make an image there, and nothing calls it
    # yet, so the refusal names no command to run; it comes before any docker command.
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    with pytest.raises(images.ImageError, match=r"^plain image builds on knight-re are refused, and no image is made there until the bake path has a caller; docs/runtime\.md section 7$"):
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
        with pytest.raises(images.ImageError, match=r"^plain image builds on knight-re are refused"):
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
    # The gate's first ask needs the daemon before any Docker command runs, so the role comes from the signed scope and
    # the lane alone. An absent web_daemon reads lanes, and no lane but web ever reads knight-net.
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: pytest.fail(f"a docker command ran: {cmd!r}"))
    monkeypatch.setattr(daemons, "lanes", lambda path=None: pytest.fail("planned_role asked for the lanes daemon"))
    net, plain = {"engagement": "lab-001", "web_daemon": "knight-net"}, {"engagement": "lab-001"}
    assert daemons.planned_role("web", net) == "knight-net"
    for lane in ("scout", "osint", "infra", "identity", "artifact"):
        assert daemons.planned_role(lane, net) == "lanes"
    for lane in ("web", "scout"):
        assert daemons.planned_role(lane, plain) == "lanes"
        assert daemons.planned_role(lane, {**plain, "web_daemon": "lanes"}) == "lanes"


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
    assert str(refused.value) == f"knight-net is not running: its socket {sock} is not there; vm/knight-net.sh start"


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
