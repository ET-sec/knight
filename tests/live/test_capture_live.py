"""Live: the capture call records the lab's own traffic, on this machine's one daemon standing in for a sensor.

It waits for the maintainer: while decision 0007's note of 2026-12-22 is not in force, every test here is skipped with the
switch on, and the reason names the question (livelab.capture_waits). Once it is, this runs in CI's lab-4 job with
KNIGHT_LAB_TESTS=1, or on any Linux machine whose Docker is rootful. The lab's capture profile puts
the traffic on the lab network (lab/capture/server.py): a login over HTTP in plain text, an anonymous File Transfer
Protocol (FTP) visit and a weak Transport Layer Security (TLS) session, every two seconds. The capture call is Knight's
own, whole: a signed scope, a signed approval, the operator's rootful override, the real gate, the real container on the
host's network with NET_RAW, and the lab bridge's interface as the sensor's. One capture runs its whole minute and a second
is halted soon after it starts, so the module takes about two minutes beside the lab's start.

What stands in. A sensor's daemon may not be the lanes daemon but beside a CI runner's root-owned marker
(run.beside_ci_marker), so the module gives its own marker, as the install's live tests do. What this cannot show is a
real mirror port or network tap, which is proven by hand on a host the scope names (decision D10 of the plan).

Not here yet: Zeek reading the recording and the finding it leads to. Zeek's parse profile and the capture lane's findings
are built (docs/tools/capture.md), and the install refuses Zeek (docs/engineering/known-gaps.md); once it installs, this module grows by them.
"""

from __future__ import annotations

import hashlib
import contextlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import struct
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import sealed
from knight import anchor, approval, audit, ci, container, daemons, lab, run, scope

ROOT = Path(__file__).resolve().parents[2]
SWITCH = "set KNIGHT_LAB_TESTS=1 with Docker running"
WAITS = livelab.capture_waits()
pytestmark = pytest.mark.skipif(
    WAITS or os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason=f"{livelab.CAPTURE_QUESTION}; then {SWITCH}" if WAITS else SWITCH,
)
STOP = "duration:60"


def _server() -> ModuleType:
    """The lab services' own script, for the login the traffic carries; it is loaded and never run."""
    spec = importlib.util.spec_from_file_location("lab_capture_server", ROOT / "lab" / "capture" / "server.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the build folder the lab's image is built from.
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@dataclass(frozen=True)
class Lab:
    """Where the capture services sit on the lab network, the /24 they are in, and the bridge's interface on the host."""
    login: str
    weak_tls: str
    client: str
    segment: str
    interface: str


def _inspect(what: str, name: str, form: str) -> str:
    out = livelab.docker(what, "inspect", "--format", form, name) if what == "network" else livelab.docker("inspect", "--format", form, name)
    assert out.returncode == 0 and out.stdout.strip(), f"docker inspect {name} failed: {out.stderr.strip()[-300:]}"
    return out.stdout.strip()


@pytest.fixture(scope="module")
def services(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Lab]:
    """The lab with its capture services, once for the module. A module fixture is set up before tests/conftest.py's private home,
    so the start and the removal each run under a home of their own (livelab.module_home)."""
    started = contextlib.ExitStack()
    with livelab.module_home(tmp_path_factory, "capture-lab"):
        started.enter_context(livelab.capture_profile())
        try:
            login, weak, client = (_inspect("container", f"{lab.PROJECT}-{role}-1", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}')
                                   for role in ("login", "weak-tls", "login-client"))
            segment = ipaddress.ip_network(f"{login}/24", strict=False)
            assert all(ipaddress.ip_address(a) in segment for a in (weak, client)), "the three services are not in one /24, the widest range a self-owned scope takes"
            # Docker names a bridge network's interface br- and the network id's first twelve digits, unless an option names it.
            named = json.loads(_inspect("network", lab.NETWORK, "{{json .Options}}") or "{}") or {}
            interface = named.get("com.docker.network.bridge.name") or f"br-{_inspect('network', lab.NETWORK, '{{.Id}}')[:12]}"
            assert scope.SENSOR_INTERFACE.fullmatch(interface), interface
        except BaseException:
            started.close()
            raise
    try:
        yield Lab(login, weak, client, str(segment), interface)
    finally:
        with livelab.module_home(tmp_path_factory, "capture-lab-down"):
            started.close()


@pytest.fixture
def stand_in(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    """This machine's one daemon as the sensor, beside a marker of the test's own; returns the sensor's name, which is the
    daemon's docker context."""
    marker = tmp_path / "ci-runner"
    marker.write_text("0" * 64, encoding="ascii")
    real = anchor.root_owned_problem
    monkeypatch.setattr(ci, "marker_path", lambda: marker)
    monkeypatch.setattr(anchor, "root_owned_problem", lambda p, owner=None: None if p == marker else real(p, owner))
    name = daemons.lanes().name
    if not scope.SENSOR_NAME.fullmatch(name) or name in scope.RESERVED_SENSOR_NAMES:
        pytest.skip(f"the docker context {name!r} is not a name a capture sensor may have")
    if container.backend(daemons.lanes()).identity().get("rootless") is not False:
        pytest.skip("the lanes daemon is rootless, and a capture there sees no network but its own")
    return name


@dataclass(frozen=True)
class Asked:
    """One capture call, its signed scope and approval, ready to run."""
    call: dict[str, Any]
    scope: dict[str, Any]
    public: Path
    approval: dict[str, Any]

    def run(self) -> run.Result:
        return run.execute(dict(self.call), self.scope, self.public, approval_doc=self.approval, allow_rootful=True)


def asked(tmp_path: Path, where: Lab, sensor: str, keep: str, excluded: list[str]) -> Asked:
    eng = livelab.engagement("capture")
    _, public, verified = livelab.signed(
        tmp_path, eng, targets=["juice-shop.lab.test", where.segment], excluded=excluded, capture=[where.segment],
        authorization={"mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
                       "owned": [{"range": where.segment, "statement": "the bundled lab's own network"}]},
        capture_sensors=[{"name": sensor, "host": "localhost", "daemon_id": container.backend(daemons.lanes()).identity()["id"], "interface": where.interface, "segments": [where.segment]}],
        capture_consent=[{"segment": where.segment, "owner_consent_ref": "the lab is this test's own", "keep": keep}])
    call = {"engagement": eng, "run_id": "capture", "lane": "capture", "tool": "tshark", "target": where.login,
            "inputs": {"sensor": sensor, "keep": keep, "stop_after": STOP}}
    dry = run.execute(dict(call), verified, public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    return Asked(call, verified, public, approval.sign(dry.call, "operator-1", tmp_path / f"{eng}.key"))


def packets(data: bytes) -> list[tuple[str, str, bytes]]:
    """Each IPv4 frame of a little-endian pcapng file on Ethernet: its two addresses and the bytes kept of it. A reader of
    the test's own, so what the recording holds is not judged by the parser under test."""
    found, at = [], 0
    while at < len(data):
        kind, length = struct.unpack_from("<II", data, at)
        if kind == 6:
            kept = struct.unpack_from("<I", data, at + 20)[0]
            frame = data[at + 28:at + 28 + kept]
            if frame[12:14] == b"\x08\x00":
                found.append((str(ipaddress.ip_address(frame[26:30])), str(ipaddress.ip_address(frame[30:34])), frame))
        at += length
    return found


def test_a_plain_text_login_is_recorded_sealed_and_in_no_plaintext_file(services, stand_in, tmp_path):
    server = _server()
    # The weak TLS service is excluded, so none of its traffic may be in the file though it crosses the same bridge.
    one = asked(tmp_path, services, stand_in, "full", [services.weak_tls])
    result = one.run()
    assert result.status == "done", (result.reasons, result.detail)
    body = sealed.body(result.record)
    (record,) = body["captures"]
    assert record["packets"] > 0 and record["snaplen"] == 262144 and record["cut_packets"] == 0 and isinstance(record["dropped"], int), record
    assert body["capture"]["ended"] == "duration" and body["capture"]["guarded"] is False and body["rootful_override"] is True
    assert body["capture"]["interface"] == services.interface and services.weak_tls in body["capture"]["filter"] and "egress" not in body
    # The recording holds the login whole, since the network owner's consent covers it, and holds it sealed.
    data = sealed.evidence_bytes(one.call["engagement"], result.evidence_sha256)
    assert hashlib.sha256(data).hexdigest() == record["capture_sha256"] == result.evidence_sha256
    header = server.basic(server.LOGIN_USER, server.LOGIN_PASSWORD)
    assert header in data and b"USER " + server.FTP_GUEST.encode() in data
    seen = packets(data)
    assert {services.login, services.client} <= {a for src, dst, _ in seen for a in (src, dst)}
    assert not [p for p in seen if services.weak_tls in p[:2]], "an excluded host's traffic was recorded"
    assert all(ipaddress.ip_address(src) in ipaddress.ip_network(services.segment) or ipaddress.ip_address(dst) in ipaddress.ip_network(services.segment)
               for src, dst, _ in seen)
    # Neither the header, the password nor a hash of it is in the record, the chain or any file of the Knight home.
    password = server.LOGIN_PASSWORD.encode()
    secret = [header, password, hashlib.sha256(password).hexdigest().encode()]
    home = run.knight_home()
    files = [p for p in home.rglob("*") if p.is_file()]
    assert files and not [str(p.relative_to(home)) for p in files if any(s in p.read_bytes() for s in secret)]
    text = json.dumps(body)
    assert not [s for s in secret if s.decode() in text]


@pytest.mark.skipif(sys.platform != "linux", reason="reads the container's processes in this machine's own /proc, which only Linux has")
def test_a_halt_ends_a_running_capture_that_holds_net_raw_alone_and_gave_it_up(services, stand_in, tmp_path):
    one = asked(tmp_path, services, stand_in, "first_128_bytes", [])
    eng = one.call["engagement"]
    done: list[run.Result] = []
    worker = threading.Thread(target=lambda: done.append(one.run()), daemon=True)
    worker.start()
    try:
        name = _running(eng)
        host = json.loads(_inspect("container", name, "{{json .HostConfig}}"))
        config = json.loads(_inspect("container", name, "{{json .Config}}"))
        # Exactly the list the maintainer reads in decision 0007: the host's network, NET_RAW, one user, and every other wall.
        assert host["NetworkMode"] == "host" and [c.removeprefix("CAP_") for c in host["CapAdd"]] == ["NET_RAW"] and host["CapDrop"] == ["ALL"]
        assert host["Privileged"] is False and host["ReadonlyRootfs"] is True and config["User"] == container.CAPTURE_USER
        assert host["MemorySwap"] == host["Memory"] > 0 and [(u["Name"], u["Soft"], u["Hard"]) for u in host["Ulimits"]] == [("core", 1, 1)]
        assert not host.get("Binds") and not host.get("Devices") and "no-new-privileges:true" in host["SecurityOpt"]
        assert any(o.startswith("seccomp=") for o in host["SecurityOpt"]) and host["PidMode"] == "" and host["IpcMode"] != "host"
        assert not [n for n in livelab.ps("--filter", f"label=knight.engagement={eng}", "--format", "{{.Names}}") if n.endswith("-guard")]
        # dumpcap has the interface open and holds no capability any more: read from the host's /proc, not from its word.
        assert _dumpcap_capabilities(name) == {"CapInh": 0, "CapPrm": 0, "CapEff": 0, "CapAmb": 0}
        # Process 1 is Knight's wrapper: it holds NET_RAW (capability 13) at most, whatever user the container runs as.
        pid = _inspect("container", name, "{{.State.Pid}}")
        first = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        held = {key: int(value, 16) for key, value in re.findall(r"^(Cap(?:Inh|Prm|Eff|Bnd|Amb)):\s*([0-9a-f]+)$", first, re.MULTILINE)}
        assert len(held) == 5 and not [key for key, value in held.items() if value & ~(1 << 13)], held
        # Where root in the container could both write a program and start it: /dev and nowhere else, which docs/engineering/known-gaps.md
        # names. Docker hides files such as /proc/kcore behind its null device, a mount with /dev's flags whose root (the
        # fourth field) is /null, where nothing written is kept.
        mounts = [line.split() for line in Path(f"/proc/{pid}/mountinfo").read_text(encoding="utf-8").splitlines()]
        loose = {m[4] for m in mounts if m[3] != "/null" and "rw" in m[5].split(",") and "noexec" not in m[5].split(",")}
        assert loose == {"/dev"}, loose
        began = time.monotonic()
        audit.halt(eng, "live drill", "the live test")
        assert livelab.wait_stopped(eng, began, 15) < 15
    finally:
        audit.stop_containers(eng)
        worker.join(90)
    assert not worker.is_alive() and done and done[0].status == "halted", done
    # A recording a halt cut keeps nothing: its last frame never came, so nothing vouches for what was written.
    assert done[0].evidence_sha256 is None and done[0].captures is None


def _running(eng: str) -> str:
    """The name of the engagement's tool container, once it runs."""
    limit = time.monotonic() + 120
    while time.monotonic() < limit:
        names = livelab.ps("--filter", f"label=knight.engagement={eng}", "--format", "{{.Names}}")
        tools = [n for n in names if not n.endswith(livelab.HELPER_ENDINGS)]
        if tools:
            return tools[0]
        time.sleep(0.2)
    raise AssertionError("no capture container started in two minutes")


def _dumpcap_capabilities(name: str) -> dict[str, int]:
    """The capability sets of the container's dumpcap process, once it has given them up or five seconds have passed."""
    limit, found = time.monotonic() + 5, {}
    while time.monotonic() < limit:
        top = livelab.docker("top", name, "-eo", "pid,comm")
        pids = [line.split()[0] for line in top.stdout.splitlines()[1:] if line.split()[-1] == "dumpcap"]
        if pids:
            status = Path(f"/proc/{pids[0]}/status").read_text(encoding="utf-8")
            found = {key: int(value, 16) for key, value in re.findall(r"^(Cap(?:Inh|Prm|Eff|Amb)):\s*([0-9a-f]+)$", status, re.MULTILINE)}
            if not any(found.values()):
                return found
        time.sleep(0.2)
    return found
