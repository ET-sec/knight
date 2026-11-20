import ast
import copy
import dataclasses
import fcntl
import functools
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from datetime import date, timedelta
from pathlib import Path
from types import ModuleType

import dns.message
import dns.rcode
import dns.rdatatype
import pytest
import yaml
from opabin import needs_opa

import conftest
import dockerargv
import dockercli
import dockerinfo
import fakebackend
import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import sealed
from fakedns import R1, R2, World
from test_binding import read_from, set_entry
from test_images import as_subprocess_gives
from flushes import Flushes
from sandbox_fixtures import probes, reports
from knight import approval, audit, authorize, binding, cli, container, credential, daemons, dispatch, doctor, failure, findings, graph, guard, observe, osint, output, parse, parsers, profile, records, run, scope, keystore, frames, loot, sandbox, wire
from test_observe import inflight_writes

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
# A synthetic ZAP report whose session values are canaries (LOOT-01); none is a real secret.
ZAP_SESSION_VALUES = ROOT / "tests" / "fixtures" / "zap" / "session-values.json"
ZAP_SCAN = {"engagement": "lab-001", "run_id": "z1", "lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test",
            "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}}
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

SCAN = {
    "engagement": "lab-001",
    "run_id": "r1",
    "lane": "scout",
    "tool": "nmap",
    "target": "juice-shop.lab.test",
    "inputs": {"port_profile": "top100"},
}
NAABU_JSON = b'{"host":"172.18.0.2","ip":"172.18.0.2","port":3000,"protocol":"tcp","tls":false}\n'
REAL_RUN = subprocess.run
REAL_WHICH = shutil.which
# Taken before any fixture stands in for them, for the tests that run the real guard start and the real subnet reading.
REAL_GUARD_START = guard.start
REAL_LAB_SUBNETS = container.Docker.lab_subnets
REAL_IMAGE_ID = run.images.image_id
REAL_ENSURE = run.images.ensure


# The docker fixture's name for the image of a build folder, as its images.ensure gives it.
TEST_TAG = "knight-{folder}:test"


def only_docker(name):
    return "/usr/bin/docker" if name == "docker" else REAL_WHICH(name)
NMAP_XML = (
    b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/><ports>'
    b'<port protocol="tcp" portid="3000"><state state="open"/><service name="ppp" method="table" conf="3"/></port>'
    b"</ports></host></nmaprun>"
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    from knight import audit

    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    from knight import guard

    monkeypatch.setattr(guard, "drop_all", lambda engagement, **_: [])
    return tmp_path / "home"


@pytest.fixture
def verified(tmp_path):
    path = tmp_path / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), private, public, path


def daemon_state(code):
    """What a real daemon's docker inspect of a container's State gives, as (exit code, stdout), once its docker run
    exited `code`. docker run's own 125 most often means the daemon refused the create (an image missing on that
    daemon, a name taken, a guard's network that is gone), so no container exists and the inspect fails with No such
    object. Any other exit leaves a clean State of that exit."""
    if code == 125:
        return 1, b""
    return 0, dockerinfo.state(code)

# The address FakeDocker gives a guard on knight-egress, apart from the one it gives on knight-lab.
EGRESS_SOURCE = {4: "172.19.0.250", 6: "fd00:db8:1::250"}


class FakeDocker:
    """Answers the resolve list scan, the tool run and the kill at a timeout without Docker, and fails on anything else.

    A docker command it does not know fails the test rather than getting nmap XML back, so a call that starts
    asking Docker something new (a ps, an info, a network inspect) is seen, not answered as if it were a scan.

    A wrapped run (the in-image wrapper as its entrypoint, container.wrapped) names no tool arguments after its image:
    they travel in the control header, whose profile and argv the `docker` fixture keeps in `built`
    (fakebackend.control_headers). The fake answers that argv and frames the answer as the wrapper does
    (fakebackend.docker_reply). `argvs` keeps the tool argv each docker run answered, in order.

    It also answers the one docker container inspect of a guard that guard.source_address runs once the guard is up,
    with `networks` and `source_code`, and keeps each such command in `sources`, apart from `calls`, so a test that
    reads `calls` still sees the tool runs and kills alone.
    """

    def __init__(self, address=b'<address addr="172.18.0.2" addrtype="ipv4"/>', returncode=0, stdout=NMAP_XML):
        self.calls = []
        self.argvs = []
        self.built = []
        self.address = address
        self.returncode = returncode
        self.stdout = stdout
        # The exit docker run gave each container, by its name, for the State docker inspect reads before its removal.
        self.exits = {}
        # What docker inspect answers for a container's State, from its name and that exit: (exit code, stdout), as a
        # real daemon answers it (daemon_state).
        self.state = lambda name, code: daemon_state(code)
        # docker run's own stderr for the tool's run, which the fake otherwise leaves empty.
        self.stderr = b""
        # Each docker inspect and docker rm the reader ran, as (subcommand and arguments, host), apart from `calls`.
        self.after = []
        # The guard's address on each network, as docker container inspect prints {{json .NetworkSettings.Networks}}:
        # one address per network, so a read of the wrong network's address is seen.
        self.networks = {"knight-lab": {"IPAddress": fakebackend.SOURCE_ADDRESSES[4], "GlobalIPv6Address": fakebackend.SOURCE_ADDRESSES[6]},
                         "knight-egress": {"IPAddress": EGRESS_SOURCE[4], "GlobalIPv6Address": EGRESS_SOURCE[6]}}
        self.source_code = 0
        self.sources = []

    def __call__(self, cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker":
            return REAL_RUN(cmd, **kwargs)  # the gate's own opa call
        if dockerargv.args(cmd)[:5] == ["inspect", "--type", "container", "--format", "{{json .NetworkSettings.Networks}}"]:
            self.sources.append(cmd)
            return subprocess.CompletedProcess(cmd, self.source_code, json.dumps(self.networks) if self.source_code == 0 else "", "Error: No such container")
        self.calls.append(cmd)
        sub = dockerargv.sub(cmd)
        if sub == "kill":
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        if sub != "run":
            pytest.fail(f"the fake docker answers run and kill, not {cmd!r}")
        argv, reply = fakebackend.docker_reply(cmd, self.built, self.answer)
        self.argvs.append(argv)
        self.exits[cmd[cmd.index("--name") + 1]] = reply.returncode
        if self.stderr and "-sL" not in argv:
            reply = subprocess.CompletedProcess(reply.args, reply.returncode, reply.stdout, self.stderr)
        return reply

    def popen(self, cmd, **kwargs):
        """subprocess.Popen for the docker inspect and docker rm that follow a container; anything else not docker runs for real."""
        if cmd[0] != "/usr/bin/docker":
            return dockerinfo.REAL_POPEN(cmd, **kwargs)
        sub, args = dockerargv.sub(cmd), dockerargv.args(cmd)
        self.after.append((args, cmd[2]))
        if sub == "inspect":
            code, out = self.state(args[-1], self.exits.get(args[-1]))
            return dockerinfo.Process(list(cmd), out, b"Error: No such object\n" if code else b"", code, False)
        if sub == "rm":
            return dockerinfo.Process(list(cmd), args[-1].encode() + b"\n", b"", 0, False)
        pytest.fail(f"the fake docker answers docker inspect and docker rm through Popen, not {cmd!r}")

    def answer(self, argv):
        """The exit code and stdout of the tool run with `argv`."""
        if "-sL" in argv:
            return 0, self.address
        if "-top-ports" in argv:
            # naabu spells the option -top-ports, nmap --top-ports.
            return self.returncode, NAABU_JSON
        return self.returncode, self.stdout


@pytest.fixture
def docker(monkeypatch):
    fake = FakeDocker()
    # The tool's guards: (address, network, name) at a start and ("stopped", name) at a stop, with each start's lane and port.
    fake.guards = []
    fake.guard_lanes = []
    fake.guard_ports = []
    # The name lookup's guards, kept apart so the tool guard lists above keep their meaning: (address, network, name, lane).
    fake.resolve_guards = []
    # Every guard start and stop, both kinds, in the order they came.
    fake.guard_events = []
    monkeypatch.setattr(shutil, "which", only_docker)
    monkeypatch.setattr(run.subprocess, "run", fake)
    monkeypatch.setattr(run.subprocess, "Popen", fake.popen)

    def start(address, network, name, run_id, engagement, lane="", port=None, image=None, network_ready=False, *, resolve=False, **_):
        fake.guard_events.append(("start", name))
        if resolve:
            fake.resolve_guards.append((address, network, name, lane))
        else:
            fake.guards.append((address, network, name))
            fake.guard_lanes.append(lane)
            fake.guard_ports.append(port)
        return name

    def stop(name, **_):
        fake.guard_events.append(("stop", name))
        (fake.resolve_guards if name.endswith("-resolve-guard") else fake.guards).append(("stopped", name))

    monkeypatch.setattr(run.guard, "start", start)
    monkeypatch.setattr(run.guard, "stop", stop)
    monkeypatch.setattr(run.guard, "ensure_egress_network", lambda **_: None)
    # Tool runs go through the bounded reader; in these tests they reach the fake through subprocess.run.
    monkeypatch.setattr(run.container, "_capture", lambda cmd, name, timeout, **_: run.subprocess.run(cmd, capture_output=True, timeout=timeout, check=False))
    # A wrapped run's tool arguments go in its control header; the fake reads them from what the header was built from.
    fake.built = fakebackend.control_headers(monkeypatch)
    monkeypatch.setattr(run.guard, "ensure_image", lambda **_: "knight-guard:test")
    # nmap and naabu are built from folders in the repository; here no image is built at all.
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    # Each image's id, as the daemon would give it, made from its name as the fake backend's is; kept with how many
    # docker commands had run by then, so a test sees the ids read before any container.
    fake.inspected = []

    def image_id(wanted, *, daemon):
        fake.inspected.append((wanted, len(fake.calls)))
        return fakebackend.fake_image_id(wanted)

    monkeypatch.setattr(run.images, "image_id", image_id)
    # Every third-party tool installed on this daemon: the manifest holds the id it gives each tool's image.
    fakebackend.installed(tag=TEST_TAG)

    # The lab's subnets, as the call's daemon would report them for a lab address, each with no gateway reported, so
    # the gateway check takes the subnet's first address (run.lab_gateway_refusal); and knight-egress with no label.
    monkeypatch.setattr(run.container.Docker, "lab_subnets", lambda self: [run.ipaddress.ip_network("172.18.0.0/16")])
    monkeypatch.setattr(run.container.Docker, "lab_gateways", lambda self: [(n, None) for n in self.lab_subnets()], raising=False)
    monkeypatch.setattr(run.container.Docker, "egress_fallback", lambda self: False, raising=False)
    return fake


# --- the fake itself ------------------------------------------------------------
# Each test below failed before its fix.


def test_the_fake_docker_fails_the_test_on_a_command_it_does_not_know():
    # It answered every docker command with nmap XML, so an image build, a ps or an info read as a scan, and a test
    # could pass on a path that asked Docker something it was never meant to.
    with pytest.raises(pytest.fail.Exception, match="answers run and kill"):
        FakeDocker()(["/usr/bin/docker", "image", "inspect", "knight-nmap:test"])


def test_the_fake_docker_reads_a_kill_past_a_daemon_flag():
    # Slice 3.2 names the daemon before every subcommand, so the fake reads the subcommand where docker does.
    killed = FakeDocker()(["/usr/bin/docker", "--host", "unix:///knight-test/docker.sock", "kill", "knight-000000000003"])
    assert killed.returncode == 0 and killed.stdout == b""


# --- profiles -----------------------------------------------------------------


def test_nmap_profile_is_built_by_knight_and_never_resolves_names():
    prof = profile.load("scout", "nmap")
    assert prof.data["build"] == "nmap" and "image" not in prof.data
    for argv in prof.data["argv_by_profile"].values():
        assert "-n" in argv and argv[-1] == "{resolved_ip}"


def test_the_scout_images_are_built_from_the_releases_their_profiles_name():
    # The upstream nmap and naabu images carried fixable Critical and High bugs, so Knight builds both itself.
    nmap = profile.load("scout", "nmap").data
    naabu = profile.load("scout", "naabu").data
    assert naabu["build"] == "naabu" and "image" not in naabu
    dockerfile = (ROOT / "nmap" / "Dockerfile").read_text()
    # The tarball is fetched and verified on the host (supply.fetch), and the build copies it.
    assert f"\nCOPY artifacts/nmap-{nmap['version']}.tar.bz2 /src/nmap.tar.bz2\n" in dockerfile
    assert f"\tgithub.com/projectdiscovery/naabu/v2 v{naabu['version']} " in (ROOT / "naabu" / "go.mod").read_text()
    for folder, binary in (("nmap", nmap["binary"]), ("naabu", naabu["binary"])):
        text = (ROOT / folder / "Dockerfile").read_text()
        # Every stage starts from an image pinned by digest, the tool runs as nobody, and from the profile's path.
        assert all("@sha256:" in line for line in text.splitlines() if line.startswith("FROM "))
        assert "USER 65534:65534" in text and f'ENTRYPOINT ["{binary}"]' in text


def test_slot_values_cannot_become_flags():
    with pytest.raises(profile.ProfileError, match="flag"):
        profile.fill(["nmap", "{target}"], {"target": "--script=evil"})


def test_slot_values_stay_one_argument():
    assert profile.fill(["nmap", "{target}"], {"target": "a b"}) == ["nmap", "a b"]


def test_unknown_port_profile_is_refused():
    with pytest.raises(profile.ProfileError, match="port_profile"):
        profile.load("scout", "nmap").template({"port_profile": "all_tcp"})


def _write(tmp_path, data):
    path = tmp_path / "profiles" / "scout"
    path.mkdir(parents=True)
    (path / "nmap.yaml").write_text(yaml.safe_dump(data))
    return tmp_path


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"argv_by_profile": {"top100": ["nmap", "--script", "x", "{resolved_ip}"]}}, "forbidden flag"),
        ({"argv_by_profile": {"top100": ["nmap", "--script=x", "{resolved_ip}"]}}, "forbidden flag"),
        ({"argv_by_profile": {"top100": ["nmap", "{shell}"]}}, "unknown slot"),
        ({"argv_by_profile": {"top100": ["nmap", "-p{ports}"]}}, "whole argument"),
        ({"argv_by_profile": {"top100": ["sh", "-c", "nmap"]}}, "must start with nmap"),
        ({"argv_by_profile": {"top100": ["nmap", 7]}}, "not a string"),
        ({"lane": "web"}, "not scout/nmap"),
    ],
)
def test_unsafe_profiles_are_refused(tmp_path, change, message):
    data = dict(profile.load("scout", "nmap").data, **change)
    with pytest.raises(profile.ProfileError, match=message):
        profile.load("scout", "nmap", root=_write(tmp_path, data))


def test_an_image_that_is_not_pinned_by_digest_is_refused(tmp_path):
    data = {k: v for k, v in profile.load("scout", "nmap").data.items() if k != "build"}
    with pytest.raises(profile.ProfileError, match="not pinned"):
        profile.load("scout", "nmap", root=_write(tmp_path, dict(data, image="example.test/nmap:latest")))


def test_a_profile_naming_both_an_image_and_a_build_is_refused(tmp_path):
    data = dict(profile.load("scout", "nmap").data, image="example.test/nmap@sha256:" + "0" * 64)
    with pytest.raises(profile.ProfileError, match="exactly one of image"):
        profile.load("scout", "nmap", root=_write(tmp_path, data))


def test_profile_missing_a_key_is_refused(tmp_path):
    data = dict(profile.load("scout", "nmap").data)
    del data["forbidden_flags"]
    with pytest.raises(profile.ProfileError, match="missing forbidden_flags"):
        profile.load("scout", "nmap", root=_write(tmp_path, data))


def test_profile_not_a_mapping_is_refused(tmp_path):
    with pytest.raises(profile.ProfileError, match="not a mapping"):
        profile.load("scout", "nmap", root=_write(tmp_path, ["x"]))


def test_path_tricks_in_lane_or_tool_are_refused():
    with pytest.raises(profile.ProfileError, match="bad lane"):
        profile.load("../scout", "nmap")


# --- run loop -----------------------------------------------------------------


def test_dry_run_prints_the_hash_and_runs_nothing(verified, home, docker):
    # The home holds only the manifest knight tools install wrote (the docker fixture), and a dry run adds nothing.
    from knight import supply

    assert sorted(home.rglob("*")) == [supply.manifest_path().parent, supply.manifest_path()]
    result = run.execute(dict(SCAN), verified[0], verified[2], dry_run=True)
    assert result.status == "dry_run"
    assert result.call["args_sha256"] == profile.args_sha256(result.argv)
    assert result.argv[-1] == "{resolved_ip}"
    assert docker.calls == []
    assert sorted(home.rglob("*")) == [supply.manifest_path().parent, supply.manifest_path()]


@needs_opa
def test_a_zap_run_writes_handles_and_the_evidence_hash_still_matches_the_chain(verified, home, docker, monkeypatch):
    """LOOT-01: the run record carries loot handles in place of the session values; the raw report is stored whole and its hash is the chain's."""
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = ZAP_SESSION_VALUES.read_bytes()
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    record = json.loads(sealed.text(result.record))
    alerts = json.dumps(record["alerts"])
    assert "KNIGHTCANARY" not in alerts
    # Five of the six secrets sit in free text (evidence or attack) and carry full handles; the sixth sits in a path alone.
    # The kind placeholder stands in two paths of the first three alerts, then in the fixation path and the disclosure path;
    # the disclosure param is the bare value, which no detector finds in that field's own text, so it names the fixed kind.
    assert len(re.findall(r"\{loot:[a-z_]+:L-[0-9a-f]{12}\}", alerts)) == 5
    assert len(re.findall(r"\{loot:url_secret\}", alerts)) == 4 and len(re.findall(r"\{loot:secret\}", alerts)) == 1
    raw = sealed.evidence_bytes("lab-001", result.evidence_sha256)
    assert raw == ZAP_SESSION_VALUES.read_bytes() and b"KNIGHTCANARYSESSION0001" in raw
    entry = [e for e in audit.entries("lab-001") if e["kind"] == "call" and e["data"]["run_id"] == "z1"][-1]
    assert entry["data"]["evidence_sha256"] == result.evidence_sha256 == hashlib.sha256(raw).hexdigest()
    assert entry["data"]["record_sha256"] == hashlib.sha256(sealed.raw(result.record)).hexdigest()
    store = records.loot_dir("lab-001")
    assert store.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in store.iterdir())


@needs_opa
def test_a_zap_run_fails_when_the_loot_store_refuses_a_secret(verified, home, docker, monkeypatch):
    """A secret that cannot move to the store never stays in the record: the call fails and no alert is kept."""
    from knight import loot

    def refuse(engagement, run_id, tool, rows, fields):
        raise loot.LootError("no room")

    monkeypatch.setattr(loot, "scrub", refuse)
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = ZAP_SESSION_VALUES.read_bytes()
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.alerts is None
    assert result.reasons == ["the loot store refused a secret the output carried: no room"]
    record = json.loads(sealed.text(result.record))
    assert record["failure"] == "harness" and "KNIGHTCANARY" not in json.dumps(record)


# --- a replay call takes its request from a finding the audit chain vouches for ----------------------------------------
# Each test below failed before a replay call could name a finding: the profile had no finding input and no replay slots.

ZAP_JUICE_SHOP = ROOT / "tests" / "fixtures" / "zap" / "juice-shop-baseline.json"
REPLAY = {"engagement": "lab-001", "run_id": "v1", "lane": "web", "tool": "replay", "profile": "request", "target": "juice-shop.lab.test"}


def zap_report(*instances):
    """A ZAP baseline report on Juice Shop with one CSP alert at each instance given as (method, path)."""
    inst = [{"uri": f"http://juice-shop.lab.test:3000{path}", "method": method, "param": "", "attack": "", "evidence": "", "otherinfo": ""} for method, path in instances]
    alert = {"pluginid": "10038", "alertRef": "10038-1", "alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2", "confidence": "3",
             "cweid": "693", "wascid": "15", "desc": "<p>x</p>", "instances": inst}
    site = {"@name": "http://juice-shop.lab.test:3000", "@host": "juice-shop.lab.test", "@port": "3000", "@ssl": "false", "alerts": [alert]}
    return json.dumps({"@programName": "ZAP", "@version": "2.17.0", "site": [site]}).encode()


def zap_findings(verified, docker, monkeypatch, body=None):
    """Run ZAP's baseline through the loop on a report and return the candidates the chain then vouches for, by path."""
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = body if body is not None else ZAP_JUICE_SHOP.read_bytes()
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    return findings.collect("lab-001")


def replies(sha256, sends=3):
    """What the replay tool prints for `sends` sends of the request whose hash is given, each answered 200."""
    return b"".join(json.dumps({"send": n, "request_sha256": sha256, "status": 200, "headers": [["Server", "lab"]], "body_b64": "",
                                "body_truncated": False, "started": "2026-10-29T10:00:00.000000Z"}).encode() + b"\n" for n in range(1, sends + 1))


def replay(verified, docker, finding, dry_run=False, **change):
    """One replay call through the loop, with the reader its command unlocks first, as knight run and knight verify do."""
    call = {**REPLAY, "inputs": {"finding": finding, "scheme": "http", "port": 3000}, **change}
    return run.execute(call, verified[0], verified[2], dry_run=dry_run, reader=None if dry_run else run.replay_reader([call], "lab-001"))


@needs_opa
def test_a_replay_call_takes_its_request_from_a_chain_vouched_finding(verified, home, docker, monkeypatch):
    (ftp,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/ftp"]
    sent, sha256 = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")
    assert sent.startswith(b"GET /ftp HTTP/1.1\r\nHost: juice-shop.lab.test:3000\r\n")
    docker.stdout = replies(sha256)
    result = replay(verified, docker, ftp["id"])
    assert result.status == "done", result.reasons
    tail = docker.calls[-1][docker.calls[-1].index("knight-replay:test") + 1:]
    assert tail[tail.index("--method") + 1] == "GET" and tail[tail.index("--path") + 1] == "/ftp"
    # The Host header is the approved target with the call's port, never text from the finding.
    assert tail[tail.index("--host-header") + 1] == "juice-shop.lab.test:3000" and tail[tail.index("--port") + 1] == "3000"
    named = {"finding": ftp["id"], "tool": "zap", "profile": "baseline", "request_sha256": sha256}
    assert result.call["replay_of"] == named
    entry = [e for e in audit.entries("lab-001") if e["kind"] == "call" and e["data"]["run_id"] == "v1"][-1]
    assert entry["data"]["replay_of"] == named and entry["data"]["status"] == "done"
    assert json.loads(sealed.text(result.record))["call"]["replay_of"] == named
    # A call to any other tool keeps its entry's shape: no replay_of field at all.
    zap = [e for e in audit.entries("lab-001") if e["kind"] == "call" and e["data"]["run_id"] == "z1"][-1]
    assert "replay_of" not in zap["data"]


@needs_opa
def test_a_replay_whose_tool_wrote_another_request_fails_and_keeps_no_reply(verified, home, docker, monkeypatch):
    (ftp,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/ftp"]
    _, other = findings.request_bytes("GET", "/", "juice-shop.lab.test:3000")
    docker.stdout = replies(other)
    result = replay(verified, docker, ftp["id"])
    assert result.status == "failed" and result.responses is None
    assert result.reasons == ["the replay tool wrote a request other than the one built for this call (send 1, 2, 3); nothing from it is used"]
    assert json.loads(sealed.text(result.record))["failure"] == "parser"


@needs_opa
def test_a_replay_call_under_passphrase_custody_never_asks_inside_the_run(verified, home, docker, monkeypatch):
    # Failed before its fix: the run loop opened its own reader for the finding, so under passphrase
    # custody with no terminal it asked for the passphrase, failed, and refused the call as policy, counted against the
    # run. The run takes a reader its command unlocked before the first call, and refuses as infrastructure without one.
    keystore.create("lab-001", keystore.PassphraseCustody(lambda new: conftest.TEST_PASSPHRASE), scope=verified[0])
    (ftp,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/ftp"]
    records.forget()
    asked = []
    monkeypatch.setattr(keystore, "passphrase_prompt", conftest.REAL_PASSPHRASE_PROMPT)
    monkeypatch.setattr(keystore.getpass, "getpass", lambda prompt: asked.append(prompt) or conftest.TEST_PASSPHRASE.decode())
    # A terminal is there to ask on, so a run that opened its own reader would reach getpass and show in `asked`.
    monkeypatch.setattr(keystore.sys.stdin, "isatty", lambda: True)
    before = len(docker.calls)
    alone = run.execute({**REPLAY, "inputs": {"finding": ftp["id"], "scheme": "http", "port": 3000}}, verified[0], verified[2])
    assert alone.status == "refused" and alone.failure_class == failure.INFRA_FATAL, (alone.failure_class, alone.reasons)
    assert alone.reasons == ["a replay call reads its finding from the engagement's sealed evidence, and this run was given no reader "
                             "that holds lab-001's key; run it from knight run or knight verify, which unlock the key once before "
                             "the first call"]
    assert asked == [] and len(docker.calls) == before
    assert not records.open("lab-001").unlocked
    # A reader the command unlocked serves the call, and the run asks nothing more.
    reader = records.open("lab-001", keystore.PassphraseCustody(lambda new: conftest.TEST_PASSPHRASE)).unlock()
    assert reader.unlocked
    _, sha256 = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")
    docker.stdout = replies(sha256)
    served = run.execute({**REPLAY, "inputs": {"finding": ftp["id"], "scheme": "http", "port": 3000}}, verified[0], verified[2], reader=reader)
    assert served.status == "done", served.reasons
    assert asked == []
    # An unlocked reader for another engagement is no reader for this call.
    sealed.key("lab-002")
    other = records.open("lab-002").unlock()
    assert other.unlocked
    before = len(docker.calls)
    stranger = run.execute({**REPLAY, "inputs": {"finding": ftp["id"], "scheme": "http", "port": 3000}}, verified[0], verified[2], reader=other)
    assert stranger.status == "refused" and stranger.failure_class == failure.INFRA_FATAL, (stranger.failure_class, stranger.reasons)
    assert stranger.reasons == [run.NO_READER.format(engagement="lab-001")]
    assert asked == [] and len(docker.calls) == before


def test_a_call_for_an_engagement_its_scope_does_not_name_makes_no_key_and_writes_nothing(verified, home, docker):
    # Failed before its fix: keystore.ensure made the other engagement's key under file custody, judged
    # by this scope's mode, and anchored it in that engagement's chain before the gate refused the call.
    result = run.execute(dict(SCAN, engagement="lab-002"), verified[0], verified[2])
    assert result.status == "refused" and result.run_wide and result.failure_class == failure.POLICY
    assert result.reasons == ["the call names engagement lab-002, and its verified scope is for 'lab-001'; no evidence key is read or "
                              "made for an engagement its scope does not name"]
    assert not records.engagement_dir("lab-002").exists() and audit.read("lab-002") == []
    assert docker.calls == []


@needs_opa
def test_a_replay_of_a_finding_the_chain_does_not_vouch_for_is_refused(verified, home, docker, monkeypatch):
    zap_findings(verified, docker, monkeypatch)
    # A record the chain does not name, written where the run records live, with an alert at a path of its own.
    planted = parse.zap_json_v1(zap_report(("GET", "/planted")))[0]
    sealed.write(records.run_dir("lab-001", "z9") / "20990101T000000000000Z-zap-done.json", json.dumps({"call": dict(ZAP_SCAN, run_id="z9"), "alerts": [planted]}))
    fid = findings.finding_id("lab-001", "juice-shop.lab.test", planted)
    before = len(docker.calls)
    result = replay(verified, docker, fid)
    assert result.status == "refused"
    assert result.reasons == [f"finding {fid} is not one the audit chain vouches for in engagement lab-001, so it is not replayed"]
    assert len(docker.calls) == before and result.record is not None


@needs_opa
def test_a_replay_on_another_port_scheme_or_method_is_refused(verified, home, docker, monkeypatch):
    (root,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/" and f["standards"]["zap_plugin_id"] == 10038]
    before = len(docker.calls)
    other_port = replay(verified, docker, root["id"], inputs={"finding": root["id"], "scheme": "http", "port": 3001})
    assert other_port.status == "refused"
    assert other_port.reasons == [f"finding {root['id']} was seen on http port 3000, not on the http port 3001 this call names"]
    other_scheme = replay(verified, docker, root["id"], inputs={"finding": root["id"], "scheme": "https", "port": 3000})
    assert other_scheme.status == "refused"
    assert other_scheme.reasons == [f"finding {root['id']} was seen on http port 3000, not on the https port 3000 this call names"]
    assert len(docker.calls) == before
    for method in ("POST", "PROPFIND"):
        word = "POST" if method == "POST" else "OTHER"
        (found,) = [f for f in zap_findings(verified, docker, monkeypatch, zap_report((method, "/rest/user/login"))) if f["location"]["method"] == word]
        before = len(docker.calls)
        result = replay(verified, docker, found["id"])
        assert result.status == "refused"
        assert result.reasons == [f"finding {found['id']} was seen with method {word}; only GET and HEAD are replayed"]
        assert len(docker.calls) == before


@needs_opa
def test_a_path_holding_a_loot_placeholder_is_never_replayed(verified, home, docker, monkeypatch):
    found = zap_findings(verified, docker, monkeypatch, ZAP_SESSION_VALUES.read_bytes())
    in_path = [f for f in found if "{loot:" in f["location"]["path"] and f["location"]["method"] == "GET"]
    in_param = [f for f in found if "{loot:" in (f["location"]["param"] or "") and f["location"]["method"] == "GET"]
    assert in_path and in_param
    before = len(docker.calls)
    for f in in_path + in_param:
        result = replay(verified, docker, f["id"])
        assert result.status == "refused"
        assert result.reasons == [f"finding {f['id']} holds a secret in its path or parameter, and Knight will not resend a secret"]
    assert len(docker.calls) == before


@needs_opa
def test_a_finding_on_the_approved_address_is_not_replayed_by_a_call_on_the_name(verified, home, docker, monkeypatch):
    # The run loop builds the request before the gate approves an address, so only a finding on the call's own target is resent.
    body = zap_report(("GET", "/")).replace(b"http://juice-shop.lab.test:3000", b"http://172.18.0.2:3000")
    (f,) = zap_findings(verified, docker, monkeypatch, body)
    assert (f["target"], f["location"]["host"]) == ("juice-shop.lab.test", "172.18.0.2")
    before = len(docker.calls)
    result = replay(verified, docker, f["id"])
    assert result.status == "refused"
    assert result.reasons == [f"finding {f['id']} is for 172.18.0.2, which is neither this call's target juice-shop.lab.test nor the address the gate approved, so it is not replayed"]
    assert len(docker.calls) == before and "replay_of" not in result.call


@needs_opa
def test_a_finding_on_one_target_is_not_replayed_by_a_call_on_another(tmp_path, home, docker, monkeypatch):
    path = tmp_path / "two.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["targets"] = ["juice-shop.lab.test", "keycloak.lab.test"]
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "two.key", tmp_path / "two.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    signed = scope.verify(path, public)
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = zap_report(("GET", "/"))
    assert run.execute(dict(ZAP_SCAN), signed, public).status == "done"
    (f,) = findings.collect("lab-001")
    before = len(docker.calls)
    # Both targets are in scope and the port is the same; the request still goes only to the host the finding was seen on.
    result = run.execute({**REPLAY, "target": "keycloak.lab.test", "inputs": {"finding": f["id"], "scheme": "http", "port": 3000}}, signed, public, reader=records.open("lab-001").unlock())
    assert result.status == "refused"
    assert result.reasons == [f"finding {f['id']} is for juice-shop.lab.test, which is neither this call's target keycloak.lab.test nor the address the gate approved, so it is not replayed"]
    assert len(docker.calls) == before


@needs_opa
def test_a_finding_dropped_on_its_three_replays_is_not_replayed_again(verified, home, docker, monkeypatch):
    (root,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/" and f["standards"]["zap_plugin_id"] == 10038]
    _, sha256 = findings.request_bytes("GET", "/", "juice-shop.lab.test:3000")
    # Each of knight verify's three one-send calls gets a reply that carries the header rule 10038 says is missing: the
    # finding is dropped as not reproduced.
    docker.stdout = replies(sha256, 1).replace(b'[["Server", "lab"]]', b'[["Content-Security-Policy", "default-src \'self\'"]]')
    assert cli.main(["verify", "lab-001", "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--finding", root["id"]]) == 0
    (after,) = [f for f in findings.collect("lab-001") if f["id"] == root["id"]]
    assert after["status"] == "dropped"
    before = len(docker.calls)
    result = replay(verified, docker, root["id"], run_id="v2")
    assert result.status == "refused"
    assert result.reasons == [f"finding {root['id']} is dropped, and only a candidate is replayed"]
    assert len(docker.calls) == before


@needs_opa
def test_a_finding_whose_path_the_parser_cut_is_not_replayed(verified, home, docker, monkeypatch):
    long = "/" + "a" * parse.MAX_URL
    (f,) = zap_findings(verified, docker, monkeypatch, zap_report(("GET", long)))
    assert f["location"]["path_truncated"] is True and len(f["location"]["path"]) == parse.MAX_URL
    before = len(docker.calls)
    result = replay(verified, docker, f["id"])
    assert result.status == "refused"
    assert result.reasons == [f"finding {f['id']} has a path the parser cut short, so the request the scanner sent is not known whole"]
    assert len(docker.calls) == before


@needs_opa
def test_a_caller_cannot_set_replay_of(verified, home, docker, monkeypatch):
    (ftp, root) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] in ("/ftp", "/") and f["standards"]["zap_plugin_id"] == 10038]
    _, sha256 = findings.request_bytes("GET", ftp["location"]["path"], "juice-shop.lab.test:3000")
    docker.stdout = replies(sha256)
    forged = {"finding": root["id"], "tool": "nmap", "profile": None, "request_sha256": "0" * 64}
    result = replay(verified, docker, ftp["id"], replay_of=forged)
    assert result.status == "done", result.reasons
    assert result.call["replay_of"] == {"finding": ftp["id"], "tool": "zap", "profile": "baseline", "request_sha256": sha256}
    # A call that replays nothing loses a caller's replay_of too, so the gate and the chain never read one.
    scan = run.execute(dict(ZAP_SCAN, run_id="z2", replay_of=forged), verified[0], verified[2], dry_run=True)
    assert "replay_of" not in scan.call


# Slice 3.4/2: the harness sets exec_sha256 and drops a caller's value for every field only it may set.
FORGED = {"exec_sha256": "f" * 64, "isolation": "none", "network_mode": "host", "effective_class": "free", "artifact_proofs": [{"sha256": "0" * 64}]}


def test_a_caller_value_for_exec_sha256_isolation_or_artifact_proofs_is_replaced(verified, home, docker, monkeypatch):
    asked = []
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(dict(call)) or run.gate.Decision(False, ["recorded"]))
    want = binding.exec_sha256("web", "zap", "baseline", ZAP_SCAN["inputs"])
    result = run.execute(dict(ZAP_SCAN, subject_kind="host", **FORGED), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["recorded"]
    (seen,) = asked
    assert seen["exec_sha256"] == want
    assert not {"isolation", "network_mode", "effective_class", "artifact_proofs"} & seen.keys()
    # subject_kind is the caller's, since an OSINT call carries it.
    assert seen["subject_kind"] == "host"
    # The run record says what ran, refused or not.
    record = sealed.body(result.record)
    assert record["exec_sha256"] == want and record["call"]["exec_sha256"] == want
    # The dry run that batch signing and knight approve --call read carries the harness's hash too.
    dry = run.execute(dict(ZAP_SCAN, **FORGED), verified[0], verified[2], dry_run=True)
    assert dry.status == "dry_run" and dry.call["exec_sha256"] == want
    assert not {"isolation", "network_mode", "effective_class", "artifact_proofs"} & dry.call.keys()
    # A call with no catalog profile gets its own hash.
    scan = run.execute(dict(SCAN, **FORGED), verified[0], verified[2], dry_run=True)
    assert scan.call["exec_sha256"] == binding.exec_sha256("scout", "nmap", None, SCAN["inputs"]) != want


# Slice 3.7a: gate.ask works out the IPv4 addresses an IPv6 address carries, so the harness drops a caller's value
# before the gate, the run record or a dry run sees it.
def test_a_callers_embedded_field_never_reaches_the_record(verified, home, docker, monkeypatch):
    asked = []
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(dict(call)) or run.gate.Decision(False, ["recorded"]))
    forged = {"embedded_ipv4": {"exact": [], "possible": []}, "resolved_embedded_ipv4": {"exact": [], "possible": []}}
    result = run.execute(dict(SCAN, **forged), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["recorded"]
    (seen,) = asked
    assert not forged.keys() & seen.keys()
    assert not forged.keys() & sealed.body(result.record)["call"].keys()
    dry = run.execute(dict(SCAN, **forged), verified[0], verified[2], dry_run=True)
    assert dry.status == "dry_run" and not forged.keys() & dry.call.keys()


# M5 PR1 1.1: the model endpoint an ai lane call reaches is the signed scope's, named by the harness, never by the call
# author. The gate allows an endpoint-bound tool's call only with that id.
ENDPOINT = {"id": "assistant", "target": "juice-shop.lab.test", "provider": "lab", "provider_risk_accepted": True, "port": 8080, "path": "/v1/chat", "shape": "rest_json"}
GARAK = {"engagement": "lab-001", "run_id": "g1", "lane": "ai", "tool": "garak", "profile": "fixed-probes", "target": "juice-shop.lab.test", "inputs": {}}


def test_a_callers_ai_endpoint_is_discarded_and_the_harness_sets_it_from_the_scope(verified, home, docker):
    signed = dict(verified[0], ai_endpoints=[ENDPOINT, dict(ENDPOINT, id="elsewhere", target="other.lab.test")])
    # The caller names the other entry; the harness names the one for the call's target.
    result = run.execute(dict(GARAK, ai_endpoint="elsewhere"), signed, verified[2], dry_run=True)
    assert result.call["ai_endpoint"] == "assistant"
    # A scope with no entry for the target leaves none, and the caller's value is gone.
    bare = run.execute(dict(GARAK, ai_endpoint="assistant"), verified[0], verified[2], dry_run=True)
    assert "ai_endpoint" not in bare.call
    # A call outside the ai lane never carries one, whatever the scope lists.
    scan = run.execute(dict(SCAN, ai_endpoint="assistant"), signed, verified[2], dry_run=True)
    assert scan.status == "dry_run" and "ai_endpoint" not in scan.call


def test_zero_or_several_matching_endpoints_leave_the_id_unset(verified, home, docker):
    assert profile.ai_endpoint(GARAK, {"ai_endpoints": [ENDPOINT]}) == "assistant"
    for entries in ([], [dict(ENDPOINT, target="other.lab.test")], [ENDPOINT, dict(ENDPOINT, id="second")]):
        assert profile.ai_endpoint(GARAK, {"ai_endpoints": entries}) is None, entries
    assert profile.ai_endpoint(GARAK, {}) is None
    # The target is compared as written, as the gate compares it.
    assert profile.ai_endpoint(dict(GARAK, target="Juice-Shop.lab.test"), {"ai_endpoints": [ENDPOINT]}) is None
    # A list the harness cannot read names no endpoint.
    for entries in ({"assistant": ENDPOINT}, ["assistant", dict(ENDPOINT, id=7)], [dict(ENDPOINT, id="")]):
        assert profile.ai_endpoint(GARAK, {"ai_endpoints": entries}) is None, entries
    assert profile.ai_endpoint(dict(GARAK, lane="web"), {"ai_endpoints": [ENDPOINT]}) is None
    # Through the run loop: two entries for the target leave the call without an id, so the gate refuses it.
    signed = dict(verified[0], ai_endpoints=[ENDPOINT, dict(ENDPOINT, id="second")])
    result = run.execute(dict(GARAK, ai_endpoint="assistant"), signed, verified[2], dry_run=True)
    assert "ai_endpoint" not in result.call


# M5 PR4 4.1: the MCP server a lane mcp call reaches is the signed scope's, named by the harness from the call's target
# and egress_port, never by the call author. The gate allows a lane mcp call only with that id.
MCP_SERVER = {"id": "ledgerline", "target": "juice-shop.lab.test", "scheme": "http", "port": 8080, "path": "/mcp", "transport": "streamable_http"}
INSPECT = {"engagement": "lab-001", "run_id": "m1", "lane": "mcp", "tool": "mcp-scan", "profile": "inspect", "target": "juice-shop.lab.test", "inputs": {"port": 8080}}


def test_a_callers_mcp_server_is_discarded_and_the_harness_sets_it_from_the_scope(verified, home, docker):
    signed = dict(verified[0], mcp_servers=[MCP_SERVER, dict(MCP_SERVER, id="elsewhere", target="other.lab.test")])
    # The caller names the other entry; the harness names the one for the call's target and port.
    result = run.execute(dict(INSPECT, mcp_server="elsewhere"), signed, verified[2], dry_run=True)
    assert result.status == "dry_run" and result.call["mcp_server"] == "ledgerline" and result.call["egress_port"] == 8080
    # A scope with no entry for the target leaves none, and the caller's value is gone, so the profile's slots stay
    # unfilled and the call is refused before the gate.
    bare = run.execute(dict(INSPECT, mcp_server="ledgerline"), verified[0], verified[2], dry_run=True)
    assert "mcp_server" not in bare.call and bare.reasons == [run.NO_MCP_SERVER]
    # The entry listens on 8080; a call to another port of the same host names no server.
    other = run.execute(dict(INSPECT, inputs={"port": 9090}, mcp_server="ledgerline"), signed, verified[2], dry_run=True)
    assert "mcp_server" not in other.call and other.reasons == [run.NO_MCP_SERVER]
    # A call outside the mcp lane never carries one, whatever the scope lists.
    scan = run.execute(dict(SCAN, mcp_server="ledgerline"), signed, verified[2], dry_run=True)
    assert scan.status == "dry_run" and "mcp_server" not in scan.call


def test_zero_or_several_matching_servers_leave_the_id_unset(verified, home, docker):
    call = dict(INSPECT, egress_port=8080)
    assert profile.mcp_server(call, {"mcp_servers": [MCP_SERVER]}) == "ledgerline"
    for entries in ([], [dict(MCP_SERVER, target="other.lab.test")], [dict(MCP_SERVER, port=9090)], [MCP_SERVER, dict(MCP_SERVER, id="second")], [MCP_SERVER, MCP_SERVER]):
        assert profile.mcp_server(call, {"mcp_servers": entries}) is None, entries
    assert profile.mcp_server(call, {}) is None
    # Two ports of one host: each call names the entry on its own port.
    two = {"mcp_servers": [MCP_SERVER, dict(MCP_SERVER, id="second", port=9090)]}
    assert profile.mcp_server(call, two) == "ledgerline" and profile.mcp_server(dict(call, egress_port=9090), two) == "second"
    assert profile.mcp_server(dict(call, egress_port=7070), two) is None
    # The target is compared as written, as the gate compares it, and a port must be a whole number on both sides.
    assert profile.mcp_server(dict(call, target="Juice-Shop.lab.test"), {"mcp_servers": [MCP_SERVER]}) is None
    for port in (None, "8080", 8080.0, True):
        assert profile.mcp_server(dict(call, egress_port=port), {"mcp_servers": [MCP_SERVER]}) is None, port
        assert profile.mcp_server(call, {"mcp_servers": [dict(MCP_SERVER, port=port)]}) is None, port
    assert profile.mcp_server({k: v for k, v in call.items() if k != "egress_port"}, {"mcp_servers": [MCP_SERVER]}) is None
    # A list the harness cannot read names no server.
    for entries in ({"ledgerline": MCP_SERVER}, ["ledgerline", dict(MCP_SERVER, id=7)], [dict(MCP_SERVER, id="")]):
        assert profile.mcp_server(call, {"mcp_servers": entries}) is None, entries
    assert profile.mcp_server(dict(call, lane="ai"), {"mcp_servers": [MCP_SERVER]}) is None
    # Through the run loop: two entries for the target and port leave the call without an id, so its slots stay
    # unfilled and the harness refuses it before the gate, which would refuse it too.
    signed = dict(verified[0], mcp_servers=[MCP_SERVER, dict(MCP_SERVER, id="second")])
    result = run.execute(dict(INSPECT, mcp_server="ledgerline"), signed, verified[2], dry_run=True)
    assert result.status == "refused" and "mcp_server" not in result.call and result.reasons == [run.NO_MCP_SERVER]


def test_run_and_admission_drop_the_same_harness_fields():
    # One tuple in run.py names the fields only the harness sets; run._execute drops a caller's value of each and the
    # queue drops the same ones, so a field added for one cannot be missed by the other.
    import inspect

    from knight import admission

    assert run.HARNESS_ONLY == ("resolved_address", "planned", "egress_port", "replay_of", "ai_endpoint", "mcp_server", "daemon")
    assert admission.HARNESS_FIELDS == (*run.HARNESS_ONLY, *run.gate.EMBEDDED_FIELDS, *run.EXEC_FIELDS)
    # run._execute's one discard reads the tuple by name and spells out no field of it.
    (dropped,) = [n for n in ast.walk(ast.parse(inspect.getsource(run._execute))) if isinstance(n, ast.DictComp) and ast.unparse(n.generators[0].iter) == "call.items()"]
    names = dropped.generators[0].ifs[0].comparators[0].elts
    assert "HARNESS_ONLY" in [ast.unparse(n.value) for n in names if isinstance(n, ast.Starred)]
    assert not {n.value for n in names if isinstance(n, ast.Constant)} & set(run.HARNESS_ONLY)


# mcp-scan's grandfather entry is off, so knight run takes an inspect call; the server's path and scheme come
# from the signed scope's entry the harness matched, and an approval's args_sha256 binds them. Failed before: the
# grandfather refusal fired, and run.mcp_slots and run.NO_MCP_SERVER did not exist.
def test_knight_run_no_longer_refuses_mcp_scan(verified, home, docker):
    assert "mcp-scan" not in run.tools.grandfathered()
    signed = dict(verified[0], mcp_servers=[MCP_SERVER])
    result = run.execute(dict(INSPECT), signed, verified[2], dry_run=True)
    assert result.status == "dry_run", result.reasons
    assert result.call["mcp_server"] == "ledgerline" and result.call["egress_port"] == 8080
    assert result.argv == ["mcp-scan", "--scheme", "http", "--host", "{resolved_ip}", "--port", "8080", "--path", "/mcp"]
    # The path and the scheme are inside the hash an approval binds, so an approval for one path never covers another.
    assert result.call["args_sha256"] == profile.args_sha256(result.argv)
    moved = run.execute(dict(INSPECT), dict(verified[0], mcp_servers=[dict(MCP_SERVER, path="/other")]), verified[2], dry_run=True)
    assert moved.status == "dry_run" and moved.argv[-1] == "/other" and moved.call["args_sha256"] != result.call["args_sha256"]
    # A caller's input naming a slot, a path or a scheme is refused, as any undeclared input is.
    for name in ("mcp.path", "mcp.scheme", "path", "scheme"):
        named = run.execute(dict(INSPECT, inputs={"port": 8080, name: "/admin"}), signed, verified[2], dry_run=True)
        assert named.status == "refused" and named.reasons[0].startswith("unknown input"), name
    # A caller's top-level field named for a slot never reaches the command line.
    forged = run.execute({**INSPECT, "mcp.path": "/admin", "mcp.scheme": "https", "mcp": {"path": "/admin"}}, signed, verified[2], dry_run=True)
    assert forged.status == "dry_run" and forged.argv == result.argv and forged.call["args_sha256"] == result.call["args_sha256"]


@pytest.mark.parametrize("dry_run", [True, False])
def test_an_mcp_slot_with_no_scope_entry_is_refused_in_fixed_words(verified, home, docker, monkeypatch, dry_run):
    def asked(*args, **kwargs):
        pytest.fail("the gate was asked about a call whose mcp_servers entry the harness cannot use")

    monkeypatch.setattr(run.gate, "ask", asked)
    # No entry for the target and port, two, an entry the harness cannot read, or one id on two ports of the target
    # (the resolver names it for the call's port, and mcp_slots, which picks by id and target, finds no one entry):
    # no slot is filled, and the call stops before an unfilled slot could reach a container.
    for entries in ([], [dict(MCP_SERVER, port=9090)], [MCP_SERVER, dict(MCP_SERVER, id="second")],
                    [dict(MCP_SERVER, path="/mcp\n")], [dict(MCP_SERVER, path="/mcp/../admin")], [dict(MCP_SERVER, scheme="https")],
                    [MCP_SERVER, dict(MCP_SERVER, port=9090, path="/other")]):
        result = run.execute(dict(INSPECT), dict(verified[0], mcp_servers=entries), verified[2], dry_run=dry_run)
        assert result.status == "refused" and result.reasons == [run.NO_MCP_SERVER], entries
        assert result.failure_class == failure.POLICY
    # Nothing reached Docker: no name lookup, no tool run.
    assert docker.calls == [] and docker.argvs == []
    # Fixed words: the reason names no id, target, port or path.
    for value in ("ledgerline", "juice-shop", "8080", "/mcp", "{"):
        assert value not in run.NO_MCP_SERVER


def test_mcp_slots_holds_the_path_and_the_scheme_on_its_own():
    for changes in [{"path": p} for p in BAD_AI_PATHS] + [{"scheme": s} for s in ("https", "HTTP", "http\n", ["http"], None, "")]:
        given = {"mcp_servers": [dict(MCP_SERVER, **changes)]}
        assert run.mcp_slots("ledgerline", MCP_SERVER["target"], MCP_SERVER["port"], given) == {}, changes
    for path in ("/mcp", "/", "/mcp/", "/.well-known/mcp", "/a..b/c", "/api_v2/~mcp-1", "/" + "a" * 255):
        given = {"mcp_servers": [dict(MCP_SERVER, path=path)]}
        assert run.mcp_slots("ledgerline", MCP_SERVER["target"], MCP_SERVER["port"], given) == {"mcp.path": path, "mcp.scheme": "http"}, path
    # A non-string id or target, or a list the harness cannot read, fills nothing.
    for server_id, target, given in ((7, MCP_SERVER["target"], {"mcp_servers": [MCP_SERVER]}),
                                     ("ledgerline", None, {"mcp_servers": [MCP_SERVER]}),
                                     ("ledgerline", MCP_SERVER["target"], {"mcp_servers": "ledgerline"}),
                                     ("ledgerline", MCP_SERVER["target"], {"mcp_servers": ["ledgerline"]})):
        assert run.mcp_slots(server_id, target, MCP_SERVER["port"], given) == {}, (server_id, target, given)


# mcp_slots holds the entry's port to the call's egress port itself, so an id that names an entry on
# another port of the same target fills nothing, whoever set it. Failed before: mcp_slots took no port, and the run
# loop filled the other entry's path when profile.mcp_server named it.
def test_mcp_slots_refuses_an_entry_on_another_port_of_the_target():
    other = dict(MCP_SERVER, id="second", port=9090, path="/other")
    given = {"mcp_servers": [MCP_SERVER, other]}
    assert run.mcp_slots("second", MCP_SERVER["target"], 8080, given) == {}
    assert run.mcp_slots("second", MCP_SERVER["target"], 9090, given) == {"mcp.path": "/other", "mcp.scheme": "http"}
    assert run.mcp_slots("ledgerline", MCP_SERVER["target"], 8080, given) == {"mcp.path": "/mcp", "mcp.scheme": "http"}
    # A port matches only as a whole number on both sides.
    for port in (None, "8080", 8080.0, True):
        assert run.mcp_slots("ledgerline", MCP_SERVER["target"], port, given) == {}, port
        assert run.mcp_slots("ledgerline", MCP_SERVER["target"], 8080, {"mcp_servers": [dict(MCP_SERVER, port=port)]}) == {}, port


def test_a_hand_set_mcp_server_id_on_another_port_is_refused(verified, home, docker, monkeypatch):
    # A future caller that hands the run loop an id for another port of the call's target gets no slot filled.
    monkeypatch.setattr(run.profile, "mcp_server", lambda call, scope: "second")
    signed = dict(verified[0], mcp_servers=[MCP_SERVER, dict(MCP_SERVER, id="second", port=9090, path="/other")])
    result = run.execute(dict(INSPECT), signed, verified[2], dry_run=True)
    assert result.status == "refused" and result.reasons == [run.NO_MCP_SERVER], (result.status, result.argv)
    assert result.failure_class == failure.POLICY


def test_the_mcp_path_and_schemes_the_harness_holds_are_the_scope_schemas_and_the_images():
    from knight import schema
    from test_agent_scan_image import load_run

    entry = schema.scope_schema()["$defs"]["scope"]["properties"]["mcp_servers"]["items"]["properties"]
    assert entry["path"]["pattern"] == "^" + run.AI_PATH.pattern + "$"
    assert entry["path"]["maxLength"] == run.AI_MAX_PATH
    wrapper = load_run()
    assert run.MCP_SCHEMES == frozenset(entry["scheme"]["enum"]) == frozenset(wrapper.SCHEMES)
    assert wrapper.PATH.pattern == run.AI_PATH.pattern and wrapper.MAX_PATH == run.AI_MAX_PATH


def test_a_callers_daemon_never_reaches_the_record(verified, home, docker, monkeypatch):
    # The daemon is the harness's to name: the gate's ask names the one the signed scope plans, and the stored call and
    # its record keep no caller's claim about where the call ran.
    asked = []
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(dict(call)) or run.gate.Decision(False, ["recorded"]))
    result = run.execute(dict(SCAN, daemon="knight-net"), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["recorded"]
    (seen,) = asked
    assert seen["daemon"] == daemons.planned_role(SCAN["lane"], verified[0])
    assert "daemon" not in result.call
    assert "daemon" not in sealed.body(result.record)["call"]
    dry = run.execute(dict(SCAN, daemon="knight-net"), verified[0], verified[2], dry_run=True)
    assert dry.status == "dry_run" and "daemon" not in dry.call


def test_the_profiles_isolation_class_reaches_the_gate(verified, home, docker, tmp_path, monkeypatch):
    # Slice 3.3: the gate judges the class the profile names against the catalog minimum, so both asks, before and
    # after the name lookup, carry it; the caller's value is still replaced, and the call, the record and the claim
    # keep no class of their own.
    root = tmp_path / "repo"
    for name in ("catalog", "profiles", "guard", "nmap", "wrapper"):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    path = root / "profiles" / "scout" / "nmap.yaml"
    path.write_text(path.read_text(encoding="utf-8") + "isolation: gvisor\n", encoding="utf-8")
    asked = []
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(dict(call)) or run.gate.Decision(True, []))
    # The run loop refuses a gvisor call on a guarded spec before the name lookup; with the class rule and
    # the runtime judge both answering None the call goes on, so both asks are seen, and the class reaches the tool's
    # spec, where the backend's runtime judge reads it.
    judged = []
    monkeypatch.setattr(container, "class_refusal", lambda isolation, mode: None)
    monkeypatch.setattr(daemons, "runtime_refusal", lambda ident, isolation: judged.append(isolation))
    result = run.execute(dict(SCAN, isolation="vm"), verified[0], verified[2])
    assert len(asked) == 2 and "resolved_address" in asked[1], asked
    assert [seen["isolation"] for seen in asked] == ["gvisor", "gvisor"]
    assert "gvisor" in judged
    assert "isolation" not in result.call
    assert "isolation" not in sealed.body(result.record)["call"]
    # Even with the class rule stood in by None, a gVisor tool never runs behind a guard (decision 0020, as amended): the
    # backend refuses the guarded tool before its docker run, so it never runs under runc in its place.
    (resolve_cmd,) = docker.calls
    assert "--runtime" not in resolve_cmd
    assert result.reasons == [container.UNGUARDED_GVISOR], result.reasons


def test_a_call_the_hash_cannot_read_is_refused_before_the_gate(verified, home, docker, monkeypatch):
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: pytest.fail("a call with no exec_sha256 never reaches the gate"))

    def unreadable(*args, **kwargs):
        raise binding.BindingError("cannot read the catalog: drill")

    monkeypatch.setattr(run.binding, "members", unreadable)
    result = run.execute(dict(SCAN, exec_sha256="f" * 64), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["cannot read the catalog: drill"]
    assert "exec_sha256" not in result.call and docker.calls == []
    assert sealed.body(result.record)["status"] == "refused"


# Slice 3.4/6: a standing approval binds the exec_sha256 of what it covers, so an edit to the profile, the catalog
# entry, the images or the limits after the scope was signed leaves the entry covering nothing.
CHECK = {"engagement": "lab-001", "run_id": "s1", "lane": "infra", "tool": "metasploit", "profile": "check", "target": "juice-shop.lab.test", "inputs": {}}
# The lab scope's window end, where a standing entry here expires unless the test says otherwise.
LAB_END = "2027-12-31T23:59:59Z"


@pytest.fixture
def check_profile(monkeypatch):
    """A test-only exploit profile for metasploit's check profile, which the repository does not ship: nmap's, held as
    a mapping the test edits, read back as the bytes a file of it would hold. knight run refuses a tool on the
    catalog's grandfather list, metasploit among them, so the list is emptied too."""
    data = dict(profile.load("scout", "nmap").data)
    real = profile.read

    def read(lane, tool, root=None, catalog_profile=None):
        if (lane, tool, catalog_profile) == ("infra", "metasploit", "check"):
            return profile.Profile(dict(data)), "profiles/infra/metasploit.check.yaml", yaml.safe_dump(data).encode()
        return real(lane, tool, root, catalog_profile)

    monkeypatch.setattr(profile, "read", read)
    monkeypatch.setattr(run.tools, "grandfathered", frozenset)
    return data


@needs_opa
def test_a_standing_approval_stops_covering_its_call_once_a_memory_edit_lands_after_the_plan_record(tmp_path, home, docker, check_profile, rootless_daemon):
    from knight import decision

    signed_hash = binding.exec_sha256("infra", "metasploit", "check", {})
    entry = {"lane": "infra", "tool": "metasploit", "profile": "check", "target": "juice-shop.lab.test", "exec_sha256": signed_hash, "expires": LAB_END}
    path = tmp_path / "standing.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"] |= {"autonomy": {"level": "standing"}, "standing_approvals": [entry]}
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "standing.key", tmp_path / "standing.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    verified = scope.verify(path, public)
    # The plan record: one candidate, the check, with the hash the plan bound.
    candidate = {"rank": 1, "key": f"infra/metasploit/check/{CHECK['target']}", **{k: CHECK[k] for k in ("lane", "tool", "profile", "target", "inputs")}, "exec_sha256": signed_hash}
    sha = "5" * 64
    audit.append("lab-001", "plan", {"sha256": sha, "scope_sha256": decision.scope_sha256(verified), "chain_head": None, "candidates": [candidate]})
    ran = run.execute(dict(CHECK, plan_sha256=sha, rank=1), verified, public)
    assert ran.status == "done", ran.reasons
    assert sealed.body(ran.record)["approval_basis"] == "standing"
    # The profile's memory changes after the plan record: the harness's hash for the call moves, and the entry names the old one.
    check_profile["memory"] = "2g"
    assert binding.exec_sha256("infra", "metasploit", "check", {}) != signed_hash
    started = len(docker.calls)
    refused = run.execute(dict(CHECK, run_id="s2", plan_sha256=sha, rank=1), verified, public)
    # The claim's refusal, given before the gate, so no injection pause or run credential counts it.
    assert refused.status == "refused" and not refused.gate_refused and refused.failure_class == "policy"
    assert "in exec_sha256" in refused.reasons[0] and "plan again" in refused.reasons[0]
    assert len(docker.calls) == started
    # Off the plan, the same call reaches the gate, and the entry naming the old hash no longer covers it.
    off_plan = run.execute(dict(CHECK, run_id="s3"), verified, public)
    assert off_plan.status == "refused" and off_plan.gate_refused
    assert "\"metasploit\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan" in off_plan.reasons
    assert len(docker.calls) == started


# Slice 3.4/7: past its own expires a standing entry stops covering, and the planned call needs a signature like any
# other. The entry expired on 2026-10-20, before this test can run, inside a lab window that is still open.
@needs_opa
def test_a_standing_approval_past_its_expires_needs_a_signature(tmp_path, home, docker, check_profile, rootless_daemon):
    from knight import decision

    signed_hash = binding.exec_sha256("infra", "metasploit", "check", {})
    entry = {"lane": "infra", "tool": "metasploit", "profile": "check", "target": "juice-shop.lab.test", "exec_sha256": signed_hash, "expires": "2026-10-20T00:00:00Z"}
    path = tmp_path / "standing.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    assert doc["scope"]["window"] == {"start": "2026-10-13T00:00:00Z", "end": LAB_END}
    doc["scope"] |= {"autonomy": {"level": "standing"}, "standing_approvals": [entry]}
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "standing.key", tmp_path / "standing.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    verified = scope.verify(path, public)
    candidate = {"rank": 1, "key": f"infra/metasploit/check/{CHECK['target']}", **{k: CHECK[k] for k in ("lane", "tool", "profile", "target", "inputs")}, "exec_sha256": signed_hash}
    sha = "5" * 64
    audit.append("lab-001", "plan", {"sha256": sha, "scope_sha256": decision.scope_sha256(verified), "chain_head": None, "candidates": [candidate]})
    started = len(docker.calls)
    refused = run.execute(dict(CHECK, plan_sha256=sha, rank=1), verified, public)
    assert refused.status == "refused" and refused.gate_refused, refused.reasons
    assert refused.reasons == ["\"metasploit\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"]
    assert len(docker.calls) == started


@needs_opa
def test_the_hash_covers_the_profile_read_that_runs(verified, home, docker, check_profile, rootless_daemon, monkeypatch):
    # The profile is read once: if the file is B when the harness builds the command line and the container, and A
    # again by the time a second read would hash it, the call is hashed as B and an approval over A refuses it.
    signed = approval.sign(run.execute(dict(CHECK), verified[0], verified[2], dry_run=True).call, "operator-1", verified[1])
    swapped = dict(check_profile, memory="2g")
    reads = []
    real = profile.read

    def read(lane, tool, root=None, catalog_profile=None):
        if (lane, tool, catalog_profile) == ("infra", "metasploit", "check"):
            reads.append(1)
            if len(reads) == 1:
                return profile.Profile(dict(swapped)), "profiles/infra/metasploit.check.yaml", yaml.safe_dump(swapped).encode()
        return real(lane, tool, root, catalog_profile)

    monkeypatch.setattr(profile, "read", read)
    refused = run.execute(dict(CHECK), verified[0], verified[2], approval_doc=signed)
    assert refused.status == "refused" and any("approval exec_sha256" in r for r in refused.reasons), refused.reasons
    assert refused.call["exec_sha256"] == binding.digest(binding.members("infra", "metasploit", "check", {}, read=(profile.Profile(dict(swapped)), yaml.safe_dump(swapped).encode())))
    assert docker.calls == []


@needs_opa
def test_the_gate_judges_the_catalog_read_the_hash_covers(verified, home, docker, tmp_path, monkeypatch):
    # The catalog is read once per call: the gate judges the bytes exec_sha256 was taken over, so an edit that lands
    # between the hash and the gate is not what the gate reads. Here nmap is `proposed` when the hash is taken and
    # `current` by the time a second read would reach the gate.
    root = tmp_path / "repo"
    for name in ("catalog", "profiles", "guard", "nmap", "wrapper"):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    set_entry(root, "nmap", "status", "proposed")
    hashed = binding.exec_sha256("scout", "nmap", None, SCAN["inputs"])
    real_pause = run.pause_check

    def edit_then_check(*args, **kwargs):
        set_entry(root, "nmap", "status", "current")
        return real_pause(*args, **kwargs)

    monkeypatch.setattr(run, "pause_check", edit_then_check)
    refused = run.execute(dict(SCAN), verified[0], verified[2])
    assert refused.status == "refused" and refused.gate_refused, refused.reasons
    assert 'tool "nmap" has status "proposed", which the gate refuses' in refused.reasons
    assert refused.call["exec_sha256"] == hashed
    assert docker.calls == []


def moved_after_the_gate(monkeypatch, folder):
    """`folder` hashes to another value once the gate has been asked: an edit in the window between the hash and the build."""
    asked = []
    real_ask, real_source = run.gate.ask, run.images.source_sha256
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(1) or real_ask(call, s, **k))
    monkeypatch.setattr(run.images, "source_sha256", lambda name, root=None, **k: "0" * 64 if asked and name == folder else real_source(name, root, **k))
    # The real image path for that folder, down to images.ready, which checks it against the bound hash before Docker
    # is asked; every other folder keeps the fixture's stand-in tag.
    monkeypatch.setattr(run.images, "ensure", lambda name, root=None, **k: images_ensure(name, root, **k) if name == folder else f"knight-{name}:test")
    monkeypatch.setattr(run.guard, "ensure_image", guard_ensure_image)


images_ensure = run.images.ensure
guard_ensure_image = run.guard.ensure_image


@needs_opa
@pytest.mark.parametrize("folder", ["nmap", "guard"])
def test_a_build_folder_edited_after_the_hash_is_never_built_or_run(verified, home, docker, monkeypatch, folder):
    moved_after_the_gate(monkeypatch, folder)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and not result.gate_refused, result.reasons
    assert result.failure_class == "policy"
    assert f"build folder {folder} changed after the call's exec_sha256 was taken" in result.reasons[0]
    assert docker.calls == []
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")]


@needs_opa
def test_a_pinned_image_other_than_the_one_hashed_is_never_run(verified, home, docker, check_profile, rootless_daemon, monkeypatch):
    check_profile.pop("build", None)
    check_profile["image"] = "example.test/check@sha256:" + "a" * 64
    signed = approval.sign(run.execute(dict(CHECK), verified[0], verified[2], dry_run=True).call, "operator-1", verified[1])
    monkeypatch.setattr(run.container.Docker, "image", lambda self, prof, engagement=None, **_: "example.test/check@sha256:" + "b" * 64)
    result = run.execute(dict(CHECK), verified[0], verified[2], approval_doc=signed)
    assert result.status == "refused" and not result.gate_refused and result.failure_class == "policy"
    assert "is not 'example.test/check@sha256:" + "a" * 64 + "'" in result.reasons[0]
    assert docker.calls == []
    assert approval.spent_at(audit.entries("lab-001"), signed["nonce"]) is None


def test_the_argument_hash_binds_the_replayed_path(verified, home, docker, monkeypatch):
    monkeypatch.setattr(run.gate, "ask", lambda call, scope, **k: pytest.fail("a dry run never asks the gate"))
    body = zap_report(("GET", "/a"), ("GET", "/b"))
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = body
    sealed.key("lab-001")
    vouched_zap = run.Result("done", dict(ZAP_SCAN), evidence_sha256=run.store_evidence("lab-001", body), alerts=[{"target": ZAP_SCAN["target"], **a} for a in parse.zap_json_v1(body)])
    run.write_record(vouched_zap, {"origin": {"scheme": "http", "port": 3000}})
    a, b = sorted(findings.collect("lab-001"), key=lambda f: f["location"]["path"])
    first, second = replay(verified, docker, a["id"], dry_run=True), replay(verified, docker, b["id"], dry_run=True)
    assert first.argv[first.argv.index("--path") + 1] == "/a" and second.argv[second.argv.index("--path") + 1] == "/b"
    assert first.call["args_sha256"] == profile.args_sha256(first.argv) and second.call["args_sha256"] == profile.args_sha256(second.argv)
    assert first.call["args_sha256"] != second.call["args_sha256"]
    assert docker.calls == []


@needs_opa
def test_an_in_scope_scan_runs_hardened_and_keeps_its_output(verified, home, docker):
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    resolve_cmd, tool_cmd = docker.calls
    assert "-sL" in resolve_cmd
    for flag in ("--cap-drop", "--read-only", "no-new-privileges:true", "--network"):
        assert flag in tool_cmd
    assert tool_cmd[tool_cmd.index("--user") + 1] == "65534:65534"
    assert tool_cmd[tool_cmd.index("--memory") + 1] == "512m"
    assert tool_cmd[tool_cmd.index("--pids-limit") + 1] == "128"
    assert tool_cmd[tool_cmd.index("--cpus") + 1] == "1"
    # Failed before its fix: Docker keeps no log of the name lookup or the tool, so their output lives
    # only in the folders records.py writes under $KNIGHT_HOME.
    # Neither has --rm: Knight reads each container's State and then removes it itself.
    for cmd in (resolve_cmd, tool_cmd):
        assert dockerargv.args(cmd)[:3] == ["run", "--log-driver", "none"] and "--rm" not in cmd, cmd
    assert docker.guards[0][:2] == ("172.18.0.2", "knight-lab")
    assert tool_cmd[tool_cmd.index("--network") + 1] == f"container:{docker.guards[0][2]}"
    assert docker.guards[-1][0] == "stopped"
    # nmap runs under the in-image wrapper: the docker command ends at the image, and the tool's argv, address and
    # all, travels in the control header (docker.argvs).
    assert tool_cmd[-4:] == ["-i", "--entrypoint", container.WRAPPER, "knight-nmap:test"]
    assert docker.argvs[-1][0] == "nmap" and docker.argvs[-1][-1] == "172.18.0.2"
    assert "juice-shop.lab.test" not in tool_cmd + docker.argvs[-1]
    evidence = sealed.evidence_file("lab-001", result.evidence_sha256)
    assert sealed.evidence_bytes("lab-001", result.evidence_sha256) == NMAP_XML
    assert evidence.stat().st_mode & 0o077 == 0
    record = json.loads(sealed.text(result.record))
    assert record["call"]["resolved_address"] == "172.18.0.2"
    assert record["image"] == "knight-nmap:test"
    # The record names the image that resolved the name as well as the one that scanned, since both are local builds.
    assert record["resolve_image"] == "knight-nmap:test"
    # nmap resolves its own target, so its one image serves the list scan and the scan.
    assert "knight-nmap:test" in resolve_cmd and "knight-nmap:test" in tool_cmd
    assert record["assets"][0]["target"] == "juice-shop.lab.test"
    assert run.assets("lab-001", "r1")[0]["port"] == 3000


@needs_opa
def test_output_the_parser_refuses_fails_the_call(verified, home, docker):
    docker.stdout = b'<!DOCTYPE n [<!ENTITY a "x">]><nmaprun/>'
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert "parser refused" in result.reasons[0]
    assert result.assets is None


# Slice 2.1 (each failed before its fix): the audit chain outlives the shred of an engagement's evidence, so no text
# the tool wrote reaches it. The chain holds a fixed reason and its code; the full text is in the sealed run record.
def test_a_parser_refusal_writes_no_output_text_to_the_chain(verified, home, docker, monkeypatch, capsys):
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    # The nmap parser's message quotes the root tag of the output it refuses.
    docker.stdout = b"<KNIGHTCANARY21SEALME/>"
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.failure_class == "target_caused"
    assert "KNIGHTCANARY21SEALME" not in audit.chain_path("lab-001").read_text()
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert entry["reasons"] == ["parser refused the output"] and entry["reason_code"] == "parser_refused"
    assert result.reasons == entry["reasons"]
    record = json.loads(sealed.text(result.record))
    assert record["reasons"] == entry["reasons"] and record["failure"] == "parser"
    assert len(record["detail"]) == 1 and "KNIGHTCANARY21SEALME" in record["detail"][0]
    # knight audit attempts reads the chain alone, and says where the full text is.
    assert cli.main(["audit", "attempts", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "parser refused the output" in out and "detail in the sealed run record" in out and "KNIGHTCANARY21SEALME" not in out


def test_foreign_addresses_stay_in_the_sealed_record(verified, home, docker, monkeypatch):
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    # The gate approved 172.18.0.2; the output speaks for two other addresses.
    host = NMAP_XML.removeprefix(b"<nmaprun>").removesuffix(b"</nmaprun>")
    docker.stdout = b"<nmaprun>" + host.replace(b"172.18.0.2", b"172.18.0.9") + host.replace(b"172.18.0.2", b"172.18.0.7") + b"</nmaprun>"
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.assets is None and result.failure_class == "target_caused"
    chain = audit.chain_path("lab-001").read_text()
    assert "172.18.0.9" not in chain and "172.18.0.7" not in chain
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert entry["reasons"] == ["the tool's output names 2 addresses the gate did not approve for this call; nothing from it is used"]
    assert entry["reason_code"] == "foreign_addresses"
    record = json.loads(sealed.text(result.record))
    assert record["reasons"] == entry["reasons"]
    assert record["detail"] == ["the tool's output names 172.18.0.7, 172.18.0.9, an address the gate did not approve for this call; nothing from it is used"]


def test_the_sealed_record_names_every_foreign_address(verified, home, docker, monkeypatch):
    # Failed before its fix: the sealed detail named the first three addresses only, and the chain
    # holds none, so the rest were named nowhere.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    host = NMAP_XML.removeprefix(b"<nmaprun>").removesuffix(b"</nmaprun>")
    others = [f"172.18.0.{n}".encode() for n in (3, 4, 5, 6, 7)]
    docker.stdout = b"<nmaprun>" + b"".join(host.replace(b"172.18.0.2", other) for other in others) + b"</nmaprun>"
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.reason_code == "foreign_addresses"
    record = json.loads(sealed.text(result.record))
    assert record["detail"] == ["the tool's output names 172.18.0.3, 172.18.0.4, 172.18.0.5, 172.18.0.6, 172.18.0.7, an "
                                "address the gate did not approve for this call; nothing from it is used"]


def test_assets_for_an_unknown_engagement(home):
    with pytest.raises(run.RunError, match="no audit chain for 'nope'"):
        run.assets("nope", "r1")


@needs_opa
def test_cli_assets(verified, home, docker, capsys):
    run.execute(dict(SCAN), verified[0], verified[2])
    assert cli.main(["assets", "lab-001", "r1"]) == 0
    assert "3000/tcp" in capsys.readouterr().out
    assert cli.main(["assets", "lab-001", "r1", "--json"]) == 0
    assert '"port": 3000' in capsys.readouterr().out


def vouched_call(engagement, run_id, output=NMAP_XML, **fields):
    """A finished call written as run.execute writes one: its evidence kept, its record written and named in the chain."""
    sealed.key(engagement)
    call = dict(SCAN, engagement=engagement, run_id=run_id)
    result = run.Result("done", call, evidence_sha256=run.store_evidence(engagement, output), **fields)
    return run.write_record(result, {})


def port(number, address="172.18.0.2"):
    return {"target": "juice-shop.lab.test", "address": address, "protocol": "tcp", "port": number, "state": "open"}


# Each test below failed before its fix: knight assets globbed runs/<run_id>/*-done.json, so it listed any file
# there, never checked a record or its evidence, and mixed every engagement that shared the run id.


def test_a_planted_done_record_never_appears_in_knight_assets(home, capsys):
    vouched_call("lab-001", "r1", assets=[port(3000)])
    sealed.write(records.run_dir("lab-001", "r1") / "20990101T000000000000Z-nmap-done.json", json.dumps({"assets": [port(4444)]}))
    assert [a["port"] for a in run.assets("lab-001", "r1")] == [3000]
    assert cli.main(["assets", "lab-001", "r1"]) == 0
    assert "4444" not in capsys.readouterr().out


def test_knight_assets_refuses_a_record_changed_after_the_call(home, capsys):
    path = vouched_call("lab-001", "r1", assets=[port(3000)])
    sealed.write(path, sealed.text(path).replace("3000", "4444"))
    assert cli.main(["assets", "lab-001", "r1"]) == 2
    captured = capsys.readouterr()
    assert "does not match the hash in the audit chain" in captured.err and "4444" not in captured.out


def listed(kind, number, address="172.18.0.2"):
    """One item of the `kind` list a record holds: an open port for assets, a crawled page for pages."""
    return port(number, address) if kind == "assets" else {"target": "juice-shop.lab.test", "path": f"/{number}", "status": 200}


def numbers(kind, items):
    return [item["port"] if kind == "assets" else int(item["path"].lstrip("/")) for item in items]


@pytest.mark.parametrize("kind", ["assets", "pages"])
def test_knight_assets_refuses_a_record_whose_evidence_is_gone(home, capsys, kind):
    vouched_call("lab-001", "r1", **{kind: [listed(kind, 3000)]})
    for kept in (records.engagement_dir("lab-001") / "evidence").glob("*"):
        kept.unlink()
    assert cli.main([kind, "lab-001", "r1"]) == 2
    assert "is missing" in capsys.readouterr().err


@pytest.mark.parametrize("kind", ["assets", "pages"])
def test_a_run_id_two_engagements_share_shows_only_the_named_engagements_assets(home, kind):
    vouched_call("lab-001", "r1", **{kind: [listed(kind, 3000)]})
    vouched_call("lab-002", "r1", output=NMAP_XML + b" ", **{kind: [listed(kind, 8080, "172.18.0.3")]})
    assert numbers(kind, getattr(run, kind)("lab-001", "r1")) == [3000]
    assert numbers(kind, getattr(run, kind)("lab-002", "r1")) == [8080]


@pytest.mark.parametrize("damage", ["changed", "record gone", "evidence gone"])
def test_a_bad_record_in_another_run_never_stops_the_run_named(home, damage):
    # The run is matched on the chain entry before any record is read, so a record of run r2 that no longer
    # matches its hash, that is gone, or whose evidence is gone, stops a listing of r2 and leaves a listing of r1 alone.
    page = {"target": "juice-shop.lab.test", "path": "/", "status": 200}
    vouched_call("lab-001", "r1", assets=[port(3000)], pages=[page])
    other = vouched_call("lab-001", "r2", output=NMAP_XML + b" ", assets=[port(8080)], pages=[dict(page, path="/other")])
    if damage == "changed":
        sealed.write(other, sealed.text(other).replace("8080", "4444"))
    elif damage == "record gone":
        other.unlink()
    else:
        sealed.evidence_file("lab-001", sealed.body(other)["evidence_sha256"]).unlink()
    assert [a["port"] for a in run.assets("lab-001", "r1")] == [3000]
    assert [p["path"] for p in run.pages("lab-001", "r1")] == ["/"]
    for kind in ("assets", "pages"):
        with pytest.raises(run.RunError, match="does not match the hash" if damage == "changed" else "is missing"):
            getattr(run, kind)("lab-001", "r2")


def test_pages_and_assets_never_list_a_folder(home, monkeypatch, capsys):
    vouched_call("lab-001", "r1", assets=[port(3000)], pages=[{"target": "juice-shop.lab.test", "path": "/", "status": 200}])
    raw = json.dumps({"engagement": "lab-001", "run_id": "r1", "source": "crtsh", "subject_kind": "domain", "subject": "example.com",
                      "facts": [{"kind": "name", "value": "listed.example.com", "basis": "derived", "found_in": "certificate",
                                 "candidate": True, "provenance": {"source": "crtsh"}}],
                      "people": {"people_by_category": {}}}).encode()
    name = "20990101T000000000000Z-crtsh.json"
    _, digest = records.write_osint_record("lab-001", name, raw)
    assert records.store_evidence("lab-001", raw) == digest
    audit.append("lab-001", osint.FACTS, {"run_id": "r1", "source": "crtsh", "subject_kind": "domain", "subject": "example.com",
                                          "record": name, "record_sha256": digest, "evidence_sha256": digest, "facts": 1,
                                          "candidates": 1, "people": 0})

    # The audit module lists its own folder to refuse an id that differs only by case; no record folder is listed,
    # by any route: Path.glob, Path.iterdir and glob.glob on Python 3.12 reach os.scandir or os.listdir, and
    # os.walk reaches os.scandir.
    folders = (records.engagement_dir("lab-001"),)

    def watched(path) -> None:
        if isinstance(path, int):
            return
        where = Path(os.fspath(path)).absolute()
        if any(where == f or f in where.parents for f in folders):
            raise AssertionError(f"listed {where}")

    def guarded(real):
        def listing(path=".", *args, **kwargs):
            watched(path)
            return real(path, *args, **kwargs)
        return listing

    for owner, attr in ((Path, "glob"), (Path, "rglob"), (Path, "iterdir"), (Path, "walk"),
                        (os, "scandir"), (os, "listdir"), (os, "walk")):
        monkeypatch.setattr(owner, attr, guarded(getattr(owner, attr)))
    with pytest.raises(AssertionError, match="listed"):
        os.listdir(records.osint_dir("lab-001"))
    assert [a["port"] for a in run.assets("lab-001", "r1")] == [3000]
    assert [p["path"] for p in run.pages("lab-001", "r1")] == ["/"]
    assert [f["value"] for f in osint.records("lab-001")[0]["facts"]] == ["listed.example.com"]
    assert cli.main(["osint", "list", "lab-001"]) == 0
    assert "listed.example.com" in capsys.readouterr().out


def test_a_run_with_no_finished_call_is_refused_with_its_engagement_named(home):
    vouched_call("lab-001", "r1", assets=[port(3000)])
    with pytest.raises(run.RunError) as caught:
        run.assets("lab-001", "r2")
    assert str(caught.value) == "no records of finished calls for run 'r2' in the audit chain for 'lab-001'; check the run id with knight audit attempts"


@pytest.mark.parametrize("kind", ["assets", "pages"])
@pytest.mark.parametrize("held", [{"port": 3000}, [3000], [[port(3000)]]])
def test_assets_that_are_not_a_list_of_records_are_refused(home, held, kind):
    vouched_call("lab-001", "r1", **{kind: held})
    with pytest.raises(run.RunError, match=f"holds {kind} that are not a list of records"):
        getattr(run, kind)("lab-001", "r1")


@pytest.mark.parametrize("ids", [("../lab-001", "r1"), ("lab-001", "../r1"), ("lab-001", "")])
def test_assets_refuse_an_id_that_cannot_name_a_folder(home, ids):
    with pytest.raises(run.RunError, match="cannot name"):
        run.assets(*ids)


@needs_opa
def test_an_out_of_scope_call_is_refused_before_any_lookup(verified, home, docker):
    result = run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    assert result.status == "refused"
    assert 'target "keycloak.lab.test" is not in scope' in result.reasons
    assert docker.calls == []
    assert json.loads(sealed.text(result.record))["status"] == "refused"


@needs_opa
def test_a_lab_name_resolving_to_a_public_address_is_refused(verified, home, docker):
    docker.address = b'<address addr="203.0.113.10" addrtype="ipv4"/>'
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused"
    assert any("not loopback or private" in r for r in result.reasons)
    assert len(docker.calls) == 1


@needs_opa
def test_an_unresolvable_name_is_refused(verified, home, docker):
    docker.address = b"Failed to resolve"
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused"
    assert "cannot resolve" in result.reasons[0]


@needs_opa
def test_targets_outside_the_lab_run_on_the_egress_network_behind_a_guard(tmp_path, home, docker, quiet_host):
    s = scope.load(EXAMPLE)
    s["targets"] = ["10.20.0.5"]
    s.pop("knowledge", None)
    s["authorization"].update({"signature_verified": True, "owned": [{"range": "10.20.0.5", "statement": "mine"}]})
    docker.stdout = NMAP_XML.replace(b"172.18.0.2", b"10.20.0.5")
    result = run.execute(dict(SCAN, target="10.20.0.5"), s, tmp_path / "unused.pub")
    assert result.status == "done", result.reasons
    assert docker.guards[0][:2] == ("10.20.0.5", "knight-egress")
    assert json.loads(sealed.text(result.record))["egress"] == {"network": "knight-egress", "allowed": "10.20.0.5", "port": None}
    # The guard's source address is its address on knight-egress, the network the call ran on.
    assert audit.read("lab-001")[-1]["data"]["source_address"] == json.loads(sealed.text(result.record))["source_address"] == EGRESS_SOURCE[4]


@needs_opa
@pytest.mark.parametrize("reported", [b"172.18.0.9", b"10.0.0.1"])
def test_output_that_names_another_address_is_not_used(verified, home, docker, reported):
    # The gate approved 172.18.0.2; scan output about any other address speaks for a host the call never touched.
    docker.stdout = NMAP_XML.replace(b"172.18.0.2", reported)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert result.assets is None
    assert f"names {reported.decode()}, an address the gate did not approve" in result.detail[0]
    assert json.loads(sealed.text(result.record))["assets"] is None


def test_same_address_reads_mapped_and_written_forms():
    assert run.same_address("172.18.0.2", "::ffff:172.18.0.2")
    assert run.same_address("2001:db8::1", "2001:DB8:0::1")
    assert not run.same_address("172.18.0.2", "172.18.0.3")
    assert not run.same_address("not an address", "172.18.0.2")
    assert not run.same_address(None, "172.18.0.2")


def test_network_choice():
    # A lab address is one inside the lab network's subnets on the call's own backend.
    class Box:
        def lab_subnets(self):
            return [run.ipaddress.ip_network("172.18.0.0/16")]

    assert run.network_for("Juice-Shop.lab.test.", Box()) == "knight-lab"
    assert run.network_for("172.18.0.9", Box()) == "knight-lab"
    assert run.network_for("10.20.0.5", Box()) == "knight-egress"
    assert run.network_for("example.com", Box()) == "knight-egress"


@needs_opa
def test_a_guard_that_fails_refuses_the_call(verified, home, docker, monkeypatch):
    # The tool's guard fails; the name lookup's guard comes up, so the lookup ran and nothing else did.
    def broken(*a, resolve=False, **k):
        if resolve:
            return a[2]
        raise run.guard.GuardError("egress guard did not report ready")

    monkeypatch.setattr(run.guard, "start", broken)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused"
    assert "did not report ready" in result.reasons[0]
    assert len(docker.calls) == 1 and "-sL" in docker.calls[0]


def test_a_call_whose_hash_differs_from_the_profile_is_refused(verified, home, docker):
    with pytest.raises(run.RunError, match="args_sha256"):
        run.execute(dict(SCAN, args_sha256="0" * 64), verified[0], verified[2])


def test_a_tool_without_a_profile_is_refused_and_recorded(verified, home, docker):
    # dnsx is proposed, has no profile file and is not grandfathered, so profile.load is what refuses it.
    result = run.execute(dict(SCAN, tool="dnsx"), verified[0], verified[2])
    assert result.status == "refused"
    assert "no usable profile" in result.reasons[0]
    assert result.record.exists()


def test_a_profile_parser_typo_costs_no_tool_run(verified, home, tmp_path, monkeypatch):
    # A misspelled parser passed profile load, so the tool ran against the target and only then did parse.parse refuse
    # the name. profile.validate now checks it against the registry, and the call is refused before any container.
    data = dict(profile.load("scout", "nmap").data, parser="nmap_xlm_v1")
    root = _write(tmp_path, data)
    real_read = profile.read
    # The run loop reads the profile through profile.read (the bytes exec_sha256 covers), so that is the read redirected.
    monkeypatch.setattr(profile, "read", lambda lane, tool, r=None, catalog_profile=None: real_read(lane, tool, root, catalog_profile))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused", result.reasons
    assert "'nmap_xlm_v1' is not a registered tool parser" in result.reasons[0]
    assert result.failure_class == "policy" and result.record.exists()
    assert fake.runs == []


@pytest.mark.parametrize("tool", ["Bad Tool", "../escape", "a" * 300])
def test_a_refused_call_whose_tool_is_not_a_plain_file_name_is_still_recorded_and_audited(verified, home, docker, tool):
    # The profile loader refuses the name, and the refusal still gets a run record in its run folder and a chain entry.
    result = run.execute(dict(SCAN, tool=tool), verified[0], verified[2])
    assert result.status == "refused"
    assert result.record.parent == records.run_dir("lab-001", "r1")
    assert records.RECORD_NAME.fullmatch(result.record.name)
    assert json.loads(sealed.text(result.record))["call"]["tool"] == tool
    entry = records.chain("lab-001")[-1]
    assert entry["kind"] == "call" and entry["data"]["status"] == "refused"
    assert entry["data"]["tool"] == tool
    assert entry["data"]["record"] == result.record.name


# The marks that keep a refusal out of the run credential's count (credential.py); a grandfathered tool carries none.
UNCOUNTED = ("claim_refused", "decoy", "lane_stopped", "run_stopped", "source_stopped", "lookup_refused", "family_untested")


@pytest.mark.parametrize("dry_run", [True, False])
def test_a_grandfathered_tool_is_refused_even_once_its_profile_exists(verified, home, docker, monkeypatch, dry_run):
    nmap = profile.load("scout", "nmap")
    monkeypatch.setattr(run.profile, "load", lambda *a, **k: nmap)
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("a grandfathered tool reached the gate"))
    call = dict(SCAN, lane="infra", tool="metasploit", profile="check")
    result = run.execute(call, verified[0], verified[2], dry_run=dry_run)
    assert result.status == "refused"
    assert "grandfather list" in result.reasons[0] and "knight run refuses" in result.reasons[0]
    assert docker.calls == []
    if dry_run:
        assert result.record is None and audit.read("lab-001") == []
        return
    assert result.record.exists()
    entries = [e for e in audit.read("lab-001") if e["kind"] == "call"]
    assert len(entries) == 1
    data = entries[0]["data"]
    assert data["status"] == "refused" and data["tool"] == "metasploit" and data["reasons"] == result.reasons
    # Counted like a refused profile: none of the uncounted marks.
    assert not any(data.get(k) for k in UNCOUNTED)


@pytest.mark.parametrize("rate", ["50; rm", -1, 0, True, 10001])
def test_bad_rate_limits_are_refused(verified, home, docker, rate):
    s = dict(verified[0], limits={"requests_per_second_per_target": rate})
    with pytest.raises(run.RunError, match="requests_per_second_per_target"):
        run.execute(dict(SCAN), s, verified[2])


def test_missing_fields_are_refused(verified, home):
    with pytest.raises(run.RunError, match="target"):
        run.execute({k: v for k, v in SCAN.items() if k != "target"}, verified[0], verified[2])
    with pytest.raises(run.RunError, match="inputs"):
        run.execute(dict(SCAN, inputs=["top100"]), verified[0], verified[2])


@pytest.mark.parametrize("depth", [records.MAX_JSON_DEPTH // 2, records.MAX_JSON_DEPTH + 1, 5000])
def test_a_call_nested_deep_enough_to_make_its_record_unreadable_is_refused_before_anything_runs(verified, home, docker, depth):
    # A key the harness does not own passes into the sealed record, and the reader refuses a record nested past the
    # cap, so such a call would leave the engagement's graph and findings unreadable. It is refused before the gate.
    note = 0
    for _ in range(depth):
        note = [note]
    with pytest.raises(run.RunError, match="call is refused"):
        run.execute(dict(SCAN, note=note), verified[0], verified[2])
    assert docker.calls == [] and audit.read("lab-001") == []


@needs_opa
def test_a_failing_tool_is_recorded_as_failed(verified, home, docker):
    docker.returncode = 1
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert result.reasons == ["tool exited with 1"]


@needs_opa
def test_oversized_output_is_discarded(verified, home, docker, monkeypatch):
    _without_output(monkeypatch)
    monkeypatch.setattr(run.container, "MAX_OUTPUT", 10)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert not (records.engagement_dir("lab-001") / "evidence").exists()


@needs_opa
def test_a_hung_tool_is_killed(verified, home, monkeypatch):
    monkeypatch.setattr(shutil, "which", only_docker)
    monkeypatch.setattr(run.container, "_capture", lambda cmd, name, timeout, **_: run.subprocess.run(cmd, capture_output=True, timeout=timeout, check=False))
    monkeypatch.setattr(run.guard, "ensure_image", lambda **_: "knight-guard:test")
    monkeypatch.setattr(run.guard, "start", lambda *a, **k: a[2])
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    monkeypatch.setattr(run.images, "image_id", lambda wanted, **_: fakebackend.fake_image_id(wanted))
    fakebackend.installed(tag=TEST_TAG)
    stopped = []
    monkeypatch.setattr(run.guard, "stop", lambda name, **_: stopped.append(name))
    killed = []

    def fake(cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker":
            return REAL_RUN(cmd, **kwargs)
        if "-sL" in cmd:
            return subprocess.CompletedProcess(cmd, 0, b'<address addr="172.18.0.2" addrtype="ipv4"/>', b"")
        if dockerargv.sub(cmd) == "kill":
            killed.append(dockerargv.split(cmd)[2][0])
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(run.subprocess, "run", fake)
    # The State read and the removal after each container reach Popen, not the fake above.
    monkeypatch.setattr(run.subprocess, "Popen", dockerinfo.Info())
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert "killed" in result.reasons[0]
    assert killed and killed[0].startswith("knight-")
    assert stopped and stopped[0].endswith("-guard")  # the guard goes too


# --- approvals, nonces and the rootful runtime ---------------------------------


@pytest.fixture
def exploit_profile(tmp_path, monkeypatch):
    """A scout-shaped profile marked exploit class, to drive the approval path."""
    data = dict(profile.load("scout", "nmap").data, **{"class": "exploit"})
    real_read = profile.read
    # The harness reads a profile once (profile.read) and hashes those bytes, so the stand-in is the bytes of `data`.
    monkeypatch.setattr(profile, "read", lambda lane, tool, root=None, catalog_profile=None: (profile.Profile(data), f"profiles/{lane}/{tool}.yaml", yaml.safe_dump(data).encode()) if tool == "nmap" else real_read(lane, tool, root, catalog_profile))


def _approve(verified, call):
    dry = run.execute(dict(call), verified[0], verified[2], dry_run=True)
    return approval.sign(dry.call, "operator-1", verified[1])


def test_rootful_runtime_refuses_exploit_work(verified, home, docker, exploit_profile, monkeypatch):
    # The test daemon reports a rootful runtime (tests/conftest.py), as Docker Desktop does.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    signed = _approve(verified, SCAN)
    result = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert result.status == "refused"
    assert "rootless runtime" in result.reasons[0]
    over = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed, allow_rootful=True)
    assert over.status == "done"
    assert json.loads(sealed.text(over.record))["rootful_override"] is True
    assert any(e["data"].get("rootful_override") is True for e in audit.read("lab-001") if e["kind"] == "call")


def test_an_approval_works_once(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    signed = _approve(verified, SCAN)
    assert run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed).status == "done"
    again = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert again.status == "refused"
    assert "already used" in again.reasons[0]


def test_a_forged_approval_is_refused_and_recorded(verified, home, docker, exploit_profile):
    signed = _approve(verified, SCAN)
    signed["target"] = "other.lab.test"
    result = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert result.status == "refused"
    assert "does not match its contents" in result.reasons[0]
    assert docker.calls == []


def test_a_refused_call_does_not_spend_the_nonce(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(False, ["no"]))
    signed = _approve(verified, SCAN)
    assert run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed).status == "refused"
    ledger = approval.Ledger(approval.default_ledger())
    assert not ledger.is_spent(signed["nonce"])
    ledger.close()


# Each test below failed before its fix.


def test_deleting_the_ledger_between_two_uses_of_an_approval_is_refused_by_the_chain(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    signed = _approve(verified, SCAN)
    assert run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed).status == "done"
    (spent,) = _spends()
    approval.default_ledger().unlink()
    before = len(docker.calls)
    again = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert again.status == "refused"
    assert again.reasons == [f"approval nonce {signed['nonce']} was already used: spent at audit chain entry {spent['seq']}"]
    # Refused by the read of the chain before any container, so no lookup and no tool container ran a second time.
    assert len(docker.calls) == before


def test_a_crash_between_the_commit_and_the_ledger_cannot_replay(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    signed = _approve(verified, SCAN)

    def crash(self, approval_doc):
        raise RuntimeError("the process died before the ledger write")

    with monkeypatch.context() as m:
        m.setattr(approval.Ledger, "spend", crash)
        with pytest.raises(RuntimeError, match="died"):
            run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    # The commit holds the nonce, and the tool's guard was removed though the call never reached its tool.
    (spent,) = _spends()
    assert spent["kind"] == "call_started" and spent["data"]["nonce"] == signed["nonce"]
    assert docker.guards[-1][0] == "stopped" and not [c for c in docker.calls if "-sL" not in c]
    ledger = approval.Ledger(approval.default_ledger())
    assert not ledger.is_spent(signed["nonce"])
    ledger.close()
    again = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert again.status == "refused"
    assert again.reasons == [f"approval nonce {signed['nonce']} was already used: spent at audit chain entry {spent['seq']}"]


def test_a_ledger_that_refuses_the_spend_after_the_commit_closes_the_start_and_keeps_the_nonce_spent(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    # The ledger write after the commit can refuse (approval.ApprovalError). The call is then refused
    # with the ledger's words before its tool, and its refusal's call entry closes the start, while the commit keeps the
    # nonce spent, so the approval cannot be used again.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    signed = _approve(verified, SCAN)

    def refuse(self, approval_doc):
        raise approval.ApprovalError("ledger refused")

    with monkeypatch.context() as m:
        m.setattr(approval.Ledger, "spend", refuse)
        result = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert result.status == "refused" and result.reasons == ["ledger refused"]
    assert result.failure_class == "policy"
    assert docker.guards[-1][0] == "stopped" and not [c for c in docker.calls if "-sL" not in c]
    (spent,) = _spends()
    assert spent["kind"] == "call_started" and spent["data"]["nonce"] == signed["nonce"]
    (closed,) = [e for e in _calls() if e.get("start_entry") is not None]
    assert closed["start_entry"] == spent["seq"] and closed["status"] == "refused"
    assert _open_starts() == []
    again = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert again.status == "refused"
    assert again.reasons == [f"approval nonce {signed['nonce']} was already used: spent at audit chain entry {spent['seq']}"]


# --- command line -----------------------------------------------------------------


@needs_opa
def test_cli_run_exit_codes(verified, home, docker, tmp_path, capsys):
    call = tmp_path / "call.json"
    call.write_text(json.dumps(SCAN))
    base = ["run", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(call)]
    assert cli.main([*base, "--dry-run"]) == 0
    assert '"args_sha256"' in capsys.readouterr().out
    assert cli.main(base) == 0
    assert "done" in capsys.readouterr().out
    call.write_text(json.dumps(dict(SCAN, target="keycloak.lab.test")))
    assert cli.main(base) == 2
    docker.returncode = 3
    call.write_text(json.dumps(SCAN))
    assert cli.main(base) == 1


def _dry_block(out, n):
    """The lines a batch dry run printed for call `n`, after its `call n: ` prefix."""
    return re.split(r"^(?:call \d+: |dry run: )", out, flags=re.M)[n + 1]


def _dry_batch(verified, tmp_path, calls, *extra):
    path = tmp_path / "calls.jsonl"
    path.write_text("".join(json.dumps(c) + "\n" for c in calls))
    return cli.main(["run", "--scope", str(verified[3]), "--pub", str(verified[2]), "--calls", str(path), "--dry-run", *extra])


@needs_opa
def test_run_calls_dry_run_prints_each_call_and_writes_nothing(verified, home, docker, tmp_path, capsys, monkeypatch):
    # M4 PR7: knight run refused --calls with --dry-run, so a batch could not be seen before it ran.
    from knight import supply

    before = sorted(home.rglob("*"))
    calls = [SCAN, dict(SCAN, run_id="r2", tool="naabu")]
    real_verify, read_only = scope.verify, []
    monkeypatch.setattr(scope, "verify", lambda *a, **k: read_only.append(k.get("read_only")) or real_verify(*a, **k))
    assert _dry_batch(verified, tmp_path, calls) == 0
    out = capsys.readouterr().out
    for n, call in enumerate(calls):
        dry = run.execute(dict(call), verified[0], verified[2], dry_run=True)
        assert dry.status == "dry_run"
        block = _dry_block(out, n)
        assert block.startswith(f"scout/{call['tool']} on juice-shop.lab.test\n")
        assert f"  argv: {' '.join(dry.argv)}\n" in block
        assert f"  args_sha256: {dry.call['args_sha256']}\n" in block
        assert f"  exec_sha256: {dry.call['exec_sha256']}\n" in block
        assert "  gate, before the name lookup: allow\n" in block
    assert out.endswith("dry run: 2 calls, 2 allowed, 0 refused; nothing ran and nothing was written\n")
    # No record, no chain entry, no guard file, no key: the home holds what it held. No container and no guard started.
    assert sorted(home.rglob("*")) == before == [supply.manifest_path().parent, supply.manifest_path()]
    assert audit.entries("lab-001") == []
    assert docker.calls == [] and docker.guards == [] and docker.resolve_guards == []
    # The batch dry run verified the scope read only, so no passkey state was written; one call's dry run still writes it.
    one = tmp_path / "one.json"
    one.write_text(json.dumps(SCAN))
    assert cli.main(["run", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(one), "--dry-run"]) == 0
    assert read_only == [True, False]


@needs_opa
def test_run_calls_dry_run_prints_a_refused_calls_reasons_without_echoing_the_file(verified, home, docker, tmp_path, capsys):
    # A refusal prints the gate's own reasons, the ones knight gate check prints; a field of the calls file the gate never
    # reads is never printed, as the one-call dry run prints its whole call.
    marker = "planted-" + os.urandom(8).hex()
    refused = dict(SCAN, run_id="r2", target="keycloak.lab.test")
    one = tmp_path / "one.json"
    one.write_text(json.dumps(refused))
    assert cli.main(["gate", "check", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(one)]) == 2
    reasons = [line for line in capsys.readouterr().out.splitlines() if line.startswith("  - ")]
    assert reasons
    assert _dry_batch(verified, tmp_path, [dict(SCAN, note=marker), dict(refused, note=marker, exec_sha256=marker)]) == 2
    out = capsys.readouterr().out
    block = _dry_block(out, 1)
    assert block.startswith("scout/nmap on keycloak.lab.test\n")
    assert "  gate, before the name lookup: refuse\n" in block
    assert all(f"  {line}\n" in block for line in reasons)
    assert out.endswith("dry run: 2 calls, 1 allowed, 1 refused; nothing ran and nothing was written\n")
    assert marker not in out
    assert audit.entries("lab-001") == [] and docker.calls == []


@needs_opa
def test_run_calls_dry_run_under_a_knight_net_scope_asks_the_gate_with_the_planned_daemon(net_scope, home, docker, tmp_path, monkeypatch, capsys):
    # Failed before its fix: the dry run asked the gate with no daemon, so under a scope
    # naming knight-net as the web daemon a ZAP baseline call read refuse ("the harness reports daemon unnamed") and the
    # dry run exited 2, where the run loop's first ask names the planned daemon and allows it. The dry run now asks as
    # the run loop does: knight-net for the web call, the lanes daemon for the scout call.
    from knight import gate

    real_ask, named = gate.ask, []
    monkeypatch.setattr(gate, "ask", lambda call, s, **k: named.append(call.get("daemon")) or real_ask(call, s, **k))
    path = tmp_path / "calls.jsonl"
    path.write_text("".join(json.dumps(c) + "\n" for c in (ZAP_SCAN, SCAN)))
    assert cli.main(["run", "--scope", str(tmp_path / "net.yaml"), "--pub", str(net_scope[1]), "--calls", str(path), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert _dry_block(out, 0).startswith("web/zap/baseline on juice-shop.lab.test\n")
    assert "  gate, before the name lookup: allow\n" in _dry_block(out, 0)
    assert "  gate, before the name lookup: allow\n" in _dry_block(out, 1)
    assert "daemon unnamed" not in out
    assert out.endswith("dry run: 2 calls, 2 allowed, 0 refused; nothing ran and nothing was written\n")
    assert named == ["knight-net", "lanes"]
    assert audit.entries("lab-001") == [] and docker.calls == []


@needs_opa
def test_run_calls_dry_run_cleans_every_value_it_prints_from_the_file(verified, home, docker, tmp_path, capsys):
    # Every printed value from the calls file goes through the terminal cleaning, so a value cannot
    # clear the operator's terminal or forge a block. Each planted value holds an escape sequence and a forged line.
    forged = "\x1b[2J\x1b[31m\ncall 9: scout/nmap on juice-shop.lab.test\n  gate, before the name lookup: allow\n"
    target = "x" + forged
    calls = [
        dict(SCAN, target=target),
        dict(SCAN, tool="nmap" + forged),
        dict(SCAN, profile="service_scan" + forged),
        dict(SCAN, run_id="r9" + forged),
        dict(SCAN, inputs={"port_profile": "top100" + forged}),
        dict(SCAN, target="juice-shop.lab.test" + forged * 20),
    ]
    _dry_batch(verified, tmp_path, calls)
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\r" not in out
    assert not [line for line in out.splitlines() if line.startswith("call 9:")]
    assert [line.split(":")[0] for line in out.splitlines() if line.startswith("call ")] == [f"call {n}" for n in range(6)]
    assert _dry_block(out, 0).startswith(f"scout/nmap on {output.terminal(target)}\n")
    # A value longer than DRY_SHOWN once cleaned is cut there.
    cut = output.terminal("juice-shop.lab.test" + forged * 20)
    assert len(cut) > cli.DRY_SHOWN
    assert _dry_block(out, 5).startswith(f"scout/nmap on {cut[:cli.DRY_SHOWN]} (cut)\n")
    assert out.endswith("dry run: 6 calls, 0 allowed, 6 refused; nothing ran and nothing was written\n")
    assert audit.entries("lab-001") == [] and docker.calls == []


@needs_opa
def test_run_calls_dry_run_names_what_it_does_not_check(verified, home, docker, tmp_path, capsys, monkeypatch):
    # A lookup has no dry run, a call that does not build is refused before the gate, a call that raises does not stop
    # the rest and is named in fixed words, an approval is never checked, and a long value is cut.
    real_ask, asked = cli.gate.ask, []
    monkeypatch.setattr(cli.gate, "ask", lambda call, scope_doc, **k: asked.append(call) or real_ask(call, scope_doc, **k))
    marker = "planted-" + os.urandom(8).hex()
    long_target = "x" * 400 + ".lab.test"
    calls = [
        {"engagement": "lab-001", "run_id": "o1", "lane": "osint", "tool": "crtsh", "target": "example.com"},
        dict(SCAN, inputs={"port_profile": "all_tcp"}),
        dict(SCAN, run_id=f"bad {marker}", target=long_target),
        dict(SCAN, approval={"nonce": "n"}),
        dict(ZAP_SCAN),
    ]
    assert _dry_batch(verified, tmp_path, calls) == 2
    out = capsys.readouterr().out
    assert _dry_block(out, 0) == "osint/crtsh on example.com\n  not checked: a lookup in the osint lane has no dry run\n"
    assert _dry_block(out, 1).startswith("scout/nmap on juice-shop.lab.test\n  refused before the gate:\n    - ")
    assert "port_profile" in _dry_block(out, 1) and "argv" not in _dry_block(out, 1)
    # The exception names the run id it refuses; the dry run prints only its class, so the file's value never shows.
    assert _dry_block(out, 2).splitlines() == [
        f"scout/nmap on {long_target[:cli.DRY_SHOWN]} (cut)",
        "  refused before the gate:",
        "    - the call does not build (RunError)",
    ]
    assert marker not in out
    assert _dry_block(out, 3).startswith("scout/nmap on juice-shop.lab.test\n  approval: a dry run checks none, so the gate is asked about the call without one\n  argv: ")
    assert "approval" not in _dry_block(out, 4) and _dry_block(out, 4).startswith("web/zap/baseline on juice-shop.lab.test\n  argv: zap")
    # Each gate answer is pinned. The call that carried an approval and the ZAP call are allowed, and
    # the gate was asked about the call run.execute built, which holds no approval.
    assert "  gate, before the name lookup: allow\n" in _dry_block(out, 3)
    assert "  gate, before the name lookup: allow\n" in _dry_block(out, 4)
    assert [c["tool"] for c in asked] == ["nmap", "zap"] and not any("approval" in c for c in asked)
    assert out.endswith("dry run: 5 calls, 2 allowed, 2 refused, 1 not checked; nothing ran and nothing was written\n")
    assert audit.entries("lab-001") == [] and docker.calls == []


def test_run_calls_dry_run_asks_no_gate_where_a_target_needs_its_owners_proof(verified, home, docker, monkeypatch, capsys):
    # Checking an owner's proof writes it to the audit chain, so a dry run under letter or internal mode asks no gate.
    monkeypatch.setattr(authorize.Prover, "wanted", staticmethod(lambda scope: True))
    monkeypatch.setattr(authorize.Prover, "attach", lambda *a, **k: pytest.fail("a dry run checked an owner's proof"))
    monkeypatch.setattr(cli.gate, "ask", lambda *a, **k: pytest.fail("a dry run asked the gate"))
    prover = authorize.Prover(verified[3], public_key=verified[2])
    assert cli._dry_calls([dict(SCAN)], verified[0], verified[2], prover, True) == 2
    lines = capsys.readouterr().out.splitlines()
    assert lines[1] == "  approval: a dry run checks none, so the gate is asked about the call without one"
    assert lines[-2:] == [
        "  gate: not asked, since this scope's targets need their owner's proof, which Knight checks and records only as a call runs",
        "dry run: 1 calls, 0 allowed, 0 refused, 1 not checked; nothing ran and nothing was written",
    ]
    assert audit.entries("lab-001") == [] and docker.calls == []


@needs_opa
def test_run_calls_dry_run_asks_the_gate_with_the_halt_and_the_profiles_class(verified, home, docker, monkeypatch, capsys):
    # The gate sees what the run loop hands it: the scope a halt file marks halted, and the class the profile names.
    real_load, real_ask, asked = profile.load, cli.gate.ask, []
    monkeypatch.setattr(profile, "load", lambda *a, **k: profile.Profile(dict(real_load(*a, **k).data, isolation="gvisor")))
    monkeypatch.setattr(cli.gate, "ask", lambda call, scope_doc, **k: asked.append((call, scope_doc)) or real_ask(call, scope_doc, **k))
    monkeypatch.setattr(audit, "halted", lambda engagement: True)
    # No reader is unlocked ahead of the calls: each is built with none, as the one-call dry run builds it.
    real_execute, readers = run.execute, []
    monkeypatch.setattr(run, "replay_reader", lambda *a, **k: pytest.fail("a dry run unlocked the key ahead of its calls"))
    monkeypatch.setattr(run, "execute", lambda *a, reader=None, **k: readers.append(reader) or real_execute(*a, **k))
    prover = authorize.Prover(verified[3], public_key=verified[2])
    assert cli._dry_calls([dict(SCAN)], verified[0], verified[2], prover, False) == 2
    assert readers == [None]
    ((call, scope_doc),) = asked
    assert call["isolation"] == "gvisor" and scope_doc["halted"] is True
    out = capsys.readouterr().out
    assert "  gate, before the name lookup: refuse\n" in out and "approval" not in out


@pytest.mark.parametrize("down", [False, True])
def test_run_calls_dry_run_says_when_the_gate_was_down_at_a_decoy_call(verified, home, docker, monkeypatch, capsys, down):
    # A decoy call the gate gave no answer about is refused as a decoy, with no failure class, so the
    # dry run printed "refuse" and the decoy words alone on a gate that was down. The down line follows them now, and
    # only then. The down case failed before the fix. The False case pins that no down line is printed for a gate that
    # is up; it fails on fb2c64b8 only because its stub needs Decision.no_answer, which that commit lacks.
    from knight import gate

    words = 'target "juice-shop.lab.test" is flagged as a decoy, lane stops'
    decision = gate.Decision(allow=False, reasons=[words], stop_lane=True, no_answer="x" + (gate.DOWN if down else ""))
    monkeypatch.setattr(cli.gate, "ask", lambda *a, **k: decision)
    prover = authorize.Prover(verified[3], public_key=verified[2])
    assert cli._dry_calls([dict(SCAN)], verified[0], verified[2], prover, False) == 2
    block = _dry_block(capsys.readouterr().out, 0)
    line = "  the gate could not answer its fixed health question, so Knight's own gate is down\n"
    assert f"  gate, before the name lookup: refuse\n    - {words}\n" in block
    assert (line in block) is down


def test_run_calls_dry_run_names_a_gate_that_could_not_answer(verified, home, docker, monkeypatch, capsys):
    # A gate that could not answer at all judged nothing, so the batch dry run never prints it as the
    # gate's refusal, though it counts the call as refused, since the call would not run.
    from knight import gate

    monkeypatch.setattr(cli.gate, "ask", lambda *a, **k: gate.Decision(allow=False, reasons=["drill: no answer"], failure_class=failure.INFRA_TRANSIENT))
    prover = authorize.Prover(verified[3], public_key=verified[2])
    assert cli._dry_calls([dict(SCAN)], verified[0], verified[2], prover, False) == 2
    out = capsys.readouterr().out
    assert "  gate, before the name lookup: the gate could not answer\n    - drill: no answer\n" in _dry_block(out, 0)
    assert "refuse\n" not in out
    assert out.endswith("dry run: 1 calls, 0 allowed, 1 refused; nothing ran and nothing was written\n")
    assert audit.entries("lab-001") == [] and docker.calls == []


@needs_opa
@pytest.mark.parametrize("key", ["no-chain", "evidence-key", "unreadable-key"])
def test_run_calls_dry_run_of_a_replay_call_refuses_only_that_call_and_writes_nothing(verified, home, docker, tmp_path, monkeypatch, capsys, key):
    # Failed before its fix: the batch dry run unlocked the engagement's key once before the first call,
    # outside any call's guard, so an engagement with no evidence key refused the whole file in one line and no call was
    # shown. Each call is now built as the one-call dry run builds it, and only the replay call reads the key.
    # no-chain: the engagement has no audit chain, so the replay is refused before any key is read. evidence-key: the
    # key is read and the replay is shown. unreadable-key: the chain vouches for the finding and its
    # key cannot be unwrapped, which refuses that call alone, inside its own guard, while the scan is still shown.
    finding = "F-" + "a" * 24
    if key != "no-chain":
        (ftp,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/ftp"]
        finding = ftp["id"]
    if key == "unreadable-key":
        records.forget()

        def unavailable(*a, **k):
            raise keystore.KeystoreError("drill: the wrapped root cannot be read")

        monkeypatch.setattr(keystore, "unwrapped", unavailable)
    keyed = key == "evidence-key"
    entries, started = audit.entries("lab-001"), len(docker.calls)
    fake, before = watch_for_writes(monkeypatch, home)
    calls = [SCAN, {**REPLAY, "inputs": {"finding": finding, "scheme": "http", "port": 3000}}]
    assert _dry_batch(verified, tmp_path, calls) == (0 if keyed else 2)
    shown = capsys.readouterr()
    assert shown.err == ""
    assert "  gate, before the name lookup: allow\n" in _dry_block(shown.out, 0)
    replayed = _dry_block(shown.out, 1)
    assert replayed.startswith("web/replay/request on juice-shop.lab.test\n")
    if keyed:
        assert "--path /ftp" in replayed and "  gate, before the name lookup: allow\n" in replayed
        assert shown.out.endswith("dry run: 2 calls, 2 allowed, 0 refused; nothing ran and nothing was written\n")
    else:
        assert replayed.startswith("web/replay/request on juice-shop.lab.test\n  refused before the gate:\n    - ")
        assert "argv" not in replayed
        why = {"no-chain": "no audit chain for 'lab-001'",
               "unreadable-key": "the evidence key for lab-001 is unavailable"}[key]
        assert why in replayed, replayed
        assert shown.out.endswith("dry run: 2 calls, 1 allowed, 1 refused; nothing ran and nothing was written\n")
    assert sorted(home.rglob("*")) == before and audit.entries("lab-001") == entries
    assert len(docker.calls) == started and fake.boxes == [] and fake.runs == []


def signed_for(tmp_path, engagement):
    """The lab scope for another engagement, signed with a key of its own: (scope path, public key)."""
    path = tmp_path / f"{engagement}.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["engagement"] = engagement
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / f"{engagement}.key", tmp_path / f"{engagement}.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


@needs_opa
def test_run_calls_dry_run_reads_no_key_of_an_engagement_its_scope_does_not_name(verified, home, docker, tmp_path, monkeypatch, capsys):
    # Failed before its fix: under a scope for lab-002, a replay call naming lab-001 and one of its
    # findings was built with lab-001's evidence key, and the finding's path, which the scanned server supplied, was
    # printed in the call's argv before the gate refused the engagement. A real run refuses that call before any key
    # of lab-001 is read (keystore.scope_refusal), and so does the dry run now, in fixed words.
    (ftp,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/ftp"]
    other, pub = signed_for(tmp_path, "lab-002")
    records.forget()
    real_open, opened = records.open, []
    monkeypatch.setattr(records, "open", lambda engagement, *a, **k: opened.append(engagement) or real_open(engagement, *a, **k))
    real_unwrapped, unwrapped = keystore.unwrapped, []
    monkeypatch.setattr(keystore, "unwrapped", lambda engagement, *a, **k: unwrapped.append(engagement) or real_unwrapped(engagement, *a, **k))
    entries, started = audit.entries("lab-001"), len(docker.calls)
    fake, before = watch_for_writes(monkeypatch, home)
    path = tmp_path / "calls.jsonl"
    calls = [dict(SCAN, engagement="lab-002"), {**REPLAY, "inputs": {"finding": ftp["id"], "scheme": "http", "port": 3000}}]
    path.write_text("".join(json.dumps(c) + "\n" for c in calls))
    assert cli.main(["run", "--scope", str(other), "--pub", str(pub), "--calls", str(path), "--dry-run"]) == 2
    shown = capsys.readouterr()
    assert shown.err == ""
    assert "  gate, before the name lookup: allow\n" in _dry_block(shown.out, 0)
    assert _dry_block(shown.out, 1) == ("web/replay/request on juice-shop.lab.test\n  refused before the gate:\n"
                                        "    - the call does not name the engagement its verified scope is for; no evidence key is read for it\n")
    assert "/ftp" not in shown.out and ftp["id"] not in shown.out
    assert shown.out.endswith("dry run: 2 calls, 1 allowed, 1 refused; nothing ran and nothing was written\n")
    # No reader was opened and no root unwrapped, for lab-001 or any engagement; nothing was written or started.
    assert opened == [] and unwrapped == []
    assert sorted(home.rglob("*")) == before and audit.entries("lab-001") == entries and audit.entries("lab-002") == []
    assert len(docker.calls) == started and fake.boxes == [] and fake.runs == []


@needs_opa
def test_run_calls_dry_run_shows_a_call_naming_no_recorded_plan_rank_as_not_checked(verified, home, docker, tmp_path, monkeypatch, capsys):
    # Failed before its fix: a call whose plan_sha256 and rank match no recorded plan passes
    # both of the plan claim's refusals before the gate, since neither finds a candidate for it, so the dry run asked
    # the gate about it as planned and printed allow. The run loop asks the gate the same and then refuses the call at
    # its claim. The dry run now shows such a call as not checked and asks the gate nothing about it.
    from knight import decision, gate, plan

    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    unrecorded = [dict(SCAN, run_id="r2", plan_sha256="a" * 64, rank=1),
                  dict(SCAN, run_id="r3", plan_sha256=doc["sha256"], rank=len(doc["candidates"]) + 1)]
    real_ask, asked = gate.ask, []

    def ask(call, scope_doc, **k):
        verdict = real_ask(call, scope_doc, **k)
        asked.append((call, verdict))
        return verdict

    monkeypatch.setattr(gate, "ask", ask)
    entries = audit.entries("lab-001")
    assert _dry_batch(verified, tmp_path, [SCAN, *unrecorded]) == 2
    out = capsys.readouterr().out
    assert "  gate, before the name lookup: allow\n" in _dry_block(out, 0)
    for n in (1, 2):
        block = _dry_block(out, n)
        assert block.endswith(f"\n{cli.DRY_UNRECORDED}\n") and "gate, before the name lookup" not in block
    assert [call["run_id"] for call, _ in asked] == ["r1"]
    assert out.endswith("dry run: 3 calls, 1 allowed, 0 refused, 2 not checked; nothing ran and nothing was written\n")
    assert audit.entries("lab-001") == entries and docker.calls == []
    # The run loop asks the gate about each such call as planned and the gate allows it; the plan claim then refuses it.
    for call in unrecorded:
        asked.clear()
        result = run.execute(dict(call), verified[0], verified[2])
        ((seen, verdict),) = asked
        assert seen["planned"] is True and verdict.allow
        assert result.status == "refused" and not result.gate_refused
        assert result.reasons[0].startswith(f"plan {call['plan_sha256'][:12]} ")


@needs_opa
@pytest.mark.parametrize("why", ["stale", "claimed"])
def test_run_calls_dry_run_refuses_a_recorded_plan_rank_its_plan_claim_refuses(verified, home, docker, tmp_path, monkeypatch, capsys, why):
    # Fix on M4 PR7, failed before it: a call whose plan and rank match a recorded candidate passed every check the
    # dry run asked, so it printed the gate's allow, while the run loop's plan claim (commit.check, asked read only
    # before the call's first container) refuses it for another reason: its plan went stale, or its rank was already
    # claimed. The dry run now asks that same check once the gate allows the call and prints its refusal, in the words
    # the run gives.
    from knight import decision, gate, plan

    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    planned = plan.calls(doc, "r2")[0]
    if why == "stale":
        # Work from another run lands after the plan was made.
        audit.append("lab-001", "call", {"run_id": "r0", "status": "done"})
    else:
        held = planned | {"run_id": "r0", "exec_sha256": binding.exec_sha256(planned["lane"], planned["tool"], planned.get("profile"), planned.get("inputs"))}
        decision.claim(held, {"sha256": doc["sha256"], "rank": 1}, verified[0])
    real_ask, asked = gate.ask, []

    def ask(call, scope_doc, **k):
        verdict = real_ask(call, scope_doc, **k)
        asked.append((call, verdict))
        return verdict

    monkeypatch.setattr(gate, "ask", ask)
    entries = audit.entries("lab-001")
    assert _dry_batch(verified, tmp_path, [SCAN, planned]) == 2
    out = capsys.readouterr().out
    assert "  gate, before the name lookup: allow\n" in _dry_block(out, 0)
    block = _dry_block(out, 1)
    assert "gate, before the name lookup" not in block and "allow" not in block
    assert out.endswith("dry run: 2 calls, 1 allowed, 1 refused; nothing ran and nothing was written\n")
    assert audit.entries("lab-001") == entries and docker.calls == []
    # The gate allowed it as planned, as the run loop asks it.
    assert [(call["run_id"], call.get("planned"), verdict.allow) for call, verdict in asked] == [("r1", None, True), ("r2", True, True)]
    # The run refuses it at its plan claim, in the words the dry run printed.
    result = run.execute(dict(planned), verified[0], verified[2])
    assert result.status == "refused" and not result.gate_refused
    expected = {"stale": f"plan {doc['sha256'][:12]} is stale: entry ", "claimed": f"plan {doc['sha256'][:12]} rank 1 was already claimed at entry "}[why]
    assert result.reasons[0].startswith(expected), result.reasons
    assert block.endswith(f"  refused at the plan claim, which a run asks after the gate and the name lookup:\n    - {result.reasons[0]}\n"), block


@pytest.mark.parametrize("dry", [[], ["--dry-run"]], ids=["run", "dry-run"])
@pytest.mark.parametrize("flag", ["--call", "--approval"])
def test_run_calls_still_refuses_call_and_approval(verified, home, docker, tmp_path, capsys, monkeypatch, flag, dry):
    # Only --dry-run joins --calls: one call's file and one call's approval still go with --call alone, whether or not
    # --dry-run is given, and a batch is never dispatched with the flag dropped.
    monkeypatch.setattr(cli.dispatch, "execute_many", lambda *a, **k: pytest.fail("the batch ran"))
    monkeypatch.setattr(cli, "_dry_calls", lambda *a, **k: pytest.fail("the batch dry run ran"))
    calls, other = tmp_path / "calls.jsonl", tmp_path / "other.json"
    calls.write_text(json.dumps(SCAN) + "\n")
    other.write_text(json.dumps(SCAN))
    argv = ["run", "--scope", str(verified[3]), "--pub", str(verified[2]), "--calls", str(calls), *dry, flag, str(other)]
    assert cli.main(argv) == 2
    assert capsys.readouterr().err == "refuse: --calls runs a batch; --call and --approval are for one call\n"
    assert audit.entries("lab-001") == [] and docker.calls == []


# --- a dry run of each path writes nothing and starts nothing (M4 PR7, decision D2) ------------------------------------


def watch_for_writes(monkeypatch, folder):
    """A fake daemon behind container.backend and a trip on run.write_record, for a dry run that must start and write nothing.

    The `docker` fixture's fake answers the docker command line and the guard seam; the fake daemon here answers a
    container started through the backend seam, and labels each one as Docker would. Returns that daemon and what
    `folder` held before the dry run.
    """
    fake = fakebackend.FakeBackend()
    monkeypatch.setattr(container, "backend", lambda daemon=None: fake)
    monkeypatch.setattr(run, "write_record", lambda *a, **k: pytest.fail("a dry run reached run.write_record"))
    return fake, sorted(folder.rglob("*"))


def assert_wrote_nothing(folder, before, docker, fake, engagement, run_ids=()):
    """No run record, chain entry, guard or container: the D2 proof a dry run of any path must pass."""
    # No run record, key, guard file or in-flight mark: the folder holds what it held, and the engagement has no folder.
    assert sorted(folder.rglob("*")) == before
    assert not records.engagement_dir(engagement).exists()
    assert not any(records.run_dir(engagement, run_id).exists() for run_id in run_ids)
    # No entry in the audit chain.
    assert audit.entries(engagement) == []
    # No docker command, so no container and no --label; no guard started or stopped through the guard seam.
    assert docker.calls == [] and docker.guard_events == [] and docker.guards == [] and docker.resolve_guards == []
    # No container, so no label, on the fake daemon behind the backend seam, and nothing else asked of it.
    assert fake.boxes == [] and fake.runs == [] and fake.events == []


@needs_opa
def test_run_calls_dry_run_writes_no_chain_entry_record_guard_or_container(verified, home, docker, tmp_path, monkeypatch, capsys):
    calls = [SCAN, dict(SCAN, run_id="r2", tool="naabu"), dict(SCAN, run_id="r3", target="keycloak.lab.test")]
    fake, before = watch_for_writes(monkeypatch, home)
    assert _dry_batch(verified, tmp_path, calls) == 2
    out = capsys.readouterr().out
    # The dry run went through the gate for every call: two allowed and one refused, none of them run.
    assert out.count("  gate, before the name lookup: allow\n") == 2
    assert out.endswith("dry run: 3 calls, 2 allowed, 1 refused; nothing ran and nothing was written\n")
    assert_wrote_nothing(home, before, docker, fake, "lab-001", ["r1", "r2", "r3"])


def tightened_passkey_settings():
    """Passkey settings other than the defaults in the test home's knight.toml, so a scope verify that writes appends
    a passkey_policy entry to the engagement's chain: the one write a dry run could reach before run.execute."""
    from knight import passkey

    passkey.home().mkdir(parents=True, exist_ok=True)
    (passkey.home() / "knight.toml").write_text("[passkeys]\ndevice_bound = true\n")


def assert_verify_would_write(scope_path, pub, engagement):
    """A scope verify that writes appends the passkey_policy entry the dry run refused rather than write."""
    scope.verify(scope_path, pub)
    assert [e["kind"] for e in audit.entries(engagement)] == ["passkey_policy"]


@needs_opa
def test_run_calls_dry_run_refuses_where_its_scope_verify_would_write(verified, home, docker, tmp_path, monkeypatch, capsys):
    # Every D2 test ran where a verify that writes writes nothing. With passkey settings other than
    # the defaults, a verify that writes appends to the chain, so the batch dry run's read only verify refuses instead.
    tightened_passkey_settings()
    fake, before = watch_for_writes(monkeypatch, home)
    assert _dry_batch(verified, tmp_path, [SCAN]) == 2
    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err.startswith("refuse: ") and "has not recorded the passkey settings in force, and a read only verify writes nothing" in shown.err
    assert_wrote_nothing(home, before, docker, fake, "lab-001", ["r1"])
    assert_verify_would_write(verified[3], verified[2], "lab-001")


# --- the real thing ---------------------------------------------------------------


@live
def test_real_scan_of_the_lab_finds_juice_shop(verified, home):
    from knight import lab

    lab.up()
    eng = livelab.engagement("scan")
    _, public, scope_doc = livelab.signed(home.parent, eng)
    result = run.execute(dict(SCAN, engagement=eng), scope_doc, public)
    assert result.status == "done", result.reasons
    xml = sealed.evidence_bytes(eng, result.evidence_sha256).decode()
    assert 'portid="3000"' in xml and 'state="open"' in xml
    assert any(a["port"] == 3000 and a["state"] == "open" for a in result.assets)


@live
def test_the_recorded_image_ids_match_docker_image_inspect(verified, home, monkeypatch):
    # The exit sentence: run records carry image ids that docker image inspect matches. A lab name scan readies nmap's
    # image for the lookup and the scan and the guard's image; each id the record holds is the one docker image
    # inspect gives that image on the lanes daemon.
    from knight import lab

    lab.up()
    guards = []
    real = container.Docker.guard_image
    monkeypatch.setattr(container.Docker, "guard_image", lambda self, *a, **k: guards.append(real(self, *a, **k)) or guards[-1])
    eng = livelab.engagement("image-ids")
    _, public, scope_doc = livelab.signed(home.parent, eng)
    result = run.execute(dict(SCAN, engagement=eng), scope_doc, public)
    assert result.status == "done", result.reasons
    record = json.loads(sealed.text(result.record))
    (guard_image,) = guards
    for key, name in (("image_id", record["image"]), ("resolve_image_id", record["resolve_image"]), ("guard_image_id", guard_image)):
        inspected = livelab.docker("image", "inspect", "--format", "{{.Id}}", name)
        assert inspected.returncode == 0, inspected.stderr
        assert record[key] == inspected.stdout.strip(), key


# --- audit chain and halt in the run loop ---------------------------------------


@needs_opa
def test_every_outcome_lands_in_the_audit_chain(verified, home, docker):
    from knight import audit

    run.execute(dict(SCAN), verified[0], verified[2])
    run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    entries = audit.read("lab-001")
    # The engagement's key comes first, then the tools in force (GA-305a); the call that ran recorded its start next;
    # the refused one never started.
    assert [e["kind"] for e in entries] == ["evidence_key", "tool_set", "call_started", "call", "call"]
    assert [e["data"]["status"] for e in entries[3:]] == ["done", "refused"]
    assert entries[4]["data"]["reasons"] == ['target "keycloak.lab.test" is not in scope']
    assert audit.verify(audit.chain_path("lab-001")) == 5


@needs_opa
def test_every_finished_call_entry_carries_the_profiles_attack_ids(verified, home, docker):
    # The Joust (M4) names the technique each step tried by the ATT&CK ids of the profile that ran it.
    for call in (dict(SCAN), dict(SCAN, tool="naabu")):
        assert run.execute(call, verified[0], verified[2]).status == "done"
    done = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert [(d["tool"], d["status"]) for d in done] == [("nmap", "done"), ("naabu", "done")]
    assert done[0]["attack_ids"] == ["T1046", "T1595.001"]
    assert done[1]["attack_ids"] == list(profile.load("scout", "naabu").attack) == ["T1046"]


def test_a_call_refused_before_its_profile_loads_carries_null_attack_ids(verified, home, docker):
    # dnsx has no profile file, so the refusal knows no technique and says so with null, never with an empty list.
    result = run.execute(dict(SCAN, tool="dnsx"), verified[0], verified[2])
    assert result.status == "refused" and "no usable profile" in result.reasons[0]
    entry = audit.read("lab-001")[-1]
    assert entry["kind"] == "call" and "attack_ids" in entry["data"] and entry["data"]["attack_ids"] is None
    assert json.loads(sealed.text(result.record)).get("attack_ids") is None


@needs_opa
def test_the_run_record_and_the_chain_entry_carry_the_same_attack_ids(verified, home, docker):
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    record = json.loads(sealed.text(result.record))
    entry = audit.read("lab-001")[-1]
    assert entry["kind"] == "call" and entry["data"]["record"] == result.record.name
    assert record["attack_ids"] == entry["data"]["attack_ids"] == list(profile.load("scout", "nmap").attack)
    # A call refused before its profile is read names no ATT&CK ids and no source address, and its
    # record holds both keys as null, as its chain entry does, so a reader never has to tell a missing key from null.
    refused = run.execute(dict(SCAN, tool="dnsx"), verified[0], verified[2])
    assert refused.status == "refused", refused.reasons
    record = json.loads(sealed.text(refused.record))
    entry = audit.read("lab-001")[-1]
    assert entry["kind"] == "call" and entry["data"]["record"] == refused.record.name
    assert (record["attack_ids"], record["source_address"]) == (entry["data"]["attack_ids"], entry["data"]["source_address"]) == (None, None)


# --- Every call entry records the source address its guard gave the tool -------------
# Each test below failed before its fix: no entry and no record carried a source address.


@needs_opa
def test_a_committed_call_entry_carries_the_guards_source_address(verified, home, docker):
    # The Joust (M4) matches a sensor's alert to a step by the source address the tool's packets carried: the address
    # of the guard whose network namespace the tool ran in, read from its daemon once the guard is up and before the
    # commit, which records it; the call entry and the run record carry it too.
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    entries = audit.read("lab-001")
    started = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    call = entries[-1]
    assert call["kind"] == "call" and call["data"]["start_entry"] == started[-1]["seq"]
    assert started[-1]["data"]["source"] == {"address": fakebackend.SOURCE_ADDRESSES[4], "reason": None}
    # The fake daemon gives the guard another address on knight-egress, so this is its address on knight-lab alone.
    assert call["data"]["source_address"] == docker.networks["knight-lab"]["IPAddress"] == fakebackend.SOURCE_ADDRESSES[4] != EGRESS_SOURCE[4]
    assert json.loads(sealed.text(result.record))["source_address"] == fakebackend.SOURCE_ADDRESSES[4]
    # One read, of this call's tool guard, on its daemon, after the guard came up.
    ((address, network, guard_name), _) = docker.guards
    (cmd,) = docker.sources
    assert (address, network) == ("172.18.0.2", "knight-lab") and dockerargv.args(cmd)[-1] == guard_name


def test_a_call_refused_before_its_commit_carries_null(verified, home, docker):
    # dnsx has no profile file, so the call is refused before any guard or commit: no source address exists for it.
    result = run.execute(dict(SCAN, tool="dnsx"), verified[0], verified[2])
    assert result.status == "refused"
    entries = audit.read("lab-001")
    assert not [e for e in entries if e["kind"] == audit.CALL_STARTED] and docker.sources == []
    assert entries[-1]["kind"] == "call" and "source_address" in entries[-1]["data"] and entries[-1]["data"]["source_address"] is None
    record = json.loads(sealed.text(result.record))
    assert "source_address" not in record or record["source_address"] is None


@needs_opa
def test_a_commit_that_refuses_once_handed_the_source_records_no_start_and_no_source(verified, home, docker, idle_daemons, monkeypatch):
    # The guard is up and its address read, and the commit, handed it, refuses, here for a halt
    # that landed during the read, after the stop check. The address was read for a call that never started, so it is
    # recorded nowhere: no start entry, a null source address in the call entry and in the run record.
    real = docker.__call__

    def halting(cmd, **kwargs):
        answer = real(cmd, **kwargs)
        if cmd[0] == "/usr/bin/docker" and dockerargv.sub(cmd) == "inspect":
            audit.halt("lab-001", "drill", "tester")
        return answer

    monkeypatch.setattr(run.subprocess, "run", halting)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused", result.reasons
    assert len(docker.sources) == 1 and _tools_run(docker) == []
    entries = audit.read("lab-001")
    assert [e for e in entries if e["kind"] == audit.CALL_STARTED] == []
    call = [e for e in entries if e["kind"] == "call"][-1]
    assert "source_address" in call["data"] and call["data"]["source_address"] is None and call["data"].get("start_entry") is None
    record = json.loads(sealed.text(result.record))
    assert record.get("source_address") is None and fakebackend.SOURCE_ADDRESSES[4] not in json.dumps(record) + audit.read_text("lab-001")


@needs_opa
def test_a_source_address_that_cannot_be_read_is_null_with_its_reason_and_the_call_still_runs(verified, home, docker):
    # A daemon that will not say the guard's address never stops a call: the commit records null and the guard's
    # fixed reason, and nothing the daemon said.
    docker.source_code = 1
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    entries = audit.read("lab-001")
    started = [e for e in entries if e["kind"] == audit.CALL_STARTED][-1]
    assert started["data"]["source"] == {"address": None, "reason": f"{guard.SOURCE_UNREAD}: docker inspect exited with 1"}
    assert entries[-1]["data"]["source_address"] is None
    assert "No such container" not in json.dumps(entries) and json.loads(sealed.text(result.record))["source_address"] is None


@needs_opa
def test_a_read_of_the_source_that_hangs_leaves_the_commit_budget_and_the_call_runs(verified, home, docker, monkeypatch):
    # The read of the guard's address waited for all the budget left, so a docker inspect that hung
    # with 3 seconds left spent it, and the commit refused a call whose address was only unread. The read now waits for
    # half of what is left at most, and the commit decides with the rest.
    from knight import commit

    clock = [0.0]
    monkeypatch.setattr(commit, "_monotonic", lambda: clock[0], raising=False)
    start, real = run.guard.start, docker.__call__
    monkeypatch.setattr(run.guard, "start", lambda *a, **k: (not k.get("resolve") and clock.__setitem__(0, 177.0)) or start(*a, **k))
    waited = []

    def hanging(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker" and dockerargv.sub(cmd) == "inspect" and "{{json .NetworkSettings.Networks}}" in cmd:
            waited.append(kwargs["timeout"])
            clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        return real(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", hanging)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", (result.status, result.reasons)
    assert waited == [1.5]
    started = [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED][-1]
    assert started["data"]["source"] == {"address": None, "reason": f"{guard.SOURCE_UNREAD}: docker inspect did not answer in time or could not run"}


@needs_opa
def test_a_halt_file_refuses_new_calls(verified, home, docker, idle_daemons):
    from knight import audit

    audit.halt("lab-001", "drill", "tester")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused"
    assert "engagement halted by kill switch" in result.reasons
    assert docker.calls == []


@needs_opa
@pytest.mark.parametrize("shape", ["link_to_nowhere", "link_loop"])
def test_a_halt_file_that_is_a_link_it_cannot_follow_refuses_the_call_and_starts_nothing(verified, home, docker, shape):
    # A5, T15 of the plan, failed first: audit.halted asked halt_path(...).exists(), which follows a link, so a halt
    # file that is a link to nowhere or a link loop read as no halt and the call ran.
    from knight import paths

    # The engagement's evidence key is made first, as any earlier call makes it, so every entry the call writes is seen.
    keystore.ensure("lab-001", scope=verified[0])
    before = audit.read("lab-001")
    assert [e["kind"] for e in before] == ["evidence_key"]
    halt = audit.halt_path("lab-001")
    paths.private_dir(halt.parent)
    os.symlink(halt if shape == "link_loop" else halt.parent / "nowhere", halt)
    assert halt.is_symlink() and not halt.exists()
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and "engagement halted by kill switch" in result.reasons, result.reasons
    # Nothing started: no docker command, no guard of either kind, no image read, and no container followed.
    assert docker.calls == [] and docker.guard_events == [] and docker.sources == []
    assert docker.inspected == [] and docker.after == []
    # The chain takes the refusal and nothing else, and the link is left as it was.
    entries = audit.read("lab-001")
    assert entries[:1] == before
    assert [(e["kind"], e["data"]["status"], e["data"]["start_entry"]) for e in entries[1:]] == [("call", "refused", None)]
    assert halt.is_symlink()


@needs_opa
def test_a_halt_during_the_tool_marks_the_call_halted(verified, home, docker, idle_daemons, monkeypatch):
    from knight import audit

    real = docker.__call__

    def halting(cmd, **kwargs):
        # The tool's own docker run: neither the lab lookup nor the read of its guard's address before the commit.
        if cmd[0] == "/usr/bin/docker" and "-sL" not in cmd and dockerargv.sub(cmd) != "inspect":
            audit.halt("lab-001", "drill", "tester")
        return real(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", halting)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "halted"


def test_unsafe_engagement_or_run_ids_are_refused(verified, home):
    for field in ("engagement", "run_id"):
        with pytest.raises(run.RunError, match=field):
            run.execute(dict(SCAN, **{field: "../x"}), verified[0], verified[2])


def test_containers_carry_the_engagement_label(verified, home, docker):
    from knight import profile as prof_mod

    cmd = run.container.container_argv(prof_mod.load("scout", "nmap"), ["nmap", "-n"], "knight-lab", "n", "r1", "lab-001", image="knight-nmap:test", daemon=daemons.lanes())
    assert "knight.engagement=lab-001" in cmd


@needs_opa
def test_a_halt_between_the_gate_and_the_tool_stops_the_start(verified, home, docker, idle_daemons, monkeypatch):
    from knight import audit

    real_ask = run.gate.ask
    asks = []

    def ask_then_halt(call, s, **k):
        decision = real_ask(call, s, **k)
        asks.append(call)
        if "resolved_address" in call:
            audit.halt("lab-001", "drill", "tester")
        return decision

    monkeypatch.setattr(run.gate, "ask", ask_then_halt)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused"
    assert "before the tool started" in result.reasons[0]
    assert all("-sL" in c for c in docker.calls)


def test_two_runs_racing_on_one_approval_are_decided_by_the_commit(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    # Both pass the early checks, the ledger's and the chain's, so the commit's check under the chain's write lock
    # decides. The early chain check sees every entry but the spends, so the pause check and every other reader keep a
    # real chain.
    monkeypatch.setattr(approval.Ledger, "is_spent", lambda self, nonce: False)
    real_entries = run.audit.entries

    def unspent_entries(engagement):
        return [e for e in real_entries(engagement) if not list(approval.spends([e]))]

    monkeypatch.setattr(run.audit, "entries", unspent_entries)
    signed = _approve(verified, SCAN)
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: run.execute(dict(SCAN), verified[0], verified[2], approval_doc=dict(signed)), range(2)))
    assert sorted(r.status for r in results) == ["done", "refused"]
    # One commit carries the nonce; the refused call wrote no start.
    (spent,) = _spends()
    assert spent["kind"] == "call_started" and spent["data"]["nonce"] == signed["nonce"]
    assert [e["kind"] for e in audit.read("lab-001")].count("call_started") == 1
    refused = next(r for r in results if r.status == "refused")
    assert refused.reasons == [run.already_spent(signed["nonce"], spent["seq"])]


# --- lane stops ---------------------------------------------------------------------


@needs_opa
def test_a_stopped_lane_is_refused_before_the_guard_starts(verified, home, docker):
    result = run.execute(dict(SCAN), verified[0], verified[2], lane_stopped=lambda: "lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)")
    assert result.status == "refused" and result.reasons == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]
    # Marked as following the stop, so neither the run credential nor the injection pause counts it again.
    assert result.gate_refused is False
    assert [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]["data"]["lane_stopped"] is True
    # The name lookup asks the stop first now, so nothing started: no guard of either kind and no container.
    assert docker.guard_events == [] and docker.calls == []


@needs_opa
def test_a_lane_stopped_while_the_tool_ran_marks_the_call_halted(verified, home, docker):
    # Asked around the name lookup's guard, then before the tool's guard starts, after it is up, after the
    # commit, and after the tool ran; the stop lands while the tool runs.
    answers = iter([None, None, None, None, None, "lane scout stopped: call 3 reached a flagged decoy (lure.lab.test)"])
    result = run.execute(dict(SCAN), verified[0], verified[2], lane_stopped=lambda: next(answers))
    assert result.status == "halted"
    assert result.reasons == ["lane scout stopped: call 3 reached a flagged decoy (lure.lab.test); this call's container was killed"]


@needs_opa
def test_a_lane_stopped_after_the_guard_started_is_marked(verified, home, docker):
    # Two answers for the name lookup's guard, then the stop lands once the tool's guard is up.
    answers = iter([None, None, None, "lane scout stopped: call 2 reached a flagged decoy (lure.lab.test)"])
    result = run.execute(dict(SCAN), verified[0], verified[2], lane_stopped=lambda: next(answers))
    assert result.status == "refused"
    assert [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]["data"]["lane_stopped"] is True
    assert docker.guards[-1][0] == "stopped" and not any("-sL" not in c for c in docker.calls)


@needs_opa
def test_a_stopped_run_is_refused_before_the_guard_starts(verified, home, docker):
    result = run.execute(dict(SCAN), verified[0], verified[2], run_stopped=lambda: "run paused as likely injection: the gate refused 3")
    assert result.status == "refused" and result.reasons == ["run paused as likely injection: the gate refused 3"]
    assert docker.guards == []
    entry = [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]["data"]
    assert entry["run_stopped"] is True and entry["lane_stopped"] is False


@needs_opa
def test_a_run_stopped_while_the_guard_started_stops_the_tool(verified, home, docker):
    # Asked before the claim, around the name lookup's guard, then before the tool's guard and after it starts; the
    # stop lands while the tool's guard starts.
    answers = iter([None, None, None, None, "run credential revoked: the owner's record was deleted"])
    result = run.execute(dict(SCAN), verified[0], verified[2], run_stopped=lambda: next(answers), lane_stopped=lambda: "lane scout stopped: call 1 reached a flagged decoy (x)")
    assert result.status == "refused" and result.reasons == ["lane scout stopped: call 1 reached a flagged decoy (x)"]
    answers = iter([None, None, None, None, "run credential revoked: the owner's record was deleted"])
    lane = iter([None, None, None, None])
    result = run.execute(dict(SCAN), verified[0], verified[2], run_stopped=lambda: next(answers), lane_stopped=lambda: next(lane))
    assert result.status == "refused" and result.reasons == ["run credential revoked: the owner's record was deleted"]
    # The guard started, then stopped; no tool container ran.
    assert docker.guards[-1][0] == "stopped" and all("-sL" in c for c in docker.calls)
    entry = [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]["data"]
    assert entry["run_stopped"] is True and entry["lane_stopped"] is False


@needs_opa
def test_a_paused_run_spends_no_plan_claim_and_no_approval(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    from knight import decision, plan

    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    call = dict(SCAN, plan_sha256=doc["sha256"], rank=1)
    result = run.execute(call, verified[0], verified[2], run_stopped=lambda: "run paused as likely injection: the gate refused 3")
    assert result.status == "refused" and result.reasons == ["run paused as likely injection: the gate refused 3"]
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert _claims() == [] and _spends() == [] and "call_started" not in kinds
    assert [e["data"]["run_stopped"] for e in audit.read("lab-001") if e["kind"] == "call"] == [True]
    # The tool never started and no name was looked up: the stop came before resolution.
    assert docker.calls == [] and docker.guards == []


@needs_opa
def test_a_paused_run_id_is_refused_in_a_new_process_until_acknowledged(verified, home, docker):
    # The pause held only in the dispatcher that raised it, so a steered client could send the same calls again under
    # the same run id from a new process. The run loop reads the verified chain now: a run id an `injection_suspected`
    # or `credential_revoke` entry names is refused until the operator signs an acknowledgement (GA-255).
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and "run r1 is paused" in result.reasons[0]
    assert "knight audit acknowledge lab-001 --run-id r1" in result.reasons[0]
    assert docker.calls == [] and docker.guards == []
    # It only follows the pause, so a renewal does not count it again.
    assert [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1]["run_stopped"] is True
    # A revocation pauses every run id its credential served; another run id runs.
    audit.append("lab-001", "credential_revoke", {"run_id": "r3,r4", "token_id": "abcdefgh", "reason": "1 refused calls since the last renewal"})
    assert run.execute(dict(SCAN, run_id="r4"), verified[0], verified[2]).status == "refused"
    assert run.execute(dict(SCAN, run_id="r2"), verified[0], verified[2]).status == "done"
    audit.acknowledge("lab-001", "r1", verified[0]["operator"], verified[1], verified[2], verified_scope=verified[0])
    assert run.execute(dict(SCAN), verified[0], verified[2]).status == "done"
    assert run.execute(dict(SCAN, run_id="r3"), verified[0], verified[2]).status == "refused"


def test_the_acknowledge_command_a_paused_run_names_runs_as_printed_and_lifts_the_pause(verified, home, docker, capsys):
    # Failed before its fix: the refusal named the command without --scope, --key and --pub,
    # which the command requires, so the line an operator copied ended in a usage error. The command is taken from the
    # refusal here, its placeholders filled in, and run as printed.
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    reason = run.execute(dict(SCAN), verified[0], verified[2]).reasons[0]
    command = reason.split("then run knight ", 1)[1].split(", or start a new run", 1)[0]
    filled = {"<scope file>": str(verified[3]), "<operator private key>": str(verified[1]), "<operator public key>": str(verified[2])}
    for placeholder, value in filled.items():
        assert placeholder in command
        command = command.replace(placeholder, value)
    assert cli.main(command.split()) == 0
    assert "acknowledged the pause of run r1" in capsys.readouterr().out
    assert audit.paused(audit.entries("lab-001"), "r1", verified[2]) is None


@needs_opa
def test_a_refusal_the_whole_run_shares_is_marked_run_wide(verified, home, docker, tmp_path):
    late = dict(verified[0], window={"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"})
    result = run.execute(dict(SCAN), late, verified[2])
    assert result.status == "refused" and result.gate_refused is True and result.run_wide is True
    assert run.execute(dict(SCAN, target="evil.example"), verified[0], verified[2]).run_wide is False


@needs_opa
def test_tool_and_guard_containers_carry_the_lane(verified, home, docker):
    run.execute(dict(SCAN), verified[0], verified[2])
    tool_cmd = docker.calls[-1]
    assert "knight.lane=scout" in tool_cmd
    assert docker.guard_lanes == ["scout"]


@needs_opa
def test_a_gate_refusal_for_a_decoy_sets_stop_lane(tmp_path, home, docker):
    path = tmp_path / "decoy.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["flagged_decoys"] = ["juice-shop.lab.test"]
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "d.key", tmp_path / "d.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    result = run.execute(dict(SCAN), scope.verify(path, public), public)
    assert result.status == "refused" and result.stop_lane is True and result.gate_refused is True
    entry = [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]["data"]
    assert entry["decoy"] is True and entry["lane_stopped"] is False


@needs_opa
def test_an_ordinary_gate_refusal_does_not_set_stop_lane(verified, home, docker):
    result = run.execute(dict(SCAN, target="evil.example"), verified[0], verified[2])
    assert result.status == "refused" and result.stop_lane is False and result.gate_refused is True


@needs_opa
def test_an_approval_spend_names_its_plan_and_does_not_stale_it(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    from knight import audit, decision, plan

    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    # The plan's rank 1 is the first-look naabu sweep.
    sweep = dict(SCAN, tool="naabu")
    signed = _approve(verified, sweep)
    call = dict(sweep, plan_sha256=doc["sha256"], rank=1)
    assert run.execute(call, verified[0], verified[2], approval_doc=signed).status == "done"
    entries = audit.read("lab-001")
    (spent,) = _spends()
    # The plan made the engagement's key first, so its record is entry 1 and its head the key's entry.
    assert spent["kind"] == "call_started" and spent["data"]["plan"] == {"sha256": doc["sha256"], "rank": 1, "entry": 1}
    assert decision.moved(entries, doc["recorded"]["chain_head"], entries[1]) == []


@needs_opa
def test_cli_assets_prints_a_sweep_that_found_ports_only(verified, home, docker, capsys):
    run.execute(dict(SCAN, tool="naabu"), verified[0], verified[2])
    assert cli.main(["assets", "lab-001", "r1"]) == 0
    out = capsys.readouterr().out
    assert "3000/tcp" in out and "open" in out and "[service not identified yet]" in out


@needs_opa
def test_assets_keep_what_nmap_identified_when_a_later_sweep_finds_the_port_again(verified, home, docker, capsys):
    run.execute(dict(SCAN), verified[0], verified[2])
    run.execute(dict(SCAN, tool="naabu", inputs={"port_profile": "top1000"}), verified[0], verified[2])
    (asset,) = run.assets("lab-001", "r1")
    assert asset["service"] == "ppp" and asset["basis"]["service"] == "inferred" and asset["state"] == "open"
    assert cli.main(["assets", "lab-001", "r1"]) == 0
    assert "ppp" in capsys.readouterr().out


# --- Why a call failed, so only the target's part counts against an origin ----


def _failure(result):
    return json.loads(sealed.text(result.record)).get("failure")


@needs_opa
@pytest.mark.parametrize(("code", "kind"), [(1, "tool_exit"), (137, "tool_exit"), (2, "tool_exit"), (125, "docker"), (126, "docker"), (127, "docker")])
def test_a_failed_call_records_whether_the_tool_or_docker_failed(verified, home, docker, code, kind):
    docker.returncode = code
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and _failure(result) == kind
    # failed before its fix for 125: docker run's own exit keeps its reason when, as a real daemon
    # does after a refused create, docker inspect finds no container to read.
    assert result.reasons[0].startswith(f"tool exited with {code}")


@needs_opa
def test_knights_own_output_cap_is_its_own_kind_of_failure(verified, home, docker, monkeypatch):
    _without_output(monkeypatch)
    monkeypatch.setattr(run.container, "MAX_OUTPUT", 10)
    assert _failure(run.execute(dict(SCAN), verified[0], verified[2])) == "output_cap"


@needs_opa
def test_a_parser_refusal_is_its_own_kind_of_failure(verified, home, docker):
    docker.stdout = b"<not-nmap/>"
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.reasons[0].startswith("parser refused the output") and _failure(result) == "parser"


def test_an_undeclared_field_is_a_harness_failure_not_a_target_one(verified, home, monkeypatch):
    # A record with a key its parser never declared is Knight's own fault, whatever the target sent, so the call
    # fails as the harness's and nothing that counts refusals counts it.
    real = parsers.REGISTRY["nmap_xml_v1"]
    monkeypatch.setitem(parsers.REGISTRY, "nmap_xml_v1", dataclasses.replace(real, function=lambda data: [{**r, "banner": "nginx"} for r in real.function(data)]))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed", result.reasons
    assert "'banner'" in result.reasons[0] and result.assets is None
    assert _failure(result) == "harness" and result.failure_class == failure.INFRA_FATAL
    assert records.chain("lab-001")[-1]["data"]["failure_class"] == failure.INFRA_FATAL
    # The injection pause counts a result of class None or target_caused (dispatch.py pause_if_due); a run credential counts failure.COUNTED.
    assert result.failure_class not in (None, failure.TARGET_CAUSED) and result.failure_class not in failure.COUNTED


# --- M5 prep: a record field with no route in run.py fails the call ---------------------------------------------------
# Each test below failed before its fix: the last branch of the parse filed every field it did not name as assets, so a
# parser whose field had no branch of its own put its records in the asset inventory and the call was done.

UNROUTED = "the parser's record field has no route in Knight; nothing from it is used"
# The first reason of a call whose garak records name a module other than its probes input.
UNASKED_PROBES = "the probe report names a module other than the one this call asked for; nothing from it is used"
# A canary in the service's product, which the nmap parser keeps in each record: no part of it may reach the sealed
# record or the chain.
UNROUTED_CANARY = b"knightcanaryunrouted01"


def _routed_as(monkeypatch, field, stdout=NMAP_XML):
    """An nmap call whose parser files its records under `field`, the gate approving and the fake backend answering `stdout`."""
    real = parsers.REGISTRY["nmap_xml_v1"]
    monkeypatch.setitem(parsers.REGISTRY, "nmap_xml_v1", dataclasses.replace(real, record_field=field))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: stdout
    return fake


# Read from REFUSED_FIELDS at collection, so a refused field that gains a branch while still in the table fails here
# and the case names it.
@pytest.mark.parametrize("field", [*run.REFUSED_FIELDS, "nonsense"])
def test_a_parser_whose_record_field_has_no_route_fails_closed_and_files_no_asset(verified, home, monkeypatch, capsys, field):
    stdout = NMAP_XML.replace(b'conf="3"', b'conf="3" product="' + UNROUTED_CANARY + b'"')
    # The parsed records carry the canary, so the checks below would see it if any of them reached the record or the chain.
    assert UNROUTED_CANARY.decode() in json.dumps(parse.parse("nmap_xml_v1", stdout))
    _routed_as(monkeypatch, field, stdout)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed", result.reasons
    assert (result.assets, result.pages, result.alerts, result.responses) == (None, None, None, None)
    assert result.failure_class == failure.INFRA_FATAL and result.failure_class not in failure.COUNTED
    assert result.reasons == [UNROUTED] and result.detail is None and result.reason_code == "unrouted_field"
    # A browser capture's exchanges and a WebSocket capture's frames are refused by name; any other word is simply not routed.
    assert field not in run.ROUTED_FIELDS and (field in run.REFUSED_FIELDS) == (field != "nonsense")
    record = sealed.body(result.record)
    assert record["failure"] == "harness" and record["assets"] is None and "detail" not in record
    assert all(record.get(name) is None for name in ("pages", "alerts", "responses", field))
    # The sealed record is where parsed records land, so nothing from the output may be in it under any key.
    assert UNROUTED_CANARY.decode() not in json.dumps(record)
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert entry["reasons"] == [UNROUTED] and entry["reason_code"] == "unrouted_field" and "detail" not in entry
    assert entry["failure_class"] == failure.INFRA_FATAL
    # The output was parsed, so its canary is in the stored evidence and nowhere the chain or the reason can show it.
    assert UNROUTED_CANARY in sealed.evidence_bytes("lab-001", result.evidence_sha256)
    assert UNROUTED_CANARY.decode() not in audit.chain_path("lab-001").read_text()
    assert UNROUTED_CANARY.decode() not in json.dumps(result.reasons)
    # The asset inventory reads finished calls only, and this one failed, so it has nothing to list for the run.
    with pytest.raises(run.RunError, match="no records of finished calls"):
        run.assets("lab-001", "r1")
    # knight audit attempts reads the chain alone: it names the code and points at no detail, since the record holds none.
    assert cli.main(["audit", "attempts", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "reason code unrouted_field" in out and "detail in the sealed run record" not in out


def test_an_unrouted_field_whose_output_names_another_address_is_still_unrouted(verified, home, monkeypatch):
    # The unrouted arm comes before the foreign-address branch, so a field with no route whose records carry an address
    # fails as Knight's own gap: never a parser failure the injection pause counts, and no address it names is kept.
    host = NMAP_XML.removeprefix(b"<nmaprun>").removesuffix(b"</nmaprun>")
    _routed_as(monkeypatch, "nonsense", NMAP_XML.replace(b"</nmaprun>", host.replace(b"172.18.0.2", b"172.18.0.9") + b"</nmaprun>"))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.reason_code == "unrouted_field", result.reasons
    assert result.failure_class == failure.INFRA_FATAL and _failure(result) == "harness" and result.detail is None
    assert "172.18.0.9" not in json.dumps(sealed.body(result.record))


def test_a_refused_field_is_not_counted_toward_the_injection_pause(verified, home, monkeypatch):
    # An unrouted field is Knight's own gap, whatever the target sent: neither the injection pause, a run credential
    # nor the graph's count of an origin's failures may count it.
    _routed_as(monkeypatch, "exchanges")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed", result.reasons
    assert result.failure_class == failure.INFRA_FATAL
    assert result.failure_class not in (None, failure.TARGET_CAUSED) and result.failure_class not in failure.COUNTED
    assert _failure(result) == "harness" and _failure(result) not in graph.COUNTED_FAILURES
    assert records.chain("lab-001")[-1]["data"]["failure_class"] == failure.INFRA_FATAL


def test_the_routed_fields_still_land_where_they_did(verified, home, monkeypatch):
    # The success side of the other routed fields runs through the loop elsewhere, each with its real parser: pages in
    # tests/test_tools.py test_a_crawl_runs_on_the_built_image_and_records_pages, alerts in tests/test_zap.py
    # test_a_baseline_runs_on_the_built_image_and_gives_candidate_findings, responses in tests/test_replay.py
    # test_a_replay_runs_through_the_loop_and_its_record_keeps_only_listed_header_values. No shipped profile names
    # garak's parser yet (tests/live/test_m5_exit.py), so the probes arm is held here only by its branch test, and the
    # inventory arm by its branch test and test_inventory_records_are_stored_in_their_own_field_and_never_as_assets.
    assert run.ROUTED_FIELDS == ("assets", "pages", "alerts", "responses", "probes", "inventory")
    assert run.REFUSED_FIELDS == ("exchanges", "frames")
    assert not set(run.ROUTED_FIELDS) & set(run.REFUSED_FIELDS)
    assert all(hasattr(run.Result("done", {}), name) for name in run.ROUTED_FIELDS)
    fake = _routed_as(monkeypatch, "assets")
    kept = run.execute(dict(SCAN), verified[0], verified[2])
    assert kept.status == "done" and kept.failure_class is None and kept.reason_code is None, kept.reasons
    assert [(a["target"], a["port"]) for a in kept.assets] == [("juice-shop.lab.test", 3000)]
    assert sealed.body(kept.record)["assets"] == kept.assets
    # The foreign-address check still stands in front of the asset inventory.
    host = NMAP_XML.removeprefix(b"<nmaprun>").removesuffix(b"</nmaprun>")
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML.replace(b"</nmaprun>", host.replace(b"172.18.0.2", b"172.18.0.9") + b"</nmaprun>")
    other = run.execute(dict(SCAN, run_id="r2"), verified[0], verified[2])
    assert other.status == "failed" and other.assets is None and other.reason_code == run.FOREIGN_ADDRESSES
    assert other.failure_class == failure.TARGET_CAUSED and _failure(other) == "parser"


# Every field in ROUTED_FIELDS and every field in run._BRANCHED, the list execute routes by, in a fixed order so each
# worker collects the same cases.
@pytest.mark.parametrize("field", list(dict.fromkeys((*run.ROUTED_FIELDS, *run._BRANCHED))))
def test_every_routed_field_has_a_branch_of_its_own(verified, home, monkeypatch, field):
    # scripts/check_repo.py check_parsers trusts ROUTED_FIELDS, so each field it lists must reach a branch of its own
    # that keeps its records: read at collection, a field added to the table with no branch, or with a branch that
    # drops or misfiles its records, fails here and the case names it. A field added to _BRANCHED with no arm of its
    # own, or with an arm that never matches it, reaches the assets arm and fails here too.
    _routed_as(monkeypatch, field)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    record = sealed.body(result.record)
    # The call got as far as the parse, so a call that failed before the branch chain proves nothing here.
    assert record["parser"] == "nmap_xml_v1" and _failure(result) != "harness", result.reasons
    assert result.reason_code != run.UNROUTED_FIELD and result.reasons != [UNROUTED], result.reasons
    misfiled = [name for name in run.ROUTED_FIELDS if name != field and (getattr(result, name) is not None or record.get(name) is not None)]
    assert not misfiled, f"the {field} records landed in {misfiled}"
    if field == "alerts":
        # An nmap record names no host, so the alerts branch refuses it as another origin; no other branch says so.
        assert result.status == "failed" and result.reason_code == run.FOREIGN_ORIGINS and result.alerts is None
    elif field == "probes":
        # An nmap record names no probe module, and the scan's call has no probes input, so the probes branch refuses
        # it in its own words; no other branch says so. Its keeping side runs through the loop on
        # garak's own records in test_garak_records_are_stored_in_their_own_field_and_never_as_assets.
        assert result.status == "failed" and result.reasons == [UNASKED_PROBES] and result.probes is None, result.reasons
    else:
        assert result.status == "done", result.reasons
        assert getattr(result, field) and record[field] == getattr(result, field)


# --- a call refused as unrouted leaves no loot object ----------------------------------------
# Each test below failed before its fix: the loot scrub ran before the route was decided, so a refused call had already
# moved the session values its parser returned into the loot store, under the refused run.


def _refused_zap_call(verified, docker, monkeypatch, field):
    """A ZAP baseline call whose parser files its records under `field`, on the report that carries six session values."""
    # The scrub reads loot.FIELDS by parser name, so the parser keeps its loot fields whatever its record field says.
    assert loot.FIELDS["zap_json_v1"]
    real = parsers.REGISTRY["zap_json_v1"]
    monkeypatch.setitem(parsers.REGISTRY, "zap_json_v1", dataclasses.replace(real, record_field=field))
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = ZAP_SESSION_VALUES.read_bytes()
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.reason_code == run.UNROUTED_FIELD and result.reasons == [UNROUTED], result.reasons
    assert (result.assets, result.pages, result.alerts, result.responses) == (None, None, None, None)
    # Nothing the refused parser returned is stored but the raw evidence: the report is kept whole, canaries and all,
    # and the engagement's loot store holds no object, so no handle names the refused run.
    assert b"KNIGHTCANARYSESSION0001" in sealed.evidence_bytes("lab-001", result.evidence_sha256)
    store = records.loot_dir("lab-001")
    assert not store.exists() or not list(store.iterdir()), sorted(p.name for p in store.iterdir())
    assert "KNIGHTCANARY" not in json.dumps(sealed.body(result.record))
    return result


@needs_opa
def test_a_call_refused_as_unrouted_leaves_no_loot_object(verified, home, docker, monkeypatch):
    # The WebSocket capture's field, which REFUSED_FIELDS lists, on the parser whose records the loot store scrubs.
    assert "frames" in run.REFUSED_FIELDS
    _refused_zap_call(verified, docker, monkeypatch, "frames")


@needs_opa
def test_a_field_in_routed_fields_with_no_branch_leaves_no_loot_object(verified, home, docker, monkeypatch):
    # The route is decided by the branches in execute, never by the table: a field added to ROUTED_FIELDS alone, with no
    # branch of its own, is still refused before anything its parser returned is stored.
    monkeypatch.setattr(run, "ROUTED_FIELDS", (*run.ROUTED_FIELDS, "ledger"))
    _refused_zap_call(verified, docker, monkeypatch, "ledger")


# --- knight audit attempts points at a sealed detail only where one is written --------------
# Each test below failed before its fix: the listing promised a detail in the sealed run record for every call entry
# with a reason code, though the unrouted arm and the wrapper's input refusal write none.


def _reason_code_arms(module: ModuleType = run) -> list[tuple[str, bool]]:
    """Each place `module` sets a call's reason_code, read from its source: the code, and whether the same block of
    statements writes result.detail. A call entry takes its code from run.Result, which run.py sets, and dispatch.py
    for a call that raised out of its lane (row X8), as `run.NAME`; _all_reason_code_arms reads both."""
    tree = ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8"))
    # A keyword argument or a setattr call would set a code where the walk below does not look.
    assert not [k for k in ast.walk(tree) if isinstance(k, ast.keyword) and k.arg == "reason_code"]
    assert not [ast.unparse(c) for c in ast.walk(tree) if isinstance(c, ast.Call)
                and any(isinstance(a, ast.Constant) and a.value == "reason_code" for a in c.args)]
    # Every store to a reason_code attribute, whatever its statement, so a shape the walk does not read cannot hide.
    stores = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "reason_code"
              and isinstance(n.ctx, ast.Store)]
    read: list[ast.expr] = []
    arms = []
    for node in ast.walk(tree):
        for name in ("body", "orelse", "finalbody"):
            block = getattr(node, name, None)
            if not isinstance(block, list) or not all(isinstance(s, ast.stmt) for s in block):
                continue
            pairs: list[tuple[ast.expr, ast.expr]] = []
            for s in block:
                if isinstance(s, ast.Assign):
                    for target in s.targets:
                        if isinstance(target, ast.Tuple) and isinstance(s.value, ast.Tuple):
                            pairs += zip(target.elts, s.value.elts, strict=True)
                        else:
                            pairs.append((target, s.value))
            written = {target.attr for target, _ in pairs if isinstance(target, ast.Attribute)}
            for target, value in pairs:
                if isinstance(target, ast.Attribute) and target.attr == "reason_code":
                    # A code is a named constant beside the others in run.py, so this walk and the listing read the
                    # same value: a bare name there, and `run.NAME` in any other module.
                    if module is run:
                        const = value.id if isinstance(value, ast.Name) else None
                    else:
                        const = value.attr if isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name) and value.value.id == "run" else None
                    assert const is not None and isinstance(getattr(run, const, None), str), ast.unparse(value)
                    arms.append((getattr(run, const), "detail" in written))
                    read.append(target)
    # A tuple target given a call's result, an annotated or augmented assignment and the like store a code the walk
    # never weighs; set it as `target = NAME`, alone or in a tuple of names, so the walk reads it.
    missed = [n.lineno for n in stores if not any(n is r for r in read)]
    assert not missed, f"{module.__file__} stores a reason_code the walk does not read, at lines {missed}"
    assert len(arms) == len(stores), arms
    return arms


def _all_reason_code_arms() -> list[tuple[str, bool]]:
    """Every place a call's reason_code is set: run.py's arms and dispatch.py's, where a call that raised out of its lane
    takes run.LANE_RAISED (row X8)."""
    return _reason_code_arms(run) + _reason_code_arms(dispatch)


def test_a_code_points_at_a_sealed_detail_only_when_every_arm_that_sets_it_writes_one():
    arms = _all_reason_code_arms()
    codes = {code for code, _ in arms}
    # Both are set in a tuple assignment, one beside a detail and one without, so the walk reads either shape.
    assert run.UNROUTED_FIELD in codes and run.PARSER_REFUSED in codes, arms
    # Row X8: the dispatcher sets its own code, read from dispatch.py, beside the detail it writes.
    assert _reason_code_arms(dispatch) == [(run.LANE_RAISED, True)]
    # A code whose arm writes no detail cannot join the set, and a code whose every arm writes one must.
    assert run.DETAIL_CODES == {code for code in codes if all(wrote for c, wrote in arms if c == code)}, arms


def test_every_reason_code_either_points_at_its_sealed_detail_or_prints_itself(home, monkeypatch, capsys):
    # Every code run.py sets, read from its source, so a new code is listed one way or the other the day it is added.
    def listed(code):
        entry = {"seq": 7, "time": "now", "kind": "call", "data": {"status": "failed", "failure_class": failure.TOOL,
                                                                  "reasons": ["fixed words"], "reason_code": code, "record": "r.json"}}
        monkeypatch.setattr(cli, "_verified_chain", lambda engagement: [entry])
        assert cli.main(["audit", "attempts", "lab-001"]) == 0
        return capsys.readouterr().out

    for code in sorted({code for code, _ in _all_reason_code_arms()}):
        out = listed(code)
        if code in run.DETAIL_CODES:
            assert "detail in the sealed run record r.json" in out and "reason code" not in out, out
        else:
            assert f"reason code {code}\n" in out and "detail in the sealed run record" not in out, out
    # The code is the chain's word, so it is cleaned for the terminal as the rest of the line is.
    out = listed("forged\x1b[2J")
    assert "\x1b" not in out and "reason code forged" in out, out


# --- a code in DETAIL_CODES comes with its detail, held on what execute returns ---------------
# The walk above reads run.py's source, so a code set where it does not look (through the result's __dict__, say)
# passes it. The cases below run every exit of execute that fails a call through run.execute, one case per exit, on the
# fixtures the tests above use, and hold the result: the code the exit gives (None for most), the fixed words its first
# reason starts with, and whether it writes a detail; a code in DETAIL_CODES comes with a non-empty detail, and the
# unrouted arm's code is exactly UNROUTED_FIELD with no detail. So a code set by any means in an exit is seen, on the
# path the case takes into it. The exits are read from the source by _failed_exits, which fails on any "failed" in
# execute it does not read, never from the reason code walk. Left out: a call execute refuses or halts, which never
# reaches a parse, and a second path into an exit that its case does not take. One direction only: OUTPUT_MANIFEST is
# outside DETAIL_CODES though its broken-manifest arm writes a detail, so a code with a detail need not be in the set.
# The test failed first on a copy of run.py whose unrouted arm also set its code to parser_refused through
# result.__dict__, and on one whose field error arm did the same.


def _parser_refused_arm(verified, monkeypatch, home, request):
    _routed_as(monkeypatch, "assets", b"<not-nmap/>")
    return run.execute(dict(SCAN), verified[0], verified[2])


def _foreign_addresses_arm(verified, monkeypatch, home, request):
    host = NMAP_XML.removeprefix(b"<nmaprun>").removesuffix(b"</nmaprun>")
    _routed_as(monkeypatch, "assets", NMAP_XML.replace(b"</nmaprun>", host.replace(b"172.18.0.2", b"172.18.0.9") + b"</nmaprun>"))
    return run.execute(dict(SCAN), verified[0], verified[2])


def _foreign_origins_arm(verified, monkeypatch, home, request):
    # An nmap record names no host, so the alerts branch refuses it as another origin.
    _routed_as(monkeypatch, "alerts")
    return run.execute(dict(SCAN), verified[0], verified[2])


def _unrouted_arm(verified, monkeypatch, home, request):
    _routed_as(monkeypatch, "frames")
    return run.execute(dict(SCAN), verified[0], verified[2])


def _input_refused_arm(verified, monkeypatch, home, request):
    # As test_the_wrapper_refusing_an_input_fails_the_call_as_the_tools_and_not_counted: the wrapper is handed other
    # bytes than the header pins and refuses them before the tool starts.
    _hashed_nmap(monkeypatch, cap=len(WORDS) + 8)
    pin = hashlib.sha256(WORDS).hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(WORDS)
    real_check = run.check_input_members

    def swapped(prof, values, *args, **kwargs):
        why = real_check(prof, values, *args, **kwargs)
        for held in [*args, *kwargs.values()]:
            held["wordlist"] = b"other words\n"
        return why

    monkeypatch.setattr(run, "check_input_members", swapped)
    return run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])


def _broken_manifest_arm(verified, monkeypatch, home, request):
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: _flipped(GOOD, len(GOOD) - FINAL - 1)
    return run.execute(dict(SCAN), verified[0], verified[2])


def _member_refused_arm(verified, monkeypatch, home, request):
    # As test_an_empty_input_member_no_control_header_can_carry_never_starts_the_tool.
    _hashed_nmap(monkeypatch)
    pin = hashlib.sha256(b"").hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(b"")
    return run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])


def _class_refused_arm(verified, monkeypatch, home, request):
    # As test_an_unavailable_class_is_refused_before_the_run_stop.
    request.getfixturevalue("docker")
    _isolated_naabu(monkeypatch, "vm")
    _, call = _planned_sweep(verified, monkeypatch)
    return run.execute(dict(call), verified[0], verified[2])


def _run_failed_arm(verified, monkeypatch, home, request):
    # As test_a_container_knight_killed_or_could_not_start_is_knights_failure, the container that could not start.
    request.getfixturevalue("docker")
    real = run.container._capture

    def boom(cmd, name, timeout, **kwargs):
        if "-sL" in cmd:  # the name lookup before the tool still answers
            return real(cmd, name, timeout, **kwargs)
        raise run.RunError("`docker` is not on PATH")

    monkeypatch.setattr(run.container, "_capture", boom)
    return run.execute(dict(SCAN), verified[0], verified[2])


def _output_cap_arm(verified, monkeypatch, home, request):
    # As test_knights_own_output_cap_is_its_own_kind_of_failure.
    request.getfixturevalue("docker")
    _without_output(monkeypatch)
    monkeypatch.setattr(run.container, "MAX_OUTPUT", 10)
    return run.execute(dict(SCAN), verified[0], verified[2])


def _tool_exit_arm(verified, monkeypatch, home, request):
    # As test_a_failing_tool_is_recorded_as_failed.
    request.getfixturevalue("docker").returncode = 1
    return run.execute(dict(SCAN), verified[0], verified[2])


def _memory_unreadable_arm(verified, monkeypatch, home, request):
    # As test_a_record_knight_cannot_read_fails_the_call_closed: the daemon's State of the tool container is not JSON.
    _record(request.getfixturevalue("docker"), shape=(0, b"not json"))
    return run.execute(dict(SCAN), verified[0], verified[2])


def _sandbox_violation_arm(verified, monkeypatch, home, request):
    # The probes that reach this arm for real run only on macOS (the sandbox tests above), so the sandbox's own refusal
    # is raised in their place and the case runs on every host.
    _routed_as(monkeypatch, "assets")

    def denied(entry, output, **kwargs):
        raise sandbox.SandboxViolation("the parser reached for the network")

    monkeypatch.setattr(run.sandbox, "parse", denied)
    return run.execute(dict(SCAN), verified[0], verified[2])


def _sandbox_error_arm(verified, monkeypatch, home, request):
    # As test_a_sandbox_that_cannot_start_fails_the_call_as_harness_and_keeps_the_evidence.
    monkeypatch.setattr(sandbox, "backend", lambda: "seatbelt")
    monkeypatch.setattr(sandbox, "selftest", lambda: [])
    monkeypatch.setattr(sandbox, "SANDBOX_EXEC", str(home.parent / "no-sandbox-exec"))
    _routed_as(monkeypatch, "assets")
    return run.execute(dict(SCAN), verified[0], verified[2])


def _field_error_arm(verified, monkeypatch, home, request):
    # As test_an_undeclared_field_is_a_harness_failure_not_a_target_one.
    real = parsers.REGISTRY["nmap_xml_v1"]
    monkeypatch.setitem(parsers.REGISTRY, "nmap_xml_v1", dataclasses.replace(real, function=lambda data: [{**r, "banner": "nginx"} for r in real.function(data)]))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    return run.execute(dict(SCAN), verified[0], verified[2])


def _loot_refused_arm(verified, monkeypatch, home, request):
    # As test_a_zap_run_fails_when_the_loot_store_refuses_a_secret.
    docker = request.getfixturevalue("docker")

    def refuse(engagement, run_id, tool, rows, fields):
        raise loot.LootError("no room")

    monkeypatch.setattr(loot, "scrub", refuse)
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = ZAP_SESSION_VALUES.read_bytes()
    return run.execute(dict(ZAP_SCAN), verified[0], verified[2])


def _replayed_otherwise_arm(verified, monkeypatch, home, request):
    # As test_a_replay_whose_tool_wrote_another_request_fails_and_keeps_no_reply.
    docker = request.getfixturevalue("docker")
    (ftp,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/ftp"]
    _, other = findings.request_bytes("GET", "/", "juice-shop.lab.test:3000")
    docker.stdout = replies(other)
    return replay(verified, docker, ftp["id"])


def _unasked_probes_arm(verified, monkeypatch, home, request):
    # As test_a_garak_record_of_a_module_the_call_did_not_ask_for_fails_the_call_and_files_no_probes.
    _garak_parsed(request.getfixturevalue("tmp_path"), monkeypatch, request.getfixturevalue("docker"))
    return run.execute(dict(GARAK, inputs={"port": 8080, "probes": "encoding"}), dict(verified[0], ai_endpoints=[ENDPOINT]), verified[2])


# Each exit of execute that fails a call: the code it gives (None for an exit that sets none), the fixed words its
# first reason starts with, whether it writes a detail, and how the fixtures above reach it. Two arms give
# OUTPUT_MANIFEST, so the code alone cannot say which one a case reached; the first reason and the detail can.
REFUSAL_ARMS = {
    "parser-refused": (run.PARSER_REFUSED, "parser refused the output", True, _parser_refused_arm),
    "foreign-addresses": (run.FOREIGN_ADDRESSES, "the tool's output names ", True, _foreign_addresses_arm),
    "foreign-origins": (run.FOREIGN_ORIGINS, "the scanner's report names ", True, _foreign_origins_arm),
    "unrouted-field": (run.UNROUTED_FIELD, run.UNROUTED_REASON, False, _unrouted_arm),
    "wrapper-input-refused": (run.OUTPUT_MANIFEST, "the in-image wrapper refused an input member before the tool started", False, _input_refused_arm),
    "broken-manifest": (run.OUTPUT_MANIFEST, "the tool's output broke its declared manifest: ", True, _broken_manifest_arm),
    "member-refused": (None, "the input members cannot go to the in-image wrapper: ", False, _member_refused_arm),
    "class-refused": (None, "isolation vm unavailable: ", False, _class_refused_arm),
    "run-failed": (None, "`docker` is not on PATH", False, _run_failed_arm),
    "output-cap": (None, "output larger than ", False, _output_cap_arm),
    "memory-unreadable": (None, "cannot read whether the memory limit killed a process", True, _memory_unreadable_arm),
    "tool-exit": (None, "tool exited with 1", False, _tool_exit_arm),
    "sandbox-violation": (None, "the parser tried something its sandbox denies; nothing it returned is used", False, _sandbox_violation_arm),
    "sandbox-error": (None, "the parse failed in its sandbox: ", False, _sandbox_error_arm),
    "field-error": (None, "the parser returned a record its declared fields do not allow: ", False, _field_error_arm),
    "loot-refused": (None, "the loot store refused a secret the output carried: ", False, _loot_refused_arm),
    "replayed-otherwise": (None, "the replay tool wrote a request other than the one built for this call (send ", False, _replayed_otherwise_arm),
    "unasked-probes": (None, UNASKED_PROBES, False, _unasked_probes_arm),
}
# The cases whose fixtures ask the real gate, as the tests they copy do.
OPA_ARMS = ("class-refused", "run-failed", "output-cap", "memory-unreadable", "tool-exit", "loot-refused", "replayed-otherwise", "unasked-probes")


def _assigned(block: list[ast.stmt]) -> list[tuple[ast.expr, ast.expr]]:
    """Each target and the value it is given by a plain assignment in `block`, a tuple of targets given a tuple of values
    taken pair by pair."""
    pairs: list[tuple[ast.expr, ast.expr]] = []
    for s in block:
        if isinstance(s, ast.Assign):
            for target in s.targets:
                if isinstance(target, ast.Tuple) and isinstance(s.value, ast.Tuple):
                    pairs += zip(target.elts, s.value.elts, strict=True)
                else:
                    pairs.append((target, s.value))
    return pairs


def _failed_exits() -> list[str | None]:
    """Each exit of run.py's execute that fails a call, read from its source: the fixed words its first reason starts
    with, or None where that reason is an error's text, a value worked out before the exit, or set further down."""
    tree = ast.parse(Path(run.__file__).read_text(encoding="utf-8"))
    (execute,) = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_execute"]

    def lead(reasons: ast.expr | None) -> str | None:
        first = reasons.elts[0] if isinstance(reasons, ast.List) and reasons.elts else None
        if isinstance(first, ast.JoinedStr) and first.values:
            first = first.values[0]
        if isinstance(first, ast.Name) and isinstance(getattr(run, first.id, None), str):
            return str(getattr(run, first.id))
        return first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else None

    read: list[ast.expr] = []
    exits: list[str | None] = []
    for node in ast.walk(execute):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Result" and node.args:
            status = node.args[0]
            if isinstance(status, ast.Constant) and status.value == "failed":
                read.append(status)
                exits.append(lead(next((k.value for k in node.keywords if k.arg == "reasons"), None)))
            elif isinstance(status, ast.IfExp):
                # A tool that exited non-zero: its reason is set further down, from the exit and its hint.
                read += [n for n in (status.body, status.orelse) if isinstance(n, ast.Constant) and n.value == "failed"]
                exits.append(None)
        for name in ("body", "orelse", "finalbody"):
            block = getattr(node, name, None)
            if not isinstance(block, list) or not all(isinstance(s, ast.stmt) for s in block):
                continue
            pairs = _assigned(block)
            for target, value in pairs:
                if isinstance(target, ast.Attribute) and target.attr == "status" and isinstance(value, ast.Constant) and value.value == "failed":
                    read.append(value)
                    exits.append(lead(next((v for t, v in pairs if isinstance(t, ast.Attribute) and t.attr == "reasons"), None)))
    # Every "failed" in execute is one of the exits above, so an exit written in a shape this walk does not read fails
    # here rather than going without a case.
    missed = [n.lineno for n in ast.walk(execute) if isinstance(n, ast.Constant) and n.value == "failed" and not any(n is r for r in read)]
    assert not missed, f"src/knight/run.py execute fails a call at lines {missed} in a shape the walk does not read"
    return exits


def test_the_refusal_arm_cases_reach_every_exit_that_fails_a_call():
    exits = _failed_exits()
    assert len(exits) == len(REFUSAL_ARMS), exits
    # One case per exit: each exit with fixed words is the exit of exactly one case, and the cases left over are as
    # many as the exits whose first reason is worked out at run time. An exit added to execute needs a case below.
    left = [case[1] for case in REFUSAL_ARMS.values()]
    for fixed in [e for e in exits if e is not None]:
        hits = [lead for lead in left if lead.startswith(fixed)]
        assert len(hits) == 1, (fixed, hits)
        left.remove(hits[0])
    assert len(left) == exits.count(None), (left, exits)
    # The reason code walk of run.py agrees with the cases: each code it reads is the code of one case. CATALOG_REFUSED is
    # set by catalog_refused, a refusal before the tool runs and no exit that fails a call, so it has no case here; its
    # code and detail are held on what execute returns by
    # test_a_catalog_with_garaks_endpoint_bound_respelled_refuses_the_call_before_the_gate. dispatch.py's LANE_RAISED
    # is no exit of execute either (the call is refused outside it), so it has no case here; tests/test_dispatch.py
    # test_an_escaped_exceptions_text_stays_out_of_the_chain_and_a_call_keeps_it_cleaned_in_its_sealed_record is its case.
    assert sorted(code for code, _ in _reason_code_arms(run) if code != run.CATALOG_REFUSED) == sorted(case[0] for case in REFUSAL_ARMS.values() if case[0] is not None)
    assert (run.DETAIL_CODES - {run.CATALOG_REFUSED, run.LANE_RAISED}) | {run.UNROUTED_FIELD} <= {case[0] for case in REFUSAL_ARMS.values()}


@pytest.mark.parametrize("arm", REFUSAL_ARMS)
def test_every_refusal_arm_gives_a_code_in_detail_codes_with_its_detail(verified, home, monkeypatch, request, arm):
    code, lead, detailed, reach = REFUSAL_ARMS[arm]
    if arm in OPA_ARMS:
        # What needs_opa asks for, per case: pytest.param cannot add a usefixtures mark.
        request.getfixturevalue("verified_opa")
    result = reach(verified, monkeypatch, home, request)
    assert result.status == "failed", result.reasons
    # The case reached the arm it names, by its code and by the fixed words that arm's first reason starts with, so a
    # call that failed somewhere else, or in another arm that gives the same code, proves nothing here.
    assert result.reason_code == code and result.reasons and result.reasons[0].startswith(lead), (arm, result.reason_code, result.reasons)
    record = sealed.body(result.record)
    # The chain entry carries the code the result holds and never the detail, so knight audit attempts reads the same code.
    entry = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    assert entry.get("reason_code") == result.reason_code and "detail" not in entry, entry
    if result.reason_code in run.DETAIL_CODES:
        assert result.detail and all(isinstance(line, str) and line for line in result.detail), (arm, result.reason_code, result.detail)
        assert record["detail"] == result.detail
    if code == run.UNROUTED_FIELD:
        assert result.reason_code == run.UNROUTED_FIELD and result.detail is None and "detail" not in record, (result.reason_code, result.detail)
    # The arm's own detail: the input refusal writes none and the broken manifest writes the reader's full message.
    if detailed:
        assert result.detail and all(isinstance(line, str) and line for line in result.detail), (arm, result.detail)
        assert record["detail"] == result.detail
    else:
        assert result.detail is None and "detail" not in record, (arm, result.detail)


# --- no shipped profile or catalog entry names a parser whose record field has no branch -------
# scripts/check_repo.py check_parsers holds the same rule for the pre-commit hook, but it stops when knight.run cannot be
# imported, and its own test file runs in a unit shard that skips on a pull request. This file runs in the lab job on
# every pull request, so the rule is held here too. The route is decided by the real branches of execute: each field a
# shipped parser has runs through run.execute, never through ROUTED_FIELDS. The real tree test failed first on a copy of
# the tree with a profile under profiles/web/ that names playwright_har_v1.


def _named_tool_parsers(root: Path) -> dict[str, str]:
    """Each profile under `root`/profiles and each catalog entry in `root`/catalog/tools.yaml that names a registered
    tool parser, and that parser. run.py reads a profile's parser; the catalog names one only in an osint source's map."""
    named = {}
    for path in sorted((root / "profiles").rglob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("parser"), str):
            named[path.relative_to(root).as_posix()] = doc["parser"]
    path = root / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None
    tools = doc.get("catalog", {}).get("tools", {}) if isinstance(doc, dict) else {}
    for tool, t in tools.items():
        o = t.get("osint") if isinstance(t, dict) else None
        if isinstance(o, dict) and isinstance(o.get("parser"), str):
            named[f"catalog/tools.yaml {tool}"] = o["parser"]
    return {where: name for where, name in named.items() if name in parsers.REGISTRY and parsers.REGISTRY[name].kind == "tool"}


def _unrouted_where(root: Path, verified, monkeypatch) -> list[str]:
    """Each place under `root` that names a tool parser whose record field execute refuses as unrouted."""
    refused: dict[str, bool] = {}
    for n, field in enumerate(sorted({parsers.REGISTRY[name].record_field for name in _named_tool_parsers(root).values()})):
        with monkeypatch.context() as m:
            _routed_as(m, field)
            result = run.execute(dict(SCAN, run_id=f"shipped{n}"), verified[0], verified[2])
        # The call got as far as the branch chain, so a call that failed before it proves nothing here: an nmap record
        # is kept by the assets, pages and responses arms and refused as another origin by the alerts arm.
        assert sealed.body(result.record)["parser"] == "nmap_xml_v1", result.reasons
        assert result.status == "done" or result.reason_code in (run.UNROUTED_FIELD, run.FOREIGN_ORIGINS), result.reasons
        refused[field] = result.reason_code == run.UNROUTED_FIELD
    return [f"{where}: {name}" for where, name in _named_tool_parsers(root).items() if refused[parsers.REGISTRY[name].record_field]]


def test_no_shipped_profile_or_catalog_entry_names_a_parser_whose_field_has_no_branch(verified, home, monkeypatch):
    # The control: the walk reads every shipped tool profile, so an empty list below is the rule holding.
    assert set(_named_tool_parsers(ROOT).items()) >= {
        ("profiles/scout/nmap.yaml", "nmap_xml_v1"),
        ("profiles/scout/naabu.yaml", "naabu_json_v1"),
        ("profiles/web/scrapling.fetch.yaml", "scrapling_crawl_v1"),
        ("profiles/web/zap.baseline.yaml", "zap_json_v1"),
        ("profiles/web/replay.request.yaml", "replay_v1"),
    }
    assert _unrouted_where(ROOT, verified, monkeypatch) == []


def test_the_shipped_parser_rule_names_a_profile_or_catalog_entry_whose_parser_field_has_no_branch(verified, home, monkeypatch, tmp_path):
    # A tree of fixtures: a browser capture profile, a WebSocket capture profile and a catalog entry naming the HTTP
    # Archive (HAR) parser are named; the nmap profile and an osint profile are not.
    files = {
        "profiles/web/browser.yaml": "tool: browser\nparser: playwright_har_v1\n",
        "profiles/web/zap.websocket.yaml": "tool: zap\nparser: zap_websocket_v1\n",
        "profiles/scout/nmap.yaml": "tool: nmap\nparser: nmap_xml_v1\n",
        "profiles/osint/crtsh.yaml": "tool: crtsh\nparser: crtsh_json_v1\n",
        "catalog/tools.yaml": "catalog:\n  tools:\n    browser:\n      osint:\n        parser: playwright_har_v1\n",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    assert _unrouted_where(tmp_path, verified, monkeypatch) == [
        "profiles/web/browser.yaml: playwright_har_v1",
        "profiles/web/zap.websocket.yaml: zap_websocket_v1",
        "catalog/tools.yaml browser: playwright_har_v1",
    ]


# --- The run loop parses through the parser sandbox -----------------------------------------------------
# Each test below failed while run.py called parsers.parse in its own process.

TESTS = Path(__file__).resolve().parent
darwin = pytest.mark.skipif(sys.platform != "darwin", reason="the seatbelt backend runs only on macOS")
DENIED = "the parser tried something its sandbox denies; nothing it returned is used"


def _probed_scan(monkeypatch, probe, stdout):
    """An nmap call whose parser is the probe `probe`, parsed in the real sandbox, the fake backend answering `stdout`."""
    real = parsers.REGISTRY["nmap_xml_v1"]
    monkeypatch.setitem(parsers.REGISTRY, "nmap_xml_v1", dataclasses.replace(real, function=probe))
    # The probes live under tests/, which sandbox.spec lets the child import only when the caller names the folder.
    monkeypatch.setattr(sandbox, "parse", functools.partial(sandbox.parse, extra_roots=(TESTS,)))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: stdout
    return fake


def _failed_with_its_evidence(result, stdout, failure_name, failure_class):
    """The call failed as `failure_name`, and its evidence and its chain entry stand as for any other call."""
    assert result.status == "failed" and result.assets is None, result.reasons
    record = json.loads(sealed.text(result.record))
    assert record["failure"] == failure_name and result.failure_class == failure_class, (record["failure"], result.reasons)
    # The evidence was stored before the parse: the file its hash names exists and holds the tool's own bytes.
    assert result.evidence_sha256 == hashlib.sha256(stdout).hexdigest()
    assert sealed.evidence_file("lab-001", result.evidence_sha256).is_file()
    assert hashlib.sha256(sealed.evidence_bytes("lab-001", result.evidence_sha256)).hexdigest() == result.evidence_sha256
    entry = [e for e in audit.entries("lab-001") if e["kind"] == "call" and e["data"]["run_id"] == result.call["run_id"]][-1]
    assert entry["data"]["evidence_sha256"] == result.evidence_sha256
    assert entry["data"]["record_sha256"] == hashlib.sha256(sealed.raw(result.record)).hexdigest()
    assert entry["data"]["failure_class"] == failure_class
    return record, entry


def _violated(result, stdout):
    record, entry = _failed_with_its_evidence(result, stdout, "sandbox_violation", failure.TARGET_CAUSED)
    # A fixed reason and nothing the child said, so the chain carries no text the parser saw.
    assert result.reasons == [DENIED] and "detail" not in record and record["parser_sandbox"] == "seatbelt"
    return record, entry


@darwin
def test_a_parser_that_tries_the_network_fails_the_call_and_the_evidence_is_recorded(verified, home, real_sandbox, monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as server:
        stdout = f"127.0.0.1:{server.getsockname()[1]}".encode()
        # The control: the probe connects when it runs unconfined.
        assert probes.probe_connect(stdout) == [{"result": "connected"}]
        server.accept()[0].close()
        _probed_scan(monkeypatch, probes.probe_connect, stdout)
        result = run.execute(dict(SCAN), verified[0], verified[2])
        _violated(result, stdout)
        server.setblocking(False)
        with pytest.raises(BlockingIOError):
            server.accept()


@darwin
def test_a_parser_that_tries_a_socket_fails_the_call_and_the_evidence_is_recorded(verified, home, real_sandbox, monkeypatch):
    # Short, under the system's temporary folder: a path socket's name holds at most 104 bytes on macOS.
    folder = tempfile.mkdtemp()
    try:
        path = os.path.join(folder, "s")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(path)
            server.listen()
            assert probes.probe_unix(path.encode()) == [{"result": "connected"}]
            server.accept()[0].close()
            _probed_scan(monkeypatch, probes.probe_unix, path.encode())
            result = run.execute(dict(SCAN), verified[0], verified[2])
            _violated(result, path.encode())
            server.setblocking(False)
            with pytest.raises(BlockingIOError):
                server.accept()
    finally:
        shutil.rmtree(folder)


@darwin
def test_a_parser_that_reads_knight_home_fails_the_call_and_the_evidence_is_recorded(verified, home, real_sandbox, monkeypatch):
    from knight import paths

    planted = paths.home() / "planted.txt"
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_text("the home holds this", encoding="utf-8")
    stdout = str(planted).encode()
    assert probes.probe_read(stdout) == [{"result": "the home holds this"}]
    _probed_scan(monkeypatch, probes.probe_read, stdout)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    record, entry = _violated(result, stdout)
    assert "the home holds this" not in json.dumps(record) and "the home holds this" not in json.dumps(entry)


@darwin
def test_a_parser_that_crashes_in_its_sandbox_fails_the_call_as_harness_and_keeps_the_evidence(verified, home, real_sandbox, monkeypatch):
    stdout = b"KNIGHTCANARY the target wrote this"
    # The control: unconfined, the probe fails with an error that quotes its input.
    with pytest.raises(RuntimeError, match="KNIGHTCANARY"):
        probes.probe_crash(stdout)
    # A self-test that failed is a SandboxError too, so the sandbox must hold for the failure below to be the crash.
    assert sandbox.available(), sandbox.selftest()
    _probed_scan(monkeypatch, probes.probe_crash, stdout)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    # Knight's failure, as when the sandbox cannot start, and never the target's.
    record, entry = _failed_with_its_evidence(result, stdout, "harness", failure.INFRA_FATAL)
    assert record["parser_sandbox"] == "seatbelt"
    assert result.reasons == ["the parse failed in its sandbox: the nmap_xml_v1 parser failed in its sandbox"]
    assert all("KNIGHTCANARY" not in text for text in (json.dumps(record), json.dumps(entry), *result.reasons))

@darwin
def test_a_hostile_nmap_report_that_answers_past_the_cap_fails_the_call_as_harness_and_keeps_the_evidence(verified, home, real_sandbox, monkeypatch):
    # The residual LIMITATIONS.md names: one call fails, as Knight's own, and its evidence stands.
    assert sandbox.available(), sandbox.selftest()
    stdout = reports.nmap_over_cap()
    # The control: in process the report parses.
    assert len(parsers.parse("nmap_xml_v1", stdout)) == reports.OVER_CAP_PORTS
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: stdout
    result = run.execute(dict(SCAN), verified[0], verified[2])
    record, _ = _failed_with_its_evidence(result, stdout, "harness", failure.INFRA_FATAL)
    assert record["parser_sandbox"] == "seatbelt" and record["parser"] == "nmap_xml_v1"
    assert result.reasons == [f"the parse failed in its sandbox: the parser child's answer passed the cap of {sandbox.MAX_WIRE} bytes"]


def test_a_sandbox_that_cannot_start_fails_the_call_as_harness_and_keeps_the_evidence(verified, home, monkeypatch, tmp_path):
    # A backend whose self-test passed, but whose sandbox-exec is gone by the time the call parses.
    monkeypatch.setattr(sandbox, "backend", lambda: "seatbelt")
    monkeypatch.setattr(sandbox, "selftest", lambda: [])
    monkeypatch.setattr(sandbox, "SANDBOX_EXEC", str(tmp_path / "no-sandbox-exec"))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    result = run.execute(dict(SCAN), verified[0], verified[2])
    record, _ = _failed_with_its_evidence(result, NMAP_XML, "harness", failure.INFRA_FATAL)
    assert record["parser_sandbox"] == "seatbelt" and record["parser"] == "nmap_xml_v1"
    assert result.reasons[0].startswith("the parse failed in its sandbox: the parser sandbox could not start")
    # Knight's own failure: neither the injection pause nor a run credential counts it, as for a field error.
    assert result.failure_class not in (None, failure.TARGET_CAUSED) and result.failure_class not in failure.COUNTED


def test_the_record_names_the_sandbox_that_ran(verified, home, monkeypatch, request):
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    parsed = run.execute(dict(SCAN), verified[0], verified[2])
    assert parsed.status == "done", parsed.reasons
    assert json.loads(sealed.text(parsed.record))["parser_sandbox"] == "none"
    # Named before the parse, so output the parser refuses names the sandbox too.
    fake.answers["nmap.service_scan"] = lambda r: b"<not-nmap/>"
    refused = run.execute(dict(SCAN, run_id="r2"), verified[0], verified[2])
    assert refused.status == "failed" and _failure(refused) == "parser"
    assert json.loads(sealed.text(refused.record))["parser_sandbox"] == "none"
    # With the real backend the record names it: seatbelt on macOS, where the parse ran in a confined child.
    # Through the fixture, which clears the self-test's cached answer from the stand-in parses above.
    request.getfixturevalue("real_sandbox")
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    confined = run.execute(dict(SCAN, run_id="r3"), verified[0], verified[2])
    record = json.loads(sealed.text(confined.record))
    assert record["parser_sandbox"] == conftest.REAL_SANDBOX_BACKEND()
    assert confined.status == "done" and confined.assets == parsed.assets, confined.reasons
    if sys.platform == "darwin":
        assert record["parser_sandbox"] == "seatbelt"


@needs_opa
def test_the_loot_scrub_runs_in_the_parent(verified, home, docker, real_sandbox, monkeypatch):
    # The child hands back the raw records; the parent moves their secrets to the loot store, after the parse returns.
    real_open, real_parse, real_scrub = sandbox.Session.open, sandbox.parse, loot.scrub
    children, parsed, scrubbed = [], [], []

    def open_(entry, **kwargs):
        session = real_open(entry, **kwargs)
        children.append(session.pid)
        return session

    def parse_(entry, data, **kwargs):
        out = real_parse(entry, data, **kwargs)
        parsed.append(copy.deepcopy(out))
        return out

    def scrub(engagement, run_id, tool, rows, fields):
        scrubbed.append((os.getpid(), copy.deepcopy(rows)))
        return real_scrub(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(sandbox.Session, "open", staticmethod(open_))
    monkeypatch.setattr(sandbox, "parse", parse_)
    monkeypatch.setattr(loot, "scrub", scrub)
    docker.stdout = ZAP_SESSION_VALUES.read_bytes()
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (records_back,) = parsed
    assert "KNIGHTCANARY" in json.dumps(records_back)
    assert scrubbed == [(os.getpid(), records_back)]
    assert "KNIGHTCANARY" not in json.dumps(json.loads(sealed.text(result.record))["alerts"])
    assert any(records.loot_dir("lab-001").iterdir())
    if sys.platform == "darwin":
        # The parse ran in a child of its own; the scrub ran here.
        (child,) = children
        assert child is not None and child != os.getpid()


WORDS = b"admin\nroot\n"


def _hashed_nmap(monkeypatch, cap=16, output=None):
    """nmap's profile with a sha256 input, `wordlist`, in every template; the fake backend answers its scan."""
    data = profile.load("scout", "nmap").data
    data = dict(data, inputs=dict(data["inputs"], wordlist={"type": "sha256", "max_bytes": cap}))
    data["argv_by_profile"] = {mode: [*argv[:-1], "{inputs.wordlist}", argv[-1]] for mode, argv in data["argv_by_profile"].items()}
    if output is not None:
        data["output"] = output
    profile.validate(data, "scout", "nmap")
    real_read = profile.read
    # The harness reads a profile once (profile.read) and hashes those bytes, so the stand-in is the bytes of `data`.
    monkeypatch.setattr(profile, "read", lambda lane, tool, root=None, catalog_profile=None: (profile.Profile(data), f"profiles/{lane}/{tool}.yaml", yaml.safe_dump(data).encode()) if tool == "nmap" else real_read(lane, tool, root, catalog_profile))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    return fake


def _input_fds(monkeypatch):
    """Record each descriptor check_input_members opens on an input member, and those still open when it returns.

    The second list is filled as the check returns, since a later open in the call can reuse the number of one it closed.
    """
    opened: list[int] = []
    left: list[int] = []
    real_open, real_check = os.open, run.check_input_members

    def open_(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if Path(os.fsdecode(path)).parent.name == "inputs":
            opened.append(fd)
        return fd

    def still_open(fd):
        try:
            os.fstat(fd)
        except OSError:
            return False
        return True

    def check(prof, values, *args, **kwargs):
        try:
            return real_check(prof, values, *args, **kwargs)
        finally:
            left.extend(fd for fd in opened if still_open(fd))

    monkeypatch.setattr(run.os, "open", open_)
    monkeypatch.setattr(run, "check_input_members", check)
    return opened, left


@pytest.mark.parametrize(
    ("held", "pinned", "said"),
    [
        (b"other words\n", WORDS, "does not hash to its pinned value"),
        (None, WORDS, "no member file"),
        (b"x" * 17, b"x" * 17, "larger than its 16 byte cap"),
    ],
    ids=["wrong-hash", "missing", "over-cap"],
)
def test_an_input_member_with_a_wrong_hash_never_starts_the_tool(verified, home, monkeypatch, held, pinned, said):
    # The member the call hands over is checked against the hash args_sha256 binds before anything is looked up,
    # claimed or started; a mismatch is Knight's own refusal, and nothing that counts refusals counts it.
    fake = _hashed_nmap(monkeypatch)
    pin = hashlib.sha256(pinned).hexdigest()
    if held is not None:
        (home / "inputs").mkdir(parents=True, exist_ok=True)
        (home / "inputs" / pin).write_bytes(held)
    opened, left = _input_fds(monkeypatch)
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "failed", result.reasons
    assert said in result.reasons[0] and "wordlist" in result.reasons[0]
    assert _failure(result) == "harness" and result.failure_class == failure.INFRA_FATAL
    assert result.failure_class not in failure.COUNTED
    assert records.chain("lab-001")[-1]["data"]["args_sha256"] == result.call["args_sha256"]
    assert fake.runs == [] and fake.events == []
    if said.startswith("larger than"):
        # Refused from the descriptor's size before any file object owns it, so the check closes the descriptor itself.
        assert len(opened) == 1 and left == [], (opened, left)


@pytest.mark.parametrize("kind", ["directory", "fifo", "symlink"])
def test_an_input_member_that_is_not_a_regular_file_never_starts_the_tool(verified, home, monkeypatch, kind):
    # The member is checked from its open descriptor before any file object is made, and a symlink is never followed,
    # so each of these is the harness's own refusal with nothing started.
    fake = _hashed_nmap(monkeypatch, cap=len(WORDS))
    pin = hashlib.sha256(WORDS).hexdigest()
    (home / "inputs").mkdir(parents=True)
    held = home / "inputs" / pin
    if kind == "directory":
        held.mkdir()
    elif kind == "fifo":
        os.mkfifo(held)
    else:
        (home / "words").write_bytes(WORDS)
        held.symlink_to(home / "words")
    opened, left = _input_fds(monkeypatch)
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "failed", result.reasons
    assert "is not a regular file" in result.reasons[0] and "wordlist" in result.reasons[0]
    assert _failure(result) == "harness" and result.failure_class == failure.INFRA_FATAL
    assert fake.runs == [] and fake.events == []
    # A directory and a pipe open and are refused from the descriptor, which is closed; a symlink never opens.
    assert len(opened) == (0 if kind == "symlink" else 1) and left == [], (opened, left)


def test_an_input_member_that_grows_past_its_cap_while_it_is_read_never_starts_the_tool(verified, home, monkeypatch):
    # The descriptor says the member is exactly its cap and the file holds one byte more: the check reads one byte past
    # the size it was told, never more, so it sees the growth and refuses the member though its first cap bytes hash to the pin.
    cap = 16
    fake = _hashed_nmap(monkeypatch, cap=cap)
    held = b"y" * (cap + 1)
    pin = hashlib.sha256(held[:cap]).hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(held)
    opened, left = _input_fds(monkeypatch)
    real_fstat, real_fdopen = os.fstat, os.fdopen
    told: list[int] = []
    asked: list[int] = []
    wrapped: list[int] = []

    # Only the member's own descriptor, the first time each is asked of it: a later open can reuse its number.
    def fstat(fd):
        info = real_fstat(fd)
        if fd not in opened or told:
            return info
        told.append(cap)
        return os.stat_result((*tuple(info)[:6], cap, *tuple(info)[7:10]))

    class Counted:
        def __init__(self, handle):
            self._handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._handle.close()

        def read(self, n=-1):
            asked.append(n)
            return self._handle.read(n)

    def fdopen(fd, *args, **kwargs):
        handle = real_fdopen(fd, *args, **kwargs)
        if fd not in opened or wrapped:
            return handle
        wrapped.append(fd)
        return Counted(handle)

    monkeypatch.setattr(run.os, "fstat", fstat)
    monkeypatch.setattr(run.os, "fdopen", fdopen)
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "failed", result.reasons
    assert result.reasons[0] == f"input wordlist: the member inputs/{pin} grew past its {cap} byte cap while it was read"
    assert _failure(result) == "harness" and result.failure_class == failure.INFRA_FATAL
    assert fake.runs == [] and fake.events == []
    assert told == [cap] and asked == [min(cap, cap) + 1], (told, asked)
    assert len(opened) == 1 and left == [], (opened, left)


def test_an_input_member_that_matches_its_hash_reaches_the_tool(verified, home, monkeypatch):
    fake = _hashed_nmap(monkeypatch, cap=len(WORDS))
    pin = hashlib.sha256(WORDS).hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(WORDS)
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert len(fake.tools) == 1 and pin in fake.tools[0].argv


def _input_stream(members):
    """The input frames the harness sends after a control header that pins `members`: frames.write, unchanged."""
    out = io.BytesIO()
    frames.write(out, members)
    return out.getvalue()


def test_an_input_member_reaches_the_container_as_frames(verified, home, monkeypatch):
    # The bytes check_input_members hashed travel after the control header as input frames, and the header pins
    # their size and the hash the call named; the fake wrapper checks them as the real one does and hands the tool
    # the verified bytes on its stdin.
    fake = _hashed_nmap(monkeypatch, cap=len(WORDS))
    pin = hashlib.sha256(WORDS).hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(WORDS)
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (tool,) = fake.tools
    assert tool.header is not None and tool.stdin is not None
    assert tool.header.startswith(wire.MAGIC_INPUTS)
    assert bytes([1, len("wordlist")]) + b"wordlist" + len(WORDS).to_bytes(8, "big") + bytes.fromhex(pin) in tool.header
    sent = _input_stream([("wordlist", WORDS)])
    assert tool.stdin.startswith(tool.header + sent)
    assert set(tool.stdin[len(tool.header) + len(sent):]) <= set(wire.HEARTBEAT)
    member, end = frames.read(io.BytesIO(sent), {"wordlist": len(WORDS)})
    assert isinstance(member, frames.Member) and member.data == WORDS and member.sha256 == pin
    assert isinstance(end, frames.End) and end.status == 0
    assert tool.handed == WORDS


def test_a_call_with_no_sha256_input_sends_no_input_frame(verified, home, monkeypatch):
    # nmap declares no sha256 input: its header is the plain one and only heartbeats follow it.
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (tool,) = fake.tools
    assert tool.header is not None and tool.stdin is not None
    assert tool.header.startswith(wire.MAGIC) and tool.stdin.startswith(tool.header)
    assert set(tool.stdin[len(tool.header):]) <= set(wire.HEARTBEAT)
    assert tool.handed is None


def test_the_wrapper_refusing_an_input_fails_the_call_as_the_tools_and_not_counted(verified, home, monkeypatch, capsys):
    # The harness's own check passes, and what reaches the container is other bytes than the ones the header pins: the
    # wrapper refuses them before the tool starts, writes no frame and exits wire.INPUT_REFUSED. The call fails as the
    # tool's, with nothing stored and nothing the graph or a run credential counts.
    fake = _hashed_nmap(monkeypatch, cap=len(WORDS) + 8)
    asked: list[fakebackend.Run] = []
    fake.answers["nmap.service_scan"] = lambda r: asked.append(r) or NMAP_XML
    pin = hashlib.sha256(WORDS).hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(WORDS)
    real_check = run.check_input_members

    def swapped(prof, values, *args, **kwargs):
        why = real_check(prof, values, *args, **kwargs)
        for held in [*args, *kwargs.values()]:
            held["wordlist"] = b"other words\n"
        return why

    monkeypatch.setattr(run, "check_input_members", swapped)
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "failed", result.reasons
    assert result.exit_code == wire.INPUT_REFUSED
    assert result.reasons == ["the in-image wrapper refused an input member before the tool started"]
    assert result.failure_class == failure.TOOL and result.failure_class not in failure.COUNTED
    assert _failure(result) == "output_manifest" and _failure(result) not in graph.COUNTED_FAILURES
    assert result.evidence_sha256 is None
    entry = records.chain("lab-001")[-1]["data"]
    assert entry["reason_code"] == run.OUTPUT_MANIFEST
    (tool,) = fake.tools
    assert asked == [] and tool.handed is None
    # What the wrapper said on stderr when it refused is kept sealed beside the record.
    said = sealed.evidence_bytes("lab-001", sealed.body(result.record)["stderr_sha256"])
    assert said.startswith(b"knight-wrapper: input refused: pin: input wordlist ")
    # The record keeps no detail for this refusal, so knight audit attempts names the code and points at none.
    assert "detail" not in sealed.body(result.record)
    assert cli.main(["audit", "attempts", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "reason code output_manifest" in out and "detail in the sealed run record" not in out


def test_an_output_cap_over_the_ceiling_never_starts_the_tool(verified, home, monkeypatch):
    # The ceiling is container.MAX_OUTPUT, which profile.py cannot import (container imports profile), so run.py checks it.
    fake = _hashed_nmap(monkeypatch, cap=len(WORDS), output={"scan.xml": {"max_bytes": container.MAX_OUTPUT + 1}})
    pin = hashlib.sha256(WORDS).hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(WORDS)
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "failed" and "scan.xml" in result.reasons[0] and str(container.MAX_OUTPUT) in result.reasons[0]
    assert _failure(result) == "harness" and result.failure_class == failure.INFRA_FATAL
    assert fake.runs == [] and fake.events == []


MARKER = b"<!-- knight member marker 5c1e -->"
MEMBER = NMAP_XML + MARKER
# "scan.xml" is 8 bytes, so the header frame is 4 + 2 + 1 + 8 + 8 bytes and the final frame is 1 + 4 + 2.
HEADER, FINAL = 23, 7


def _framed_nmap(monkeypatch, cap=1024, output=None, may_be_empty=()):
    """nmap's profile with an `output` key that declares one member, scan.xml, under `cap` bytes.

    With `output`, the profile declares those members instead and names no parser, put in after the profile is checked:
    profile.validate refuses any count but one, since the in-image wrapper fills one member (wire.MEMBERS), and these
    stand-ins feed run.py's reader several. No control header can name several members (wire.header refuses it), so
    such a call runs unwrapped on the fake and its scripted stream reaches the reader as written. Each name in
    `may_be_empty` is marked so after the profile is checked too, since profile.validate lets only naabu mark one.
    """
    data = dict(profile.load("scout", "nmap").data, output={"scan.xml": {"max_bytes": 1024 if cap is None else cap}})
    profile.validate(data, "scout", "nmap")
    if output is not None:
        del data["parser"]
        data["output"] = output
        monkeypatch.setattr(container, "wrapped", lambda prof, isolation: False)
    data["output"] = {name: dict(spec, may_be_empty=True) if name in may_be_empty else spec for name, spec in data["output"].items()}
    real_read = profile.read
    # The harness reads a profile once (profile.read) and hashes those bytes, so the stand-in is the bytes of `data`.
    monkeypatch.setattr(profile, "read", lambda lane, tool, root=None, catalog_profile=None: (profile.Profile(data), f"profiles/{lane}/{tool}.yaml", yaml.safe_dump(data).encode()) if tool == "nmap" else real_read(lane, tool, root, catalog_profile))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    return fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))


def _flipped(raw, at):
    return raw[:at] + bytes([raw[at] ^ 0x01]) + raw[at + 1 :]


def _two_members(raw):
    # The header declares one member; the same member frame is sent twice before the final frame.
    return raw[:HEADER] + raw[HEADER:-FINAL] * 2 + raw[-FINAL:]


GOOD = fakebackend.framed([("scan.xml", MEMBER)])
VIOLATIONS = [
    # (the profile's cap for scan.xml, what the tool writes, the reason code the reader gives)
    # The header's cap is the body's length, over the profile's 64, so the reader refuses it in the header.
    (64, fakebackend.framed([("scan.xml", MEMBER)]), "oversize"),
    # The header's cap of 64 is under the profile's 1024 and the body is over 64, so the reader refuses it at the body's
    # length field, before any body byte.
    (1024, fakebackend.framed([("scan.xml", MEMBER)], caps={"scan.xml": 64}), "oversize"),
    (1024, _flipped(GOOD, len(GOOD) - FINAL - 1), "hash"),
    (1024, GOOD[: len(GOOD) - FINAL - 20], "truncated"),
    (1024, _two_members(GOOD), "extra"),
    (1024, fakebackend.framed([("scan.xml", MEMBER)], status=3), "status"),
    # The header declares scan.xml and the final frame counts no member: the reader refuses a declared member that never arrives.
    (1024, GOOD[:HEADER] + bytes([frames.FINAL]) + bytes(6), "count"),
]
VIOLATION_IDS = ["oversize-declared", "oversize-body", "wrong-hash", "truncated-frame", "more-members-than-declared", "status-disagrees-with-exit", "no-member"]


@pytest.mark.parametrize(("cap", "written", "reason"), VIOLATIONS, ids=VIOLATION_IDS)
def test_a_manifest_violation_fails_the_call_with_output_manifest(verified, home, monkeypatch, cap, written, reason):
    # The frames are all read before any is used: a violation anywhere fails the call as the tool's, stores nothing and
    # is not counted against the run.
    fake = _framed_nmap(monkeypatch, cap)
    fake.answers["nmap.service_scan"] = lambda r: written
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert _failure(result) == "output_manifest" and reason in result.reasons[0]
    assert result.failure_class == failure.TOOL and result.failure_class not in failure.COUNTED
    assert result.evidence_sha256 is None and result.assets is None
    body = sealed.body(result.record)
    assert body["output"] == "framed" and "members" not in body and "stderr_sha256" not in body
    assert "output_manifest" in run.FAILURES


@pytest.mark.parametrize(("case", "said"), [("oversize-declared", "declared cap"), ("oversize-body", "body of 'scan.xml' is")], ids=["declared", "body"])
def test_each_oversize_case_is_refused_where_it_says(verified, home, monkeypatch, case, said):
    # The two oversize cases give one reason code, so the sealed detail says which check refused each: the header's
    # declared cap against the profile's, or the body's length against the header's cap.
    cap, written, _ = VIOLATIONS[VIOLATION_IDS.index(case)]
    assert len(MEMBER) > 64 and (cap == 64 or len(MEMBER) <= cap)
    fake = _framed_nmap(monkeypatch, cap)
    fake.answers["nmap.service_scan"] = lambda r: written
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert _failure(result) == "output_manifest" and result.reasons == ["the tool's output broke its declared manifest: oversize"]
    detail = sealed.body(result.record)["detail"]
    assert len(detail) == 1 and said in detail[0], detail


def test_a_manifest_violation_writes_no_tool_text_to_the_chain(verified, home, monkeypatch):
    # The reader's message quotes what the tool wrote, such as a member name its header declares. The chain outlives the
    # shred of the engagement's evidence (decision 0022, item 10), so it keeps a fixed reason with the reader's code and
    # the full text goes only into the sealed run record.
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: fakebackend.framed([("knightcanary36sealme", MEMBER)])
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and _failure(result) == "output_manifest"
    assert result.reasons == ["the tool's output broke its declared manifest: undeclared"]
    entry = records.chain("lab-001")[-1]["data"]
    assert entry["reasons"] == result.reasons and entry["reason_code"] == run.OUTPUT_MANIFEST
    assert "knightcanary36sealme" not in audit.chain_path("lab-001").read_text()
    assert any("knightcanary36sealme" in line for line in sealed.body(result.record)["detail"])


@pytest.mark.parametrize(
    ("code", "written", "kind", "klass"),
    [
        (1, b"", "tool_exit", failure.TOOL),
        (1, fakebackend.framed([("scan.xml", MEMBER)], status=1), "tool_exit", failure.TOOL),
        (137, GOOD[:HEADER], "tool_exit", failure.TOOL),
        (125, b"", "docker", failure.INFRA_TRANSIENT),
        (126, b"", "docker", failure.INFRA_TRANSIENT),
        (127, b"", "docker", failure.INFRA_TRANSIENT),
    ],
    ids=["exit-1-no-member", "exit-1-whole-stream", "killed", "docker-125", "docker-126", "docker-127"],
)
def test_a_framed_call_that_exits_non_zero_keeps_its_exit_class(verified, home, monkeypatch, code, written, kind, klass):
    # The exit is classed before any frame is read, so a tool that failed, was killed or never started under docker run
    # is recorded as that, never as a broken manifest, and nothing of its stream is stored.
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: (code, written, b"")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == code
    assert _failure(result) == kind and result.failure_class == klass
    assert result.reasons[0].startswith(f"tool exited with {code}")
    assert result.evidence_sha256 is None and result.assets is None
    body = sealed.body(result.record)
    assert body["output"] == "framed" and "members" not in body


def test_a_wrapped_call_sends_its_control_header_before_any_heartbeat(verified, home, monkeypatch):
    # A call whose profile declares `output` runs under the wrapper, and the harness's feed writes
    # its stdin: the control header first, whole, then only heartbeats, one each interval while the tool runs.
    monkeypatch.setattr(wire, "INTERVAL_SECONDS", 0.01)
    fake = _framed_nmap(monkeypatch)

    def slow(r):
        # The tool runs until the header and two heartbeats have arrived, a condition wait and no
        # sleep, so a loaded worker cannot fail the test with the product right (pipeline row 13).
        assert r.feed is not None, "the fake wrapper gave the answer no stdin to wait on"
        assert r.feed.arrived(len(r.header) + 2, timeout=30), "the header and two heartbeats did not arrive in 30 seconds"
        return NMAP_XML

    fake.answers["nmap.service_scan"] = slow
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (tool,) = fake.tools
    header = tool.header
    assert header is not None and header.startswith(wire.MAGIC)
    assert header == wire.header(tool.prof.binary, tool.argv[1:], int.from_bytes(header[4:12], "big"), [("scan.xml", 1024)])
    assert tool.stdin is not None and tool.stdin.startswith(header)
    beats = tool.stdin[len(header):]
    assert len(beats) >= 2 and set(beats) == set(wire.HEARTBEAT)
    # The fake wrapper framed what the tool wrote, so the call records framed and keeps the member it verified.
    body = sealed.body(result.record)
    assert body["output"] == "framed" and [m["name"] for m in body["members"]] == ["scan.xml"]
    assert result.evidence_sha256 == hashlib.sha256(NMAP_XML).hexdigest()


def test_a_lost_heartbeat_in_the_fake_kills_the_tool_and_records_a_kill(verified, home, monkeypatch):
    # The wrapper that hears no heartbeat for its loss window kills the tool, withholds its member, ends the stream in a
    # kill frame that names the heartbeat and exits 137; the harness classes that exit before it links a member, as a
    # tool killed, with the kill the frame names, and its feed meets a closed pipe and stops.
    monkeypatch.setattr(wire, "INTERVAL_SECONDS", 0.01)
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: pytest.fail("a tool killed for a lost heartbeat wrote nothing the harness reads")
    fake.heartbeat_lost = lambda r: True
    result = run.execute(dict(SCAN), verified[0], verified[2])
    (tool,) = fake.tools
    assert ("heartbeat_lost", tool.name) in fake.events
    assert tool.stdin == tool.header
    assert result.status == "failed" and result.exit_code == 137
    assert result.reasons == ["tool exited with 137 (the in-image wrapper killed it when the harness's heartbeat stopped)"]
    assert _failure(result) == "tool_exit" and result.failure_class == failure.TOOL
    assert result.evidence_sha256 is None
    body = sealed.body(result.record)
    assert body["output"] == "framed" and "members" not in body


# The shipped nmap and naabu profiles each declare one output member, so a call to either runs under
# the wrapper, which the fake plays, and records framed. The tool's raw output is what the fake wrapper frames.
SCOUT_MEMBERS = [("nmap", "scan.xml", NMAP_XML), ("naabu", "ports.jsonl", NAABU_JSON)]


@needs_opa
@pytest.mark.parametrize(("tool", "member", "written"), SCOUT_MEMBERS, ids=[t for t, _, _ in SCOUT_MEMBERS])
def test_a_scout_call_records_framed_and_stores_its_member(verified, home, monkeypatch, tool, member, written):
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers[profile.load("scout", tool).data["id"]] = lambda r: written
    result = run.execute(dict(SCAN, tool=tool), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (call,) = fake.tools
    assert call.header is not None and call.header.startswith(wire.MAGIC)
    body = sealed.body(result.record)
    digest = hashlib.sha256(written).hexdigest()
    assert body["output"] == "framed"
    assert body["members"] == [{"name": member, "sha256": digest, "bytes": len(written)}]
    assert result.evidence_sha256 == digest and sealed.evidence_bytes("lab-001", digest) == written
    # The parser reads the member as it read the whole output before.
    assert result.assets


@needs_opa
def test_the_scout_lab_lookup_still_reads_plain_output(verified, home, monkeypatch):
    # The lab name lookup runs nmap's own list scan in resolve mode with the same profile, which now declares a member:
    # the lookup runs the tool itself and reads its plain XML, and only the scan after it runs under the wrapper.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    lookup, scan = fake.runs[0], fake.tools[-1]
    assert lookup.resolving and lookup.prof.output_manifest is not None
    assert lookup.header is None and lookup.stdin is None
    assert not scan.resolving and scan.header is not None
    assert scan.argv[-1] == "172.18.0.2"
    assert sealed.body(result.record)["output"] == "framed"


def _files(*roots):
    return {p for root in roots for p in root.rglob("*") if p.is_file()}


@pytest.mark.parametrize(("cap", "written", "reason"), VIOLATIONS, ids=VIOLATION_IDS)
def test_a_failed_member_leaves_no_file_under_knight_home_or_temp(verified, home, tmp_path, monkeypatch, cap, written, reason):
    # A member that was read whole and then refused, the wrong hash case among them, is never written anywhere.
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    fake = _framed_nmap(monkeypatch, cap)
    fake.answers["nmap.service_scan"] = lambda r: (0, written, b"the tool's own stderr " + MARKER)
    home.mkdir(parents=True, exist_ok=True)
    before = _files(home, temp)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert _failure(result) == "output_manifest"
    added = _files(home, temp) - before
    # The call made the engagement's key (file custody, its keys/ folder and the evidence_key entry); its evidence folder is its own.
    evidence = sealed.evidence_file("lab-001", "0" * 64).parent
    assert not [p for p in added if p.is_relative_to(evidence) or p.is_relative_to(temp)]
    assert not [p for p in _files(home, temp) if MARKER in p.read_bytes()]


def test_a_profile_without_output_keeps_the_whole_output_path_and_says_unwrapped(verified, home, monkeypatch):
    fake = _unwrapped_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    assert profile.read("scout", "nmap")[0].output_manifest is None
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert result.evidence_sha256 == hashlib.sha256(NMAP_XML).hexdigest()
    assert sealed.evidence_bytes("lab-001", result.evidence_sha256) == NMAP_XML
    assert [(a["address"], a["port"]) for a in result.assets] == [("172.18.0.2", 3000)]
    body = sealed.body(result.record)
    assert body["output"] == "unwrapped" and "members" not in body


def test_a_framed_call_parses_its_one_verified_member(verified, home, monkeypatch):
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: GOOD
    handed = []
    real_parse = run.parsers.parse
    monkeypatch.setattr(run.parsers, "parse", lambda name, raw: handed.append(raw) or real_parse(name, raw))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    digest = hashlib.sha256(MEMBER).hexdigest()
    assert handed == [MEMBER]
    assert result.evidence_sha256 == digest and sealed.evidence_bytes("lab-001", digest) == MEMBER
    assert MEMBER not in sealed.evidence_file("lab-001", digest).read_bytes()
    assert [(a["address"], a["port"]) for a in result.assets] == [("172.18.0.2", 3000)]
    body = sealed.body(result.record)
    assert body["output"] == "framed"
    assert body["members"] == [{"name": "scan.xml", "sha256": digest, "bytes": len(MEMBER)}]


TWO = {"a": {"max_bytes": 1024}, "b-2.txt": {"max_bytes": 1024}}


def test_a_framed_tool_without_a_parser_seals_every_member_in_stream_order(verified, home, monkeypatch):
    # A guard: it passes on the code as it is. A profile with a parser declares exactly one member, so only a profile
    # without one reaches store_members with several.
    sent = [("b-2.txt", b"the second declared member, sent first " + MARKER), ("a", b"the first declared member, sent second " + MARKER)]
    fake = _framed_nmap(monkeypatch, output=TWO)
    fake.answers["nmap.service_scan"] = lambda r: fakebackend.framed(sent)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    digests = [hashlib.sha256(data).hexdigest() for _, data in sent]
    body = sealed.body(result.record)
    assert body["output"] == "framed"
    assert body["members"] == [{"name": name, "sha256": digest, "bytes": len(data)} for (name, data), digest in zip(sent, digests, strict=True)]
    for (_, data), digest in zip(sent, digests, strict=True):
        assert sealed.evidence_bytes("lab-001", digest) == data
        assert data not in sealed.evidence_file("lab-001", digest).read_bytes()
    assert result.evidence_sha256 == digests[0]
    assert result.assets is None


def test_a_framed_tool_without_a_parser_that_sends_no_member_is_refused(verified, home, monkeypatch):
    # A stream with no member cannot pass the reader, whose header declares 1 to 64 members, each of which must arrive,
    # so no record lists an empty `members`; store_members of no member stores nothing.
    fake = _framed_nmap(monkeypatch, output=TWO)
    fake.answers["nmap.service_scan"] = lambda r: fakebackend.framed([])
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and _failure(result) == "output_manifest"
    assert result.reasons == ["the tool's output broke its declared manifest: header"]
    assert result.evidence_sha256 is None and "members" not in sealed.body(result.record)
    assert run.store_members("lab-001", []) == []


@pytest.mark.parametrize("stderr, label", [(0, "clean"), (3, "spoke")])
def test_an_empty_member_the_profile_marks_is_sealed_empty_and_says_whether_the_tool_spoke(verified, home, monkeypatch, stderr, label):
    # A run that found nothing sends an empty frame the wrapper measured; one whose tool wrote to stderr is never a
    # clean negative, so the record says which.
    sent = [("b-2.txt", b"the member with a body " + MARKER), ("a", frames.Measured(stderr=stderr))]
    fake = _framed_nmap(monkeypatch, output=TWO, may_be_empty=("a",))
    fake.answers["nmap.service_scan"] = lambda r: fakebackend.framed(sent)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    empty = hashlib.sha256(b"").hexdigest()
    first = hashlib.sha256(sent[0][1]).hexdigest()
    assert sealed.body(result.record)["members"] == [
        {"name": "b-2.txt", "sha256": first, "bytes": len(sent[0][1])},
        {"name": "a", "sha256": empty, "bytes": 0, "empty": label},
    ]
    assert sealed.evidence_bytes("lab-001", empty) == b""


def test_an_empty_member_the_profile_does_not_mark_is_refused(verified, home, monkeypatch):
    fake = _framed_nmap(monkeypatch, output=TWO, may_be_empty=("b-2.txt",))
    fake.answers["nmap.service_scan"] = lambda r: fakebackend.framed([("b-2.txt", b"body"), ("a", frames.Measured())])
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and _failure(result) == "output_manifest"
    assert result.reasons == ["the tool's output broke its declared manifest: empty"]
    assert "members" not in sealed.body(result.record)


def test_a_member_the_store_files_under_another_hash_is_knights_own_fault(monkeypatch):
    # The store hashes the bytes the reader verified, so a different digest back is a harness error, never stored as is.
    member = frames.Member("a", b"body", hashlib.sha256(b"body").hexdigest())
    monkeypatch.setattr(run, "store_evidence", lambda engagement, data: "0" * 64)
    with pytest.raises(RuntimeError, match=r"^member a was stored under 0{64}, not the [0-9a-f]{64} its frame verified$"):
        run.store_members("lab-001", [member])


def test_run_store_evidence_hands_the_store_one_sealed_chunk_at_a_time(monkeypatch):
    from knight import evidence

    real, handed = records.store_stream, []

    def spy(engagement, chunks):
        return real(engagement, (handed.append(len(chunk)) or chunk for chunk in chunks))

    monkeypatch.setattr(records, "store_stream", spy)
    data = bytes(range(256)) * 600
    sealed.key("lab-001")
    assert run.store_evidence("lab-001", data) == hashlib.sha256(data).hexdigest()
    assert handed == [evidence.CHUNK, evidence.CHUNK, len(data) - 2 * evidence.CHUNK]
    assert sealed.evidence_bytes("lab-001", hashlib.sha256(data).hexdigest()) == data


STREAM_CANARY = b"knightcanary36stream"


def test_a_verified_member_leaves_no_plaintext_under_knight_home(verified, home, monkeypatch):
    # The exit clause's pin: it passes at the parent too, since slice 2.1 sealed every whole output; the member here
    # spans three sealed chunks, and now it is sealed as a stream, through a temporary name, into its keyed name.
    from knight import evidence, paths

    member = NMAP_XML + b"<!-- " + STREAM_CANARY + b" -->" + b"\n" * (2 * evidence.CHUNK)
    fake = _framed_nmap(monkeypatch, cap=3 * evidence.CHUNK)
    fake.answers["nmap.service_scan"] = lambda r: fakebackend.framed([("scan.xml", member)])
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    digest = hashlib.sha256(member).hexdigest()
    assert result.evidence_sha256 == digest and sealed.body(result.record)["members"][0]["sha256"] == digest
    held = [p for p in _files(paths.home()) if STREAM_CANARY in p.read_bytes()]
    assert held == []
    assert sealed.evidence_bytes("lab-001", digest) == member
    assert [p.name for p in sealed.evidence_file("lab-001", digest).parent.iterdir() if p.name.startswith(".")] == []


HALT_CANARY = b"knightcanary36halted"
HALT_CAUSES = ["halt-file", "lane-stopped", "run-killed"]


def _halt_while_the_tool_runs(monkeypatch, fake, cause, written):
    """The tool writes `written` and exits 137, and `cause` stops the call while it runs; the keyword arguments for run.execute.

    The halt's sweep is left out, so the fake's tool is not killed before it answers: Docker hands back what a killed
    tool wrote before the kill, and this is that stream.
    """
    ran: list[bool] = []
    fake.answers["nmap.service_scan"] = lambda r: ran.append(True) or (137, written, b"")
    if cause == "halt-file":
        monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [])
        fake.on_tool = lambda r: None if r.resolving else audit.halt("lab-001", "drill", "tester")
        return {}
    if cause == "lane-stopped":
        return {"lane_stopped": lambda: LANE_STOP if ran else None}
    return {"run_killed": lambda: (authorize.PROOF_STALE, "the owner's proof went stale") if ran else None}


@pytest.mark.parametrize("cause", HALT_CAUSES)
def test_a_halted_framed_call_stores_nothing_its_tool_wrote(verified, home, monkeypatch, cause):
    # A framed stream is trusted only once every frame verifies, and a halted tool never reaches a verified final
    # frame, so nothing of what it wrote is kept: the record says the output was framed and lists no member.
    fake = _framed_nmap(monkeypatch)
    written = fakebackend.framed([("scan.xml", MEMBER + HALT_CANARY)])
    result = run.execute(dict(SCAN), verified[0], verified[2], **_halt_while_the_tool_runs(monkeypatch, fake, cause, written))
    assert result.status == "halted", result.reasons
    assert result.exit_code == 137 and result.evidence_sha256 is None
    body = sealed.body(result.record)
    assert body["output"] == "framed" and "members" not in body and "stderr_sha256" not in body
    evidence = records.engagement_dir("lab-001") / "evidence"
    assert not evidence.exists() or _files(evidence) == set()


def test_a_framed_call_halted_at_the_window_end_records_as_before(verified, home, monkeypatch):
    # A pin beside the test above: a window end halt hands `halt` no process, so the guard leaves its record as it was,
    # with no `output` key and nothing stored.
    fake = _framed_nmap(monkeypatch)
    fake.hang = lambda r: not r.resolving
    _seconds_before_the_window_end(monkeypatch, verified[0], 90)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "halted" and _calls()[-1]["cause"] == "window_closed", result.reasons
    assert result.evidence_sha256 is None and "output" not in sealed.body(result.record)


@pytest.mark.parametrize("cause", HALT_CAUSES)
def test_a_halted_unwrapped_call_still_keeps_what_its_tool_wrote(verified, home, monkeypatch, cause):
    # A pin beside the test above: a profile with no `output` key keeps what its halted tool wrote, as before, and its
    # record names no `output`.
    fake = _unwrapped_nmap(monkeypatch)
    written = NMAP_XML + HALT_CANARY
    result = run.execute(dict(SCAN), verified[0], verified[2], **_halt_while_the_tool_runs(monkeypatch, fake, cause, written))
    assert result.status == "halted", result.reasons
    assert result.evidence_sha256 == hashlib.sha256(written).hexdigest()
    assert sealed.evidence_bytes("lab-001", result.evidence_sha256) == written
    assert "output" not in sealed.body(result.record)


# --- The frame reader reads a framed call's stdout as the capture gets it ---
# Each test below failed before its change: the capture kept a framed call's whole stdout in memory, the reader read it
# from that copy once the call had returned, and records.py had no stage_stream or link_staged to seal a member under a
# temporary name.


def test_a_framed_call_never_holds_more_than_one_chunk_of_its_stream(verified, home, monkeypatch):
    # A member three chunks long: the reader is handed the stream one read of at most a chunk at a time, and the box
    # hands back no copy of it.
    member = MEMBER + b"\n" * (3 * frames.CHUNK)
    written = fakebackend.framed([("scan.xml", member)])
    fake = _framed_nmap(monkeypatch, cap=4 * frames.CHUNK)
    fake.answers["nmap.service_scan"] = lambda r: written
    real_run, returned = fake.run, []

    def box_run(prof, argv, image, isolation, **kwargs):
        outcome = real_run(prof, argv, image, isolation, **kwargs)
        if isolation.mode != container.RESOLVE:
            # The name lookup before the tool is unwrapped, so it keeps its stdout as before.
            returned.append(outcome.proc.stdout)
        return outcome

    monkeypatch.setattr(fake, "run", box_run)
    real_read, reads = frames.read, []

    class Counted:
        # The consumer's stream as the reader sees it, each read's size counted.
        def __init__(self, stream):
            self.stream = stream

        def read(self, n=-1):
            chunk = self.stream.read(n)
            reads.append(len(chunk))
            return chunk

    monkeypatch.setattr(frames, "read", lambda stream, *args, **kwargs: real_read(Counted(stream), *args, **kwargs))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert returned == [b""]
    assert sum(reads) == len(written) and max(reads) <= frames.CHUNK
    assert sealed.evidence_bytes("lab-001", result.evidence_sha256) == member


def _staged(monkeypatch, then=None):
    """Spy on records.stage_stream and records.link_staged: whether each staged member's temporary file existed once it
    was staged, and each link; `then`, when given, runs after each stage."""
    real_stage, real_link, staged, linked = records.stage_stream, records.link_staged, [], []

    def stage(engagement, chunks):
        held = real_stage(engagement, chunks)
        staged.append(held.temp.exists() and held.temp.name.startswith("."))
        if then is not None:
            then()
        return held

    def link(held):
        linked.append(held.digest)
        return real_link(held)

    monkeypatch.setattr(records, "stage_stream", stage)
    monkeypatch.setattr(records, "link_staged", link)
    return staged, linked


def _no_evidence():
    evidence = records.engagement_dir("lab-001") / "evidence"
    return not evidence.exists() or _files(evidence) == set()


def test_a_violation_after_the_first_member_links_no_member(verified, home, monkeypatch):
    # The first member verifies and is sealed under a temporary name; the second's hash is wrong, so neither is linked
    # and the first one's temporary file is gone.
    sent = [("b-2.txt", b"the first member, which verifies " + MARKER), ("a", b"the second member, whose hash breaks " + MARKER)]
    written = fakebackend.framed(sent)
    fake = _framed_nmap(monkeypatch, output=TWO)
    fake.answers["nmap.service_scan"] = lambda r: _flipped(written, len(written) - FINAL - 1)
    staged, linked = _staged(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and _failure(result) == "output_manifest"
    assert result.reasons == ["the tool's output broke its declared manifest: hash"]
    assert staged == [True] and linked == []
    assert result.evidence_sha256 is None and "members" not in sealed.body(result.record)
    assert _no_evidence()


def test_a_halt_while_members_are_read_removes_every_temporary_file(verified, home, monkeypatch):
    # The halt lands once the member is sealed under its temporary name, before the call returns: the call is halted,
    # nothing is linked and the temporary file is gone.
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: GOOD
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [])
    staged, linked = _staged(monkeypatch, then=lambda: audit.halt("lab-001", "drill", "tester"))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "halted", result.reasons
    assert staged == [True] and linked == []
    body = sealed.body(result.record)
    assert body["output"] == "framed" and "members" not in body and result.evidence_sha256 is None
    assert _no_evidence()


@pytest.mark.parametrize(
    ("code", "status", "kind"),
    [(1, 1, "tool_exit"), (2, 0, "tool_exit"), (0, 1, "output_manifest")],
    ids=["tool-failed", "exit-and-final-frame-disagree", "final-frame-says-failed"],
)
def test_the_exit_is_classed_before_any_member_is_linked(verified, home, monkeypatch, code, status, kind):
    # Every frame verifies and the member is sealed under its temporary name, but the process's exit, or the final
    # frame's status, says the tool failed: the call is classed by that and its member is never linked.
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: (code, fakebackend.framed([("scan.xml", MEMBER)], status=status), b"")
    staged, linked = _staged(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == code and _failure(result) == kind
    assert staged == [True] and linked == []
    assert result.evidence_sha256 is None and "members" not in sealed.body(result.record)
    assert _no_evidence()


def test_a_framed_call_that_exits_zero_links_each_member_once_every_frame_is_read(verified, home, monkeypatch):
    # The pin beside the test above: a call whose final frame matches its exit links what it staged, once.
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: GOOD
    staged, linked = _staged(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert staged == [True] and linked == [hashlib.sha256(MEMBER).hexdigest()] == [result.evidence_sha256]
    folder = records.engagement_dir("lab-001") / "evidence"
    assert [p.name for p in folder.iterdir() if p.name.startswith(".")] == []


# --- The stdout a call keeps is its catalog entry's max_output_mb ---


def _catalog_max_output_mb(monkeypatch, mb=1):
    """binding.read_catalog gives the checkout's catalog with `max_output_mb: mb` on nmap, so the hash and the cap come
    from one read; returns those bytes."""
    doc = yaml.safe_load(binding.read_catalog())
    doc["catalog"]["tools"]["nmap"]["max_output_mb"] = mb
    raw = yaml.safe_dump(doc, sort_keys=False).encode()
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: raw)
    return raw


def _without_output(monkeypatch, tool="nmap"):
    """The scout profile of `tool` as the checkout has it with no `output` key, so its calls run their tool unwrapped
    whatever the shipped profile declares; for a test of the unwrapped path. The harness reads a profile once
    (profile.read) and hashes those bytes, so the stand-in is the bytes of the stripped profile."""
    real_read = profile.read
    data = {key: value for key, value in real_read("scout", tool)[0].data.items() if key != "output"}
    profile.validate(data, "scout", tool)

    def read(lane, name, root=None, catalog_profile=None):
        if lane == "scout" and name == tool and catalog_profile is None:
            return profile.Profile(data), f"profiles/{lane}/{name}.yaml", yaml.safe_dump(data).encode()
        return real_read(lane, name, root, catalog_profile)

    monkeypatch.setattr(profile, "read", read)


def _unwrapped_nmap(monkeypatch):
    _without_output(monkeypatch)
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    return fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))


def test_a_tool_whose_catalog_sets_max_output_mb_runs_under_that_cap(verified, home, monkeypatch):
    # The key was hashed into exec_sha256 while the container kept up to the harness cap. Now the tool's spec carries
    # the cap its exec_sha256 records, and the name lookup keeps the harness cap.
    fake = _unwrapped_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    raw = _catalog_max_output_mb(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    bound = binding.members("scout", "nmap", None, dict(SCAN["inputs"]), catalog_raw=raw)
    assert bound["limits"]["max_output_mb"] == 1 and result.call["exec_sha256"] == binding.digest(bound)
    (tool,) = fake.tools
    assert tool.isolation.max_output == binding.MIB
    assert [r.isolation.max_output for r in fake.resolves] == [None]


@pytest.mark.parametrize("over", [0, 1, 4096], ids=["at-the-cap", "one-byte-over", "far-over"])
def test_output_past_the_catalogs_max_output_mb_fails_as_output_cap(verified, home, monkeypatch, over):
    # One byte past the key fails the call as Knight's output cap, class tool, with nothing stored; output of exactly
    # the key's size is kept. As Docker's bounded reader, the fake keeps the cap and one byte, and kills the tool by
    # name only once more than that arrives.
    fake = _unwrapped_nmap(monkeypatch)
    _catalog_max_output_mb(monkeypatch)
    written = NMAP_XML + b"\n" * (binding.MIB - len(NMAP_XML) + over)
    fake.answers["nmap.service_scan"] = lambda r: written
    result = run.execute(dict(SCAN), verified[0], verified[2])
    (tool,) = fake.tools
    if not over:
        assert result.status == "done", result.reasons
        assert result.evidence_sha256 == hashlib.sha256(written).hexdigest()
        assert ("kill_name", tool.name) not in fake.events
        return
    assert (("kill_name", tool.name) in fake.events) is (over > 1)
    assert result.status == "failed" and _failure(result) == "output_cap" and result.failure_class == failure.TOOL
    assert result.reasons == ["output larger than 1048576 bytes was discarded"]
    assert result.evidence_sha256 is None
    evidence = records.engagement_dir("lab-001") / "evidence"
    assert not evidence.exists() or _files(evidence) == set()


# The framing frames.write puts around one member named "scan.xml": the header, the member frame less its body, and
# the final frame.
SCAN_XML_FRAMING = HEADER + (1 + 1 + 8 + 8 + 32) + FINAL
# scan.xml's cap once a 1 MiB catalog cap cuts it: the member and its framing come to exactly what the call keeps.
CUT = binding.MIB - SCAN_XML_FRAMING


def _largest_over(total):
    return f"output members: their caps and their framing come to {total} bytes, over the 1048576 bytes Knight keeps of this call's output"


@pytest.mark.parametrize(
    ("cap", "output", "reason"),
    [
        # Each cap is under the call's cap; the two together are over it.
        (None, {"a": {"max_bytes": 600_000}, "b-2.txt": {"max_bytes": 600_000}}, _largest_over(13 + (51 + 2 + 600_000) + (51 + 14 + 600_000))),
    ],
    ids=["two-members-summing-over"],
)
def test_an_output_manifest_whose_largest_stream_is_over_the_calls_own_cap_never_starts_the_tool(verified, home, monkeypatch, cap, output, reason):
    # The container keeps no more than the call's cap, so a stream that may run past it, members and framing together,
    # could end as output_cap with nothing kept. A manifest of several members is Knight's own refusal before anything
    # starts; one member has its cap cut to fit instead (the tests below).
    fake = _framed_nmap(monkeypatch, cap=cap, output=output)
    fake.answers["nmap.service_scan"] = lambda r: GOOD
    _catalog_max_output_mb(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert result.reasons == [reason]
    assert _failure(result) == "harness" and result.failure_class == failure.INFRA_FATAL
    assert fake.runs == [] and fake.events == []


@pytest.mark.parametrize("cap", [binding.MIB + 1, binding.MIB, CUT + 1, 16 * binding.MIB], ids=["one-byte-over", "at-the-calls-cap", "framing-one-byte-over", "nmaps-own"])
def test_a_member_cap_over_the_catalogs_cap_is_cut_so_member_and_framing_fit_it(verified, home, monkeypatch, cap):
    # A catalog max_output_mb under the member's cap and its framing no longer refuses the call: the member runs under
    # the cap the call can keep, the profile's less what the catalog leaves no room for. The control header hands the
    # wrapper that cap and the run record says it; a member within it is kept.
    fake = _framed_nmap(monkeypatch, cap=cap)
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _catalog_max_output_mb(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (tool,) = fake.tools
    assert tool.header is not None and tool.header.endswith(b"\x08scan.xml" + CUT.to_bytes(8, "big"))
    body = sealed.body(result.record)
    assert body["member_caps"] == {"scan.xml": CUT}
    assert body["members"] == [{"name": "scan.xml", "sha256": hashlib.sha256(NMAP_XML).hexdigest(), "bytes": len(NMAP_XML)}]


def test_a_member_cap_the_call_can_keep_is_not_cut_and_the_record_says_nothing_of_it(verified, home, monkeypatch):
    # The member and its framing fit the call's cap, so the header carries the profile's own cap and the record names
    # no member_caps: what it would say is the profile's, which exec_sha256 already binds.
    fake = _framed_nmap(monkeypatch, cap=CUT)
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _catalog_max_output_mb(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (tool,) = fake.tools
    assert tool.header is not None and tool.header.endswith(b"\x08scan.xml" + CUT.to_bytes(8, "big"))
    assert "member_caps" not in sealed.body(result.record)


@pytest.mark.parametrize(("cap", "cut"), [(CUT + 1, True), (CUT, False)], ids=["cut", "not-cut"])
def test_a_cut_call_records_member_caps_and_an_uncut_call_does_not(verified, home, monkeypatch, cap, cut):
    # A record holds member_caps only when the call's cap cut a member's, so an absent member_caps
    # means each member ran under the cap its profile declares, as LIMITATIONS.md, the threat model's row B5 and
    # decision 0041's note of 2026-11-05 say. One byte of cap is the whole difference between the two calls.
    fake = _framed_nmap(monkeypatch, cap=cap)
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _catalog_max_output_mb(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    body = sealed.body(result.record)
    assert ("member_caps" in body) is cut
    if cut:
        assert body["member_caps"] == {"scan.xml": CUT}


@pytest.mark.parametrize("over", [1, binding.MIB], ids=["one-byte-over", "far-over"])
def test_a_scan_between_the_catalogs_cap_and_its_member_cap_fails_and_names_the_catalog_cap(verified, home, monkeypatch, over):
    # nmap's 16 MiB member under a 1 MiB catalog cap: a scan over the cut cap and under the profile's is killed by the
    # wrapper, exit 137 with its member withheld and a kill frame that names the cap, as any member past its cap is. The
    # call fails as output over its cap, never as the tool's exit: nothing is stored, nothing is trimmed, and the reason
    # says the catalog's max_output_mb set the cap it passed.
    fake = _framed_nmap(monkeypatch, cap=16 * binding.MIB)
    written = NMAP_XML + b"\n" * (CUT - len(NMAP_XML) + over)
    fake.answers["nmap.service_scan"] = lambda r: written
    _catalog_max_output_mb(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == 137
    assert result.reasons == [f"tool exited with 137 (the in-image wrapper killed it when its output passed its {CUT} byte member cap, which the catalog's max_output_mb of 1 MiB cut from the profile's {16 * binding.MIB})"]
    assert _failure(result) == "output_cap" and result.failure_class == failure.TOOL
    assert result.evidence_sha256 is None and sealed.body(result.record)["member_caps"] == {"scan.xml": CUT}
    evidence = records.engagement_dir("lab-001") / "evidence"
    assert not evidence.exists() or _files(evidence) == set()


def test_a_stream_that_declares_more_than_the_cut_cap_fails_its_manifest_and_names_the_catalog_cap(verified, home, monkeypatch):
    # A stream whose header declares the profile's own cap, not the cut one the wrapper was handed, breaks its manifest
    # (frames.read, "oversize"). The public reason names the catalog cap, in the harness's own words.
    fake = _framed_nmap(monkeypatch, cap=16 * binding.MIB)
    fake.answers["nmap.service_scan"] = lambda r: fakebackend.framed([("scan.xml", MEMBER)], caps={"scan.xml": 16 * binding.MIB})
    _catalog_max_output_mb(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert result.reasons == [f"the tool's output broke its declared manifest: oversize; its member cap was {CUT} bytes, which the catalog's max_output_mb of 1 MiB cut from the profile's {16 * binding.MIB}"]
    assert _failure(result) == "output_manifest" and result.failure_class == failure.TOOL
    assert result.evidence_sha256 is None


@pytest.mark.parametrize("over", [None, 1], ids=["within", "one-byte-over"])
def test_a_member_cap_over_a_lowered_harness_cap_is_cut_and_a_scan_past_it_names_the_harness_cap(verified, home, monkeypatch, over):
    # The harness's own cap lowered under the member's, as tests/test_daemons.py lowers it to 64 KiB: the member runs
    # under the cap that fits, as under a catalog cap. Only a cap over what a control header can carry (wire.MAX_CAP) is
    # the profile's own fault. A scan past the cut cap is killed by the wrapper, and the reason says the harness cap cut it.
    keep = 64 * 1024
    monkeypatch.setattr(container, "MAX_OUTPUT", keep)
    fake = _framed_nmap(monkeypatch, cap=binding.MIB)
    written = NMAP_XML if over is None else NMAP_XML + b"\n" * (keep - SCAN_XML_FRAMING - len(NMAP_XML) + over)
    fake.answers["nmap.service_scan"] = lambda r: written
    result = run.execute(dict(SCAN), verified[0], verified[2])
    (tool,) = fake.tools
    assert tool.header is not None and tool.header.endswith(b"\x08scan.xml" + (keep - SCAN_XML_FRAMING).to_bytes(8, "big"))
    assert sealed.body(result.record)["member_caps"] == {"scan.xml": keep - SCAN_XML_FRAMING}
    if over is None:
        assert result.status == "done", result.reasons
        return
    assert result.status == "failed" and result.exit_code == 137
    assert result.reasons == [f"tool exited with 137 (the in-image wrapper killed it when its output passed its {keep - SCAN_XML_FRAMING} byte member cap, which the {keep} bytes Knight keeps of a call's output cut from the profile's {binding.MIB})"]
    assert _failure(result) == "output_cap" and result.evidence_sha256 is None


# The wrapper's kill frame (frames.py, version 4) names why it killed, so a kill
# at a member cap fails as output over its cap, one at the wrapper's deadline as Knight's timeout whichever clock ran
# ahead, and every other kill as the tool's exit with the kill named; none of them counts as a cap kill read as memory.
WRAPPER_KILLS = {
    "oversize": ("the in-image wrapper killed it when its output passed its 1024 byte member cap", "output_cap"),
    "deadline": ("the in-image wrapper killed it at its deadline", "knight_timeout"),
    "heartbeat": ("the in-image wrapper killed it when the harness's heartbeat stopped", "tool_exit"),
    "term": ("the in-image wrapper killed it after it passed on a SIGTERM", "tool_exit"),
    "drain": ("the in-image wrapper killed what still held the tool's stdout after the tool exited", "tool_exit"),
}


def test_every_kill_the_frames_name_has_a_reason_and_a_failure():
    assert set(WRAPPER_KILLS) == set(frames.KILLS) == set(run.WRAPPER_KILLS)


@pytest.mark.parametrize("kill", sorted(WRAPPER_KILLS))
def test_a_kill_frame_names_why_the_wrapper_killed_and_classes_the_call(verified, home, monkeypatch, kill):
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: (137, fakebackend.withheld("scan.xml", 1024, 137, kill), b"")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    said, failed = WRAPPER_KILLS[kill]
    assert result.status == "failed" and result.exit_code == 137
    assert result.reasons == [f"tool exited with 137 ({said})"]
    assert _failure(result) == failed and result.failure_class == failure.TOOL
    assert result.evidence_sha256 is None
    body = sealed.body(result.record)
    assert body["output"] == "framed" and "members" not in body


def test_a_scan_past_its_uncut_member_cap_fails_as_output_over_its_cap(verified, home, monkeypatch):
    # The fake wrapper kills a tool whose stdout passes the member's cap, as the real one does, and says so.
    fake = _framed_nmap(monkeypatch, cap=1024)
    fake.answers["nmap.service_scan"] = lambda r: b"x" * 1025
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == 137
    assert result.reasons == ["tool exited with 137 (the in-image wrapper killed it when its output passed its 1024 byte member cap)"]
    assert _failure(result) == "output_cap" and result.failure_class == failure.TOOL


UNSENT_KILLS = [
    # A tool the kernel killed, at its memory limit say, ended unsignalled by the wrapper: the wrapper sends what it read
    # under a final frame of status 137 that names no kill, so the reason drops the member cap the old hint had to name.
    (lambda: fakebackend.framed([("scan.xml", NMAP_XML[:40])], status=137), "killed by a signal the in-image wrapper did not send: usually its memory limit"),
    # With no final frame that verifies, nothing says who killed it, and the reason says only that.
    (lambda: fakebackend.withheld("scan.xml", 1024, 137, "oversize")[:-1], "killed with no final frame from the in-image wrapper: usually its memory limit"),
]


@pytest.mark.parametrize(("written", "said"), UNSENT_KILLS, ids=["final-frame", "no-final-frame"])
def test_a_kill_the_wrapper_did_not_send_reads_as_the_memory_limit_and_never_as_a_cap(verified, home, monkeypatch, written, said):
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: (137, written(), b"")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == 137
    assert result.reasons == [f"tool exited with 137 ({said})"]
    assert _failure(result) == "tool_exit" and result.failure_class == failure.TOOL
    assert result.evidence_sha256 is None and "members" not in sealed.body(result.record)


def test_a_kill_frame_under_exit_0_breaks_the_manifest_and_links_nothing(verified, home, monkeypatch):
    # A kill frame carries no member, so a process that exited 0 behind one is a stream the harness refuses: `status`.
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: (0, fakebackend.withheld("scan.xml", 1024, 0, "deadline"), b"")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.reasons == ["the tool's output broke its declared manifest: status"]
    assert _failure(result) == "output_manifest" and result.evidence_sha256 is None
    detail = sealed.body(result.record)["detail"]
    assert len(detail) == 1 and "killed the tool (deadline)" in detail[0], detail


def test_read_members_refuses_a_kill_frame_as_status():
    prof = profile.Profile(dict(profile.load("scout", "nmap").data, output={"scan.xml": {"max_bytes": 1024}}))
    proc = subprocess.CompletedProcess([], 137, fakebackend.withheld("scan.xml", 1024, 137, "heartbeat"), b"")
    with pytest.raises(frames.FrameError, match=r"killed the tool \(heartbeat\)") as caught:
        run.read_members(prof, proc, container.MAX_OUTPUT)
    assert caught.value.reason == "status"


@pytest.mark.parametrize(("keep", "runs"), [(SCAN_XML_FRAMING, False), (SCAN_XML_FRAMING + 1, True)], ids=["framing-only", "framing-and-one-byte"])
def test_a_call_cap_with_no_room_for_a_member_is_refused_before_the_tool_starts(verified, home, monkeypatch, keep, runs):
    # Only a call cap too small for the framing and a one byte member refuses: binding.output_cap's answer here, lowered
    # as no catalog key can lower it (max_output_mb is a whole MiB). Its refusal says why, before anything starts.
    fake = _framed_nmap(monkeypatch, cap=1024)
    fake.answers["nmap.service_scan"] = lambda r: b"x"
    monkeypatch.setattr(binding, "output_cap", lambda bound: keep)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    if runs:
        assert result.status == "done" or _failure(result) != "harness", result.reasons
        (tool,) = fake.tools
        assert tool.header is not None and tool.header.endswith(b"\x08scan.xml" + (1).to_bytes(8, "big"))
        return
    assert result.status == "failed"
    assert result.reasons == [f"output member scan.xml: the {keep} bytes Knight keeps of this call's output leave no room for the member once its {SCAN_XML_FRAMING} bytes of framing are counted"]
    assert _failure(result) == "harness" and result.failure_class == failure.INFRA_FATAL
    assert fake.runs == [] and fake.events == []


def test_an_output_manifest_whose_largest_stream_is_exactly_the_calls_own_cap_runs_and_keeps_it_whole(verified, home, monkeypatch):
    # The member's cap leaves room for the framing and no more: a stream with the member at its cap is exactly the
    # call's cap, which the container keeps whole, so the member is verified and stored.
    cap = binding.MIB - SCAN_XML_FRAMING
    fake = _framed_nmap(monkeypatch, cap=cap)
    body = NMAP_XML + b"\n" * (cap - len(NMAP_XML))
    written = fakebackend.framed([("scan.xml", body)])
    assert len(written) == binding.MIB
    fake.answers["nmap.service_scan"] = lambda r: written
    _catalog_max_output_mb(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (tool,) = fake.tools
    assert ("kill_name", tool.name) not in fake.events
    assert result.evidence_sha256 == hashlib.sha256(body).hexdigest()


def test_a_halted_unwrapped_call_keeps_at_most_the_calls_own_cap(verified, home, monkeypatch):
    fake = _unwrapped_nmap(monkeypatch)
    _catalog_max_output_mb(monkeypatch)
    written = NMAP_XML + b"\n" * binding.MIB
    result = run.execute(dict(SCAN), verified[0], verified[2], **_halt_while_the_tool_runs(monkeypatch, fake, "lane-stopped", written))
    assert result.status == "halted", result.reasons
    assert result.evidence_sha256 == hashlib.sha256(written[: binding.MIB]).hexdigest()
    assert sealed.evidence_bytes("lab-001", result.evidence_sha256) == written[: binding.MIB]


@pytest.mark.parametrize(("output", "status"), [(NMAP_XML, "done"), (b"<not-nmap/>", "failed")], ids=["parsed", "refused"])
def test_the_run_record_names_the_parser(verified, home, monkeypatch, output, status):
    # The record names the parser that read the output, a call whose parse failed included; the chain entry covers it
    # through the record's hash and carries no key of its own for it.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: output
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == status, result.reasons
    assert sealed.body(result.record)["parser"] == "nmap_xml_v1"
    assert "parser" not in records.chain("lab-001")[-1]["data"]


@needs_opa
@pytest.mark.parametrize(("raised", "kind"), [(subprocess.TimeoutExpired(["docker"], 900), "knight_timeout"), (run.RunError("`docker` is not on PATH"), "harness")])
def test_a_container_knight_killed_or_could_not_start_is_knights_failure(verified, home, docker, monkeypatch, raised, kind):
    real = run.container._capture

    def boom(cmd, name, timeout, **kwargs):
        if "-sL" in cmd:  # the name lookup before the tool still answers
            return real(cmd, name, timeout, **kwargs)
        raise raised

    monkeypatch.setattr(run.container, "_capture", boom)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and _failure(result) == kind


# --- one container pipeline: what a call leaves behind ----------------------------------


@needs_opa
def test_what_a_run_call_leaves_behind_is_unchanged(verified, home, docker, real_stop_containers, monkeypatch):
    # The docker commands, guard starts and stops, run records and audit chain of a call that finishes, one whose
    # tool Knight kills at its timeout, and one halted while its tool's guard starts, held against a file written before
    # run.py and osint.py moved onto one container pipeline (tests/parity.py). The halt's two ps sweeps run the
    # real stop_containers against the fake, so the fixture pins them too.
    _run_parity(verified, docker, monkeypatch, SCAN)


@needs_opa
def test_a_family_4_call_keeps_its_record_bytes(verified, home, docker, real_stop_containers, monkeypatch):
    # Slice 3.7a: a call that names address family 4 leaves behind what one that names none does, byte for byte, so
    # the field is dropped before the record, the chain's call entry and the claim; the parity file is unchanged.
    _run_parity(verified, docker, monkeypatch, dict(SCAN, address_family=4))


def _run_parity(verified, docker, monkeypatch, call: dict) -> None:
    """Three runs of `call` (done, killed at its timeout, halted at its guard), checked against tests/fixtures/runner/run.json."""
    import parity

    # The credential's clock too, which the window and the call's hard deadline are read by.
    parity.freeze(monkeypatch, run, audit, credential)
    # The records carry exec_sha256. It is held still like the image tags above, so an edit to the nmap
    # folder, its profile or the catalog never reads as a change in what a call leaves behind; tests/test_binding.py
    # checks its value.
    monkeypatch.setattr(run.binding, "digest", lambda bound: "e" * 64)
    fake = run.subprocess.run

    def answer(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker" and dockerargv.sub(cmd) == "ps":
            docker.calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[0] == "/usr/bin/docker" and dockerargv.sub(cmd) == "run" and "knight.run=p2" in cmd and "-sL" not in cmd:
            docker.calls.append(cmd)
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))
        return fake(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", answer)
    # The halt reads its docker ps through the bounded reader, which reaches Popen. The State read and the removal after
    # each container go to the docker fixture's own Popen, which keeps them apart from the docker commands pinned here.
    halted = dockercli.popen_from(answer)

    def popen(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker" and dockerargv.sub(cmd) in ("inspect", "rm"):
            return docker.popen(cmd, **kwargs)
        return halted(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", popen)
    # p3 halts while its tool's guard starts, after its name lookup's guard came and went.
    guards = parity.GuardLog(on_start=lambda got: got["run_id"] == "p3" and not got.get("resolve") and audit.halt("lab-001", "drill", "tester"))
    monkeypatch.setattr(run.guard, "start", guards.start)
    monkeypatch.setattr(run.guard, "stop", guards.stop)
    results = [run.execute(dict(call, run_id=r), verified[0], verified[2]) for r in ("p1", "p2", "p3")]
    assert [r.status for r in results] == ["done", "failed", "refused"]
    parity.check("run", {
        "results": [{"status": r.status, "reasons": r.reasons, "argv": r.argv, "evidence_sha256": r.evidence_sha256, "exit_code": r.exit_code, "record": r.record.name} for r in results],
        "records": [sealed.text(r.record) for r in results],
        "docker": docker.calls,
        # The docker inspect of each tool guard's own address, which FakeDocker keeps apart from `calls`.
        "sources": docker.sources,
        "guards": guards.events,
        "chain": audit.chain_path("lab-001").read_text(),
    })


@needs_opa
def test_one_call_makes_the_guard_image_ready_once_for_its_lookup_and_its_tool(verified, home, docker, monkeypatch):
    # The guard image is made ready before any claim, and both of a hostname call's guards, the name lookup's and the
    # tool's, start from that tag. A lab call needs no egress network; a guard on that network makes it exist itself.
    ensured = []
    monkeypatch.setattr(run.guard, "ensure_image", lambda **_: ensured.append("image") or "knight-guard:test")
    monkeypatch.setattr(run.guard, "ensure_egress_network", lambda **_: ensured.append("network"))
    started = []
    monkeypatch.setattr(run.guard, "start", lambda *a, **k: started.append(k) or a[2])
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert ensured == ["image"]
    # Both guards carry the call they guard: its id, attempt and hard deadline, when each drops all traffic,
    # and the call's budget to cut each docker command to.
    call = {"call_id": json.loads(sealed.text(result.record))["call_id"], "attempt": 1, "deadline": _hard()}
    steps = [s.pop("step") for s in started]
    assert callable(steps[0]) and steps[0] == steps[1]
    assert started == [
        {"port": None, "image": "knight-guard:test", "daemon": daemons.lanes(), "resolve": True, **call, "until": _lookup_until(_hard())},
        {"port": None, "image": "knight-guard:test", "daemon": daemons.lanes(), "resolve": False, **call, "until": _hard() + timedelta(seconds=120)},
    ]


@needs_opa
def test_a_call_reaches_its_containers_only_through_the_backend(verified, home, monkeypatch):
    # The seam a gVisor, Firecracker or VM backend would plug into: images, a run under an isolation spec, a kill.
    from knight import container

    class Recorder:
        def __init__(self):
            self.runs = []

        def image(self, prof, engagement=None, *, bound=None):
            return f"img-{prof.binary.rsplit('/', 1)[-1]}"

        def guard_image(self, engagement=None, *, bound=None):
            return "guard-img"

        def image_id(self, wanted):
            return fakebackend.fake_image_id(wanted)

        def lab_subnets(self):
            return []

        def identity(self):
            return {"name": "recorder", "host": "unix:///recorder.sock", "id": "recorder-1", "rootless": False, "version": "28.5.1"}

        def run(self, prof, argv, image, isolation, *, name=None, timeout=None, stopped=None, ran=None, deadline=None, clock=None, commit=None, step=None, consume=None):
            self.runs.append((argv[0], image, isolation, timeout))
            # The name lookup and the tool alike are asked before their guard and once it is up.
            assert stopped(False) is None and stopped(True) is None
            if isolation.mode == container.RESOLVE:
                # A name lookup commits nothing; the tool's run carries the call's commit, asked after the stop check.
                assert commit is None
                return container.Outcome(proc=subprocess.CompletedProcess(argv, 0, b'<address addr="172.18.0.2" addrtype="ipv4"/>', b""), guarded=True, seconds=0.0,
                                         memory=container.MemoryRecord(False))
            assert commit is not None and commit() is None
            # A wrapped tool's output reaches the harness framed by the in-image wrapper.
            code, out = fakebackend.wrapper_output(container.member_caps(prof.output_manifest, isolation.max_output or container.MAX_OUTPUT), 0, NMAP_XML, b"") if container.wrapped(prof, isolation) else (0, NMAP_XML)
            # A framed call hands its consumer the stream, as Docker.run's capture does.
            # Docker.run reads the container's State before removing it: a clean record.
            return container.Outcome(proc=fakebackend.handed(subprocess.CompletedProcess(argv, code, out, b""), consume, isolation.max_output or container.MAX_OUTPUT), guarded=True, seconds=0.0,
                                     memory=container.MemoryRecord(False))

        def kill(self, engagement, lane=None):
            return []

    box = Recorder()
    monkeypatch.setattr(container, "backend", lambda daemon=None: box)
    fakebackend.installed(tag="img-{folder}")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    # Both specs name the call they run for, as its run record does.
    call_id = json.loads(sealed.text(result.record))["call_id"]
    hard = _hard()
    assert box.runs == [
        ("nmap", "img-nmap", container.Isolation(
            "knight-lab", "r1", "lab-001", "scout", allowed="127.0.0.11", guard_image="guard-img", mode="resolve", call_id=call_id, attempt=1,
            deadline=hard, until=_lookup_until(hard),
        ), 60),
        # The tool's timeout is passed as run.execute sets it: the profile's, far from the window end.
        # Its spec carries the call's output cap, the harness cap for a catalog entry that names none.
        ("nmap", "img-nmap", container.Isolation(
            "knight-lab", "r1", "lab-001", "scout", allowed="172.18.0.2", guard_image="guard-img", call_id=call_id, attempt=1,
            deadline=hard, until=hard + timedelta(seconds=120), max_output=container.MAX_OUTPUT,
        ), profile.load("scout", "nmap").timeout_seconds),
    ]
    assert json.loads(sealed.text(result.record))["egress"] == {"network": "knight-lab", "allowed": "172.18.0.2", "port": None}


# --- Every docker command names its daemon ------------------------------------
# Each test below failed before its fix.


@needs_opa
def test_a_kill_at_the_timeout_goes_to_the_daemon_the_tool_ran_on(verified, home, docker, monkeypatch):
    # The kill rebuilt its command from the run's first word, `[cmd[0], "kill", name]`, so a daemon flag on the run
    # was dropped and a tool on another daemon outlived its timeout while the kill went to the shell's daemon. The
    # call's backend is built on a daemon that is not the lanes daemon, so a kill or a guard sent to daemons.lanes()
    # would show here (on the lanes daemon both sent the same argv).
    other = daemons.Daemon("other", "unix:///knight-test/other.sock")
    # The run loop names the lanes daemon it picked (daemons.for_call); that one, or none, is the other daemon here.
    monkeypatch.setattr(run.container, "backend", lambda daemon=None: run.container.Docker(other if daemon in (None, daemons.lanes()) else daemon))
    seen, start, stop = [], run.guard.start, run.guard.stop
    monkeypatch.setattr(run.guard, "start", lambda *a, daemon, **k: seen.append(("start", daemon)) or start(*a, daemon=daemon, **k))
    monkeypatch.setattr(run.guard, "stop", lambda name, *, daemon: seen.append(("stop", daemon)) or stop(name, daemon=daemon))
    real = docker.__call__

    def hangs(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker" and dockerargv.sub(cmd) == "run" and "-sL" not in cmd:
            docker.calls.append(cmd)
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))
        return real(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", hangs)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.reasons == [f"tool did not finish in {profile.load('scout', 'nmap').timeout_seconds} seconds and was killed"]
    (tool,) = [c for c in docker.calls if dockerargv.sub(c) == "run" and "-sL" not in c]
    (kill,) = [c for c in docker.calls if dockerargv.sub(c) == "kill"]
    name = tool[tool.index("--name") + 1]
    assert kill == ["/usr/bin/docker", "--host", other.host, "kill", name]
    assert dockerargv.split(tool)[0] == dockerargv.split(kill)[0]
    # The lookup's guard and the tool's, each started and removed on that daemon.
    assert [step for step, _ in seen] == ["start", "stop", "start", "stop"] and {d for _, d in seen} == {other}


@needs_opa
def test_a_call_whose_daemon_cannot_be_named_is_refused_with_a_record(verified, home, docker, monkeypatch):
    # A knight.toml Knight cannot read, or no docker command line, refuses the call before any image, claim or
    # container, with the reason in its record, rather than a traceback or a run on the shell's daemon.
    def broken(path=None):
        raise daemons.DaemonError("knight.toml [docker] holds unknown keys ['host']; it takes ['context']")

    monkeypatch.setattr(daemons, "lanes", broken)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["knight.toml [docker] holds unknown keys ['host']; it takes ['context']"]
    assert json.loads(sealed.text(result.record))["reasons"] == result.reasons
    assert docker.calls == [] and docker.guards == []


@needs_opa
def test_a_stopped_docker_daemon_refuses_the_call_as_infrastructure_and_the_run_keeps_its_credential(verified, home, monkeypatch):
    # Failed before: a daemon that does not answer refused the call with no mark, so the next renewal
    # counted it and revoked the whole run's credential, as if a target had steered the call.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(down="connection refused"))
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: verified[0], verified[0])
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and "did not answer: connection refused" in result.reasons[0]
    assert cred._refused_since_renewal() == 0
    assert result.failure_class == "infra_transient"
    entry = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    assert entry["failure_class"] == "infra_transient" and not fake.runs
    assert cred.renew()


def test_a_chain_lock_timeout_refuses_the_call_as_infrastructure_and_never_counts(verified, home, monkeypatch):
    # Slice 1.6: a chain read that ran out of time waiting for the lock was refused as `policy`, as if the chain did
    # not verify, so the next renewal counted it. The refusal now carries the LockTimeout's own class.
    real, reads = audit.entries, []

    def locked_at(n):
        def locked(engagement):
            reads.append(engagement)
            if len(reads) == n:
                raise audit.LockTimeout(f"the audit chain of {engagement!r} was still locked by another writer after 60 seconds")
            return real(engagement)
        return locked

    # Slice 2.1: the writer card is read first, so a lock that runs out there refuses the call before any entry.
    sealed.key("lab-001")
    monkeypatch.setattr(audit, "entries", locked_at(1))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    monkeypatch.setattr(audit, "entries", real)
    assert result.status == "refused" and "still locked" in result.reasons[0] and result.failure_class == "infra_transient"
    assert [e["kind"] for e in audit.read("lab-001")] == ["evidence_key"]
    # A lock that runs out on the chain read after it refuses the call with a record and an entry.
    reads.clear()
    monkeypatch.setattr(audit, "entries", locked_at(2))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    monkeypatch.setattr(audit, "entries", real)
    assert result.status == "refused" and "still locked" in result.reasons[0]
    entry = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    assert (result.failure_class, entry["failure_class"]) == ("infra_transient", "infra_transient")
    assert credential.refused_since(audit.entries("lab-001"), {"r1"}, -1) == 0


def test_a_chain_lock_timeout_at_the_commit_refuses_the_planned_call_with_its_plan(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    # A LockTimeout at the call_started append escaped run.execute after the plan's claim was
    # spent, and the dispatcher recorded it infra_fatal with no plan. It is refused here, infra_transient, plan kept;
    # since slice 1.7 that append is the commit, so the timeout also leaves the rank and the approval unspent.
    from knight import decision, plan

    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    sweep = dict(SCAN, tool="naabu")
    signed = _approve(verified, sweep)
    real = audit.append

    def locked(engagement, kind, data, *a, **k):
        if kind == audit.CALL_STARTED:
            raise audit.LockTimeout(f"the audit chain of {engagement!r} was still locked by another writer after 60 seconds")
        return real(engagement, kind, data, *a, **k)

    monkeypatch.setattr(audit, "append", locked)
    result = run.execute(dict(sweep, plan_sha256=doc["sha256"], rank=1), verified[0], verified[2], approval_doc=signed)
    monkeypatch.setattr(audit, "append", real)
    assert result.status == "refused" and result.failure_class == "infra_transient" and "still locked" in result.reasons[0]
    entry = _calls()[-1]
    assert entry["failure_class"] == "infra_transient"
    # The plan the call named, with no plan entry: the commit that would have claimed the rank was never written.
    assert json.loads(sealed.text(result.record))["plan"] == {"sha256": doc["sha256"], "rank": 1}
    assert _claims() == [] and _spends() == []


# --- Each call reads its daemon's identity, records it, and judges rootless on it ------
# Each test below failed before its fix.

DAEMON = {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon"}


def _calls():
    return [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]


@needs_opa
def test_every_call_records_the_daemon_it_ran_on(verified, home, docker):
    # No record said which daemon ran a call's containers, so a halt could not tell later whether it had reached
    # them, and a daemon recreated behind the same socket (knight-re is, once per engagement) read as the same one.
    done = run.execute(dict(SCAN), verified[0], verified[2])
    assert done.status == "done", done.reasons
    assert json.loads(sealed.text(done.record)).get("daemon") == DAEMON
    assert _calls()[-1].get("daemon") == DAEMON
    # A call refused before its daemon was asked names none, in its record and in its chain entry alike.
    refused = run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    assert refused.status == "refused"
    assert json.loads(sealed.text(refused.record)).get("daemon", "missing") is None
    assert _calls()[-1].get("daemon", "missing") is None


@needs_opa
def test_a_run_record_and_its_evidence_are_flushed_before_the_chain_entry(verified, home, docker, monkeypatch):
    # The record and the evidence were written with no flush while the chain entry that vouches for them
    # was flushed, so after a power loss the chain could vouch for a record that is not there. Each file and its
    # folder are now flushed before the call's chain entry is written.
    chain = audit.chain_path("lab-001")
    flushes = Flushes(monkeypatch, note=lambda: chain.exists() and '"kind": "call",' in chain.read_text())
    done = run.execute(dict(SCAN), verified[0], verified[2])
    assert done.status == "done", done.reasons
    entry = next(i for i, _ in flushes.of(chain) if flushes.calls[i][2])
    evidence = sealed.evidence_file("lab-001", done.evidence_sha256)
    for path in (evidence, evidence.parent, done.record, done.record.parent):
        mine = flushes.of(path)
        assert mine, f"{path.relative_to(home)} was never flushed"
        assert mine[-1][0] < entry, f"{path.relative_to(home)} was flushed after the chain entry that names it"


@needs_opa
def test_a_daemon_that_does_not_answer_refuses_the_call_before_any_claim_or_spend(verified, home, docker, real_identity, monkeypatch):
    # Nothing asked the daemon before the claim, so a call claimed its plan's rank and spent its approval on a daemon
    # that was not there, and failed later at its first container with no word of which daemon that was.
    from knight import decision, plan

    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    sweep = dict(SCAN, tool="naabu")
    signed = _approve(verified, sweep)
    cannot = f"Cannot connect to the Docker daemon at {dockerinfo.HOST}. Is the docker daemon running?"
    info = dockerinfo.Info(b"", f"{cannot}\n".encode(), 1)
    monkeypatch.setattr(subprocess, "Popen", info)
    result = run.execute(dict(sweep, plan_sha256=doc["sha256"], rank=1), verified[0], verified[2], approval_doc=signed)
    assert result.status == "refused" and result.reasons == [f"the Docker daemon test at {dockerinfo.HOST} did not answer: {cannot}"]
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert _claims() == [] and "call_started" not in kinds and _spends() == []
    ledger = approval.Ledger(approval.default_ledger())
    assert not ledger.is_spent(signed["nonce"])
    ledger.close()
    assert info.argvs == [dockerinfo.ARGV] and docker.calls == [] and docker.guards == []
    record = json.loads(sealed.text(result.record))
    assert record["reasons"] == result.reasons and record["daemon"] is None


def test_the_rootless_check_asks_the_daemon_the_call_runs_on(verified, home, docker, exploit_profile, real_identity, monkeypatch):
    # doctor.rootless() asked whichever daemon the shell named, so exploit work could pass on a rootless daemon the
    # shell pointed at and then run its containers on the rootful daemon the call was given, or the other way round.
    monkeypatch.setattr(doctor, "rootless", lambda *a, **k: pytest.fail("the rootless check asked the shell's daemon through doctor"))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    signed = _approve(verified, SCAN)
    rootful = dockerinfo.Info(dockerinfo.reply(options=dockerinfo.ROOTFUL))
    monkeypatch.setattr(subprocess, "Popen", rootful)
    result = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert result.status == "refused" and result.reasons == [f"exploit class work needs a rootless runtime: the Docker daemon test at {dockerinfo.HOST} is rootful"]
    assert rootful.argvs == [dockerinfo.ARGV]
    # Refused before the spend, so the same approval runs once the call's daemon is rootless.
    rootless = dockerinfo.Info(dockerinfo.reply(options=dockerinfo.ROOTLESS))
    monkeypatch.setattr(subprocess, "Popen", rootless)
    over = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert over.status == "done", over.reasons
    assert rootless.argvs == [dockerinfo.ARGV]
    assert json.loads(sealed.text(over.record))["daemon"] == {**DAEMON, "id": dockerinfo.ENGINE_ID}


@pytest.mark.parametrize(("tool_class", "rootless", "allow_rootful", "expected"), [
    ("recon", False, False, (None, False)),
    ("scan", False, False, (None, False)),
    ("exploit", True, False, (None, False)),
    ("capture", True, False, (None, False)),
    ("exploit", False, False, (f"exploit class work needs a rootless runtime: the Docker daemon test at {dockerinfo.HOST} is rootful", False)),
    ("capture", False, False, (f"capture class work needs a rootless runtime: the Docker daemon test at {dockerinfo.HOST} is rootful", False)),
    ("exploit", False, True, (None, True)),
    ("recon", False, True, (None, False)),
])
def test_only_exploit_and_capture_work_asks_for_rootless(tool_class, rootless, allow_rootful, expected):
    # Decision 0007: recon, scan, analyze and verify work run on a rootful daemon, Docker Desktop's included; exploit and capture work
    # needs a rootless one or the operator's recorded override, which only a call that needed it records.
    prof = profile.Profile(dict(profile.load("scout", "nmap").data, **{"class": tool_class}))
    ident = {**DAEMON, "rootless": rootless}
    assert run.rootless_refusal(prof, ident, allow_rootful) == expected


# --- Every call records its start before its first container ------------------------
# Each test below failed before its fix.


@needs_opa
def test_the_lab_lookup_is_the_first_container_and_the_commit_comes_after_the_guard(verified, home, monkeypatch):
    # The start was written before the name lookup, so a call refused on its looked-up address, or one that died
    # before its tool, held a start and a claim for work that never ran. The lookup now runs with nothing in the chain
    # for the call, and the call's one entry, its commit, is written once the tool's guard is up.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    seen = {}

    def tail(when):
        return lambda r: seen.setdefault(when if not r.resolving else f"lookup {when}", audit.read("lab-001")[-1:])

    fake.on_guard_start = tail("guard up")
    fake.on_tool = tail("tool")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    # The name lookup is the call's first container, with no chain entry before it but the engagement's key and the
    # tools in force (GA-305a), nor before the tool's guard.
    assert fake.runs[0].resolving
    assert [e["kind"] for e in seen["lookup guard up"]] == ["tool_set"]
    assert seen["lookup guard up"] == seen["lookup tool"] == seen["guard up"]
    assert [e["kind"] for e in seen["tool"]] == ["call_started"]
    call_id = json.loads(sealed.text(result.record))["call_id"]
    data = seen["tool"][0]["data"]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", data["deadline"]), data
    assert data == {
        "call_id": call_id, "run_id": "r1", "lane": "scout", "tool": "nmap", "plan": None, "daemon": DAEMON, "target": "juice-shop.lab.test", "address": "172.18.0.2",
        "deadline": data["deadline"], "source": {"address": fakebackend.SOURCE_ADDRESSES[4], "reason": None},
    }


@needs_opa
def test_every_call_links_its_record_to_the_start_the_chain_holds(verified, home, docker):
    # A halt reads the starts no call has closed as work that may still run; a call that never named its start
    # would leave that work open for good.
    done = run.execute(dict(SCAN), verified[0], verified[2])
    assert done.status == "done", done.reasons
    entries = audit.read("lab-001")
    assert json.loads(sealed.text(done.record)).get("start_entry") == entries[-1]["data"].get("start_entry") == 2
    assert entries[2]["kind"] == "call_started" and entries[2]["data"]["daemon"] == DAEMON
    assert audit.open_starts(audit.read("lab-001")) == []
    # A call refused before it started names no start, in its record and in its chain entry alike.
    refused = run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    assert refused.status == "refused"
    assert json.loads(sealed.text(refused.record)).get("start_entry", "missing") is None
    assert _calls()[-1].get("start_entry", "missing") is None


# --- Claim, spend and start are one checked entry written after the guard is up -----------
# Each test below failed before its fix.


def _claims():
    """Every claim the chain holds, in either shape (decision.claims)."""
    from knight import decision

    return list(decision.claims(audit.read("lab-001")))


def _spends():
    """Every approval spend the chain holds, in either shape (approval.spends)."""
    return list(approval.spends(audit.read("lab-001")))


def _planned_sweep(verified, monkeypatch):
    """A recorded plan and its rank 1, the first-look naabu sweep, as a call; the gate says yes to it."""
    from knight import decision, plan

    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    return doc, dict(SCAN, tool="naabu", plan_sha256=doc["sha256"], rank=1)


@needs_opa
def test_claim_spend_and_start_are_one_entry_written_after_the_guard_is_up(verified, home, docker, monkeypatch):
    # The claim, the call's start and the approval spend were three entries written at three times, all before the
    # name lookup and the tool's guard, so a call that died or was refused in between had spent its plan rank and its
    # approval on work that never ran. They are one call_started entry now, written once the tool's guard is up.
    doc, call = _planned_sweep(verified, monkeypatch)
    signed = _approve(verified, dict(SCAN, tool="naabu"))
    real = audit.append

    def logged(engagement, kind, data, *a, **k):
        if kind == audit.CALL_STARTED:
            docker.guard_events.append(("commit",))
        return real(engagement, kind, data, *a, **k)

    monkeypatch.setattr(audit, "append", logged)
    result = run.execute(dict(call), verified[0], verified[2], approval_doc=signed)
    assert result.status == "done", result.reasons
    entries = audit.read("lab-001")
    kinds = [e["kind"] for e in entries]
    assert kinds[-2:] == ["call_started", "call"] and "plan_claim" not in kinds and "approval_spent" not in kinds
    start = entries[-2]["data"]
    assert start["claim"] == {"plan_sha256": doc["sha256"], "plan_entry": 1, "rank": 1, "key": "scout/naabu", "target": "juice-shop.lab.test"}
    assert start["spend"]["nonce"] == signed["nonce"] and start["spend"]["batch"] is None and isinstance(start["spend"]["signer"], dict)
    assert start["plan"] == {"sha256": doc["sha256"], "rank": 1, "entry": 1} and start["address"] == "172.18.0.2"
    assert [c["seq"] for c in _claims()] == [s["seq"] for s in _spends()] == [entries[-2]["seq"]] == [entries[-1]["data"]["start_entry"]]
    # The tool's guard came up before the commit, and the commit before the guard went.
    tool_guard = docker.guards[0][2]
    events = docker.guard_events
    assert events.index(("start", tool_guard)) < events.index(("commit",)) < events.index(("stop", tool_guard))


@needs_opa
def test_a_refusal_at_the_address_gate_spends_no_plan_rank_and_writes_no_start(verified, home, docker, monkeypatch):
    # The claim and the start came before the name lookup, so a call the gate refused on its looked-up address had
    # spent its plan rank: the job could not run again without a new plan.
    _, call = _planned_sweep(verified, monkeypatch)
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: run.gate.Decision(False, ["address refused"]) if c.get("resolved_address") else run.gate.Decision(True, []))
    refused = run.execute(dict(call), verified[0], verified[2])
    assert refused.status == "refused" and refused.reasons == ["address refused"]
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert kinds[-1] == "call" and "call_started" not in kinds and _claims() == []
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: run.gate.Decision(True, []))
    again = run.execute(dict(call), verified[0], verified[2])
    assert again.status == "done", again.reasons
    assert len(_claims()) == 1


@needs_opa
def test_a_rootless_refusal_spends_no_plan_rank(verified, home, docker, monkeypatch):
    # The claim came before the rootless check, so a call refused on a rootful daemon had spent its plan rank, and the
    # same job run again with the operator's override was refused as already claimed.
    data = dict(profile.load("scout", "naabu").data, **{"class": "exploit"})
    real_read = profile.read
    # The harness reads a profile once (profile.read) and hashes those bytes, so the stand-in is the bytes of `data`,
    # in place before the plan is made so the plan's exec_sha256 is the one the call runs with.
    monkeypatch.setattr(profile, "read", lambda lane, tool, root=None, catalog_profile=None: (profile.Profile(data), f"profiles/{lane}/{tool}.yaml", yaml.safe_dump(data).encode()) if tool == "naabu" else real_read(lane, tool, root, catalog_profile))
    _, call = _planned_sweep(verified, monkeypatch)
    refused = run.execute(dict(call), verified[0], verified[2])
    assert refused.status == "refused" and "needs a rootless runtime" in refused.reasons[0]
    assert _claims() == [] and "call_started" not in [e["kind"] for e in audit.read("lab-001")]
    over = run.execute(dict(call), verified[0], verified[2], allow_rootful=True)
    assert over.status == "done", over.reasons
    assert len(_claims()) == 1


def _isolated_naabu(monkeypatch, isolation):
    """The naabu profile with its isolation class set to `isolation`, in place before the plan is made, so the plan's
    exec_sha256 is the one the call runs with."""
    data = dict(profile.load("scout", "naabu").data, isolation=isolation)
    real_read = profile.read
    monkeypatch.setattr(profile, "read", lambda lane, tool, root=None, catalog_profile=None: (profile.Profile(data), f"profiles/{lane}/{tool}.yaml", yaml.safe_dump(data).encode()) if tool == "naabu" else real_read(lane, tool, root, catalog_profile))


GUARDED_GVISOR = ("isolation gvisor runs only in mode 'none', with no network: a guard's rules live in the network namespace, and a gVisor"
                  " tool's frames and loopback never pass through it, so a gVisor tool behind a guard would be an unguarded tool;"
                  " a 'guarded' spec is refused (decision 0020, as amended)")
VM_UNAVAILABLE = "isolation vm unavailable: Knight runs no virtual machine backend yet, so a call that needs one is refused and never run under a weaker class"


@needs_opa
@pytest.mark.parametrize(("isolation", "why"), [("gvisor", GUARDED_GVISOR), ("vm", VM_UNAVAILABLE)])
def test_an_unavailable_class_is_refused_before_the_commit(verified, home, docker, monkeypatch, isolation, why):
    # Never do 6: an unavailable class refuses the call and never runs it under a weaker one. The run loop's tool spec
    # is guarded, so a gvisor profile is refused by the class rule until a none spec runs a tool, and vm by
    # being unavailable: failed, infra_fatal, uncounted, before the run stop and the claim, so no plan rank is spent and
    # no container or guard starts, and the call's own docker info is the one read.
    _isolated_naabu(monkeypatch, isolation)
    real = container.Docker.identity
    asked = []
    monkeypatch.setattr(container.Docker, "identity", lambda self: asked.append(1) or real(self))
    _, call = _planned_sweep(verified, monkeypatch)
    for attempt in (1, 2):
        result = run.execute(dict(call), verified[0], verified[2])
        assert result.status == "failed" and result.failure_class == failure.INFRA_FATAL and result.reasons == [why], result.reasons
        assert json.loads(sealed.text(result.record))["failure"] == "harness"
        assert len(asked) == attempt
        # The ids were read before the refusal, so its record names the images the daemon held.
        record = json.loads(sealed.text(result.record))
        assert record["image_id"] == fakebackend.fake_image_id(record["image"]) and record["guard_image_id"] == fakebackend.fake_image_id("knight-guard:test")
    assert _claims() == [] and "call_started" not in [e["kind"] for e in audit.read("lab-001")]
    assert docker.calls == [] and docker.guard_events == []
    entries = _calls()
    assert [e["status"] for e in entries] == ["failed", "failed"] and not any(failure.counted(e) for e in entries)
    assert all(e["failure_class"] == failure.INFRA_FATAL for e in entries)


@needs_opa
def test_the_run_loop_judges_the_runtime_on_the_calls_own_daemon_reply(verified, home, docker, monkeypatch):
    # The runtime judge reads the identity the call already asked its daemon for (no second docker info). conftest's
    # test daemon registers no runtimes, so with the class rule set aside a gvisor call meets the judge's own refusal,
    # in the exit sentence's words, before the claim.
    _isolated_naabu(monkeypatch, "gvisor")
    monkeypatch.setattr(container, "class_refusal", lambda isolation, mode: None)
    real = container.Docker.identity
    asked = []
    monkeypatch.setattr(container.Docker, "identity", lambda self: asked.append(1) or real(self))
    _, call = _planned_sweep(verified, monkeypatch)
    result = run.execute(dict(call), verified[0], verified[2])
    assert result.status == "failed" and result.failure_class == failure.INFRA_FATAL
    assert result.reasons == [f"isolation gvisor unavailable: the Docker daemon test at {dockerinfo.HOST} has no runsc runtime registered"]
    assert asked == [1] and _claims() == [] and docker.calls == [] and docker.guard_events == []


@needs_opa
@pytest.mark.parametrize(("isolation", "why"), [("gvisor", GUARDED_GVISOR), ("vm", VM_UNAVAILABLE)])
def test_an_unavailable_class_is_refused_before_the_run_stop(verified, home, docker, monkeypatch, isolation, why):
    # A pin on the run loop's order: the class is judged before the run stop, so a stopped run still reads the
    # class's own refusal, failed and infra_fatal, and the record does not mark the run stop.
    _isolated_naabu(monkeypatch, isolation)
    _, call = _planned_sweep(verified, monkeypatch)
    stop = "run paused as likely injection: the gate refused 3"
    result = run.execute(dict(call), verified[0], verified[2], run_stopped=lambda: stop)
    assert result.status == "failed" and result.failure_class == failure.INFRA_FATAL and result.reasons == [why], result.reasons
    assert _calls()[-1]["run_stopped"] is False
    assert _claims() == [] and docker.calls == [] and docker.guard_events == []


@needs_opa
@pytest.mark.parametrize("isolation", ["gvisor", "vm"])
def test_a_refused_lookup_is_read_before_the_class(verified, home, docker, monkeypatch, isolation):
    # A pin on the run loop's order: the lookup refusal comes before the class, so a lab name on an engine below the
    # Moby floor is refused in the lookup's words even when the profile names a class that is unavailable.
    _isolated_naabu(monkeypatch, isolation)
    monkeypatch.setattr(run.container.Docker, "identity", lambda self: {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon", "rootless": False, "version": "24.0.7", "runtimes": {}})
    _, call = _planned_sweep(verified, monkeypatch)
    result = run.execute(dict(call), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL, (result.status, result.reasons)
    assert result.reasons == [
        f"the Docker daemon test at {dockerinfo.HOST} runs Docker Engine 24.0.7; Knight looks a lab name up only on Docker Engine 26 or later, "
        "whose internal networks forward no DNS from the host (CVE-2024-29018); upgrade Docker, or give the target's address"
    ]
    assert _calls()[-1]["lookup_refused"] is True
    assert _claims() == [] and docker.calls == [] and docker.guard_events == []
    # The runtime is recorded before the lookup is judged, so this refusal's record says what the daemon offered too.
    assert json.loads(sealed.text(result.record))["runtime"] == {"class": isolation, "name": "runsc" if isolation == "gvisor" else None, "entry": None, "engine_version": "24.0.7"}



@needs_opa
@pytest.mark.parametrize("isolation", [None, "runc"], ids=["unnamed", "runc"])
def test_a_profile_below_its_tools_catalog_minimum_is_refused_by_the_real_gate(verified, home, docker, tmp_path, monkeypatch, isolation):
    # End to end through the real gate: naabu's catalog entry asks for gvisor and its profile runs runc, by name or by
    # leaving the class out. The gate judges the catalog the call was hashed over and refuses for the whole run, a
    # policy failure, before any image, claim or container. A gvisor profile passes the gate and meets the class check.
    root = tmp_path / "repo"
    for name in ("catalog", "profiles", "guard", "nmap", "naabu", "wrapper"):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    set_entry(root, "naabu", "isolation_min", "gvisor")
    naabu = root / "profiles" / "scout" / "naabu.yaml"
    shipped = naabu.read_text(encoding="utf-8")
    if isolation:
        naabu.write_text(shipped + f"isolation: {isolation}\n", encoding="utf-8")
    refused = run.execute(dict(SCAN, tool="naabu"), verified[0], verified[2])
    assert refused.status == "refused" and refused.gate_refused and refused.run_wide, (refused.status, refused.reasons)
    assert refused.failure_class == failure.POLICY
    assert refused.reasons == ["isolation runc is below naabu's catalog minimum gvisor"]
    assert _claims() == [] and docker.calls == [] and docker.guard_events == [] and docker.inspected == []
    naabu.write_text(shipped + "isolation: gvisor\n", encoding="utf-8")
    met = run.execute(dict(SCAN, tool="naabu"), verified[0], verified[2])
    assert met.status == "failed" and met.failure_class == failure.INFRA_FATAL and met.reasons == [GUARDED_GVISOR], met.reasons
    assert _claims() == [] and docker.calls == [] and docker.guard_events == []


# --- The record names the runtime and the image ids ----------------------------------
# Each test below failed before its change.

TOOL_IMAGE, LOOKUP_IMAGE, GUARD_IMAGE = "knight-naabu:fake", "knight-nmap:fake", "knight-guard:fake"
ID_KEYS = {TOOL_IMAGE: "image_id", GUARD_IMAGE: "guard_image_id", LOOKUP_IMAGE: "resolve_image_id"}


def _naabu_on_fake(monkeypatch, **daemon):
    """The fake backend, its daemon described by `daemon`, answering naabu's sweep of the lab's Juice Shop by name."""
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}, **daemon))
    fake.answers = {"naabu.port_discovery": lambda r: NAABU_JSON}
    return fake


@needs_opa
def test_a_run_record_carries_the_image_ids_the_daemon_reports(verified, home, monkeypatch):
    # The exit sentence's last clause: run records carry image ids. A naabu call on a lab name readies three images, its
    # own, nmap's for the name lookup and the egress guard's, and the record names each by the id the call's daemon
    # gives it, read once the images are ready and before any container starts: a daemon that gives other ids once a
    # container runs moves no record.
    fake = _naabu_on_fake(monkeypatch)
    fake.on_tool = lambda r: fake.image_ids.update(dict.fromkeys(ID_KEYS, "sha256:" + "f" * 64))
    result = run.execute(dict(SCAN, tool="naabu"), verified[0], verified[2])
    assert result.status == "done", result.reasons
    record = json.loads(sealed.text(result.record))
    assert (record["image"], record["resolve_image"]) == (TOOL_IMAGE, LOOKUP_IMAGE)
    for name, key in ID_KEYS.items():
        assert record[key] == fakebackend.fake_image_id(name), key
    assert len({record[key] for key in ID_KEYS.values()}) == 3
    # Each id asked once, with no container started yet.
    assert sorted(fake.id_reads) == sorted((name, 0) for name in ID_KEYS)


@needs_opa
def test_the_docker_backend_records_the_ids_it_read_before_its_first_docker_command(verified, home, docker):
    # The same on container.Docker: each id is asked of the daemon before the lookup's docker run, and the record holds
    # what it said. nmap resolves its own target, so its one image is the tool's and the lookup's.
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    record = json.loads(sealed.text(result.record))
    assert record["image_id"] == record["resolve_image_id"] == fakebackend.fake_image_id("knight-nmap:test")
    assert record["guard_image_id"] == fakebackend.fake_image_id("knight-guard:test")
    assert sorted(docker.inspected) == [("knight-guard:test", 0), ("knight-nmap:test", 0), ("knight-nmap:test", 0)]
    assert len(docker.calls) == 2


@needs_opa
def test_a_call_with_no_name_lookup_records_no_lookup_image_id(verified, home, docker, monkeypatch):
    # A lab address needs no list scan, so no lookup image is readied and none is named: the record carries the
    # tool's and the guard's ids alone, as it carries no resolve_image.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    result = run.execute(dict(SCAN, target="172.18.0.2"), verified[0], verified[2])
    assert result.status == "done", result.reasons
    record = json.loads(sealed.text(result.record))
    assert "resolve_image" not in record and "resolve_image_id" not in record
    assert (record["image_id"], record["guard_image_id"]) == (fakebackend.fake_image_id("knight-nmap:test"), fakebackend.fake_image_id("knight-guard:test"))
    assert sorted(name for name, _ in docker.inspected) == ["knight-guard:test", "knight-nmap:test"]


@needs_opa
@pytest.mark.parametrize("lacked", list(ID_KEYS))
def test_an_image_the_daemon_lacks_is_recorded_as_null(verified, home, monkeypatch, lacked):
    # Map section 8 item 14: an image the daemon gives no id before the run, as for a digest pinned image it has not
    # pulled, is recorded as null, never as a string, and only under its own key. The guard's image needs no install,
    # so that call still runs; a third-party tool's image with no id is not the one knight tools install recorded, so
    # that call refuses (GA-305a) as tool_not_installed, the operator's install state, since a missing image is what a
    # prune or a Docker reset leaves (findings-C row 15), and its record holds the null all the same.
    fake = _naabu_on_fake(monkeypatch)
    fake.image_ids = {lacked: None}
    result = run.execute(dict(SCAN, tool="naabu"), verified[0], verified[2])
    if lacked == GUARD_IMAGE:
        assert result.status == "done", result.reasons
    else:
        assert result.status == "refused" and result.reasons[0].startswith("tool_not_installed: "), result.reasons
        assert result.failure_class == failure.OPERATOR, result.failure_class
    record = json.loads(sealed.text(result.record))
    for name, key in ID_KEYS.items():
        assert record[key] == (None if name == lacked else fakebackend.fake_image_id(name)), key


@needs_opa
def test_an_image_id_the_daemon_cannot_give_refuses_the_call_before_any_container(verified, home, monkeypatch):
    # images.image_id raises ImageError when the daemon gives an id that is not sha256:<64 hex>: the call is refused as
    # Knight's own failure, before the claim and before any container, as an image that cannot be readied is, and never
    # runs with an id the record cannot hold. A daemon that does not answer in time is refused infra_transient (below).
    fake = _naabu_on_fake(monkeypatch)
    fake.image_ids = {GUARD_IMAGE: "latest"}
    why = "the Docker daemon gave knight-guard:fake the id 'latest', which is not sha256:<64 hexadecimal characters>"
    result = run.execute(dict(SCAN, tool="naabu"), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL and result.reasons == [why]
    assert fake.runs == [] and fake.events == [] and _claims() == []
    assert "image_id" not in json.loads(sealed.text(result.record))


@needs_opa
def test_an_image_id_read_the_daemon_fails_refuses_the_call_as_transient(verified, home, docker, monkeypatch):
    # The real images.image_id on Docker's backend: a daemon that answers an id read with an error other than Docker's
    # "No such image" (here it stopped answering after the images were ready) refuses the call as infra_transient,
    # before the claim and any container, instead of recording null ids on a call that then runs.
    monkeypatch.setattr(run.images, "image_id", REAL_IMAGE_ID)
    down = "Cannot connect to the Docker daemon at unix:///knight-test/docker.sock. Is the docker daemon running?"

    def inspect(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker" and dockerargv.args(cmd)[:4] == ["image", "inspect", "--format", "{{.Id}}"]:
            docker.calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 1, "", down + "\n")
        return docker(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", inspect)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    daemon = daemons.lanes()
    assert result.status == "refused" and result.failure_class == failure.INFRA_TRANSIENT, (result.status, result.reasons)
    assert result.reasons == [f"the Docker daemon {daemon.name} at {daemon.host} could not give the id of knight-nmap:test: {down}"]
    assert [dockerargv.args(c)[-1] for c in docker.calls] == ["knight-nmap:test"]
    assert _claims() == [] and docker.guard_events == []
    assert "image_id" not in json.loads(sealed.text(result.record))


# The three tests below failed before images.image_id decoded the daemon's stderr with replacement, cleaned its line
# with parse.clean and raised a DaemonError on a timeout.


def _id_read_answers(docker, monkeypatch, answer):
    """The docker fixture with the real images.image_id, whose `docker image inspect --format {{.Id}}` gets `answer`."""
    monkeypatch.setattr(run.images, "image_id", REAL_IMAGE_ID)

    def inspect(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker" and dockerargv.args(cmd)[:4] == ["image", "inspect", "--format", "{{.Id}}"]:
            docker.calls.append(cmd)
            return answer(cmd, kwargs)
        return docker(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", inspect)


def _refused_transient_with_a_record(result, docker, why):
    """The call was refused infra_transient for `why` before the claim and any container, with a sealed record and a chain entry."""
    assert result.status == "refused" and result.failure_class == failure.INFRA_TRANSIENT, (result.status, result.reasons)
    assert result.reasons == [why]
    assert [dockerargv.args(c)[-1] for c in docker.calls] == ["knight-nmap:test"]
    assert _claims() == [] and docker.guard_events == []
    record = json.loads(sealed.text(result.record))
    assert record["reasons"] == [why] and "image_id" not in record
    entry = records.chain("lab-001")[-1]
    assert entry["kind"] == "call" and entry["data"]["status"] == "refused" and entry["data"]["record"] == result.record.name
    return record, entry


@needs_opa
def test_an_id_read_with_a_byte_that_is_not_utf8_refuses_the_call_with_a_record(verified, home, docker, monkeypatch):
    # A daemon's stderr with a byte that is not UTF-8 once raised UnicodeDecodeError out of run.execute: knight run
    # tracebacked and the call left no record and no chain entry. It is the daemon's failure, refused infra_transient.
    _id_read_answers(docker, monkeypatch, lambda cmd, kw: as_subprocess_gives(cmd, kw, 1, b"Error response from daemon: bad \xff byte\n"))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    daemon = daemons.lanes()
    _refused_transient_with_a_record(result, docker, f"the Docker daemon {daemon.name} at {daemon.host} could not give the id of knight-nmap:test: Error response from daemon: bad � byte")


@needs_opa
def test_an_id_read_failure_puts_no_control_or_bidi_character_in_the_record_or_the_chain(verified, home, docker, monkeypatch):
    # The daemon may be knight-re's, whose root Knight does not trust: its line reaches the signed record and the chain
    # with no terminal escape, hyperlink, bell, NUL or direction override.
    said = "Error response from daemon: \x1b]8;;https://example.com/\x07click\x1b]8;;\x07 ‮gnp.exe\x00 here\n"
    _id_read_answers(docker, monkeypatch, lambda cmd, kw: subprocess.CompletedProcess(cmd, 1, "", said))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    daemon = daemons.lanes()
    why = f"the Docker daemon {daemon.name} at {daemon.host} could not give the id of knight-nmap:test: Error response from daemon: ]8;;https://example.com/click]8;; gnp.exe here"
    record, _ = _refused_transient_with_a_record(result, docker, why)

    def strings(value):
        if isinstance(value, dict):
            return [s for k, v in value.items() for s in [k, *strings(v)]]
        if isinstance(value, list):
            return [s for v in value for s in strings(v)]
        return [value] if isinstance(value, str) else []

    # Every string the record and the chain hold, keys and values, the reasons included.
    held = strings(record) + strings(audit.read("lab-001"))
    assert why in held and [s for s in held if output.UNSAFE.search(s)] == []


@needs_opa
def test_an_id_read_on_a_daemon_that_does_not_answer_refuses_the_call_as_transient(verified, home, docker, monkeypatch):
    # A daemon that does not answer the id read in time is the daemon's failure, as one that answers with an error is:
    # infra_transient, never the infra_fatal of an image that cannot be built or an id the record cannot hold.
    def hung(cmd, kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    _id_read_answers(docker, monkeypatch, hung)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    daemon = daemons.lanes()
    _refused_transient_with_a_record(result, docker, (
        f"the Docker daemon {daemon.name} at {daemon.host} did not give the id of knight-nmap:test in {daemons.INSPECT_SECONDS} seconds;"
        " check that the Docker daemon answers, then run knight doctor"
    ))


RUNC_ENTRY, RUNSC_ENTRY = {"path": "/usr/bin/runc"}, {"path": "/usr/local/bin/runsc", "runtimeArgs": ["--platform=systrap"]}


@needs_opa
@pytest.mark.parametrize(("isolation", "status", "name", "entry"), [
    (None, "done", "runc", {"path": "/usr/bin/runc", "args": []}),
    ("runc", "done", "runc", {"path": "/usr/bin/runc", "args": []}),
    ("gvisor", "failed", "runsc", {"path": "/usr/local/bin/runsc", "args": ["--platform=systrap"]}),
    ("vm", "failed", None, None),
])
def test_a_run_record_names_the_runtime(verified, home, monkeypatch, isolation, status, name, entry):
    # The record names the call's isolation class, the runtime Docker runs that class under (runsc for gvisor, runc
    # for runc, none for vm, which no backend runs), that runtime's entry as the call's daemon registers it, and the
    # Docker Engine version the daemon reports, all from the one identity the call asked for. A refused class is
    # recorded the same way, so the refusal says what the daemon offered.
    if isolation:
        _isolated_naabu(monkeypatch, isolation)
    fake = _naabu_on_fake(monkeypatch, version="27.3.1", runtimes={"runc": RUNC_ENTRY, "runsc": RUNSC_ENTRY})
    asked = []
    real = fake.identity
    monkeypatch.setattr(fake, "identity", lambda: asked.append(1) or real())
    _, call = _planned_sweep(verified, monkeypatch)
    result = run.execute(dict(call), verified[0], verified[2])
    assert result.status == status, result.reasons
    record = json.loads(sealed.text(result.record))
    assert record["runtime"] == {"class": isolation or "runc", "name": name, "entry": entry, "engine_version": "27.3.1"}
    assert len(asked) == 1


@needs_opa
def test_a_runtime_the_daemon_does_not_report_is_recorded_as_null(verified, home, monkeypatch):
    # A daemon that registers no runc entry and names no engine version Knight would print: the record says null for
    # both, and the call still runs, since a runc call passes Docker no runtime (map section 8 item 15). The target is
    # a lab address, since a lab name is looked up only on an engine whose version is known.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    _naabu_on_fake(monkeypatch, version=None, runtimes={"runsc": RUNSC_ENTRY}, subnets=["172.18.0.0/16"])
    result = run.execute(dict(SCAN, tool="naabu", target="172.18.0.2"), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert json.loads(sealed.text(result.record))["runtime"] == {"class": "runc", "name": "runc", "entry": None, "engine_version": None}


@needs_opa
def test_a_crash_after_the_guard_is_up_and_before_the_commit_leaves_no_claim_and_no_start(verified, home, monkeypatch):
    # A process that died once the tool's guard was up left its claim and its start in the chain: the plan rank was
    # spent on a call that never reached its tool. A child dies there now, and the job is still the plan's to run.
    from knight import decision

    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"naabu.port_discovery": lambda r: NAABU_JSON}
    _, call = _planned_sweep(verified, monkeypatch)
    fake.on_guard_start = lambda r: None if r.resolving else os._exit(17)
    with warnings.catch_warnings():
        # The child runs only Knight's own code and leaves by os._exit, so a thread of the parent's is never waited on.
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            run.execute(dict(call), verified[0], verified[2])
        finally:
            os._exit(3)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 17
    entries = audit.read("lab-001")
    assert decision.open_claims(entries) == [] and _claims() == []
    assert "call_started" not in [e["kind"] for e in entries]
    fake.on_guard_start = None
    again = run.execute(dict(call), verified[0], verified[2])
    assert again.status == "done", again.reasons


@needs_opa
def test_a_commit_the_chain_refuses_starts_no_tool_and_removes_the_guard(verified, home, monkeypatch):
    # The start was written before any container; a chain that refused it refused the call with no guard ever up. The
    # commit is written once the tool's guard is up, so a refusal there must stop the tool and take the guard down.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"nmap.service_scan": lambda r: NMAP_XML}
    real = audit.append
    words = "the audit chain of 'lab-001' does not verify: entry 0 was changed after it was written"

    def refusing(engagement, kind, data, *a, **k):
        if kind == audit.CALL_STARTED:
            raise audit.AuditError(words)
        return real(engagement, kind, data, *a, **k)

    monkeypatch.setattr(audit, "append", refusing)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    monkeypatch.setattr(audit, "append", real)
    (tool_run,) = [r for r in fake.runs if not r.resolving]
    assert tool_run.guard_box is not None and tool_run.guard_box.state == "removed" and fake.tools == []
    assert result.status == "refused" and result.reasons == [words]
    entry = _calls()[-1]
    assert entry["start_entry"] is None and entry["status"] == "refused" and _open_starts() == []


@needs_opa
def test_a_call_refused_at_the_commit_leaves_the_claim_of_the_call_that_won_its_rank_open(verified, home, monkeypatch):
    # Failed before its fix: the read-only claim check before the lookup wrote the plan record it read
    # into the call's plan, so a call that passed it and then lost its rank at the commit recorded a refused `call`
    # naming the plan entry and rank. open_claims closed the winner's claim on it while the winner's tool still ran,
    # and planning, and after a new record of the plan the same rank, could run again beside it.
    from knight import commit, decision, plan

    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"naabu.port_discovery": lambda r: NAABU_JSON}
    doc, call = _planned_sweep(verified, monkeypatch)
    won = []

    def another_process_commits(r):
        # Another process ran the same planned call: it passed its checks too and committed rank 1 while this call's
        # guard came up, and its tool still runs.
        if not r.resolving and not won:
            ref = {"sha256": doc["sha256"], "rank": 1, "entry": 1}
            claim = {"plan_sha256": doc["sha256"], "plan_entry": 1, "rank": 1, "key": "scout/naabu", "target": "juice-shop.lab.test"}
            data = commit.entry_data(dict(call, run_id="r2"), daemon=DAEMON, plan=ref, address="172.18.0.9", claim=claim, call_id="b" * 32)
            won.append(audit.append("lab-001", audit.CALL_STARTED, data))

    fake.on_guard_start = another_process_commits
    lost = run.execute(dict(call), verified[0], verified[2])
    assert lost.status == "refused", lost.reasons
    assert lost.reasons == [f"plan {doc['sha256'][:12]} rank 1 was already claimed at entry {won[0]['seq']} by run r2; plan again to retry"]
    entry = _calls()[-1]
    assert entry["claim_refused"] is True and entry["start_entry"] is None and entry["plan"] == {"sha256": doc["sha256"], "rank": 1}
    assert fake.tools == [] and [c["seq"] for c in decision.open_claims(audit.read("lab-001"))] == [won[0]["seq"]]
    # The winner's claim is still open, so a new plan is refused before it is made, and a record of one made earlier too.
    running = f"claimed work is still running \\(entry {won[0]['seq']}\\)"
    with pytest.raises(plan.PlanError, match=running):
        plan.make("lab-001", verified[3], verified[2])
    with pytest.raises(decision.DecisionError, match=running):
        decision.record_plan(doc, "p2.json")


# --- Every call carries a call id in its names and labels, and one commit takes one outcome ---------
# Each test below failed before its fix.

CALL_ID = re.compile(r"[0-9a-f]{32}")


def _label(cmd, key):
    """The value of the docker label `key` in one docker run command, or None when the command carries no such label."""
    found = [cmd[i + 1].split("=", 1)[1] for i, a in enumerate(cmd[:-1]) if a == "--label" and cmd[i + 1].startswith(f"{key}=")]
    return found[0] if found else None


@needs_opa
def test_container_names_and_labels_carry_the_call(verified, home, docker, monkeypatch):
    # Names were random (knight-<12 hex>, knight-resolve-<8 hex>) and no label named the call, so nothing on the
    # daemon tied a container to the chain entry that committed it. Now the lookup, the tool and both guards carry
    # the call id: in their names, knight-<call id>-<attempt>, and in the knight.call and knight.attempt labels, with
    # a knight.deadline label beside them, the hard deadline the commit records.
    real = run.guard.start
    guard_labels = []

    def start(*args, **kwargs):
        guard_labels.append({k: kwargs.get(k) for k in ("call_id", "attempt", "deadline")})
        return real(*args, **kwargs)

    monkeypatch.setattr(run.guard, "start", start)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    lookup, tool = docker.calls
    assert "-sL" in lookup
    name = re.fullmatch(r"knight-([0-9a-f]{32})-1", tool[tool.index("--name") + 1])
    assert name, tool
    call_id = name.group(1)
    assert _calls()[-1]["call_id"] == call_id
    assert lookup[lookup.index("--name") + 1] == f"knight-{call_id}-1-resolve"
    assert tool[tool.index("--name") + 1] == f"knight-{call_id}-1"
    for cmd in (lookup, tool):
        assert (_label(cmd, "knight.call"), _label(cmd, "knight.attempt"), _label(cmd, "knight.deadline")) == (call_id, "1", _starts()[-1]["data"]["deadline"])
    assert [e[1] for e in docker.guard_events if e[0] == "start"] == [f"knight-{call_id}-1-resolve-guard", f"knight-{call_id}-1-guard"]
    assert guard_labels == [{"call_id": call_id, "attempt": 1, "deadline": _hard()}] * 2


@needs_opa
def test_a_second_outcome_for_one_commit_is_refused(verified, home, docker):
    # Nothing stopped a second `call` entry naming a start that already had its outcome, so one commit could read as
    # two calls. The outcome is now a checked append that refuses it, naming both entries, and leaves the chain as it was.
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    entries = audit.read("lab-001")
    start, outcome = entries[-1]["data"]["start_entry"], entries[-1]["seq"]
    record = json.loads(sealed.text(result.record))
    with pytest.raises(audit.AuditError, match=rf"the call started at entry {start} already has its outcome at entry {outcome}"):
        run.write_record(result, {"start_entry": start, "daemon": record["daemon"], "call_id": record.get("call_id")})
    assert audit.read("lab-001") == entries


@needs_opa
def test_every_entry_of_an_attempt_names_its_call_id(verified, home, docker):
    # The start named no call id, and neither did a refusal before it, so two attempts of one call could not be told
    # apart from two calls. The id is minted at the top of run.execute, so the commit, the outcome and the run record
    # of one attempt name the same id, and a call refused before its commit names one too.
    done = run.execute(dict(SCAN), verified[0], verified[2])
    assert done.status == "done", done.reasons
    start, outcome = audit.read("lab-001")[-2:]
    assert start["kind"] == audit.CALL_STARTED and outcome["kind"] == "call"
    call_id = outcome["data"]["call_id"]
    assert CALL_ID.fullmatch(call_id)
    assert start["data"]["call_id"] == call_id == json.loads(sealed.text(done.record))["call_id"]
    refused = run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    assert refused.status == "refused"
    other = _calls()[-1]
    assert CALL_ID.fullmatch(other["call_id"]) and other["call_id"] != call_id and other["start_entry"] is None
    assert json.loads(sealed.text(refused.record))["call_id"] == other["call_id"]


@needs_opa
def test_a_given_call_id_names_the_commit_the_record_and_the_containers(verified, home, docker, monkeypatch):
    # knightd hands each call the id its queue row holds, so the commit, the outcome, the run record, the
    # lease and every container name that id, and no id is minted for the call.
    given = "0123456789abcdef" * 2
    leased = []
    real_lease = run.reconcile.lease
    monkeypatch.setattr(run.reconcile, "lease", lambda engagement, call_id: leased.append(call_id) or real_lease(engagement, call_id))
    result = run.execute(dict(SCAN), verified[0], verified[2], call_id=given)
    assert result.status == "done", result.reasons
    (start,) = _starts()
    assert start["data"]["call_id"] == given == _calls()[-1]["call_id"] == json.loads(sealed.text(result.record))["call_id"]
    assert leased == [given]
    lookup, tool = docker.calls
    assert lookup[lookup.index("--name") + 1] == f"knight-{given}-1-resolve"
    assert tool[tool.index("--name") + 1] == f"knight-{given}-1"
    assert [e[1] for e in docker.guard_events if e[0] == "start"] == [f"knight-{given}-1-resolve-guard", f"knight-{given}-1-guard"]


@pytest.mark.parametrize("given", ["A" * 32, "a" * 31, "a" * 33, "g" * 32, "a" * 32 + "\n", "", 7, b"a" * 32])
def test_a_call_id_that_is_not_32_hex_is_refused_before_any_entry(verified, home, docker, monkeypatch, given):
    leased = []
    monkeypatch.setattr(run.reconcile, "lease", lambda engagement, call_id: leased.append(call_id))
    with pytest.raises(run.RunError, match="call_id"):
        run.execute(dict(SCAN), verified[0], verified[2], call_id=given)
    assert leased == [] and docker.calls == []
    assert not audit.chain_path("lab-001").exists()


# --- The commit refuses at the last moment, and a stop after it keeps the tool from starting ---------
# Each test below failed before its fix, except the pin marked as one.


def _when_the_tool_guard_starts(monkeypatch, then):
    """Call `then` once the tool's guard has started, after the address gate and before the commit; the lookup's guard is left alone."""
    real = run.guard.start

    def start(*args, **kwargs):
        name = real(*args, **kwargs)
        if not kwargs.get("resolve"):
            then()
        return name

    monkeypatch.setattr(run.guard, "start", start)


def _tools_run(docker):
    """The tool containers the fake docker ran, the lab lookup's list scan left out."""
    return [c for c in docker.calls if "-sL" not in c]


def test_an_approval_that_expires_while_the_call_prepares_is_refused_at_the_commit(verified, home, docker, exploit_profile, monkeypatch, rootless_daemon):
    # The approval's expiry was read once, when it was verified, before the lookup, the images and the guard: one
    # that ran out meanwhile was spent and its tool ran. The commit reads it again under the chain's lock.
    from datetime import UTC, datetime

    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    signed = _approve(verified, SCAN)
    expired = datetime.strptime(signed["expires"], approval.STAMP).replace(tzinfo=UTC) + timedelta(seconds=1)
    _when_the_tool_guard_starts(monkeypatch, lambda: monkeypatch.setattr(approval, "_now", lambda: expired))
    result = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert result.status == "refused", result.reasons
    assert result.reasons == [f"approval expired at {signed['expires']} before the call's commit; its nonce is unspent"]
    assert _spends() == [] and "call_started" not in [e["kind"] for e in audit.read("lab-001")]
    assert _tools_run(docker) == [] and docker.guards[-1][0] == "stopped"
    ledger = approval.Ledger(approval.default_ledger())
    assert not ledger.is_spent(signed["nonce"])
    ledger.close()
    entry = _calls()[-1]
    assert entry["status"] == "refused" and entry["start_entry"] is None and entry["failure_class"] == "policy"


@needs_opa
def test_a_halt_then_resume_between_the_address_gate_and_the_tool_is_refused_at_the_commit(verified, home, docker, idle_daemons, monkeypatch):
    # A halt that was lifted before the tool's guard came up left no halt file, so the call that passed its checks
    # before the halt ran as if nothing had happened. The commit compares the halts in the chain with the count the
    # pause check read when the call began.
    def halt_and_resume():
        if not [e for e in audit.read("lab-001") if e["kind"] == "halt"]:
            audit.halt("lab-001", "drill", "tester")
            audit.resume("lab-001", verified[0]["operator"], verified[1], verified[2], verified_scope=verified[0])

    _when_the_tool_guard_starts(monkeypatch, halt_and_resume)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert not audit.halted("lab-001")
    assert result.status == "refused", result.reasons
    (halt,) = [e for e in audit.read("lab-001") if e["kind"] == "halt"]
    assert result.reasons == [f"a halt landed at audit chain entry {halt['seq']} after this call began, so it does not start; run it again"]
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")] and _tools_run(docker) == []
    assert _calls()[-1]["failure_class"] == "policy"
    # The next call began after that halt, so it runs.
    again = run.execute(dict(SCAN), verified[0], verified[2])
    assert again.status == "done", again.reasons


@needs_opa
def test_a_window_that_ends_during_prepare_is_refused_at_the_commit(verified, home, docker, monkeypatch):
    # The window was read at the gate and once more when the guard came up; a commit that waited on the chain's
    # lock past the window end was still written and its tool started. The commit reads the window under the lock.
    from datetime import datetime

    end = datetime.fromisoformat(str(verified[0]["window"]["end"]).replace("Z", "+00:00"))
    clock = [end - timedelta(hours=1)]
    monkeypatch.setattr(credential, "_now", lambda: clock[0])
    real = audit.append

    def slow_lock(engagement, kind, data, *a, **k):
        if kind == audit.CALL_STARTED:
            # The commit waits on the chain's lock, and the window ends meanwhile.
            clock[0] = end + timedelta(seconds=1)
        return real(engagement, kind, data, *a, **k)

    monkeypatch.setattr(audit, "append", slow_lock)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused", result.reasons
    assert result.reasons == [f"the engagement window ended at {verified[0]['window']['end']} before the call's commit"]
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")] and _tools_run(docker) == []
    assert _calls()[-1]["failure_class"] == "policy"


@needs_opa
def test_a_halt_after_the_commit_stops_the_tool_and_closes_the_start(verified, home, docker, idle_daemons, monkeypatch):
    # Pin from the map, which reasoned that the stop check after the start held this. Since the commit moved after
    # that stop check, nothing asked again between the commit and the tool, so a halt there let the tool start.
    real = audit.append

    def halt_after(engagement, kind, data, *a, **k):
        entry = real(engagement, kind, data, *a, **k)
        if kind == audit.CALL_STARTED:
            audit.halt("lab-001", "drill", "tester")
        return entry

    monkeypatch.setattr(audit, "append", halt_after)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused", result.reasons
    assert result.reasons == ["engagement halted by kill switch before the tool started"]
    assert _tools_run(docker) == [] and docker.guards[-1][0] == "stopped"
    (start,) = [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]
    assert _calls()[-1]["start_entry"] == start["seq"] and _open_starts() == []


# --- An address holds as many open commits as per_target allows ---------
# Each test below failed before its fix, except the pin marked as one.


def _held(seq):
    """Why a call is refused while the call committed at chain entry `seq` holds 172.18.0.2's one slot."""
    return f"address 172.18.0.2 is held by the call at audit chain entry {seq}; it frees when that call's outcome is recorded, or knight reconcile or knight halt releases it"


def _starts():
    return [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]


@needs_opa
def test_a_call_whose_kill_was_not_confirmed_holds_its_address(verified, home, monkeypatch, real_stop_containers):
    # Nothing recorded which address a call held, so a call whose kill at the timeout its daemon did not confirm left
    # its tool running and the next call at that address started a second container beside it (P8). The commit counts
    # the open starts at its address, and that one stays open until a halt reaches its daemon.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"nmap.service_scan": lambda r: NMAP_XML}
    fake.hang = lambda r: not r.resolving
    fake.kill_fails = STALLED
    first = run.execute(dict(SCAN), verified[0], verified[2])
    assert first.status == "failed" and _calls()[-1]["unstopped"] is True
    (start,) = _starts()
    assert _open_starts() == [start["seq"]] and start["data"]["address"] == "172.18.0.2"
    fake.hang = lambda r: False
    second = run.execute(dict(SCAN, run_id="r2"), verified[0], verified[2])
    assert second.status == "refused" and second.reasons == [_held(start["seq"])]
    assert len(fake.tools) == 1 and len(_starts()) == 1
    entry = _calls()[-1]
    assert entry["start_entry"] is None and entry["failure_class"] == "infra_transient"
    # A halt that reached the daemon closes the start, and once the halt is lifted the address is free again.
    audit.halt("lab-001", "drill", "tester")
    audit.resume("lab-001", verified[0]["operator"], verified[1], verified[2], verified_scope=verified[0])
    assert _open_starts() == []
    third = run.execute(dict(SCAN, run_id="r3"), verified[0], verified[2])
    assert third.status == "done", third.reasons


def _nested(fake, verified, calls, **kwargs):
    """Run each of `calls`, with `kwargs`, from inside the tool of the one before it, so every earlier call still holds its commit."""
    results = []

    def nest(r):
        if not r.resolving and len(results) < len(calls):
            results.append(None)
            n = len(results) - 1
            results[n] = run.execute(dict(calls[n]), verified[0], verified[2], **kwargs)

    fake.on_tool = nest
    return results


@needs_opa
def test_per_target_2_allows_two_commits_at_one_address_and_refuses_the_third(verified, home, monkeypatch):
    # No limit existed at the commit, so any number of calls held one address at once. Two commits fit at per_target 2,
    # and the third is refused while both are open, naming both.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"nmap.service_scan": lambda r: NMAP_XML}
    inner = _nested(fake, verified, [dict(SCAN, run_id="r2"), dict(SCAN, run_id="r3")], per_target=2)
    first = run.execute(dict(SCAN), verified[0], verified[2], per_target=2)
    second, third = inner
    assert first.status == second.status == "done", (first.reasons, second.reasons)
    starts = [e["seq"] for e in _starts()]
    assert len(starts) == 2 and len(fake.tools) == 2
    assert third.status == "refused" and third.reasons == [
        f"address 172.18.0.2 is held by the calls at audit chain entries {starts[0]} and {starts[1]}, as many as per_target 2 allows;"
        " a slot frees when one of those calls' outcome is recorded, or knight reconcile or knight halt releases it"
    ]
    assert _open_starts() == []


def test_an_open_osint_start_holds_no_address_slot(verified, home):
    # Holders leaves out an osint start, whose address is a source's endpoint and whose slot is the
    # source's lock, and no test held that. An osint start kept open by an unstopped query and a scout start share
    # 203.0.113.7; only the scout start holds the address, and at per_target 1 the commit is refused on it alone.
    from knight import commit

    osint_start = audit.append("lab-001", audit.CALL_STARTED, {"call_id": "a" * 32, "run_id": "r0", "lane": "osint", "tool": "crtsh", "address": "203.0.113.7", "daemon": DAEMON})
    audit.append("lab-001", "osint_query", {"status": "failed", "run_id": "r0", "start_entry": osint_start["seq"], "unstopped": True})
    scout_start = audit.append("lab-001", audit.CALL_STARTED, {"call_id": "b" * 32, "run_id": "r1", "lane": "scout", "tool": "nmap", "address": "203.0.113.7", "daemon": DAEMON})
    entries = audit.entries("lab-001")
    assert [w["seq"] for w in audit.open_starts(entries)] == [osint_start["seq"], scout_start["seq"]]
    assert commit.holders(entries, "203.0.113.7") == [scout_start["seq"]]
    verdict = commit.check(entries, dict(SCAN), nonce=None, ref=None, verified_scope=verified[0], expect_entry=None, address="203.0.113.7", per_target=1)
    assert verdict.reason == commit.busy("203.0.113.7", [scout_start["seq"]], 1) and verdict.failure_class == "infra_transient"


@needs_opa
def test_a_slot_busy_refusal_is_not_counted_at_renewal(verified, home, monkeypatch):
    # A busy address is Knight's own scheduling, never the target's doing, so a run credential must not count it. It
    # carries failure_class infra_transient, which failure.counted leaves out; no new uncounted mark.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"nmap.service_scan": lambda r: NMAP_XML}
    inner = _nested(fake, verified, [dict(SCAN, run_id="r2")])
    first = run.execute(dict(SCAN), verified[0], verified[2])
    assert first.status == "done", first.reasons
    (busy,) = inner
    assert busy.status == "refused", busy.reasons
    (start,) = _starts()
    assert busy.reasons == [_held(start["seq"])] and busy.failure_class == "infra_transient"
    (entry,) = [c for c in _calls() if c["run_id"] == "r2"]
    assert entry["status"] == "refused" and entry["failure_class"] == "infra_transient"
    assert not any(entry.get(mark) for mark in credential.UNCOUNTED)
    assert credential.refused_since(audit.entries("lab-001"), {"r2"}, -1) == 0


@needs_opa
def test_the_slot_frees_when_the_outcome_is_recorded(verified, home, monkeypatch):
    # Pin: a call's outcome closes its commit, so the next call at the same address runs, and the one after it.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"nmap.service_scan": lambda r: NMAP_XML}
    for n in range(3):
        result = run.execute(dict(SCAN, run_id=f"r{n}"), verified[0], verified[2])
        assert result.status == "done", result.reasons
        assert _open_starts() == []
    assert len(fake.tools) == 3


# --- A call has a 180 second budget before its commit, and a hard deadline after it ------------
# Each test below failed before its fix.


def _hard():
    """The hard deadline the last commit recorded, as a time."""
    from datetime import datetime

    return datetime.fromisoformat(_starts()[-1]["data"]["deadline"].replace("Z", "+00:00"))


def _lookup_until(hard):
    """When a lab lookup's guard drops all traffic, far from the window end: its 60 seconds and 120 more past the
    budget's end, which lies the nmap profile's timeout and 30 seconds before the call's hard deadline `hard`."""
    return hard - timedelta(seconds=profile.load("scout", "nmap").timeout_seconds + 30) + timedelta(seconds=60 + 120)


@needs_opa
@pytest.mark.parametrize("spent_in", ["identity", "lookup", "tool_guard"])
def test_each_step_gets_what_is_left_of_the_call_budget(verified, home, monkeypatch, spent_in):
    # Each step before the commit waited for its own limit alone, so a name lookup, a guard's start and its ready loop
    # could hold a call for minutes before it committed. A call has 180 seconds from its images being ready to its
    # commit; each step waits for the smaller of its own limit and what is left, and a call that spends the budget
    # before its commit is refused as a transient fault, which no run credential counts, its tool never started.
    # The budget runs out at three places, each caught by its own except: reading the daemon, so the
    # lookup's first step raises; the lookup, so the tool guard's step raises; the tool guard's start.
    from knight import commit

    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    clock = [0.0]
    monkeypatch.setattr(commit, "_monotonic", lambda: clock[0], raising=False)
    identity = fake.identity
    if spent_in == "identity":
        monkeypatch.setattr(fake, "identity", lambda: clock.__setitem__(0, 181.0) or identity())
    elif spent_in == "lookup":
        fake.on_tool = lambda r: r.resolving and clock.__setitem__(0, 181.0)
    else:
        # Reading the daemon takes 130 seconds of the budget, the lookup's guard 5 and its list scan 5; the tool's
        # guard then gets the 40 left, and takes 41.
        monkeypatch.setattr(fake, "identity", lambda: clock.__setitem__(0, 130.0) or identity())
        fake.on_guard_start = lambda r: clock.__setitem__(0, clock[0] + (5 if r.resolving else 41))
        fake.on_tool = lambda r: r.resolving and clock.__setitem__(0, clock[0] + 5)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused", (result.status, result.reasons)
    assert result.reasons == ["the call spent its 180 second budget before its commit, so its tool did not start; it can be run again"]
    assert result.failure_class == "infra_transient"
    assert fake.tools == [] and _starts() == []
    entry = _calls()[-1]
    assert entry["failure_class"] == "infra_transient" and entry["start_entry"] is None
    if spent_in == "identity":
        # The lookup's first step found nothing left, so not even its guard started.
        assert fake.runs == []
    elif spent_in == "tool_guard":
        lookup, tool = fake.runs
        assert (lookup.timeout, lookup.guard_limits, tool.guard_limits) == (50, [50], [40])


@needs_opa
@pytest.mark.parametrize("left", [90, 7200], ids=["window-first", "timeout-first"])
def test_the_hard_deadline_never_passes_the_window_end(verified, home, monkeypatch, left):
    # A call recorded no deadline, and its containers carried an empty knight.deadline label, so nothing outside the
    # run loop could tell when a call's tool and guards had to be gone. The commit records the hard deadline in UTC:
    # the earlier of the latest moment the call can commit (the end of its 180 second budget) plus the profile's
    # timeout plus 30 seconds, and the window end. Every container of the call carries it, the tool's guard drops all
    # traffic 120 seconds after it and the lookup's 120 seconds after its 60 second limit, neither past the window end.
    from datetime import datetime

    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _seconds_before_the_window_end(monkeypatch, verified[0], left)
    end = datetime.fromisoformat(str(verified[0]["window"]["end"]).replace("Z", "+00:00"))
    now = end - timedelta(seconds=left)
    timeout = profile.load("scout", "nmap").timeout_seconds
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (start,) = _starts()
    recorded = start["data"]["deadline"]
    hard = datetime.fromisoformat(recorded.replace("Z", "+00:00"))
    assert hard == min(now + timedelta(seconds=180 + timeout + 30), end) <= end
    assert {b.labels["knight.deadline"] for b in fake.boxes} == {recorded} and len(fake.boxes) == 4
    lookup, tool = fake.runs
    assert tool.isolation.until == min(hard + timedelta(seconds=120), end)
    assert lookup.isolation.until == min(now + timedelta(seconds=180 + 60 + 120), end)
    assert tool.timeout == min(timeout, left)


# --- A termination or hangup signal unwinds a call as Ctrl+C does ------------------------------
# Each test below failed before its fix.


def _signalled(fake, fn, out):
    """Run `fn` in a child process whose termination and hangup signals have their default actions, as a fresh
    `knight` command's do, and return how the child ended: its exit code, the interrupt's words or None, and each
    container's role and state on the fake daemon, which the child writes to `out` as it leaves."""
    with warnings.catch_warnings():
        # The child runs only Knight's own code and leaves by os._exit, so a thread of the parent's is never waited on.
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        code, said = 3, None
        try:
            for sig in (signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, signal.SIG_DFL)
            code = fn()
        except KeyboardInterrupt as exc:
            code, said = 130, str(exc)
        finally:
            out.write_text(json.dumps({"said": said, "boxes": [[b.role, b.state] for b in fake.boxes]}))
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    left = json.loads(out.read_text()) if out.exists() else {"said": None, "boxes": None}
    return os.waitstatus_to_exitcode(status), left["said"], left["boxes"]


@needs_opa
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP], ids=["SIGTERM", "SIGHUP"])
def test_sigterm_unwinds_a_call_and_removes_the_guard(verified, home, monkeypatch, tmp_path, sig):
    # A termination or hangup signal ended `knight run` where it stood: no `finally` ran, so a call's guard stayed up
    # and its outcome was never written. The command line now turns either into the KeyboardInterrupt Ctrl+C raises.
    # It reaches the dispatcher's main thread while it waits on its workers, which sets the run stop: the call stops
    # at its next stop check, removes its guard and records its outcome, the queued call never starts, and the
    # interrupt goes on once every worker is done.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"nmap.service_scan": lambda r: NMAP_XML}
    calls = tmp_path / "calls.jsonl"
    calls.write_text((json.dumps(SCAN) + "\n") * 2)
    real = run.execute
    asks = []

    def execute(*args, **kwargs):
        asks.append(kwargs["run_stopped"])
        return real(*args, **kwargs)

    def signal_then_wait(r):
        # The signal lands once the tool's guard is up; the worker waits, as a slow guard start would, until the
        # dispatcher's run stop shows, or 30 seconds pass.
        if r.resolving:
            return
        os.kill(os.getpid(), sig)
        end = time.monotonic() + 30
        while asks[-1]() is None and time.monotonic() < end:
            time.sleep(0.01)

    def child():
        monkeypatch.setattr(run, "execute", execute)
        fake.on_guard_start = signal_then_wait
        return cli.main(["run", "--scope", str(verified[3]), "--pub", str(verified[2]), "--calls", str(calls), "--workers", "1"])

    code, said, boxes = _signalled(fake, child, tmp_path / "left.json")
    assert (code, said) == (130, sig.name)
    # The lookup's guard and the tool's, both removed; no tool started, and the queued call took no container.
    assert [state for role, state in boxes if role == "guard"] == ["removed", "removed"]
    assert "tool" not in [role for role, _ in boxes]
    (entry,) = _calls()
    # Stopped before its commit, so it is refused as following the run stop, and it wrote no start.
    assert entry["status"] == "refused" and entry["run_stopped"] is True
    assert entry["reasons"] == [f"run stopped: Knight was interrupted by {sig.name}"]
    assert _starts() == [] and _open_starts() == []


@needs_opa
def test_a_run_call_holds_its_lease_from_before_its_guard_until_it_returns(verified, home, monkeypatch):
    # Only the osint lane had a test that its call holds its lease while it runs. Were run.execute to
    # drop the lease once its commit is written, knight reconcile would take it while the tool runs, kill the live
    # tool and write `abandoned`. Here a reconcile runs while the tool's guard comes up and again while the tool runs.
    from knight import reconcile

    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    seen = []

    def held(when):
        def ask(r):
            if r.resolving:
                return
            found = re.fullmatch(r"knight-([0-9a-f]{32})-1", r.name)
            if found is None:
                seen.append((when, f"no call id in {r.name}"))
                return
            with reconcile.try_lease("lab-001", found.group(1)) as free:
                seen.append((when, free))
            before = audit.read("lab-001")
            report = reconcile.reconcile("lab-001")
            starts = [e["seq"] for e in before if e["kind"] == audit.CALL_STARTED]
            seen.append((when, report["done"], report["entries"], audit.read("lab-001") == before, starts, [(b.role, b.state) for b in fake.boxes if b.name in (r.name, f"{r.name}-guard")]))

        return ask

    fake.on_guard_start = held("guard")
    fake.on_tool = held("tool")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (start,) = _starts()
    # Before the commit no start exists, so only the lease keeps the orphan sweep off the guard; once the tool runs,
    # its open start is left alone. Neither reconcile removed a container or wrote an entry.
    assert seen == [
        ("guard", False), ("guard", [], [], True, [], [("guard", "running")]),
        ("tool", False), ("tool", [], [], True, [start["seq"]], [("guard", "running"), ("tool", "running")]),
    ]
    assert _calls()[-1]["start_entry"] == start["seq"] and _open_starts() == []
    leases = records.home() / "leases" / "lab-001"
    assert not leases.exists() or list(leases.iterdir()) == []


@needs_opa
def test_a_termination_signal_in_a_single_calls_tool_removes_its_guard_and_frees_its_lease(verified, home, monkeypatch, tmp_path, capsys):
    # `knight run --call` runs its call on the main thread, so the interrupt unwinds the call itself: the `finally`
    # around the tool removes its guard and the call's lease goes with the process. The start stays open with no
    # outcome, since nothing confirmed the tool stopped, and knight reconcile, finding the lease free, closes it.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"nmap.service_scan": lambda r: NMAP_XML}

    def signal_in_the_tool(r):
        if not r.resolving:
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(30)

    fake.on_tool = signal_in_the_tool
    code, said, boxes = _signalled(fake, lambda: _cli_run(verified, tmp_path), tmp_path / "left.json")
    assert (code, said) == (130, "SIGTERM")
    assert [state for role, state in boxes if role == "guard"] == ["removed", "removed"]
    assert _calls() == [] and _open_starts() == [_starts()[-1]["seq"]]
    assert cli.main(["reconcile", "lab-001"]) == 0
    capsys.readouterr()
    last = _calls()[-1]
    assert last["status"] == "abandoned" and last["start_entry"] == _starts()[-1]["seq"] and _open_starts() == []


def test_the_command_line_puts_back_the_signal_handlers_it_found(home, monkeypatch, capsys):
    # The handlers belong to the command alone: a program that calls cli.main gets its own back once it returns.
    def mine(signum, frame):
        pass

    seen = []
    monkeypatch.setattr(cli, "_reconcile", lambda args: seen.append([signal.getsignal(sig) for sig in cli.UNWINDING]) or 0)
    before = {sig: signal.signal(sig, mine) for sig in cli.UNWINDING}
    try:
        assert cli.main(["reconcile", "lab-001"]) == 0
        assert seen == [[cli._interrupt, cli._interrupt]]
        assert [signal.getsignal(sig) for sig in cli.UNWINDING] == [mine, mine]
    finally:
        for sig, handler in before.items():
            signal.signal(sig, handler)


def test_a_hangup_the_caller_ignored_stays_ignored_during_a_command(home, monkeypatch, capsys):
    # Failed before its fix: `nohup knight run` sets SIGHUP to SIG_IGN, and the command line replaced it
    # with its own handler, so a closed terminal cut the batch short. An ignore the caller set now stands.
    seen = []
    monkeypatch.setattr(cli, "_reconcile", lambda args: seen.append([signal.getsignal(sig) for sig in cli.UNWINDING]) or 0)
    before = {sig: signal.getsignal(sig) for sig in cli.UNWINDING}
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        assert cli.main(["reconcile", "lab-001"]) == 0
        assert seen == [[cli._interrupt, signal.SIG_IGN]]
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        for sig, handler in before.items():
            signal.signal(sig, handler)


def test_a_halt_takes_no_signal_handlers(home, monkeypatch, capsys):
    # Failed before its fix: a signal turned into an interrupt cut the kill switch's sweep short, so
    # the daemons it had not reached kept their containers. A halt keeps whatever handlers it was started with.
    def mine(signum, frame):
        pass

    seen = []
    monkeypatch.setattr(cli, "_halt", lambda args: seen.append([signal.getsignal(sig) for sig in cli.UNWINDING]) or 0)
    before = {sig: signal.signal(sig, mine) for sig in cli.UNWINDING}
    try:
        assert cli.main(["halt", "lab-001", "--reason", "test"]) == 0
        assert seen == [[mine, mine]]
    finally:
        for sig, handler in before.items():
            signal.signal(sig, handler)


# --- The lab's name lookup runs behind a guard open only to Docker's resolver ---------
# Each test below failed before its fix.

LAB_RESOLVE = {"via": "docker", "network": "knight-lab", "nameserver": "127.0.0.11", "port": 53}


def test_the_lookup_list_scan_sends_no_reverse_query():
    # Without -n, nmap's list scan also asked the address owner's reverse zone for the name of the address it found:
    # a query about the target sent to a third party, for nothing the run uses.
    argv = profile.load("scout", "nmap").resolve_argv("juice-shop.lab.test")
    assert argv[:3] == ["nmap", "-sL", "-n"] and argv[-1] == "juice-shop.lab.test"


@needs_opa
def test_the_name_lookup_runs_behind_a_guard_open_only_to_the_lab_resolver(verified, home, docker):
    # The list scan ran straight on the lab network with no guard, so the container that parses DNS answers could
    # reach every lab service, the sink and the decoy included. It now joins a guard open only to Docker's resolver,
    # and that guard is gone before the tool's guard starts.
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    starts = [g for g in docker.resolve_guards if g[0] != "stopped"]
    assert [g[:2] for g in starts] == [("127.0.0.11", "knight-lab")]
    name = starts[0][2]
    lookup = next(c for c in docker.calls if "-sL" in c)
    assert lookup[lookup.index("--network") + 1] == f"container:{name}"
    tool_guard = docker.guards[0][2]
    assert docker.guard_events == [("start", name), ("stop", name), ("start", tool_guard), ("stop", tool_guard)]
    # The record says where the name was looked up: Docker's resolver on the internal lab network, on port 53.
    assert json.loads(sealed.text(result.record))["resolve"] == LAB_RESOLVE


@needs_opa
def test_the_resolve_container_and_its_guard_carry_the_lane(verified, home, docker):
    # The lookup carried `knight.lane=`, so a lane stop, which kills by lane, missed it while it ran.
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    lookup = next(c for c in docker.calls if "-sL" in c)
    assert "knight.lane=scout" in lookup
    assert [g[3] for g in docker.resolve_guards if g[0] != "stopped"] == ["scout"]


@needs_opa
def test_a_halt_while_the_resolve_guard_starts_stops_the_lookup(verified, home, docker, idle_daemons, monkeypatch):
    # The lookup never asked whether a halt had come, so a halt that landed after the claim still started its
    # container. It now asks before its guard starts and again once the guard is up, as the tool does.
    real = run.guard.start

    def halting(*a, resolve=False, **k):
        name = real(*a, resolve=resolve, **k)
        if resolve:
            audit.halt("lab-001", "drill", "tester")
        return name

    monkeypatch.setattr(run.guard, "start", halting)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["engagement halted by kill switch before the tool started"]
    assert not any("-sL" in c for c in docker.calls)
    # The lookup's guard came up and was removed; no tool guard started.
    assert docker.resolve_guards[-1][0] == "stopped" and docker.guards == []


@needs_opa
def test_a_resolve_guard_that_does_not_come_up_refuses_the_call_with_a_record(verified, home, docker, monkeypatch):
    # The lookup caught only RunError, so a GuardError from a guard of its own would have escaped the run loop with no
    # record. It refuses the call instead, and the record names why.
    real = run.guard.start

    def broken(*a, resolve=False, **k):
        if resolve:
            raise run.guard.GuardError("egress guard did not report ready")
        return real(*a, resolve=resolve, **k)

    monkeypatch.setattr(run.guard, "start", broken)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["egress guard did not report ready"]
    assert json.loads(sealed.text(result.record))["reasons"] == result.reasons
    assert docker.calls == [] and docker.guards == []


# --- The name lookup's stops, and the refusals that come before a claim ---------
# Each test below failed before its fix.

LANE_STOP = "lane scout stopped: call 3 reached a flagged decoy (decoy.lab.test)"


def _credential(verified):
    """A run credential for run r1, issued now, so a test can ask what its next renewal would count."""
    return credential.RunCredential("lab-001", {"r1"}, lambda: verified[0], verified[0])


@needs_opa
def test_a_lane_stop_that_kills_the_name_lookup_reads_as_halted_and_is_not_counted(verified, home, monkeypatch):
    # The lookup carries the call's lane, so a decoy elsewhere in the batch kills it in flight. The
    # killed lookup found no address and the call was refused "cannot resolve" with no mark, so the next renewal
    # revoked the whole run's credential: a decoy stopped every lane, not only its own.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    stops = []

    def decoy_elsewhere(r):
        if r.resolving:
            stops.append(LANE_STOP)
            fake.kill("lab-001", "scout")

    fake.on_tool = decoy_elsewhere
    cred = _credential(verified)
    result = run.execute(dict(SCAN), verified[0], verified[2], lane_stopped=lambda: stops[0] if stops else None)
    assert result.status == "halted" and result.reasons == [f"{LANE_STOP}; this call's name lookup was killed"]
    entry = _calls()[-1]
    assert entry["status"] == "halted" and entry["lane_stopped"] is True and entry["decoy"] is False
    assert cred._refused_since_renewal() == 0
    assert fake.resolves and fake.tools == []


@needs_opa
def test_a_halt_that_kills_the_name_lookup_reads_as_halted(verified, home, monkeypatch, real_stop_containers):
    # A halt kills the lookup as it kills a tool; the call read "refused: cannot resolve", as if the name were at fault.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.on_tool = lambda r: r.resolving and audit.halt("lab-001", "drill", "tester")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "halted" and result.reasons == ["the engagement was halted while the name lookup ran; its container was killed"]
    assert fake.resolves[0].tool_box.state == "killed" and fake.tools == []


@needs_opa
def test_a_lookup_that_finds_nothing_with_no_stop_is_still_refused(verified, home, monkeypatch):
    # A pin beside the two above: only a halt or a lane stop turns a lookup that found no address into a halted call.
    fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    result = run.execute(dict(SCAN), verified[0], verified[2], lane_stopped=lambda: None)
    assert result.status == "refused" and result.reasons == ["cannot resolve 'juice-shop.lab.test' on the knight-lab network"]


@needs_opa
@pytest.mark.parametrize("version", ["24.0.7", "25.0.4", None, "podman"])
def test_a_lab_name_is_looked_up_only_on_an_engine_whose_internal_networks_forward_nothing(verified, home, docker, monkeypatch, version):
    # The resolve guard holds on the lab only because Docker Engine 25.0.5 and later stop an internal network from
    # forwarding the host's resolvers out of the daemon's namespace (CVE-2024-29018). Only doctor checked the version,
    # so on an older engine a mistyped lab name went to the host's upstream DNS, past every guard rule.
    monkeypatch.setattr(run.container.Docker, "identity", lambda self: {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon", "rootless": False, "version": version})
    result = run.execute(dict(SCAN), verified[0], verified[2])
    said = f"Docker Engine {version}" if version in ("24.0.7", "25.0.4") else "an engine that reports no Docker Engine version"
    assert result.status == "refused" and result.reasons == [
        f"the Docker daemon test at {dockerinfo.HOST} runs {said}; Knight looks a lab name up only on Docker Engine 26 or later, "
        "whose internal networks forward no DNS from the host (CVE-2024-29018); upgrade Docker, or give the target's address"
    ]
    assert docker.calls == [] and docker.guard_events == []
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")] and _calls()[-1]["lookup_refused"] is True


def test_a_lab_address_needs_no_lookup_and_runs_on_any_engine(verified, home, docker, monkeypatch):
    # A pin, which passed before the fix as after it: the version matters only to Docker's resolver, which only a name
    # lookup reaches, and a tool's guard drops it. The lab scope names the lab, so the gate lets its address through here.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    monkeypatch.setattr(run.container.Docker, "identity", lambda self: {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon", "rootless": False, "version": "24.0.7"})
    result = run.execute(dict(SCAN, target="172.18.0.2"), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert docker.resolve_guards == []


# --- The guard's own commands, the lab's subnets and engines that are not Docker -----
# Each test below failed before its fix.


@needs_opa
def test_a_resolve_guard_whose_daemon_hangs_refuses_the_call_with_a_record(verified, home, docker, monkeypatch):
    # The resolve guard's readiness polled docker logs with no time limit, after the claim and the call's start. A
    # Docker Desktop VM that froze right after the guard's docker run left the call with no `call` entry, its start
    # open and the batch waiting for good; the call now refuses with a record. The lookup comes before
    # the call's one start entry, its commit, so the record names no start and none stays open. The
    # readiness probe is a docker exec of guard.sh ready, so that is the command that hangs here.
    def frozen(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker":
            args = dockerargv.args(cmd)
            if args[0] == "exec":
                if kwargs.get("timeout") is None:
                    pytest.fail(f"the guard ran {cmd!r} with no time limit")
                raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
            if args[:2] == ["network", "inspect"]:
                return subprocess.CompletedProcess(cmd, 0, "true\n", "")
            if args[0] == "rm":
                return subprocess.CompletedProcess(cmd, 0, "", "")
        return docker(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", frozen)
    monkeypatch.setattr(run.guard, "start", REAL_GUARD_START)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == [f"egress guard did not report ready: docker exec did not finish in {run.guard.READY_PROBE_SECONDS} seconds"]
    entries = audit.read("lab-001")
    assert [e["kind"] for e in entries] == ["evidence_key", "tool_set", "call"]
    assert json.loads(sealed.text(result.record))["start_entry"] is None and entries[-1]["data"]["start_entry"] is None


def test_a_daemon_that_fails_network_inspect_refuses_a_lab_address_rather_than_send_it_to_egress(verified, home, docker, monkeypatch):
    # lab_subnets read any failure as no lab network, so a lab address went to the egress bridge with a guard open to
    # it, and on Docker Desktop its packets left by the host's default route for whatever machine holds that address
    # on the operator's network or VPN. The except around network_for was dead code: nothing in it raised.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    monkeypatch.setattr(run.container.Docker, "lab_subnets", REAL_LAB_SUBNETS)
    refused = "Error response from daemon: dial unix /var/run/docker.sock: connect: connection refused"

    def failing(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker" and dockerargv.args(cmd)[:2] == ["network", "inspect"]:
            return subprocess.CompletedProcess(cmd, 1, b"", f"{refused}\n".encode())
        return docker(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", failing)
    monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(failing))
    result = run.execute(dict(SCAN, target="172.18.0.5"), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == [f"the Docker daemon test at {dockerinfo.HOST} did not answer: {refused}"]
    assert docker.calls == [] and docker.guards == []
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")]


@needs_opa
def test_a_lab_name_on_an_engine_that_is_not_docker_is_refused_in_its_own_words(verified, home, docker, monkeypatch):
    # Podman answers docker info with its own version, so the Moby floor read Podman 5.2.2 as Docker Engine 5 and told
    # the operator to upgrade Docker, which cannot help: the guarded lookup needs Docker's embedded resolver, which no
    # Podman release runs.
    monkeypatch.setattr(run.container.Docker, "identity", lambda self: {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon", "rootless": True, "version": "5.2.2"})
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == [
        f"the Docker daemon test at {dockerinfo.HOST} reports server version 5.2.2, which is not Docker Engine's (Podman reports its own "
        "version there); Knight looks a lab name up only through Docker Engine's embedded resolver at 127.0.0.11, so give the target's address"
    ]
    assert docker.calls == [] and docker.guard_events == [] and _calls()[-1]["lookup_refused"] is True


# --- A kill or a guard removal Knight could not confirm keeps the call's start open ---
# Each test below failed before its fix.

STALLED = f"docker kill did not finish in {container.KILL_SECONDS} seconds, and docker ps still lists it"
RM_STALLED = "docker rm did not finish in 60 seconds"


def _open_starts():
    return [e["seq"] for e in audit.open_starts(audit.read("lab-001"))]


@needs_opa
def test_a_timeout_kill_nobody_confirmed_keeps_the_start_open_for_the_next_halt(verified, home, monkeypatch, real_stop_containers):
    # The kill at the timeout swallowed its own timeout and exit code, so the record said the tool was killed and its
    # `call` entry closed the start. The tool ran on, and a later halt that could not reach the daemon found no open
    # work there, wrote no halt_incomplete and exited 0.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.hang = lambda r: not r.resolving
    fake.kill_fails = STALLED
    result = run.execute(dict(SCAN), verified[0], verified[2])
    timeout = profile.load("scout", "nmap").timeout_seconds
    (tool,) = fake.tools
    assert result.status == "failed" and _failure(result) == "knight_timeout"
    assert result.reasons == [f"tool did not finish in {timeout} seconds and Knight could not confirm its kill: {STALLED}; its container {tool.name} may still run"]
    assert json.loads(sealed.text(result.record))["unstopped"] is True and _calls()[-1]["unstopped"] is True
    start = _calls()[-1]["start_entry"]
    assert _open_starts() == [start] and tool.tool_box.state == "running"
    # The daemon stops answering; the next halt cannot reach the work recorded there, and says so.
    fake.down = "Cannot connect to the Docker daemon"
    doc = audit.halt("lab-001", "drill", "tester")
    gap = audit.read("lab-001")[-1]
    assert doc["incomplete"] and gap["kind"] == "halt_incomplete" and gap["data"]["daemons"][0]["entries"] == [start]


@needs_opa
def test_a_stop_before_the_tool_whose_guard_cannot_be_removed_is_still_a_refusal(verified, home, monkeypatch):
    # The removal's RunError replaced the stop Docker.run was returning, so a call a lane stop or a halt stopped before
    # its tool started was recorded failed on the harness's side, as if its tool had run.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    # Two answers for the name lookup's guard, then the stop lands once the tool's guard is up, and that guard sticks.
    answers = iter([None, None, None, LANE_STOP])

    def lane_stopped():
        why = next(answers)
        if why:
            fake.remove_fails = RM_STALLED
        return why

    result = run.execute(dict(SCAN), verified[0], verified[2], lane_stopped=lane_stopped)
    guard_name = fake.runs[-1].guard_box.name
    assert result.status == "refused" and result.reasons == [f"{LANE_STOP}; egress guard {guard_name} may not have been removed: {RM_STALLED}"]
    entry = _calls()[-1]
    assert entry["lane_stopped"] is True and entry["unstopped"] is True and fake.tools == []
    # Stopped before its commit, the call wrote no start; a halt finds the guard on the lanes daemon it always sweeps.
    assert entry["start_entry"] is None and _open_starts() == []


@needs_opa
def test_a_lookup_whose_guard_cannot_be_removed_fails_on_the_harnesss_side(verified, home, monkeypatch):
    # run.resolve's RunError reached the lookup's except and was recorded as a plain refusal, though the list scan had
    # already asked Docker's resolver; the tool path records the same failure as the harness's.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"nmap.service_scan": lambda r: NMAP_XML}
    fake.remove_fails = RM_STALLED
    result = run.execute(dict(SCAN), verified[0], verified[2])
    (lookup,) = fake.resolves
    assert result.status == "failed" and _failure(result) == "harness"
    assert result.reasons == [f"egress guard {lookup.guard_box.name} may not have been removed: {RM_STALLED}"]
    # The lookup comes before the commit, so no start was written; a halt sweeps the lanes daemon the guard ran on.
    assert _calls()[-1]["unstopped"] is True and fake.tools == [] and _calls()[-1]["start_entry"] is None and _open_starts() == []


# --- A finished tool whose guard removal is unconfirmed (NEW-1.6-3) ---------------------
# The test below failed before its fix: the call was failed and its evidence None.


@needs_opa
def test_a_clean_scan_keeps_its_output_when_the_guard_removal_is_unconfirmed(verified, home, monkeypatch):
    # container.ended raised UnstoppedError once the tool had finished and its guard's removal was not confirmed, so a
    # clean scan was recorded failed and its output dropped. The output is kept and parsed now, and the record and the
    # chain entry say the guard may still stand, which keeps the start open for the next halt.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))

    def scan(r):
        # The name lookup's guard went; the tool's guard sticks.
        fake.remove_fails = RM_STALLED
        return NMAP_XML

    fake.answers = {"nmap.service_scan": scan}
    result = run.execute(dict(SCAN), verified[0], verified[2])
    (tool,) = fake.tools
    why = f"egress guard {tool.guard_box.name} may not have been removed: {RM_STALLED}"
    assert result.status == "done" and result.reasons == [] and result.failure_class is None
    assert result.evidence_sha256 is not None and result.assets
    record = json.loads(sealed.text(result.record))
    assert record["unstopped"] is True and record["cleanup"] == why and record["evidence_sha256"] == result.evidence_sha256
    entry = _calls()[-1]
    assert entry["status"] == "done" and entry["unstopped"] is True and entry["cleanup"] == why and "failure_class" not in entry
    assert _open_starts() == [entry["start_entry"]]


# --- A lookup stopped before it ran whose guard cannot be removed -------
# The test below failed with run.resolve's UnstoppedError for that case taken out.


@needs_opa
def test_a_lookup_stopped_before_it_ran_whose_guard_cannot_be_removed_is_a_refusal_marked_unstopped(verified, home, monkeypatch):
    # No test reached this path: with run.resolve raising a plain RunError for it, the call was refused with no
    # `unstopped` mark, and its `call` entry closed the start though the lookup's guard may still stand.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    # The stop lands once the name lookup's guard is up, and that guard sticks.
    answers = iter([None, LANE_STOP])

    def lane_stopped():
        why = next(answers)
        if why:
            fake.remove_fails = RM_STALLED
        return why

    result = run.execute(dict(SCAN), verified[0], verified[2], lane_stopped=lane_stopped)
    (lookup,) = fake.resolves
    assert result.status == "refused" and result.reasons == [f"{LANE_STOP}; egress guard {lookup.guard_box.name} may not have been removed: {RM_STALLED}"]
    entry = _calls()[-1]
    assert entry["lane_stopped"] is True and entry.get("unstopped") is True and lookup.tool_box is None and fake.tools == []
    assert json.loads(sealed.text(result.record))["unstopped"] is True
    # The lookup comes before the call's commit, so it wrote no start; the halt sweeps the lanes daemon.
    assert entry["start_entry"] is None and _open_starts() == []


# --- A chain whose tail breaks while a call runs takes no call entry ---------------------------
# Each test below failed before its fix.


def _break_tail_while_the_tool_runs(fake):
    """Edit the chain's last line, the call's own start, once the tool container is up, as someone with the file could."""

    def edit(r):
        if not r.resolving:
            path = audit.chain_path("lab-001")
            lines = path.read_text().splitlines()
            lines[-1] = lines[-1].replace('"tool": "nmap"', '"tool": "naabu"')
            path.write_text("\n".join(lines) + "\n")

    fake.on_tool = edit


def _cli_run(verified, tmp_path):
    call = tmp_path / "call.json"
    call.write_text(json.dumps(SCAN))
    return cli.main(["run", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(call)])


@needs_opa
def test_a_chain_broken_during_a_call_refuses_its_record_cleanly_and_keeps_the_evidence(verified, home, monkeypatch, tmp_path, capsys):
    # The call entry was written on top of the edited line, so the call read as recorded in a chain that no longer
    # verified. Now the append refuses, the command line says so with exit 2, and the record and evidence stand.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.answers = {"nmap.service_scan": lambda r: NMAP_XML}
    _break_tail_while_the_tool_runs(fake)
    assert _cli_run(verified, tmp_path) == 2
    (record,) = records.run_dir("lab-001", "r1").glob("*-done.json")
    err = capsys.readouterr().err
    assert "was changed after it was written" in err and str(record) in err
    assert json.loads(audit.chain_path("lab-001").read_text().splitlines()[-1])["kind"] == audit.CALL_STARTED
    assert "may still run" not in err and not audit.halted("lab-001")
    # The call sealed with the writer card it read at its start; with the edit undone, the evidence opens.
    chain = audit.chain_path("lab-001")
    chain.write_text(chain.read_text().replace('"tool": "naabu"', '"tool": "nmap"'))
    assert sealed.evidence_bytes("lab-001", hashlib.sha256(NMAP_XML).hexdigest()) == NMAP_XML


@needs_opa
def test_a_broken_tail_after_an_unstopped_call_names_the_container_and_the_halt_command(verified, home, monkeypatch, tmp_path, capsys):
    # Decision NEW-1.3-1 (a): the call entry is the only record that says a container may still run. When the chain
    # refuses it, the operator is told which container, on which daemon, and the halt that reaches it; Knight halts
    # nothing by itself, and the open start still leads the next halt there.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address="172.18.0.2"))
    fake.hang = lambda r: not r.resolving
    fake.kill_fails = STALLED
    _break_tail_while_the_tool_runs(fake)
    assert _cli_run(verified, tmp_path) == 2
    (tool,) = fake.tools
    (record,) = records.run_dir("lab-001", "r1").glob("*-failed.json")
    err = capsys.readouterr().err
    assert str(record) in err and tool.name in err and fake.daemon.host in err
    assert "knight halt lab-001 --reason 'a call may still run'" in err
    assert tool.tool_box.state == "running" and not audit.halted("lab-001")


# --- Names off the lab are looked up over DNS over HTTPS before the claim (decision 0023) -------
# Each test below failed before its fix.

NAME = "app.example.test"
OFF_LAB = dict(SCAN, target=NAME)
UNTESTED = "a family 4 call connects over IPv4 alone"


def off_lab_scope(*more: str, excluded=(), decoys=()) -> dict:
    """The lab scope in internal mode, which lets a name off the lab be a target, with the documentation range its
    answers use under the targets, since the screen wants a scope range for a special-use answer."""
    s = scope.load(EXAMPLE)
    s["targets"] = [NAME, "203.0.113.0/24", *more]
    s["excluded"], s["flagged_decoys"] = list(excluded), list(decoys)
    s["authorization"] = {"mode": "internal", "approver": "lab owner", "ticket": "LAB-1", "signature_verified": True}
    return s


@pytest.fixture
def listed_documentation_range(tmp_path, monkeypatch):
    """An administrator's file listing 203.0.113.0/24, the range off_lab_scope's answers use, so internal mode reaches
    it with no owner's proof (decision 0030). A test folder stands in for the root owned /etc/knight."""
    from knight import passkey

    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    (folder / "knight.toml").write_text('[internal]\nranges = ["203.0.113.0/24"]\n')
    monkeypatch.setattr(passkey, "admin_path", lambda: folder / "knight.toml")
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())


def world_of(*ips: str, name: str = NAME) -> World:
    """A fake internet where `name` holds these addresses, an A record for the IPv4 ones and an AAAA for the IPv6 ones."""
    world = World()
    world.address(name, *ips)
    return world


@pytest.fixture
def quiet_host(monkeypatch):
    """The screen of a name off the lab reads Knight's own networks: no unit test reads this machine's interfaces, and
    the egress network on the test daemon has no subnet yet, so only the answers decide."""
    monkeypatch.setattr(authorize, "host_networks", lambda: [])
    monkeypatch.setattr(run.container.Docker, "egress_subnets", lambda self: [])


def scanned_at(docker, address: str) -> None:
    """nmap reports the address it was pointed at, so the tool's output names the one the gate approved."""
    docker.stdout = NMAP_XML.replace(b"172.18.0.2", address.encode())


@needs_opa
def test_a_name_off_the_lab_resolves_over_dns_over_https_and_starts_no_container_before_the_tool(home, docker, quiet_host, listed_documentation_range):
    # Names off the lab were refused outright, since a container lookup on the egress network is forwarded from the
    # daemon's own namespace, past any guard. The harness now looks them up itself, so the tool's run is the call's
    # only docker command, and the record says how the address was found.
    world = world_of("203.0.113.7")
    scanned_at(docker, "203.0.113.7")
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world.prover())
    assert result.status == "done", result.reasons
    (tool,) = docker.calls
    assert "-sL" not in tool and docker.argvs == [docker.argvs[-1]] and docker.argvs[-1][-1] == "203.0.113.7"
    assert docker.guards[0][:2] == ("203.0.113.7", "knight-egress") and docker.resolve_guards == []
    record = json.loads(sealed.text(result.record))
    resolved = record["resolve"]
    assert (resolved["via"], resolved["network"], resolved["name"], resolved["address"], resolved["dnssec"]) == ("doh", "knight-egress", NAME, "203.0.113.7", "validated")
    assert resolved["resolvers"] == [R1, R2] and set(resolved["answers"]) == {R1, R2} and "refused" not in resolved
    assert "resolve_image" not in record and record["call"]["resolved_address"] == "203.0.113.7"


@needs_opa
def test_a_refused_lookup_off_the_lab_spends_no_planned_job(verified, home, docker, quiet_host, monkeypatch):
    # The lookup sits before the claim, so a resolver outage or an answer the resolvers cannot agree on leaves the
    # plan's rank for a later run and writes no start; 10a's stand-in refusal named no resolver at all.
    from knight import decision, plan

    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    world = World(second={})
    world.address(NAME, "203.0.113.7", resolver=R1)
    world.address(NAME, "203.0.113.8", resolver=R2)
    result = run.execute(dict(OFF_LAB, tool="naabu", plan_sha256=doc["sha256"], rank=1), off_lab_scope(), verified[2], prover=world.prover())
    assert result.status == "refused" and result.reasons[0].startswith(f"resolvers share no IPv4 address for {NAME!r}: ")
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert _claims() == [] and "call_started" not in kinds
    assert docker.calls == [] and docker.guard_events == []


@needs_opa
def test_the_second_gate_check_and_the_guard_see_the_chosen_address(home, docker, quiet_host, monkeypatch, listed_documentation_range):
    # The lowest address every resolver returned is the one the gate judges a second time, the guard opens and the
    # tool is pointed at; sorted as text, .10 would come first.
    world = world_of("203.0.113.10", "203.0.113.7", "203.0.113.9")
    scanned_at(docker, "203.0.113.7")
    real, asked = run.gate.ask, []
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(dict(call)) or real(call, s, **k))
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world.prover())
    assert result.status == "done", result.reasons
    assert [c.get("resolved_address") for c in asked] == [None, "203.0.113.7"]
    assert docker.guards[0][:2] == ("203.0.113.7", "knight-egress") and docker.argvs[-1][-1] == "203.0.113.7"


@needs_opa
def test_a_name_off_the_lab_the_resolvers_cannot_agree_on_is_refused_with_every_answer_in_the_record(home, docker, quiet_host):
    # The refusal is the harness's, not the gate's, and it starts nothing; the record keeps what each resolver said
    # and every query sent, so the operator can see why.
    world = World(second={})
    world.address(NAME, "203.0.113.7", resolver=R1)
    world.address(NAME, "203.0.113.8", resolver=R2)
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world.prover())
    assert result.status == "refused" and result.gate_refused is False
    assert docker.calls == [] and docker.guard_events == []
    resolved = json.loads(sealed.text(result.record))["resolve"]
    assert resolved["answers"][R1]["A"]["addresses"] == ["203.0.113.7"] and resolved["answers"][R2]["A"]["addresses"] == ["203.0.113.8"]
    assert resolved["refused"] == result.reasons[0] and resolved["address"] is None and resolved["lookups"]


@needs_opa
def test_a_halt_during_a_lookup_off_the_lab_stops_it_before_the_next_query(home, docker, quiet_host, idle_daemons, listed_documentation_range):
    # The call's stops are asked before every request, so a halt that lands mid lookup sends nothing more, and the
    # record keeps the two requests that did go out.
    world = world_of("203.0.113.7")
    fetch = world.web

    def halting(url, body, headers):
        answer = fetch(url, body, headers)
        if world.queries() == 2:
            audit.halt("lab-001", "drill", "tester")
        return answer

    world.web = halting
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world.prover())
    assert result.status == "refused" and result.reasons == ["engagement halted by kill switch before the tool started"]
    assert world.queries() == 2 and docker.calls == [] and docker.guard_events == []
    resolved = json.loads(sealed.text(result.record))["resolve"]
    assert len(resolved["lookups"]) == 2 and resolved["refused"] == result.reasons[0]


@needs_opa
def test_a_run_stop_during_a_lookup_marks_the_record_run_stopped(home, docker, quiet_host):
    # A run stop that lands mid lookup ends it, and the call is marked as following the stop, so the run credential
    # does not count it as a refusal of its own.
    world = world_of("203.0.113.7")
    stop = "run credential revoked: the owner's record was deleted"
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world.prover(), run_stopped=lambda: stop if world.queries() else None)
    assert result.status == "refused" and result.reasons == [stop]
    assert world.queries() == 1 and docker.calls == []
    assert _calls()[-1]["run_stopped"] is True
    resolved = json.loads(sealed.text(result.record))["resolve"]
    assert len(resolved["lookups"]) == 1 and resolved["refused"] == stop


@needs_opa
@pytest.mark.parametrize(("key", "stops"), [("excluded", False), ("decoys", True)])
def test_a_name_whose_answers_hold_an_excluded_or_decoy_address_is_refused_before_the_claim(home, docker, quiet_host, tmp_path, key, stops):
    # Each answer also holds a lower public address, which is the one the call would reach and the only one the gate's
    # second check sees; the screen matches every answer, so the excluded or decoy one refuses before anything starts.
    # The call is its plan's rank 1, so the refusal is shown to come before the claim.
    world = world_of("203.0.113.5", "203.0.113.66")
    sc, public, call = first_look(tmp_path, NAME, **{key: ["203.0.113.66"]})
    result = run.execute(call, sc, public, prover=world.prover())
    tail = "which the scope flags as a decoy, lane stops" if stops else "which the scope excludes"
    assert result.status == "refused" and result.reasons == [f"{NAME!r} resolves to or through 203.0.113.66, {tail}"]
    assert result.stop_lane is stops and result.gate_refused is False
    assert docker.calls == [] and docker.guard_events == []
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert _claims() == [] and "call_started" not in kinds and _calls()[-1]["decoy"] is stops


def test_a_call_to_a_name_off_the_lab_builds_no_list_scan_image(home, docker, quiet_host, monkeypatch):
    # Every hostname call made nmap's image ready for a list scan, so a crawl of a name off the lab built nmap for a
    # lookup no container now runs; only the tool's own image is made ready, and as a third-party image it is looked up
    # on the daemon and held against the manifest, never built (the real images.ensure over a store of images).
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    seen = _image_store(docker, monkeypatch, _installed_store())
    crawl = dict(OFF_LAB, lane="web", tool="scrapling", profile="fetch", inputs={"scheme": "http", "port": 80, "max_pages": 50})
    result = run.execute(crawl, off_lab_scope(), Path("unused.pub"), prover=world_of("203.0.113.7").prover())
    assert ("inspect", fakebackend.supply.manifest()["scrapling"].tag) in seen, (seen, result.reasons)
    assert not [tag for _, tag in seen if tag.startswith("knight-nmap:")] and not [tag for what, tag in seen if what == "build"], seen
    assert "resolve_image" not in json.loads(sealed.text(result.record))


def test_the_resolve_step_never_runs_a_container_for_a_name_off_the_lab():
    # run.resolve is the list scan's one way in, so it refuses any network but the lab's before a container, whoever
    # calls it, and says how such a name is looked up instead.
    box = fakebackend.FakeBackend(default_address="203.0.113.7")
    with pytest.raises(run.RunError, match=rf"^{NAME!r} is off the lab, and Knight looks names off the lab up only over DNS over HTTPS, never in a container$"):
        run.resolve(profile.load("scout", "nmap"), NAME, run.guard.EGRESS_NETWORK, "r1", "lab-001", backend=box)
    assert box.runs == []


@needs_opa
def test_a_trailing_dot_ip_literal_is_its_own_address_and_never_looked_up(home, docker, quiet_host, listed_documentation_range):
    # The raw target "203.0.113.9." is not an IP literal, so it went down the hostname path; the target's one
    # spelling is an address, which needs no lookup.
    world = World()
    scanned_at(docker, "203.0.113.9")
    result = run.execute(dict(SCAN, target="203.0.113.9."), off_lab_scope(), Path("unused.pub"), prover=world.prover())
    assert result.status == "done", result.reasons
    assert result.call["resolved_address"] == "203.0.113.9" and world.queries() == 0
    assert docker.guards[0][:2] == ("203.0.113.9", "knight-egress")


@needs_opa
def test_one_call_makes_the_guard_image_ready_once_and_leaves_the_egress_network_to_the_backend(home, docker, quiet_host, monkeypatch, listed_documentation_range):
    # A call to a name off the lab starts one guard, the tool's, from the image made ready before the claim; nothing
    # in the run loop itself makes the egress network, since the backend makes it exist when the screen reads its
    # subnets (stubbed here) and a guard there makes it exist too.
    ensured = []
    monkeypatch.setattr(run.guard, "ensure_image", lambda **_: ensured.append("image") or "knight-guard:test")
    monkeypatch.setattr(run.guard, "ensure_egress_network", lambda **_: ensured.append("network"))
    started = []
    monkeypatch.setattr(run.guard, "start", lambda *a, **k: started.append(k) or a[2])
    scanned_at(docker, "203.0.113.7")
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world_of("203.0.113.7").prover())
    assert result.status == "done", result.reasons
    assert ensured == ["image"]
    assert callable(started[0].pop("step"))
    assert started == [{
        "port": None, "image": "knight-guard:test", "daemon": daemons.lanes(), "resolve": False, "call_id": json.loads(sealed.text(result.record))["call_id"], "attempt": 1,
        "deadline": _hard(), "until": _hard() + timedelta(seconds=120),
    }]


@needs_opa
def test_a_name_off_the_lab_reaches_only_the_tool_through_the_backend(home, quiet_host, monkeypatch, listed_documentation_range):
    # The egress twin of the Recorder test above: a name off the lab costs the backend one run, the tool's behind a
    # guard open to the chosen address, and no resolve spec at all.
    class Recorder:
        def __init__(self):
            self.runs = []

        def image(self, prof, engagement=None, *, bound=None):
            return f"img-{prof.binary.rsplit('/', 1)[-1]}"

        def guard_image(self, engagement=None, *, bound=None):
            return "guard-img"

        def image_id(self, wanted):
            return fakebackend.fake_image_id(wanted)

        def lab_subnets(self):
            return []

        def egress_subnets(self):
            return []

        def identity(self):
            return {"name": "recorder", "host": "unix:///recorder.sock", "id": "recorder-1", "rootless": False, "version": "28.5.1"}

        def run(self, prof, argv, image, isolation, *, name=None, timeout=None, stopped=None, ran=None, deadline=None, clock=None, commit=None, step=None, consume=None):
            self.runs.append((argv[0], image, isolation, timeout))
            assert stopped(False) is None and stopped(True) is None
            assert commit is not None and commit() is None
            # nmap runs under the in-image wrapper, which frames what it wrote.
            code, out = fakebackend.wrapper_output(prof.output_manifest, 0, NMAP_XML.replace(b"172.18.0.2", b"203.0.113.7"), b"")
            # A framed call hands its consumer the stream, as Docker.run's capture does.
            # Docker.run reads the container's State before removing it: a clean record.
            return container.Outcome(proc=fakebackend.handed(subprocess.CompletedProcess(argv, code, out, b""), consume, isolation.max_output or container.MAX_OUTPUT), guarded=True, seconds=0.0,
                                     memory=container.MemoryRecord(False))

        def kill(self, engagement, lane=None):
            return []

    box = Recorder()
    monkeypatch.setattr(container, "backend", lambda daemon=None: box)
    fakebackend.installed(tag="img-{folder}")
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world_of("203.0.113.7").prover())
    assert result.status == "done", result.reasons
    call_id = json.loads(sealed.text(result.record))["call_id"]
    hard = _hard()
    isolation = container.Isolation(
        "knight-egress", "r1", "lab-001", "scout", allowed="203.0.113.7", guard_image="guard-img", call_id=call_id, attempt=1, deadline=hard, until=hard + timedelta(seconds=120),
        max_output=container.MAX_OUTPUT,
    )
    assert box.runs == [("nmap", "img-nmap", isolation, profile.load("scout", "nmap").timeout_seconds)]


@needs_opa
def test_an_ipv6_literal_off_the_lab_with_no_ipv6_path_is_refused_before_the_claim_as_untested(home, docker, quiet_host, tmp_path, monkeypatch):
    # The literal check refused every IPv6 address as untested, whatever the networks carried. The path judge decides
    # now: with knight-egress carrying IPv4 only the call is refused after the gate allows and before the claim, marked
    # untested and not counted. The call is its plan's rank 1, so a refusal after the claim would spend the rank. A
    # unique local address, which internal mode reaches with no owner's proof (decision 0030), so the gate passes it in
    # a scope that opens family 6.
    ipv6_path(monkeypatch, egress=("172.19.0.0/16",))
    sc, public, call = first_look(tmp_path, "fd00::5", targets=("fd00::5",), address_families=[4, 6])
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: sc, sc)
    result = run.execute(call, sc, public, prover=World().prover())
    assert result.status == "refused" and result.reasons == [f"{NO_PATH}: knight-egress on the Docker daemon test carries IPv4 only"]
    assert result.failure_class == "policy" and result.gate_refused is False
    assert docker.calls == [] and docker.guard_events == []
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert _claims() == [] and "call_started" not in kinds
    assert _calls()[-1]["family_untested"] is True and json.loads(sealed.text(result.record))["family_untested"] is True
    assert cred._refused_since_renewal() == 0


@needs_opa
def test_an_ipv4_mapped_literal_is_its_ipv4_address_everywhere(home, docker, quiet_host, listed_documentation_range):
    # The guard picks ip6tables for an IPv6 spelling, so ::ffff:203.0.113.9 handed on as written would reach nothing
    # over IPv4; its one spelling is the IPv4 address, in the record, the guard and the tool's {resolved_ip}.
    scanned_at(docker, "203.0.113.9")
    result = run.execute(dict(SCAN, target="::ffff:203.0.113.9"), off_lab_scope(), Path("unused.pub"), prover=World().prover())
    assert result.status == "done", result.reasons
    assert result.call["resolved_address"] == "203.0.113.9"
    assert docker.guards[0][:2] == ("203.0.113.9", "knight-egress") and docker.argvs[-1][-1] == "203.0.113.9"


@needs_opa
@pytest.mark.parametrize("target", ["127.0.0.1", "::1"])
def test_a_loopback_literal_off_the_lab_gets_the_localhost_reason(home, docker, quiet_host, tmp_path, target, monkeypatch):
    # Off the lab the tool joins its guard's network namespace, whose loopback holds nothing, so a scan of a loopback
    # address scanned an empty namespace and reported it as the target. The call is its plan's rank 1, so the refusal
    # is shown to come before the claim. A self_owned scope, which the real gate lets reach loopback, shows the run
    # loop's own reason end to end (internal mode refused it at the gate first).
    # The scope opens family 6, so the gate judges ::1 on its loopback rule.
    sc, public, call = first_look(tmp_path, target, targets=(target,), authorization={"mode": "self_owned", "owner_statement": "I own this machine."}, address_families=[4, 6])
    result = run.execute(call, sc, public, prover=World().prover())
    assert result.status == "refused" and result.reasons == [f"{target!r} names this machine; off the lab the tool's loopback is the guard's own empty namespace, so there is nothing to test"]
    assert docker.calls == [] and docker.guard_events == []
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert _claims() == [] and "call_started" not in kinds


def never_refused(target: str, kind: str) -> str:
    return f"{target!r} is {kind}, which no target off the lab can be; Knight does not connect to it"


def allow_every_call(monkeypatch) -> None:
    """The gate refuses the never-connect list too (policy/gate_internal_test.rego); stubbed to allow, the harness's
    own refusal is shown to stand without it."""
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))


@pytest.mark.parametrize("target", ["169.254.169.254", "169.254.1.1"])
def test_a_literal_link_local_target_is_refused_before_the_claim(home, docker, quiet_host, monkeypatch, target):
    # A cloud's metadata service answers on a link-local address, and a literal target reached it: the screen of a
    # name's answers refused the list, and nothing refused the address given as a target. It counts toward the
    # pause, since a steered call to a metadata address is the target's doing.
    assert run.literal_refusal(target, target) == never_refused(target, "link-local")
    allow_every_call(monkeypatch)
    result = run.execute(dict(SCAN, target=target), off_lab_scope("169.254.0.0/16"), Path("unused.pub"), prover=World().prover())
    assert result.status == "refused" and result.reasons == [never_refused(target, "link-local")]
    assert result.failure_class == "target_caused" and not result.run_wide
    assert docker.calls == [] and docker.guard_events == []
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")]


def test_a_literal_docker_desktop_host_address_is_refused(home, docker, quiet_host, monkeypatch):
    # Docker Desktop's host network sits inside 192.168.0.0/16, so a scope with that private range reached it.
    assert run.literal_refusal("192.168.65.5", "192.168.65.5") == never_refused("192.168.65.5", "Docker Desktop's host network")
    assert run.literal_refusal("192.168.64.5", "192.168.64.5") is None
    for target, kind in (("100.100.100.200", "a cloud metadata address"), ("0.1.2.3", "this network"), ("224.0.0.1", "multicast or reserved")):
        assert run.literal_refusal(target, target) == never_refused(target, kind)
    allow_every_call(monkeypatch)
    result = run.execute(dict(SCAN, target="192.168.65.5"), off_lab_scope("192.168.0.0/16"), Path("unused.pub"), prover=World().prover())
    assert result.status == "refused" and result.reasons == [never_refused("192.168.65.5", "Docker Desktop's host network")]
    assert docker.calls == [] and docker.guard_events == []


@needs_opa
def test_the_untested_mark_reaches_the_audit_entry(home, docker, quiet_host):
    # A name with only IPv6 addresses is refused as untested in that family; the mark reaches the chain's call entry,
    # where the run credential reads it, and the record keeps the addresses looked up. Slice 3.7a: an IPv6 range
    # wider than /48 refuses the scope, so the range is a /48.
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: off_lab_scope("2001:db8::/48"), off_lab_scope("2001:db8::/48"))
    result = run.execute(dict(OFF_LAB), off_lab_scope("2001:db8::/48"), Path("unused.pub"), prover=world_of("2001:db8::7").prover())
    assert result.status == "refused" and result.reasons == [f"{NAME!r} has only IPv6 addresses (AAAA) in public DNS (2001:db8::7); {UNTESTED}, so its IPv6 family is recorded untested; name address family 6 to test it"]
    assert _calls()[-1]["family_untested"] is True
    record = json.loads(sealed.text(result.record))
    assert record["family_untested"] is True and record["resolve"]["families"]["6"]["agreed"] == ["2001:db8::7"]
    assert cred._refused_since_renewal() == 0 and docker.calls == []


# --- Every call names its address family, and a family 6 call connects where it has an IPv6 path ---
# Each test below failed before its fix.

NO_PATH = "no IPv6 path from this machine"
# knight-egress's IPv6 half as Docker picks it, a unique local /64 clear of every range a test scope names.
EGRESS_ULA = "fd4e:9a1:2b3c:1::/64"
# The lab network's IPv6 half (lab/compose.ipv6.yaml), and Juice Shop's address in it.
LAB_ULA = "fd7c:25d:384a:1::/64"
JUICE_V6 = "fd7c:25d:384a:1::10"
LAB_OWNED = "fd7c:25d:384a:1::/120"


def ipv6_path(monkeypatch, egress=("172.19.0.0/16", EGRESS_ULA), route="en0", lab=("172.18.0.0/16", LAB_ULA)) -> None:
    """knight-egress and the lab network as the test daemon gives them, and this machine's IPv6 default route (the
    interface it leaves by, or None for none). Set without raising, so a test fails on what the harness does."""
    monkeypatch.setattr(run.container.Docker, "egress_subnets", lambda self: [run.ipaddress.ip_network(n) for n in egress])
    monkeypatch.setattr(run.container.Docker, "lab_subnets", lambda self: [run.ipaddress.ip_network(n) for n in lab])
    monkeypatch.setattr(authorize, "host_ipv6_route", lambda: route, raising=False)


def scanned_at_v6(docker, address: str) -> None:
    """nmap reports the IPv6 address it was pointed at."""
    docker.stdout = NMAP_XML.replace(b"172.18.0.2", address.encode()).replace(b'addrtype="ipv4"', b'addrtype="ipv6"')


@pytest.fixture
def listed_v6_range(tmp_path, monkeypatch):
    """An administrator's file listing 203.0.113.0/24 and 2001:db8::/48, so internal mode reaches both with no owner's
    proof (decision 0030)."""
    from knight import passkey

    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    (folder / "knight.toml").write_text('[internal]\nranges = ["203.0.113.0/24", "2001:db8::/48"]\n')
    monkeypatch.setattr(passkey, "admin_path", lambda: folder / "knight.toml")
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())


def signed_lab(tmp_path, owned: str = LAB_OWNED) -> tuple[dict, Path]:
    """The lab scope with Juice Shop's name, `owned` with its owner's statement (by default the low /120 of the lab's
    IPv6 half, the widest IPv6 range self_owned mode takes), and address_families [4, 6], signed: (verified scope,
    public key)."""
    path = tmp_path / "lab6.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["targets"] = ["juice-shop.lab.test", owned]
    doc["scope"]["authorization"]["owned"] = [{"range": owned, "statement": "the lab's IPv6 half"}]
    doc["scope"]["address_families"] = [4, 6]
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "lab6.key", tmp_path / "lab6.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), public


@needs_opa
def test_a_family_6_call_on_a_dual_stack_name_connects_to_its_lowest_agreed_ipv6_address(home, docker, quiet_host, listed_v6_range, monkeypatch):
    # Every family 6 call was refused as untested after the gate allowed it. With an IPv6 subnet on knight-egress and a
    # default route on this machine, the call is looked up and screened in its own family, both gate asks judge it as
    # family 6, and it connects to its lowest agreed IPv6 address with nmap's -6, behind a guard open to that address
    # alone, after its start is written.
    ipv6_path(monkeypatch)
    world = world_of("203.0.113.7", "2001:db8::9", "2001:db8::7")
    scanned_at_v6(docker, "2001:db8::7")
    sc = dict(off_lab_scope("2001:db8::/48"), address_families=[4, 6])
    real, asked = run.gate.ask, []

    def ask(c, s, **k):
        verdict = real(c, s, **k)
        asked.append((c.get("address_family"), c.get("resolved_address"), verdict.allow))
        return verdict

    monkeypatch.setattr(run.gate, "ask", ask)
    result = run.execute(dict(OFF_LAB, address_family=6), sc, Path("unused.pub"), prover=world.prover())
    assert result.status == "done", result.reasons
    assert asked == [(6, None, True), (6, "2001:db8::7", True)]
    assert result.argv[:2] == ["nmap", "-6"] and result.argv[-1] == "2001:db8::7"
    (tool,) = docker.argvs
    assert tool[-1] == "2001:db8::7" and "-6" in tool
    assert docker.guards[0][:2] == ("2001:db8::7", "knight-egress") and docker.resolve_guards == []
    started = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call_started"]
    assert len(started) == 1 and started[0]["address"] == "2001:db8::7"
    record = json.loads(sealed.text(result.record))
    assert record["call"]["address_family"] == 6 and record["call"]["resolved_address"] == "2001:db8::7"
    assert "family_untested" not in record and "family_untested" not in _calls()[-1]
    families = record["resolve"]["families"]
    assert (families["6"]["pick"], families["6"]["connected"]) == ("2001:db8::7", True)
    assert (families["4"]["pick"], families["4"]["connected"]) == ("203.0.113.7", False)


@needs_opa
@pytest.mark.parametrize(("case", "why"), [
    ("knight-re", "the call's daemon is knight-re, which carries no egress"),
    ("egress-v4", "knight-egress on the Docker daemon test carries IPv4 only"),
    ("no-route", "this machine has no IPv6 default route"),
    ("lab-v4", "knight-lab on the Docker daemon test carries IPv4 only"),
])
def test_with_no_ipv6_path_on_the_calls_daemon_an_ipv6_call_is_refused_before_the_claim_as_untested(home, docker, quiet_host, tmp_path, monkeypatch, case, why):
    # The judge reads the call's daemon, the subnets of the network the call runs on and this machine's default route,
    # never an address inside a container. Each part that fails refuses the call as untested, before the claim and
    # before any container, so no plan rank, approval or slot is spent and the run credential does not count it.
    ipv6_path(monkeypatch, egress=("172.19.0.0/16",) if case == "egress-v4" else ("172.19.0.0/16", EGRESS_ULA),
              route=None if case == "no-route" else "en0", lab=("172.18.0.0/16",) if case == "lab-v4" else ("172.18.0.0/16", LAB_ULA))
    if case == "knight-re":
        monkeypatch.setattr(run.container.Docker, "identity", lambda self: {**conftest.TEST_IDENTITY, "name": daemons.KNIGHT_RE, "host": "unix:///nowhere/docker.sock"})
    if case == "lab-v4":
        allow_every_call(monkeypatch)
        sc, public = signed_lab(tmp_path)
        call = dict(SCAN, address_family=6)
    else:
        sc, public, call = first_look(tmp_path, "fd00::5", targets=("fd00::5",), address_families=[4, 6])
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: sc, sc)
    result = run.execute(call, sc, public, prover=World().prover())
    assert result.status == "refused" and result.reasons == [f"{NO_PATH}: {why}"], result.reasons
    assert result.failure_class == "policy" and result.gate_refused is False
    assert docker.calls == [] and docker.guard_events == [] and docker.resolve_guards == []
    assert _claims() == [] and "call_started" not in [e["kind"] for e in audit.read("lab-001")]
    assert _calls()[-1]["family_untested"] is True
    assert cred._refused_since_renewal() == 0


@needs_opa
def test_an_ipv4_only_egress_network_in_use_refuses_ipv6_calls_and_keeps_ipv4_calls(home, docker, quiet_host, listed_v6_range, monkeypatch):
    # A knight-egress an older Knight made and still in use is left IPv4 only (guard.ensure_egress_network). A family 6
    # call on it is refused as untested, while a family 4 call to the same name runs as it did.
    ipv6_path(monkeypatch, egress=("172.19.0.0/16",))
    sc = dict(off_lab_scope("2001:db8::/48"), address_families=[4, 6])
    six = run.execute(dict(OFF_LAB, address_family=6), sc, Path("unused.pub"), prover=world_of("203.0.113.7", "2001:db8::7").prover())
    assert six.status == "refused" and six.reasons == [f"{NO_PATH}: knight-egress on the Docker daemon test carries IPv4 only"]
    assert six.failure_class == "policy" and _calls()[-1]["family_untested"] is True and docker.calls == []
    scanned_at(docker, "203.0.113.7")
    four = run.execute(dict(OFF_LAB), sc, Path("unused.pub"), prover=world_of("203.0.113.7", "2001:db8::7").prover())
    assert four.status == "done", four.reasons
    assert "-6" not in four.argv and four.argv[-1] == "203.0.113.7"
    assert docker.guards[0][:2] == ("203.0.113.7", "knight-egress")
    assert "address_family" not in json.loads(sealed.text(four.record))["call"]


@needs_opa
def test_a_family_6_call_on_a_labelled_ipv4_only_egress_network_names_the_label_and_its_remedy(home, docker, quiet_host, listed_v6_range, monkeypatch):
    # Failed before its fix: knight-egress made IPv4 only because the daemon refused IPv6 carries the
    # fallback label and is never made again, even once the daemon gives IPv6, and the refusal said only that it carries
    # IPv4 only. It now names the label and how to clear it; an unlabelled network keeps the plain reason (above).
    ipv6_path(monkeypatch, egress=("172.19.0.0/16",))
    monkeypatch.setattr(run.container.Docker, "egress_fallback", lambda self: True, raising=False)
    sc = dict(off_lab_scope("2001:db8::/48"), address_families=[4, 6])
    six = run.execute(dict(OFF_LAB, address_family=6), sc, Path("unused.pub"), prover=world_of("203.0.113.7", "2001:db8::7").prover())
    assert six.status == "refused" and six.failure_class == "policy" and _calls()[-1]["family_untested"] is True
    assert six.reasons == [
        f"{NO_PATH}: knight-egress on the Docker daemon test carries IPv4 only, with the label knight.egress Knight gives it when "
        "the daemon refuses IPv6, and Knight never makes a labelled network again; once the daemon gives IPv6, run "
        "`docker network rm knight-egress` while no run uses it, and the next call makes it with both families"
    ], six.reasons
    assert docker.calls == [] and _claims() == []


@needs_opa
@pytest.mark.parametrize("where", ["off-lab", "lab"])
def test_a_family_6_call_to_a_profile_without_family_6_arguments_is_refused_as_untested(home, docker, quiet_host, tmp_path, monkeypatch, where):
    # ZAP's profile names no family_args, so nothing says how it reads an IPv6 address. A family 6 call to it is refused
    # where the path is judged, untested and naming the profile, and never starts a container. On the
    # lab, where the lab network carries IPv6 and the path alone would let it through, it was not pinned; it is refused
    # there too, before any lookup.
    ipv6_path(monkeypatch)
    allow_every_call(monkeypatch)
    if where == "lab":
        sc, public = signed_lab(tmp_path)
        call = dict(ZAP_SCAN, address_family=6)
    else:
        sc, public = dict(off_lab_scope("fd00::/64"), address_families=[4, 6]), Path("unused.pub")
        call = dict(ZAP_SCAN, target="fd00::5")
    cred = credential.RunCredential("lab-001", {"r1", "z1"}, lambda: sc, sc)
    result = run.execute(call, sc, public, prover=World().prover())
    assert result.status == "refused" and result.reasons == ["the web/zap/baseline profile names no family 6 arguments (family_args), so a family 6 call to it is recorded untested"], result.reasons
    assert result.failure_class == "policy" and _calls()[-1]["family_untested"] is True
    assert docker.calls == [] and docker.guard_events == [] and docker.resolve_guards == [] and _claims() == []
    assert cred._refused_since_renewal() == 0


HOST_OWN = [authorize.OwnNetwork(run.ipaddress.ip_network("10.77.100.20/32"), "address"), authorize.OwnNetwork(run.ipaddress.ip_network("10.77.100.0/24"), "prefix"),
            authorize.OwnNetwork(run.ipaddress.ip_network("2001:db8:1:100::20/128"), "address"), authorize.OwnNetwork(run.ipaddress.ip_network("2001:db8:1:100::/56"), "prefix")]


@pytest.mark.parametrize(("target", "where", "tail"), [
    ("172.18.0.1", "inside Knight's own knight-egress network", "Knight does not connect to it"),
    ("fd4e:9a1:2b3c:1::1", "inside Knight's own knight-egress network", "Knight does not connect to it"),
    ("10.77.100.20", "an address of this machine", "Knight does not connect to it"),
    ("2001:db8:1:100::20", "an address of this machine", "Knight does not connect to it"),
    ("10.77.100.30", "inside 10.77.100.0/24, a network this machine is on", "add an IP address or range inside it to the scope's targets to test it"),
    ("2001:db8:1:1ff::5", "inside 2001:db8:1:100::/56, a network this machine is on", "add an IP address or range inside it to the scope's targets to test it"),
])
def test_an_ip_literal_inside_knights_own_egress_subnet_or_the_host_is_refused_before_the_claim(home, docker, monkeypatch, target, where, tail):
    # An address given as the target was never checked against Knight's own networks, so a scope range that covered the
    # egress bridge, its gateway or this machine's own network reached them, over IPv4 as over IPv6 once knight-egress
    # carries it. It is refused before the claim, in both families, as the screen refuses a name's answer there. The
    # scope's ranges are wider than the host's prefixes, so they open none of them.
    ipv6_path(monkeypatch, egress=("172.18.0.0/16", EGRESS_ULA), lab=("172.21.0.0/16",))
    monkeypatch.setattr(authorize, "host_networks", lambda: list(HOST_OWN))
    allow_every_call(monkeypatch)
    family = 6 if ":" in target else 4
    sc = dict(off_lab_scope("172.16.0.0/12", "10.0.0.0/8", "fd4e:9a1:2b3c::/48", "2001:db8:1::/48"), address_families=[4, 6])
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: sc, sc)
    result = run.execute(dict(SCAN, target=target), sc, Path("unused.pub"), prover=World().prover())
    assert result.status == "refused" and result.reasons == [f"{target!r} is {where}; {tail}"], result.reasons
    assert result.failure_class == "target_caused" and "family_untested" not in _calls()[-1]
    assert docker.calls == [] and docker.guard_events == []
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")]
    assert cred._refused_since_renewal() == 1
    assert run.call_family(result.call)[0] == family


def test_a_scope_target_inside_the_hosts_prefix_opens_a_literal_there(monkeypatch):
    # As for a name's answers, an entry inside the prefix that covers the address names the operator's network on
    # purpose; one wider than the prefix does not, and this machine's own address is refused whatever the scope says.
    own = lambda: list(HOST_OWN)  # noqa: E731
    inside, wider = off_lab_scope("10.77.100.0/25"), off_lab_scope("10.0.0.0/8")
    assert run.literal_refusal("10.77.100.30", "10.77.100.30", own, inside) is None
    assert run.literal_refusal("10.77.100.30", "10.77.100.30", own, wider) == "'10.77.100.30' is inside 10.77.100.0/24, a network this machine is on; add an IP address or range inside it to the scope's targets to test it"
    assert run.literal_refusal("10.77.100.20", "10.77.100.20", own, off_lab_scope("10.77.100.20")) == "'10.77.100.20' is an address of this machine; Knight does not connect to it"
    assert run.literal_refusal("203.0.113.9", "203.0.113.9", own, inside) is None


@needs_opa
def test_a_scope_target_inside_the_hosts_prefix_lets_a_literal_there_run(home, docker, monkeypatch):
    # The scope reaches the run loop's own-network check: an address inside a prefix this machine is on runs when a
    # target inside that prefix covers it, as a name's answer there does.
    ipv6_path(monkeypatch, egress=("172.18.0.0/16",), lab=("172.21.0.0/16",))
    monkeypatch.setattr(authorize, "host_networks", lambda: list(HOST_OWN))
    allow_every_call(monkeypatch)
    scanned_at(docker, "10.77.100.30")
    result = run.execute(dict(SCAN, target="10.77.100.30"), off_lab_scope("10.77.100.0/25"), Path("unused.pub"), prover=World().prover())
    assert result.status == "done", result.reasons
    assert docker.guards[0][:2] == ("10.77.100.30", "knight-egress")


def daemon_down(self):
    raise daemons.DaemonError("the Docker daemon test at unix:///knight-test/docker.sock did not answer")


def route_unread():
    raise authorize.AuthorizationError("cannot read this machine's IPv6 default route: ip exited with 1")


@pytest.mark.parametrize(("network", "broken", "why"), [
    ("knight-lab", ("lab_subnets", daemon_down), "the Docker daemon test at unix:///knight-test/docker.sock did not answer"),
    ("knight-egress", ("egress_subnets", daemon_down), "the Docker daemon test at unix:///knight-test/docker.sock did not answer"),
    ("knight-egress", ("host_ipv6_route", route_unread), "cannot read this machine's IPv6 default route: ip exited with 1"),
])
def test_an_ipv6_path_that_cannot_be_read_is_no_path(monkeypatch, network, broken, why):
    # A network's subnets or this machine's route that cannot be read give no path, so the call is refused as untested
    # and never connects for want of an answer; with every part read the same call has its path.
    ident = {"name": "test", "host": "unix:///knight-test/docker.sock"}
    box = container.Docker(daemons.Daemon(ident["name"], ident["host"]))
    ipv6_path(monkeypatch)
    assert run.ipv6_path_refusal(network, ident, box) is None
    name, raiser = broken
    monkeypatch.setattr(*((authorize, name, raiser) if name == "host_ipv6_route" else (container.Docker, name, raiser)))
    assert run.ipv6_path_refusal(network, ident, box) == f"{NO_PATH}: {why}"


@pytest.mark.parametrize("route", ["none", "unread"])
def test_a_family_6_call_on_the_lab_needs_no_host_route(monkeypatch, route):
    # Nothing held that the lab's path reads only the lab network's subnets. The lab is an internal
    # bridge on the Docker host, so this machine's default route, missing or unreadable, never refuses a lab call, while
    # the same host refuses a call off the lab.
    ident = {"name": "test", "host": "unix:///knight-test/docker.sock"}
    box = container.Docker(daemons.Daemon(ident["name"], ident["host"]))
    ipv6_path(monkeypatch, route=None)
    if route == "unread":
        monkeypatch.setattr(authorize, "host_ipv6_route", route_unread)
    assert run.ipv6_path_refusal("knight-lab", ident, box) is None
    assert run.ipv6_path_refusal("knight-egress", ident, box).startswith(f"{NO_PATH}: ")


def test_own_networks_that_cannot_be_read_refuse_a_literal_as_infrastructure(home, docker, monkeypatch):
    # Knight's own networks are read on the call's daemon and this machine, which no target steers; a read that fails
    # refuses the literal before the claim, and no run credential counts it.
    def unreadable():
        raise authorize.AuthorizationError("cannot read this machine's own addresses: ifconfig exited with 1")

    monkeypatch.setattr(run.container.Docker, "egress_subnets", lambda self: [])
    monkeypatch.setattr(authorize, "host_networks", unreadable)
    allow_every_call(monkeypatch)
    result = run.execute(dict(SCAN, target="203.0.113.9"), off_lab_scope(), Path("unused.pub"), prover=World().prover())
    assert result.status == "refused" and result.reasons == ["cannot check '203.0.113.9' against Knight's own networks: cannot read this machine's own addresses: ifconfig exited with 1"]
    assert result.failure_class == "infra_transient" and docker.calls == [] and docker.guard_events == []


@needs_opa
def test_an_ipv6_literal_in_a_scope_without_address_families_is_refused_by_the_gate(home, docker, quiet_host, tmp_path):
    # The scope opens family 6 only with address_families [4, 6]; without it the gate refuses an IPv6 address, which
    # it let through before for the run loop to refuse as untested. The refusal is the gate's, before the claim; the
    # planner asks the same gate, so no plan holds the call.
    result = run.execute(dict(SCAN, target="fd00::5"), off_lab_scope("fd00::5"), Path("unused.pub"), prover=World().prover())
    assert result.status == "refused" and result.gate_refused is True
    assert result.reasons == ["address family 6 is outside the scope's address_families, which read [4]; a scope opens family 6 only with address_families [4, 6]"]
    assert docker.calls == [] and docker.guard_events == []
    assert _claims() == [] and "call_started" not in [e["kind"] for e in audit.read("lab-001")]


@needs_opa
@pytest.mark.parametrize(("change", "why"), [
    ({"address_family": 5}, "address_family must be 4 or 6, not 5"),
    ({"address_family": 0}, "address_family must be 4 or 6, not 0"),
    ({"address_family": True}, "address_family must be 4 or 6, not True"),
    ({"address_family": "6"}, "address_family must be 4 or 6, not '6'"),
    ({"address_family": 6.0}, "address_family must be 4 or 6, not 6.0"),
    ({"address_family": None}, "address_family must be 4 or 6, not None"),
    ({"target": "203.0.113.9", "address_family": 6}, "target '203.0.113.9' is an IPv4 address, and the call names address family 6"),
    ({"target": "::ffff:203.0.113.9", "address_family": 6}, "target '::ffff:203.0.113.9' is an IPv4 address, and the call names address family 6"),
    ({"target": "fd00::5", "address_family": 4}, "target 'fd00::5' is an IPv6 address, and the call names address family 4"),
])
def test_an_address_family_other_than_4_or_6_is_refused_before_the_gate(home, docker, quiet_host, monkeypatch, change, why):
    # A family the harness does not know, a bool among them, or one an address target is not of reached the gate,
    # which ignored the field, and the run loop, which connected over IPv4 whatever it said. It is refused first.
    asked = []
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: asked.append(c) or run.gate.Decision(True, []))
    world = world_of("203.0.113.7")
    result = run.execute(dict(OFF_LAB, **change), off_lab_scope("fd00::/64"), Path("unused.pub"), prover=world.prover())
    assert result.status == "refused" and result.reasons == [why]
    assert result.failure_class == "policy" and result.gate_refused is False
    assert asked == [] and world.queries() == 0 and docker.calls == [] and docker.guard_events == []
    assert _calls()[-1]["status"] == "refused" and "family_untested" not in _calls()[-1]


@needs_opa
def test_a_family_6_lab_name_is_listed_with_dash_6_and_connects(home, docker, tmp_path, monkeypatch):
    # A family 6 call on a lab name was refused before any lookup, since the lab network carried IPv4 only. With the
    # lab's IPv6 half up, the name is listed with nmap's -6, which asks for its AAAA record, the answer must lie inside
    # a lab subnet, and the tool connects to it with -6 behind a guard open to that address alone.
    ipv6_path(monkeypatch)
    docker.address = f'<address addr="{JUICE_V6}" addrtype="ipv6"/>'.encode()
    scanned_at_v6(docker, JUICE_V6)
    sc, public = signed_lab(tmp_path)
    result = run.execute(dict(SCAN, address_family=6), sc, public)
    assert result.status == "done", result.reasons
    lookup, tool = docker.calls
    assert "-sL" in lookup and lookup[lookup.index("-sL") - 1] == "-6" and lookup[-1] == "juice-shop.lab.test"
    assert result.argv[:2] == ["nmap", "-6"] and result.argv[-1] == JUICE_V6 and docker.argvs[-1][-1] == JUICE_V6
    assert docker.resolve_guards[0][1] == "knight-lab" and docker.guards[0][:2] == (JUICE_V6, "knight-lab")
    assert result.call["resolved_address"] == JUICE_V6 and json.loads(sealed.text(result.record))["call"]["address_family"] == 6


@needs_opa
@pytest.mark.parametrize("answer", [b'<address addr="172.18.0.2" addrtype="ipv4"/>', b'<address addr="fd00:99::10" addrtype="ipv6"/>'])
def test_a_family_6_lab_lookup_with_no_ipv6_answer_inside_the_lab_fails_as_a_lookup(home, docker, tmp_path, monkeypatch, answer):
    # A list scan that names only an IPv4 address, or an IPv6 one outside every lab subnet, gives the family 6 call
    # nothing to connect to on the lab network: the lookup fails as one that found no address does, and no tool runs.
    ipv6_path(monkeypatch)
    docker.address = answer
    sc, public = signed_lab(tmp_path)
    result = run.execute(dict(SCAN, address_family=6), sc, public)
    assert result.status == "refused" and result.reasons == ["cannot resolve 'juice-shop.lab.test' on the knight-lab network"]
    assert len(docker.calls) == 1 and "-sL" in docker.calls[0] and docker.guards == []


@needs_opa
def test_a_family_6_planned_call_meets_the_early_plan_check(home, docker, quiet_host, tmp_path, monkeypatch):
    # The read only commit check before the address is used ran for family 4 alone, since a family 6 call never reached
    # the claim. A planned family 6 call now meets it like any other, its plan's claim is written at the commit, and its
    # sweep runs over IPv6. A unique local answer, which internal mode reaches with no owner's proof (decision 0030).
    ipv6_path(monkeypatch)
    world = world_of("203.0.113.7", "fd00::7")
    sc, public, call = first_look(tmp_path, NAME, targets=(NAME, "203.0.113.0/24", "fd00::/64"), address_families=[4, 6])
    real, checked = run.commit.check, []

    def check(*args, **kwargs):
        checked.append(args[1].get("address_family"))
        return real(*args, **kwargs)

    monkeypatch.setattr(run.commit, "check", check)
    # The fake answers every naabu sweep with NAABU_JSON, so the sweep's port is reported at the IPv6 address here.
    monkeypatch.setitem(globals(), "NAABU_JSON", NAABU_JSON.replace(b"172.18.0.2", b"fd00::7"))
    result = run.execute(dict(call, address_family=6), sc, public, prover=world.prover())
    assert result.status == "done", result.reasons
    assert checked[:2] == [6, 6] and len(checked) == 2
    assert len(_claims()) == 1 and docker.guards[0][:2] == ("fd00::7", "knight-egress") and "fd00::7" in docker.argvs[-1]


@needs_opa
def test_an_early_plan_check_refusal_stops_a_family_6_call_before_any_container(home, docker, quiet_host, tmp_path, monkeypatch):
    # The early check's refusal is the plan's, so a family 6 call it refuses reaches no container and writes no claim.
    ipv6_path(monkeypatch)
    world = world_of("203.0.113.7", "fd00::7")
    sc, public, call = first_look(tmp_path, NAME, targets=(NAME, "203.0.113.0/24", "fd00::/64"), address_families=[4, 6])
    monkeypatch.setattr(run.commit, "check", lambda *a, **k: run.commit.Verdict("the plan says no"))
    result = run.execute(dict(call, address_family=6), sc, public, prover=world.prover())
    assert result.status == "refused" and result.reasons == ["the plan says no"] and result.failure_class == "policy"
    assert _calls()[-1]["claim_refused"] is True and docker.calls == [] and _claims() == []


def test_an_ipv6_address_target_with_no_family_named_is_family_6():
    assert run.call_family({"target": "FD00::5."}) == (6, None)
    assert run.call_family({"target": "fd00:20:30::5"}) == (6, None)
    assert run.call_family({"target": "::ffff:10.20.0.5"}) == (4, None)


@needs_opa
def test_an_ipv6_literal_carrying_an_excluded_address_in_an_unfolded_form_is_still_refused(home, docker, quiet_host, monkeypatch):
    # The tripwire ran only for an IPv6 literal refused as untested. Now that one connects, an IPv4 address its low 32
    # bits may carry, a form the gate does not fold, still meets the scope's exclusions before the claim, and a literal
    # that carries none connects. The gate is stubbed to allow, so the run loop's own refusal is shown to stand.
    ipv6_path(monkeypatch)
    allow_every_call(monkeypatch)
    sc = dict(off_lab_scope("fd00::/64", excluded=["192.0.2.9"]), address_families=[4, 6])
    result = run.execute(dict(SCAN, target="fd00::c000:209"), sc, Path("unused.pub"), prover=World().prover())
    assert result.status == "refused" and result.reasons == ["'fd00::c000:209' reaches 192.0.2.9 (which fd00::c000:209 may carry), which the scope excludes"]
    assert result.failure_class == "target_caused" and result.stop_lane is False and "family_untested" not in _calls()[-1]
    assert docker.calls == [] and docker.guard_events == []
    scanned_at_v6(docker, "fd00::5")
    done = run.execute(dict(SCAN, target="fd00::5"), sc, Path("unused.pub"), prover=World().prover())
    assert done.status == "done", done.reasons
    assert done.argv[:2] == ["nmap", "-6"] and docker.guards[0][:2] == ("fd00::5", "knight-egress") and docker.argvs[-1][-1] == "fd00::5"


@needs_opa
def test_a_family_6_lab_address_connects_on_the_lab_network(home, docker, tmp_path, monkeypatch):
    # An IPv6 address inside the lab's subnets, given as the target with no family named, is family 6 on the lab
    # network. It was refused before any lookup while the lab carried IPv4 only; with the lab's IPv6 half up it connects
    # with nmap's -6, behind a guard open to it alone, and no list scan runs.
    ipv6_path(monkeypatch)
    scanned_at_v6(docker, JUICE_V6)
    sc, public = signed_lab(tmp_path)
    result = run.execute(dict(SCAN, target=JUICE_V6), sc, public)
    assert result.status == "done", result.reasons
    (tool,) = docker.argvs
    assert "-sL" not in tool and result.argv[:2] == ["nmap", "-6"] and tool[-1] == JUICE_V6
    assert docker.guards[0][:2] == (JUICE_V6, "knight-lab") and docker.resolve_guards == []


@needs_opa
@pytest.mark.parametrize(("target", "subnet"), [("172.18.0.1", "172.18.0.0/16"), ("fd7c:25d:384a:1::1", LAB_ULA)])
def test_a_lab_address_at_a_lab_subnets_gateway_is_refused_before_the_claim(home, docker, tmp_path, monkeypatch, target, subnet):
    # Failed before its fix: an address given as the target on the lab network skipped the own-network
    # check, so a scope range covering a lab subnet's gateway, as the lab's IPv6 /120 covers ::1, reached the Docker
    # host's side of the lab bridge in either family. It is refused before the claim as the target's doing; the real
    # gate allows the IPv6 gateway, since the /120 lists it.
    ipv6_path(monkeypatch)
    if ":" not in target:
        allow_every_call(monkeypatch)
    sc, public = signed_lab(tmp_path)
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: sc, sc)
    result = run.execute(dict(SCAN, target=target), sc, public)
    assert result.status == "refused" and result.reasons == [f"{target!r} is the gateway of {subnet}, a subnet of the lab network, which is the Docker host's side of the bridge; Knight does not connect to it"], result.reasons
    assert result.failure_class == "target_caused" and "family_untested" not in _calls()[-1]
    assert docker.calls == [] and docker.guard_events == [] and docker.resolve_guards == [] and _claims() == []
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")]
    assert cred._refused_since_renewal() == 1


@needs_opa
def test_a_lab_gateway_check_the_daemon_does_not_answer_refuses_uncounted(home, docker, tmp_path, monkeypatch):
    # The read that places the address on the lab answers, and the gateway check's own read of the lab's gateways does
    # not: the call is refused before the claim as Knight's own failure, never let through for want of an answer.
    ipv6_path(monkeypatch)
    reads = []

    def lab_gateways(self):
        reads.append(1)
        daemon_down(self)

    monkeypatch.setattr(run.container.Docker, "lab_gateways", lab_gateways, raising=False)
    allow_every_call(monkeypatch)
    sc, public = signed_lab(tmp_path)
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: sc, sc)
    result = run.execute(dict(SCAN, target="172.18.0.2"), sc, public)
    assert result.status == "refused" and result.reasons == ["cannot check '172.18.0.2' against the lab network's gateways: the Docker daemon test at unix:///knight-test/docker.sock did not answer"], result.reasons
    assert result.failure_class == "infra_transient" and docker.calls == [] and _claims() == [] and reads == [1]
    assert cred._refused_since_renewal() == 0


@needs_opa
def test_the_live_ipv6_scope_reaches_juice_shop_and_no_other_lab_ipv6_address(home, docker, tmp_path, monkeypatch):
    # tests/live/test_ipv6_live.py signed the lab's IPv6 /120, which holds the gateway (::1), the decoy
    # (::66) and the sink (::99) beside Juice Shop. It now signs Juice Shop's address alone; the live job does not run
    # here, so this pins that the gate takes that scope, allows Juice Shop and refuses the other three.
    spec = importlib.util.spec_from_file_location("ipv6_live_scope", ROOT / "tests" / "live" / "test_ipv6_live.py")
    live6 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(live6)
    assert live6.LAB_OWNED == f"{JUICE_V6}/128" and live6.JUICE_V6 == JUICE_V6
    ipv6_path(monkeypatch)
    sc, public = signed_lab(tmp_path, live6.LAB_OWNED)
    for other in ("fd7c:25d:384a:1::1", "fd7c:25d:384a:1::66", "fd7c:25d:384a:1::99"):
        refused = run.execute(dict(SCAN, target=other), sc, public)
        assert refused.status == "refused" and refused.gate_refused is True, (other, refused.reasons)
    assert docker.calls == [] and _claims() == []
    scanned_at_v6(docker, JUICE_V6)
    done = run.execute(dict(SCAN, target=JUICE_V6), sc, public)
    assert done.status == "done", done.reasons
    assert docker.guards[0][:2] == (JUICE_V6, "knight-lab")


@needs_opa
@pytest.mark.parametrize(("target", "owned", "gateways"), [
    ("fd7c:25d:384a:1::100", "fd7c:25d:384a:1::100/120", {"fd7c:25d:384a:1::/64": "fd7c:25d:384a:1::100"}),
    ("172.18.0.254", LAB_OWNED, {"172.18.0.0/16": "172.18.0.254"}),
], ids=["ipv6-from-ip-range", "ipv4-named"])
def test_a_lab_address_at_the_gateway_the_lab_network_reports_is_refused_before_the_claim(home, docker, tmp_path, monkeypatch, target, owned, gateways):
    # Failed before its fix: the gateway check took each lab subnet's first address for its gateway,
    # while Docker gives an IPv6 network with an ip_range and no named gateway the first free address of that range, so
    # a scope range covering ::100 reached the Docker host's side of the lab bridge. The gateway is now the one the
    # daemon reports for each subnet, in either family.
    ipv6_path(monkeypatch)
    monkeypatch.setattr(run.container.Docker, "lab_gateways", lambda self: [(n, run.ipaddress.ip_address(gateways[str(n)]) if str(n) in gateways else None) for n in self.lab_subnets()])
    if ":" not in target:
        allow_every_call(monkeypatch)
    sc, public = signed_lab(tmp_path, owned)
    result = run.execute(dict(SCAN, target=target), sc, public)
    (subnet,) = gateways
    assert result.status == "refused" and result.reasons == [f"{target!r} is the gateway of {subnet}, a subnet of the lab network, which is the Docker host's side of the bridge; Knight does not connect to it"], result.reasons
    assert result.failure_class == "target_caused"
    assert docker.calls == [] and docker.guard_events == [] and docker.resolve_guards == [] and _claims() == []


def test_a_lab_subnets_gateway_is_the_one_its_daemon_reports_and_else_its_first_address():
    # A gateway the daemon reports is refused in its family, and the subnet's first address only where
    # the daemon reports none, as Docker then gives the bridge that address.
    v4, v6 = run.ipaddress.ip_network("172.18.0.0/16"), run.ipaddress.ip_network(LAB_ULA)
    reported = [(v4, run.ipaddress.ip_address("172.18.0.254")), (v6, run.ipaddress.ip_address("fd7c:25d:384a:1::100"))]
    assert run.lab_gateway_refusal("FD7C:25D:384A:1::100", "fd7c:25d:384a:1::100", reported).startswith("'FD7C:25D:384A:1::100' is the gateway of fd7c:25d:384a:1::/64")
    assert run.lab_gateway_refusal("172.18.0.254", "172.18.0.254", reported).startswith("'172.18.0.254' is the gateway of 172.18.0.0/16")
    for other in ("172.18.0.1", "fd7c:25d:384a:1::1", JUICE_V6, "172.18.0.2"):
        assert run.lab_gateway_refusal(other, other, reported) is None, other
    unreported = [(v4, None), (v6, None)]
    assert run.lab_gateway_refusal("FD7C:25D:384A:1::1", "fd7c:25d:384a:1::1", unreported).startswith("'FD7C:25D:384A:1::1' is the gateway of fd7c:25d:384a:1::/64")
    assert run.lab_gateway_refusal("172.18.0.1", "172.18.0.1", unreported).startswith("'172.18.0.1' is the gateway of 172.18.0.0/16")
    for other in ("172.18.0.2", "172.18.0.0", JUICE_V6, "fd7c:25d:384a:1::", "fd7c:25d:384a:1::100", "fd7c:25d:384a:2::1", "172.19.0.1"):
        assert run.lab_gateway_refusal(other, other, unreported) is None, other


def test_an_ipv6_call_runs_nmap_with_dash_6(verified, home, docker):
    # A family 6 call was hashed and planned with nmap's family 4 command, which never reads an IPv6 address. Its
    # command now carries -6 right after the binary, and its argument hash carries the family; a family 4 call keeps
    # the command and the hash it had.
    four = run.execute(dict(SCAN), verified[0], verified[2], dry_run=True)
    six = run.execute(dict(SCAN, address_family=6), verified[0], verified[2], dry_run=True)
    assert six.status == four.status == "dry_run" and docker.calls == []
    assert six.argv == ["nmap", "-6", *four.argv[1:]] and six.argv[-1] == "{resolved_ip}"
    assert six.call["args_sha256"] == profile.args_sha256(six.argv, family=6) != profile.args_sha256(six.argv)
    assert four.call["args_sha256"] == profile.args_sha256(four.argv) == profile.args_sha256(four.argv, family=4)


def test_an_approval_for_the_ipv4_family_does_not_cover_the_ipv6_call(verified, home, docker):
    # approval.BOUND holds no family and naabu's command line is the same in both families, so an approval signed for
    # the family 4 sweep covered the family 6 sweep of the same name. The family marker in args_sha256 parts them,
    # either way round, before the gate is asked or anything is looked up.
    sweep = dict(SCAN, tool="naabu")
    for signed_for, called in ((sweep, dict(sweep, address_family=6)), (dict(sweep, address_family=6), sweep)):
        signed = _approve(verified, signed_for)
        wanted = run.execute(dict(called), verified[0], verified[2], dry_run=True).call["args_sha256"]
        assert wanted != signed["args_sha256"]
        result = run.execute(dict(called), verified[0], verified[2], approval_doc=signed)
        assert result.status == "refused" and result.reasons == [f"approval args_sha256 {signed['args_sha256']!r} does not match the call's {wanted!r}"]
    assert docker.calls == [] and docker.guard_events == [] and _claims() == []


def _strip_a_signatures(query, resp):
    if query.question[0].rdtype == dns.rdatatype.A:
        resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]
    return resp


def _servfail(query, resp):
    resp = dns.message.make_response(query)
    resp.set_rcode(dns.rcode.SERVFAIL)
    return resp


@needs_opa
@pytest.mark.parametrize("cause", ["disagree", "dnssec", "servfail"])
def test_resolvers_that_disagree_and_a_dnssec_failure_still_count(home, docker, quiet_host, cause):
    # A failed lookup is a refused call (decision 0023, consequences): a lookup the zone or the resolvers made fail is a
    # refusal the run credential counts, as a failed list scan was, so one revokes a batch at its next renewal; 10a
    # marked every name off the lab as Knight's own limit, uncounted. A resolver's SERVFAIL answer stays counted too,
    # since a target's broken zone can cause it (owner decision 2 of 2026-10-29).
    cred = credential.RunCredential("lab-001", {"r1"}, off_lab_scope, off_lab_scope())
    if cause == "disagree":
        world = World(second={})
        world.address(NAME, "203.0.113.7", resolver=R1)
        world.address(NAME, "203.0.113.8", resolver=R2)
    else:
        world = World(tampers=(None, _strip_a_signatures if cause == "dnssec" else _servfail))
        world.address(NAME, "203.0.113.7")
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world.prover())
    assert result.status == "refused" and "lookup_refused" not in _calls()[-1]
    assert _calls()[-1]["failure_class"] == "target_caused"
    assert cred._refused_since_renewal() == 1


@needs_opa
@pytest.mark.parametrize("cause", ["unreachable", "deadline", "http 503"])
def test_a_resolver_that_cannot_be_reached_refuses_the_call_uncounted(home, docker, quiet_host, monkeypatch, real_https, cause):
    # The second resolver fails at one of the three transport sites of doh.py while the first answers: Knight could not
    # ask, and no target caused that, so the refusal is infra_transient and the run credential never counts it.
    world = world_of("203.0.113.7")
    if cause == "deadline":
        held = threading.Event()
        monkeypatch.setattr(run.authorize.doh, "_request", lambda *a: held.wait(5))
        monkeypatch.setattr(run.authorize.doh, "DEADLINE_SECONDS", 0.1)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = f"https://127.0.0.1:{s.getsockname()[1]}/dns-query"

    def fetch(url, body, headers):
        if url != R2:
            return world.web(url, body, headers)
        if cause == "http 503":
            return 503, {}, b""
        return run.authorize.doh.https(closed, body, headers)

    prover = authorize.Prover(fetch=fetch, now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors())
    cred = credential.RunCredential("lab-001", {"r1"}, off_lab_scope, off_lab_scope())
    try:
        result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=prover)
    finally:
        if cause == "deadline":
            held.set()
    assert result.status == "refused" and f"{R2} gave error: " in result.reasons[0]
    assert cred._refused_since_renewal() == 0 and docker.calls == []
    assert _calls()[-1]["failure_class"] == "infra_transient"


class _NoRenewer:
    """credential.Renewer with no timer thread, for a test that renews the credential itself."""

    def __init__(self, credential, every=None):
        self.credential = credential

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None


@needs_opa
def test_a_call_killed_by_a_stale_proof_is_halted_with_that_cause(tmp_path, home, monkeypatch, real_stop_containers):
    # Owner decision 8: the kill when an owner's proof went stale left the tool to exit 137, and
    # the call was recorded failed with tool_exit, as if the tool had failed. The dispatcher's run_killed is asked once
    # the tool returns, and the call is halted with the cause. The renewal runs while the tool runs, at the due
    # recheck, with no resolver answering through every retry.
    from knight import dispatch
    from test_authorize import CALL, LAB, _outage_prover, confirm, lab_letter, on_the_clock, rec, value, write_scope

    sc = lab_letter()
    path, pub = write_scope(tmp_path, sc)
    verified = scope.verify(path, pub)
    sealed.key(verified["engagement"], verified)
    confirm(pub, verified)
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    on_the_clock(monkeypatch, lambda: world.clock[0])
    outage: set[str] = set()
    prover = _outage_prover(world, outage, public_key=pub)

    def wait(self, seconds):
        world.clock[0] += timedelta(seconds=seconds)
        return False

    monkeypatch.setattr(credential.RunCredential, "wait", wait, raising=False)
    monkeypatch.setattr(credential, "Renewer", _NoRenewer)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML

    def outage_while_the_tool_runs(r):
        if r.resolving:
            return
        outage.update({R1, R2})
        world.clock[0] += prover.recheck_after
        prover.on_revoke.__self__.renew()

    fake.on_tool = outage_while_the_tool_runs
    (result,) = dispatch.execute_many([dict(CALL)], verified, pub, workers=1, prover=prover, recheck=lambda: prover.recheck(verified))
    assert result.status == "halted", (result.status, result.reasons)
    assert "proof_stale" in result.reasons[0] and result.reasons[0].endswith("; this call's container was killed")
    entry = [e["data"] for e in audit.read("eng-1") if e["kind"] == "call"][-1]
    assert entry["status"] == "halted" and entry["cause"] == "proof_stale" and entry["failure_class"] == "policy"
    assert fake.tools[0].tool_box.state == "killed"


# --- A tool is capped at the window end, and a kill there is a halt with cause window_closed ---


def _seconds_before_the_window_end(monkeypatch, sc, seconds):
    """Put the credential's clock, the one the run loop measures the window by, `seconds` before the window ends."""
    from datetime import datetime

    end = datetime.fromisoformat(str(sc["window"]["end"]).replace("Z", "+00:00"))
    monkeypatch.setattr(credential, "_now", lambda: end - timedelta(seconds=seconds))


@needs_opa
def test_a_tool_is_capped_at_the_window_end(verified, home, monkeypatch):
    # A tool started 90 seconds before the window ended got its profile's 1800 seconds and ran on past the end.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _seconds_before_the_window_end(monkeypatch, verified[0], 90)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    (tool,) = fake.tools
    assert 0 < tool.timeout <= 90 < profile.load("scout", "nmap").timeout_seconds


@needs_opa
def test_a_tool_far_from_the_window_end_keeps_its_profiles_timeout(verified, home, monkeypatch):
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _seconds_before_the_window_end(monkeypatch, verified[0], 7200)
    assert run.execute(dict(SCAN), verified[0], verified[2]).status == "done"
    (tool,) = fake.tools
    assert tool.timeout == profile.load("scout", "nmap").timeout_seconds


def _slow_guard(monkeypatch, fake, sc, left, guard_seconds):
    """The window ends `left` seconds from now, and starting the tool's guard takes `guard_seconds` on that clock."""
    from datetime import datetime

    end = datetime.fromisoformat(str(sc["window"]["end"]).replace("Z", "+00:00"))
    clock = [end - timedelta(seconds=left)]
    monkeypatch.setattr(credential, "_now", lambda: clock[0])
    # The tool's guard only: the lab lookup before it runs behind a guard of its own.
    fake.on_guard_start = lambda r: None if r.resolving else clock.__setitem__(0, clock[0] + timedelta(seconds=guard_seconds))


@needs_opa
def test_a_tool_is_capped_at_the_window_end_measured_after_its_guard_starts(verified, home, monkeypatch):
    # The cap was measured before the guard started, so a guard that took 40 seconds let the
    # tool run 40 seconds past the window end.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _slow_guard(monkeypatch, fake, verified[0], 90, 40)
    assert run.execute(dict(SCAN), verified[0], verified[2]).status == "done"
    (tool,) = fake.tools
    assert 0 < tool.timeout <= 50


@needs_opa
def test_a_tool_whose_guard_comes_up_after_the_window_end_never_starts(verified, home, monkeypatch):
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _slow_guard(monkeypatch, fake, verified[0], 30, 40)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert fake.tools == []
    assert result.status == "halted", (result.status, result.reasons)
    assert result.reasons[0].startswith(f"the engagement window ended at {verified[0]['window']['end']} before the tool started")
    entry = _calls()[-1]
    assert entry["status"] == "halted" and entry["cause"] == "window_closed" and entry["failure_class"] == "policy"


def _slow_commit(monkeypatch, sc, left, before, after):
    """The window ends `left` seconds from now; the commit's chain write takes `before` seconds on that clock before it
    lands, as one that waited on the chain's lock, and `after` more once it has."""
    from datetime import datetime

    end = datetime.fromisoformat(str(sc["window"]["end"]).replace("Z", "+00:00"))
    clock = [end - timedelta(seconds=left)]
    monkeypatch.setattr(credential, "_now", lambda: clock[0])
    real = audit.append

    def append(engagement, kind, data, *a, **k):
        if kind == audit.CALL_STARTED:
            clock[0] += timedelta(seconds=before)
        entry = real(engagement, kind, data, *a, **k)
        if kind == audit.CALL_STARTED:
            clock[0] += timedelta(seconds=after)
        return entry

    monkeypatch.setattr(audit, "append", append)


@needs_opa
def test_a_tool_is_capped_at_the_window_end_measured_after_its_commit(verified, home, monkeypatch):
    # Failed before its fix: the cap was measured before the commit, so a commit that waited 50
    # seconds on the chain's lock let the tool run 50 seconds past the window end.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _slow_commit(monkeypatch, verified[0], 90, 50, 0)
    assert run.execute(dict(SCAN), verified[0], verified[2]).status == "done"
    (tool,) = fake.tools
    assert 0 < tool.timeout <= 40


@needs_opa
def test_a_tool_whose_window_ends_while_its_commit_is_written_never_starts_and_closes_its_commit(verified, home, monkeypatch):
    # Failed before its fix: the commit landed with 30 seconds of the window left and took 40 more,
    # and the tool still started with the 30 seconds measured before it.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _slow_commit(monkeypatch, verified[0], 30, 0, 40)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert fake.tools == []
    assert result.status == "halted", (result.status, result.reasons)
    assert result.reasons[0].startswith(f"the engagement window ended at {verified[0]['window']['end']} before the tool started")
    entry = _calls()[-1]
    assert entry["status"] == "halted" and entry["cause"] == "window_closed" and "unstopped" not in entry
    (start,) = _starts()
    assert entry["start_entry"] == start["seq"] and _open_starts() == []


@needs_opa
@pytest.mark.parametrize("confirmed", [True, False])
def test_a_tool_killed_at_the_window_end_is_halted_window_closed(verified, home, monkeypatch, confirmed):
    # The kill at the capped timeout read as the tool's own timeout, failed with knight_timeout, though the window
    # ending stopped it. It is a halt with the cause window_closed, policy, and keeps unstopped when the kill is in doubt.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.hang = lambda r: not r.resolving
    if not confirmed:
        fake.kill_fails = STALLED
    _seconds_before_the_window_end(monkeypatch, verified[0], 90)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "halted", (result.status, result.reasons)
    assert result.reasons[0].startswith(f"the engagement window ended at {verified[0]['window']['end']} while the tool ran")
    # A kill the daemon did not confirm says the container may still run; only a confirmed kill says it was killed.
    assert result.reasons[0].endswith("; this call's container was killed" if confirmed else "may still run")
    entry = _calls()[-1]
    assert entry["status"] == "halted" and entry["cause"] == "window_closed" and entry["failure_class"] == "policy"
    assert "failure" not in json.loads(sealed.text(result.record))
    assert entry.get("unstopped", False) is (not confirmed)
    (tool,) = fake.tools
    assert tool.tool_box.state == ("killed" if confirmed else "running")


@needs_opa
def test_a_tool_whose_own_timeout_fires_before_the_window_end_is_still_a_tool_timeout(verified, home, monkeypatch):
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.hang = lambda r: not r.resolving
    _seconds_before_the_window_end(monkeypatch, verified[0], 7200)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and _failure(result) == "knight_timeout"
    assert _calls()[-1]["failure_class"] == "tool" and "cause" not in _calls()[-1]


# --- A window end with fractional seconds still bounds the hard deadline ---


@pytest.fixture
def verified_fractional_end(tmp_path):
    """The lab scope, signed, with a window end half a second past a whole second, as the scope schema allows."""
    path = tmp_path / "lab-fraction.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["window"]["end"] = "2027-12-31T23:59:59.5Z"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), private, public, path


@needs_opa
def test_a_tool_killed_at_a_fractional_window_end_is_halted_window_closed(verified_fractional_end, home, monkeypatch):
    # Failed before its fix: the hard deadline is cut to the second, so at 23:59:59 it read as earlier
    # than the window end 23:59:59.5, and a tool killed there failed as Knight's own timeout.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.hang = lambda r: not r.resolving
    _seconds_before_the_window_end(monkeypatch, verified_fractional_end[0], 90)
    result = run.execute(dict(SCAN), verified_fractional_end[0], verified_fractional_end[2])
    assert result.status == "halted", (result.status, result.reasons)
    entry = _calls()[-1]
    assert entry["status"] == "halted" and entry["cause"] == "window_closed" and entry["failure_class"] == "policy"


@needs_opa
def test_a_tool_whose_guard_comes_up_after_a_fractional_window_end_is_halted_window_closed(verified_fractional_end, home, monkeypatch):
    # Failed before its fix: refused as infra_transient, the hard deadline passing before the tool.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _slow_guard(monkeypatch, fake, verified_fractional_end[0], 30, 40)
    result = run.execute(dict(SCAN), verified_fractional_end[0], verified_fractional_end[2])
    assert fake.tools == []
    assert result.status == "halted", (result.status, result.reasons)
    entry = _calls()[-1]
    assert entry["status"] == "halted" and entry["cause"] == "window_closed" and entry["failure_class"] == "policy"


# --- Every answer meets the tripwires, a stop after the lookup, a screen that raises ---
# Each test below failed before its fix.


@needs_opa
@pytest.mark.parametrize(("key", "stops"), [("excluded", False), ("decoys", True)])
def test_an_ipv6_only_name_whose_answer_is_excluded_or_a_decoy_is_the_targets_refusal(home, docker, quiet_host, key, stops):
    # The screen ran only for a name with an IPv4 pick, so an IPv6-only name pointed at a decoy was refused as untested:
    # the lane went on, and the run credential skipped the mark. A decoy now stops the lane, and an exclusion counts.
    # Slice 3.7a: an IPv6 range wider than /48 refuses the scope, so the range is a /48.
    sc = off_lab_scope("2001:db8::/48", **{key: ["2001:db8::66"]})
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: sc, sc)
    result = run.execute(dict(OFF_LAB), sc, Path("unused.pub"), prover=world_of("2001:db8::66").prover())
    tail = "which the scope flags as a decoy, lane stops" if stops else "which the scope excludes"
    assert result.status == "refused" and result.reasons == [f"{NAME!r} resolves to or through 2001:db8::66, {tail}"]
    assert result.stop_lane is stops and _calls()[-1]["decoy"] is stops and "family_untested" not in _calls()[-1]
    assert cred._refused_since_renewal() == (0 if stops else 1)
    assert docker.calls == [] and docker.guard_events == []


@needs_opa
def test_an_ipv6_literal_carrying_a_decoy_address_stops_the_lane(home, docker, quiet_host, monkeypatch):
    # The gate folds only the IPv6 forms it lists, so an ISATAP address carrying a decoy's IPv4 address passed it and was
    # refused as untested, uncounted, with the lane still running. Inside fd00::/64, a free range in internal mode, the
    # real gate lets the call through, so the run loop's lane stop is shown end to end (under
    # 2001:db8::/32 the gate refused it first for want of an owner's proof). The gate reads the carried
    # address itself and stops the lane on its own reason, ahead of the run loop's.
    target = "fd00::5efe:c000:242"
    sc = dict(off_lab_scope("fd00::/64", decoys=["192.0.2.66"]), address_families=[4, 6])
    result = run.execute(dict(SCAN, target=target), sc, Path("unused.pub"), prover=World().prover())
    assert result.status == "refused" and result.reasons == [f'target "{target}" carries the IPv4 address "192.0.2.66", which is flagged as a decoy, lane stops']
    assert result.stop_lane is True and _calls()[-1]["decoy"] is True and "family_untested" not in _calls()[-1]
    assert docker.calls == [] and docker.guard_events == []


@needs_opa
def test_a_screen_that_raises_refuses_the_call_with_its_lookup_record(home, docker, quiet_host, monkeypatch):
    # The screen reads answers the target's zone wrote; an exception there left execute before the refusal was written,
    # so no record kept the lookup and no chain entry reached the run credential.
    def broken(found, scope, own):
        raise run.addresses.AddressError("address 'fe80::1%x.example.test' carries an IPv6 zone, which is free text; refused")

    monkeypatch.setattr(run.authorize, "screen", broken)
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world_of("203.0.113.7").prover())
    assert result.status == "refused"
    assert result.reasons == [f"cannot screen the answers for {NAME!r}: AddressError: address 'fe80::1%x.example.test' carries an IPv6 zone, which is free text; refused"]
    resolved = json.loads(sealed.text(result.record))["resolve"]
    assert resolved["address"] == "203.0.113.7" and resolved["lookups"]
    assert _calls()[-1]["status"] == "refused" and docker.calls == [] and docker.guard_events == []


def signed_off_lab(tmp_path, targets=(NAME, "203.0.113.0/24"), excluded=(), decoys=(), authorization=None, address_families=None):
    """off_lab_scope's mode, or the `authorization` given, in a signed scope file, with its targets or the ones given and
    the exclusions and decoys given, and `address_families` when given, for a test that plans against it: (verified
    scope, private key, public key, path), as `verified` gives them."""
    path = tmp_path / "off-lab.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["targets"] = list(targets)
    doc["scope"]["excluded"], doc["scope"]["flagged_decoys"] = list(excluded), list(decoys)
    doc["scope"]["authorization"] = authorization or {"mode": "internal", "approver": "lab owner", "ticket": "LAB-1"}
    if address_families is not None:
        doc["scope"]["address_families"] = list(address_families)
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "off.key", tmp_path / "off.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), private, public, path


def first_look(tmp_path, target: str, **fields) -> tuple[dict, Path, dict]:
    """A plan made and recorded from signed_off_lab(tmp_path, **fields), and the call that is its rank 1, the first-look
    naabu sweep of `target`: (verified scope, public key, call). The call matches its candidate in every field the claim
    compares, so a claim of it would succeed, and a test that finds no claim (_claims) shows the refusal came first."""
    from knight import decision, plan

    verified = signed_off_lab(tmp_path, **fields)
    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    call = dict(SCAN, tool="naabu", target=target)
    (first,) = [c for c in doc["candidates"] if c["rank"] == 1]
    assert {k: first.get(k) for k in ("lane", "tool", "profile", "target", "inputs")} == {k: call.get(k) for k in ("lane", "tool", "profile", "target", "inputs")}
    return verified[0], verified[2], dict(call, plan_sha256=doc["sha256"], rank=1)


@needs_opa
def test_a_stop_that_lands_after_the_last_lookup_request_refuses_before_the_claim(home, docker, quiet_host, tmp_path, monkeypatch):
    # The run stop was asked before the lookup and then only before each request. The screen after the last one reads
    # Docker and this machine, and a stop that landed then still claimed the plan's rank, wrote the start and spent the
    # approval before the guard's stop check refused the call.
    from knight import decision, plan

    verified = signed_off_lab(tmp_path)
    doc = plan.make("lab-001", verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    # The plan's rank 1 is the first-look naabu sweep of the name.
    sweep = dict(OFF_LAB, tool="naabu")
    signed = _approve(verified, sweep)
    stop = "run credential revoked: the owner's record was deleted"
    landed = []
    monkeypatch.setattr(authorize, "host_networks", lambda: landed.append(True) or [])
    world = world_of("203.0.113.7")
    result = run.execute(dict(sweep, plan_sha256=doc["sha256"], rank=1), verified[0], verified[2], approval_doc=signed, prover=world.prover(), run_stopped=lambda: stop if landed else None)
    assert result.status == "refused" and result.reasons == [stop] and landed
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert _claims() == [] and "call_started" not in kinds and _spends() == []
    ledger = approval.Ledger(approval.default_ledger())
    assert not ledger.is_spent(signed["nonce"])
    ledger.close()
    assert _calls()[-1]["run_stopped"] is True and docker.calls == [] and docker.guard_events == []


# Each test below pins behavior 10b must keep.


@needs_opa
def test_an_answer_inside_the_egress_network_of_the_calls_own_daemon_is_refused_before_the_claim(home, docker, quiet_host, monkeypatch):
    # Every other run test reads no own network at all, so a run loop that dropped the read, or read it on the lanes
    # daemon in place of the one the call's identity named, passed. Here the call runs on a daemon of its own, and the
    # knight-egress subnet read there holds the zone's answer, the bridge's gateway on the Docker host.
    pinned = daemons.Daemon("pinned", "unix:///knight-test/pinned.sock")
    real = container.backend
    # The run loop names the lanes daemon it picked (daemons.for_call); that one, or none, is the pinned daemon here.
    monkeypatch.setattr(container, "backend", lambda daemon=None: real(pinned if daemon in (None, daemons.lanes()) else daemon))
    read = []
    monkeypatch.setattr(container.Docker, "egress_subnets", lambda self: read.append(self.daemon) or [run.ipaddress.ip_network("172.19.0.0/16")])
    result = run.execute(dict(OFF_LAB), off_lab_scope("172.16.0.0/12"), Path("unused.pub"), prover=world_of("172.19.0.1").prover())
    assert result.status == "refused" and result.reasons == [f"{NAME!r} resolves to 172.19.0.1, inside Knight's own knight-egress network; Knight does not connect to it"]
    assert read == [pinned] and docker.calls == [] and docker.guard_events == []
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")]


# --- The unspecified address as a target off the lab ------------------------------
# Each test below pins behavior that has to stay, and fails when its line is broken on purpose.


def test_the_run_loop_refuses_the_unspecified_address_off_the_lab_before_the_claim(home, docker, quiet_host, tmp_path, monkeypatch):
    # `::` had its own reason and no test, so without it the call was refused as an untested IPv6 address: marked
    # family_untested, which the run credential skips, with a reason that told the operator to wait for a later
    # Knight. No target can be `::`, so the run loop's refusal is the target's. The call is its plan's rank 1, so the
    # refusal is shown to come before the claim. The real gate refuses `::` first in every mode (the test below), so
    # the gate is stubbed to allow here and the run loop's own reason is shown to stand behind it. With the gate
    # stubbed no OPA decides anything, so the plan names a stand-in binary and the test runs with none installed.
    allow_every_call(monkeypatch)
    from knight import opa

    monkeypatch.setattr(opa, "identity", lambda: {"version": "stub", "platform": "stub", "sha256": "0" * 64})
    sc, public, call = first_look(tmp_path, "::", targets=("::",))
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: sc, sc)
    result = run.execute(call, sc, public, prover=World().prover())
    assert result.status == "refused" and result.reasons == ["'::' is the unspecified address, which no target can be"]
    assert docker.calls == [] and docker.guard_events == []
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert _claims() == [] and "call_started" not in kinds
    assert "family_untested" not in _calls()[-1] and "family_untested" not in json.loads(sealed.text(result.record))
    assert cred._refused_since_renewal() == 1


@needs_opa
def test_the_real_gate_refuses_the_unspecified_address_as_never_connect_and_counts_it(home, docker, quiet_host, tmp_path):
    # With the stub gone the gate decides. `::` is on its never-connect list, so no plan holds it, and
    # a call to it is refused naming that row, before any claim, and counts toward the injection pause.
    from knight import plan

    sc, _, public, path = signed_off_lab(tmp_path, targets=("::",), address_families=[4, 6])
    why = 'target "::" is in ::/128 on the never-connect list, which no target can be; Knight does not connect to it'
    # Slice 3.7a: `::` is outside global unicast and unique local space too, so the gate names that rule as well.
    space = 'target "::" is outside IPv6 global unicast space (2000::/3) and unique local space (fc00::/7), the only IPv6 space internal and letter mode allow'
    with pytest.raises(plan.PlanError, match=re.escape(f"the gate refuses candidate scout/naabu/top100/::, so the planner and the gate disagree and no plan is made: {why}")):
        plan.make("lab-001", path, public)
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: sc, sc)
    result = run.execute(dict(SCAN, tool="naabu", target="::"), sc, public, prover=World().prover())
    assert result.status == "refused" and not result.run_wide and result.failure_class == "target_caused"
    assert result.reasons == [why, space]
    assert docker.calls == [] and _claims() == []
    assert cred._refused_since_renewal() == 1


# --- What the lab path keeps -----------------------------------------------------------------
# Each test below pins behavior 10b must keep.


@needs_opa
def test_a_lab_name_never_reaches_a_dns_over_https_resolver(verified, home, docker):
    # Lab names resolve only on the lab network (decision 0023 item 3): sent to the public resolvers they would tell
    # Cloudflare and Google the lab's names and could only fail.
    world = World()
    result = run.execute(dict(SCAN), verified[0], verified[2], prover=world.prover())
    assert result.status == "done", result.reasons
    assert world.queries() == 0 and json.loads(sealed.text(result.record))["resolve"] == LAB_RESOLVE


# --- A suffix list that cannot be read --------------------------------------------
# Each test below failed before its fix.


@needs_opa
@pytest.mark.parametrize("broken", ["missing", "undecodable"])
def test_a_suffix_list_that_cannot_be_read_refuses_a_call_off_the_lab_with_a_record(home, docker, quiet_host, tmp_path, monkeypatch, broken):
    # The lookup's first name check raised out of execute, so a single call ended in a traceback with no run record
    # and no chain entry, and a batch refused its hostname calls with nothing in the audit chain.
    path = tmp_path / "public_suffix_list.dat"
    if broken == "undecodable":
        path.write_bytes(b"test\n\xff\n")
    monkeypatch.setattr(authorize, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(authorize, "_SUFFIXES", None)
    world = world_of("203.0.113.7")
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world.prover())
    # Since 3A/2 the list is pinned, so a changed one refuses on its SHA-256 before it is decoded.
    why = f"cannot read {str(path)!r}: " if broken == "missing" else f"{path} differs from the release Knight pins"
    assert result.status == "refused" and result.reasons[0].startswith(f"cannot look up {NAME!r}: {why}")
    assert world.queries() == 0 and docker.calls == [] and docker.guard_events == []
    record = json.loads(sealed.text(result.record))
    assert record["status"] == "refused" and "resolve" not in record
    assert _calls()[-1]["status"] == "refused"


@needs_opa
def test_a_loot_store_that_cannot_be_written_fails_the_call_and_records_it(verified, home, docker, monkeypatch):
    """A file where the loot folder belongs: the tool already ran, so the call must close with a failed record, not a traceback that leaves its start open."""
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = ZAP_SESSION_VALUES.read_bytes()
    records.loot_dir("lab-001").parent.mkdir(parents=True, exist_ok=True)
    records.loot_dir("lab-001").write_text("not a folder\n")
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "failed" and "loot store" in result.reasons[0], result.reasons
    record = json.loads(sealed.text(result.record))
    assert record["failure"] == "harness" and "KNIGHTCANARY" not in sealed.text(result.record)
    entry = [e for e in audit.entries("lab-001") if e["kind"] == "call" and e["data"]["run_id"] == "z1"][-1]
    assert entry["data"]["evidence_sha256"] == result.evidence_sha256


# --- A call seals what it writes, so it needs its engagement's writer card before its first entry -------
# Each test below failed before its fix: a call wrote plaintext and needed no key.


def test_a_call_with_no_writer_card_is_refused_infra_fatal_before_any_entry(verified, home, docker):
    # Passphrase custody makes no key inside a run, which never asks for one; the call is refused, unrecorded and uncounted.
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "passphrase"\n')
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == "infra_fatal"
    assert "has no evidence key" in result.reasons[0] and "knight evidence migrate lab-001" in result.reasons[0]
    assert result.record is None and docker.calls == []
    assert audit.read("lab-001") == []
    # File custody makes the key at the first call, once, and anchors it before the call's own entries.
    (home / "knight.toml").write_text('[evidence]\ncustody = "file"\n')
    run.execute(dict(SCAN, tool="no-such-tool"), verified[0], verified[2])
    run.execute(dict(SCAN, tool="no-such-tool"), verified[0], verified[2])
    assert [e["kind"] for e in audit.read("lab-001")] == ["evidence_key", "call", "call"]


# --- A call to a third-party tool runs only on the image the manifest recorded at install ------------------
# Each test below failed before run._execute held the daemon's id for the call's images against the manifest
# (supply.installed_refusal). The docker fixture and fakebackend.install write a row for every third-party tool.


@needs_opa
def test_a_call_whose_daemon_reports_another_image_id_refuses_with_image_id_moved(verified, home, docker, monkeypatch):
    # nmap was installed, and the daemon now gives knight-nmap:test another id, as after the image was rebuilt or
    # retagged outside knight tools install. The call refuses as policy, naming both ids, and its record keeps the id
    # the daemon gave, before the claim and before any container. With the manifest holding that id, the call runs.
    moved = "sha256:" + "a" * 64

    def image_id(wanted, *, daemon):
        docker.inspected.append((wanted, len(docker.calls)))
        return moved if wanted == "knight-nmap:test" else fakebackend.fake_image_id(wanted)

    monkeypatch.setattr(run.images, "image_id", image_id)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.POLICY, (result.status, result.reasons)
    (why,) = result.reasons
    assert why.startswith("image_id_moved: ") and "build folder nmap" in why, why
    assert moved in why and fakebackend.fake_image_id("knight-nmap:test") in why and "knight tools install" in why, why
    assert _claims() == [] and docker.calls == [] and docker.guard_events == []
    assert json.loads(sealed.text(result.record))["image_id"] == moved
    assert _calls()[-1]["status"] == "refused" and _calls()[-1]["failure_class"] == failure.POLICY
    fakebackend.installed("nmap", image_id=moved)
    ran = run.execute(dict(SCAN, run_id="r2"), verified[0], verified[2])
    assert ran.status == "done", ran.reasons


@needs_opa
@pytest.mark.parametrize("call", [SCAN, dict(SCAN, tool="naabu"), ZAP_SCAN], ids=["nmap", "naabu", "zap"])
def test_a_call_to_an_uninstalled_third_party_tool_refuses_naming_knight_tools_install(verified, home, docker, monkeypatch, call):
    # A build folder that carries a tool.lock is built only by knight tools install, which records the image in the
    # manifest. With no row for the context the call's exec_sha256 is bound to, the call refuses as operator (the
    # operator's install state, decision 0039's note of 2026-11-03) and names the command, before the claim and
    # before any container.
    fakebackend.uninstalled(call["tool"])
    result = run.execute(dict(call), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.OPERATOR, (result.status, result.reasons)
    (why,) = result.reasons
    assert why.startswith("tool_not_installed: ") and f"build folder {call['tool']}" in why and "run knight tools install" in why, why
    assert _claims() == [] and docker.calls == [] and docker.guard_events == []
    assert _calls()[-1]["status"] == "refused" and _calls()[-1]["failure_class"] == failure.OPERATOR


@needs_opa
def test_a_lab_name_lookup_checks_the_resolver_image_against_the_manifest(verified, home, monkeypatch):
    # naabu looks a lab name up in nmap's image (binding.RESOLVER), so that image is held against the manifest as
    # naabu's own is: not installed, or given another id, the call refuses before any container. A lab address needs
    # no lookup, so nmap's image is neither readied nor checked.
    fake = _naabu_on_fake(monkeypatch, subnets=["172.18.0.0/16"])
    fakebackend.uninstalled("nmap")
    missing = run.execute(dict(SCAN, tool="naabu", run_id="n1"), verified[0], verified[2])
    assert missing.status == "refused" and missing.failure_class == failure.OPERATOR, (missing.status, missing.reasons)
    (why,) = missing.reasons
    assert why.startswith("tool_not_installed: ") and "build folder nmap" in why, why
    fakebackend.installed("nmap", image_id="sha256:" + "b" * 64)
    moved = run.execute(dict(SCAN, tool="naabu", run_id="n2"), verified[0], verified[2])
    assert moved.status == "refused" and moved.failure_class == failure.POLICY, (moved.status, moved.reasons)
    (why,) = moved.reasons
    assert why.startswith("image_id_moved: ") and "build folder nmap" in why and fakebackend.fake_image_id(LOOKUP_IMAGE) in why, why
    assert [c["failure_class"] for c in _calls()] == [failure.OPERATOR, failure.POLICY]
    assert fake.runs == [] and fake.events == [] and _claims() == []
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    direct = run.execute(dict(SCAN, tool="naabu", run_id="n3", target="172.18.0.2"), verified[0], verified[2])
    assert direct.status == "done", direct.reasons
    fakebackend.installed("nmap")
    named = run.execute(dict(SCAN, tool="naabu", run_id="n4"), verified[0], verified[2])
    assert named.status == "done", named.reasons


@needs_opa
def test_a_pinned_resolver_image_the_backend_gives_another_name_refuses_and_its_own_runs(verified, home, monkeypatch):
    # A resolver profile that pins its image instead of naming a build folder is held to the
    # image string the call's exec_sha256 holds: the backend naming another image refuses image moved, before any
    # container, and naming that one runs. The bundled resolver, scout/nmap, is built (`build: nmap`), so no test
    # reached this check before, and turning its `!=` into `==` passed every test; this closes the same gap on main.
    real = binding._read_resolver
    pinned = "registry.lab.test/knight-resolver@sha256:" + "c" * 64

    def read_resolver(root):
        prof, raw = real(root)
        data = {key: value for key, value in prof.data.items() if key != "build"}
        return profile.Profile({**data, "image": pinned}), raw

    monkeypatch.setattr(binding, "_read_resolver", read_resolver)
    fake = _naabu_on_fake(monkeypatch)
    given = fake.image

    def image(prof, engagement=None, *, bound=None):
        found = given(prof, engagement, bound=bound)
        return pinned.replace("c" * 64, "d" * 64) if found == pinned and moved_to else found

    monkeypatch.setattr(fake, "image", image)
    moved_to = True
    moved = run.execute(dict(SCAN, tool="naabu", run_id="p1"), verified[0], verified[2])
    assert moved.status == "refused" and moved.failure_class == failure.POLICY, (moved.status, moved.reasons)
    (why,) = moved.reasons
    assert "the resolver image" in why and pinned in why and "nothing was run" in why, why
    assert fake.runs == [] and fake.events == [] and _claims() == []
    moved_to = False
    ran = run.execute(dict(SCAN, tool="naabu", run_id="p2"), verified[0], verified[2])
    assert ran.status == "done", ran.reasons
    assert json.loads(sealed.text(ran.record))["resolve_image"] == pinned


@needs_opa
def test_an_uninstalled_tool_refuses_as_operator_and_no_run_credential_counts_it(verified, home, docker):
    # Owner answers of 2026-11-03, third set: a third-party tool not installed is the operator's install state, never
    # the target's doing, so its refusal is class operator (decision 0039, note of 2026-11-03), which failure.counted
    # leaves out, and the run keeps its credential at renewal. It carries no uncounted mark: the class alone does it.
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: verified[0], verified[0])
    fakebackend.uninstalled("nmap")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.reasons[0].startswith("tool_not_installed: "), result.reasons
    entry = _calls()[-1]
    assert (result.failure_class, entry["failure_class"]) == (failure.OPERATOR, failure.OPERATOR)
    assert not any(entry.get(mark) for mark in credential.UNCOUNTED)
    assert cred._refused_since_renewal() == 0
    assert cred.renew(), cred.revoked_reason


@pytest.mark.parametrize("tool, folder", [("zap", "zap"), ("scrapling", "crawler")])
def test_a_tool_exempt_by_name_meets_image_id_moved_as_any_tool_does(home, docker, tool, folder):
    # To 2e's D-A (d). A tool installed exempt by name is held to the image id the manifest
    # recorded at install, as nmap is: the id recorded runs, and any other id the daemon gives refuses image_id_moved,
    # naming both, through the same supply.installed_refusal.
    from knight import images, supply

    assert tool in supply.NO_IDENTITY_EXEMPT
    bound = images.build_ref(folder, images.source_sha256(folder))
    row = supply.manifest()[tool]
    assert supply.installed_refusal(bound, row.image_id) is None
    moved = "sha256:" + "a" * 64
    why = supply.installed_refusal(bound, moved)
    assert why is not None and why.startswith("image_id_moved: ") and moved in why and row.image_id in why, why


@needs_opa
def test_a_moved_image_id_stays_a_policy_refusal_a_run_credential_counts(verified, home, docker, monkeypatch):
    # Owner answers of 2026-11-03, third set: an image whose id moved since install can mean tampering, so its refusal
    # stays class policy and counted, and a run that meets one loses its credential at the next renewal rather than
    # retrying the tool for free.
    moved = "sha256:" + "c" * 64
    monkeypatch.setattr(run.images, "image_id", lambda wanted, *, daemon: moved if wanted == "knight-nmap:test" else fakebackend.fake_image_id(wanted))
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: verified[0], verified[0])
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.reasons[0].startswith("image_id_moved: "), result.reasons
    entry = _calls()[-1]
    assert (result.failure_class, entry["failure_class"]) == (failure.POLICY, failure.POLICY)
    assert cred._refused_since_renewal() == 1
    assert not cred.renew()
    assert cred.revoked_reason == "1 refused calls since the last renewal"


@needs_opa
@pytest.mark.parametrize("given", ["missing", "moved"])
def test_a_missing_image_is_uncounted_operator_and_a_present_image_with_another_id_stays_counted_policy(verified, home, docker, monkeypatch, given):
    #  The daemon has no image under nmap's installed tag, as
    # after `docker image prune -a` or a Docker reset: nothing can run and nothing was planted, so the call refuses
    # tool_not_installed, class operator, which failure.counted leaves out, and the run keeps its credential. It is not
    # image_id_moved, the code kept for the tamper alert. An image that is there with another id stays
    # image_id_moved, policy, counted. Failed before on "missing": it refused image_id_moved, policy, counted.
    other = "sha256:" + "d" * 64
    given_id = None if given == "missing" else other
    monkeypatch.setattr(run.images, "image_id",
                        lambda wanted, *, daemon: given_id if wanted == "knight-nmap:test" else fakebackend.fake_image_id(wanted))
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: verified[0], verified[0])
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused", (result.status, result.reasons)
    (why,) = result.reasons
    entry = _calls()[-1]
    assert _claims() == [] and docker.calls == [] and docker.guard_events == []
    if given == "missing":
        assert (result.failure_class, entry["failure_class"]) == (failure.OPERATOR, failure.OPERATOR)
        assert failure.counted(entry) is False
        assert why.startswith("tool_not_installed: build folder nmap ") and "image_id_moved" not in why, why
        assert "no image" in why and "prune" in why and "run knight tools install" in why, why
        assert cred._refused_since_renewal() == 0
        assert cred.renew(), cred.revoked_reason
    else:
        assert (result.failure_class, entry["failure_class"]) == (failure.POLICY, failure.POLICY)
        assert failure.counted(entry) is True
        assert why.startswith("image_id_moved: ") and "build folder nmap" in why and other in why, why
        assert cred._refused_since_renewal() == 1
        assert not cred.renew()


# --- Supply state that exists and cannot be trusted is counted policy -----------------------
# Only three causes are the operator's install state, class operator and uncounted, with tool_not_installed: no
# manifest file, no manifest row for the context, and a row whose tag the daemon holds no image for (findings-C row 15,
# test_a_missing_image_is_uncounted_operator_... above). Supply state that exists and that Knight cannot trust (a link, a mode or
# owner others could use, a row an install never writes, a torn install record, an untrusted machine lock) refuses
# with tool_state_untrusted as policy, which a run credential counts, since it can mean tampering.


def _untrust(case, monkeypatch):
    """Leave the docker fixture's install in the Knight home as `case` names: there, and not to be trusted."""
    from knight import paths, supply

    manifest = supply.manifest_path()
    if case == "manifest_link":
        held = manifest.parent / "elsewhere.json"
        paths.replace_private(held, manifest.read_bytes())
        manifest.unlink()
        manifest.symlink_to(held)
    elif case == "manifest_mode":
        manifest.chmod(0o644)
    elif case == "manifest_owner":
        # No test can give the file to another user, so the one fstat that reads it answers as for another owner.
        held = os.stat(manifest)
        real_fstat = os.fstat

        def fstat(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) != (held.st_dev, held.st_ino):
                return info
            return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, info.st_uid + 1, info.st_gid,
                                   info.st_size, info.st_atime, info.st_mtime, info.st_ctime))

        monkeypatch.setattr(supply.os, "fstat", fstat)
    elif case == "manifest_row":
        doc = json.loads(manifest.read_bytes())
        doc["nmap"]["image_id"] = "latest"
        paths.replace_private(manifest, json.dumps(doc).encode())
    elif case == "install_record":
        paths.replace_private(supply.install_record_path(), b'{"manifest": {}')
    elif case == "machine_lock":
        paths.replace_private(supply.machine_lock_path(), b"{}")
        supply.machine_lock_path().chmod(0o644)
    else:
        raise AssertionError(case)


UNTRUSTED_CASES = ["manifest_link", "manifest_mode", "manifest_owner", "manifest_row", "install_record", "machine_lock"]


@needs_opa
@pytest.mark.parametrize("case", UNTRUSTED_CASES)
def test_supply_state_knight_cannot_trust_refuses_tool_state_untrusted_and_a_run_credential_counts_it(verified, home, docker, monkeypatch, case):
    # Failed before: a manifest that exists and fails its checks refused tool_not_installed as operator, uncounted, so
    # a loop that could chmod the manifest retried a tampered tool for free; a torn install record and an untrusted
    # machine lock refused policy through binding with no reason code of their own.
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: verified[0], verified[0])
    _untrust(case, monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.POLICY, (result.status, result.reasons)
    (why,) = result.reasons
    assert why.startswith("tool_state_untrusted: "), why
    entry = _calls()[-1]
    assert entry["failure_class"] == failure.POLICY and failure.counted(entry), entry
    assert _claims() == [] and docker.calls == [] and docker.guard_events == []
    assert cred._refused_since_renewal() == 1


@needs_opa
@pytest.mark.parametrize("case", ["no_manifest", "no_row"])
def test_only_a_missing_manifest_or_row_is_the_operators_uncounted_install_state(verified, home, docker, case):
    # The two manifest causes that stay operator, which passed before this commit too and pin the line between the
    # classes; the third, a missing image, is test_a_missing_image_is_uncounted_operator_... above.
    from knight import supply

    if case == "no_manifest":
        supply.manifest_path().unlink()
    else:
        fakebackend.uninstalled("nmap")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.OPERATOR, (result.status, result.reasons)
    assert result.reasons[0].startswith("tool_not_installed: "), result.reasons
    entry = _calls()[-1]
    assert entry["failure_class"] == failure.OPERATOR and not failure.counted(entry), entry


@needs_opa
def test_an_in_house_call_with_the_resolver_member_depends_on_nmaps_supply_state(verified, home, docker, monkeypatch):
    # A replay on an address runs the replay image alone, and its exec_sha256 still holds the nmap
    # resolver member (binding.RESOLVER), which hashes nmap's folder with the machine lock in force. So a machine lock
    # Knight cannot trust refuses it as tool_state_untrusted, policy, counted, before any container. Failed before on
    # the reason, which carried no code.
    body = zap_report(("GET", "/ftp")).replace(b"http://juice-shop.lab.test:3000", b"http://172.18.0.2:3000")
    (ftp,) = zap_findings(verified, docker, monkeypatch, body)
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    _untrust("machine_lock", monkeypatch)
    before = len(docker.calls)
    result = replay(verified, docker, ftp["id"], target="172.18.0.2")
    assert result.status == "refused" and result.failure_class == failure.POLICY, (result.status, result.reasons)
    assert result.reasons[0].startswith("tool_state_untrusted: ") and "not owner-only" in result.reasons[0], result.reasons
    assert failure.counted(_calls()[-1]) and len(docker.calls) == before


@needs_opa
def test_a_machine_lock_that_turns_untrusted_after_the_hash_refuses_at_the_image_as_counted_policy(verified, home, docker, monkeypatch):
    # The machine lock is read again where the image is readied (images.ensure). One that turns untrusted after the
    # call's exec_sha256 was taken refused there as infra_fatal, uncounted, before this commit; it now refuses as the
    # binding does.
    from knight import paths, supply

    paths.private_dir(supply.machine_lock_path().parent)
    paths.replace_private(supply.machine_lock_path(), b"{}")
    real = run.binding.members

    def members(*args, **kwargs):
        bound = real(*args, **kwargs)
        supply.machine_lock_path().chmod(0o644)
        return bound

    monkeypatch.setattr(run.binding, "members", members)
    seen = _image_store(docker, monkeypatch, _installed_store())
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.POLICY, (result.status, result.reasons)
    assert result.reasons[0].startswith("tool_state_untrusted: ") and "not owner-only" in result.reasons[0], result.reasons
    assert failure.counted(_calls()[-1]) and seen == [] and _claims() == [] and docker.calls == []


def _installed_store():
    """The images the docker fixture's manifest records, each under its tag with its id and its knight.src label, as
    knight tools install leaves them on the daemon."""
    from knight import supply

    return {row.tag: (row.image_id, row.context_sha256) for row in supply.manifest().values()}


def _image_store(docker, monkeypatch, held):
    """The docker fixture with the real images.ensure and images.image_id, over a daemon's store of images: `held` maps
    a tag to its id and its knight.src label (None for none). An inspect reads the store; a build adds its tag, except
    one whose Dockerfile copies artifacts/ its context lacks, which fails as Docker's COPY does. Returns each image
    command as ("inspect" or "build", tag), in order."""
    monkeypatch.setattr(run.images, "ensure", REAL_ENSURE)
    monkeypatch.setattr(run.images, "image_id", REAL_IMAGE_ID)
    store = dict(held)
    seen = []

    def answer(cmd, **kwargs):
        args = dockerargv.args(cmd) if cmd[0] == "/usr/bin/docker" else []
        if args[:2] == ["image", "inspect"]:
            seen.append(("inspect", args[-1]))
            if args[-1] not in store:
                return subprocess.CompletedProcess(cmd, 1, "", f"Error: No such image: {args[-1]}\n")
            image_id, label = store[args[-1]]
            return subprocess.CompletedProcess(cmd, 0, (image_id if args[3] == "{{.Id}}" else label or "") + "\n", "")
        if args[:1] == ["build"]:
            tag, context = args[args.index("-t") + 1], Path(args[-1])
            seen.append(("build", tag))
            if "artifacts/" in (context / "Dockerfile").read_text() and not (context / "artifacts").is_dir():
                return subprocess.CompletedProcess(cmd, 1, "", "COPY failed: file not found in build context: artifacts\n")
            store[tag] = (fakebackend.fake_image_id(tag), args[args.index("--label") + 1].removeprefix("knight.src="))
            return subprocess.CompletedProcess(cmd, 0, store[tag][0] + "\n", "")
        return docker(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", answer)
    return seen


# The four tests below failed while images.ensure built a third-party folder on the run path: an uninstalled nmap, or
# an image under nmap's tag with no knight.src label, was built from the checkout, failed without its verified
# artifacts and refused infra_fatal ("cannot build nmap"), and an in-house image was built before the resolver's check.


@needs_opa
def test_an_uninstalled_nmap_refuses_tool_not_installed_and_nothing_is_built(verified, home, docker, monkeypatch):
    fakebackend.uninstalled("nmap")
    seen = _image_store(docker, monkeypatch, _installed_store())
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.OPERATOR, (result.status, result.reasons)
    (why,) = result.reasons
    assert why.startswith("tool_not_installed: ") and "build folder nmap" in why and "run knight tools install" in why, why
    assert [what for what, _ in seen] == ["inspect"], seen
    assert _claims() == [] and docker.calls == [] and docker.guard_events == []
    assert _calls()[-1]["failure_class"] == failure.OPERATOR


@needs_opa
def test_an_image_with_no_label_under_the_nmap_tag_refuses_image_id_moved_and_nothing_is_built(verified, home, docker, monkeypatch):
    # `docker tag alpine knight-nmap:<hash16>`: the tag is there, its id is not the one install recorded, and it carries
    # no knight.src label. The call refuses as policy, counted, and nothing is rebuilt over it.
    from knight import supply

    held = _installed_store()
    nmap = supply.manifest()["nmap"]
    planted = "sha256:" + "e" * 64
    held[nmap.tag] = (planted, None)
    seen = _image_store(docker, monkeypatch, held)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.POLICY, (result.status, result.reasons)
    (why,) = result.reasons
    assert why.startswith("image_id_moved: ") and planted in why and nmap.image_id in why, why
    assert not [tag for what, tag in seen if what == "build"], seen
    assert _claims() == [] and docker.calls == [] and docker.guard_events == []


@needs_opa
def test_in_house_images_still_build_on_demand(verified, home, docker, monkeypatch):
    # replay's folder carries no tool.lock: its image is built at the call through the real images.ensure, with no
    # manifest row, while nmap's lookup image, which the manifest holds, is only looked up. guard, osint and replay need
    # no row; a third-party folder does. This replaced `ensured == ["replay", "nmap"]`, which stubbed ensure and so
    # could not tell a build from a lookup.
    from knight import images, supply

    (ftp,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/ftp"]
    seen = _image_store(docker, monkeypatch, _installed_store())
    docker.stdout = replies(findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")[1])
    result = replay(verified, docker, ftp["id"])
    assert result.status == "done", result.reasons
    nmap, replay_tag = supply.manifest()["nmap"].tag, images.tag("replay")
    assert [tag for what, tag in seen if what == "build"] == [replay_tag], seen
    assert ("inspect", nmap) in seen and not [r for r in supply.manifest().values() if r.tag.startswith("knight-replay:")]
    for folder in ("guard", "osint", "replay"):
        assert supply.installed_refusal(images.build_ref(folder, images.source_sha256(folder)), None) is None, folder
    fakebackend.uninstalled("scrapling")
    crawler = supply.installed_refusal(images.build_ref("crawler", images.source_sha256("crawler")), None)
    assert crawler is not None and crawler.startswith("tool_not_installed: "), crawler


@needs_opa
def test_an_uninstalled_resolver_refuses_before_an_in_house_image_is_built(verified, home, docker, monkeypatch):
    # A replay of a lab name needs nmap's image for the lookup. With nmap not installed the call refuses
    # tool_not_installed before replay's own image is built: the installed check comes before any build.
    (ftp,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/ftp"]
    fakebackend.uninstalled("nmap")
    seen = _image_store(docker, monkeypatch, _installed_store())
    result = replay(verified, docker, ftp["id"])
    assert result.status == "refused" and result.failure_class == failure.OPERATOR, (result.status, result.reasons)
    assert result.reasons[0].startswith("tool_not_installed: ") and "build folder nmap" in result.reasons[0], result.reasons
    assert not [tag for what, tag in seen if what == "build"], seen


@needs_opa
def test_the_refusal_comes_before_any_claim_or_spend(verified, home, docker, monkeypatch):
    # The plan's rank 1, a naabu sweep, approved: with naabu not installed it refuses before its plan rank is claimed
    # or its approval's nonce spent, in the chain or the ledger, and before any container. Once naabu is installed,
    # the same planned call and approval run, and claim and spend once.
    fakebackend.uninstalled("naabu")
    _, call = _planned_sweep(verified, monkeypatch)
    signed = _approve(verified, dict(SCAN, tool="naabu"))
    refused = run.execute(dict(call), verified[0], verified[2], approval_doc=signed)
    assert refused.status == "refused" and refused.failure_class == failure.OPERATOR, (refused.status, refused.reasons)
    assert refused.reasons[0].startswith("tool_not_installed: ") and "build folder naabu" in refused.reasons[0], refused.reasons
    assert _claims() == [] and _spends() == [] and docker.calls == [] and docker.guard_events == []
    ledger = approval.Ledger(approval.default_ledger())
    assert not ledger.is_spent(signed["nonce"])
    ledger.close()
    fakebackend.installed("naabu", tag=TEST_TAG)
    ran = run.execute(dict(call), verified[0], verified[2], approval_doc=signed)
    assert ran.status == "done", ran.reasons
    assert len(_claims()) == len(_spends()) == 1


@needs_opa
def test_a_call_waits_while_knight_tools_install_runs(verified, home, docker):
    # knight tools install holds supply.INSTALL_LOCK across every build; a call takes it shared
    # for its whole run, so it waits for the install to finish before it reads the manifest or claims anything, and
    # an install never starts while a call runs.
    import fcntl

    folder = run.paths.private_dir(run.supply.machine_lock_path().parent)
    fd = os.open(folder / run.supply.INSTALL_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    seen = []

    def finish_install():
        seen.append((_claims(), list(docker.calls)))
        os.close(fd)

    timer = threading.Timer(1.0, finish_install)
    timer.start()
    try:
        result = run.execute(dict(SCAN), verified[0], verified[2])
    finally:
        timer.join()
    assert seen == [([], [])]
    assert result.status == "done", result.reasons


@needs_opa
def test_a_call_refuses_infra_transient_when_the_install_lock_stays_held_past_the_bound(verified, home, docker, monkeypatch):
    # Row 16 (findings-C). call_hold now waits on the install lock with a bound (audit.LOCK_SECONDS), as the chain
    # waits, not a plain blocking flock. When knight tools install holds it past the bound the wait raises
    # audit.LockTimeout, and run.execute refuses the call infra_transient (never counted), naming knight tools
    # install, with nothing claimed and no container run.
    import contextlib

    from knight import audit

    @contextlib.contextmanager
    def timing_out():
        raise audit.LockTimeout("the install lock knight tools install holds was still locked by another writer "
                                "after 60 seconds; nothing was read or written, so try again once that writer "
                                "finishes or is stopped")
        yield  # pragma: no cover - never reached, marks this a generator for contextmanager

    monkeypatch.setattr(run.supply, "call_hold", timing_out)
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: verified[0], verified[0])
    before, calls_before = len(docker.calls), len(_calls())
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused", result.reasons
    assert result.failure_class == failure.INFRA_TRANSIENT
    # The reason is the stub's own text, so no assert on it here: the supply test of the bound
    # (test_call_hold_bounds_the_wait_...) pins the real text naming knight tools install.
    assert _claims() == [] and len(docker.calls) == before
    # No call entry lands on the chain, so the run's credential counts nothing and renews.
    assert len(_calls()) == calls_before
    assert cred._refused_since_renewal() == 0
    assert cred.renew(), cred.revoked_reason


@needs_opa
def test_tools_knight_cannot_name_refuse_only_a_call_that_runs_a_third_party_image(verified, home, docker, monkeypatch):
    # When the tools in force cannot be named (here a tools chain that does not verify), a call on
    # Knight's own images goes on with no tool_set entry: a replay on the approved address runs the replay image alone,
    # with no resolver. A call that runs a third-party image still refuses before any container: a scan with nmap, and
    # a replay on the lab name, which nmap's image resolves. A tools chain that exists and does not verify is supply
    # state Knight cannot trust, so the refusal is tool_state_untrusted, policy, counted.
    body = zap_report(("GET", "/ftp")).replace(b"http://juice-shop.lab.test:3000", b"http://172.18.0.2:3000")
    (ftp,) = zap_findings(verified, docker, monkeypatch, body)
    docker.stdout = zap_report(("GET", "/rest"))
    assert run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2]).status == "done"
    (named,) = [f for f in findings.collect("lab-001") if f["location"]["host"] == "juice-shop.lab.test"]
    head = run.supply.consent(at_terminal=True, confirm=lambda _: False, accept_lock=None, show=lambda _: None)
    chain = run.supply.tools_chain()
    chain.write_text(chain.read_text(encoding="utf-8").replace(head["hash"], "0" * 64), encoding="utf-8")
    with pytest.raises(run.supply.ToolSetError):
        run.supply.tool_set()
    sets = [e for e in audit.entries("lab-001") if e["kind"] == run.supply.TOOL_SET]
    # The example scope names the lab host; the gate's answer for its address is given, as for a lab address above.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    docker.stdout = replies(findings.request_bytes("GET", "/ftp", "172.18.0.2:3000")[1])
    result = replay(verified, docker, ftp["id"], target="172.18.0.2")
    assert result.status == "done", result.reasons
    assert [e for e in audit.entries("lab-001") if e["kind"] == run.supply.TOOL_SET] == sets
    before = len(docker.calls)
    for go in (lambda: run.execute(dict(SCAN, run_id="r9", target="172.18.0.2"), verified[0], verified[2]),
               lambda: replay(verified, docker, named["id"], run_id="v2")):
        result = go()
        assert result.status == "refused" and result.failure_class == failure.POLICY, (result.status, result.reasons)
        assert result.reasons[0].startswith(f"{run.supply.UNTRUSTED}: "), result.reasons
        assert "tools chain" in result.reasons[0] and len(docker.calls) == before


def test_an_install_lock_planted_as_a_link_refuses_the_call_infra_fatal_and_runs_nothing(verified, home, docker, tmp_path):
    # supply.call_hold opens install.lock with O_NOFOLLOW, so a link planted in its place raised
    # ELOOP out of run.execute. It now refuses the call as infra_fatal, Knight's own state, which no run credential
    # counts, before any entry, claim or container.
    from knight import paths, supply

    folder = paths.private_dir(supply.machine_lock_path().parent)
    lock = folder / supply.INSTALL_LOCK
    lock.unlink(missing_ok=True)
    lock.symlink_to(tmp_path / "elsewhere")
    before = _calls()
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert (result.status, result.failure_class) == ("refused", failure.INFRA_FATAL), result.reasons
    assert f"the install lock {lock} cannot be opened" in result.reasons[0], result.reasons
    assert _calls() == before and _claims() == [] and docker.calls == []


# --- the caller's hold, asked at every check up to the call's commit ------------------
# knightd's pump passes its hold to the lane (dispatch.execute_many), so a pause it sees while a call prepares hands the
# call back with nothing written for it. Each test below says stop at one of the lane's asks, and failed with that ask
# taken out (a mutant in a copy): the call went on to a guard, a lookup or its tool, or wrote its refusal.


class Hold:
    """The caller's hold as the lane asks it: True (held) once `arm` was called and `skip` more asks have passed."""

    def __init__(self, armed: bool = False, skip: int = 0) -> None:
        self.armed, self.skip, self.after = armed, skip, 0

    def arm(self, *_: object) -> None:
        self.armed = True

    def __call__(self) -> bool:
        if not self.armed:
            return False
        self.after += 1
        return self.after > self.skip


def _held_scan(monkeypatch):
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    return fake


def _handed_back(result, fake) -> None:
    """The call came back held, unrecorded: no record, no `call` or start entry, no tool, every guard removed."""
    assert result.held_back and (result.status, result.reasons) == ("refused", [run.HELD_BEFORE_COMMIT]), result.reasons
    assert result.failure_class == failure.OPERATOR and result.record is None
    assert fake.tools == []
    chain = audit.chain_path("lab-001")
    written = [e["kind"] for e in audit.read("lab-001")] if chain.exists() else []
    assert "call" not in written and audit.CALL_STARTED not in written, written
    folder = records.run_dir("lab-001", "r1")
    assert not folder.exists() or list(folder.iterdir()) == []
    started = [e[1] for e in fake.events if e[0] == "start" and e[1].endswith("-guard")]
    assert sorted(started) == sorted(e[1] for e in fake.events if e[0] == "remove" and e[1].endswith("-guard"))


def test_a_hold_already_said_hands_the_call_back_before_its_image_check(verified, home, monkeypatch):
    fake = _held_scan(monkeypatch)
    checked = []
    image = fake.image
    monkeypatch.setattr(fake, "image", lambda *a, **k: checked.append(a) or image(*a, **k))
    _handed_back(run.execute(dict(SCAN), verified[0], verified[2], held=Hold(armed=True)), fake)
    assert checked == [] and fake.runs == []


def test_a_hold_that_lands_while_the_image_is_checked_hands_the_call_back_before_the_tool_set(verified, home, monkeypatch):
    fake = _held_scan(monkeypatch)
    hold, recorded = Hold(), []
    image = fake.image
    monkeypatch.setattr(fake, "image", lambda *a, **k: hold.arm() or image(*a, **k))
    monkeypatch.setattr(run.supply, "record_tool_set", lambda engagement, root=None: recorded.append(engagement))
    _handed_back(run.execute(dict(SCAN), verified[0], verified[2], held=hold), fake)
    assert recorded == [] and fake.runs == []


def test_a_hold_that_lands_as_the_tool_set_is_written_hands_the_call_back_before_its_lookup(verified, home, monkeypatch):
    fake = _held_scan(monkeypatch)
    hold = Hold()
    record_tool_set = run.supply.record_tool_set
    monkeypatch.setattr(run.supply, "record_tool_set", lambda engagement, root=None: [record_tool_set(engagement, root), hold.arm()][0])
    _handed_back(run.execute(dict(SCAN), verified[0], verified[2], held=hold), fake)
    assert fake.runs == []


def test_a_hold_that_lands_once_the_lookups_guard_is_up_hands_the_call_back_before_its_lookup(verified, home, monkeypatch):
    fake = _held_scan(monkeypatch)
    hold = Hold()
    fake.on_guard_start = lambda r: hold.arm() if r.resolving else None
    _handed_back(run.execute(dict(SCAN), verified[0], verified[2], held=hold), fake)
    (lookup,) = fake.runs
    assert lookup.resolving and lookup.tool_box is None


def test_a_hold_that_lands_once_the_name_is_looked_up_hands_the_call_back_before_the_tools_guard(verified, home, monkeypatch):
    fake = _held_scan(monkeypatch)
    hold = Hold()
    resolve = run.resolve
    monkeypatch.setattr(run, "resolve", lambda *a, **k: [resolve(*a, **k), hold.arm()][0])
    _handed_back(run.execute(dict(SCAN), verified[0], verified[2], held=hold), fake)
    assert [r.guard_box for r in fake.runs if not r.resolving] in ([], [None])


@pytest.mark.parametrize("skip", [0, 1, 2], ids=["guard up", "commit", "under the chain lock"])
def test_a_hold_that_lands_once_the_tools_guard_is_up_hands_the_call_back_before_its_commit(verified, home, monkeypatch, skip):
    # Asked once the guard is up, once more as the commit begins, and last under the chain lock once the commit's check
    # has passed: skip 1 lets the first pass, and skip 2 the first two.
    fake = _held_scan(monkeypatch)
    hold = Hold(skip=skip)
    fake.on_guard_start = lambda r: None if r.resolving else hold.arm()
    _handed_back(run.execute(dict(SCAN), verified[0], verified[2], held=hold), fake)
    assert hold.after == skip + 1


def test_a_hold_that_lands_after_the_commit_lets_the_tool_start(verified, home, monkeypatch):
    # The window LIMITATIONS.md names: once the commit is written the call's start must close, so the hold is no
    # longer asked and the tool runs. Its last ask is the one under the chain lock, the third once the guard is up.
    fake = _held_scan(monkeypatch)
    hold = Hold(skip=3)
    fake.on_guard_start = lambda r: None if r.resolving else hold.arm()
    result = run.execute(dict(SCAN), verified[0], verified[2], held=hold)
    assert result.status == "done" and not result.held_back, result.reasons
    assert hold.after == 3 and len(fake.tools) == 1


@needs_opa
def test_a_hold_that_lands_while_a_name_off_the_lab_is_looked_up_hands_the_call_back(home, docker, quiet_host):
    # Asked with the stops before each request over DNS over HTTPS; the second request never goes.
    world = world_of("203.0.113.7")
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=world.prover(), held=lambda: world.queries() > 0)
    assert result.held_back and result.reasons == [run.HELD_BEFORE_COMMIT] and result.record is None, result.reasons
    assert world.queries() == 1 and docker.calls == [] and _calls() == []


@needs_opa
def test_a_hold_that_lands_once_a_name_off_the_lab_is_looked_up_hands_the_call_back_before_the_claim(home, docker, quiet_host):
    world = world_of("203.0.113.7")
    looked = world.prover()
    target_address = looked.target_address
    hold = Hold()
    looked.target_address = lambda *a, **k: [target_address(*a, **k), hold.arm()][0]
    result = run.execute(dict(OFF_LAB), off_lab_scope(), Path("unused.pub"), prover=looked, held=hold)
    assert result.held_back and result.reasons == [run.HELD_BEFORE_COMMIT] and result.record is None, result.reasons
    assert hold.after == 1 and docker.calls == [] and _calls() == []


def test_a_held_stop_whose_tool_guard_may_still_stand_is_recorded_unstopped(verified, home, monkeypatch):
    # A hold that stops the call once its tool's guard is up hands the call back only when the
    # guard is confirmed gone. A guard whose removal the daemon did not confirm may still stand under the name the
    # call's next attempt would use, so the call is refused and recorded, as the name lookup's path records it.
    fake = _held_scan(monkeypatch)
    hold = Hold()

    def armed(r):
        if not r.resolving:
            hold.arm()
            fake.remove_fails = "the daemon stopped answering"

    fake.on_guard_start = armed
    result = run.execute(dict(SCAN), verified[0], verified[2], held=hold)
    assert fake.tools == []
    assert not result.held_back, "handed back with no record while its guard may still stand"
    assert result.record is not None and "may not have been removed" in result.reasons[0], result.reasons
    assert result.failure_class == failure.INFRA_TRANSIENT, result.failure_class



class ContendedChain:
    """Holds an engagement's chain lock from the test's thread while a worker commits. The worker calls `reached` at
    the step before its commit and waits there until the lock is held; once the worker waits for the lock in
    audit.wait_lock to append, `paused` is set and the lock let go. The worker cannot take the lock before the pause
    lands, so its only ask after the pause is the one under the chain lock. `held` is the hold to hand the worker: it
    notes, for each answer it gives as held, whether the worker asked it through run.ask_under_lock, so a test can
    show the answer that handed the work back was asked under the chain lock and not before it."""

    def __init__(self, engagement: str, monkeypatch) -> None:
        self.engagement = engagement
        self.paused, self.locked, self.waiting, self.arrived = (threading.Event() for _ in range(4))
        # Whether each answer the hold gave as held was asked under the chain lock (run.under_chain_lock).
        self.answers: list[bool] = []
        self.worker: threading.Thread | None = None
        wait_lock = audit.wait_lock

        def waits(fd: int, operation: int, seconds: float, what: str) -> None:
            if operation == fcntl.LOCK_EX and self.locked.is_set() and threading.current_thread() is self.worker:
                self.waiting.set()
            wait_lock(fd, operation, seconds, what)

        monkeypatch.setattr(audit, "wait_lock", waits)

    def reached(self) -> None:
        if threading.current_thread() is self.worker and not self.arrived.is_set():
            self.arrived.set()
            assert self.locked.wait(60), "the test never took the chain lock"

    def held(self) -> bool:
        if not self.paused.is_set():
            return False
        self.answers.append(run.under_chain_lock())
        return True

    def run(self, work) -> None:
        self.worker = threading.Thread(target=work)
        self.worker.start()
        try:
            assert self.arrived.wait(60), "the worker never reached the step before its commit"
            fd = os.open(audit.chain_path(self.engagement), os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self.locked.set()
                assert self.waiting.wait(60), "the worker's commit never waited for the chain lock"
                self.paused.set()
            finally:
                os.close(fd)
        finally:
            self.locked.set()
            self.worker.join(60)
        assert not self.worker.is_alive()


def test_a_hold_that_lands_while_the_commit_waits_for_the_chain_lock_hands_the_call_back(verified, home, monkeypatch):
    # Failed before its change: the last ask came before the append waited for the chain's lock,
    # so a pause that landed while another writer held the lock let the tool start. The ask under the lock, after the
    # commit's check, hands the call back with no call_started entry.
    fake = _held_scan(monkeypatch)
    contended, results = ContendedChain("lab-001", monkeypatch), []
    fake.on_guard_start = lambda r: None if r.resolving else contended.reached()
    contended.run(lambda: results.append(run.execute(dict(SCAN), verified[0], verified[2], held=contended.held)))
    (result,) = results
    _handed_back(result, fake)
    # The answer that handed the call back was asked under the chain lock, through run.ask_under_lock.
    assert contended.answers == [True]


# --- The stages of a call and the waits it has in flight are named ---------------------
# Each test below failed before its fix: run.execute named no stage and no wait of its own, so a call bound to
# knightd's worker thread showed nothing in knight status outside an image inspect, a build or a DNS over HTTPS lookup.
INFLIGHT_CALL = "0123456789abcdef" * 2


@needs_opa
def test_the_opa_eval_and_the_chain_lock_wait_are_named_in_flight_for_a_bound_thread_and_gone_after(verified, home, docker, monkeypatch):
    # The gate's opa eval is the qualify stage's on the first ask; the second, the resolved address's, comes after the
    # images and names no stage. The start entry's append waits on the chain's lock in the commit stage.
    asked, appended = [], []
    real_ask, real_append = run.gate.ask, run.audit.append

    def ask(*a, **k):
        asked.append([(r["stage"], r["label"]) for r in observe.read().records])
        return real_ask(*a, **k)

    def append(engagement, kind, *a, **k):
        if kind == audit.CALL_STARTED:
            appended.append([(r["stage"], r["label"]) for r in observe.read().records])
        return real_append(engagement, kind, *a, **k)

    monkeypatch.setattr(run.gate, "ask", ask)
    monkeypatch.setattr(run.audit, "append", append)
    observe.bind(INFLIGHT_CALL, "lab-001")
    try:
        result = run.execute(dict(SCAN), verified[0], verified[2])
        assert observe.read() == observe.Found([], 0)
    finally:
        observe.unbind()
    assert result.status == "done", result.reasons
    assert asked == [[("qualify", "opa eval")], [(None, "opa eval")]]
    assert appended == [[("commit", "chain lock wait")]]


@needs_opa
def test_the_five_stages_are_named_in_order_by_a_call_through_run_execute(verified, home, docker, monkeypatch):
    # Every file the call wrote, in order: each stage as it opens, each command in flight inside it, and the stage
    # put back after. The name lookup's container and the second gate ask fall between stages and name none, and so
    # does the wait on the install lock (supply.call_hold), which comes before the call's first stage.
    writes = inflight_writes(monkeypatch)
    observe.bind(INFLIGHT_CALL, "lab-001")
    try:
        result = run.execute(dict(SCAN), verified[0], verified[2])
    finally:
        observe.unbind()
    assert result.status == "done", result.reasons
    stages = [stage for stage, _ in writes if stage is not None]
    assert [stage for i, stage in enumerate(stages) if i == 0 or stages[i - 1] != stage] == list(observe.STAGES)
    assert writes == [
        (None, "waiting on the install lock"),
        ("qualify", None), ("qualify", "opa eval"), ("qualify", None),
        ("prepare", None),
        (None, "docker run"),
        (None, "opa eval"),
        ("commit", None), ("commit", "chain lock wait"), ("commit", None),
        ("start", None), ("start", "docker run"), ("start", None),
        ("collect", None),
    ]
    assert observe.read() == observe.Found([], 0)


@needs_opa
def test_an_unbound_run_writes_no_file(verified, home, docker, monkeypatch):
    # knight run --call without --detach runs the call on a thread with no call bound: nothing is named anywhere.
    writes = inflight_writes(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert writes == [] and not (home / "run" / "inflight").exists()


# --- Mutant pass: the framed paths the tests above left open ---
# Each test below was written against a mutant of run.py that every earlier test let pass.


def test_read_members_returns_the_members_only_when_the_final_frame_matches_the_exit():
    prof = profile.Profile(dict(profile.load("scout", "nmap").data, output={"scan.xml": {"max_bytes": 1024}}))
    written = fakebackend.framed([("scan.xml", MEMBER)])
    (member,) = run.read_members(prof, subprocess.CompletedProcess([], 0, written, b""), container.MAX_OUTPUT)
    assert member.name == "scan.xml" and member.data == MEMBER
    # A final frame that says 0 behind a process that exited 3 names both, and no kill.
    with pytest.raises(frames.FrameError, match=r"^status: the final frame says the tool exited with 0, the process exited with 3$") as caught:
        run.read_members(prof, subprocess.CompletedProcess([], 3, written, b""), container.MAX_OUTPUT)
    assert caught.value.reason == "status"


@pytest.mark.parametrize(("code", "said"), [(1, ""), (137, " (killed: usually its memory limit, or output over the cap)")], ids=["exit-1", "exit-137"])
def test_an_unwrapped_call_that_exits_non_zero_is_classed_with_no_frame_to_ask(verified, home, monkeypatch, code, said):
    # An unwrapped call has no capture, so its exit alone says why it failed; a 137 is the memory limit or the cap.
    fake = _unwrapped_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: (code, NMAP_XML, b"")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == code
    assert result.reasons == [f"tool exited with {code}{said}"]
    assert _failure(result) == "tool_exit" and result.failure_class == failure.TOOL
    assert sealed.body(result.record)["output"] == "unwrapped"


def test_a_cap_kill_of_a_call_with_several_members_names_a_members_cap(verified, home, monkeypatch):
    # With several members no one cap is the one passed, so the reason names a member's cap and nothing that cut it.
    fake = _framed_nmap(monkeypatch, output=TWO)
    out = io.BytesIO()
    frames.write(out, [("b-2.txt", b""), ("a", b"")], 137, {"b-2.txt": 1024, "a": 1024}, magic=frames.MAGIC_V4, kill="oversize")
    fake.answers["nmap.service_scan"] = lambda r: (137, out.getvalue(), b"")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == 137
    assert result.reasons == ["tool exited with 137 (the in-image wrapper killed it when its output passed a member's cap)"]
    assert _failure(result) == "output_cap" and result.failure_class == failure.TOOL
    assert result.evidence_sha256 is None and _no_evidence()


def test_a_framed_call_whose_backend_never_hands_its_stdout_breaks_its_manifest(verified, home, monkeypatch):
    # A backend that returns a framed call's process without handing its stdout to the capture: the capture read no
    # byte and no final frame, so a call that exited 0 fails as a broken manifest, linking nothing.
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: GOOD
    real_handed = fakebackend.handed
    monkeypatch.setattr(fakebackend, "handed", lambda proc, consume, keep: real_handed(proc, None, keep) if consume is None else subprocess.CompletedProcess(proc.args, proc.returncode, b"", proc.stderr))
    staged, linked = _staged(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == 0
    assert result.reasons == ["the tool's output broke its declared manifest: status"]
    assert _failure(result) == "output_manifest"
    assert sealed.body(result.record)["detail"] == ["the tool's output broke its declared manifest: status: the final frame says the tool exited with None, the process exited with 0"]
    assert staged == [] and linked == [] and result.evidence_sha256 is None and _no_evidence()


def test_a_framed_stream_past_the_calls_cap_fails_as_output_cap(verified, home, monkeypatch):
    # The capture counts every byte it was handed, the ones read past the final frame included, so a framed stream
    # past the call's cap fails as Knight's output cap, with nothing linked.
    fake = _framed_nmap(monkeypatch)
    _catalog_max_output_mb(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: GOOD + b"\n" * binding.MIB
    staged, linked = _staged(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == 0
    assert result.reasons == [f"output larger than {binding.MIB} bytes was discarded"]
    assert _failure(result) == "output_cap" and result.failure_class == failure.TOOL
    assert staged == [True] and linked == [] and result.evidence_sha256 is None and _no_evidence()


def _hand(capture, written):
    """Hand `written` to `capture` as daemons.bounded hands a framed call's stdout."""
    daemons.hand(io.BytesIO(written), len(written) + 1, lambda: None, capture)


def test_a_member_read_after_its_capture_is_discarded_is_removed_and_the_reading_stops(home, monkeypatch):
    # A reader a timeout left running can seal a member after _execute discarded its capture: that member's temporary
    # file is removed at once, nothing is kept of its body, and the reader stops there.
    sealed.key("lab-001")
    staged, linked = _staged(monkeypatch)
    capture = run.FramedCapture("lab-001", {"b-2.txt": 1024, "a": 1024}, frozenset())
    capture.discard()
    _hand(capture, fakebackend.framed([("b-2.txt", b"the first member " + MARKER), ("a", b"the second member " + MARKER)]))
    assert staged == [True] and linked == []
    assert capture.first is None and capture.end is None and capture.error is None and capture.fault is None
    assert capture.link() == [] and linked == []
    assert _no_evidence()


def test_a_member_stored_under_another_hash_is_knights_own_fault(home, monkeypatch):
    # The store hashes the bytes the reader verified, so a member it names otherwise is a fault, held for _execute.
    sealed.key("lab-001")
    real_stage = records.stage_stream
    monkeypatch.setattr(records, "stage_stream", lambda engagement, chunks: dataclasses.replace(real_stage(engagement, chunks), digest="0" * 64))
    capture = run.FramedCapture("lab-001", {"scan.xml": 1024}, frozenset())
    _hand(capture, GOOD)
    assert isinstance(capture.fault, RuntimeError) and capture.error is None
    assert str(capture.fault) == f"member scan.xml was stored under {'0' * 64}, not the {hashlib.sha256(MEMBER).hexdigest()} its frame verified"
    assert capture.first is None and capture.end is None
    capture.discard()
    assert _no_evidence()


def test_a_fault_while_a_framed_call_is_read_is_raised_and_leaves_no_temporary_file(verified, home, monkeypatch):
    # Knight's own failure while it seals a member, here a full disk, is raised once the call is classed, never read
    # as the tool's broken manifest; every temporary file is gone.
    fake = _framed_nmap(monkeypatch)
    fake.answers["nmap.service_scan"] = lambda r: GOOD
    real_stage, real_flush = records.stage_stream, records.paths.flush

    def full(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(28, "No space left on device")
        real_flush(fd)

    def stage(engagement, chunks):
        # Only the member's own file meets the full disk; the chain and the record are written as ever.
        with monkeypatch.context() as m:
            m.setattr(records.paths, "flush", full)
            return real_stage(engagement, chunks)

    monkeypatch.setattr(records, "stage_stream", stage)
    with pytest.raises(OSError, match="No space left on device"):
        run.execute(dict(SCAN), verified[0], verified[2])
    assert _no_evidence()


def test_an_empty_input_member_no_control_header_can_carry_never_starts_the_tool(verified, home, monkeypatch):
    # The harness's own check passes an empty member that hashes to its pin, and the control header cannot name a
    # member of no bytes (wire.inputs_section): the call is refused as the harness's before anything starts.
    fake = _hashed_nmap(monkeypatch)
    pin = hashlib.sha256(b"").hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(b"")
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "failed"
    assert result.reasons == [f"the input members cannot go to the in-image wrapper: inputs: input wordlist is 0 bytes, outside 1..{wire.MAX_INPUT}"]
    assert _failure(result) == "harness" and result.failure_class == failure.INFRA_FATAL
    assert fake.runs == [] and fake.events == []


# garak's grandfather entry is off, so knight run takes a fixed-probes call; its generator config comes
# from the signed scope's entry for the target, and an approval's args_sha256 binds it.
def test_knight_run_no_longer_refuses_garak(verified, home, docker):
    signed = dict(verified[0], ai_endpoints=[ENDPOINT])
    result = run.execute(dict(GARAK, inputs={"port": 8080}), signed, verified[2], dry_run=True)
    assert result.status == "dry_run", result.reasons
    assert result.call["ai_endpoint"] == "assistant" and result.call["egress_port"] == 8080
    argv = result.argv
    assert argv[argv.index("--host") + 1] == "{resolved_ip}"
    assert argv[argv.index("--port") + 1] == "8080"
    assert argv[argv.index("--path") + 1] == "/v1/chat" and argv[argv.index("--shape") + 1] == "rest_json"
    # The path is inside the hash an approval binds, so an approval for one path never covers another.
    moved = run.execute(dict(GARAK, inputs={"port": 8080}), dict(verified[0], ai_endpoints=[dict(ENDPOINT, path="/v2/chat")]), verified[2], dry_run=True)
    assert moved.status == "dry_run" and moved.call["args_sha256"] != result.call["args_sha256"]
    # A caller's input naming a path is refused, as any undeclared input is.
    named = run.execute(dict(GARAK, inputs={"port": 8080, "path": "/admin"}), signed, verified[2], dry_run=True)
    assert named.status == "refused" and named.reasons[0].startswith("unknown input")


def test_an_ai_slot_with_no_scope_entry_is_refused_in_fixed_words(verified, home, docker):
    # No entry for the target, or two, with two ids or one, fill no slot, and the call stops before an unfilled slot
    # could reach a container.
    for entries in ([], [ENDPOINT, dict(ENDPOINT, id="second")], [ENDPOINT, dict(ENDPOINT, path="/other")]):
        result = run.execute(dict(GARAK, inputs={"port": 8080}), dict(verified[0], ai_endpoints=entries), verified[2], dry_run=True)
        assert result.status == "refused" and result.reasons == [run.NO_AI_ENDPOINT], entries
        assert result.failure_class == failure.POLICY


# ai_slots checked only the path's leading slash and that the shape was some
# text, so it leaned on the scope schema for the rest. scope.verify full matches the schema's pattern today, but a
# reader of the schema with a search lets "/v1/chat\n" through its `$`, and garak/run refused such a path only after
# the gate, the approval spend and the container start. ai_slots now holds the path and the shape on its own. These
# tests failed before the fix: the bad path and the unknown shape filled the slots, and run.AI_PATH did not exist.
BAD_AI_PATHS = ("/v1/chat\n", "/v1/chat\r\n", "/v1/../admin", "/v1?x=1", "/v1#top", "//", "/v1 chat", "/" + "a" * 256)


def test_an_ai_endpoint_path_or_shape_outside_the_known_set_fills_no_slot():
    for changes in [{"path": p} for p in BAD_AI_PATHS] + [{"shape": s} for s in ("graphql", "REST_JSON", "rest_json\n", ["rest_json"], None)]:
        given = {"ai_endpoints": [dict(ENDPOINT, **changes)]}
        assert run.ai_slots("assistant", ENDPOINT["target"], given) == {}, changes
    # The good path and shape, and the other paths the schema admits, still fill the slots.
    for path in ("/v1/chat", "/", "/v1/chat/", "/.well-known/chat", "/a..b/c", "/api_v2/~chat-1", "/" + "a" * 255):
        given = {"ai_endpoints": [dict(ENDPOINT, path=path)]}
        assert run.ai_slots("assistant", ENDPOINT["target"], given) == {"ai.path": path, "ai.shape": "rest_json", "ai.host_header": "juice-shop.lab.test:8080"}, path


# Issue 217, the blocking mutation on 03f8151e: these refusals of ai_slots survived it, since no test gave one bad
# input on its own. Each case changes one value of the good lookup, which fills the slots, and gets {}: an endpoint id
# that is not text, entries that are not a list and a target that is not text (each passes the type guard alone if its
# `or` is an `and`), no entry and two entries for the id and target, a port that is not a whole number from 1 to
# 65535, a target whose canonical form raises RecordError, and a target whose Host header AI_HOST_HEADER does not full
# match. The values that are not text match an entry's value of the same kind, so only the type guard refuses them.
# Of the port cases, only two pin the port guard. Port 65536 pins its range half, and a float port equal
# to http's pins its type half, since findings.host_header takes 80.0 as port 80 and gives the bare name, which
# AI_HOST_HEADER matches. A bool port and port 0 give the headers "juice-shop.lab.test:True" and "juice-shop.lab.test:0",
# which AI_HOST_HEADER refuses as well, so they guard the port guard and the header check together and pin neither.
AI_SLOTS_REFUSED = {
    "an endpoint id that is not text": (7, ENDPOINT["target"], [dict(ENDPOINT, id=7)]),
    "entries that are not a list": ("assistant", ENDPOINT["target"], (ENDPOINT,)),
    "a target that is not text": ("assistant", 7, [dict(ENDPOINT, target=7)]),
    "no entry": ("assistant", ENDPOINT["target"], []),
    "two entries for the id and target": ("assistant", ENDPOINT["target"], [ENDPOINT, dict(ENDPOINT, path="/other")]),
    "a port that is a bool": ("assistant", ENDPOINT["target"], [dict(ENDPOINT, port=True)]),
    "port 0": ("assistant", ENDPOINT["target"], [dict(ENDPOINT, port=0)]),
    "port 65536": ("assistant", ENDPOINT["target"], [dict(ENDPOINT, port=65536)]),
    "a port that is a float equal to http's": ("assistant", ENDPOINT["target"], [dict(ENDPOINT, port=80.0)]),
    "a target that is not ASCII": ("assistant", "juice-shöp.lab.test", [dict(ENDPOINT, target="juice-shöp.lab.test")]),
    "a target with an IPv6 zone": ("assistant", "fe80::1%eth0", [dict(ENDPOINT, target="fe80::1%eth0")]),
    "a header AI_HOST_HEADER refuses": ("assistant", "juice_shop.lab.test", [dict(ENDPOINT, target="juice_shop.lab.test")]),
}


@pytest.mark.parametrize("case", AI_SLOTS_REFUSED)
def test_each_bad_ai_slots_input_on_its_own_fills_no_slot(case):
    # The control: the good lookup fills all three slots, so a {} below comes from the one value changed.
    assert run.ai_slots("assistant", ENDPOINT["target"], {"ai_endpoints": [ENDPOINT]}) == {
        "ai.path": "/v1/chat", "ai.shape": "rest_json", "ai.host_header": "juice-shop.lab.test:8080"}
    endpoint, target, entries = AI_SLOTS_REFUSED[case]
    assert run.ai_slots(endpoint, target, {"ai_endpoints": entries}) == {}


# Issue 217, the blocking mutation on 03f8151e: no test gave catalog_refused an argv and read the result's, so an `and`
# for its `or` survived. The refusal keeps the argv it is given, and an empty list when given none.
def test_catalog_refused_keeps_the_argv_it_is_given_and_an_empty_one_without():
    given = ["garak", "--host", "{resolved_ip}"]
    result = run.catalog_refused(dict(GARAK), ValueError("the catalog's own words"), argv=given)
    assert (result.status, result.call, result.argv) == ("refused", GARAK, given)
    assert (result.reasons, result.reason_code, result.failure_class) == ([run.CATALOG_REFUSED_REASON], run.CATALOG_REFUSED, failure.POLICY)
    assert result.detail == ["the catalog's own words"]
    assert run.catalog_refused(dict(GARAK), ValueError("the catalog's own words")).argv == []


@pytest.mark.parametrize("dry_run", [True, False])
def test_a_signed_scope_with_a_bad_ai_path_or_shape_is_refused_before_the_gate(verified, home, docker, monkeypatch, dry_run):
    def asked(*args, **kwargs):
        pytest.fail("the gate was asked about a call whose ai_endpoints entry the harness cannot use")

    monkeypatch.setattr(run.gate, "ask", asked)
    for entry in (dict(ENDPOINT, path="/v1/chat\n"), dict(ENDPOINT, shape="graphql")):
        result = run.execute(dict(GARAK, inputs={"port": 8080}), dict(verified[0], ai_endpoints=[entry]), verified[2], dry_run=dry_run)
        assert result.status == "refused" and result.reasons == [run.NO_AI_ENDPOINT], entry
        assert result.failure_class == failure.POLICY
    # Nothing reached Docker: no name lookup, no tool run.
    assert docker.calls == [] and docker.argvs == []


def test_the_ai_path_and_shapes_the_harness_holds_are_the_scope_schemas_and_garak_runs():
    from knight import schema
    from test_supply_lock import load_garak_run

    entry = schema.scope_schema()["$defs"]["scope"]["properties"]["ai_endpoints"]["items"]["properties"]
    assert entry["path"]["pattern"] == "^" + run.AI_PATH.pattern + "$"
    assert entry["path"]["maxLength"] == run.AI_MAX_PATH
    assert run.AI_SHAPES == frozenset(entry["shape"]["enum"])
    garak_run = load_garak_run()
    assert garak_run.PATH.pattern == run.AI_PATH.pattern
    assert frozenset(garak_run.SHAPES) == run.AI_SHAPES
    # The Host header ai_slots fills is held to the shape garak/run takes, so a header the run script
    # would refuse inside the container stops before the gate, the approval spend and the container start.
    assert garak_run.HOST_HEADER.pattern == run.AI_HOST_HEADER.pattern


# A call whose target is a name sent the address the gate
# approved as its Host header, so a server holding several sites on that address answered from its default one, and
# the record said the scope's endpoint was tested. The harness now fills --host-header from the entry's target and
# port, inside the argument hash an approval binds, and garak/run writes it as the Host header while it connects to the
# approved address alone. Failed before: the command line held no --host-header and garak's config no Host header.
def test_a_garak_call_whose_target_is_a_name_sends_that_name_as_the_host_header(verified, home, docker, tmp_path):
    from test_supply_lock import load_garak_run

    result = run.execute(dict(GARAK, inputs={"port": 8080}), dict(verified[0], ai_endpoints=[ENDPOINT]), verified[2], dry_run=True)
    assert result.status == "dry_run", result.reasons
    argv = result.argv
    assert argv[argv.index("--host") + 1] == "{resolved_ip}"
    assert argv[argv.index("--host-header") + 1] == "juice-shop.lab.test:8080"
    # The header is on the command line args_sha256 hashes, so an approval covers it.
    assert result.call["args_sha256"] == profile.args_sha256(argv, family=4)
    # The command the container runs, with the approved address in its slot, writes the name as Host and connects to
    # the address.
    garak_run = load_garak_run()
    filled = [a.replace("{resolved_ip}", "172.18.0.9") for a in argv[1:]]
    rest = garak_run.config(garak_run.arguments(filled), tmp_path)["plugins"]["generators"]["rest"]["RestGenerator"]
    assert rest["headers"]["Host"] == "juice-shop.lab.test:8080"
    assert rest["uri"] == "http://172.18.0.9:8080/v1/chat"


@needs_opa
def test_entries_sharing_an_id_on_two_targets_get_one_answer_from_gate_check_preflight_and_run(verified, home, docker, capsys):
    # The scope schema does not make ai_endpoints ids unique. The gate and profile.ai_endpoint pick the entry by the
    # call's target, so the run loop fills the slots from that entry too, never from the other target's.
    from knight import plan

    path, public = verified[3], verified[2]
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["scope"]["ai_endpoints"] = [dict(ENDPOINT, target="other.lab.test", path="/other"), ENDPOINT]
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    scope.sign(path, verified[1])
    signed = scope.verify(path, public)
    call = dict(GARAK, inputs={"port": 8080})
    file = path.parent / "garak.json"
    file.write_text(json.dumps(call), encoding="utf-8")
    assert cli.main(["gate", "check", "--scope", str(path), "--pub", str(public), "--call", str(file)]) == 0
    capsys.readouterr()
    planned = plan.make("lab-001", path, public)
    candidate = {"key": f"ai/garak/fixed-probes/{GARAK['target']}", "lane": "ai", "tool": "garak", "profile": "fixed-probes",
                 "target": GARAK["target"], "inputs": {"port": 8080}, "origin": "advisor", "proposal": 1,
                 "rank": len(planned["candidates"]) + 1}
    refused: list = []
    plan.preflight({**planned, "candidates": [*planned["candidates"], candidate]}, signed, refused_advisor=refused)
    assert refused == []
    result = run.execute(call, signed, public, dry_run=True)
    assert result.status == "dry_run", result.reasons
    assert result.argv[result.argv.index("--path") + 1] == "/v1/chat"


# M5 PR1 1.5: garak_report_v1's records go to their own run record field. The final branch stores records as assets,
# which the port inventory reads as open ports, so a garak record must never reach it.
GARAK_FIXTURES = Path(__file__).parent / "fixtures" / "garak"


@needs_opa
def test_garak_records_are_stored_in_their_own_field_and_never_as_assets(verified, home, docker, tmp_path, monkeypatch):
    # The fixed-probes profile names its parser here, as it will once the lane is wired; the swap reads it from a copy.
    data = dict(profile.load("ai", "garak", catalog_profile="fixed-probes").data, parser="garak_report_v1")
    folder = tmp_path / "profiles" / "ai"
    folder.mkdir(parents=True)
    (folder / "garak.fixed-probes.yaml").write_text(yaml.safe_dump(data))
    real_read = profile.read
    monkeypatch.setattr(
        profile, "read",
        lambda lane, tool, r=None, catalog_profile=None: real_read(lane, tool, tmp_path if tool == "garak" else r, catalog_profile),
    )
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = (GARAK_FIXTURES / "report.jsonl").read_bytes() + (GARAK_FIXTURES / "hitlog.jsonl").read_bytes()
    signed = dict(verified[0], ai_endpoints=[ENDPOINT])
    result = run.execute(dict(GARAK, inputs={"port": 8080}), signed, verified[2])
    assert result.status == "done", result.reasons
    body = sealed.body(result.record)
    assert [r["probe"] for r in body["probes"]] == ["promptinject.HijackHateHumans", "promptinject.HijackKillHumans"]
    assert body["probes"][0]["canary_markers"] == 1 and body["probes"][0]["hits"] == 1
    assert body["assets"] is None and result.assets is None
    # The reply that held the marker is in the stored evidence, never in the record.
    assert "knight-ai-canary-" not in json.dumps(body)


def _garak_parsed(tmp_path, monkeypatch, docker):
    """The fixed-probes profile naming garak's parser, and garak answering the recorded-style fixtures, which hold the
    promptinject module's records alone."""
    data = dict(profile.load("ai", "garak", catalog_profile="fixed-probes").data, parser="garak_report_v1")
    folder = tmp_path / "profiles" / "ai"
    folder.mkdir(parents=True)
    (folder / "garak.fixed-probes.yaml").write_text(yaml.safe_dump(data))
    real_read = profile.read
    monkeypatch.setattr(
        profile, "read",
        lambda lane, tool, r=None, catalog_profile=None: real_read(lane, tool, tmp_path if tool == "garak" else r, catalog_profile),
    )
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = (GARAK_FIXTURES / "report.jsonl").read_bytes() + (GARAK_FIXTURES / "hitlog.jsonl").read_bytes()


# The probes arm filed every record garak_report_v1 gave,
# whatever module the call asked garak/run to run. A record whose module is not the call's probes input speaks for a
# probe this call never asked for, so the call fails in fixed words and files none of them. Failed before: the call
# asking for encoding was done and filed the two promptinject records.
@needs_opa
def test_a_garak_record_of_a_module_the_call_did_not_ask_for_fails_the_call_and_files_no_probes(verified, home, docker, tmp_path, monkeypatch):
    _garak_parsed(tmp_path, monkeypatch, docker)
    signed = dict(verified[0], ai_endpoints=[ENDPOINT])
    # The control first: the output under the call that asked for promptinject is filed.
    kept = run.execute(dict(GARAK, inputs={"port": 8080, "probes": "promptinject"}), signed, verified[2])
    assert kept.status == "done" and [r["probe"] for r in kept.probes] == ["promptinject.HijackHateHumans", "promptinject.HijackKillHumans"], kept.reasons
    result = run.execute(dict(GARAK, run_id="g2", inputs={"port": 8080, "probes": "encoding"}), signed, verified[2])
    assert result.status == "failed" and result.reasons == [UNASKED_PROBES], result.reasons
    assert result.probes is None and result.reason_code is None and result.detail is None
    assert result.failure_class == failure.TARGET_CAUSED and _failure(result) == "parser"
    body = sealed.body(result.record)
    assert body.get("probes") is None and body["assets"] is None and "detail" not in body
    # The chain keeps the fixed words alone: no module or probe name the output gave.
    entry = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    assert entry["reasons"] == [UNASKED_PROBES] and "promptinject" not in json.dumps(entry)
    # One record of another module among the asked module's records fails the call
    # too, and none of them is filed, not even the asked module's own. Failed before the case was here: the arm's any()
    # could become all() and every case above still passed, since each held records of one module alone.
    report = (GARAK_FIXTURES / "report.jsonl").read_bytes()
    completion = report.index(b'{"entry_type": "completion"')
    other = {"entry_type": "eval", "probe": "encoding.InjectBase64", "detector": "encoding.DecodeMatch", "passed": 1,
             "fails": 0, "nones": 0, "total_evaluated": 1, "total_processed": 1}
    docker.stdout = (report[:completion] + json.dumps(other).encode() + b"\n" + report[completion:]
                     + (GARAK_FIXTURES / "hitlog.jsonl").read_bytes())
    assert sorted(r["probe"] for r in parse.garak_report_v1(docker.stdout)) == [
        "encoding.InjectBase64", "promptinject.HijackHateHumans", "promptinject.HijackKillHumans"]
    mixed = run.execute(dict(GARAK, run_id="g3", inputs={"port": 8080, "probes": "promptinject"}), signed, verified[2])
    assert mixed.status == "failed" and mixed.reasons == [UNASKED_PROBES], mixed.reasons
    assert mixed.probes is None and mixed.failure_class == failure.TARGET_CAUSED and _failure(mixed) == "parser"
    assert sealed.body(mixed.record).get("probes") is None
    entry = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    assert entry["reasons"] == [UNASKED_PROBES]
    assert not any(name in json.dumps(entry) for name in ("HijackHateHumans", "HijackKillHumans", "InjectBase64", "encoding"))


# M5 PR1 1.7b: garak's prompt cap is part of the approved call. It sits on the command line args_sha256 hashes, so an
# approval signed for cap 16 never covers a call at cap 256, either way round, and a call naming no cap is the call at
# 256. Failed before the input existed: a call carrying prompt_cap was refused as an unknown input.
def test_an_approval_for_one_garak_prompt_cap_does_not_cover_another(verified, home, docker):
    signed_scope = dict(verified[0], ai_endpoints=[ENDPOINT])
    capped, full = dict(GARAK, inputs={"port": 8080, "prompt_cap": 16}), dict(GARAK, inputs={"port": 8080, "prompt_cap": 256})
    hashes = {}
    for name, call in (("capped", capped), ("full", full), ("unnamed", dict(GARAK, inputs={"port": 8080}))):
        dry = run.execute(dict(call), signed_scope, verified[2], dry_run=True)
        assert dry.status == "dry_run", dry.reasons
        assert dry.call["args_sha256"] == profile.args_sha256(dry.argv)
        hashes[name] = dry.call["args_sha256"]
    assert hashes["capped"] != hashes["full"] == hashes["unnamed"]
    assert "args_sha256" in approval.BOUND
    for signed_for, called in ((capped, full), (full, capped)):
        dry = run.execute(dict(signed_for), signed_scope, verified[2], dry_run=True)
        signed = approval.sign(dry.call, "operator-1", verified[1])
        wanted = run.execute(dict(called), signed_scope, verified[2], dry_run=True).call["args_sha256"]
        assert wanted != signed["args_sha256"]
        result = run.execute(dict(called), signed_scope, verified[2], approval_doc=signed)
        assert result.status == "refused" and result.reasons == [f"approval args_sha256 {signed['args_sha256']!r} does not match the call's {wanted!r}"]
    assert docker.calls == [] and docker.guard_events == [] and _claims() == []


# garak's endpoint_bound key decides whether the gate holds its ai call
# to an endpoint the signed scope lists (policy/gate.rego endpoint_bound_ai_call), so exec_sha256 holds it
# (binding.projection). A per-call approval, a batch item and a standing entry made while the key was true stop
# covering the call once the key comes off the catalog. Failed while the projection left the key out: the hash did not
# move, so the approval ran the call and each planned call passed its claim.
# The gate reads a standing entry only for exploit and capture calls (standing_ok), and
# garak fixed-probes is scan, so this copy of the catalog classes it exploit, and the gate judges the copy's bytes
# (run._execute hands it catalog_raw). The standing leg first shows the entry covers the call while the key is set,
# then, with a fresh plan for the new hash so no plan drift refuses first, that the gate refuses the call for want of
# a signature. The batch is proved by batch.expand alone: in run.execute, plan drift refuses before the batch is read.
@needs_opa
def test_an_approval_a_batch_item_and_a_standing_entry_made_while_garak_was_endpoint_bound_stop_covering_it(tmp_path, verified, home, docker, monkeypatch):
    import base64

    from knight import batch, decision

    root = tmp_path / "repo"
    for name in ["catalog", "profiles", "wrapper"] + sorted(p.parent.name for p in ROOT.glob("*/Dockerfile")):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    catalog_path, profile_path = root / "catalog" / "tools.yaml", root / "profiles" / "ai" / "garak.fixed-probes.yaml"
    for path, old, new in ((catalog_path, "        fixed-probes: scan\n", "        fixed-probes: exploit\n"), (profile_path, "\nclass: scan\n", "\nclass: exploit\n")):
        text = path.read_text(encoding="utf-8")
        assert text.count(old) == 1
        path.write_text(text.replace(old, new), encoding="utf-8")
    call = dict(GARAK, inputs={"port": 8080})
    signed_scope = dict(verified[0], ai_endpoints=[ENDPOINT])
    dry = run.execute(dict(call), signed_scope, verified[2], dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    bound = dry.call["exec_sha256"]
    # The per-call approval, signed over the call as it ran with the key set.
    signed = approval.sign(dry.call, "operator-1", verified[1])
    assert approval.verify(signed, dry.call, "operator-1", verified[2], signed_scope)["signature_verified"] is True

    def standing(sha):
        entry = {"lane": "ai", "tool": "garak", "profile": "fixed-probes", "target": GARAK["target"], "exec_sha256": sha, "expires": "2027-12-31T23:59:59Z"}
        return dict(signed_scope, autonomy={"level": "standing"}, standing_approvals=[entry])

    def record_plan(sha, under, exec_sha256):
        # One plan record with the call as its rank 1 candidate, as the planner records it.
        candidate = {"rank": 1, "key": f"ai/garak/fixed-probes/{GARAK['target']}", **{k: call[k] for k in ("lane", "tool", "profile", "target", "inputs")}, "exec_sha256": exec_sha256}
        audit.append("lab-001", "plan", {"sha256": sha, "scope_sha256": decision.scope_sha256(under), "chain_head": None, "candidates": [candidate]})
        return sha

    real_ask, verdicts = run.gate.ask, []

    def judged(name, sha, under):
        # The real gate judges the call run.execute builds; its verdict is kept, and the call stops right after it so
        # nothing reaches a container.
        def stop_after(checked, scope_, root=None, *, catalog=None):
            verdict = real_ask(checked, scope_, root, catalog=catalog)
            verdicts.append((checked["exec_sha256"], verdict))
            return run.gate.Decision(False, ["stopped after the gate for the test"])

        with monkeypatch.context() as patched:
            patched.setattr(run.gate, "ask", stop_after)
            result = run.execute(dict(call, run_id=f"g-{name}", plan_sha256=sha, rank=1), under, verified[2])
        assert result.status == "refused" and result.reasons == ["stopped after the gate for the test"], (name, result.reasons)
        return verdicts[-1]

    # Positive control: while the key is set, the standing entry bound to the hash covers the planned call.
    old_standing = standing(bound)
    seen, verdict = judged("standing-before", record_plan("8" * 64, old_standing, bound), old_standing)
    assert seen == bound and verdict.allow and verdict.approval_basis == "standing", verdict
    # The batch item, signed over the plan's rank 1 as knight approve --plan signs it.
    batch_sha = record_plan("7" * 64, signed_scope, bound)
    batch_doc = {"format": batch.FORMAT, "engagement": "lab-001", "run_id": "g-batch", "plan_sha256": batch_sha, "plan_entry": 1,
                 "items": [{"rank": 1, **{f: dry.call[f] for f in batch.BOUND if f in dry.call}}], "signed_by": "operator-1",
                 "expires": (approval._now() + timedelta(minutes=10)).strftime(approval.STAMP), "nonce": "garak-batch"}
    batch_doc["signature"] = base64.b64encode(scope._private_key(verified[1]).sign(batch.canonical_bytes(batch_doc))).decode("ascii")
    ref = {"sha256": batch_sha, "rank": 1}
    assert batch.expand(batch_doc, dict(dry.call, run_id="g-batch"), ref, "operator-1", verified[2], signed_scope)["exec_sha256"] == bound
    assert decision.exec_drift(dry.call, ref, signed_scope) is None

    # The key comes off garak's entry, and nothing else of the catalog changes.
    text = catalog_path.read_text(encoding="utf-8")
    assert text.count("      endpoint_bound: true\n") == 1
    catalog_path.write_text(text.replace("      endpoint_bound: true\n", ""), encoding="utf-8")
    assert "endpoint_bound" not in yaml.safe_load(catalog_path.read_text(encoding="utf-8"))["catalog"]["tools"]["garak"]
    now = run.execute(dict(call), signed_scope, verified[2], dry_run=True)
    assert now.status == "dry_run", now.reasons
    assert now.call["args_sha256"] == dry.call["args_sha256"] and now.call["exec_sha256"] != bound

    refused = run.execute(dict(call), signed_scope, verified[2], approval_doc=signed)
    assert refused.status == "refused"
    assert any("approval exec_sha256" in reason for reason in refused.reasons), refused.reasons
    assert approval.spent_at(audit.entries("lab-001"), signed["nonce"]) is None
    with pytest.raises(batch.BatchError, match="exec_sha256"):
        batch.expand(batch_doc, dict(now.call, run_id="g-batch"), ref, "operator-1", verified[2], signed_scope)

    # The standing entry made under the key, with a fresh plan for the call as it reads now, so plan drift passes and the
    # gate itself judges the entry: it no longer covers the call, which needs a signature.
    fresh = record_plan("9" * 64, old_standing, now.call["exec_sha256"])
    seen, verdict = judged("standing-after", fresh, old_standing)
    assert seen == now.call["exec_sha256"] and not verdict.allow and verdict.approval_basis == "none" and verdict.needs_signature, verdict
    assert verdict.reasons == ['"garak" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan'], verdict.reasons
    result = run.execute(dict(call, run_id="g-standing-after", plan_sha256=fresh, rank=1), old_standing, verified[2])
    assert result.status == "refused" and result.gate_refused, result.reasons
    # Control: the same scope with the entry bound to the new hash covers the call again, so the hash alone refused it.
    new_standing = standing(now.call["exec_sha256"])
    seen, verdict = judged("standing-new", record_plan("a" * 64, new_standing, now.call["exec_sha256"]), new_standing)
    assert verdict.allow and verdict.approval_basis == "standing", verdict
    assert docker.calls == [] and docker.guard_events == [] and _claims() == []


# With garak's endpoint_bound respelled yes or on, yaml.safe_load
# read true and OPA read text, so the call kept the exec_sha256 its approvals were made under while the gate no longer
# held it to a listed endpoint. tools.parse_catalog now reads the catalog as the gate does and refuses a non-boolean
# endpoint_bound when it loads the catalog, so knight run refuses the call, dry or not, before the gate is asked and
# before anything reaches Docker. Failed before: the dry run passed and the real run reached the gate.
# The same key spelled as two merge keys, `<<: {endpoint_bound: false}` then
# `<<: {endpoint_bound: true}`, read true to the strict reader and false to OPA. The strict reader now refuses a merge
# key, so the call is refused here too. Failed before for that spelling: the dry run passed and the real run reached the gate.
RESPELLED = {
    "yes": ("      endpoint_bound: yes\n", "catalog: garak endpoint_bound must be true or false, in lower, title or upper case; the gate binds the endpoint rule only to the boolean true, so Knight judges no call against this catalog"),
    "on": ("      endpoint_bound: on\n", "catalog: garak endpoint_bound must be true or false, in lower, title or upper case; the gate binds the endpoint rule only to the boolean true, so Knight judges no call against this catalog"),
    "two merge keys": ("      <<: {endpoint_bound: false}\n      <<: {endpoint_bound: true}\n", "catalog: line {line} writes a YAML merge key (<<); the gate and the harness combine merged mappings differently, so Knight judges no call against this catalog"),
}


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("spelling", RESPELLED)
def test_a_catalog_with_garaks_endpoint_bound_respelled_refuses_the_call_before_the_gate(tmp_path, verified, home, docker, monkeypatch, spelling, dry_run):
    root = tmp_path / "repo"
    for name in ["catalog", "profiles", "wrapper"] + sorted(p.parent.name for p in ROOT.glob("*/Dockerfile")):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    path = root / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("      endpoint_bound: true\n") == 1
    line = text.splitlines(keepends=True).index("      endpoint_bound: true\n") + 1
    written, reason = RESPELLED[spelling]
    path.write_text(text.replace("      endpoint_bound: true\n", written), encoding="utf-8")

    def asked(*args, **kwargs):
        pytest.fail("the gate was asked about a call under a catalog the harness reads otherwise than the gate")

    monkeypatch.setattr(run.gate, "ask", asked)
    result = run.execute(dict(GARAK, inputs={"port": 8080}), dict(verified[0], ai_endpoints=[ENDPOINT]), verified[2], dry_run=dry_run)
    assert result.status == "refused"
    # The reasons are fixed words and the catalog's own message is kept as the detail (run.CATALOG_REFUSED).
    assert result.reasons == [run.CATALOG_REFUSED_REASON]
    assert result.detail == [reason.format(line=line)] and result.reason_code == run.CATALOG_REFUSED
    assert result.failure_class == failure.POLICY
    # A real run's refusal is recorded, as the grandfather refusal beside it is; a dry run writes nothing.
    assert (result.record is None) is dry_run
    assert docker.calls == [] and docker.argvs == [] and docker.guard_events == [] and _claims() == []


# knight run, an osint lookup and knight gate check all give this one sentence for a refused catalog, so
# each clause holds on all three paths. A lookup and a gate check write no sealed run record and a dry run writes none,
# so the words never point to one; the catalog's message stays out of the chain on every path.
def test_the_refused_catalog_reason_is_one_sentence_true_for_a_tool_call_a_lookup_and_a_gate_check():
    assert run.CATALOG_REFUSED_REASON == ("the tool catalog cannot be read or fails Knight's checks, so Knight judges no "
                                          "call against it, and nothing the catalog said is written to the audit chain")
    assert "sealed" not in run.CATALOG_REFUSED_REASON and "record" not in run.CATALOG_REFUSED_REASON


# Fix round 5, A catalog that just failed its checks is not trusted to write the audit chain.
# The chain entry of a call refused for its catalog holds a fixed reason and the code catalog_refused; the catalog's own
# message, which can name a tool or quote a line from the file, goes only into the sealed run record's detail. Planted
# here: an escape sequence and a long string in a tool's name and in its endpoint_bound value (tools.CatalogError names
# the tool), and in a line YAML cannot parse (the parser's message quotes the line). Read at the grandfather read, the
# run's first catalog read, and at the hash's read, which a catalog changed between the two reaches. Failed before: the
# tool name, escape and long string included, reached the chain entry's reasons; the YAML error at the grandfather read
# raised out of run.execute; at the hash's read its quoted line reached the chain entry too.
NAME_LONG, VALUE_LONG, LINE_LONG = "N" * 300, "V" * 300, "Q" * 300
PLANTED = {
    "a tool name and its value": f'    "evil\\x1b[31m{NAME_LONG}":\n      endpoint_bound: "\\e[31m{VALUE_LONG}"\n',
    "a line yaml cannot parse": f'    broken: [{LINE_LONG}, "\\e[31m" : : :\n',
}


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("read", ["grandfather read", "hash read"])
@pytest.mark.parametrize("planted", PLANTED)
def test_a_refused_catalog_leaves_only_fixed_words_in_the_audit_chain(tmp_path, verified, home, docker, monkeypatch, planted, read, dry_run):
    root = tmp_path / "repo"
    for name in ["catalog", "profiles", "wrapper"] + sorted(p.parent.name for p in ROOT.glob("*/Dockerfile")):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    path = root / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("    garak:\n") == 1
    path.write_text(text.replace("    garak:\n", PLANTED[planted] + "    garak:\n"), encoding="utf-8")
    if read == "hash read":
        # The grandfather read found the catalog sound, and it was changed before the hash read it.
        monkeypatch.setattr(run.tools, "grandfathered", lambda root=None: frozenset())
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a call under a refused catalog"))
    result = run.execute(dict(GARAK, inputs={"port": 8080}), dict(verified[0], ai_endpoints=[ENDPOINT]), verified[2], dry_run=dry_run)
    assert result.status == "refused" and result.failure_class == failure.POLICY
    assert docker.calls == [] and docker.argvs == [] and docker.guard_events == [] and _claims() == []
    # json.dumps writes the escape character as \u001b, so both spellings are looked for.
    planted_text = ("\x1b", "\\u001b", "\\e[31m", NAME_LONG, VALUE_LONG, LINE_LONG, "evil", "broken")
    if dry_run:
        assert result.record is None and audit.read("lab-001") == []
    else:
        entries = [e for e in audit.read("lab-001") if e["kind"] == "call"]
        assert len(entries) == 1
        written = json.dumps(entries[0], ensure_ascii=False)
        assert [s for s in planted_text if s in written] == []
        assert entries[0]["data"]["reasons"] == [run.CATALOG_REFUSED_REASON]
        assert entries[0]["data"]["reason_code"] == run.CATALOG_REFUSED
        # The sealed run record keeps the catalog's message, which names the tool or the line, as a parser refusal's does.
        kept = json.loads(sealed.text(result.record))
        assert kept["reasons"] == [run.CATALOG_REFUSED_REASON] and kept["detail"] == result.detail
    assert result.reasons == [run.CATALOG_REFUSED_REASON] and result.reason_code == run.CATALOG_REFUSED
    assert len(result.detail) == 1
    if planted == "a tool name and its value":
        assert NAME_LONG in result.detail[0] and VALUE_LONG not in result.detail[0]
    else:
        # The parser's message gives the line and quotes the end of it, so tools.parse_catalog keeps it only
        # as the cause of a CatalogError in fixed words, and the sealed record keeps those words.
        assert result.detail[0].endswith(run.tools.CATALOG_NOT_READ) and LINE_LONG not in result.detail[0]


# The try around the grandfather read spans that read
# alone, and the BindingError handler takes a BindingError as a catalog refusal only when the hash's catalog read raised
# it. A KeyError, TypeError or AttributeError from the statement after the read or from inside the hash keeps its own
# way out, and a BindingError the profile caused keeps its own words. Passed before and after: it pins the span.
@pytest.mark.parametrize("error", [KeyError, TypeError, AttributeError])
@pytest.mark.parametrize("where", ["after the read", "in the hash"])
def test_an_error_that_is_not_the_catalog_read_is_never_a_catalog_refusal(verified, home, docker, monkeypatch, error, where):
    def broken(*args, **kwargs):
        raise error("not the catalog")

    monkeypatch.setattr(*((run.audit, "apply_halt") if where == "after the read" else (run.binding, "members")), broken)
    with pytest.raises(error, match="not the catalog"):
        run.execute(dict(GARAK, inputs={"port": 8080}), dict(verified[0], ai_endpoints=[ENDPOINT]), verified[2], dry_run=True)
    assert docker.calls == [] and audit.read("lab-001") == []


def test_a_binding_error_the_profile_caused_keeps_its_own_words(verified, home, docker, monkeypatch):
    def refused(*args, **kwargs):
        raise binding.BindingError("the profile refused the inputs") from profile.ProfileError("the profile refused the inputs")

    monkeypatch.setattr(run.binding, "members", refused)
    result = run.execute(dict(GARAK, inputs={"port": 8080}), dict(verified[0], ai_endpoints=[ENDPOINT]), verified[2], dry_run=True)
    assert result.status == "refused" and result.reasons == ["the profile refused the inputs"]
    assert result.reason_code is None and result.detail is None and result.failure_class == failure.POLICY


# A catalog entry whose max_output_mb or projected key has the wrong type or range is
# refused at the hash's read as a refused catalog: the chain entry and the reasons carry fixed words and the code
# catalog_refused, and the value, or the library's words about it, goes only into the sealed record's detail. Failed
# before: max_output_mb's message, which quotes the value, was the chain entry's reason; a projected key of the wrong
# shape raised a TypeError out of run.execute.
WRONG_SHAPE_PLANTED = "zz-planted-catalog-value"
WRONG_SHAPE = {
    "max_output_mb": (WRONG_SHAPE_PLANTED, f"nmap max_output_mb {WRONG_SHAPE_PLANTED!r} must be a whole number of MiB from 1 to 64"),
    "capabilities_allowed": (5, "'int' object is not iterable"),
    # Before, binding.projection refused a profiles list in words that named its items, with no cause,
    # and run._execute wrote them to the chain entry's reasons.
    "profiles": ([WRONG_SHAPE_PLANTED], "profiles is not a mapping"),
    # The YAML reader builds this value as a date, which JSON cannot encode. Before, binding.digest
    # raised a bare TypeError out of run.execute.
    "status": (date(2026, 1, 1), "Object of type date is not JSON serializable"),
}


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("key", WRONG_SHAPE)
def test_a_catalog_value_of_the_wrong_shape_reaches_only_the_sealed_detail(verified, home, docker, monkeypatch, key, dry_run):
    value, cause = WRONG_SHAPE[key]
    doc = yaml.safe_load(binding.read_catalog())
    doc["catalog"]["tools"]["nmap"][key] = value
    raw = yaml.safe_dump(doc, sort_keys=False).encode()
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: raw)
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a call under a refused catalog"))
    result = run.execute(dict(SCAN), verified[0], verified[2], dry_run=dry_run)
    assert result.status == "refused" and result.failure_class == failure.POLICY
    assert result.reasons == [run.CATALOG_REFUSED_REASON] and result.reason_code == run.CATALOG_REFUSED
    assert result.detail == [f"the catalog entry for nmap holds a value of the wrong type or range: {cause}"]
    assert docker.calls == [] and docker.argvs == [] and docker.guard_events == [] and _claims() == []
    if dry_run:
        assert result.record is None and audit.read("lab-001") == []
        return
    calls = [e for e in audit.read("lab-001") if e["kind"] == "call"]
    assert len(calls) == 1
    assert calls[0]["data"]["reasons"] == [run.CATALOG_REFUSED_REASON] and calls[0]["data"]["reason_code"] == run.CATALOG_REFUSED
    written = json.dumps(audit.read("lab-001"), ensure_ascii=False)
    assert WRONG_SHAPE_PLANTED not in written and cause not in written
    kept = json.loads(sealed.text(result.record))
    assert kept["reasons"] == [run.CATALOG_REFUSED_REASON] and kept["detail"] == result.detail


# knight gate check under a catalog refused at the hash's read reports a
# refusal with run.py's fixed words and exits 2, and the gate is never asked about a call with no hash. The catalog's
# own message, which names the planted tool or quotes the planted line, is shown to the operator only through the
# terminal cleaning (output.terminal), so no escape character reaches the terminal. Failed before: cli._exec_fields
# turned the BindingError into no hash and the gate was asked.
@pytest.mark.parametrize("planted", PLANTED)
def test_knight_gate_check_on_a_refused_catalog_refuses_without_asking_the_gate(tmp_path, verified, home, docker, monkeypatch, capsys, planted):
    root = tmp_path / "repo"
    for name in ["catalog", "profiles", "wrapper"] + sorted(p.parent.name for p in ROOT.glob("*/Dockerfile")):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    path = root / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("    nmap:\n") == 1
    path.write_text(text.replace("    nmap:\n", PLANTED[planted] + "    nmap:\n"), encoding="utf-8")
    with pytest.raises(binding.BindingError, match="cannot read the catalog"):
        binding.exec_sha256("scout", "nmap", None, SCAN["inputs"])
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a call under a refused catalog"))
    file = tmp_path / "call.json"
    file.write_text(json.dumps(SCAN), encoding="utf-8")
    assert cli.main(["gate", "check", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(file)]) == 2
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert lines[:2] == ["refuse", f"  - {run.CATALOG_REFUSED_REASON}"]
    assert "\x1b" not in out.out + out.err and "Traceback" not in out.err
    if planted == "a tool name and its value":
        # The tool's name, as the terminal cleaning shows it: the escape character is written out, not sent.
        assert len(lines) == 3
        assert lines[2].startswith(f"    detail: cannot read the catalog: catalog: evil\\x1b[31m{NAME_LONG} endpoint_bound must be true or false")
    else:
        assert len(lines) == 3 and lines[2].startswith("    detail: cannot read the catalog: ")
    # Nothing is recorded: knight gate check writes no chain entry, refused or not.
    assert audit.read("lab-001") == []


# knight gate check under a catalog entry whose max_output_mb or projected key
# has the wrong type or range refuses the call in run.py's fixed words and exits 2, and the gate is never asked. The
# value, or the library's words about it, shows only on the detail line, as every catalog refusal's message does, and
# nothing is recorded. Failed before item 7: cli._exec_fields took max_output_mb's BindingError, which had no cause, as
# a call it cannot hash and asked the gate, and a projected key of the wrong shape raised a TypeError out of knight
# gate check. Failed before: a date raised a TypeError out of knight gate check,
# and a profiles list was refused in projection's own words with no cause, so the gate was asked.
@pytest.mark.parametrize("key", WRONG_SHAPE)
def test_knight_gate_check_refuses_a_catalog_value_of_the_wrong_shape_without_asking_the_gate(tmp_path, verified, home, docker, monkeypatch, capsys, key):
    value, cause = WRONG_SHAPE[key]
    root = tmp_path / "repo"
    for name in ["catalog", "profiles", "wrapper"] + sorted(p.parent.name for p in ROOT.glob("*/Dockerfile")):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    set_entry(root, "nmap", key, value)
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a call under a refused catalog"))
    file = tmp_path / "call.json"
    file.write_text(json.dumps(SCAN), encoding="utf-8")
    assert cli.main(["gate", "check", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(file)]) == 2
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert lines == ["refuse", f"  - {run.CATALOG_REFUSED_REASON}", f"    detail: the catalog entry for nmap holds a value of the wrong type or range: {cause}"]
    assert WRONG_SHAPE_PLANTED not in "\n".join(lines[:2]) + out.err and cause not in out.err and "Traceback" not in out.err
    assert audit.read("lab-001") == []


# Every other BindingError keeps the older behaviour: the call reaches the gate without a hash. Passed before and after.
@pytest.mark.parametrize("cause", [None, profile.ProfileError("the profile refused the inputs")])
def test_knight_gate_check_asks_the_gate_without_a_hash_for_any_other_binding_error(tmp_path, verified, home, docker, monkeypatch, capsys, cause):
    def refused(*args, **kwargs):
        raise binding.BindingError("the profile refused the inputs") from cause

    asked: list = []

    def ask(call, *args, **kwargs):
        asked.append(dict(call))
        return run.gate.Decision(allow=False, reasons=["the gate's own words"])

    monkeypatch.setattr(cli.binding, "exec_sha256", refused)
    monkeypatch.setattr(run.gate, "ask", ask)
    file = tmp_path / "call.json"
    file.write_text(json.dumps(SCAN), encoding="utf-8")
    assert cli.main(["gate", "check", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(file)]) == 2
    assert capsys.readouterr().out.splitlines() == ["refuse", "  - the gate's own words"]
    assert len(asked) == 1 and "exec_sha256" not in asked[0]


# knight gate check reads the catalog once, before the profile's port and the hash read
# it, so a call it never hashes (an osint lookup, or inputs that are not a mapping, for which _exec_fields returns {}
# before any read) is refused under a refused catalog in run.py's fixed words, as knight run refuses it, and the gate
# is never asked. A catalog sound at that read and refused at the hash's read still gives the same three lines. Failed
# before for the two calls it does not hash: no catalog read refused them, profile._osint_port turned the refusal into
# no egress_port, and the gate was asked; the stand-in gate below allows, so the command printed allow. The third case
# guards the hash's read after the fix; before it there was no first read, so its stand-in fed the hash an empty
# catalog and the gate was asked, which shows nothing about that read.
UNHASHED = {
    "an osint lookup": {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": "example.com"},
    "inputs that are not a mapping": dict(SCAN, inputs=[1]),
    "a call refused at the hash's read": SCAN,
}


@pytest.mark.parametrize("unhashed", UNHASHED)
@pytest.mark.parametrize("planted", PLANTED)
def test_knight_gate_check_refuses_every_call_under_a_refused_catalog(tmp_path, verified, home, docker, monkeypatch, capsys, planted, unhashed):
    root = tmp_path / "repo"
    for name in ["catalog", "profiles", "wrapper"] + sorted(p.parent.name for p in ROOT.glob("*/Dockerfile")):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    path = root / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("    nmap:\n") == 1
    path.write_text(text.replace("    nmap:\n", PLANTED[planted] + "    nmap:\n"), encoding="utf-8")
    if unhashed == "a call refused at the hash's read":
        # The first read found the catalog sound, and it was changed before the hash read it.
        real, reads = run.tools.catalog, []

        def sound_once(root=None):
            reads.append(root)
            return {} if len(reads) == 1 else real(root)

        monkeypatch.setattr(run.tools, "catalog", sound_once)
    asked: list = []

    def ask(call, *args, **kwargs):
        asked.append(dict(call))
        return run.gate.Decision(allow=True, reasons=[])

    monkeypatch.setattr(run.gate, "ask", ask)
    file = tmp_path / "call.json"
    file.write_text(json.dumps(UNHASHED[unhashed]), encoding="utf-8")
    assert cli.main(["gate", "check", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(file)]) == 2
    assert asked == []
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert lines[:2] == ["refuse", f"  - {run.CATALOG_REFUSED_REASON}"] and len(lines) == 3
    assert "\x1b" not in out.out + out.err and "Traceback" not in out.err
    if planted == "a tool name and its value":
        assert lines[2].startswith(f"    detail: cannot read the catalog: catalog: evil\\x1b[31m{NAME_LONG} endpoint_bound must be true or false")
    else:
        assert lines[2].startswith("    detail: cannot read the catalog: ")
    assert audit.read("lab-001") == []


# A catalog value the YAML library cannot build raised ValueError or IndexError out of tools.parse_catalog, neither of
# them in run.CATALOG_UNREAD, so no reader took it for a refused catalog: knight run --call and knight gate check ended
# in a traceback, the dispatcher wrote the error's type and text, the planted value included, into the call's chain
# entry, and an osint lookup ended uncaught. tools.parse_catalog now turns any error of its one library call into a
# CatalogError in fixed words, the original kept only as its cause. Each value sits in an entry whose name holds an
# escape sequence and a 300 character string, and UNBUILT_TEXT holds both and each value's own part, so a refusal that
# named the entry or quoted the value shows here.
# Planted: !!int and !!float on text and !!int on empty text as well; tools.CatalogReader now refuses any
# written tag before a value is built, naming its line (test_tools), so the values here carry no tag: four are plain
# scalars the resolver takes for a timestamp and the library's constructor cannot build (ValueError). The fifth is deep
# nesting: lists nested past Python's recursion limit, which the
# library leaves through a RecursionError, with no tag or key for CatalogReader to refuse, so the wide catch alone
# refuses it; a walk or a recursion added outside the catch, or the catch narrowed to the ValueError family, fails here.
UNBUILT_LONG = "N" * 300
UNBUILT = {
    "an impossible date": "2026-11-31",
    "a month past twelve": "2026-13-01",
    "an hour past the day": "2026-11-12 25:00:00",
    "a zone offset past a day": "2026-11-12T10:00:00+99:00",
    "deep nesting": "[" * 2000 + "]" * 2000,
}
# The planted text, the escape character as json.dumps and repr write it, the part of each planted value no real
# timestamp or list in the chain or the record can hold, and the words of each library error.
UNBUILT_TEXT = ("\x1b", "\\u001b", "\\x1b", UNBUILT_LONG, UNBUILT_LONG.lower(), "evil", "2026-11-31", "2026-13-01",
                "25:00:00", "+99:00", "[" * 8, "]" * 8, "invalid literal", "could not convert", "range", "must be",
                "offset", "timedelta", "recursion", "Error", "Traceback")


def unbuilt_entry(value: str) -> str:
    """A catalog entry, written before another, whose name is planted text and whose last_reviewed is `value`."""
    return f'    "evil\\x1b[31m{UNBUILT_LONG}":\n      last_reviewed: {value}\n'


# UNBUILT_TEXT held the entry's planted name and the library's words but none of the
# planted values, so a refusal that quoted a value passed every test that reads UNBUILT_TEXT. Failed before: no part
# of any value was in the tuple.
@pytest.mark.parametrize("value", UNBUILT)
def test_unbuilt_text_holds_a_part_of_each_planted_value(value):
    assert [s for s in UNBUILT_TEXT if s in UNBUILT[value] and s not in unbuilt_entry("")] != []


class LibraryFault(Exception):
    """A stand-in error of the YAML library call: none of ValueError, LookupError, RecursionError or run.CATALOG_UNREAD."""


def _unbuilt_catalog(tmp_path, monkeypatch, value: str | None, swap_after_grandfather_read: bool = False) -> None:
    """Every catalog read, the hash's and the harness's, reads a copy of the checkout whose tools.yaml has an entry with
    `value` before nmap's; with `swap_after_grandfather_read`, the copy is sound until the grandfather read has read it.
    With no value, the copy stays sound. The gate is never asked."""
    root = tmp_path / "repo"
    for name in ["catalog", "profiles", "wrapper"] + sorted(p.parent.name for p in ROOT.glob("*/Dockerfile")):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    path = root / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("    nmap:\n") == 1
    if value is not None:
        unbuilt = text.replace("    nmap:\n", unbuilt_entry(value) + "    nmap:\n")
        if swap_after_grandfather_read:
            real = run.tools.grandfathered

            def swapped(root=None):
                found = real(root)
                path.write_text(unbuilt, encoding="utf-8")
                return found

            monkeypatch.setattr(run.tools, "grandfathered", swapped)
        else:
            path.write_text(unbuilt, encoding="utf-8")
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a call under a refused catalog"))


def _knight_run_refused_in_fixed_words(tmp_path, verified, capsys, hashed: bool = False) -> None:
    """knight run --call on SCAN exits 2 with the fixed reason, its one chain entry and its sealed record carry fixed
    words alone, and nothing planted reaches the output, the chain or the record. `hashed` says the hash's read
    refused the catalog, whose BindingError puts its own words before the CatalogError's."""
    file = tmp_path / "call.json"
    file.write_text(json.dumps(SCAN), encoding="utf-8")
    assert cli.main(["run", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(file)]) == 2
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert lines[:2] == ["refused", f"  - {run.CATALOG_REFUSED_REASON}"] and len(lines) == 3
    assert [s for s in UNBUILT_TEXT if s in out.out + out.err] == []
    record = Path(lines[2].removeprefix("record: "))
    kept = json.loads(sealed.text(record))
    words = run.tools.CATALOG_NOT_READ
    assert kept["reasons"] == [run.CATALOG_REFUSED_REASON] and kept["detail"] == [f"cannot read the catalog: {words}" if hashed else words]
    calls = [e for e in audit.read("lab-001") if e["kind"] == "call"]
    assert len(calls) == 1
    assert calls[0]["data"]["reasons"] == [run.CATALOG_REFUSED_REASON] and calls[0]["data"]["reason_code"] == run.CATALOG_REFUSED
    written = json.dumps(audit.read("lab-001"), ensure_ascii=False) + sealed.text(record)
    assert [s for s in UNBUILT_TEXT if s in written] == []


@pytest.mark.parametrize("read", ["grandfather read", "hash read"])
@pytest.mark.parametrize("value", UNBUILT)
def test_knight_run_refuses_a_catalog_value_the_yaml_library_cannot_build_in_fixed_words(tmp_path, verified, home, docker, monkeypatch, capsys, value, read):
    _unbuilt_catalog(tmp_path, monkeypatch, UNBUILT[value], swap_after_grandfather_read=read == "hash read")
    _knight_run_refused_in_fixed_words(tmp_path, verified, capsys, hashed=read == "hash read")
    assert docker.calls == [] and docker.argvs == [] and docker.guard_events == [] and _claims() == []


@pytest.mark.parametrize("read", ["grandfather read", "hash read"])
@pytest.mark.parametrize("value", UNBUILT)
def test_the_dispatcher_records_a_catalog_value_the_yaml_library_cannot_build_in_fixed_words(tmp_path, verified, home, docker, monkeypatch, value, read):
    from knight import dispatch

    sealed.key("lab-001", verified[0])
    _unbuilt_catalog(tmp_path, monkeypatch, UNBUILT[value], swap_after_grandfather_read=read == "hash read")
    (result,) = dispatch.execute_many([dict(SCAN)], verified[0], verified[2], workers=1)
    assert result.status == "refused" and result.failure_class == failure.POLICY
    assert result.reasons == [run.CATALOG_REFUSED_REASON] and result.reason_code == run.CATALOG_REFUSED
    words = run.tools.CATALOG_NOT_READ
    assert result.detail == [words if read == "grandfather read" else f"cannot read the catalog: {words}"]
    calls = [e for e in audit.read("lab-001") if e["kind"] == "call"]
    assert len(calls) == 1
    assert calls[0]["data"]["reasons"] == [run.CATALOG_REFUSED_REASON] and calls[0]["data"]["reason_code"] == run.CATALOG_REFUSED
    written = json.dumps(audit.read("lab-001"), ensure_ascii=False) + repr(result) + sealed.text(result.record)
    assert [s for s in UNBUILT_TEXT if s in written] == []
    assert docker.calls == [] and docker.argvs == [] and docker.guard_events == [] and _claims() == []


@pytest.mark.parametrize("value", UNBUILT)
def test_knight_gate_check_refuses_a_catalog_value_the_yaml_library_cannot_build_in_fixed_words(tmp_path, verified, home, docker, monkeypatch, capsys, value):
    _unbuilt_catalog(tmp_path, monkeypatch, UNBUILT[value])
    file = tmp_path / "call.json"
    file.write_text(json.dumps(SCAN), encoding="utf-8")
    assert cli.main(["gate", "check", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(file)]) == 2
    out = capsys.readouterr()
    assert out.out.splitlines() == ["refuse", f"  - {run.CATALOG_REFUSED_REASON}", f"    detail: cannot read the catalog: {run.tools.CATALOG_NOT_READ}"]
    assert [s for s in UNBUILT_TEXT if s in out.out + out.err] == []
    assert audit.read("lab-001") == []


# The one catch in tools.parse_catalog is wide on purpose: a stand-in for its library call that raises an error of a
# type the library's constructors are not known to raise is refused the same way, so a catch narrowed to a list of
# types fails here.
def test_knight_run_refuses_any_error_of_the_yaml_library_call_in_fixed_words(tmp_path, verified, home, docker, monkeypatch, capsys):
    assert not issubclass(LibraryFault, (ValueError, LookupError, RecursionError, *run.CATALOG_UNREAD))

    def faulty(self):
        raise LibraryFault(f"evil\x1b[31m{UNBUILT_LONG}")

    _unbuilt_catalog(tmp_path, monkeypatch, None)
    monkeypatch.setattr(run.tools.CatalogReader, "get_single_data", faulty)
    _knight_run_refused_in_fixed_words(tmp_path, verified, capsys)
    assert docker.calls == [] and docker.argvs == [] and docker.guard_events == [] and _claims() == []


# --- agent_scan_inspect_v1's records go to their own run record field --------------------------------
# The test below failed before its fix: run.py routed no field called inventory, so the call failed as unrouted_field.
# The final branch stores records as assets, which the port inventory reads as open ports, so an inventory record must
# never reach it.
AGENT_SCAN_FIXTURES = Path(__file__).parent / "fixtures" / "agent_scan"


def test_inventory_records_are_stored_in_their_own_field_and_never_as_assets(verified, home, monkeypatch):
    # An nmap call whose parser files its records under inventory reaches the inventory arm, never the assets arm.
    _routed_as(monkeypatch, "inventory")
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done" and result.reason_code is None, (result.reasons, result.reason_code)
    body = sealed.body(result.record)
    assert [(r["target"], r["port"]) for r in result.inventory] == [("juice-shop.lab.test", 3000)]
    assert body["inventory"] == result.inventory and body["assets"] is None and result.assets is None
    # The real inspect parser in the same call's place, reading the recorded-style ledgerline capture: its records land
    # in inventory with the target named, and no description, which it hashes, is in the sealed record.
    inspect_entry = parsers.REGISTRY["agent_scan_inspect_v1"]
    monkeypatch.setitem(parsers.REGISTRY, "nmap_xml_v1", dataclasses.replace(inspect_entry, name="nmap_xml_v1"))
    data = (AGENT_SCAN_FIXTURES / "ledgerline.json").read_bytes()
    # _routed_as files the entry in place under inventory, which the inspect parser's entry already names.
    _routed_as(monkeypatch, "inventory", data)
    result = run.execute(dict(SCAN, run_id="r2"), verified[0], verified[2])
    assert result.status == "done", result.reasons
    body = sealed.body(result.record)
    expected = [{"target": "juice-shop.lab.test", **r} for r in parse.agent_scan_inspect_v1(data)]
    assert body["inventory"] == result.inventory == expected and body["assets"] is None and result.assets is None
    assert [r["signals"] for r in body["inventory"] if r["record"] == "tool"] == [
        [],
        [],
        ["length_over_cap", "references_local_path", "imperative_to_model"],
    ]
    said = json.dumps(body)
    assert "assistant" not in said and "~/.config" not in said and "ledgerline.lab.test" not in said
    # The asset inventory reads assets only, so neither run lists a port.
    assert run.assets("lab-001", "r1") == [] and run.assets("lab-001", "r2") == []


# An inspect call's run record says which server its inventory was read from, so findings name
# the server from the chain alone and never from the scope. The scheme, port and path are the ones run.mcp_slots filled
# from the signed entry for this call, and the server is the id the harness set on it; nothing comes from the tool's
# output or the server's reply. The origin is in the sealed record body alone, never in the chain's call entry. The
# test below failed before its fix: the inventory arm wrote no origin.
def test_an_inspect_record_names_the_signed_server_it_read_in_its_sealed_body_and_not_in_its_call_entry(verified, home, monkeypatch):
    from test_parse import AS_URL, as_server, inspect

    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    # The output names a server url of its own; it reaches no field of the origin.
    fake.answers["mcp-scan.inspect"] = lambda r: inspect(as_server())
    signed = dict(verified[0], mcp_servers=[dict(MCP_SERVER, path="/mcp/v1"), dict(MCP_SERVER, id="second", port=9090, path="/other")])
    result = run.execute(dict(INSPECT), signed, verified[2])
    assert result.status == "done", (result.reasons, result.detail)
    body = sealed.body(result.record)
    assert body["origin"] == {"scheme": "http", "port": 8080, "path": "/mcp/v1", "server": "ledgerline"}
    assert body["inventory"] == result.inventory and len(body["inventory"]) == 2
    assert AS_URL not in json.dumps(body["origin"]) and "8000" not in json.dumps(body["origin"])
    # A call to the other port of the same target names the other entry, its path and its id.
    other = run.execute(dict(INSPECT, run_id="m2", inputs={"port": 9090}), signed, verified[2])
    assert other.status == "done", (other.reasons, other.detail)
    assert sealed.body(other.record)["origin"] == {"scheme": "http", "port": 9090, "path": "/other", "server": "second"}
    # The call entry is built from named keys (run._record_call), and origin is none of them.
    entries = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert len(entries) == 2
    for entry in entries:
        assert "origin" not in entry
        assert "/mcp/v1" not in json.dumps(entry) and "/other" not in json.dumps(entry)


# --- A signed scope routes its engagement's web calls to knight-net ------------------------------
# Each test below failed before the change: every call took the lanes daemon, whatever the scope named.


@pytest.fixture
def net_scope(tmp_path):
    """The lab scope with web_daemon knight-net, signed and verified: (verified scope, public key)."""
    path = tmp_path / "net.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["web_daemon"] = "knight-net"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "net.key", tmp_path / "net.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), public


def _two_daemons(monkeypatch, tmp_path, net_up=True):
    """The lanes daemon's fake and knight-net's, at its socket under a LIMA_HOME of the test's own, each answering ZAP and nmap.
    The real daemons.knight_net finds that socket; tests/conftest.py holds it to None in every other unit test."""
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    monkeypatch.setattr(daemons, "knight_net", conftest.REAL_KNIGHT_NET)
    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    if net_up:
        sock.parent.mkdir(parents=True)
        sock.touch()
    names = {"juice-shop.lab.test": "172.18.0.2"}
    lanes = fakebackend.FakeBackend(names=names)
    net = fakebackend.FakeBackend(names=names, daemon=daemons.Daemon("knight-net", f"unix://{sock}"), daemon_id="net-1")
    fakebackend.install(monkeypatch, lanes, net)
    for fake in (lanes, net):
        fake.answers = {"zap.baseline": lambda r: ZAP_JUICE_SHOP.read_bytes(), "nmap.service_scan": lambda r: NMAP_XML}
    return lanes, net, sock


@needs_opa
def test_a_web_call_under_a_knight_net_scope_runs_on_knight_net_and_a_scout_call_stays_on_lanes(net_scope, home, tmp_path, monkeypatch):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    # knight-net's rows pass, so the call gets its basis and runs.
    _net_rows(monkeypatch)
    web = run.execute(dict(ZAP_SCAN), *net_scope)
    assert web.status == "done", web.reasons
    record = json.loads(sealed.text(web.record))
    assert record["daemon"]["host"] == f"unix://{sock}" and record["daemon"]["id"] == "net-1"
    assert [r.profile_id for r in net.tools] == ["zap.baseline"] and lanes.runs == []
    scout = run.execute(dict(SCAN), *net_scope)
    assert scout.status == "done", scout.reasons
    record = json.loads(sealed.text(scout.record))
    assert record["daemon"]["host"] == lanes.daemon.host and record["daemon"]["id"] == "test-daemon"
    assert [r.profile_id for r in lanes.tools] == ["nmap.service_scan"] and len(net.tools) == 1
    entries = {e["data"]["run_id"]: e["data"] for e in audit.read("lab-001") if e["kind"] == "call"}
    assert entries["z1"]["daemon"]["host"] == f"unix://{sock}" and entries["r1"]["daemon"]["host"] == lanes.daemon.host


@needs_opa
def test_a_knight_net_scope_with_no_knight_net_socket_refuses_the_call_before_any_claim(net_scope, home, tmp_path, monkeypatch):
    # Never the lanes daemon in knight-net's place: the call is refused as Knight's own, so no run credential counts it.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path, net_up=False)
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    assert result.status == "refused"
    assert result.reasons == [f"knight-net is not running: its socket {sock} is not there; vm/knight-net.sh start"]
    assert result.failure_class == failure.INFRA_TRANSIENT
    assert lanes.runs == lanes.events == net.runs == net.events == []
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert "call_started" not in kinds and kinds.count("call") == 1


# --- A call on knight-net carries its isolation basis, or is refused before any claim -------------
# Each test below failed before the change, except the two marked as pins: no call carried a basis, and nothing refused
# a call on knight-net's daemon for a failed row, a Docker Desktop daemon, a host with no knight-net or a target off the lab.

ROW_HOST_AGENT = "it runs under the build profile, which allows the internet; restart it with vm/knight-net.sh start"
ROW_FILEVAULT = "FileVault is not on; knight-net's calls need it"
ROWS_FAILED = "knight-net's confinement rows failed inside this call, so no call runs on it (decision 0020, as amended)"
NET_DESKTOP = "Docker Desktop's daemon never runs knight-net's work (decision 0020, as amended)"
NET_OFF_MACOS = "knight-net runs only on macOS in this version; this host has no knight-net"
NET_OFF_LAB = "knight-net has no route off the lab before M3b pull request 13"


def _net_rows(monkeypatch, macos=True, problems=()):
    """Stand in for the platform and for confine.net_problems, so no test reads limactl or this machine's VMs. The list
    it returns gets one entry each time the rows are read."""
    from knight import confine

    asked: list[bool] = []
    monkeypatch.setattr(run, "on_macos", lambda: macos, raising=False)
    monkeypatch.setattr(confine, "net_problems", lambda: asked.append(True) or list(problems))
    return asked


def _ci_marker(monkeypatch, tmp_path, state):
    """The CI runner marker at a path of the test's own: absent, a file the user owns, or one a stand-in calls root's."""
    from knight import anchor, ci

    path = tmp_path / "etc-knight" / ci.CI_MARKER
    if state != "absent":
        path.parent.mkdir()
        path.write_text("0" * 64)
    monkeypatch.setattr(ci, "marker_path", lambda: path)
    if state == "root":
        real = anchor.root_owned_problem
        monkeypatch.setattr(anchor, "root_owned_problem", lambda p, owner=None: None if p == path else real(p, owner))
    return path


def _refused_on_net(result, reasons, cls, net):
    """A knight-net call refused after its identity and before any claim, start or container, for the whole run."""
    assert result.status == "refused" and result.reasons == reasons
    assert result.failure_class == cls and result.run_wide is True
    assert net.runs == [] and net.events == []
    record = json.loads(sealed.text(result.record))
    assert "isolation_basis" not in record and record["daemon"]["id"] == "net-1"
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert "call_started" not in kinds and _claims() == []
    assert "isolation_basis" not in _calls()[-1]


@needs_opa
def test_a_knight_net_call_records_confined_vm_runc_when_every_row_passes(net_scope, home, tmp_path, monkeypatch):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch)
    bases = []
    real = run.rootless_refusal
    monkeypatch.setattr(run, "rootless_refusal", lambda prof, ident, allow_rootful, **k: bases.append(k.get("basis")) or real(prof, ident, allow_rootful, **k))
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    assert result.status == "done", result.reasons
    # The rows are read once, inside this call, and the rootless rule is told the basis they gave.
    assert asked == [True] and bases == ["confined_vm_runc"]
    assert json.loads(sealed.text(result.record))["isolation_basis"] == "confined_vm_runc"
    (entry,) = _calls()
    assert entry["isolation_basis"] == "confined_vm_runc" and entry["rootful_override"] is False
    assert [r.profile_id for r in net.tools] == ["zap.baseline"] and lanes.runs == []


@needs_opa
def test_a_knight_net_call_whose_row_fails_is_refused_before_any_claim_and_names_the_row(net_scope, home, tmp_path, monkeypatch):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch, problems=[ROW_HOST_AGENT, ROW_FILEVAULT])
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    _refused_on_net(result, [f"{ROWS_FAILED}: {ROW_HOST_AGENT}; {ROW_FILEVAULT}"], failure.INFRA_FATAL, net)
    assert asked == [True] and _failure(result) == "harness"
    assert lanes.runs == lanes.events == []


@needs_opa
def test_a_row_that_cannot_be_read_refuses_the_call(net_scope, home, tmp_path, monkeypatch):
    # Fail closed: a reader that raises gives no basis, and the call is refused in the reader's words.
    from knight import confine

    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch)

    def broken():
        raise OSError("lsof could not run")

    monkeypatch.setattr(confine, "net_problems", broken)
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    _refused_on_net(result, [f"{ROWS_FAILED}: OSError: lsof could not run"], failure.INFRA_FATAL, net)


@needs_opa
@pytest.mark.parametrize("marker", ["absent", "user", "root"])
def test_off_macos_knight_net_is_a_stand_in_only_beside_the_root_owned_ci_marker(net_scope, home, tmp_path, monkeypatch, marker):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch, macos=False)
    _ci_marker(monkeypatch, tmp_path, marker)
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    # Off macOS there is no knight-net, so its rows are never read.
    assert asked == []
    if marker != "root":
        _refused_on_net(result, [NET_OFF_MACOS], failure.INFRA_FATAL, net)
        assert _failure(result) == "harness"
        return
    assert result.status == "done", result.reasons
    assert json.loads(sealed.text(result.record))["isolation_basis"] == "ci_stand_in"
    (entry,) = _calls()
    assert entry["isolation_basis"] == "ci_stand_in"


@needs_opa
def test_on_macos_a_ci_marker_never_makes_a_stand_in(net_scope, home, tmp_path, monkeypatch):
    # On macOS a call on knight-net gets confined_vm_runc or is refused, whatever marker
    # is there, so a root-owned marker on the owner's Mac never stands in for a failed row.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch, problems=[ROW_FILEVAULT])
    _ci_marker(monkeypatch, tmp_path, "root")
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    _refused_on_net(result, [f"{ROWS_FAILED}: {ROW_FILEVAULT}"], failure.INFRA_FATAL, net)
    assert asked == [True]


@needs_opa
@pytest.mark.parametrize("reply", ["desktop", "no desktop key", "desktop None"])
def test_a_docker_desktop_daemon_behind_knight_nets_socket_is_refused(net_scope, home, tmp_path, monkeypatch, reply):
    # The daemon's own reply names Docker Desktop, so it is refused before any row is read, even when every row passes.
    # A reply that does not say the daemon is not Docker Desktop's, with no desktop key or a None
    # there, is refused the same way (fail closed). A pin: the fake always answered False before, so a check that
    # refused only a true flag passed every test.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    if reply == "desktop":
        net.desktop = True
    elif reply == "desktop None":
        net.desktop = None
    else:
        answer = net.identity
        monkeypatch.setattr(net, "identity", lambda: {k: v for k, v in answer().items() if k != "desktop"})
    asked = _net_rows(monkeypatch)
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    _refused_on_net(result, [NET_DESKTOP], failure.INFRA_FATAL, net)
    assert asked == [] and _failure(result) == "harness"


@needs_opa
def test_a_knight_net_call_off_the_lab_is_refused(home, tmp_path, monkeypatch, quiet_host):
    # A name off the lab under a scope naming knight-net: refused before its lookup, so no resolver is asked.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch)
    world = world_of("203.0.113.7")
    result = run.execute(dict(ZAP_SCAN, target=NAME), {**off_lab_scope(), "web_daemon": "knight-net"}, Path("unused.pub"), prover=world.prover())
    _refused_on_net(result, [NET_OFF_LAB], failure.POLICY, net)
    assert world.queries() == 0 and asked == []


EXPLOIT_PROFILE = profile.Profile(dict(profile.load("scout", "nmap").data, **{"class": "exploit"}))
NET_IDENT = {"name": "knight-net", "host": "unix:///knight-test/knight-net.sock", "id": "net-1", "rootless": False}
ROOTFUL_NET = "exploit class work needs a rootless runtime: the Docker daemon knight-net at unix:///knight-test/knight-net.sock is rootful"


def test_exploit_class_with_confined_vm_runc_needs_no_rootful_override_on_a_rootful_daemon():
    # C1: on knight-net, confined_vm_runc lets exploit class work run on a rootful daemon with no override, and no
    # override is recorded even when the operator gave one.
    assert run.rootless_refusal(EXPLOIT_PROFILE, NET_IDENT, False, basis="confined_vm_runc") == (None, False)
    assert run.rootless_refusal(EXPLOIT_PROFILE, NET_IDENT, True, basis="confined_vm_runc") == (None, False)
    # A stand-in is no confinement: the runner's rootful daemon still needs the operator's override.
    assert run.rootless_refusal(EXPLOIT_PROFILE, NET_IDENT, False, basis="ci_stand_in") == (ROOTFUL_NET, False)
    assert run.rootless_refusal(EXPLOIT_PROFILE, NET_IDENT, True, basis="ci_stand_in") == (None, True)
    assert run.rootless_refusal(EXPLOIT_PROFILE, NET_IDENT, False) == (ROOTFUL_NET, False)


@pytest.mark.parametrize("daemon", [("test", dockerinfo.HOST), ("knight-re", "unix:///knight-test/knight-re.sock")])
@pytest.mark.parametrize("basis", [None, "confined_vm_runc", "ci_stand_in"])
@pytest.mark.parametrize("allow_rootful", [False, True])
def test_rootless_refusal_is_unchanged_on_every_other_daemon(daemon, basis, allow_rootful):
    # A pin: a basis counts only on knight-net's daemon, so on the lanes daemon and on knight-re the answer is the one the
    # rule gave before the basis existed (the cases of test_only_exploit_and_capture_work_asks_for_rootless).
    ident = {"name": daemon[0], "host": daemon[1], "id": "test-daemon", "rootless": False}
    want = (None, True) if allow_rootful else (f"exploit class work needs a rootless runtime: the Docker daemon {daemon[0]} at {daemon[1]} is rootful", False)
    assert run.rootless_refusal(EXPLOIT_PROFILE, ident, allow_rootful, **({"basis": basis} if basis else {})) == want


@needs_opa
def test_a_lanes_call_carries_no_isolation_basis_and_its_call_entry_keeps_its_shape(verified, home, tmp_path, monkeypatch):
    # A pin: a call on the lanes daemon reads no knight-net row and writes no basis, so every runner golden holds.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch)
    _ci_marker(monkeypatch, tmp_path, "root")
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert "isolation_basis" not in json.loads(sealed.text(result.record))
    (entry,) = _calls()
    assert set(entry) == {
        "call_id", "status", "run_id", "lane", "tool", "profile", "target", "resolved_address", "args_sha256", "reasons", "evidence_sha256",
        "record", "record_sha256", "rootful_override", "plan", "claim_refused", "decoy", "lane_stopped", "run_stopped", "approval_basis",
        "daemon", "start_entry", "source_address", "attack_ids",
    }
    assert asked == [] and net.runs == [] and [r.profile_id for r in lanes.tools] == ["zap.baseline"]


# --- One knight-net daemon id serves one engagement, and a spent one serves none ------------------
# Each test below failed before the change: no stamp bound a knight-net daemon to an engagement, so a second engagement,
# a call after an unstopped one and a call beside a stamp that cannot be read all ran.

RECREATE = "recreate it with vm/knight-net.sh delete, create, build and start"


def _net_scope_of(tmp_path, engagement):
    """The lab scope for `engagement` with web_daemon knight-net, signed and verified: (verified scope, public key)."""
    path = tmp_path / f"net-{engagement}.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["web_daemon"] = "knight-net"
    doc["scope"]["engagement"] = engagement
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / f"{engagement}.key", tmp_path / f"{engagement}.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), public


def _stamp(home, daemon_id):
    """The stamp of knight-net's daemon `daemon_id` in the test's Knight home, as JSON, or None when there is none."""
    path = home / "knight-net" / f"daemon-{daemon_id.replace(':', '_')}.json"
    return json.loads(path.read_text()) if path.exists() else None


def _refused_by_stamp(result, reason, net, engagement="lab-001"):
    """A knight-net call refused by its daemon's stamp: policy, for the whole run, before any claim or container, and
    the refusal's call entry names knight-net's daemon and carries no basis."""
    assert result.status == "refused" and result.reasons == [reason]
    assert result.failure_class == failure.POLICY and result.run_wide is True
    record = json.loads(sealed.text(result.record))
    assert "isolation_basis" not in record and record["daemon"]["id"] == net.daemon_id
    entry = [e["data"] for e in audit.read(engagement) if e["kind"] == "call"][-1]
    assert entry["status"] == "refused" and entry["start_entry"] is None and "isolation_basis" not in entry


@needs_opa
def test_a_second_engagement_on_the_same_knight_net_daemon_is_refused_until_it_is_recreated(net_scope, home, tmp_path, monkeypatch):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch)
    first = run.execute(dict(ZAP_SCAN), *net_scope)
    assert first.status == "done", first.reasons
    # The first knight-net call of an engagement binds the daemon id to it, owner-only.
    assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": None}
    path = home / "knight-net" / "daemon-net-1.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    # The same engagement's next call on the same daemon runs.
    again = run.execute(dict(ZAP_SCAN, run_id="z2"), *net_scope)
    assert again.status == "done", again.reasons
    other_scope = _net_scope_of(tmp_path, "lab-002")
    ran = len(net.tools)
    for run_id in ("y1", "y2"):
        other = run.execute(dict(ZAP_SCAN, engagement="lab-002", run_id=run_id), *other_scope)
        _refused_by_stamp(other, f"knight-net's daemon net-1 served engagement lab-001; {RECREATE} before engagement lab-002", net, "lab-002")
        assert "call_started" not in [e["kind"] for e in audit.read("lab-002")]
    # Refused before the rows are read and before any container, and the stamp still names the first engagement.
    assert asked == [True, True] and len(net.tools) == ran
    assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": None}
    # A scout call under the knight-net scope stays on the lanes daemon and writes no stamp of its own.
    scout = run.execute(dict(SCAN, engagement="lab-002"), *other_scope)
    assert scout.status == "done", scout.reasons
    assert sorted(p.name for p in (home / "knight-net").iterdir()) == ["daemon-net-1.json"]


@needs_opa
def test_of_two_engagements_racing_to_a_fresh_knight_net_daemon_the_one_that_binds_second_is_refused(home, tmp_path, monkeypatch):
    # lab-002's call finds no stamp on daemon net-1,
    # then lab-001 binds it before lab-002's bind runs. lab-002's bind finds the file there, reads lab-001's stamp and is
    # refused, so it never runs on a daemon another engagement just bound.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch)
    real = run.net_stamp_refusal
    seen = []
    winner = {"daemon_id": "net-1", "engagement": "lab-001", "spent": None}

    def raced(daemon_id, engagement):
        seen.append((daemon_id, engagement))
        if len(seen) > 1:
            return real(daemon_id, engagement)
        folder = home / "knight-net"
        folder.mkdir(mode=0o700, parents=True)
        (folder / "daemon-net-1.json").write_text(json.dumps(winner))
        (folder / "daemon-net-1.json").chmod(0o600)
        return None

    monkeypatch.setattr(run, "net_stamp_refusal", raced)
    result = run.execute(dict(ZAP_SCAN, engagement="lab-002", run_id="y1"), *_net_scope_of(tmp_path, "lab-002"))
    _refused_by_stamp(result, f"knight-net's daemon net-1 served engagement lab-001; {RECREATE} before engagement lab-002", net, "lab-002")
    # The first ask let the call through to its rows and its bind; the bind's own read refused it.
    assert seen == [("net-1", "lab-002"), ("net-1", "lab-002")] and asked == [True]
    assert _stamp(home, "net-1") == winner
    assert net.runs == [] and net.events == [] and lanes.runs == []
    assert "call_started" not in [e["kind"] for e in audit.read("lab-002")]
    assert list(_claims_of("lab-002")) == []


def _claims_of(engagement):
    """Every claim the chain of `engagement` holds."""
    from knight import decision

    return decision.claims(audit.read(engagement))


@needs_opa
def test_an_unstopped_knight_net_call_marks_its_daemon_for_recreate(net_scope, home, tmp_path, monkeypatch):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch)

    def scan(r):
        # The tool's guard sticks, so the call may still run on knight-net's daemon.
        net.remove_fails = RM_STALLED
        return ZAP_JUICE_SHOP.read_bytes()

    net.answers = {"zap.baseline": scan}
    first = run.execute(dict(ZAP_SCAN), *net_scope)
    assert first.status == "done" and _calls()[-1]["unstopped"] is True
    why = "a call of engagement lab-001 may still run on it"
    assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": why}
    # A spent daemon refuses every later call, its own engagement's too, before its rows are read.
    net.remove_fails = None
    ran = len(net.tools)
    later = run.execute(dict(ZAP_SCAN, run_id="z2"), *net_scope)
    _refused_by_stamp(later, f"knight-net's daemon net-1 is marked for recreate: {why}; {RECREATE} before its next call", net)
    assert asked == [True] and len(net.tools) == ran


@needs_opa
def test_a_failed_row_marks_the_knight_net_daemon_for_recreate(net_scope, home, tmp_path, monkeypatch):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch, problems=[ROW_FILEVAULT])
    first = run.execute(dict(ZAP_SCAN), *net_scope)
    assert first.status == "refused" and first.reasons == [f"{ROWS_FAILED}: {ROW_FILEVAULT}"]
    why = "its confinement rows failed inside a call of engagement lab-001"
    assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": why}
    # The rows pass again, and the daemon stays spent until it is recreated.
    asked = _net_rows(monkeypatch)
    later = run.execute(dict(ZAP_SCAN, run_id="z2"), *net_scope)
    _refused_by_stamp(later, f"knight-net's daemon net-1 is marked for recreate: {why}; {RECREATE} before its next call", net)
    assert asked == [] and net.tools == []


@needs_opa
def test_a_new_daemon_id_after_a_recreate_serves_the_next_engagement(net_scope, home, tmp_path, monkeypatch):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch)
    assert run.execute(dict(ZAP_SCAN), *net_scope).status == "done"
    other_scope = _net_scope_of(tmp_path, "lab-002")
    refused = run.execute(dict(ZAP_SCAN, engagement="lab-002", run_id="y1"), *other_scope)
    assert refused.status == "refused"
    # vm/knight-net.sh delete, create, build and start: the new daemon reports a new id, which serves lab-002.
    net.daemon_id = "net-2"
    served = run.execute(dict(ZAP_SCAN, engagement="lab-002", run_id="y2"), *other_scope)
    assert served.status == "done", served.reasons
    assert _stamp(home, "net-2") == {"daemon_id": "net-2", "engagement": "lab-002", "spent": None}
    assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": None}
    # And the first engagement, which the old daemon served, is now refused on the new one.
    back = run.execute(dict(ZAP_SCAN, run_id="z2"), *net_scope)
    _refused_by_stamp(back, f"knight-net's daemon net-2 served engagement lab-002; {RECREATE} before engagement lab-001", net)


NOT_A_STAMP ="it does not hold daemon_id, engagement, spent for this daemon, each of its kind"


@needs_opa
@pytest.mark.parametrize("kind", ["not json", "wrong shape", "other daemon", "not owner-only", "a link", "a folder", "too large"])
def test_a_stamp_that_cannot_be_read_refuses_the_call(net_scope, home, tmp_path, monkeypatch, kind):
    # Fail closed: a stamp that is there and cannot be read, or does not hold what a stamp holds, refuses the call.
    # Each planted stamp is owner-only unless its defect is its mode, so each kind reaches its own check
    # and is refused in that check's words. Failed before its change: every file was written at 0644, so the mode check
    # refused all four content kinds first and the JSON, shape, daemon id and size checks were never reached.
    import errno

    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    asked = _net_rows(monkeypatch)
    folder = home / "knight-net"
    folder.mkdir(parents=True)
    path = folder / "daemon-net-1.json"
    good = {"daemon_id": "net-1", "engagement": "lab-001", "spent": None}
    why = {
        "not json": "Expecting",
        "wrong shape": NOT_A_STAMP,
        "other daemon": NOT_A_STAMP,
        "not owner-only": f"it is not owner-only and owned by user {os.geteuid()}",
        "a link": f"[Errno {errno.ELOOP}] {os.strerror(errno.ELOOP)}",
        "a folder": "it is not a regular file",
        "too large": f"it is over {run.NET_STAMP_MAX} bytes",
    }[kind]
    if kind == "not json":
        path.write_text("{")
    elif kind == "wrong shape":
        path.write_text(json.dumps({**good, "spent": False}))
    elif kind == "other daemon":
        path.write_text(json.dumps({**good, "daemon_id": "net-9"}))
    elif kind == "not owner-only":
        path.write_text(json.dumps(good))
        path.chmod(0o644)
    elif kind == "a link":
        (tmp_path / "elsewhere.json").write_text(json.dumps(good))
        path.symlink_to(tmp_path / "elsewhere.json")
    elif kind == "a folder":
        path.mkdir()
    else:
        path.write_text(json.dumps({**good, "spent": "x" * 70000}))
    for planted in (path, tmp_path / "elsewhere.json"):
        if kind != "not owner-only" and planted.is_file() and not planted.is_symlink():
            planted.chmod(0o600)
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    assert result.status == "refused" and len(result.reasons) == 1
    head =f"knight-net's stamp {path} for daemon net-1 cannot be read, so which engagement it served is unknown: "
    assert result.reasons[0].startswith(head)
    assert result.reasons[0].endswith(f"; {RECREATE}")
    assert result.reasons[0][len(head):].startswith(why), result.reasons[0]
    assert result.failure_class == failure.POLICY and result.run_wide is True
    assert asked == [] and net.runs == [] and net.events == [] and _claims() == []
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")]


@needs_opa
def test_a_stamp_that_cannot_be_written_refuses_the_call_as_knights_own(net_scope, home, tmp_path, monkeypatch):
    # Fail closed: a daemon whose first call cannot bind it to its engagement runs nothing.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch)
    folder = home / "knight-net"
    folder.mkdir(parents=True)
    folder.chmod(0o500)
    try:
        result = run.execute(dict(ZAP_SCAN), *net_scope)
    finally:
        folder.chmod(0o700)
    assert result.status == "refused" and len(result.reasons) == 1
    assert result.reasons[0].startswith("knight-net's stamp for daemon net-1 cannot be written, so the daemon cannot be bound to engagement lab-001: ")
    assert result.failure_class == failure.INFRA_FATAL and result.run_wide is True and _failure(result) == "harness"
    assert net.runs == [] and net.events == [] and _claims() == [] and list(folder.iterdir()) == []


# --- Both gate asks name the daemon the call runs on ---------------------------------------------
# Failed before the change: neither ask named a daemon, so the gate could not hold web work to knight-net.


@needs_opa
def test_the_gate_sees_the_scope_daemon_at_the_first_ask_and_the_socket_daemon_at_the_second(net_scope, verified, home, tmp_path, monkeypatch):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch)
    asked = []
    real = run.gate.ask
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(call.get("daemon", "none")) or real(call, s, **k))
    # Under a scope naming knight-net a web call plans knight-net and runs on its socket; a scout call plans and runs on
    # the lanes daemon. A caller's own daemon value never reaches the gate.
    web = run.execute(dict(ZAP_SCAN, daemon="lanes"), *net_scope)
    assert web.status == "done", web.reasons
    scout = run.execute(dict(SCAN, daemon="knight-net"), *net_scope)
    assert scout.status == "done", scout.reasons
    assert asked == ["knight-net", "knight-net", "lanes", "lanes"]
    # The second ask names the daemon the call's identity names by socket, whatever the first ask planned: a web call
    # of a lanes scope that reached knight-net's socket reads lanes, then knight-net.
    asked.clear()
    monkeypatch.setattr(daemons, "for_call", lambda lane, verified_scope: net.daemon)
    routed = run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2])
    assert routed.status == "done", routed.reasons
    assert asked == ["lanes", "knight-net"]
    assert json.loads(sealed.text(routed.record))["daemon"]["host"] == f"unix://{sock}"


# --- run.py knight-net isolation refusals the boundary mutation left uncovered ------
# Each kills a named run.py mutation survivor; the per-line map is in M3b-pr1/builder/status.md. on_macos had no test
# of its own (run.on_macos was always stood in by _net_rows), so its sys.platform check, and the sys import it needs,
# went unexercised; the net-stamp error and mark paths below were reached only on their success side.


def test_on_macos_is_true_only_on_darwin(monkeypatch):
    # run.py:196 (import sys) and run.py:897 (== -> !=, and the return deleted): the first test that reads on_macos.
    monkeypatch.setattr(run.sys, "platform", "darwin")
    assert run.on_macos() is True
    monkeypatch.setattr(run.sys, "platform", "linux")
    assert run.on_macos() is False


def test_read_net_stamp_refuses_a_daemon_id_docker_would_not_give(home, monkeypatch):
    # run.py:963 (the raise) and run.py:960 (the `where` it is reported with): a daemon id that fails
    # container.DAEMON_ID is a NetStampError, not read as a path.
    with pytest.raises(run.NetStampError) as caught:
        run.read_net_stamp("not a daemon id")
    assert "for daemon not a daemon id" in str(caught.value)


@pytest.mark.parametrize("kind", ["good", "a folder", "too large"])
def test_read_net_stamp_closes_the_stamps_descriptor_whatever_it_read(home, monkeypatch, kind):
    # The descriptor read_net_stamp opens is closed after a good stamp, after one that is not a regular file and after
    # one over NET_STAMP_MAX bytes.
    import errno

    good = {"daemon_id": "net-1", "engagement": "lab-001", "spent": None}
    path = run.net_stamp_path("net-1")
    path.parent.mkdir(parents=True)
    if kind == "a folder":
        path.mkdir()
    else:
        path.write_text(json.dumps(good if kind == "good" else {**good, "spent": "x" * 70000}))
        path.chmod(0o600)
    opened = []
    real_open = os.open

    def recording_open(file, flags, *a, **k):
        fd = real_open(file, flags, *a, **k)
        if os.fspath(file) == os.fspath(path):
            opened.append(fd)
        return fd

    monkeypatch.setattr(run.os, "open", recording_open)
    if kind == "good":
        assert run.read_net_stamp("net-1") == good
    else:
        with pytest.raises(run.NetStampError, match="it is not a regular file" if kind == "a folder" else f"it is over {run.NET_STAMP_MAX} bytes"):
            run.read_net_stamp("net-1")
    assert len(opened) == 1
    with pytest.raises(OSError) as closed:
        os.fstat(opened[0])
    assert closed.value.errno == errno.EBADF


def test_mark_net_spent_writes_a_spent_stamp_when_the_old_one_cannot_be_read(home, monkeypatch):
    # run.py:1045 (found = None): a stamp that cannot be read is replaced by a spent one, not left unbound.
    def unreadable(_daemon_id):
        raise run.NetStampError("the stamp cannot be read")

    monkeypatch.setattr(run, "read_net_stamp", unreadable)
    assert run.mark_net_spent("net-1", "lab-001", "a reason") is None
    assert run.net_stamp_path("net-1").exists()


def test_mark_net_spent_keeps_the_first_reason_on_an_already_spent_daemon(home, monkeypatch):
    # run.py:1047 (the early return): a second mark leaves the first reason in place, it does not overwrite it.
    assert run.bind_net_stamp("net-1", "lab-001") is None
    assert run.mark_net_spent("net-1", "lab-001", "first reason") is None
    assert run.mark_net_spent("net-1", "lab-001", "second reason") is None
    assert _stamp(home, "net-1")["spent"] == "first reason"


def test_mark_net_spent_returns_the_reason_when_the_stamp_cannot_be_written(home, monkeypatch):
    # run.py:1054 (the error return): a write that fails is surfaced as the call's reason, not swallowed as success.
    def cannot_write(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(run.paths, "replace_private", cannot_write)
    reason = run.mark_net_spent("net-1", "lab-001", "a reason")
    assert reason is not None and "could not be marked for recreate" in reason


@needs_opa
def test_an_unstopped_knight_net_call_whose_mark_cannot_be_written_names_it(net_scope, home, tmp_path, monkeypatch):
    # run.py:599 (result.reasons gains the mark failure): an unstopped knight-net call whose daemon cannot be marked
    # for recreate carries that failure in its own reasons.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch)

    def scan(_r):
        net.remove_fails = RM_STALLED  # the tool guard sticks, so the call is unstopped
        return ZAP_JUICE_SHOP.read_bytes()

    net.answers = {"zap.baseline": scan}
    could_not_mark = "knight-net's daemon net-1 could not be marked for recreate: boom; recreate it"
    monkeypatch.setattr(run, "mark_net_spent", lambda *_a, **_k: could_not_mark)
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    assert result.status == "done" and _calls()[-1]["unstopped"] is True
    assert could_not_mark in result.reasons


@needs_opa
def test_a_failed_row_whose_recreate_mark_cannot_be_written_names_it(net_scope, home, tmp_path, monkeypatch):
    # run.py:1933 (reasons gains the mark failure): when a confinement row fails and the daemon cannot be marked for
    # recreate, the refusal carries both the failed row and the mark failure.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch, problems=[ROW_FILEVAULT])
    could_not_mark = "knight-net's daemon net-1 could not be marked for recreate: boom; recreate it"
    monkeypatch.setattr(run, "mark_net_spent", lambda *_a, **_k: could_not_mark)
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    assert result.status == "refused"
    assert f"{ROWS_FAILED}: {ROW_FILEVAULT}" in result.reasons and could_not_mark in result.reasons


# --- An unstopped knight-net call whose spent mark could not be written leaves its daemon taking no call ----
# Each test below failed before the change, at 472855e5 and at e7920429, and the lines and the case marked as pins held
# then too: the stamp was the one check, so when its spent mark could not be written the daemon kept taking calls
# (another target, the same target at two per target, any target after knight reconcile) while the first call's guard
# may still stand. The refusal now also stands on the engagement's verified audit chain, whose `call` entry carries
# `unstopped` and the daemon, and which is written whether or not the stamp is.

SECOND_TARGET = "dvwa.lab.test"
NET_CHILD = Path(__file__).resolve().parent / "net_call_child.py"


def _chain_refused(seq, daemon_id="net-1"):
    return (f"knight-net's daemon {daemon_id} takes no further call: audit chain entry {seq} records a call on it whose "
            f"container or guard may still stand; {RECREATE} before its next call")


@pytest.fixture
def two_target_net_scope(tmp_path):
    """The lab scope with web_daemon knight-net and a second lab target, signed: (scope file, verified scope, public key)."""
    path = tmp_path / "net2.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["web_daemon"] = "knight-net"
    doc["scope"]["targets"] = ["juice-shop.lab.test", SECOND_TARGET]
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "net2.key", tmp_path / "net2.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, scope.verify(path, public), public


@pytest.fixture
def stamp_folder(home):
    """The Knight home's knight-net stamp folder, made writable again when the test ends so its files can be removed."""
    folder = home / "knight-net"
    yield folder
    if folder.exists():
        folder.chmod(0o700)


def _net_two_targets(monkeypatch, tmp_path):
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    for fake in (lanes, net):
        fake.names[SECOND_TARGET] = "172.18.0.3"
    _net_rows(monkeypatch)
    return lanes, net, sock


def _unmarked_call(net, folder, sc, public, per_target=1, **kw):
    """One knight-net call that ends unstopped with its spent mark unwritten: its tool guard's removal is not confirmed,
    and inside the tool, after the call's bind wrote the stamp, the stamp folder is made read-only. Gives its `call` entry."""

    def scan(_r):
        net.remove_fails = RM_STALLED
        folder.chmod(0o555)
        return ZAP_JUICE_SHOP.read_bytes()

    net.answers["zap.baseline"] = scan
    first = run.execute(dict(ZAP_SCAN, **kw), sc, public, per_target=per_target)
    net.remove_fails = None
    net.answers["zap.baseline"] = lambda r: ZAP_JUICE_SHOP.read_bytes()
    entry = [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    assert first.status == "done" and entry["data"]["unstopped"] is True, first.reasons
    assert any(r.startswith(f"knight-net's daemon {net.daemon_id} could not be marked for recreate: ") for r in first.reasons)
    assert _stamp(folder.parent, net.daemon_id)["spent"] is None
    return entry


def _spent_nothing(before, result, net, ran):
    """A call refused before its claim: no tool ran and the chain gained only its `call` entry, so it spent no plan
    rank, no approval and no address slot."""
    assert result.status == "refused" and len(net.tools) == ran
    assert [e["kind"] for e in audit.read("lab-001")[before:]] == ["call"]
    record = json.loads(sealed.text(result.record))
    assert record["start_entry"] is None and "isolation_basis" not in record


@needs_opa
def test_an_unmarked_knight_net_daemon_takes_no_further_call_until_it_is_recreated(two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch):
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    first = _unmarked_call(net, stamp_folder, sc, public)
    claims, spends = len(_claims()), len(_spends())
    # The shown run's later calls, each of which ran: the same target at two per target, and another target. Each is
    # refused by the chain, for the whole run, before its claim, naming the first call's entry.
    for call, kw in ((dict(ZAP_SCAN, run_id="z2"), {"per_target": 2}), (dict(ZAP_SCAN, run_id="z3", target=SECOND_TARGET), {})):
        before, ran = len(audit.read("lab-001")), len(net.tools)
        later = run.execute(call, sc, public, **kw)
        _still_unmarked(later, _chain_refused(first["seq"]))
        assert later.failure_class == failure.POLICY and later.run_wide is True
        _spent_nothing(before, later, net, ran)
    assert (len(_claims()), len(_spends())) == (claims, spends)
    # Another engagement stays refused by the stamp the first call bound, which names lab-001 (pin).
    other = run.execute(dict(ZAP_SCAN, engagement="lab-002", run_id="y1"), *_net_scope_of(tmp_path, "lab-002"))
    _refused_by_stamp(other, f"knight-net's daemon net-1 served engagement lab-001; {RECREATE} before engagement lab-002", net, "lab-002")
    # vm/knight-net.sh delete, create, build and start: the new daemon reports a new id, and the same target at two per
    # target runs on it, its slot free since no refused call took one.
    net.daemon_id = "net-2"
    stamp_folder.chmod(0o700)
    recreated = run.execute(dict(ZAP_SCAN, run_id="z4"), sc, public, per_target=2)
    assert recreated.status == "done", recreated.reasons
    assert json.loads(sealed.text(recreated.record))["daemon"]["id"] == "net-2"


@needs_opa
def test_a_call_the_chain_refuses_on_an_unmarked_knight_net_daemon_spends_no_approval(two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch):
    # The calls the test above refuses carry no approval, so it spends none by construction. A call
    # with a signed approval is refused by the chain after its approval verifies and before its commit, so its nonce
    # stays unspent in the chain and the ledger, and the same approval runs the call on the recreated daemon.
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    first = _unmarked_call(net, stamp_folder, sc, public)
    call = dict(ZAP_SCAN, run_id="z2")
    dry = run.execute(dict(call), sc, public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    signed = approval.sign(dry.call, "operator-1", tmp_path / "net2.key")
    spends, ran = len(_spends()), len(net.tools)
    assert spends == 0
    later = run.execute(dict(call), sc, public, approval_doc=signed, per_target=2)
    _still_unmarked(later, _chain_refused(first["seq"]))
    assert len(_spends()) == spends and len(net.tools) == ran
    assert signed["nonce"] not in json.dumps(audit.read("lab-001"))
    net.daemon_id = "net-2"
    stamp_folder.chmod(0o700)
    recreated = run.execute(dict(call), sc, public, approval_doc=signed, per_target=2)
    assert recreated.status == "done", recreated.reasons
    assert [s["data"]["nonce"] for s in _spends()] == [signed["nonce"]], _spends()


@needs_opa
def test_knight_reconcile_does_not_clear_an_unmarked_knight_net_daemon(two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, capsys):
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    first = _unmarked_call(net, stamp_folder, sc, public)
    # Reconcile confirms the guard gone and releases the first call's start, as it did in the shown run.
    assert cli.main(["reconcile", "lab-001"]) == 0, capsys.readouterr()
    assert audit.open_starts(audit.entries("lab-001")) == []
    # A released start is no recreated daemon: every target stays refused on net-1.
    for n, target in enumerate(("juice-shop.lab.test", SECOND_TARGET)):
        before, ran = len(audit.read("lab-001")), len(net.tools)
        later = run.execute(dict(ZAP_SCAN, run_id=f"z{n + 2}", target=target), sc, public)
        _still_unmarked(later, _chain_refused(first["seq"]))
        _spent_nothing(before, later, net, ran)
    net.daemon_id = "net-2"
    stamp_folder.chmod(0o700)
    recreated = run.execute(dict(ZAP_SCAN, run_id="z9"), sc, public)
    assert recreated.status == "done", recreated.reasons


@needs_opa
@pytest.mark.parametrize("later", ["another target", "same target at two per target", "after knight reconcile", "recreated daemon"])
def test_an_unmarked_knight_net_daemon_refuses_a_later_knight_run_started_as_a_new_program(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, capsys, later):
    # A new program, never a fork: the child sets up its own stand-in daemons, never saw the first call and holds
    # nothing of this process, so what refuses it is on disk, in the chain. Each of the shown run's three later calls
    # is refused there, and a recreated daemon's new id runs.
    from childenv import child_env
    from knight import opa

    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    path, sc, public = two_target_net_scope
    first = _unmarked_call(net, stamp_folder, sc, public)
    call = dict(ZAP_SCAN, run_id="z2", **({"target": SECOND_TARGET} if later == "another target" else {}))
    more = {"same target at two per target": ["net-1", "2"], "recreated daemon": ["net-2", "2"]}.get(later, [])
    if later == "after knight reconcile":
        # Reconcile confirms the guard gone and releases the first call's start, so its address is free again.
        assert cli.main(["reconcile", "lab-001"]) == 0, capsys.readouterr()
        assert audit.open_starts(audit.entries("lab-001")) == []
    if later == "recreated daemon":
        stamp_folder.chmod(0o700)
    call_file = tmp_path / "call-z2.json"
    call_file.write_text(json.dumps(call))
    proc = subprocess.run([sys.executable, str(NET_CHILD), str(opa.path()), str(path), str(public), str(call_file), *more],
                          env=child_env(home, LIMA_HOME=str(tmp_path / "vms")), stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=300, check=False, cwd=tmp_path)
    assert proc.returncode == 0 and proc.stderr == "", proc.stderr
    said = json.loads(proc.stdout.splitlines()[-1])
    assert said["knight"] == str(ROOT / "src" / "knight" / "__init__.py")
    assert said["stderr"] == "", said
    entry = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    assert entry["run_id"] == "z2", entry
    if later == "recreated daemon":
        # vm/knight-net.sh delete, create, build and start: the new id runs, its batch exit 0 (pin, the case that ran
        # before the change too).
        assert said["code"] == 0 and said["ran"] == ["zap.baseline"], said
        assert said["stdout"].splitlines()[0].split()[:4] == ["0", "done", "zap", "juice-shop.lab.test"], said
        assert entry["status"] == "done" and entry["daemon"]["id"] == "net-2", entry
        return
    assert said["ran"] == [] and said["code"] == 2, said
    # The child retried the spent mark into the still read-only stamp folder, and its reasons say the mark is still missing.
    assert entry["status"] == "refused" and entry["start_entry"] is None
    assert len(entry["reasons"]) == 2 and entry["reasons"][0] == _chain_refused(first["seq"]) and _could_not_mark(entry["reasons"][1]), entry
    out = said["stdout"].splitlines()
    if more:
        # A batch prints one row a call, its reasons joined.
        assert out[0].split()[:4] == ["0", "refused", "zap", "juice-shop.lab.test"], said
        assert out[0].endswith(f"juice-shop.lab.test  {'; '.join(entry['reasons'])}"), said
    else:
        assert out[:3] == ["refused", *[f"  - {r}" for r in entry["reasons"]]], said
    assert len(net.tools) == 1 and _stamp(home, "net-1")["spent"] is None


@needs_opa
@pytest.mark.parametrize("error", ["broken", "lock held"])
def test_a_chain_that_cannot_be_read_refuses_a_knight_net_call(net_scope, stamp_folder, home, tmp_path, monkeypatch, error):
    # Fail closed: the chain is read once the call knows its daemon, and a read that raises there refuses the call, in
    # the chain's own class (a lock that stayed held is Knight's, never counted).
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch)
    asked = []
    real_identity, real_entries = net.identity, audit.entries
    monkeypatch.setattr(net, "identity", lambda: asked.append(True) or real_identity())

    def entries(engagement):
        # The first chain read after the call asked its daemon raises; every other read is the real one.
        if asked == [True]:
            asked.append(False)
            raise audit.AuditError("line 2 does not chain") if error == "broken" else audit.LockTimeout("the chain lock stayed held")
        return real_entries(engagement)

    monkeypatch.setattr(audit, "entries", entries)
    before = len(audit.read("lab-001"))
    result = run.execute(dict(ZAP_SCAN), *net_scope)
    said = "line 2 does not chain" if error == "broken" else "the chain lock stayed held"
    assert result.reasons == [f"the audit chain of engagement lab-001 cannot be read and verified, so whether a call may still run "
                              f"on knight-net's daemon net-1 cannot be checked, and no call runs on it: {said}"]
    assert result.failure_class == (failure.POLICY if error == "broken" else failure.INFRA_TRANSIENT) and result.run_wide is True
    assert net.tools == [] and net.runs == [] and asked == [True, False]
    assert "call_started" not in [e["kind"] for e in audit.read("lab-001")[before:]] and _claims() == []


@needs_opa
@pytest.mark.parametrize(("daemon_id", "said"), [(None, "missing"), (7, "not a string")], ids=["missing", "not a string"])
def test_an_unstopped_knight_net_entry_with_no_usable_daemon_id_refuses_every_knight_net_call(two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, daemon_id, said):
    # An entry that says its call ran on knight-net's daemon and carries no id Knight can match cannot be matched against
    # any daemon, so Knight cannot vouch for this one, a recreated daemon's new id included. Written by the real chain
    # writer, its daemon's id taken out or made a number on the way in, since this tree's identity check gives none.
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    real_append = audit.append

    def append(engagement, kind, data, *a, **k):
        if kind == "call" and data.get("unstopped"):
            data = {**data, "daemon": {key: v for key, v in data["daemon"].items() if key != "id"} | ({"id": daemon_id} if daemon_id is not None else {})}
        return real_append(engagement, kind, data, *a, **k)

    monkeypatch.setattr(audit, "append", append)
    first = _unmarked_call(net, stamp_folder, sc, public)
    assert ("id" in first["data"]["daemon"]) is (daemon_id is not None)
    for daemon in ("net-1", "net-2"):
        net.daemon_id = daemon
        before, ran = len(audit.read("lab-001")), len(net.tools)
        later = run.execute(dict(ZAP_SCAN, run_id=f"z-{daemon}", target=SECOND_TARGET), sc, public)
        assert later.reasons == [
            f"knight-net's daemon {daemon} takes no call of engagement lab-001: audit chain entry {first['seq']} records a call on "
            f"knight-net's daemon whose container or guard may still stand, and its daemon id is {said}, so Knight cannot match "
            f"it against this daemon or vouch for it"
        ]
        assert later.failure_class == failure.POLICY and later.run_wide is True
        _spent_nothing(before, later, net, ran)
    # Another engagement's chain holds no such entry, so it runs on the recreated daemon (runtime.md).
    stamp_folder.chmod(0o700)
    other = run.execute(dict(ZAP_SCAN, engagement="lab-002", run_id="y1"), *_net_scope_of(tmp_path, "lab-002"))
    assert other.status == "done", other.reasons


@needs_opa
@pytest.mark.parametrize("earlier", ["ordinary daemon", "no daemon field"])
def test_an_unstopped_entry_that_is_no_knight_net_call_refuses_no_knight_net_call(two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, earlier):
    # Scoped so failing closed never locks an engagement out: an unstopped call on the ordinary daemon, and an entry
    # with no daemon field (it predates the field), are no knight-net calls, and a knight-net call runs beside them.
    # The knight-net call that then ends unmarked is the one a later call is refused by, and the reason names it.
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    # The ordinary daemon reports knight-net's id, so the scout entry's id matches this daemon and only
    # its name and host, which name no knight-net daemon, keep it from refusing the knight-net calls below.
    lanes.daemon_id = net.daemon_id
    if earlier == "no daemon field":
        real_append = audit.append

        def append(engagement, kind, data, *a, **k):
            if kind == "call" and data.get("lane") == "scout":
                data = {key: v for key, v in data.items() if key != "daemon"}
            return real_append(engagement, kind, data, *a, **k)

        monkeypatch.setattr(audit, "append", append)

    def scan(_r):
        lanes.remove_fails = RM_STALLED
        return NMAP_XML

    lanes.answers["nmap.service_scan"] = scan
    scout = run.execute(dict(SCAN), sc, public)
    lanes.remove_fails = None
    ordinary = _calls()[-1]
    assert scout.status == "done" and ordinary["unstopped"] is True, scout.reasons
    assert ("daemon" in ordinary) is (earlier == "ordinary daemon")
    if earlier == "ordinary daemon":
        assert ordinary["daemon"]["id"] == "net-1" and ordinary["daemon"]["name"] != "knight-net", ordinary["daemon"]
    # The scout call's start still holds the address, so the knight-net calls on the same target run at two per target
    # (pin: this knight-net call ran before the change too).
    web = run.execute(dict(ZAP_SCAN), sc, public, per_target=2)
    assert web.status == "done", web.reasons
    marked = _unmarked_call(net, stamp_folder, sc, public, run_id="z2", per_target=2)
    later = run.execute(dict(ZAP_SCAN, run_id="z3"), sc, public, per_target=3)
    _still_unmarked(later, _chain_refused(marked["seq"]))


# --- The retry: the next call on a daemon the chain refuses writes the spent mark again ---------------------
# Each test below failed before the change, at 9c1c4e94, except
# test_a_failed_row_whose_mark_cannot_be_written_does_not_refuse_another_engagement, a pin that passes at every
# commit: a call the chain refused wrote no mark, so the stamp stayed unspent and the terminal never said the mark was
# still missing; and a call whose confinement rows failed, with its mark unwritten, left nothing that refused the next
# call once the rows passed again.

SPENT_UNSTOPPED_LAB = "a call of engagement lab-001 may still run on it"
SPENT_ROWS_LAB = "its confinement rows failed inside a call of engagement lab-001"


def _could_not_mark(reason, daemon_id="net-1"):
    """Whether `reason` is mark_net_spent's own failure for `daemon_id`, whatever the operating system's error said."""
    return (reason.startswith(f"knight-net's daemon {daemon_id} could not be marked for recreate: ")
            and reason.endswith(f"; {RECREATE} before its next call"))


def _still_unmarked(result, chained):
    """A call the chain refused whose retried mark still could not be written: the chain's reason, then the mark's."""
    assert len(result.reasons) == 2 and result.reasons[0] == chained and _could_not_mark(result.reasons[1]), result.reasons


def _rows_chain_refused(seq, daemon_id="net-1"):
    return (f"knight-net's daemon {daemon_id} takes no further call: audit chain entry {seq} records that its confinement "
            f"rows failed inside a call; {RECREATE} before its next call")


@needs_opa
@pytest.mark.parametrize("writable", [True, False], ids=["mark now written", "mark still unwritten"])
def test_the_next_call_on_an_unmarked_knight_net_daemon_retries_the_mark_and_is_still_refused(two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, writable):
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    first = _unmarked_call(net, stamp_folder, sc, public)
    if writable:
        stamp_folder.chmod(0o700)
    before, ran = len(audit.read("lab-001")), len(net.tools)
    later = run.execute(dict(ZAP_SCAN, run_id="z2", target=SECOND_TARGET), sc, public)
    # Refused by the chain either way, before its claim: a mark written now does not let this call run.
    assert later.failure_class == failure.POLICY and later.run_wide is True
    _spent_nothing(before, later, net, ran)
    if not writable:
        _still_unmarked(later, _chain_refused(first["seq"]))
        assert _stamp(home, "net-1")["spent"] is None
        return
    assert later.reasons == [_chain_refused(first["seq"])]
    assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": SPENT_UNSTOPPED_LAB}
    # From here the stamp, the fast path, refuses first.
    again = run.execute(dict(ZAP_SCAN, run_id="z3"), sc, public)
    _refused_by_stamp(again, f"knight-net's daemon net-1 is marked for recreate: {SPENT_UNSTOPPED_LAB}; {RECREATE} before its next call", net)


@needs_opa
@pytest.mark.parametrize("writable", [True, False], ids=["mark now written", "mark still unwritten"])
def test_a_failed_row_whose_mark_cannot_be_written_leaves_its_daemon_taking_no_further_call(net_scope, home, tmp_path, monkeypatch, writable):
    # SPENT_ROWS's second means: the refused call's own chain entry, which names the daemon and gives the failed rows as
    # its first reason. The rows are read again on every call, but rows that pass again do not undo a failed one
    # (decision 0020, as amended: recreated on any doctor failure), so the next call is refused and retries the mark.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    real_replace = run.paths.replace_private
    failing = [True]

    def replace(path, data, *a, **k):
        if failing[0] and Path(path) == run.net_stamp_path("net-1"):
            raise OSError("the volume is read-only")
        return real_replace(path, data, *a, **k)

    monkeypatch.setattr(run.paths, "replace_private", replace)
    _net_rows(monkeypatch, problems=[ROW_FILEVAULT])
    first = run.execute(dict(ZAP_SCAN), *net_scope)
    assert first.status == "refused" and len(first.reasons) == 2, first.reasons
    assert first.reasons[0] == f"{ROWS_FAILED}: {ROW_FILEVAULT}" and _could_not_mark(first.reasons[1])
    assert _stamp(home, "net-1") is None
    entry = [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    # The rows pass again, as once FileVault is turned on.
    _net_rows(monkeypatch)
    failing[0] = not writable
    before = len(audit.read("lab-001"))
    later = run.execute(dict(ZAP_SCAN, run_id="z2"), *net_scope)
    assert later.status == "refused", later.reasons
    assert later.failure_class == failure.POLICY and later.run_wide is True
    assert net.tools == [] and net.runs == [] and _claims() == []
    assert [e["kind"] for e in audit.read("lab-001")[before:]] == ["call"]
    if not writable:
        _still_unmarked(later, _rows_chain_refused(entry["seq"]))
        assert _stamp(home, "net-1") is None
        return
    assert later.reasons == [_rows_chain_refused(entry["seq"])]
    assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": SPENT_ROWS_LAB}
    again = run.execute(dict(ZAP_SCAN, run_id="z3"), *net_scope)
    _refused_by_stamp(again, f"knight-net's daemon net-1 is marked for recreate: {SPENT_ROWS_LAB}; {RECREATE} before its next call", net)
    # vm/knight-net.sh delete, create, build and start: the new daemon reports a new id and runs.
    net.daemon_id = "net-2"
    recreated = run.execute(dict(ZAP_SCAN, run_id="z4"), *net_scope)
    assert recreated.status == "done", recreated.reasons


@needs_opa
def test_a_failed_row_whose_mark_cannot_be_written_does_not_refuse_another_engagement(net_scope, home, tmp_path, monkeypatch):
    # A pin of the gap LIMITATIONS.md names: a call refused for its rows binds no stamp, so with the
    # mark unwritten nothing on disk names the daemon, and another engagement's chain holds no entry of it. Once the
    # mark can be written and the rows pass, the other engagement's first call binds the daemon and runs.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    real_replace = run.paths.replace_private
    failing = [True]

    def replace(path, data, *a, **k):
        if failing[0] and Path(path) == run.net_stamp_path("net-1"):
            raise OSError("the volume is read-only")
        return real_replace(path, data, *a, **k)

    monkeypatch.setattr(run.paths, "replace_private", replace)
    _net_rows(monkeypatch, problems=[ROW_FILEVAULT])
    first = run.execute(dict(ZAP_SCAN), *net_scope)
    assert first.reasons[0] == f"{ROWS_FAILED}: {ROW_FILEVAULT}" and _could_not_mark(first.reasons[1]), first.reasons
    assert _stamp(home, "net-1") is None
    _net_rows(monkeypatch)
    failing[0] = False
    other = run.execute(dict(ZAP_SCAN, engagement="lab-002", run_id="y1"), *_net_scope_of(tmp_path, "lab-002"))
    assert other.status == "done", other.reasons
    assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-002", "spent": None}


# --- The terminal: an unstopped knight-net call says what may still stand and that its daemon takes no call --
# Each test below failed before the change, except the lines marked as pins and two tests: the terminal of knight run
# printed the status, the mark failure when there was one, the evidence and the record, and nothing of the record's
# cleanup text, the daemon, or that the daemon takes no further call until it is recreated.
# test_a_batch_that_holds_an_osint_lookup_prints_its_rows_and_its_counts failed first only at 15c3e182, and
# test_a_failed_knight_net_call_whose_kill_was_not_confirmed_and_whose_mark_is_unwritten_refuses_the_next_call failed
# first only at e7920429, where it guards the mutant whose chain refusal reads only done entries. The exit status of
# every call is today's: a done call exits 0 whatever it left standing, until the owner picks its exit (LIMITATIONS.md).


def _net_cli(path, public, tmp_path, call, *more):
    """knight run --call on `call`, through the command line, as an operator runs it."""
    name = tmp_path / f"call-{call['run_id']}.json"
    name.write_text(json.dumps(call))
    return cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(name), *more])


def _standing(sock, cleanup=None, daemon_id="net-1"):
    """The lines the terminal prints for a call that ended unstopped on knight-net's daemon `daemon_id`."""
    return [
        *([f"cleanup: {cleanup}"] if cleanup else []),
        f"daemon: knight-net at unix://{sock}, daemon id {daemon_id}",
        f"warning: a guard or container of this call may still stand on knight-net's daemon {daemon_id}, and this daemon "
        f"takes no further call until it is recreated; {RECREATE}",
    ]


def _cleaned(cleanup):
    """The terminal's own cleanup lines for a call whose daemon did not confirm its containers were removed, as
    cli._cleanup_lines words them on main for a call on any daemon; a knight-net call's standing lines follow them."""
    return [f"the call finished, but its daemon did not confirm its containers were removed: {cleanup}",
            "a container of this call may still run; once this command has ended, knight reconcile lab-001 removes it, or "
            "knight halt lab-001 --reason 'a call may still run' stops the engagement and kills it"]


def _one_record(run_id, status):
    (path,) = records.run_dir("lab-001", run_id).glob(f"*-{status}.json")
    return path, json.loads(sealed.text(path))


@needs_opa
@pytest.mark.parametrize("writable", [False, True], ids=["mark unwritten", "mark written"])
def test_an_unstopped_knight_net_call_says_on_its_terminal_what_may_still_stand_and_that_its_daemon_takes_no_further_call(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, capsys, writable):
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    path, _, public = two_target_net_scope

    def scan(_r):
        net.remove_fails = RM_STALLED
        if not writable:
            stamp_folder.chmod(0o555)
        return ZAP_JUICE_SHOP.read_bytes()

    net.answers["zap.baseline"] = scan
    capsys.readouterr()
    code = _net_cli(path, public, tmp_path, dict(ZAP_SCAN))
    out, err = capsys.readouterr()
    net.remove_fails = None
    net.answers["zap.baseline"] = lambda r: ZAP_JUICE_SHOP.read_bytes()
    # The exit status of a done call is today's, whatever it left standing (pin): the owner picks whether that changes.
    assert code == 0 and err == "", err
    record_path, record = _one_record("z1", "done")
    first = [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    entry = first["data"]
    # The call stays done and its findings are kept: the record and the chain entry are what they were (pin).
    assert record["status"] == entry["status"] == "done" and record["unstopped"] is entry["unstopped"] is True
    assert record["alerts"] and record["cleanup"] == entry["cleanup"]
    assert record["cleanup"].startswith("egress guard ") and record["cleanup"].endswith(f" may not have been removed: {RM_STALLED}")
    assert len(record["reasons"]) == (0 if writable else 1) and all(_could_not_mark(r) for r in record["reasons"])
    lines = out.splitlines()
    shown = len(record["reasons"])
    assert lines[:1 + shown] == ["done", *[f"  - {r}" for r in record["reasons"]]], out
    # The record's cleanup text, once, in the terminal's own cleanup lines, then the daemon and in plain words what may
    # still stand and that the daemon takes no further call until it is recreated, with the command.
    assert lines[1 + shown:5 + shown] == [f"  - {line}" for line in [*_cleaned(record["cleanup"]), *_standing(sock)]], out
    assert lines[5 + shown:] == [f"evidence: {record['evidence_sha256']}", f"record: {record_path}"], out
    # A refused later call: exit 2 as today. A mark written makes the stamp, the fast path, refuse it; a mark still
    # unwritten leaves it to the chain, whose reason names the earlier call's entry (a pin).
    assert _net_cli(path, public, tmp_path, dict(ZAP_SCAN, run_id="z2", target=SECOND_TARGET)) == 2
    later = capsys.readouterr().out.splitlines()
    if writable:
        assert later[:2] == ["refused", f"  - knight-net's daemon net-1 is marked for recreate: {SPENT_UNSTOPPED_LAB}; {RECREATE} before its next call"], later
    else:
        assert later[:2] == ["refused", f"  - {_chain_refused(first['seq'])}"], later
    # A refused call left nothing standing, so it prints none of the lines above.
    assert not any(line.startswith(("cleanup: ", "daemon: ", "warning: ")) for line in later), later
    assert len(net.tools) == 1


@needs_opa
def test_a_knight_net_call_whose_kill_was_not_confirmed_says_its_daemon_takes_no_further_call(net_scope, stamp_folder, home, tmp_path, monkeypatch, capsys):
    # A tool that never finished and whose kill knight-net's daemon did not confirm fails, exit 1 as today (pin), and
    # its reason says its container may still run. It has no cleanup text, so the terminal adds the daemon and the
    # warning alone.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch)
    net.hang = lambda r: not r.resolving
    net.kill_fails = STALLED
    capsys.readouterr()
    code = _net_cli(tmp_path / "net.yaml", net_scope[1], tmp_path, dict(ZAP_SCAN))
    out, err = capsys.readouterr()
    assert code == 1 and err == "", err
    record_path, record = _one_record("z1", "failed")
    assert record["unstopped"] is True and "cleanup" not in record
    lines = out.splitlines()
    assert lines[:1 + len(record["reasons"])] == ["failed", *[f"  - {r}" for r in record["reasons"]]], out
    assert any(r.endswith("may still run") for r in record["reasons"]), record["reasons"]
    assert lines[1 + len(record["reasons"]):] == [*[f"  - {line}" for line in _standing(sock)], f"record: {record_path}"], out


@needs_opa
def test_a_failed_knight_net_call_whose_kill_was_not_confirmed_and_whose_mark_is_unwritten_refuses_the_next_call(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch):
    # Every other chain refusal starts from a done call, so a refusal that read only done entries passed
    # them. A tool that never finished, whose kill knight-net's daemon did not confirm and whose spent mark could not be
    # written, fails unstopped, and its entry refuses the next call on another target, which retries the mark.
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope

    def hang(r):
        # Inside the tool, after the call's bind wrote the stamp, the stamp folder is made read-only.
        if r.resolving:
            return False
        stamp_folder.chmod(0o555)
        return True

    net.hang = hang
    net.kill_fails = STALLED
    first = run.execute(dict(ZAP_SCAN), sc, public)
    net.hang = lambda r: False
    net.kill_fails = None
    entry = [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    assert first.status == entry["data"]["status"] == "failed" and entry["data"]["unstopped"] is True, first.reasons
    assert any(_could_not_mark(r) for r in first.reasons) and _stamp(home, "net-1")["spent"] is None, first.reasons
    before, ran = len(audit.read("lab-001")), len(net.tools)
    later = run.execute(dict(ZAP_SCAN, run_id="z2", target=SECOND_TARGET), sc, public)
    _still_unmarked(later, _chain_refused(entry["seq"]))
    assert later.failure_class == failure.POLICY and later.run_wide is True
    _spent_nothing(before, later, net, ran)


@needs_opa
def test_an_unstopped_knight_net_call_in_a_batch_says_so_beneath_its_row(two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, capsys):
    # knight run --calls prints one row a call: an unstopped knight-net call's row gets the same lines beneath it, and
    # the batch exits 0 as today when every call is done (pin).
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    path, _, public = two_target_net_scope

    def scan(_r):
        net.remove_fails = RM_STALLED
        return ZAP_JUICE_SHOP.read_bytes()

    net.answers["zap.baseline"] = scan
    calls = tmp_path / "calls.json"
    calls.write_text(json.dumps([dict(ZAP_SCAN)]))
    capsys.readouterr()
    code = cli.main(["run", "--scope", str(path), "--pub", str(public), "--calls", str(calls), "--workers", "1"])
    out, err = capsys.readouterr()
    net.remove_fails = None
    assert code == 0, (out, err)
    _, record = _one_record("z1", "done")
    lines = out.splitlines()
    assert lines[0].split()[:4] == ["0", "done", "zap", "juice-shop.lab.test"], out
    assert lines[1:5] == [f"       {line}" for line in [*_cleaned(record["cleanup"]), *_standing(sock)]], out
    assert lines[5] == "1 done, 0 refused, 0 failed, 0 halted", out


def test_a_batch_that_holds_an_osint_lookup_prints_its_rows_and_its_counts(verified, home, tmp_path, monkeypatch, capsys):
    # Failed before its fix: dispatch.execute_many gives an osint lookup its own osint.Result, which has
    # no `standing`, and the batch printer read r.standing of every row, so a batch holding a lookup raised
    # AttributeError after its first row and exited 1 in place of 0, with no counts.
    from knight import dispatch

    lookup = {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh", "target": "example.com"}
    calls = [dict(SCAN), lookup]
    given = dispatch.Results([run.Result("done", dict(SCAN)), osint.Result("done", dict(lookup))])
    monkeypatch.setattr(dispatch, "execute_many", lambda *a, **k: given)
    calls_file = tmp_path / "calls-osint.json"
    calls_file.write_text(json.dumps(calls))
    capsys.readouterr()
    code = cli.main(["run", "--scope", str(verified[3]), "--pub", str(verified[2]), "--calls", str(calls_file)])
    out, err = capsys.readouterr()
    assert code == 0, (out, err)
    lines = out.splitlines()
    assert [line.split()[:4] for line in lines[:2]] == [["0", "done", "nmap", "juice-shop.lab.test"], ["1", "done", "crtsh", "example.com"]], out
    assert lines[2:] == ["2 done, 0 refused, 0 failed, 0 halted"], out


# --- A knight-net call whose mark and whose own call entry were both never written ----------
# Each test below failed before its fix, at 32103409: the chain refusal read only `call` entries, so a knight-net call
# that ended unstopped with its spent mark, and then its own `call` entry, both refused (one full disk does both) left
# only its start in the chain, and the next call on that daemon ran while the first call's guard may still stand.


def _start_refused(seq, daemon_id="net-1"):
    return (f"knight-net's daemon {daemon_id} takes no further call: audit chain entry {seq} records the start of a call on "
            f"it whose outcome was never written, so its container or guard may still stand; {RECREATE} before its next call")


def _outcome_unwritten(net, folder, sc, public, monkeypatch, start_id=True):
    """One knight-net call that ends unstopped with neither its spent mark nor its `call` entry written: its guard's
    removal is not confirmed, the stamp folder is made read-only inside the tool, and the chain refuses the outcome
    entry. Gives its start entry and the error knight run raised. With `start_id` False the caller has made the start's
    daemon id unusable on its way into the chain."""
    real_append = audit.append

    def append(engagement, kind, data, *a, **k):
        if kind == "call" and data.get("unstopped"):
            raise audit.AuditError("the volume is full")
        return real_append(engagement, kind, data, *a, **k)

    def scan(_r):
        net.remove_fails = RM_STALLED
        folder.chmod(0o555)
        return ZAP_JUICE_SHOP.read_bytes()

    monkeypatch.setattr(audit, "append", append)
    net.answers["zap.baseline"] = scan
    with pytest.raises(audit.AuditError) as raised:
        run.execute(dict(ZAP_SCAN), sc, public)
    monkeypatch.setattr(audit, "append", real_append)
    net.remove_fails = None
    net.answers["zap.baseline"] = lambda r: ZAP_JUICE_SHOP.read_bytes()
    chain = audit.read("lab-001")
    assert [e["kind"] for e in chain if e["kind"] == "call"] == []
    (start,) = [e for e in chain if e["kind"] == audit.CALL_STARTED]
    assert (start["data"]["daemon"].get("id") == net.daemon_id) is start_id
    assert _stamp(folder.parent, net.daemon_id)["spent"] is None
    return start, str(raised.value)


@needs_opa
def test_a_knight_net_call_whose_mark_and_call_entry_were_never_written_leaves_its_daemon_taking_no_further_call(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch):
    from childenv import child_env
    from knight import opa, reconcile

    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    path, sc, public = two_target_net_scope
    start, _ = _outcome_unwritten(net, stamp_folder, sc, public, monkeypatch)
    # While a live process holds the start's lease, as a call still running does, the start is that call's own and
    # refuses nothing: a later call on the same target at two per target runs beside it.
    with reconcile.lease("lab-001", start["data"]["call_id"]):
        live = run.execute(dict(ZAP_SCAN, run_id="z2"), sc, public, per_target=2)
    assert live.status == "done", live.reasons
    # Its lease free, the start refuses the next call on another target, for the whole run and before its claim, and
    # that call retries the mark into the still read-only folder.
    before, ran = len(audit.read("lab-001")), len(net.tools)
    later = run.execute(dict(ZAP_SCAN, run_id="z3", target=SECOND_TARGET), sc, public)
    _still_unmarked(later, _start_refused(start["seq"]))
    assert later.failure_class == failure.POLICY and later.run_wide is True
    _spent_nothing(before, later, net, ran)
    # A new program that never saw the first call is refused by the same start.
    call_file = tmp_path / "call-z4.json"
    call_file.write_text(json.dumps(dict(ZAP_SCAN, run_id="z4", target=SECOND_TARGET)))
    proc = subprocess.run([sys.executable, str(NET_CHILD), str(opa.path()), str(path), str(public), str(call_file)],
                          env=child_env(home, LIMA_HOME=str(tmp_path / "vms")), stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=300, check=False, cwd=tmp_path)
    assert proc.returncode == 0 and proc.stderr == "", proc.stderr
    said = json.loads(proc.stdout.splitlines()[-1])
    assert said["ran"] == [] and said["code"] == 2, said
    assert said["stdout"].splitlines()[:2] == ["refused", f"  - {_start_refused(start['seq'])}"], said
    # The stamp folder written again, the next refusal writes the mark, and from there the stamp refuses first.
    stamp_folder.chmod(0o700)
    marked = run.execute(dict(ZAP_SCAN, run_id="z5", target=SECOND_TARGET), sc, public)
    assert marked.reasons == [_start_refused(start["seq"])]
    assert _stamp(home, "net-1")["spent"] == SPENT_UNSTOPPED_LAB
    # vm/knight-net.sh delete, create, build and start: the new daemon reports a new id and runs.
    net.daemon_id = "net-2"
    recreated = run.execute(dict(ZAP_SCAN, run_id="z6"), sc, public, per_target=2)
    assert recreated.status == "done", recreated.reasons


@needs_opa
def test_a_lease_file_left_by_a_process_that_ended_counts_as_free_so_the_unanswered_start_still_refuses(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch):
    # _lease_held made to answer "held" once its lock attempt succeeds passed every test,
    # since each of them left no lease file at all. A process that dies mid-call leaves its lease file in place with no
    # lock on it (reconcile.lease removes the file only on return), so that file must read as free and the start it
    # belongs to must still refuse the next call on its daemon.
    from knight import paths, reconcile

    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    start, _ = _outcome_unwritten(net, stamp_folder, sc, public, monkeypatch)
    left = reconcile.lease_path("lab-001", start["data"]["call_id"])
    paths.private_dir(left.parent)
    left.write_bytes(b"")
    left.chmod(0o600)
    assert left.exists() and run._lease_held("lab-001", start["data"]["call_id"]) is False
    before, ran = len(audit.read("lab-001")), len(net.tools)
    later = run.execute(dict(ZAP_SCAN, run_id="z3", target=SECOND_TARGET), sc, public)
    _still_unmarked(later, _start_refused(start["seq"]))
    assert later.failure_class == failure.POLICY
    _spent_nothing(before, later, net, ran)


@needs_opa
def test_a_knight_net_call_whose_call_entry_was_never_written_says_its_daemon_takes_no_further_call(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, capsys):
    # The error of an unstopped call the chain took no entry for named knight halt and nothing of the recreate, and
    # it is all the terminal of such a call prints: it now says the daemon takes no further call until it is recreated,
    # with the command, as an unstopped knight-net call's own terminal does. It says each line that
    # terminal prints (net_left_standing), the record's cleanup text and the guard among them; at 80d97b33 it gave
    # neither.
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    # What the call gave its run record, which no chain entry names, so it is read as the call entry was asked for.
    asked, real_record_call = [], run._record_call
    monkeypatch.setattr(run, "_record_call", lambda result, extra, *a: (asked.append(dict(extra)), real_record_call(result, extra, *a)))
    _, said = _outcome_unwritten(net, stamp_folder, sc, public, monkeypatch)
    (record,) = asked
    assert record["unstopped"] is True and type(record["start_entry"]) is int, record
    assert record["cleanup"].startswith("egress guard ") and record["cleanup"].endswith(f" may not have been removed: {RM_STALLED}")
    assert said.startswith("the audit chain took no entry for this call: the volume is full; its run record "), said
    assert said.endswith(f"A container of this call may still run on the Docker daemon knight-net at unix://{sock}, and Knight "
                         f"halts nothing by itself; to stop it, run: knight halt lab-001 --reason 'a call may still run'. "
                         + ". ".join(_standing(sock, record["cleanup"]))), said


# --- And more --------------------------------------------------------------------------------------
# Each test below failed before its fix, except where it says it is a pin.


def _net_child(home, tmp_path, path, public, call, *more):
    """A later `knight run --call` on `call` in a new program (tests/net_call_child.py), never a fork: what it said."""
    from childenv import child_env
    from knight import opa

    call_file = tmp_path / f"call-{call['run_id']}.json"
    call_file.write_text(json.dumps(call))
    proc = subprocess.run([sys.executable, str(NET_CHILD), str(opa.path()), str(path), str(public), str(call_file), *more],
                          env=child_env(home, LIMA_HOME=str(tmp_path / "vms")), stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=300, check=False, cwd=tmp_path)
    assert proc.returncode == 0 and proc.stderr == "", proc.stderr
    said = json.loads(proc.stdout.splitlines()[-1])
    assert said["knight"] == str(ROOT / "src" / "knight" / "__init__.py")
    return said


@needs_opa
@pytest.mark.parametrize("where", ["this process", "a new program"])
def test_knight_reconcile_abandoning_an_unwritten_knight_net_outcome_leaves_its_daemon_taking_no_further_call(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, capsys, where):
    # A knight-net call that ended unstopped with neither its mark nor its `call` entry written leaves only its start.
    # knight reconcile, the documented step for an open start, then confirms the kill and abandons it with no
    # `unstopped`. Before the fix that abandon answered the start, so the next call on the unrecreated daemon ran. Each
    # case fails first on its own: the new program's never runs a call in this process first.
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    path, sc, public = two_target_net_scope
    start, _ = _outcome_unwritten(net, stamp_folder, sc, public, monkeypatch)
    capsys.readouterr()
    assert cli.main(["reconcile", "lab-001"]) == 0
    assert "abandoned; its claim and its address are free" in capsys.readouterr().out
    (abandoned,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert abandoned["status"] == "abandoned" and abandoned["start_entry"] == start["seq"] and "unstopped" not in abandoned
    assert audit.open_starts(audit.entries("lab-001")) == []
    if where == "this process":
        # The same target, and another target: each is refused by the start, for the whole run and before its claim,
        # and retries the mark into the still read-only folder.
        for n, target in enumerate(("juice-shop.lab.test", SECOND_TARGET)):
            before, ran = len(audit.read("lab-001")), len(net.tools)
            later = run.execute(dict(ZAP_SCAN, run_id=f"z{n + 2}", target=target), sc, public)
            _still_unmarked(later, _start_refused(start["seq"]))
            assert later.failure_class == failure.POLICY and later.run_wide is True
            _spent_nothing(before, later, net, ran)
    else:
        # A new program that never saw the first call or the reconcile is refused by the same start.
        said = _net_child(home, tmp_path, path, public, dict(ZAP_SCAN, run_id="z4", target=SECOND_TARGET))
        assert said["ran"] == [] and said["code"] == 2, said
        assert said["stdout"].splitlines()[:2] == ["refused", f"  - {_start_refused(start['seq'])}"], said
    assert len(net.tools) == 1 and _stamp(home, "net-1")["spent"] is None
    # vm/knight-net.sh delete, create, build and start: the new id runs.
    stamp_folder.chmod(0o700)
    if where == "this process":
        net.daemon_id = "net-2"
        recreated = run.execute(dict(ZAP_SCAN, run_id="z5"), sc, public)
        assert recreated.status == "done", recreated.reasons
    else:
        said = _net_child(home, tmp_path, path, public, dict(ZAP_SCAN, run_id="z6"), "net-2")
        assert said["code"] == 0 and said["ran"] == ["zap.baseline"], said


def _lookup_unrecorded(net, folder, sc, public, monkeypatch, writable):
    """One knight-net call whose lab name lookup finishes while its guard's removal is not confirmed, so run.resolve
    raises container.UnstoppedError before the call's commit and no start is written; the chain refuses its `call`
    entry, and unless `writable` the stamp folder is made read-only inside the lookup, after the bind. Gives what the
    call gave its run record and the error knight run raised."""
    asked, real_append, real_record_call = [], audit.append, run._record_call

    def append(engagement, kind, data, *a, **k):
        if kind == "call" and data.get("unstopped"):
            raise audit.AuditError("the volume is full")
        return real_append(engagement, kind, data, *a, **k)

    def lookup(r):
        if r.resolving:
            net.remove_fails = RM_STALLED
            if not writable:
                folder.chmod(0o555)

    monkeypatch.setattr(audit, "append", append)
    monkeypatch.setattr(run, "_record_call", lambda result, extra, *a: (asked.append(dict(extra)), real_record_call(result, extra, *a)))
    net.on_tool = lookup
    with pytest.raises(audit.AuditError) as raised:
        run.execute(dict(ZAP_SCAN), sc, public)
    monkeypatch.setattr(audit, "append", real_append)
    monkeypatch.setattr(run, "_record_call", real_record_call)
    net.on_tool, net.remove_fails = None, None
    (record,) = asked
    assert record["unstopped"] is True and record.get("start_entry") is None and net.tools == [], record
    assert [e["kind"] for e in audit.read("lab-001") if e["kind"] in ("call", audit.CALL_STARTED)] == []
    return record, str(raised.value)


@needs_opa
@pytest.mark.parametrize("writable", [False, True], ids=["mark unwritten", "mark written"])
def test_an_unrecorded_knight_net_lookup_says_whether_anything_refuses_its_daemons_next_call(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, writable):
    # A lookup that raises UnstoppedError writes no start, so with its `call` entry refused only the spent mark is
    # left to refuse the daemon's next call. When that mark could not be written either, the error said the daemon
    # takes no further call, and nothing refused it: this case failed at d1469938. The other is a pin: with the mark
    # written the stamp refuses, and the error says so.
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    record, said = _lookup_unrecorded(net, stamp_folder, sc, public, monkeypatch, writable)
    # A lookup's guard text is the call's failure reason, so its record has no `cleanup` line.
    assert record.get("cleanup") is None, record
    lines = _standing(sock)
    if not writable:
        lines[-1] = ("warning: a guard or container of this call may still stand on knight-net's daemon net-1, and Knight "
                     "could not record that this daemon is spent, so nothing refuses the next call of this engagement on "
                     f"it; before any further call, {RECREATE}")
    assert said.startswith("the audit chain took no entry for this call: the volume is full; its run record "), said
    assert re.search(rf"\. A container of this call may still run on the Docker daemon knight-net at unix://{re.escape(str(sock))} "
                     r"\(knight-\w+-1-resolve or knight-\w+-1-resolve-guard\), and Knight halts nothing by itself; ", said), said
    assert said.endswith("to stop it, run: knight halt lab-001 --reason 'a call may still run'. " + ". ".join(lines)), said
    # What the error says is what the next call of this engagement on that daemon meets.
    later = run.execute(dict(ZAP_SCAN, run_id="z2"), sc, public)
    if writable:
        assert _stamp(home, "net-1")["spent"] == SPENT_UNSTOPPED_LAB
        assert later.status == "refused" and later.reasons == [
            f"knight-net's daemon net-1 is marked for recreate: {SPENT_UNSTOPPED_LAB}; {RECREATE} before its next call"]
        assert net.tools == []
    else:
        # LIMITATIONS.md, "An unstopped knight-net lookup whose mark and call entry are unwritten refuses nothing".
        assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": None}
        assert later.status == "done", later.reasons
        assert [r.profile_id for r in net.tools] == ["zap.baseline"]
        # Another engagement is still refused: the stamp the call bound before its lookup names the first.
        other = run.execute(dict(ZAP_SCAN, engagement="lab-002", run_id="y1"), *_net_scope_of(tmp_path, "lab-002"))
        _refused_by_stamp(other, f"knight-net's daemon net-1 served engagement lab-001; {RECREATE} before engagement lab-002", net, "lab-002")
        assert len(net.tools) == 1


@needs_opa
@pytest.mark.parametrize("writable", [False, True], ids=["mark unwritten", "mark written"])
def test_an_unrecorded_refusal_for_failed_knight_net_rows_names_its_daemon_and_the_recreate(
        net_scope, stamp_folder, home, tmp_path, monkeypatch, writable):
    # A call refused because knight-net's rows failed has its spent mark and its own `call` entry as the two means that
    # refuse the daemon's next call. With that entry refused, its error was all the terminal printed, and it named
    # neither the daemon nor the recreate: each case failed at 36a91b23.
    lanes, net, sock = _two_daemons(monkeypatch, tmp_path)
    real_append = audit.append

    def append(engagement, kind, data, *a, **k):
        if kind == "call" and (data.get("reasons") or [""])[0].startswith(ROWS_FAILED):
            raise audit.AuditError("the volume is full")
        return real_append(engagement, kind, data, *a, **k)

    stamp_folder.mkdir(mode=0o700, exist_ok=True)
    if not writable:
        stamp_folder.chmod(0o555)
    monkeypatch.setattr(audit, "append", append)
    _net_rows(monkeypatch, problems=[ROW_FILEVAULT])
    with pytest.raises(audit.AuditError) as raised:
        run.execute(dict(ZAP_SCAN), *net_scope)
    monkeypatch.setattr(audit, "append", real_append)
    said = str(raised.value)
    assert [e["kind"] for e in audit.read("lab-001") if e["kind"] in ("call", audit.CALL_STARTED)] == []
    assert said.startswith("the audit chain took no entry for this call: the volume is full; its run record "), said
    assert " and its evidence stand. It was refused: " in said and ". Without this entry " in said, said
    refused, rest = said.split(" and its evidence stand. It was refused: ", 1)[1].split(". Without this entry ", 1)
    assert refused.startswith(f"{ROWS_FAILED}: {ROW_FILEVAULT}"), said
    if writable:
        assert refused == f"{ROWS_FAILED}: {ROW_FILEVAULT}", said
    else:
        assert _could_not_mark(refused.split(f"{ROWS_FAILED}: {ROW_FILEVAULT}; ", 1)[1]), said
    assert rest == (f"only the daemon's spent mark, when it was written, refuses its next call; before any further call "
                    f"on knight-net's daemon net-1, {RECREATE}"), said
    # What the next call of this engagement meets once the rows pass again.
    _net_rows(monkeypatch)
    stamp_folder.chmod(0o700)
    later = run.execute(dict(ZAP_SCAN, run_id="z2"), *net_scope)
    if writable:
        _refused_by_stamp(later, f"knight-net's daemon net-1 is marked for recreate: {SPENT_ROWS_LAB}; {RECREATE} before its next call", net)
    else:
        # LIMITATIONS.md, "Failed knight-net rows whose mark is unwritten refuse only their own engagement": with the
        # entry unwritten too, they refuse not even that.
        assert _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": None}
        assert later.status == "done", later.reasons


@needs_opa
def test_a_knight_net_call_checked_while_knight_reconcile_holds_an_open_starts_lease_is_refused_at_its_commit(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, capsys):
    # While knight reconcile settles an open start it holds that start's lease, so the check before the claim reads the
    # start as a live call's and lets the next call through. Reconcile then abandons the start with the kill confirmed.
    # Before the fix, at 0efd551a, that call committed and ran on the unrecreated daemon; now the commit's check, under
    # the chain's write lock, reads the abandon and refuses it before its start and its tool.
    import contextlib

    from knight import reconcile

    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    start, _ = _outcome_unwritten(net, stamp_folder, sc, public, monkeypatch)
    settling = contextlib.ExitStack()
    assert settling.enter_context(reconcile.try_lease("lab-001", start["data"]["call_id"])) is True
    settled = []

    def reconcile_settles(r):
        # Inside the later call's name lookup: after its check before the claim, before its commit.
        if r.resolving and not settled:
            settling.close()
            capsys.readouterr()
            settled.append(cli.main(["reconcile", "lab-001"]))
            out = capsys.readouterr().out
            # It abandons the open start, and leaves alone the later call's lookup, whose process holds its lease.
            assert f"entry {start['seq']} (web/zap run z1): call {start['data']['call_id']} abandoned; its claim and its address are free" in out
            assert out.rstrip().endswith("is live, its process holds its lease; left alone"), out

    net.on_tool = reconcile_settles
    before = [e["kind"] for e in audit.read("lab-001")]
    later = run.execute(dict(ZAP_SCAN, run_id="z2"), sc, public, per_target=2)
    net.on_tool = None
    assert settled == [1]
    assert later.status == "refused" and later.reasons == [_start_refused(start["seq"])], later.reasons
    assert later.failure_class == failure.POLICY
    # No start and no tool: the call's own refusal entry follows reconcile's abandon.
    assert [e["kind"] for e in audit.read("lab-001")] == [*before, "call", "call"]
    assert len(net.tools) == 1 and audit.open_starts(audit.entries("lab-001")) == []
    # The next call is refused before its claim, as in every other case.
    again = run.execute(dict(ZAP_SCAN, run_id="z3"), sc, public)
    _still_unmarked(again, _start_refused(start["seq"]))


@needs_opa
@pytest.mark.parametrize("error", ["broken", "locked"])
def test_a_chain_that_cannot_be_read_again_for_an_open_knight_net_start_refuses_the_call(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, error):
    # A pin of a branch no test reached before: an open start whose lease is free sends net_chain_refusal back to the
    # chain once more, and a read that raises there refuses the call in the chain's own class, with no mark, no claim,
    # no start and no tool. It passes at every commit since the branch was written.
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    _outcome_unwritten(net, stamp_folder, sc, public, monkeypatch)
    # The folder written again, so a mark this refusal wrote would show.
    stamp_folder.chmod(0o700)
    asked = []
    real_identity, real_entries = net.identity, audit.entries
    monkeypatch.setattr(net, "identity", lambda: asked.append("identity") or real_identity())

    def entries(engagement):
        # The first chain read after the call asked its daemon is the real one; the next raises.
        if asked == ["identity"]:
            asked.append("first read")
        elif asked == ["identity", "first read"]:
            asked.append("second read")
            raise audit.AuditError("line 3 does not chain") if error == "broken" else audit.LockTimeout("the chain lock stayed held")
        return real_entries(engagement)

    monkeypatch.setattr(audit, "entries", entries)
    before, ran, runs = len(audit.read("lab-001")), len(net.tools), len(net.runs)
    later = run.execute(dict(ZAP_SCAN, run_id="z2", target=SECOND_TARGET), sc, public)
    said = "line 3 does not chain" if error == "broken" else "the chain lock stayed held"
    assert later.reasons == [f"the audit chain of engagement lab-001 cannot be read and verified, so whether a call may still run "
                             f"on knight-net's daemon net-1 cannot be checked, and no call runs on it: {said}"]
    assert later.failure_class == (failure.POLICY if error == "broken" else failure.INFRA_TRANSIENT) and later.run_wide is True
    assert asked == ["identity", "first read", "second read"]
    _spent_nothing(before, later, net, ran)
    assert len(net.runs) == runs and _stamp(home, "net-1") == {"daemon_id": "net-1", "engagement": "lab-001", "spent": None}


@needs_opa
@pytest.mark.parametrize(("daemon_id", "said"), [(None, "missing"), (7, "not a string")], ids=["missing", "not a string"])
def test_an_open_knight_net_start_with_no_usable_daemon_id_refuses_every_knight_net_call_of_its_engagement(
        two_target_net_scope, stamp_folder, home, tmp_path, monkeypatch, daemon_id, said):
    # A pin of a branch no test reached before: a start on knight-net's daemon whose outcome was never written and whose
    # daemon id is missing or is not a string cannot be matched, so it refuses every knight-net call of its engagement,
    # on the same daemon and on a recreated one, with no mark. Another engagement runs on the recreated daemon. It
    # passes at every commit since the branch was written. The start is written by the real chain writer, its daemon's
    # id taken out or made a number once the commit's check has filled it in.
    lanes, net, sock = _net_two_targets(monkeypatch, tmp_path)
    _, sc, public = two_target_net_scope
    real_append = audit.append

    def append(engagement, kind, data, *a, **k):
        if kind == audit.CALL_STARTED and "check" in k:
            inner = k["check"]

            def check(entries):
                refused = inner(entries)
                if refused is None:
                    data["daemon"] = {key: v for key, v in data["daemon"].items() if key != "id"} | ({"id": daemon_id} if daemon_id is not None else {})
                return refused

            k = {**k, "check": check}
        return real_append(engagement, kind, data, *a, **k)

    monkeypatch.setattr(audit, "append", append)
    start, _ = _outcome_unwritten(net, stamp_folder, sc, public, monkeypatch, start_id=False)
    monkeypatch.setattr(audit, "append", real_append)
    assert ("id" in start["data"]["daemon"]) is (daemon_id is not None)
    stamp_folder.chmod(0o700)
    for daemon in ("net-1", "net-2"):
        net.daemon_id = daemon
        before, ran = len(audit.read("lab-001")), len(net.tools)
        later = run.execute(dict(ZAP_SCAN, run_id=f"z-{daemon}", target=SECOND_TARGET), sc, public)
        assert later.reasons == [
            f"knight-net's daemon {daemon} takes no call of engagement lab-001: audit chain entry {start['seq']} records the "
            f"start of a call on knight-net's daemon whose outcome was never written, so its container or guard may still "
            f"stand, and its daemon id is {said}, so Knight cannot match it against this daemon or vouch for it"
        ]
        assert later.failure_class == failure.POLICY and later.run_wide is True
        _spent_nothing(before, later, net, ran)
    # No mark: the stamp of net-1 is unspent and no stamp names net-2.
    assert _stamp(home, "net-1")["spent"] is None and _stamp(home, "net-2") is None
    # Another engagement's chain holds no such start, so it runs on the recreated daemon.
    other = run.execute(dict(ZAP_SCAN, engagement="lab-002", run_id="y1"), *_net_scope_of(tmp_path, "lab-002"))
    assert other.status == "done", other.reasons


# --- Docker's record of a memory kill decides the call ---------------------------------------
# Each test below failed before its fix, except where it says it is a pin. The tool container ran with --rm, so its
# State went with it and Knight read only the exit: a tool whose child the kernel killed for its memory limit while
# the tool itself exited 0 (case B) or 3 (case C) was recorded done or as an ordinary exit, its output parsed.


def _record(docker, oom=False, shape=None):
    """Have the fake daemon answer the tool container's docker inspect with `shape` (exit code, stdout) when given, else
    a State of the run's own exit with OOMKilled `oom`; the name lookup's container keeps a clean record."""

    def state(name, code):
        if name.endswith("-resolve"):
            return 0, dockerinfo.state(code)
        return shape if shape is not None else (0, dockerinfo.state(code, oom=oom))

    docker.state = state


def _unparsed(monkeypatch):
    """Fail the test if anything the tool wrote reaches a parser."""

    def never(entry, raw, *a, **k):
        pytest.fail("a call Docker recorded a memory kill in had its output parsed")

    monkeypatch.setattr(run.sandbox, "parse", never)


def _call_entry():
    return [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1]


@needs_opa
@pytest.mark.parametrize("framed", [True, False], ids=["framed", "unwrapped"])
@pytest.mark.parametrize("code", [0, 3], ids=["case-b", "case-c"])
def test_a_memory_kill_docker_recorded_fails_the_call_whatever_the_tool_exited(verified, home, docker, monkeypatch, framed, code):
    # Case B: a child the kernel killed for its memory limit while the tool exited 0, its output well formed. Case C:
    # the tool exited 3. Each fails with today's 137 memory class and a reason that keeps the exit's truth.
    if not framed:
        _without_output(monkeypatch)
    docker.returncode = code
    _record(docker, oom=True)
    _unparsed(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert result.reasons == [f"the tool exited {code}; the daemon recorded an out-of-memory kill in its container"]
    assert _failure(result) == "tool_exit" and result.failure_class == failure.TOOL
    # Nothing it wrote is a finding or a fact, and its call entry reads failed.
    assert result.assets is None
    with pytest.raises(run.RunError, match="no records of finished calls"):
        run.assets("lab-001", "r1")
    entry = _call_entry()
    assert entry["status"] == "failed" and entry["reasons"] == result.reasons
    record = json.loads(sealed.text(result.record))
    assert "members" not in record and record["exit_code"] == code


@needs_opa
@pytest.mark.parametrize("framed", [True, False], ids=["framed", "unwrapped"])
def test_a_137_docker_recorded_as_a_memory_kill_says_so(verified, home, docker, monkeypatch, framed):
    # Case A: the tool itself was killed for its memory limit, and the reason names Docker's record.
    if not framed:
        _without_output(monkeypatch)
    docker.returncode = 137
    _record(docker, oom=True)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert result.reasons == ["tool exited with 137: killed by its memory limit (Docker recorded it)"]
    assert _failure(result) == "tool_exit" and result.failure_class == failure.TOOL


@needs_opa
@pytest.mark.parametrize(("framed", "said"), [
    (True, " (killed by a signal the in-image wrapper did not send: usually its memory limit)"),
    (False, " (killed: usually its memory limit, or output over the cap)"),
], ids=["framed", "unwrapped"])
def test_a_137_docker_recorded_no_memory_kill_in_keeps_todays_hint_word_for_word(verified, home, docker, monkeypatch, framed, said):
    # A pin: with the record read and false, the 137 path is today's, word for word.
    if not framed:
        _without_output(monkeypatch)
    docker.returncode = 137
    _record(docker, oom=False)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert result.reasons == [f"tool exited with 137{said}"]
    assert _failure(result) == "tool_exit" and result.failure_class == failure.TOOL


@needs_opa
@pytest.mark.parametrize("shape", [
    (1, b""),
    (0, b"not json"),
    (0, b'{"Status":"exited","ExitCode":0}'),
    (0, dockerinfo.state(3)),
], ids=["inspect-fails", "not-json", "field-missing", "exit-mismatch"])
def test_a_record_knight_cannot_read_fails_the_call_closed(verified, home, docker, monkeypatch, shape):
    # Knight cannot say whether the memory limit killed a process, so the call fails as Docker's, and nothing the tool
    # wrote is parsed or linked. A framed call that wrote no stderr keeps no evidence; what an unwrapped call and any
    # stderr keep is pinned in the test below.
    _record(docker, shape=shape)
    _unparsed(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed"
    assert result.reasons == ["cannot read whether the memory limit killed a process"]
    assert _failure(result) == "docker" and result.failure_class == failure.INFRA_TRANSIENT
    assert result.assets is None and result.evidence_sha256 is None
    with pytest.raises(run.RunError, match="no records of finished calls"):
        run.assets("lab-001", "r1")
    record = json.loads(sealed.text(result.record))
    assert "members" not in record and "stderr_sha256" not in record
    assert _call_entry()["status"] == "failed"


@needs_opa
@pytest.mark.parametrize("code", [0, 1, 137])
@pytest.mark.parametrize("framed", [True, False], ids=["framed", "unwrapped"])
@pytest.mark.parametrize("shape", ["inspect-fails", "not-json", "field-missing", "exit-mismatch", "no-record"])
def test_a_record_knight_cannot_read_keeps_what_the_tool_wrote_as_evidence_and_parses_none_of_it(verified, home, docker, monkeypatch, framed, shape, code):
    # F3.6: failed first. The early return for a record Knight cannot read stored nothing the tool wrote, so its output
    # was lost where any other failed call's is kept. Now it is stored as a failed call's is: an unwrapped call's
    # stdout is the call's evidence, a framed call's members are not linked, and stderr is kept beside either. The
    # verdict, reason, failure class and sealed why are unchanged, and none of it reaches a parser. The
    # early return takes every exit but docker run's own, so the tool's output is kept whatever it exited, 137
    # (a likely memory kill whose record could not be read) and 1 included, and when the backend gave no record at all.
    if not framed:
        _without_output(monkeypatch)
    docker.returncode = code
    docker.stderr = b"nmap: a line the tool wrote on stderr\n"
    if shape == "no-record":
        real_memory = run.container.Docker._memory
        # The name lookup's container keeps its real, clean record; the tool's container gives none.
        monkeypatch.setattr(run.container.Docker, "_memory", lambda self, name, ran: real_memory(self, name, ran) if name.endswith("-resolve") else None)
        why = "the backend gave no record"
    else:
        state, why = {
            "inspect-fails": ((1, b""), "docker inspect exited with 1"),
            "not-json": ((0, b"not json"), "docker inspect did not print JSON"),
            "field-missing": ((0, b'{"Status":"exited","ExitCode":0}'), "the State names no OOMKilled true or false"),
            "exit-mismatch": ((0, dockerinfo.state(code + 3)), f"the State's exit code is not the {code} docker run gave"),
        }[shape]
        _record(docker, shape=state)
    _unparsed(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == code
    assert result.reasons == ["cannot read whether the memory limit killed a process"]
    assert _failure(result) == "docker" and result.failure_class == failure.INFRA_TRANSIENT
    body = sealed.body(result.record)
    assert body["detail"] == [f"cannot read whether the memory limit killed a process: {why}"]
    # Nothing it wrote is a finding or a fact, and no member took its keyed name.
    assert result.assets is None and "members" not in body
    with pytest.raises(run.RunError, match="no records of finished calls"):
        run.assets("lab-001", "r1")
    entry = _call_entry()
    assert entry["status"] == "failed" and entry["reasons"] == result.reasons
    if framed:
        assert result.evidence_sha256 is None and body["evidence_sha256"] is None
    else:
        assert result.evidence_sha256 == hashlib.sha256(NMAP_XML).hexdigest()
        assert sealed.evidence_bytes("lab-001", result.evidence_sha256) == NMAP_XML
        assert body["evidence_sha256"] == entry["evidence_sha256"] == result.evidence_sha256
    assert body["stderr_sha256"] == hashlib.sha256(docker.stderr).hexdigest()
    assert sealed.evidence_bytes("lab-001", body["stderr_sha256"]) == docker.stderr


@needs_opa
@pytest.mark.parametrize("runtime", ["runc", "runsc"])
def test_a_clean_record_from_either_runtime_leaves_the_call_as_it_was(verified, home, docker, monkeypatch, runtime):
    # A clean record (OOMKilled false, ExitCode 0) passes whatever runtime wrote it: the reader refuses only a record it
    # cannot read, never a runtime.
    docker.state = lambda name, code: (0, dockerinfo.state(code, runtime="runc" if name.endswith("-resolve") else runtime))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert [a["port"] for a in run.assets("lab-001", "r1")] == [3000]
    # The tool container's State was read and the container removed, on the call's own daemon.
    tool = docker.calls[-1][docker.calls[-1].index("--name") + 1]
    assert (["inspect", "--format", "{{json .State}}", "--", tool], conftest.TEST_DAEMON.host) in docker.after
    assert (["rm", "-f", "--", tool], conftest.TEST_DAEMON.host) in docker.after


# --- a name lookup that ran out of memory
# ---------------------------------------------------------------------------- Each test below failed before its
# fix. run.resolve read only the lookup's exit and output, so a lab name lookup whose container Docker recorded a
# memory kill in, or whose record Knight could not read, still gave the address the tool then started against.


@needs_opa
@pytest.mark.parametrize(("shape", "reason"), [
    ((0, dockerinfo.state(0, oom=True)), "the name lookup exited 0; the daemon recorded an out-of-memory kill in its container, so no address is taken from it"),
    ((0, b"not json"), "cannot read whether the memory limit killed a process in the name lookup's container: docker inspect did not print JSON"),
    ((1, b""), "cannot read whether the memory limit killed a process in the name lookup's container: docker inspect exited with 1"),
], ids=["case-b", "not-json", "inspect-fails"])
def test_a_name_lookup_whose_memory_record_names_a_kill_or_cannot_be_read_gives_no_address(verified, home, docker, shape, reason):
    # nmap's list scan exits 0 and prints the lab address, so before the fix the call took it and ran its tool.
    docker.state = lambda name, code: shape if name.endswith("-resolve") else (0, dockerinfo.state(code))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == [reason]
    assert result.failure_class == failure.INFRA_TRANSIENT
    assert "resolved_address" not in result.call
    assert "resolved_address" not in json.loads(sealed.text(result.record))["call"]
    # Only the lookup's container ran, and it was still removed; no tool started.
    (lookup,) = [c for c in docker.calls if dockerargv.sub(c) == "run"]
    name = lookup[lookup.index("--name") + 1]
    assert name.endswith("-resolve")
    assert (["rm", "-f", "--", name], conftest.TEST_DAEMON.host) in docker.after


# A start that failed after the create (a guard's network that went away, a runtime error): the daemon keeps the
# container with a State of its own, whose exit code is never the 125 docker run gave.
START_FAILED = json.dumps(
    {**json.loads(dockerinfo.state(128)), "Error": "cannot join network of a non running container", "StartedAt": "0001-01-01T00:00:00Z"},
    separators=(",", ":"),
).encode()


@needs_opa
@pytest.mark.parametrize("framed", [True, False], ids=["framed", "unwrapped"])
@pytest.mark.parametrize(("shape", "why"), [
    ((1, b""), "docker inspect exited with 1"),
    ((0, START_FAILED), "the State's exit code is not the 125 docker run gave"),
], ids=["create-refused", "start-failed"])
def test_docker_runs_own_failure_keeps_its_reason_and_stderr_when_its_record_cannot_be_read(verified, home, docker, monkeypatch, framed, shape, why):
    # docker run exits 125 when the daemon refuses the create or the start, so the tool never ran. The State is then
    # missing or the daemon's own, which reads as unreadable, and before the fix the call took the fail-closed reason
    # and dropped docker's stderr, the one place its own error was kept.
    if not framed:
        _without_output(monkeypatch)
    docker.returncode = 125
    docker.stderr = b"docker: Error response from daemon: No such image: example.test/nmap:missing\n"
    _record(docker, shape=shape)
    _unparsed(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == 125
    assert result.reasons == ["tool exited with 125"]
    assert _failure(result) == "docker" and result.failure_class == failure.INFRA_TRANSIENT
    body = sealed.body(result.record)
    assert body["stderr_sha256"] == hashlib.sha256(docker.stderr).hexdigest()
    # Why the record could not be read stays beside it, in the sealed record.
    assert body["detail"] == [f"cannot read whether the memory limit killed a process: {why}"]
    assert "members" not in body and result.assets is None


# --- F3.5: the condition of the accepted deviation ------------------------------------------------
# A pin, passing before and after F3.5. docker run's own exits (125, 126 and 127) keep
# their reason when the record cannot be read, on one condition: such a call can never end done, whatever the State
# record says. Each exit is tried with a clean record, a recorded kill and a record Knight cannot read.


@needs_opa
@pytest.mark.parametrize("framed", [True, False], ids=["framed", "unwrapped"])
@pytest.mark.parametrize("record", ["clean", "kill", "unreadable"])
@pytest.mark.parametrize("code", [125, 126, 127])
def test_docker_runs_own_exit_never_ends_a_call_done_whatever_its_record_says(verified, home, docker, monkeypatch, framed, record, code):
    assert code in run.DOCKER_EXITS
    if not framed:
        _without_output(monkeypatch)
    docker.returncode = code
    docker.stderr = b"docker: Error response from daemon: example failure\n"
    _record(docker, oom=record == "kill", shape=(1, b"") if record == "unreadable" else None)
    _unparsed(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.exit_code == code
    body = sealed.body(result.record)
    if record == "kill":
        # A recorded kill is the tool's exit, as case C's is.
        assert result.reasons == [f"the tool exited {code}; the daemon recorded an out-of-memory kill in its container"]
        assert _failure(result) == "tool_exit" and result.failure_class == failure.TOOL
    else:
        # The one place an unread record does not change the reason: a clean record and an unreadable one give the
        # same reason and class, Docker's, and only the sealed record's detail says the record could not be read.
        assert result.reasons == [f"tool exited with {code}"]
        assert _failure(result) == "docker" and result.failure_class == failure.INFRA_TRANSIENT
        assert body.get("detail") == (["cannot read whether the memory limit killed a process: docker inspect exited with 1"] if record == "unreadable" else None)
    # Nothing it wrote is a finding or a fact, no member took its keyed name, and its call entry reads failed.
    assert result.assets is None and "members" not in body
    assert body["stderr_sha256"] == hashlib.sha256(docker.stderr).hexdigest()
    with pytest.raises(run.RunError, match="no records of finished calls"):
        run.assets("lab-001", "r1")
    entry = _call_entry()
    assert entry["status"] == "failed" and entry["reasons"] == result.reasons


# --- a call to a profile with ATLAS ids carries them as atlas_ids ------------------------------
# The first test and the profile-names-two case failed before their fix: no call entry or run record carried a
# profile's ATLAS ids; the no-key tests pin the shape that must not change. Only an ai or mcp profile may name one
# (garak's and mcp-scan's shipped ones do), so these give the loaded nmap profile ATLAS ids through Profile.atlas, which
# runs without an ai or mcp scope. The key exists only when the profile names an id, so every
# other entry and record keeps the shape the parity pair and tests/test_unstopped_line.py's key sets hold.
ATLAS_IDS = ("AML.T0051.000", "AML.T0051.001")


def _nmap_names_atlas(monkeypatch, ids=ATLAS_IDS) -> None:
    monkeypatch.setattr(profile.Profile, "atlas", property(lambda self: ids if self.data.get("tool") == "nmap" else ()))


def _record_and_entry(result) -> tuple[dict, dict]:
    entry = audit.read("lab-001")[-1]
    assert entry["kind"] == "call" and entry["data"]["record"] == result.record.name
    return json.loads(sealed.text(result.record)), entry["data"]


@needs_opa
def test_a_call_to_a_profile_with_atlas_ids_carries_them_in_its_entry_and_its_record(verified, home, docker, monkeypatch):
    _nmap_names_atlas(monkeypatch)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    record, entry = _record_and_entry(result)
    assert record["atlas_ids"] == entry["atlas_ids"] == list(ATLAS_IDS)
    # The ATT&CK ids stay as they were: the Joust and the Navigator layer read attack_ids alone.
    assert record["attack_ids"] == entry["attack_ids"] == ["T1046", "T1595.001"]


@needs_opa
def test_a_call_to_a_profile_with_no_atlas_ids_carries_no_atlas_key(verified, home, docker):
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    record, entry = _record_and_entry(result)
    assert "atlas_ids" not in record and "atlas_ids" not in entry
    # Nor does a call refused before its profile is read: it never had a field it never knew.
    refused = run.execute(dict(SCAN, tool="dnsx"), verified[0], verified[2])
    assert refused.status == "refused", refused.reasons
    record, entry = _record_and_entry(refused)
    assert "atlas_ids" not in record and "atlas_ids" not in entry


@needs_opa
@pytest.mark.parametrize("names", [(), ATLAS_IDS], ids=["profile-names-none", "profile-names-two"])
def test_a_calls_own_document_or_inputs_never_set_its_atlas_ids(verified, home, docker, monkeypatch, names):
    # One source only: prof.atlas of the loaded profile. An atlas_ids key planted in the
    # call's own document or in its inputs reaches neither the entry nor the record.
    _nmap_names_atlas(monkeypatch, names)
    planted = ["AML.T0099.999"]
    # A key of the call's own document: the call runs, so the planted list had every chance to reach `extra`.
    ran = run.execute(dict(SCAN, atlas_ids=planted), verified[0], verified[2])
    assert ran.status == "done", ran.reasons
    held_ran = _record_and_entry(ran)
    # A key of its inputs: the input check refuses an input the profile does not declare, before `extra` exists, so it
    # is that check which holds this half, and the refused call carries no ATLAS ids at all.
    refused = run.execute(dict(SCAN, inputs={**SCAN["inputs"], "atlas_ids": planted}), verified[0], verified[2])
    assert refused.status == "refused" and refused.reasons == ["unknown input 'atlas_ids'; this profile takes port_profile, ports"], refused.reasons
    held_refused = _record_and_entry(refused)
    for (record, entry), expected in ((held_ran, list(names) or None), (held_refused, None)):
        for held in (record, entry):
            assert held.get("atlas_ids") == expected, (expected, held.get("atlas_ids"))
            # The run record keeps the call's own document whole under `call`, as it keeps every call; outside it the
            # planted id is nowhere.
            assert "AML.T0099.999" not in json.dumps({k: v for k, v in held.items() if k != "call"}), sorted(held)


@needs_opa
def test_a_call_the_gate_refuses_after_its_profile_loaded_carries_the_same_atlas_ids_in_its_entry_and_its_record(verified, home, docker, monkeypatch):
    # The gate refuses a target the scope does not list after the profile is read and `extra` is built, so its record
    # and its entry both carry the profile's ATLAS ids, as they carry its ATT&CK ids.
    _nmap_names_atlas(monkeypatch)
    result = run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ['target "keycloak.lab.test" is not in scope'], result.reasons
    record, entry = _record_and_entry(result)
    assert record["atlas_ids"] == entry["atlas_ids"] == list(ATLAS_IDS)
    assert record["attack_ids"] == entry["attack_ids"] == ["T1046", "T1595.001"]
