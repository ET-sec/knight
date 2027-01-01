"""The M3b exit test against the real lab: ZAP's active scan on knight-net, approved, and its finding's signed replay.

1. The active call with no approval is refused, and its chain `call` entry's reasons hold the gate's text for exploit
   class work with no signed approval.
2. The active call, signed, under a scope that names no web_daemon is refused, and its reasons hold the gate's
   daemon rule: exploit class web work runs only on knight-net.
3. The active call, signed, under the knight-net scope runs and gives a candidate found by zap/active. Then
   `knight verify --emit-calls` writes the three replay calls of its request, the test signs each with
   `knight approve --call`, and `knight verify --approvals` verifies the finding with a verdict that cites the three
   replay entries. Every call entry carries the isolation basis: ci_stand_in on the CI runner, where the active call
   and its replays, all exploit class work, ran with --allow-rootful and each entry records the override;
   confined_vm_runc on the Mac, with no override.

On Linux knight-net is the CI stand-in of tests/test_lab.py, copied here: a LIMA_HOME whose knight-net socket links to
the lanes daemon's, accepted only beside the root owned CI runner marker, with the real anchor seams set back for the
whole test. On macOS it is the real knight-net VM, started by sandbox/vm/knight-net.sh, and the test runs only with
KNIGHT_NET_TESTS=1 as well; its images are loaded there by sandbox/vm/knight-net.sh build. The Mac's lanes daemon is Docker
Desktop, which is quit before knight-net starts, so the macOS mode never asks it anything: it checks
confine.net_problems() first, and seeds each home from the tools folder KNIGHT_NET_TOOLS names, which bring-up step 1's
`knight tools install` wrote, in place of livelab's install (tests/test_livelab.py runs this mode against fakes).

With a capture witness (tests/witness.py, KNIGHT_WITNESS_PCAP), the packets Knight's side sent while the active call
and while the replay calls ran went only to the address the chain says the gate approved, on the call's port, as
tests/test_m3_exit.py reads it. A laptop without a capture skips that part; in the CI lab job an unset capture fails.

Runs with KNIGHT_LAB_TESTS=1 and Docker; CI runs it in the `lab` job. Each test signs the lab scope under an
engagement id of its own.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import labimages
import livelab
import witness
from knight import anchor, audit, ci, cli, confine, daemons, findings, images, lab, records, run, scope
from knight.verify import web

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
TARGET = "juice-shop.lab.test"
PORT = 3000
# The scope's rate, which the active profile hands ZAP.
LIMITS = {"requests_per_second_per_target": 10}
# On macOS, the tools folder bring-up step 1's `knight tools install` wrote while Docker Desktop was up.
NET_TOOLS = "KNIGHT_NET_TOOLS"
NEEDS_APPROVAL = "\"zap\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"
ONLY_ON_NET = "zap/active is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon "
# How long the capture may lag the wire before the flush gives up, as tests/live/test_witness_live.py allows.
FLUSH_SECONDS = 10


def net_images() -> tuple[str, ...]:
    """Every image a call on knight-net can run, by build folder, as images.net_images() reads it from the profiles:
    the web tools, the resolver, the egress guard and the holder every call that carries an id runs its tool under
    (OOM-FC). The CI stand-in makes each ready on the lanes daemon before knight-net's socket names it; on the Mac
    sandbox/vm/knight-net.sh build loaded each, and no build runs on knight-net. In a lab job the stand-in leaves out a tool
    the running test's file does not name (labimages.may_start), whose image that job did not build. tests/test_livelab.py fails when this leaves out
    an image images.net_images() names."""
    return tuple(name for kind, name in images.net_images() if kind == "build")


def _skip_off_ci(reason):
    if os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("CI"):
        pytest.fail(reason)
    pytest.skip(reason)


@pytest.fixture
def knight_net(tmp_path, monkeypatch):
    """knight-net's daemon with the lab's Juice Shop up on it, the words a call on it adds to `knight run`, and the
    lanes daemon the capture witness's helpers use (None on the Mac, where nothing asks it).

    The lanes daemon is resolved here once, before the stand-in links knight-net's socket to it: after the link a fresh
    daemons.lanes() reads that socket as knight-net's and refuses, as it should, so no helper resolves it again."""
    if sys.platform == "darwin":
        if os.environ.get("KNIGHT_NET_TESTS") != "1":
            pytest.skip("on macOS knight-net is its own VM, started by sandbox/vm/knight-net.sh; set KNIGHT_NET_TESTS=1 with it running")
        monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
        yield mac_net(), [], None
        return
    # The stand-in of tests/test_lab.py's knight-net baseline test, as written there: the real anchor seams for the
    # whole test, so the marker is read where the run loop reads it.
    with monkeypatch.context() as real:
        real.setattr(anchor, "anchor_path", lambda: anchor.REAL_PATH)
        real.setattr(anchor, "STOP_AT", None)
        try:
            problem = anchor.root_owned_problem(ci.marker_path())
        except OSError as exc:
            problem = str(exc)
        if problem is not None:
            _skip_off_ci(f"no root owned CI runner marker, so a call on knight-net is refused here: {problem}")
        monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
        lanes = daemons.lanes()
        if not lanes.host.startswith("unix://"):
            _skip_off_ci(f"the lanes daemon {lanes.host} is not a unix socket, so knight-net's socket cannot be linked to it")
        lab.up()
        for name in labimages.may_start(net_images()):
            images.ensure(name, daemon=lanes)
        sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
        sock.parent.mkdir(parents=True)
        sock.symlink_to(lanes.host.removeprefix("unix://"))
        monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
        net = lab.net_daemon()
        assert net.host == f"unix://{sock}" and net.on_knight_net
        lab.up_net(net)
        assert lab.status_net(net) == {"juice-shop": "healthy"}
        # Exploit class work on the stand-in's rootful daemon runs only with the override, which its entry records.
        yield net, ["--allow-rootful"], lanes


def mac_net() -> daemons.Daemon:
    """The real knight-net on the Mac with Juice Shop up on it, reached alone. The lanes daemon there is Docker
    Desktop, and knight-net refuses every call while Docker Desktop's VM runs beside it, so nothing here asks the lanes
    daemon: sandbox/vm/knight-net.sh build loaded the images, which ensure only looks up there, and up_net starts Juice Shop."""
    problems = confine.net_problems()
    assert problems == [], f"knight-net cannot run a call now: {problems}"
    net = lab.net_daemon()
    assert net.on_knight_net
    for name in labimages.may_start(net_images()):  # every one, since no lab job's watch runs on a Mac
        images.ensure(name, daemon=net)
    lab.up_net(net)
    assert lab.status_net(net) == {"juice-shop": "healthy"}
    return net


def mac_tools() -> dict[str, bytes]:
    """The manifest, machine lock and tools chain bring-up step 1 wrote with Docker Desktop up, read from the tools
    folder NET_TOOLS names, so the macOS mode never runs `knight tools install` (it would need the lanes daemon)."""
    from knight import supply

    if os.environ.get("KNIGHT_NET_TESTS") != "1":
        pytest.skip("on macOS knight-net is its own VM, started by sandbox/vm/knight-net.sh; set KNIGHT_NET_TESTS=1 with it running")
    folder = os.environ.get(NET_TOOLS)
    if not folder:
        pytest.fail(f"set {NET_TOOLS} to the tools folder knight tools install wrote in bring-up step 1, such as ~/.knight/tools", pytrace=False)
    files = {}
    for name in (supply.MANIFEST, supply.MACHINE_LOCK, supply.TOOLS_CHAIN):
        path = Path(folder) / name
        if not path.is_file():
            pytest.fail(f"{NET_TOOLS} names {folder}, which holds no {name}", pytrace=False)
        files[name] = path.read_bytes()
    return files


def seed_tools(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """livelab's lab_tools, except on macOS: there each home is seeded from the tools the owner names (`mac_tools`)."""
    if livelab.lab_test(request.node):
        files = mac_tools() if sys.platform == "darwin" else livelab.installed_tools(request.getfixturevalue("tmp_path_factory"))
        livelab.seed(monkeypatch, files)


@pytest.fixture(autouse=True)
def lab_tools(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test here runs `seed_tools`, which a unit test of tests/test_livelab.py calls on each platform."""
    seed_tools(request, monkeypatch)


# The test's own knowledge of the lab, as an operator's who read Juice Shop's script: its product search takes its term in
# the query. Juice Shop is a single page application that links no URL with a query string, so the spider alone finds
# nothing for the active scanner to test; the profile names no path of any target.
SEARCH_SEED = "/rest/products/search?q=apple"


def active_call(tmp: Path, eng: str, run_id: str) -> Path:
    call = tmp / f"{run_id}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "web", "tool": "zap", "profile": "active", "target": TARGET,
                                "inputs": {"scheme": "http", "port": PORT, "spider_minutes": 1, "max_depth": 3, "scan_minutes": 3, "policy": "lab-1",
                                           "seeds": [SEARCH_SEED]}}))
    return call


def approve(scope_path: Path, public: Path, call: Path, out: Path) -> Path:
    """knight approve --call with the operator key livelab.signed made beside the scope.

    A call with no argument hash gets the one a dry run gives first, written into the call file, as an operator copies
    it from `knight run --dry-run`: knight approve signs the hash the call names and refuses a call that names none. The
    replay calls `knight verify --emit-calls` writes already hold theirs."""
    key = scope_path.with_suffix(".key")
    body = json.loads(call.read_text())
    if "args_sha256" not in body:
        dry = run.execute(dict(body), scope.verify(scope_path, public), public, dry_run=True)
        assert dry.status == "dry_run", dry.reasons
        call.write_text(json.dumps(body | {"args_sha256": dry.call["args_sha256"]}))
    assert cli.main(["approve", "--scope", str(scope_path), "--key", str(key), "--pub", str(public), "--call", str(call), "--out", str(out)]) == 0
    return out


def call_entries(eng: str, run_id: str) -> list[dict]:
    return [e for e in audit.entries(eng) if e["kind"] == "call" and e["data"].get("run_id") == run_id]


def scan_said(eng: str, run_id: str) -> str:
    """What the sealed zap records of `run_id` hold, in numbers and ids the harness read: each finished record's status,
    its exit code, its count of parsed alerts and their alert ids (parse.zap_json_v1 holds each to digits with an
    optional variant). No text a target wrote is printed, so a failed assertion says what the scan returned."""
    _head, vouched = records.open(eng).vouched_records(statuses=("done", "failed"), run_id=run_id)
    said = []
    for _entry, data, body in vouched:
        if data.get("tool") != "zap":
            continue
        alerts = body.get("alerts") if isinstance(body.get("alerts"), list) else []
        ids = sorted({str(a.get("alert_ref")) for a in alerts if isinstance(a, dict)})
        said.append(f"record {data.get('record')}: status {body.get('status')}, exit {body.get('exit_code')}, {len(alerts)} alerts, ids {ids}")
    return "; ".join(said) or f"no finished zap record of {run_id}"


def verdict_of(eng: str, kind: str, finding: str) -> dict[str, Any]:
    (entry,) = [e for e in audit.entries(eng) if e["kind"] == kind and e["data"].get("finding") == finding]
    return entry


# --- the capture witness, as tests/test_m3_exit.py reads it ----------------------------------------------------------


def _docker(*args: str, daemon: daemons.Daemon, **options: object) -> str:
    out = livelab.docker(*args, daemon=daemon, **options)
    assert out.returncode == 0, f"docker {' '.join(args[:2])} failed: {out.stderr.strip()[-300:]}"
    return out.stdout


def address_of(container: str, lanes: daemons.Daemon) -> str:
    return _docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', container, daemon=lanes).strip()


def lab_hosts(lanes: daemons.Daemon) -> set[str]:
    """The address of every running container of the lab's compose project, read with docker inspect."""
    names = livelab.ps("--filter", f"label=com.docker.compose.project={lab.PROJECT}", "--format", "{{.Names}}", daemon=lanes)
    return {address_of(name, lanes) for name in names} - {""}


def gateways(lanes: daemons.Daemon) -> set[str]:
    config = json.loads(_docker("network", "inspect", "--format", "{{ json .IPAM.Config }}", lab.NETWORK, daemon=lanes))
    found = {c["Gateway"] for c in config if c.get("Gateway") and ":" not in c["Gateway"]}
    assert found, f"{lab.NETWORK} has no IPv4 gateway"
    return found


def flushed(pcap: Path, address: str, lanes: daemons.Daemon) -> list[witness.Packet]:
    """The packets stamped before a sentinel: a connection attempt at `address` on a random closed port, from a
    throwaway nmap container with no knight.engagement label, read back until the capture shows a packet to that port
    stamped at or after the attempt was sent (tests/test_witness.py)."""
    port = 20000 + secrets.randbelow(40000)
    # An older packet to the same port is no sentinel: taken for one, it ended the window before the call, and a test that
    # holds that a call sent nothing read an empty one.
    sent_ns = time.time_ns()
    _docker("run", "--rm", "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--entrypoint", "nmap",
            images.ensure("nmap", daemon=lanes), "-n", "-Pn", "-sT", "-p", str(port), "--max-retries", "0", "--host-timeout", "8s",
            address, daemon=lanes, timeout=90)
    # The wait runs from the end of the first read: a capture of a million packets takes as long to read once as the whole wait.
    deadline = None
    while True:
        capture = witness.read_capture(pcap.read_bytes(), live=True)
        deadline = deadline or time.monotonic() + FLUSH_SECONDS
        assert capture.malformed == [], f"the capture holds records the reader cannot read: {capture.malformed[:5]}"
        sentinel = [p.ns for p in capture.packets if p.dst == address and p.dport == port and p.ns >= sent_ns]
        if sentinel:
            return [p for p in capture.packets if p.ns < sentinel[0]]
        assert time.monotonic() < deadline, f"the capture never showed the sentinel to {address}:{port} within {FLUSH_SECONDS} s"
        time.sleep(0.2)


def witnessed(eng: str, run_id: str, start_ns: int, port: int, lanes: daemons.Daemon | None, window: list[witness.Packet] | None = None) -> None:
    """With a capture, every packet Knight's side sent from `start_ns` on went to the address the chain says the gate
    approved for the calls of `run_id`, on `port`. Without one, off CI, nothing is checked. On macOS a capture is
    refused: its sentinel runs nmap on the lanes daemon, Docker Desktop, which the macOS mode never asks anything. A test that
    has read the capture already hands its packets on as `window`: a second reading would show the first one's sentinel as a
    connection of no call."""
    pcap = witness.capture_path(os.environ)
    if pcap is not None and sys.platform == "darwin":
        pytest.fail("the capture witness reads the CI runner's lab network; on macOS unset KNIGHT_WITNESS_PCAP", pytrace=False)
    if pcap is None:
        print("\nno capture witness (KNIGHT_WITNESS_PCAP unset off CI): the wire is not checked")
        return
    entries = audit.entries(eng)
    calls = [c for c in witness.calls_from_chain(entries) if c.run_id == run_id]
    assert calls and all(c.address and c.end_ns is not None for c in calls), f"the chain holds no closed call of {run_id} with an address: {calls}"
    (address,) = {c.address for c in calls}
    assert lanes is not None, "a capture is read on the CI runner, where the knight_net fixture resolved the lanes daemon"
    if window is None:
        window = [p for p in flushed(pcap, address, lanes) if p.ns >= start_ns]
    hosts, routers = lab_hosts(lanes), gateways(lanes)
    assert address in hosts, f"the chain's approved address {address} is not a lab host by docker inspect: {sorted(hosts)}"
    assert witness.judge(window, witness.calls_from_chain(entries), hosts, routers) == []
    witness.require_traffic(window, address, calls[0].start_ns, calls[-1].end_ns)
    sent = {(p.proto, p.dst, p.dport) for p in window if p.src not in hosts | routers}
    assert sent == {(witness.TCP, address, port)}, f"Knight's side sent {sorted(sent, key=str)}; the gate approved TCP to {address}:{port} only"


# --- the tests -------------------------------------------------------------------------------------------------------


def test_the_active_scan_with_no_approval_is_refused_and_its_entry_says_why(knight_net, tmp_path):
    _net, flags, _lanes = knight_net
    eng = livelab.engagement("m3b-unapproved")
    path, public, _ = livelab.signed(tmp_path, eng, web_daemon="knight-net", limits=LIMITS)
    call = active_call(tmp_path, eng, "m3b-unapproved")
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), *flags]) == 2
    (entry,) = call_entries(eng, "m3b-unapproved")
    assert entry["data"]["status"] == "refused" and NEEDS_APPROVAL in entry["data"]["reasons"], entry["data"]["reasons"]


def test_the_signed_active_scan_under_a_scope_with_no_web_daemon_is_refused_and_its_entry_says_why(knight_net, tmp_path):
    eng = livelab.engagement("m3b-lanes")
    # The lab scope as it is: no web_daemon, so web work is planned for the lanes daemon.
    path, public, verified = livelab.signed(tmp_path, eng, limits=LIMITS)
    assert "web_daemon" not in verified
    call = active_call(tmp_path, eng, "m3b-lanes")
    signed = approve(path, public, call, tmp_path / "m3b-lanes-approval.json")
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), "--approval", str(signed)]) == 2
    (entry,) = call_entries(eng, "m3b-lanes")
    reasons = entry["data"]["reasons"]
    # The approval holds, so the daemon rule alone refuses it.
    assert entry["data"]["status"] == "refused" and any(r.startswith(ONLY_ON_NET) for r in reasons) and NEEDS_APPROVAL not in reasons, reasons


def test_the_approved_active_scan_runs_on_knight_net_and_signed_replays_verify_its_finding(knight_net, tmp_path):
    net, flags, lanes = knight_net
    eng = livelab.engagement("m3b")
    path, public, _ = livelab.signed(tmp_path, eng, web_daemon="knight-net", limits=LIMITS)
    keys = ["--scope", str(path), "--pub", str(public)]
    call = active_call(tmp_path, eng, "m3b-active")
    signed = approve(path, public, call, tmp_path / "m3b-active-approval.json")
    start_ns = time.time_ns()
    assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 0
    witnessed(eng, "m3b-active", start_ns, PORT, lanes)
    found = [f for f in findings.collect(eng) if (f["found_by"].get("tool"), f["found_by"].get("profile")) == ("zap", "active")]
    assert found and {f["status"] for f in found} == {"candidate"}, (
        f"the active scan left no zap active candidate: {scan_said(eng, 'm3b-active')}; findings {[(f['id'], f['status']) for f in found]}")
    replayable = sorted((f for f in found if web.replayable(f) is None), key=lambda f: f["id"])
    assert replayable, f"ZAP's active scan raised no finding verification.yaml can replay: {[(f['standards'], f['location']) for f in found]}"
    f = replayable[0]
    # The three replay calls of its request, each signed in the test as an operator signs it.
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert cli.main(["verify", eng, *keys, "--run-id", "m3b-verify", "--finding", f["id"], "--emit-calls", str(calls)]) == 0
    files = sorted(calls.iterdir())
    assert [p.name for p in files] == [f"{f['id']}-{n}.json" for n in (1, 2, 3)], files
    approvals.mkdir()
    for p in files:
        approve(path, public, p, approvals / p.name)
    start_ns = time.time_ns()
    assert cli.main(["verify", eng, *keys, "--run-id", "m3b-verify", "--finding", f["id"], "--workers", "1", "--approvals", str(approvals), *flags]) == 0
    got = {g["id"]: g for g in findings.collect(eng)}[f["id"]]
    assert got["status"] == "verified" and findings.problems(got) == [], (got["status"], findings.problems(got))
    assert got["verification"]["result"] == "reproduced" and got["verification"]["by"] == findings.VERIFIER
    replays = call_entries(eng, "m3b-verify")
    assert len(replays) == 3, replays
    assert all(c["data"]["status"] == "done" and c["data"]["tool"] == "replay" and c["data"]["replay_of"]["finding"] == f["id"]
               and (c["data"]["replay_of"]["tool"], c["data"]["replay_of"]["profile"]) == ("zap", "active") for c in replays)
    seqs = [c["seq"] for c in replays]
    entry = verdict_of(eng, "finding_replayed", f["id"])
    assert entry["data"]["replay_entries"] == seqs and entry["data"]["replay_entry"] == seqs[-1]
    # Every call entry ran on knight-net and names its basis. The active call is exploit class work, and so is each
    # replay of it (run.call_class), so on the CI runner's stand-in all four record the override, and on knight-net
    # none does.
    entries = [e["data"] for e in audit.entries(eng) if e["kind"] == "call"]
    assert [(d["run_id"], d["tool"]) for d in entries] == [("m3b-active", "zap")] + [("m3b-verify", "replay")] * 3
    basis = "confined_vm_runc" if sys.platform == "darwin" else "ci_stand_in"
    assert all(d["isolation_basis"] == basis and d["daemon"]["host"] == net.host for d in entries), entries
    assert [d["rootful_override"] for d in entries] == [sys.platform != "darwin"] * 4
    witnessed(eng, "m3b-verify", start_ns, PORT, lanes)
