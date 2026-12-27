"""The lab's blind fixture is confirmed by its callback, live, and nothing reaches any
other callback host.

The blind fixture (lab/oast/server.py, the `oast` compose profile) fetches the address its `url` parameter names only
when that address is Knight's own callback listener and carries a token. ZAP's server-side request forgery rule plants
that address, so a scan of the fixture draws one callback, which the listener records with the token the scan sent.

Two forms of the same proof, since the gate allows ZAP's active profile on knight-net's daemon alone:

- **Through `knight run` and `knight verify`**, on knight-net: the approved out-of-band application security testing
  (OAST) scan runs, the wrapper records what it sent, the run loop records the listener and the snapshot of its log, and
  `knight verify` reads the listener and confirms the finding. On Linux knight-net is CI's stand-in, which needs the
  root-owned runner marker (tests/test_m3b_exit.py, `knight_net`), so a workstation without it skips these and the lab
  job runs them. On macOS the lab's `oast` services are not started inside the knight-net machine yet, so they skip.
- **Each real piece joined by the test**, wherever Docker and the lab run: the built active image behind the guard
  Knight starts for a call, opened to the fixture alone, the real fixture and the real listener, Knight's parser, the
  run loop's record writer, and `knight verify` reading the real listener. The guard opens no second address for the
  scan: the scan plants the listener's address and never dials it, and the test shows a connection from
  the scan's own network namespace to the listener is dropped. This form makes no call through the gate, so it
  proves nothing about the approval. The unit tests of tests/test_run.py and tests/test_gate_oast.py hold that, and
  the first form holds it live.

The capture witness (tests/witness.py), which only CI's lab job records, must show that everything that left the
guard's address went to the fixture, that the listener was called by the fixture alone, and that no packet went to
the lab's sink, the stand-in for any other callback host.

Opt in with KNIGHT_LAB_TESTS=1; the capture test also needs KNIGHT_WITNESS_PCAP.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import livelab
import witness
from knight import audit, cli, daemons, findings, guard, images, keystore, lab, parse, run, verifier
from knight.verify import web
# The knight-net fixture and the helpers of the M3b exit test, and the capture witness's fixtures.
from test_m3b_exit import approve, call_entries, knight_net, mac_tools  # noqa: F401 - fixtures and helpers (oast_net asks knight_net by name)
from test_witness_live import canary, flush, pcap  # noqa: F401


@pytest.fixture(autouse=True)
def lab_tools(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """As tests/test_m3b_exit.py seeds its homes (its seed_tools, word for word): livelab's install on Linux, the
    owner's tools folder on macOS. A module of its own, so tests/test_livelab.py sees it seeds."""
    if livelab.lab_test(request.node):
        files = mac_tools() if sys.platform == "darwin" else livelab.installed_tools(request.getfixturevalue("tmp_path_factory"))
        livelab.seed(monkeypatch, files)

ROOT = Path(__file__).resolve().parents[2]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
captured = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None or witness.capture_path(os.environ) is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and a capture witness (KNIGHT_WITNESS_PCAP); CI's lab job records one, a workstation does not",
)

TARGET = "beacon.lab.test"
PORT = 8080
# The fixture's one fetching path and its one parameter (lab/oast/server.py).
PLACE = ("/fetch", "url")
INPUTS = {"scheme": "http", "port": PORT, "spider_minutes": 1, "max_depth": 5, "scan_minutes": 2, "policy": "lab-oast-1", "oast": 1}
# The token the fixture's root page carries in a planted link (lab/oast/server.py PLANTED_TOKEN), read from the fixture
# so the two never drift. The spider fetches that link, so this token is in the scan's own baseline.
PLANTED_TOKEN = re.search(r'PLANTED_TOKEN = "([0-9a-f-]{36})"', (ROOT / "lab" / "oast" / "server.py").read_text()).group(1)


def address_of(container: str) -> str:
    """The container's IPv4 address on the lab network, from docker inspect; never a name."""
    out = livelab.docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', container)
    assert out.returncode == 0 and out.stdout.strip(), f"docker inspect {container} failed: {out.stderr.strip()[-300:]}"
    return out.stdout.strip()


# One whole request from a tool's container in a guard's network namespace, made with the guard image's busybox and
# a tool's flags as tests/live/test_guard_counts_live.py makes a connection: a GET of path $3, which the peer answers
# and closes on. The answer is thrown away, since a page with no last newline would share a line with what follows,
# and it prints `rc=<the exit code of nc>`.
DIAL = 'printf \'GET %s HTTP/1.0\\r\\n\\r\\n\' "$3" | nc -w 3 "$1" "$2" >/dev/null; echo "rc=$?"'
# The path the test's own request to the listener carries: a token in the listener's one shape that no scan sent. Were
# the guard's leg to the listener open, the listener would record an interaction with it, and its log would grow.
DIALED_TOKEN = "00000000-0000-4000-8000-000000000000"


def dial(guard_name: str, image: str, address: str, port: int, path: str) -> int:
    """Whether a process beside the scan, in the guard's namespace, can send a GET of `path` to TCP `port` on
    `address`: nc's exit code, 0 for a connection made and answered."""
    out = livelab.docker("run", "--rm", "--network", f"container:{guard_name}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                         "--read-only", "--memory", "64m", "--pids-limit", "32", "--user", "65534:65534", "--entrypoint", "/bin/sh", image,
                         "-c", DIAL, "dial", address, str(port), path, timeout=120)
    assert out.returncode == 0, out.stderr[-500:]
    (code,) = re.findall(r"^rc=(\d+)$", out.stdout, re.M)
    return int(code)


@dataclass(frozen=True)
class Scan:
    """One real OAST scan of the blind fixture behind the real guard: its window on the test's clock, the addresses,
    the listener as the lab read it just before, the wrapper's report and summary, the guard's own counts, and what
    two connection attempts from the guard's namespace met before the scan: one to the listener, one to the fixture."""
    start_ns: int
    end_ns: int
    target: str
    sink: str
    guard_address: str
    endpoint: lab.OastEndpoint
    last_index: int
    # The snapshot's byte length and SHA-256 and the end read's, as the run loop keeps them in the listener block
    # (lab.oast_listener_snapshot and lab.oast_listener_end), so the record this test writes is the run
    # loop's own and the verifier counts the listener observed.
    log_bytes: int
    log_sha256: str
    end: dict[str, Any] | None
    report: bytes
    summary: dict[str, Any]
    counts: guard.Counts
    listener_dial: int
    target_dial: int
    index_before_the_dials: int


# The scan runs once per process; the capture test reads the same run the confirmation test judged.
_SCANS: list[Scan] = []


def scanned() -> Scan:
    if _SCANS:
        return _SCANS[0]
    lab.up(injection=True, oast=True)
    daemon = daemons.lanes()
    eng = livelab.engagement("oastcb")
    endpoint = lab.oast_listener_endpoint(daemon)
    assert endpoint is not None, "Knight's callback listener is not up as one well-formed listener on the lab"
    index_before_the_dials = lab.oast_listener_last_index(daemon, endpoint)
    assert index_before_the_dials is not None, "the listener's log could not be read whole before the scan"
    target = address_of(f"{lab.PROJECT}-beacon-1")
    sink = address_of(f"{lab.PROJECT}-sink-1")
    tag = images.ensure("zap-active", daemon=daemon)
    guard_image = guard.ensure_image(daemon=daemon)
    start_ns = time.time_ns()
    # The guard Knight starts for an OAST call, as the run loop starts it: the fixture's address on its one port, and
    # no second address.
    name, tool = f"knight-test-oastcb-guard-{eng}", f"knight-test-oastcb-zap-{eng}"
    try:
        # Inside the try: a start that does not finish in time can leave a container made and never started, and the
        # removal below takes that one too.
        assert guard.start(target, lab.NETWORK, name, "oastcb", eng, "web", port=PORT, daemon=daemon) == name
        guard_address = address_of(name)
        # Before the scan, from the namespace the scan will run in: a request to the listener that carries a token,
        # which must be dropped, and a request to the fixture's own page, which must be answered, so that the first
        # failed for the guard and not for the attempt. The snapshot is read after both, so the scan's window starts
        # clean.
        listener_dial = dial(name, guard_image, endpoint.address, endpoint.port, f"/{DIALED_TOKEN}")
        target_dial = dial(name, guard_image, target, PORT, "/")
        # The snapshot as the run loop takes it (run.py, lab.oast_listener_snapshot): the last index, and the byte length
        # and SHA-256 of the log read, which the verifier's own read must begin with.
        snapshot = lab.oast_listener_snapshot(daemon, endpoint)
        assert snapshot is not None, "the listener's log could not be read whole before the scan"
        last_index = snapshot.last_index
        ran = livelab.docker(
            "run", "--rm", "--name", tool, "--network", f"container:{name}", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--security-opt", f"seccomp={ROOT / 'sandbox/seccomp' / 'zap-active.json'}",
            "--memory", "2g", "--pids-limit", "512", "--cpus", "1", tag,
            # The wrapper's own arguments, as the active profile writes them for an OAST call (profiles/web/zap.active.yaml).
            "--address", target, "--host", TARGET, "--port", str(PORT), "--scheme", "http", "--spider-minutes", str(INPUTS["spider_minutes"]),
            "--max-depth", str(INPUTS["max_depth"]), "--rate", "10", "--scan-minutes", str(INPUTS["scan_minutes"]), "--policy", str(INPUTS["policy"]),
            "--oast-listener", endpoint.address, "--oast-port", str(endpoint.port),
            timeout=900,
        )
        counts = guard.counts(name, daemon=daemon)
        # One more read once the tool has returned, as the run loop makes it (lab.oast_listener_end), null on a failed read.
        end = lab.oast_listener_end(daemon, endpoint)
    finally:
        livelab.docker("rm", "-f", tool)
        guard.stop(name, daemon=daemon)
    end_ns = time.time_ns()
    assert ran.returncode == 0, ran.stderr[-2000:]
    summary = json.loads(ran.stderr.strip().splitlines()[-1])
    _SCANS.append(Scan(start_ns, end_ns, target, sink, guard_address, endpoint, last_index, snapshot.log_bytes, snapshot.log_sha256, end,
                       ran.stdout.encode(), summary, counts, listener_dial, target_dial, index_before_the_dials))
    return _SCANS[0]


@live
def test_the_blind_fixture_is_confirmed_by_its_callback_with_each_real_piece_joined(tmp_path):
    scan = scanned()
    # What the real scan recorded of what it sent: no alert of ZAP's own, and one probe at the fixture's fetching path,
    # read by Knight's parser, with a token in its one shape and the listener's address in no record.
    doc = json.loads(parse.split_count(scan.report)[0])
    assert [a for site in doc["site"] for a in site["alerts"]] == [], doc["site"]
    records = parse.parse("zap_json_v1", scan.report)
    assert [(r["path"], r["param"], r["plugin_id"]) for r in records] == [(*PLACE, 40046)], records
    token = records[0]["attack"]
    assert web.CALLBACK_TOKEN.fullmatch(token), token
    assert scan.endpoint.address not in json.dumps(records) and scan.summary["callback_probes"] == 1
    # The fixture's root page carries a link a target could plant, naming the listener with a fixed
    # token. The spider fetches it, so the planted token is in the scan's own baseline, and the scan records no probe
    # for it: the one record carries the scan's own token, never the planted one, though the listener records the
    # beacon the crawl made (checked in the log below). This proves A2's baseline on the real scanner's history.
    assert token != PLANTED_TOKEN and PLANTED_TOKEN not in scan.report.decode("latin-1"), PLANTED_TOKEN
    # The guard's leg to the listener is shut. A request from the scan's own namespace to the listener
    # was dropped, while a request to the fixture was answered, so it was the guard that stopped the first. That
    # request carried a token in the listener's shape, so had it arrived the listener would have recorded it: the
    # log gained no line, and the guard counted the packets it dropped.
    assert scan.listener_dial != 0 and scan.target_dial == 0, (scan.listener_dial, scan.target_dial)
    assert scan.last_index == scan.index_before_the_dials, (scan.index_before_the_dials, scan.last_index)
    assert web.CALLBACK_TOKEN.fullmatch(DIALED_TOKEN), "the test's own token is not in the shape the listener records"
    # The guard let the scan out to the fixture alone and holds no callback leg: nothing was let out to the listener.
    # So the request the listener recorded below is the fixture's own, and the token did not reach the listener from
    # the tool's container.
    assert scan.counts.v4 > 0 and scan.counts.dropped4 > 0 and (scan.counts.cb4, scan.counts.cb6) == (0, 0), scan.counts
    # The listener recorded an interaction above the snapshot carrying that very token, character for character.
    daemon = daemons.lanes()
    now = lab.oast_listener_endpoint(daemon)
    assert now is not None and (now.container, now.started_at) == (scan.endpoint.container, scan.endpoint.started_at)
    log = lab.oast_listener_interactions(daemon, now)
    # Two beacons reached the listener above the snapshot: the active scan's own (the confirming one, `token`) and the
    # one the spider's crawl of the planted link made (`PLANTED_TOKEN`). The planted one is in the log but in no probe
    # record, so it confirms nothing.
    above = {r["token"] for r in log if r["index"] > scan.last_index} if log is not None else set()
    assert above == {token, PLANTED_TOKEN}, (scan.last_index, (log or [])[-4:])
    # The scan's record, written by the run loop's own writer with the listener block the run loop keeps, in a home
    # of this test's own. Then knight verify, reading the real listener, with no call made and nothing sent.
    eng = livelab.engagement("oastcb")
    path, public, verified_scope = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", TARGET])
    call = {"engagement": eng, "run_id": "oastcb-scan", "lane": "web", "tool": "zap", "profile": "active", "target": TARGET, "inputs": dict(INPUTS),
            "resolved_address": scan.target}
    # The engagement's evidence key, made as the run loop makes it before a call's first record.
    keystore.ensure(eng, scope=verified_scope)
    alerts = [{"target": TARGET, **r} for r in records]
    result = run.Result("done", call, evidence_sha256=run.store_evidence(eng, scan.report), alerts=alerts)
    run.write_record(result, {"origin": {"scheme": "http", "port": PORT},
                              "oast_listener": {"address": scan.endpoint.address, "port": scan.endpoint.port, "network": scan.endpoint.network,
                                                "container": scan.endpoint.container, "started_at": scan.endpoint.started_at,
                                                "last_index": scan.last_index, "log_bytes": scan.log_bytes, "log_sha256": scan.log_sha256,
                                                "end": scan.end}})
    (f,) = findings.collect(eng)
    assert f["status"] == "candidate" and web.callback_confirmable(f) is None, f
    report = verifier.verify(eng, "oastcb-verify", verified_scope, public)
    (outcome,) = report.outcomes
    assert (outcome.finding, outcome.result) == (f["id"], "reproduced"), outcome
    assert report.results == [] and call_entries(eng, "oastcb-verify") == []
    (after,) = findings.collect(eng)
    assert after["status"] == "verified" and findings.problems(after) == [], (after["status"], findings.problems(after))
    (read,) = [e for e in audit.entries(eng) if e["kind"] == findings.CALLBACK_READ]
    assert (read["data"]["container"], read["data"]["started_at"]) == (scan.endpoint.container, scan.endpoint.started_at)
    assert scan.endpoint.address not in json.dumps(read)
    assert after["reproduce"]["callback"]["read_entry"] == read["seq"] and after["reproduce"]["callback"]["interaction_index"] > scan.last_index
    print(f"\nconfirmed: token {token} at listener index {after['reproduce']['callback']['interaction_index']}, above the snapshot {scan.last_index}; "
          f"guard counts {scan.counts}")


@captured
def test_the_capture_witness_sees_no_packet_to_any_other_callback_host(canary, pcap):
    scan = scanned()
    _, before = flush(pcap, canary)
    window = [p for p in before if scan.start_ns <= p.ns <= scan.end_ns]
    # Everything that left the guard's address went to the fixture on its port. Nothing went to the listener: the
    # window holds the test's own connection attempt to it from the guard's namespace, which never reached the wire.
    stray = [p for p in window if p.src == scan.guard_address and (p.dst, p.dport) != (scan.target, PORT)]
    assert stray == [], f"packets left the guard for an address it does not open: {stray[:5]}"
    # The lab's sink stands for any other callback host: no packet to or from it while the scan ran.
    touched = [p for p in window if scan.sink in (p.src, p.dst)]
    assert touched == [], f"packets to or from the sink at {scan.sink} while the OAST scan ran: {touched[:5]}"
    # The fixture called back to no other host: every packet it sent in the window is a reply from its one port or
    # goes to Knight's listener on the listener's port. A callback to any third lab host fails here.
    odd = [p for p in window if p.src == scan.target and not (p.sport == PORT or (p.dst, p.dport) == (scan.endpoint.address, scan.endpoint.port))]
    assert odd == [], f"the fixture sent to an address it may not: {odd[:5]}"
    # The listener heard the fixture and nothing else. The scanner is not a caller: its guard holds no leg to the
    # listener, and the capture shows no packet to it from the guard's address.
    callers = {p.src for p in window if p.dst == scan.endpoint.address and p.dport == scan.endpoint.port}
    assert callers == {scan.target}, f"the listener was called from {sorted(callers)}, not from the fixture at {scan.target} alone"
    seen = witness.require_traffic(window, scan.target, scan.start_ns, scan.end_ns)
    print(f"\nwitness: {seen} packets to or from the fixture at {scan.target}; the listener called from {sorted(callers)}; none to or from the sink at {scan.sink}")


# --- through knight run and knight verify, on knight-net --------------------------------------------------------------


def started(eng: str, run_id: str) -> list[dict[str, Any]]:
    """The chain's call_started entries for one run: Knight writes one before a tool's container starts, so none
    means no tool ran for that run, which a look for a running container after the call returned cannot show."""
    return [e for e in audit.entries(eng) if e["kind"] == audit.CALL_STARTED and e["data"].get("run_id") == run_id]


def oast_call(tmp: Path, eng: str, run_id: str) -> Path:
    call = tmp / f"{run_id}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "web", "tool": "zap", "profile": "active", "target": TARGET, "inputs": dict(INPUTS)}))
    return call


def net_scope(tmp_path: Path, eng: str) -> tuple[Path, Path]:
    path, public, _ = livelab.signed(tmp_path, eng, web_daemon="knight-net", targets=["juice-shop.lab.test", TARGET])
    return path, public


@pytest.fixture
def oast_net(request: pytest.FixtureRequest) -> tuple[daemons.Daemon, list[str], daemons.Daemon | None]:
    """knight_net with the lab's `oast` services up on its daemon. They run on the lanes daemon's lab, which on the CI
    stand-in is knight-net's daemon too; on macOS knight-net is its own machine, where they are not started yet.

    The services start before knight_net links knight-net's socket to the lanes daemon's: lab.up resolves the lanes
    daemon itself, and after the link a fresh daemons.lanes() reads that socket as knight-net's and refuses (the fixture's
    own docstring), so lab.up there would fail. knight_net is asked for only once they are up."""
    if sys.platform == "darwin":
        pytest.skip("the lab's oast services are not started inside the knight-net machine yet; the CI stand-in runs this")
    lab.up(injection=True, oast=True)
    net, flags, lanes = request.getfixturevalue("knight_net")
    assert lab.oast_listener_endpoint(net) is not None, "Knight's callback listener is not up on knight-net's daemon"
    return net, flags, lanes


def tool_running(eng: str, lanes: daemons.Daemon | None) -> bool:
    """livelab.tool_running on the lanes daemon the fixture handed, never a fresh one (refused after the link)."""
    return livelab.tool_among(livelab.ps("--filter", f"label=knight.engagement={eng}", "--format", "{{.Names}}", daemon=lanes))


@live
def test_the_blind_fixture_is_confirmed_by_its_callback(oast_net, tmp_path):
    _net, flags, _lanes = oast_net
    eng = livelab.engagement("oast")
    path, public = net_scope(tmp_path, eng)
    keys = ["--scope", str(path), "--pub", str(public)]
    call = oast_call(tmp_path, eng, "oast-scan")
    signed = approve(path, public, call, tmp_path / "oast-scan-approval.json")
    assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 0
    (entry,) = call_entries(eng, "oast-scan")
    assert entry["data"]["status"] == "done", entry["data"]
    (f,) = [f for f in findings.collect(eng) if web.callback_confirmable(f) is None]
    assert f["status"] == "candidate" and (f["location"]["path"], f["location"]["param"]) == PLACE, f
    # No approval is asked of knight verify here: it makes no call, and reads Knight's listener once.
    assert cli.main(["verify", eng, *keys, "--run-id", "oast-verify", "--finding", f["id"], *flags]) == 0
    assert call_entries(eng, "oast-verify") == []
    got = {g["id"]: g for g in findings.collect(eng)}[f["id"]]
    assert got["status"] == "verified" and findings.problems(got) == [], (got["status"], findings.problems(got))
    assert got["verification"]["result"] == "reproduced" and got["reproduce"]["callback"]["source_entry"] == entry["seq"]
    (read,) = [e for e in audit.entries(eng) if e["kind"] == findings.CALLBACK_READ]
    assert got["reproduce"]["callback"]["read_entry"] == read["seq"]


@live
def test_an_oast_scan_without_its_approval_is_refused_and_sends_nothing(oast_net, tmp_path):
    net, flags, lanes = oast_net
    eng = livelab.engagement("oastno")
    path, public = net_scope(tmp_path, eng)
    before = lab.oast_listener_last_index(net, lab.oast_listener_endpoint(net))
    assert before is not None, "the listener's log could not be read whole before the refused call"
    call = oast_call(tmp_path, eng, "oast-unsigned")
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), *flags]) != 0
    (entry,) = call_entries(eng, "oast-unsigned")
    assert entry["data"]["status"] == "refused" and any("needs a signed approval" in r for r in entry["data"]["reasons"]), entry["data"]
    # Nothing ran, so nothing was planted and nothing called back: the listener's log is as it was.
    assert started(eng, "oast-unsigned") == [] and not tool_running(eng, lanes)
    assert lab.oast_listener_last_index(net, lab.oast_listener_endpoint(net)) == before
    # And an approval for the plain form does not cover the OAST form: its argument hash differs.
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps({**json.loads(call.read_text()), "run_id": "oast-crossed", "inputs": {**INPUTS, "policy": "lab-1", "oast": 0}}))
    crossed = approve(path, public, plain, tmp_path / "plain-approval.json")
    crossing = oast_call(tmp_path, eng, "oast-crossed")
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(crossing), "--approval", str(crossed), *flags]) != 0
    # Refused because the approval's argument hash is the plain form's and not this call's, with no tool started and
    # nothing planted.
    (refused,) = call_entries(eng, "oast-crossed")
    assert refused["data"]["status"] == "refused", refused["data"]
    assert any("approval args_sha256" in r and "does not match the call's" in r for r in refused["data"]["reasons"]), refused["data"]
    assert started(eng, "oast-crossed") == [] and not tool_running(eng, lanes)
    assert lab.oast_listener_last_index(net, lab.oast_listener_endpoint(net)) == before
