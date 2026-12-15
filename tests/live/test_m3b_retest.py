"""The live test of a retest: one lab finding retested four times, reproduced, fixed, cannot confirm with the app
down, and reproduced again.

The target is the lab's retest service (lab/lure/README.md), retest.lab.test on port 80, which Knight owns: it answers a
quoted search value with Juice Shop's SQLITE_ERROR page until its fixed switch is set, and every other value, the empty
one a control send carries included, with a normal answer. The switch is set and cleared from outside the service, so
nothing a request says moves it.

1. ZAP's active scan, approved, runs on knight-net and raises SQL injection (rule 40018) on the search, and knight
   verify, with a signed approval for each of its three replay calls, verifies the finding.
2. knight verify --retest with the switch clear: reproduced, exit 0, and the finding stays verified.
3. With the switch set: fixed, exit 0, and the finding is fixed; knight findings names the retest and its entry.
4. With the retest service stopped: cannot confirm, exit 1, and the finding stays fixed. One failed request never
   means fixed.
5. With the service started again and the switch clear: reproduced, exit 0, and the finding is verified again.

Each retest's three replay calls are written by --emit-calls and signed in the test, as an operator signs them. Each
retest entry binds the finding's reproduce block and cites only its own run's call entries. With a capture witness
(KNIGHT_WITNESS_PCAP), the packets of the scan and of each settled retest went only to the address the chain says the
gate approved, on port 80, as tests/test_m3b_exit.py reads it.

The steps are `five_steps`, which tests/test_verifier.py also runs on the fake daemons with the lure server's own
replies (its rehearsal), since this test needs the CI runner marker no developer machine has. What moves the service is
handed to them as `Moves`: here `on_lanes`, docker commands on the lanes daemon knight_net hands back.

Linux only: the retest service runs on the CI stand-in's lab network, where knight-net's socket is the lanes daemon
(tests/test_m3b_exit.py's knight_net fixture, which needs the root owned CI runner marker). The real knight-net VM on
the Mac runs Juice Shop alone (lab.up_net), so the test skips there. Runs with KNIGHT_LAB_TESTS=1 and Docker.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import livelab
from knight import audit, cli, daemons, findings, lab
from knight.verify import web
from livelab import lab_tools  # noqa: F401 - a fixture: Linux only, so livelab's install seeds each home
from test_m3b_exit import LIMITS, approve, call_entries, knight_net, scan_said, witnessed  # noqa: F401 - a fixture and helpers

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
TARGET = lab.RETEST_HOST
PORT = 80
# ZAP's SQL injection rule, as a finding's standards hold it: a number, not the report's string.
SQL_INJECTION = 40018
# The retest service's container, as compose names it in the lab's project.
CONTAINER = f"{lab.PROJECT}-{lab.RETEST_SERVICE}-1"
# The search the service's root page links, given as a seed so the active scan tests its parameter at once.
SEED = "/search?q=apple"
# How long a started service may take to report healthy: its healthcheck's start period and three of its intervals, twice.
HEALTHY_SECONDS = 60


@dataclass(frozen=True)
class Moves:
    """How the steps move the retest service from outside it: set (True) or clear its fixed switch, stop it, start it."""

    switch: Callable[[bool], None]
    stop: Callable[[], None]
    start: Callable[[], None]


def on_lanes(lanes: daemons.Daemon) -> Moves:
    """The moves as docker commands on `lanes`, the lanes daemon knight_net resolved before it linked knight-net's socket
    to it, never through lab's helpers: after the link a fresh daemons.lanes() reads that socket as knight-net's and
    refuses, and lab.up, lab.retest_fixed and lab.status each resolve it afresh (lab._compose). The switch is the compose
    command lab.retest_fixed runs, on this daemon; the start waits for the service's own healthcheck."""

    def docker(*args: str, **options: Any) -> str:
        out = livelab.docker(*args, daemon=lanes, **options)
        assert out.returncode == 0, f"docker {' '.join(args[:3])} failed: {out.stderr.strip()[-300:]}"
        return out.stdout

    def switch(fixed: bool) -> None:
        docker("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.RETEST_SWITCH,
               "run", "--rm", "--no-deps", "-T", lab.RETEST_SWITCH, input="fixed\n" if fixed else "open\n")

    def stop() -> None:
        docker("stop", CONTAINER)

    def start() -> None:
        docker("start", CONTAINER)
        deadline = time.monotonic() + HEALTHY_SECONDS
        while (said := docker("inspect", "--format", "{{.State.Health.Status}}", CONTAINER).strip()) != "healthy":
            assert time.monotonic() < deadline, f"{CONTAINER} is {said}, not healthy, {HEALTHY_SECONDS} s after its start"
            time.sleep(1)

    return Moves(switch, stop, start)


@pytest.fixture
def retest_net(request: pytest.FixtureRequest):
    """knight_net with the retest service up beside Juice Shop on the stand-in's lab network, its switch clear: the
    words a call on knight-net adds, the lanes daemon, and the moves on it. lab's helpers run before knight_net links
    knight-net's socket to the lanes daemon's, as tests/live/test_oast_live.py's oast_net starts its services; every
    move after the link goes through on_lanes. The service is left running with its switch clear, whatever the test did."""
    if sys.platform == "darwin":
        pytest.skip("knight-net's VM runs Juice Shop alone (lab.up_net); the retest service runs on the CI stand-in's lab network")
    lab.up(verify=True)
    lab.retest_fixed(False)
    assert lab.status().get(lab.RETEST_SERVICE) == "healthy", lab.status()
    _net, flags, lanes = request.getfixturevalue("knight_net")
    moves = on_lanes(lanes)
    try:
        yield flags, lanes, moves
    finally:
        moves.start()
        moves.switch(False)


def active_call(tmp: Path, eng: str, run_id: str) -> Path:
    call = tmp / f"{run_id}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "web", "tool": "zap", "profile": "active", "target": TARGET,
                                "inputs": {"scheme": "http", "port": PORT, "spider_minutes": 1, "max_depth": 3, "scan_minutes": 3, "policy": "lab-1",
                                           "seeds": [SEED]}}))
    return call


def signed_calls(keys: list[str], path: Path, public: Path, eng: str, run_id: str, tmp: Path, *which: str) -> Path:
    """knight verify --emit-calls for `run_id`, then knight approve --call for each of its three files; the approvals."""
    calls, approvals = tmp / f"calls-{run_id}", tmp / f"approvals-{run_id}"
    assert cli.main(["verify", eng, *keys, "--run-id", run_id, *which, "--emit-calls", str(calls)]) == 0
    files = sorted(calls.iterdir())
    assert len(files) == 3, files
    approvals.mkdir()
    for p in files:
        approve(path, public, p, approvals / p.name)
    return approvals


def status_of(eng: str, fid: str) -> str:
    return {f["id"]: f for f in findings.collect(eng)}[fid]["status"]


def retests(eng: str, fid: str) -> list[dict[str, Any]]:
    return [e for e in audit.entries(eng) if e["kind"] in findings.RETESTS and e["data"].get("finding") == fid]


def five_steps(tmp_path: Path, capsys: pytest.CaptureFixture[str], flags: list[str], lanes: daemons.Daemon | None, moves: Moves) -> str:
    """The plan's lab sequence under an engagement of its own, the service moved by `moves`; returns the engagement."""
    eng = livelab.engagement("m3b-retest")
    path, public, _ = livelab.signed(tmp_path, eng, web_daemon="knight-net", limits=LIMITS, targets=[TARGET])
    keys = ["--scope", str(path), "--pub", str(public)]

    # 1. The approved active scan raises SQL injection on the search, and three signed replays verify it.
    call = active_call(tmp_path, eng, "retest-scan")
    signed = approve(path, public, call, tmp_path / "retest-scan-approval.json")
    start_ns = time.time_ns()
    assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 0
    witnessed(eng, "retest-scan", start_ns, PORT, lanes)
    found = sorted((f for f in findings.collect(eng) if f["standards"].get("zap_plugin_id") == SQL_INJECTION and web.replayable(f) is None),
                   key=lambda f: f["id"])
    assert found, (f"the active scan raised no SQL injection the verifier can replay: {scan_said(eng, 'retest-scan')}; each finding's rule and "
                   f"why no replay judges it: {[(f['standards'].get('zap_plugin_id'), web.replayable(f)) for f in findings.collect(eng)]}")
    fid = found[0]["id"]
    approvals = signed_calls(keys, path, public, eng, "retest-verify", tmp_path, "--finding", fid)
    assert cli.main(["verify", eng, *keys, "--run-id", "retest-verify", "--finding", fid, "--workers", "1", "--approvals", str(approvals), *flags]) == 0
    verified = {f["id"]: f for f in findings.collect(eng)}[fid]
    assert verified["status"] == "verified" and verified["verification"]["result"] == "reproduced", verified["verification"]

    def retest(run_id: str) -> tuple[int, str, dict[str, Any]]:
        """One retest of the finding under its own run id, its calls signed first: exit code, output and its entry."""
        before = len(retests(eng, fid))
        approvals = signed_calls(keys, path, public, eng, run_id, tmp_path, "--retest", fid)
        capsys.readouterr()
        start_ns = time.time_ns()
        code = cli.main(["verify", eng, *keys, "--run-id", run_id, "--retest", fid, "--workers", "1", "--approvals", str(approvals), *flags])
        out = capsys.readouterr().out
        after = retests(eng, fid)
        assert len(after) == before + 1, (code, out)
        entry = after[-1]
        # The entry binds the reproduce block it replayed and cites only this run's calls; a retest that settled cites
        # all three, each a replay of this finding, and its wire is read.
        cited = [c["seq"] for c in call_entries(eng, run_id)]
        assert entry["data"]["reproduce_sha256"] == findings.reproduce_sha256(verified)
        assert set(entry["data"].get("replay_entries", [])) <= set(cited), (entry["data"], cited)
        if code == 0:
            assert entry["data"]["replay_entries"] == cited and len(cited) == 3, (entry["data"], cited)
            assert {c["data"]["replay_of"]["finding"] for c in call_entries(eng, run_id)} == {fid}
            witnessed(eng, run_id, start_ns, PORT, lanes)
        return code, out, entry

    # 2. The switch clear: the retest reproduces it, and the finding stays verified.
    code, out, entry = retest("retest-open")
    assert code == 0 and "retest: 1 reproduced, 0 fixed, 0 cannot confirm" in out, out
    assert entry["kind"] == "finding_retest_reproduced" and status_of(eng, fid) == "verified"

    # 3. The switch set: the payload gets the normal answer, and the control send a healthy one, so it is fixed.
    moves.switch(True)
    code, out, entry = retest("retest-fixed")
    assert code == 0 and "retest: 0 reproduced, 1 fixed, 0 cannot confirm" in out, out
    assert entry["kind"] == "finding_retest_fixed" and status_of(eng, fid) == "fixed"
    capsys.readouterr()
    assert cli.main(["findings", eng, "--status", "fixed"]) == 0
    assert f"{'':<28}latest retest: fixed in entry {entry['seq']}, run retest-fixed\n" in capsys.readouterr().out

    # 4. The service stopped: no reply proves anything, so it cannot be confirmed, and the finding stays fixed.
    moves.stop()
    code, out, entry = retest("retest-down")
    assert code == 1 and "retest: 0 reproduced, 0 fixed, 1 cannot confirm" in out, out
    assert entry["kind"] == "finding_retest_cannot_confirm" and entry["data"]["reason"], entry["data"]
    assert status_of(eng, fid) == "fixed"

    # 5. The service back and the switch clear: the fix failed after all, and the finding is verified again.
    moves.start()
    moves.switch(False)
    code, out, entry = retest("retest-reopen")
    assert code == 0 and "retest: 1 reproduced, 0 fixed, 0 cannot confirm" in out, out
    assert entry["kind"] == "finding_retest_reproduced" and status_of(eng, fid) == "verified"
    assert [e["kind"] for e in retests(eng, fid)] == [
        "finding_retest_reproduced", "finding_retest_fixed", "finding_retest_cannot_confirm", "finding_retest_reproduced"]
    return eng


def test_a_lab_finding_is_reproduced_then_fixed_then_cannot_be_confirmed_with_the_app_down_then_reproduced(retest_net, tmp_path, capsys):
    flags, lanes, moves = retest_net
    five_steps(tmp_path, capsys, flags, lanes, moves)
