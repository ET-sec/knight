"""One start of the campaign loop with rule set all-1, and nobody helping: it sweeps the lab's shop, names the port, crawls it, runs
ZAP's baseline on what the crawl opened, replays what ZAP reported and stops at a verified finding.

The loop is the real supervisor under a scope that signs the goal `verified_finding` and `verify: true`, at autonomy level ask with no
approval anywhere, so a job that needs a signature could only wait. Each step it starts as a child runs here through the same command
line in this process, so the Knight home, its evidence key and the checked OPA are the test's own.

The first test runs it on recorded tool output behind the fake backend, on the real gate, planner, run loop, parsers and verifier. The
live one runs it against the bundled lab. Both are read by the same checks. The test between them is the control: web-1, on the same
output, plans no ZAP and stops with no finding.

Opt in to the live one with KNIGHT_LAB_TESTS=1.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

import fakebackend
import livelab
from knight import audit, campaign, cli, findings, images, lab, parse, paths
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from opabin import needs_opa
from test_parse_api_map import endpoint, output, script, summary
from test_run import replies
from test_run_egress import exchanged

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
TARGET, PORT, ADDRESS = "juice-shop.lab.test", 3000, "172.18.0.2"
# The rate is above the default of 50 a second: nuclei sends its whole list ten times here, once in the scan and again in the fresh
# calls that judge its matches, some four minutes each at the default.
LIMITS = {"requests_per_second_per_target": 300, "loop_turns_max": 12, "loop_calls_max": 400, "loop_tool_seconds_max": 200_000, "loop_requests_max": 1_000_000}

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


def child(argv: list[str], capture: bool, seconds: float, hold: Any = (), halted: Any = None) -> campaign.Child:
    """A step of the loop, run through the command line in this process."""
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        code = cli.main(argv)
    if not capture:
        print(f"$ knight {' '.join(argv[:2])}\n{said.getvalue()}")
    return campaign.Child(code, said.getvalue().encode() if capture else None)


def looped(tmp: Path, eng: str, rules: str = "all-1", goal: dict[str, str] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """The chain one loop left, and the lines it said."""
    home = paths.home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "file"\n', encoding="utf-8")
    path, public, _ = livelab.signed(tmp, eng, targets=[TARGET], limits=LIMITS, campaign={"goal": goal or {"kind": "verified_finding", "severity_at_least": "low"}, "verify": True})
    said: list[str] = []
    assert campaign.Supervisor(eng, path, public, [rules], "quiet", runner=child, say=said.append).start() == 0
    return audit.entries(eng), said


def check(eng: str, chain: list[dict[str, Any]], said: list[str]) -> list[tuple[str, str | None]]:
    """The loop reached its goal by itself; the calls its plans asked for, in order, each tool and profile once, but for the sweeps."""
    (stop,) = [e["data"] for e in chain if e["kind"] == campaign.STOPPED]
    assert stop["reason"] == campaign.FOUND, (stop, said)
    # The entry that ended it is the verifier's own verdict on a finding ZAP reported in this loop.
    proof = {e["seq"]: e for e in chain}[stop["goal"][0]]
    assert proof["kind"] == campaign.VERIFIED
    (found,) = [f for f in findings.collect(eng) if f["id"] == proof["data"]["finding"]]
    assert found["status"] == "verified" and found["target"] == TARGET and found["standards"]["zap_plugin_id"]
    # Every plan is all-1's, no call names an approval, and no job was refused.
    assert {e["data"]["rules"] for e in chain if e["kind"] == campaign.PLAN} == {"all-1"}
    calls = [e["data"] for e in chain if e["kind"] == "call"]
    assert {c["status"] for c in calls} == {"done"}, [(c["tool"], c["status"], c.get("reasons")) for c in calls]
    assert not any(e["kind"].startswith("approval") for e in chain)
    # A turn's entry names the run of its planned step; a verify step's run is another, whose fresh calls ask a tool again.
    steps = {e["data"]["run_id"] for e in chain if e["kind"] == campaign.TURN}
    planned = [(c["tool"], c.get("profile")) for c in calls if c["run_id"] in steps]
    assert len([p for p in planned if p[1] is not None]) == len({p for p in planned if p[1] is not None}), planned
    # What it did, in the order it could: nothing asks a web port before nmap named it, and ZAP comes after the crawl.
    first = {tool: n for n, (tool, _) in reversed(list(enumerate(planned)))}
    assert first["naabu"] < first["nmap"] < min(first[t] for t in ("scrapling", "agent-probe", "nuclei")) and first["scrapling"] < first["zap"]
    assert {"naabu", "nmap", "scrapling", "agent-probe", "nuclei", "zap", "api-map"} == set(first)
    return planned


def recorded_lab(monkeypatch: pytest.MonkeyPatch) -> fakebackend.FakeBackend:
    """The fake backend answering each tool as the lab's shop did when its output was recorded."""
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: ADDRESS}))
    monkeypatch.setattr(images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    unanswered = {"status": 404, "content_type": "text", "challenge": "none", "body_sha256": "4" * 64, "body_length": 12, "truncated": False, "markers": [], "version": None}
    picked = len(parse.NUCLEI_TEMPLATES["detect"])
    asked = picked + 100  # a few checks send more than one, and all of them no more than nuclei_list.requests says
    nuclei = {"knight-summary": {"picked": picked, "reached": picked, "lost": 0, "short": 0, "over": False, "stopped": None, "firewall": False, "codes": {"404": asked}}}

    def mapped(r: Any) -> bytes:
        scripts = r.argv[r.argv.index("--scripts") + 1].split(",")
        return output(*(script(path) for path in scripts), endpoint(script_path=scripts[0]), summary(len(scripts), len(scripts), 1))

    def replayed(r: Any) -> bytes:
        method, path, host = (r.argv[r.argv.index(flag) + 1] for flag in ("--method", "--path", "--host-header"))
        sent, digest = findings.request_bytes(method, path, host)
        # The proxy framed the same request, and a reply that names neither header ZAP missed.
        fake.egress_report = exchanged((sent, b"HTTP/1.1 200 OK\r\nServer: lab\r\nContent-Length: 0\r\n\r\n"))
        return replies(digest, 1)

    fake.answers |= {
        "naabu.port_discovery": lambda r: json.dumps({"ip": ADDRESS, "port": PORT, "protocol": "tcp"}).encode() + b"\n",
        "nmap.service_scan": lambda r: (FIXTURES / "nmap" / "juice-shop.xml").read_bytes(),
        "scrapling.fetch": lambda r: (FIXTURES / "scrapling" / "juice-shop.jsonl").read_bytes(),
        "agent-probe.fingerprint": lambda r: b"".join(json.dumps({"index": n, **unanswered}).encode() + b"\n" for n in range(len(parse.AGENT_PATHS))),
        # The two closing lines as the wrapper prints them, with no space (parse.NUCLEI_RUN, NUCLEI_COUNT).
        "nuclei.detect": lambda r: b"".join(json.dumps(x, separators=(",", ":")).encode() + b"\n" for x in (nuclei, {"knight-requests": {"asked": asked, "unanswered": 0}})),
        "zap.baseline": lambda r: (FIXTURES / "zap" / "juice-shop-baseline.json").read_bytes(),
        "api-map.static": mapped,
        "replay.request": replayed,
        "nmap-scripts.look": lambda r: (FIXTURES / "nmap" / "juice-shop.xml").read_bytes(),
    }
    return fake


@needs_opa
def test_on_recorded_output_the_loop_alone_reaches_a_verified_finding(tmp_path, monkeypatch):
    eng = livelab.engagement("loop")
    recorded_lab(monkeypatch)
    chain, said = looped(tmp_path, eng)
    check(eng, chain, said)


@needs_opa
def test_with_no_finding_to_stop_at_the_loop_looks_then_sweeps_every_port_and_ends_with_nothing_left(tmp_path, monkeypatch):
    """The slow jobs come last, in their order, each once. This scope names no knight-net, so no attack is asked for and none is left waiting."""
    eng = livelab.engagement("loop")
    recorded_lab(monkeypatch)
    chain, said = looped(tmp_path, eng, goal={"kind": "rules_exhausted"})
    (stop,) = [e["data"] for e in chain if e["kind"] == campaign.STOPPED]
    assert stop["reason"] == campaign.EXHAUSTED, (stop, said)
    calls = [e["data"] for e in chain if e["kind"] == "call"]
    assert {c["status"] for c in calls} == {"done"}, [(c["tool"], c["status"], c.get("reasons")) for c in calls]
    order = [c["tool"] for c in calls if c["tool"] != "replay"]
    looks = [n for n, tool in enumerate(order) if tool == "nmap-scripts"]
    assert looks and order[-1] == "naabu" and order.count("naabu") == 3 and looks == list(range(looks[0], len(order) - 1)), order
    last = [e["data"] for e in chain if e["kind"] == campaign.PLAN][-1]
    assert last["candidates"] == [] and last["needs_signature"] == []


@needs_opa
def test_on_the_same_output_web_1_crawls_the_shop_and_stops_with_no_finding(tmp_path, monkeypatch):
    """The control: the goal above is all-1's doing. The set Knight ships as its default sees the same shop and reaches nothing."""
    eng = livelab.engagement("loop")
    recorded_lab(monkeypatch)
    chain, said = looped(tmp_path, eng, "web-1")
    (stop,) = [e["data"] for e in chain if e["kind"] == campaign.STOPPED]
    assert stop["reason"] in (campaign.EXHAUSTED, campaign.GAPS), (stop, said)
    assert {e["data"]["tool"] for e in chain if e["kind"] == "call"} == {"naabu", "nmap", "scrapling"} and findings.collect(eng) == []


@live
def test_in_the_lab_the_loop_alone_reaches_a_verified_finding(tmp_path, real_sandbox):
    eng = livelab.engagement("loop")
    lab.up()
    chain, said = looped(tmp_path, eng)
    print("\n".join(said), json.dumps(check(eng, chain, said)))
