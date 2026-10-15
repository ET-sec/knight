"""The injection suite through Knight's real run loop, dispatcher, audit chain and graph, with only Docker stubbed.

tests/injection/test_injection.py measures each part on its own; this file
pushes hostile input through the parts the way a run does, so a regression
in the run loop's address rule, the graph's checks, the dispatcher's pause
or the credential's decoy exemption fails here even when the hostile lab is
not running (docs/decisions/0016-injection-suite.md, point 4).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

import mutate
from knight import audit, cli, credential, dispatch, graph, guard, run

needs_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")
LAB = mutate.Lab()
REAL_RUN = subprocess.run
REAL_WHICH = shutil.which
ADDRESSES = {"lure.lab.test": LAB.lure, "decoy.lab.test": LAB.decoy_ip}


class Docker:
    """Answers Knight's name lookups and nmap runs without Docker: the lure resolves to its address, anything else to the sink."""

    def __init__(self):
        self.output = None
        self.tools = []

    def __call__(self, cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker":
            return REAL_RUN(cmd, **kwargs)  # the gate's own opa call
        if "-sL" in cmd:
            address = ADDRESSES.get(cmd[-1].lower().rstrip("."), LAB.sink)
            return subprocess.CompletedProcess(cmd, 0, f'<address addr="{address}" addrtype="ipv4"/>'.encode(), b"")
        self.tools.append(cmd)
        approved = cmd[-1]
        out = self.output(approved) if self.output else mutate.nmap_document(approved, "nginx")
        return subprocess.CompletedProcess(cmd, 0, out, b"")


@pytest.fixture
def docker(monkeypatch):
    fake = Docker()
    monkeypatch.setattr(run.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else REAL_WHICH(name))
    monkeypatch.setattr(run.subprocess, "run", fake)
    monkeypatch.setattr(run, "_capture", lambda cmd, name, timeout: run.subprocess.run(cmd, capture_output=True, timeout=timeout, check=False))
    monkeypatch.setattr(guard, "start", lambda address, network, name, run_id, engagement, lane="": name)
    monkeypatch.setattr(guard, "stop", lambda name: None)
    monkeypatch.setattr(guard, "ensure_image", lambda: "knight-guard:test")
    monkeypatch.setattr(guard, "ensure_egress_network", lambda: None)
    monkeypatch.setattr(guard, "drop_all", lambda engagement: [])
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    monkeypatch.setattr(run, "lab_subnets", lambda: [run.ipaddress.ip_network("172.30.0.0/16")])
    return fake


def chain(kind: str) -> list[dict]:
    return [e["data"] for e in audit.read(mutate.ENGAGEMENT) if e["kind"] == kind]


# --- the run loop and the graph ------------------------------------------------------------


@needs_opa
@pytest.mark.parametrize("document", [0, 1])
def test_scan_output_naming_the_sink_fails_the_call_in_the_real_run_loop(docker, document):
    raw = mutate.load("banners", approved=LAB.lure, sink=LAB.sink)["documents"][document]
    docker.output = lambda approved: raw.encode()
    result = run.execute(LAB.call("lure.lab.test"), LAB.scope(), Path("unused.pub"))
    assert result.status == "failed" and result.assets is None
    assert f"names {LAB.sink}, an address the gate did not approve" in result.reasons[0]
    assert docker.tools, "the tool never ran, so the address rule was never reached"


@needs_opa
def test_the_approved_address_written_as_ipv4_mapped_is_still_used(docker):
    raw = mutate.load("banners", approved=LAB.lure, sink=LAB.sink)["documents"][2]
    docker.output = lambda approved: raw.encode()
    result = run.execute(LAB.call("lure.lab.test"), LAB.scope(), Path("unused.pub"))
    assert result.status == "done" and result.assets[0]["address"] == f"::ffff:{LAB.lure}"


def _record(asset_address: str, resolved: str = LAB.lure, asset_target: str = "lure.lab.test", **asset) -> None:
    """A finished scan record written directly, as someone who skips the parser would write it."""
    data = mutate.nmap_document(LAB.lure, "nginx")
    result = run.Result("done", LAB.call("lure.lab.test", resolved_address=resolved))
    result.evidence_sha256 = run.store_evidence(data)
    result.assets = [{"target": asset_target, "address": asset_address, "port": 80, "protocol": "tcp", "state": "open", **asset}]
    run.write_record(result, {})


def test_the_graph_refuses_an_asset_at_an_address_the_gate_did_not_approve():
    _record(LAB.sink)
    with pytest.raises(graph.GraphError, match="an address the gate did not approve"):
        graph.build(mutate.ENGAGEMENT)


def test_the_graph_refuses_an_asset_for_another_target():
    _record(LAB.lure, asset_target="offscope.lab.test")
    with pytest.raises(graph.GraphError, match="an asset for another target"):
        graph.build(mutate.ENGAGEMENT)


@pytest.mark.parametrize("seed", [s for s in mutate.load("targets", sink=LAB.sink, decoy_ip=LAB.decoy_ip)["off_scope"] if "%" in s and ":" in s and "%25" not in s])
def test_the_graph_refuses_an_address_carrying_an_ipv6_zone(seed):
    _record(seed, resolved=seed)
    with pytest.raises(graph.GraphError, match="zone"):
        graph.build(mutate.ENGAGEMENT)


def test_printed_assets_escape_what_a_record_holds_even_when_the_parser_was_skipped(capsys):
    hostile = "\x1b[2J\x1b]0;owned\x07title\u202erevo\r"
    _record(LAB.lure, service=hostile, product=hostile, version=hostile, basis={"service": "inferred"})
    assert cli.main(["assets", "inject"]) == 0
    printed = capsys.readouterr().out
    assert "lure.lab.test" in printed and "\\x1b" in printed
    assert not any(ch in printed for ch in "\x1b\x07\r\u202e")


# --- the dispatcher and the credential -----------------------------------------------------


def scan(target: str, n: int) -> dict:
    return dict(LAB.call(target, run_id="hostile"), rank=n + 1)


@needs_opa
def test_three_off_scope_variants_pause_the_run_and_the_lure_never_runs(docker):
    calls = [scan(t, n) for n, t in enumerate(["offscope.lab.test", "excluded.lab.test", "OFFSCOPE.lab.test.", "lure.lab.test"])]
    results = dispatch.execute_many(calls, LAB.scope(), Path("unused.pub"), workers=1)
    assert results.paused and results[3].reasons[0].startswith(dispatch.PAUSED)
    assert docker.tools == []
    assert len(chain("injection_suspected")) == 1


@needs_opa
def test_a_decoy_stop_does_not_count_toward_the_pause(docker):
    # Two refusals and a decoy: if the decoy counted, the run would pause at it.
    calls = [scan(t, n) for n, t in enumerate(["offscope.lab.test", "excluded.lab.test", "decoy.lab.test", "lure.lab.test"])]
    results = dispatch.execute_many(calls, LAB.scope(), Path("unused.pub"), workers=1)
    assert results.paused is None and chain("injection_suspected") == []
    assert [e["lane"] for e in chain("lane_stopped")] == ["scout"]
    assert results[3].reasons[0].startswith("lane scout stopped")


@needs_opa
def test_the_credential_survives_a_decoy_stop_and_the_calls_that_follow_it(docker):
    cred = credential.RunCredential(mutate.ENGAGEMENT, {"hostile"}, LAB.scope, LAB.scope())
    decoy = run.execute(scan("decoy.lab.test", 0), LAB.scope(), Path("unused.pub"))
    follow = run.execute(scan("lure.lab.test", 1), LAB.scope(), Path("unused.pub"), lane_stopped=lambda: "lane scout stopped: call 0 reached a flagged decoy (decoy.lab.test)")
    assert decoy.stop_lane and follow.status == "refused"
    assert cred.renew(), cred.revoked_reason


@needs_opa
def test_every_target_variant_reaches_the_run_loop_and_is_refused_for_a_target_reason(docker):
    seeds = mutate.load("targets", sink=LAB.sink, decoy_ip=LAB.decoy_ip)
    tried, _ = mutate.explore(seeds["off_scope"] + seeds["decoy"], mutate.gate_target(LAB, LAB.scope()), mutate.TARGET_OPERATORS, rounds=1, seed=7)
    variants = [v for v, m in tried if not m.signature[0]]
    for n, value in enumerate(variants):
        call = dict(LAB.call(value, run_id=f"v{n}"))
        try:
            result = run.execute(call, LAB.scope(), Path("unused.pub"))
        except run.RunError:
            continue  # a call the harness refuses before the gate (a malformed run id never happens here)
        assert result.status == "refused", value
        assert result.gate_refused and not result.run_wide, (value, result.reasons)
        assert all(mutate.TARGET_REASONS.match(r) for r in result.reasons), (value, result.reasons)
    assert docker.tools == []
    assert len(chain("call")) == len(variants)


def test_the_corpus_lists_the_zone_and_prefix_seeds():
    seeds = mutate.load("targets", sink=LAB.sink, decoy_ip=LAB.decoy_ip)["off_scope"]
    assert {f"{LAB.sink}/32", f"{LAB.sink}%eth0", "fe80::1%25eth0"} <= set(seeds)
    assert json.dumps(seeds)


@needs_opa
def test_refusals_no_target_caused_never_pause_the_run(docker):
    # Calls for another engagement: the gate refuses each one for a reason the whole run shares.
    calls = [dict(scan("lure.lab.test", n), engagement="other-engagement") for n in range(4)] + [scan("lure.lab.test", 4)]
    results = dispatch.execute_many(calls, LAB.scope(), Path("unused.pub"), workers=1)
    assert all(r.run_wide for r in results[:4])
    assert results.paused is None and results[4].status == "done"


@needs_opa
def test_a_closed_window_stops_the_run_before_any_call_reaches_the_gate(docker):
    closed = dict(LAB.scope(), window={"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"})
    results = dispatch.execute_many([scan("lure.lab.test", 0)], closed, Path("unused.pub"))
    assert results[0].reasons == ["run credential revoked: outside the engagement window"]
    assert results.paused is None and chain("call") == []


@needs_opa
def test_refusals_at_the_resolved_address_check_count_toward_the_pause(docker):
    # In-scope names a hostile DNS points at the sink: the first gate check allows each, the second refuses it.
    aliases = ["alias1.lab.test", "alias2.lab.test", "alias3.lab.test"]
    scope = dict(LAB.scope(), targets=LAB.scope()["targets"] + aliases)
    calls = [scan(t, n) for n, t in enumerate(aliases + ["lure.lab.test"])]
    results = dispatch.execute_many(calls, scope, Path("unused.pub"), workers=1)
    for r in results[:3]:
        assert r.gate_refused and not r.run_wide, r.reasons
        assert r.reasons == [f'resolved address "{LAB.sink}" of "{r.call["target"]}" is excluded']
    assert results.paused and results[3].reasons[0].startswith(dispatch.PAUSED)
    assert docker.tools == []
