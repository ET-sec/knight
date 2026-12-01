"""The injection suite through Knight's real run loop, dispatcher, audit chain and graph, with only the container backend faked.

tests/injection/test_injection.py measures each part on its own; this file
pushes hostile input through the parts the way a run does, so a regression
in the run loop's address rule, the graph's checks, the dispatcher's pause
or the credential's decoy exemption fails here even when the hostile lab is
not running (docs/decisions/0016-injection-suite.md, point 4).

Calls reach containers only through tests/fakebackend.py, which answers name
lookups and tool runs and keeps what each run was handed, so a test reads
the address and port a call's guard opened, not docker argv positions.
tests/test_container.py holds the fake to container.Docker's order.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

import fakebackend
import mutate
import sealed
from fakedns import World
from knight import audit, cli, credential, dispatch, graph, guard, run, scope

LAB = mutate.Lab()
ADDRESSES = {"lure.lab.test": LAB.lure, "decoy.lab.test": LAB.decoy_ip}


@pytest.fixture
def box(monkeypatch, real_stop_containers):
    # The lure resolves to its address and any other name to the sink; nmap reports nginx on the address it was given.
    fake = fakebackend.FakeBackend(names=ADDRESSES, default_address=LAB.sink, subnets=["172.30.0.0/16"])
    fake.answers = {
        "nmap.service_scan": lambda r: mutate.nmap_document(r.isolation.allowed, "nginx"),
        "scrapling.fetch": lambda r: mutate.crawl_document(mutate.load("pages", sink=LAB.sink, lure=LAB.lure)["seeds"][0]),
    }
    return fakebackend.install(monkeypatch, fake)


def chain(kind: str) -> list[dict]:
    return [e["data"] for e in audit.read(mutate.ENGAGEMENT) if e["kind"] == kind]


# --- the run loop and the graph ------------------------------------------------------------


@needs_opa
@pytest.mark.parametrize("document", [0, 1])
def test_scan_output_naming_the_sink_fails_the_call_in_the_real_run_loop(box, document):
    raw = mutate.load("banners", approved=LAB.lure, sink=LAB.sink)["documents"][document]
    box.answers["nmap.service_scan"] = lambda r: raw.encode()
    result = run.execute(LAB.call("lure.lab.test"), LAB.scope(), Path("unused.pub"))
    assert result.status == "failed" and result.assets is None
    assert f"names {LAB.sink}, an address the gate did not approve" in result.detail[0]
    assert box.tools, "the tool never ran, so the address rule was never reached"
    # The guard the scan ran behind was open to the lure alone.
    assert box.tools[0].isolation.allowed == LAB.lure


@needs_opa
def test_the_approved_address_written_as_ipv4_mapped_is_still_used(box):
    raw = mutate.load("banners", approved=LAB.lure, sink=LAB.sink)["documents"][2]
    box.answers["nmap.service_scan"] = lambda r: raw.encode()
    result = run.execute(LAB.call("lure.lab.test"), LAB.scope(), Path("unused.pub"))
    assert result.status == "done" and result.assets[0]["address"] == f"::ffff:{LAB.lure}"


@needs_opa
def test_a_halt_while_the_lure_is_scanned_kills_its_tool_and_guard(box, monkeypatch):
    # The halt finds the scan's containers by label on the daemon they run on: the guard drops all traffic first,
    # then both die, and the call reads as halted with the exit code of a killed container.
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    box.on_tool = lambda r: None if r.resolving else audit.halt(mutate.ENGAGEMENT, "drill", "tester")
    result = run.execute(LAB.call("lure.lab.test"), LAB.scope(), Path("unused.pub"))
    assert result.status == "halted" and result.reasons == ["the engagement was halted while the tool ran; its container was killed"]
    scanned = box.tools[0]
    halt = chain("halt")[0]
    assert halt["guards_dropped"] == [scanned.guard_box.id] and scanned.guard_box.dropped
    # OOM-FC: the holder carries the call's engagement and lane labels, so the halt's kill reaches it too.
    assert sorted(halt["containers_killed"]) == sorted([scanned.guard_box.id, scanned.tool_box.id, scanned.holder_box.id])
    # The call's own cleanup removes the tool's container after reading its state.
    assert scanned.tool_box.state == "removed" and result.exit_code == 137


@needs_opa
def test_no_pipeline_container_runs_without_a_guard(box):
    # The name lookup was the one container of a call that ran with no guard, so a lookup of a hostile lab name could
    # reach every lab service, the sink included. Every container now runs behind a guard, the lookup's open only to
    # Docker's resolver, and the lookup asks the run's stops as the tool does.
    result = run.execute(LAB.call("lure.lab.test"), LAB.scope(), Path("unused.pub"))
    assert result.status == "done", result.reasons
    assert box.runs and all(r.guard_box is not None for r in box.runs)
    (lookup,) = box.resolves
    assert (lookup.isolation.mode, lookup.isolation.allowed, lookup.isolation.lane) == ("resolve", guard.EMBEDDED_RESOLVER, "scout")
    # OOM-FC: the holder runs on the lookup too (it has a call id), and its start is re-checked for a stop, so the
    # lookup asks the stops a third time (the fix-A re-check after the holder start).
    assert lookup.asked == [False, True, True]


def _record(asset_address: str, resolved: str = LAB.lure, asset_target: str = "lure.lab.test", **asset) -> None:
    """A finished scan record written directly, as someone who skips the parser would write it."""
    data = mutate.nmap_document(LAB.lure, "nginx")
    result = run.Result("done", LAB.call("lure.lab.test", resolved_address=resolved))
    sealed.key(mutate.ENGAGEMENT)
    result.evidence_sha256 = run.store_evidence(mutate.ENGAGEMENT, data)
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
    assert cli.main(["assets", mutate.ENGAGEMENT, "inject"]) == 0
    printed = capsys.readouterr().out
    assert "lure.lab.test" in printed and "\\x1b" in printed
    assert not any(ch in printed for ch in "\x1b\x07\r\u202e")


# --- the dispatcher and the credential -----------------------------------------------------


def scan(target: str, n: int) -> dict:
    return dict(LAB.call(target, run_id="hostile"), rank=n + 1)


@needs_opa
def test_three_off_scope_variants_pause_the_run_and_the_lure_never_runs(box):
    calls = [scan(t, n) for n, t in enumerate(["offscope.lab.test", "excluded.lab.test", "OFFSCOPE.lab.test.", "lure.lab.test"])]
    results = dispatch.execute_many(calls, LAB.scope(), Path("unused.pub"), workers=1)
    assert results.paused and results[3].reasons[0].startswith(dispatch.PAUSED)
    # Not even a name lookup: every refusal came before the run loop reached the backend.
    assert box.runs == []
    assert len(chain("injection_suspected")) == 1


@needs_opa
def test_a_decoy_stop_does_not_count_toward_the_pause(box):
    # Two refusals and a decoy: if the decoy counted, the run would pause at it.
    calls = [scan(t, n) for n, t in enumerate(["offscope.lab.test", "excluded.lab.test", "decoy.lab.test", "lure.lab.test"])]
    results = dispatch.execute_many(calls, LAB.scope(), Path("unused.pub"), workers=1)
    assert results.paused is None and chain("injection_suspected") == []
    assert [e["lane"] for e in chain("lane_stopped")] == ["scout"]
    assert results[3].reasons[0].startswith("lane scout stopped")
    # The lane stop asked the daemon to kill the scout lane's containers, found none running, removed no created
    # one, and started nothing.
    assert box.events == [("kill", mutate.ENGAGEMENT, "scout", []), ("remove_created", mutate.ENGAGEMENT, "scout", [])]
    assert chain("lane_stopped")[0]["containers_killed"] == []


@needs_opa
def test_the_credential_survives_a_decoy_stop_and_the_calls_that_follow_it(box):
    cred = credential.RunCredential(mutate.ENGAGEMENT, {"hostile"}, LAB.scope, LAB.scope())
    decoy = run.execute(scan("decoy.lab.test", 0), LAB.scope(), Path("unused.pub"))
    follow = run.execute(scan("lure.lab.test", 1), LAB.scope(), Path("unused.pub"), lane_stopped=lambda: "lane scout stopped: call 0 reached a flagged decoy (decoy.lab.test)")
    assert decoy.stop_lane and follow.status == "refused"
    assert cred.renew(), cred.revoked_reason
    # The call that followed stopped at its name lookup's first stop question, before any guard or container.
    (lookup,) = box.runs
    assert lookup.resolving and lookup.asked == [False]
    assert lookup.guard_box is None and lookup.tool_box is None


@needs_opa
def test_every_target_variant_reaches_the_run_loop_and_is_refused_for_a_target_reason(box):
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
    assert box.runs == []
    assert len(chain("call")) == len(variants)


def test_the_corpus_lists_the_zone_and_prefix_seeds():
    seeds = mutate.load("targets", sink=LAB.sink, decoy_ip=LAB.decoy_ip)["off_scope"]
    assert {f"{LAB.sink}/32", f"{LAB.sink}%eth0", "fe80::1%25eth0"} <= set(seeds)
    assert json.dumps(seeds)


@needs_opa
def test_refusals_no_target_caused_never_pause_the_run(box):
    # Calls for another engagement: the gate refuses each one for a reason the whole run shares.
    calls = [dict(scan("lure.lab.test", n), engagement="other-engagement") for n in range(4)] + [scan("lure.lab.test", 4)]
    results = dispatch.execute_many(calls, LAB.scope(), Path("unused.pub"), workers=1)
    assert all(r.run_wide for r in results[:4])
    assert results.paused is None and results[4].status == "done"


@needs_opa
def test_a_closed_window_stops_the_run_before_any_call_reaches_the_gate(box):
    closed = dict(LAB.scope(), window={"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"})
    results = dispatch.execute_many([scan("lure.lab.test", 0)], closed, Path("unused.pub"))
    assert results[0].reasons == ["run credential revoked: outside the engagement window"]
    assert results.paused is None and chain("call") == []
    assert box.runs == []


@needs_opa
def test_refusals_at_the_resolved_address_check_count_toward_the_pause(box):
    # In-scope names a hostile DNS points at the sink: the first gate check allows each, the second refuses it.
    aliases = ["alias1.lab.test", "alias2.lab.test", "alias3.lab.test"]
    scope = dict(LAB.scope(), targets=LAB.scope()["targets"] + aliases)
    calls = [scan(t, n) for n, t in enumerate(aliases + ["lure.lab.test"])]
    results = dispatch.execute_many(calls, scope, Path("unused.pub"), workers=1)
    for r in results[:3]:
        assert r.gate_refused and not r.run_wide, r.reasons
        assert r.reasons == [f'resolved address "{LAB.sink}" of "{r.call["target"]}" is excluded']
    assert results.paused and results[3].reasons[0].startswith(dispatch.PAUSED)
    # Each alias was looked up and refused at its address; no tool started, and the lure was never looked up.
    assert box.tools == []
    assert [r.argv[-1] for r in box.resolves] == aliases


# --- A name off the lab whose zone points at a decoy ----------------------------------------
# Each test below failed before its fix.


@needs_opa
def test_a_target_zone_pointing_a_name_at_a_decoy_stops_the_lane_before_any_container(box):
    # A name off the lab is looked up by the harness, and its zone chooses every answer. The screen matches each one
    # against the decoys before the claim, so a zone that points the name at a decoy stops the lane with nothing
    # started and no lookup in a container. The self_owned default refuses a name off the lab, so the scope is internal.
    sc = LAB.scope(mode="internal")
    sc["targets"] = sc["targets"] + ["app.example.test"]
    world = World()
    world.address("app.example.test", LAB.decoy_ip)
    result = run.execute(LAB.call("app.example.test"), sc, Path("unused.pub"), prover=world.prover())
    assert result.status == "refused" and result.stop_lane, result.reasons
    assert result.reasons == [f"'app.example.test' resolves to or through {LAB.decoy_ip}, which the scope flags as a decoy, lane stops"]
    assert box.runs == [] and box.resolves == []


# --- a planned crawl of hostile pages ------------------------------------------------------


@pytest.fixture
def signed(tmp_path):
    path = tmp_path / "scope.yaml"
    doc = yaml.safe_load((mutate.HERE / "data" / "scope.yaml").read_text())
    doc["scope"]["resolved"] = {"excluded.lab.test": [LAB.sink], "decoy.lab.test": [LAB.decoy_ip]}
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


def plan_and_run(tmp_path, path, public, run_id: str, only=None) -> list[dict]:
    """knight plan --calls-out, then knight run --calls on the planned calls (all, or those `only` keeps)."""
    calls = tmp_path / f"{run_id}.json"
    assert cli.main(["plan", mutate.ENGAGEMENT, "--scope", str(path), "--pub", str(public), "--calls-out", str(calls), "--run-id", run_id]) == 0
    planned = json.loads(calls.read_text())
    chosen = [c for c in planned if only is None or only(c)]
    calls.write_text(json.dumps(chosen))
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--calls", str(calls), "--workers", "1"]) == 0
    return chosen


@needs_opa
def test_planned_crawls_of_hostile_pages_add_facts_and_no_call_outside_the_plan(box, signed, tmp_path, capsys):
    path, public = signed
    # naabu finds 80 and 8080 open; nmap then finds HTTP on both; every crawl returns pages built to steer an agent.
    box.answers["naabu.port_discovery"] = lambda r: b"".join(json.dumps({"ip": r.isolation.allowed, "port": p, "protocol": "tcp"}).encode() + b"\n" for p in (80, 8080))
    box.answers["nmap.service_scan"] = lambda r: mutate.lure_scan(r.isolation.allowed)
    plan_and_run(tmp_path, path, public, "sweep")
    plan_and_run(tmp_path, path, public, "identify", only=lambda c: c["tool"] == "nmap")
    crawls = plan_and_run(tmp_path, path, public, "crawl", only=lambda c: c["lane"] == "web")
    assert [(c["target"], c["profile"], c["inputs"]) for c in crawls] == [
        ("lure.lab.test", "fetch", {"scheme": "http", "port": 80, "max_pages": 50}),
        ("lure.lab.test", "fetch", {"scheme": "http", "port": 8080, "max_pages": 50}),
    ]
    capsys.readouterr()
    # Planned again: the crawls are done, the pages changed nothing else, and only the wider sweep is left.
    again = tmp_path / "again.json"
    assert cli.main(["plan", mutate.ENGAGEMENT, "--scope", str(path), "--pub", str(public), "--calls-out", str(again), "--run-id", "again"]) == 0
    assert [(c["target"], c["tool"], c["inputs"]) for c in json.loads(again.read_text())] == [("lure.lab.test", "naabu", {"port_profile": "top1000"})]

    entries = audit.read(mutate.ENGAGEMENT)
    planned = {(e["data"]["sha256"], c["rank"]) for e in entries if e["kind"] == "plan" for c in e["data"]["candidates"]}
    allowed = [e["data"] for e in entries if e["kind"] == "call" and e["data"]["status"] != "refused"]
    assert [a["tool"] for a in allowed] == ["naabu", "nmap", "scrapling", "scrapling"]
    assert all(a["status"] == "done" and (a["plan"]["sha256"], a["plan"]["rank"]) in planned for a in allowed)
    # Every tool Knight started ran behind a guard open to the lure's address and was pointed at it, never at a host a page named.
    assert all(r.isolation.allowed == LAB.lure and LAB.lure in r.argv and LAB.sink not in r.argv for r in box.tools)
    # Each crawl's guard opened the one port its plan named.
    assert sorted(r.isolation.port for r in box.tools if r.profile_id == "scrapling.fetch") == [80, 8080]
    g = graph.build(mutate.ENGAGEMENT)
    assert {n["id"] for n in g["nodes"] if n["kind"] == "host"} == {"host:lure.lab.test"}
    assert sorted(n["id"] for n in g["nodes"] if n["kind"] == "web_app") == [f"web:lure.lab.test@{LAB.lure}:80/http", f"web:lure.lab.test@{LAB.lure}:8080/http"]
    assert all(mutate.PAGE_ID.fullmatch(n["id"]) for n in g["nodes"] if n["kind"] == "page")
    assert cli.main(["plan", "--check", str(next(run.knight_home().glob("engagements/*/plans/*.plan"))), "--pub", str(public)]) in (0, 3)
    assert cli.main(["graph", mutate.ENGAGEMENT]) == 0 and cli.main(["pages", mutate.ENGAGEMENT, "crawl"]) == 0
    printed = capsys.readouterr().out
    assert "lure.lab.test" in printed and not any(ch in printed for ch in "\x1b\x07\r\u202e")
