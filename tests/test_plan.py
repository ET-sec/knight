import contextlib
import copy
import errno
import hashlib
import os
import json
import re
import shlex
import shutil
import signal
from decimal import Decimal
from pathlib import Path

import pytest
import yaml
import stockexploit
from opabin import needs_opa

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import planfile
import sealed
from test_run import assert_verify_would_write, assert_wrote_nothing, docker, tightened_passkey_settings, watch_for_writes  # noqa: F401 - the fake Docker fixture
from knight import audit, binding, cli, decision, evidence, gate, graph, keystore, parse, paths, plan, profile, records, run, scope, signer

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
FIXTURE = ROOT / "tests" / "fixtures" / "nmap" / "juice-shop.xml"
TARGET = "juice-shop.lab.test"
# The lab plan as knight-plan/1 made it, frozen in tests/fixtures/plan/web-1-lab-v1.json, which tests/test_plan_frozen.py
# holds to this value; it never changes.
PINNED_LAB_PLAN = "763d3eddc491223f6ba336fdb1686b9935298e2e01b222dfcddb13d7a48a44b7"
# The lab plan `make` writes today, in knight-plan/2. A change to the rules, the formula, the weights, a web-1 module or
# the plan's shape changes this value; update it on purpose, never by accident.
PINNED_LAB_PLAN_2 = "7329428d894841c304ec891421efe34e98106200d2d2da70147391b72a90e280"
# The lab scan finds HTTP on port 3000 (nmap's HTTP probe got an HTTP answer), so rule web.first-crawl plans this.
CRAWL = f"web/scrapling/http/{TARGET}/3000"


@pytest.fixture
def home(tmp_path, monkeypatch, idle_daemons):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    # A halt in these tests is about the halt file and the chain: it reaches no Docker daemon and waits for no sweep.
    return tmp_path / "home"


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


@contextlib.contextmanager
def no_hang(seconds: int = 20):
    # A test that puts a pipe where a file belongs: code that opens it and waits for a writer fails the test in
    # seconds instead of hanging the run.
    def give_up(*args):
        raise TimeoutError("waited on a pipe")

    old = signal.signal(signal.SIGALRM, give_up)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def signed(tmp_path, keys, **changes) -> Path:
    """The lab scope with changes, signed by the operator."""
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"].update(changes)
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path


def scan(port_profile: str | None = "top100", target: str = TARGET, output: bytes | None = None, run_id: str = "r1") -> None:
    """Record a finished nmap call the way `knight run` does."""
    call = {"engagement": "lab-001", "run_id": run_id, "lane": "scout", "tool": "nmap", "target": target}
    if port_profile is not None:
        call["inputs"] = {"port_profile": port_profile}
    data = output if output is not None else FIXTURE.read_bytes()
    reported = parse.parse("nmap_xml_v1", data)
    # The address the gate approved is the one the scan reports, as in a real run.
    call["resolved_address"] = reported[0]["address"] if reported else "172.18.0.2"
    sealed.key("lab-001")
    result = run.Result(status="done", call=call)
    result.evidence_sha256 = run.store_evidence("lab-001", data)
    result.assets = [{"target": target, **a} for a in reported]
    run.write_record(result, {})


def sweep(port_profile: str = "top100", ports=(3000,), target: str = TARGET, run_id: str = "r1", address: str = "172.18.0.2", **inputs) -> None:
    """Record a finished naabu sweep that found these open ports."""
    call = {"engagement": "lab-001", "run_id": run_id, "lane": "scout", "tool": "naabu", "target": target, "inputs": {"port_profile": port_profile, **inputs}, "resolved_address": address}
    data = "".join(json.dumps({"ip": address, "port": p, "protocol": "tcp"}) + "\n" for p in ports).encode()
    sealed.key("lab-001")
    result = run.Result(status="done", call=call)
    result.evidence_sha256 = run.store_evidence("lab-001", data)
    result.assets = [{"target": target, **a} for a in parse.parse("naabu_json_v1", data)]
    run.write_record(result, {})


def listed(ports, output: bytes | None = None, target: str = TARGET, run_id: str = "r2") -> None:
    """Record a finished nmap service scan of the listed ports."""
    call = {"engagement": "lab-001", "run_id": run_id, "lane": "scout", "tool": "nmap", "target": target, "inputs": {"port_profile": "listed", "ports": list(ports)}}
    data = output if output is not None else FIXTURE.read_bytes()
    reported = parse.parse("nmap_xml_v1", data)
    call["resolved_address"] = reported[0]["address"] if reported else "172.18.0.2"
    sealed.key("lab-001")
    result = run.Result(status="done", call=call)
    result.evidence_sha256 = run.store_evidence("lab-001", data)
    result.assets = [{"target": target, **a} for a in reported]
    run.write_record(result, {})


def keys_of(doc) -> list[str]:
    return [c["key"] for c in doc["candidates"]]


def crawled(scheme: str = "http", port: int = 3000, target: str = TARGET, run_id: str = "rc", inputs: dict | None = None) -> None:
    """Record a finished crawl of one origin that fetched the home page."""
    call = {"engagement": "lab-001", "run_id": run_id, "lane": "web", "tool": "scrapling", "profile": "fetch", "target": target, "resolved_address": "172.18.0.2"}
    call["inputs"] = inputs if inputs is not None else {"scheme": scheme, "port": port, "max_pages": 50}
    data = b'{"kind": "page", "path": "/", "status": 200}\n{"kind": "summary", "pages": 1}\n'
    sealed.key("lab-001")
    result = run.Result(status="done", call=call)
    result.evidence_sha256 = run.store_evidence("lab-001", data)
    result.pages = [{"target": target, **p} for p in parse.scrapling_crawl_v1(data)]
    run.write_record(result, {})


# --- the rules -------------------------------------------------------------------


@needs_opa
def test_a_fresh_engagement_gets_a_first_look_at_every_target(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys, targets=["b.lab.test", "a.lab.test"]), keys[1])
    assert keys_of(doc) == ["scout/naabu/top100/a.lab.test", "scout/naabu/top100/b.lab.test"]
    assert doc["candidates"][0]["rule"] == "scout.first-look"
    assert doc["candidates"][0]["inputs"] == {"port_profile": "top100"}
    assert doc["selected"] == "scout/naabu/top100/a.lab.test"
    assert doc["recorded"]["graph"] == {"nodes": [], "edges": []} and doc["recorded"]["done"] == []


@needs_opa
def test_after_a_top100_scan_the_next_job_widens_the_ports(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert keys_of(doc) == [f"scout/naabu/top1000/{TARGET}", CRAWL]
    assert doc["candidates"][0]["rule"] == "scout.wider-ports"


@needs_opa
def test_a_call_with_no_port_profile_counts_as_the_profile_default(home, tmp_path, keys):
    scan(None)
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [f"scout/naabu/top1000/{TARGET}", CRAWL]
    # The rule's default must be what both scanners actually run.
    for tool in ("nmap", "naabu"):
        assert profile.load("scout", tool).data["inputs"]["port_profile"]["default"] == plan.DEFAULT_PORT_PROFILE


@needs_opa
def test_once_both_scans_ran_there_is_nothing_left(home, tmp_path, keys, capsys):
    scan("top100")
    scan("top1000")
    # Both scans found HTTP on port 3000; once its origin is crawled, every rule is satisfied.
    crawled()
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert doc["candidates"] == [] and doc["selected"] is None
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 1
    assert "no candidate jobs" in capsys.readouterr().out


@needs_opa
def test_only_a_top1000_scan_is_enough(home, tmp_path, keys):
    scan("top1000")
    # Enough for the sweeps: what is left is the crawl of the HTTP port it found.
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [CRAWL]


@needs_opa
def test_a_scan_that_found_nothing_is_not_proposed_again(home, tmp_path, keys):
    scan("top100", output=b'<nmaprun><host><address addr="10.0.0.9" addrtype="ipv4"/><ports></ports></host></nmaprun>')
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert doc["recorded"]["graph"]["nodes"] == []
    assert keys_of(doc) == [f"scout/naabu/top1000/{TARGET}"]


@needs_opa
def test_other_lanes_tools_and_targets_do_not_count_as_a_scan(home, tmp_path, keys):
    sealed.key("lab-001")
    run.write_record(run.Result(status="done", call={"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "nmap", "target": TARGET}), {})
    run.write_record(run.Result(status="done", call={"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "zap", "target": TARGET}), {})
    scan("top100", target="other.lab.test", output=b"<nmaprun></nmaprun>")
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [f"scout/naabu/top100/{TARGET}"]


@needs_opa
def test_refused_and_failed_calls_do_not_count_as_a_scan(home, tmp_path, keys):
    for status in ("refused", "failed"):
        sealed.key("lab-001")
        run.write_record(run.Result(status=status, call={"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {"port_profile": "top100"}}), {})
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [f"scout/naabu/top100/{TARGET}"]


@needs_opa
def test_spellings_of_one_target_are_one_job(home, tmp_path, keys):
    scan("top100", target="JUICE-SHOP.lab.test.")
    doc = plan.make("lab-001", signed(tmp_path, keys, targets=[TARGET, "Juice-Shop.Lab.Test"]), keys[1])
    assert keys_of(doc) == [f"scout/naabu/top1000/{TARGET}", CRAWL]


@needs_opa
def test_ports_a_sweep_found_get_a_service_scan_of_those_ports_only(home, tmp_path, keys):
    sweep("top100", ports=(8080, 3000))
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    # Identifying what was found costs less than widening the sweep, so it ranks first.
    assert keys_of(doc) == [f"scout/nmap/listed/{TARGET}", f"scout/naabu/top1000/{TARGET}"]
    identify = doc["candidates"][0]
    assert identify["rule"] == "scout.identify-services"
    assert identify["inputs"] == {"port_profile": "listed", "ports": [3000, 8080]}
    assert identify["why"] == "2 open ports found that no service scan has looked at"
    assert identify["cost"] == 2


@needs_opa
def test_a_port_a_service_scan_reported_on_is_not_asked_about_again(home, tmp_path, keys):
    sweep("top100", ports=(3000,))
    listed([3000])
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [f"scout/naabu/top1000/{TARGET}", CRAWL]


@needs_opa
def test_a_port_the_service_scan_left_out_of_its_output_is_not_asked_about_again(home, tmp_path, keys):
    sweep("top100", ports=(3000, 4000))
    # nmap reported 3000 only; 4000 was named in the scan and closed before nmap reached it.
    listed([3000, 4000])
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [f"scout/naabu/top1000/{TARGET}", CRAWL]


@needs_opa
def test_a_port_nmap_reported_before_the_sweep_is_already_identified(home, tmp_path, keys):
    scan("top100")
    sweep("top1000", ports=(3000,), run_id="r2")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    # No scout job left: the crawl of the HTTP port nmap identified is all.
    assert keys_of(doc) == [CRAWL]
    (service,) = [n for n in doc["recorded"]["graph"]["nodes"] if n["kind"] == "service"]
    # The sweep found the door open again; what nmap identified there stays.
    assert service["service"] is not None and service["basis"]["service"] in ("derived", "inferred")


@needs_opa
def test_new_ports_from_the_wider_sweep_are_identified_too(home, tmp_path, keys):
    sweep("top100", ports=(3000,))
    listed([3000])
    sweep("top1000", ports=(3000, 9000), run_id="r3")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert keys_of(doc) == [f"scout/nmap/listed/{TARGET}", CRAWL]
    assert doc["candidates"][0]["inputs"]["ports"] == [9000]
    assert doc["candidates"][0]["why"] == "1 open port found that no service scan has looked at"


@needs_opa
def test_a_service_scan_names_at_most_a_thousand_ports(home, tmp_path, keys):
    sweep("top1000", ports=range(1, 1102))
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    (identify,) = [c for c in doc["candidates"] if c["rule"] == "scout.identify-services"]
    assert identify["inputs"]["ports"] == list(range(1, 1001))
    assert identify["why"] == "1101 open ports found that no service scan has looked at; the other 101 wait for the next plan"
    assert profile.load("scout", "nmap").data["inputs"]["ports"]["max_items"] == plan.MAX_LISTED


@needs_opa
def test_a_sweep_by_either_tool_counts_once(home, tmp_path, keys):
    scan("top100")
    sweep("top1000", ports=(), run_id="r2")
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [CRAWL]


def test_nodes_of_any_shape_never_stop_the_rules():
    nodes = [1, "x", None, {"kind": "service", "host": f"host:{TARGET}", "protocol": "tcp", "state": "open", "port": "80"}, {"kind": "service", "host": f"host:{TARGET}", "protocol": "tcp", "state": "open", "port": 81, "basis": "x"}]
    doc = plan.compute({"scope": {"targets": [TARGET], "excluded": [], "flagged_decoys": []}, "done": [], "graph": {"nodes": nodes}, "weights": plan.load_weights(), "advisor_proposals": []})
    assert [c["key"] for c in doc["candidates"]] == [f"scout/naabu/top100/{TARGET}", f"scout/nmap/listed/{TARGET}"]
    assert doc["candidates"][1]["inputs"]["ports"] == [81]
    assert plan.compute({"scope": {"targets": [TARGET], "excluded": [], "flagged_decoys": []}, "done": [], "graph": {"nodes": "x"}, "weights": plan.load_weights(), "advisor_proposals": []})["selected"] == f"scout/naabu/top100/{TARGET}"


def test_ranges_exclusions_and_decoys_are_skipped_with_the_reason():
    # The rules alone: a self_owned scope cannot hold ranges, so the gate preflight is not involved here.
    doc = plain(
        {
            "targets": ["127.0.0.0/24", "127.0.0.5", "127.9.0.7", "kept.lab.test", "gone.lab.test", "lure.lab.test", "a/b"],
            "excluded": ["127.0.0.0/28", "GONE.lab.test"],
            "flagged_decoys": ["lure.lab.test."],
        }
    )
    assert keys_of(doc) == ["scout/naabu/top100/127.9.0.7", "scout/naabu/top100/kept.lab.test"]
    assert doc["skipped"] == [
        {"entry": "127.0.0.0/24", "why": "a range needs host discovery, which no rule in this version does"},
        {"entry": "127.0.0.5", "why": "excluded by the scope"},
        {"entry": "a/b", "why": "not a host name, an IP address or a range"},
        {"entry": "gone.lab.test", "why": "excluded by the scope"},
        {"entry": "lure.lab.test", "why": "flagged as a decoy by the scope"},
    ]


# --- the formula and the order ---------------------------------------------------


@needs_opa
def test_every_factor_is_printed_and_recomputes_by_hand(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    c = doc["candidates"][0]
    f = c["factors"]
    assert f == {
        "tier": "standard",
        "hops": "2",
        "hops_basis": "no path to a crown jewel in the graph",
        "reach": "0.666667",
        "impact": "0.500000",
        "likelihood": "1.000000",
        "confidence": "1.000000",
    }
    by_hand = Decimal(f["reach"]) * Decimal(f["impact"]) * Decimal(f["likelihood"]) * Decimal(f["confidence"])
    assert c["priority"] == format(by_hand.quantize(Decimal("0.000001")), "f") == "0.333334"


@needs_opa
def test_a_crown_jewel_outranks_a_standard_and_a_low_asset(home, tmp_path, keys):
    path = signed(
        tmp_path,
        keys,
        targets=["a.lab.test", "b.lab.test", "c.lab.test"],
        assets=[{"target": "c.lab.test", "tier": "crown_jewel"}, {"target": "a.lab.test", "tier": "low"}],
    )
    doc = plan.make("lab-001", path, keys[1])
    assert keys_of(doc) == ["scout/naabu/top100/c.lab.test", "scout/naabu/top100/b.lab.test", "scout/naabu/top100/a.lab.test"]
    assert [c["priority"] for c in doc["candidates"]] == ["1.500000", "0.333334", "0.166666"]
    assert doc["candidates"][0]["factors"]["hops_basis"] == "the asset is a crown jewel"


@needs_opa
def test_the_highest_tier_wins_and_ranges_name_ip_assets(home, tmp_path, keys):
    path = signed(
        tmp_path,
        keys,
        targets=["127.1.0.4"],
        assets=[{"target": "127.1.0.4", "tier": "low"}, {"target": "127.1.0.0/24", "tier": "crown_jewel"}],
    )
    assert plan.make("lab-001", path, keys[1])["candidates"][0]["factors"]["tier"] == "crown_jewel"


@needs_opa
def test_equal_priority_breaks_by_cost_then_by_key(home, tmp_path, keys):
    scan("top100", target="b.lab.test", output=b"<nmaprun></nmaprun>")
    doc = plan.make("lab-001", signed(tmp_path, keys, targets=["c.lab.test", "b.lab.test", "a.lab.test"]), keys[1])
    assert keys_of(doc) == ["scout/naabu/top100/a.lab.test", "scout/naabu/top100/c.lab.test", "scout/naabu/top1000/b.lab.test"]
    assert [c["rank"] for c in doc["candidates"]] == [1, 2, 3]
    assert len({c["priority"] for c in doc["candidates"]}) == 1


@needs_opa
def test_the_order_is_total_whatever_order_the_scope_lists_targets(home, tmp_path, keys):
    first = plan.make("lab-001", signed(tmp_path, keys, targets=["c.lab.test", "a.lab.test", "b.lab.test"]), keys[1])
    second = plan.make("lab-001", signed(tmp_path, keys, targets=["b.lab.test", "c.lab.test", "a.lab.test"]), keys[1])
    assert keys_of(first) == keys_of(second)
    # The scope bytes differ, so the inputs and the plan hash do too, and nothing else.
    assert first["inputs"]["scope_sha256"] != second["inputs"]["scope_sha256"]
    assert first["candidates"] == second["candidates"]


def test_rounding_is_half_even_at_six_places():
    assert plan._text(Decimal("0.0000005")) == "0.000000"
    assert plan._text(Decimal("0.0000015")) == "0.000002"
    assert plan._text(Decimal("2") / 3) == "0.666667"


# --- the same inputs give the same plan ------------------------------------------


@needs_opa
def test_the_same_inputs_give_the_same_plan_on_another_machine(home, tmp_path, keys, monkeypatch):
    path = signed(tmp_path, keys)
    scan("top100")
    first = plan.make("lab-001", path, keys[1])
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "elsewhere"))
    scan("top100", run_id="another-run")
    second = plan.make("lab-001", path, keys[1])
    # Only the chain head differs: it names an entry in this machine's chain, whose hash covers a timestamp.
    assert first["recorded"].pop("chain_head") != second["recorded"].pop("chain_head")
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


@needs_opa
def test_inputs_are_fingerprinted(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    g = graph.build("lab-001")
    assert doc["inputs"]["graph_sha256"] == g["sha256"]
    assert doc["inputs"]["done_sha256"] == g["done_sha256"]
    assert doc["inputs"]["weights_sha256"] == plan._hash(plan.load_weights())
    assert doc["inputs"]["advisor_proposals_sha256"] == plan._hash([])
    assert doc["inputs"]["knowledge_base"] == {"kb_tree_sha256": None, "kb_rows_read": None, "intel_snapshot_sha256": None, "intel_rows_read": None}
    assert (doc["rules"], doc["advisor"], doc["format"]) == ("web-1", "off", "knight-plan/2")


@needs_opa
def test_the_lab_plan_hash_is_pinned(home, tmp_path, keys, monkeypatch):
    # The signature is recorded beside the plan, not in it, so a new key per test run leaves the hash alone.
    scan("top100")
    # Each candidate's exec_sha256 is held fixed, so an edit to a profile, the catalog or a build folder leaves the pin
    # alone; test_a_plan_candidate_carries_exec_sha256_and_check_replays_it checks the real hashes.
    monkeypatch.setattr(binding, "exec_sha256", lambda *a, **k: "e" * 64)
    assert plan.make("lab-001", signed(tmp_path, keys), keys[1])["sha256"] == PINNED_LAB_PLAN_2


@needs_opa
def test_a_plan_candidate_carries_exec_sha256_and_check_replays_it(home, tmp_path, keys, monkeypatch):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    # One hash per job, recorded as an input and copied into its candidate: the naabu sweep and the one-port crawl differ.
    bound = {c["key"]: binding.exec_sha256(c["lane"], c["tool"], c.get("profile"), c["inputs"]) for c in doc["candidates"]}
    assert [c.get("exec_sha256") for c in doc["candidates"]] == list(bound.values()) and len(set(bound.values())) == 2
    assert doc["recorded"].get("exec_sha256") == bound
    assert doc["inputs"].get("exec_sha256_sha256") == plan._hash(bound)
    assert "exec_sha256" in decision.CANDIDATE_FIELDS
    # check replays from the record and reads no profile: drift after planning is the claim's to refuse, not check's.
    monkeypatch.setattr(binding, "CPUS", "2")
    assert plan.check(doc, keys[1]) == []
    forged = copy.deepcopy(doc)
    forged["recorded"]["exec_sha256"][CRAWL] = "0" * 64
    problems = plan.check(forged, keys[1])
    assert "inputs differs when recomputed" in problems
    assert any(p.startswith("rank 2 differs when recomputed in exec_sha256") for p in problems)
    # A plan made before candidates carried the hash is not migrated: check says to plan again.
    older = copy.deepcopy(doc)
    del older["recorded"]["exec_sha256"]
    assert plan.check(older, keys[1])[-1] == "the plan records no exec_sha256 by job, so it was made before plans bound what a call runs; plan again"

def test_a_candidate_whose_call_cannot_be_hashed_stops_the_plan(home, tmp_path, keys, monkeypatch, capsys):
    # A candidate with no hash would be refused at every claim with a "plan again" that planning again never clears,
    # so the plan stops and names it, and no plan is recorded.
    scan("top100")
    real = binding.exec_sha256

    def drill(lane, tool, catalog_profile, inputs, *args, **kwargs):
        if lane == "web":
            raise binding.BindingError("drill")
        return real(lane, tool, catalog_profile, inputs, *args, **kwargs)

    monkeypatch.setattr(binding, "exec_sha256", drill)
    path = signed(tmp_path, keys)
    with pytest.raises(plan.PlanError, match=f"cannot hash what candidate {CRAWL} runs: drill"):
        plan.make("lab-001", path, keys[1])
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) != 0
    assert f"cannot hash what candidate {CRAWL} runs: drill" in capsys.readouterr().err
    # No plan entry: the chain holds the scan's evidence key (decision 0022) and its call, as before planning.
    assert [e["kind"] for e in audit.read("lab-001")] == ["evidence_key", "call"]



@needs_opa
def test_preflight_lists_a_standing_matching_candidate_as_allowed(home, tmp_path, keys, monkeypatch):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    standing = [{**stockexploit.CALL, "target": TARGET, "exec_sha256": "e" * 64, "expires": "2027-12-31T23:59:59Z"}]
    path = signed(tmp_path, keys, autonomy={"level": "standing"}, standing_approvals=standing)
    doc = plan.make("lab-001", path, keys[1])
    # Exploit work no rule plans yet, added the way a rule set that plans it would, with the hash its plan records.
    exploit = {"rank": len(doc["candidates"]) + 1, "key": f"infra/{stockexploit.TOOL}/check/{TARGET}", **stockexploit.CALL, "target": TARGET, "inputs": {}, "exec_sha256": "e" * 64}
    more = {**doc, "candidates": [*doc["candidates"], exploit]}
    seen = []
    real = gate.ask
    monkeypatch.setattr(gate, "ask", lambda call, sc, *a, **k: seen.append(dict(call)) or real(call, sc, *a, **k))
    checked = plan.preflight(more, scope.verify(path, keys[1]))
    # The gate is asked with each candidate's hash, so a standing entry that names the hash covers it at plan time.
    assert [c.get("exec_sha256") for c in seen] == [c.get("exec_sha256") for c in more["candidates"]]
    assert checked["needs_signature"] == [] and checked["candidates_allowed"] == exploit["rank"]


@needs_opa
def test_an_advised_candidate_that_needs_a_signature_is_refused_whatever_the_menu_offered(home, tmp_path, keys, monkeypatch):
    # The needs_signature branch ran before the advised one, so exploit work an advisor
    # proposed was planned and queued for knight approve --plan; only the menu kept it out. This hands the preflight
    # such a candidate directly, past the menu. Failed before the change: the rank was listed under needs_signature
    # and nothing was refused.
    stockexploit.in_catalog(monkeypatch, tmp_path)
    path = signed(tmp_path, keys)
    doc = plan.make("lab-001", path, keys[1])
    exploit = {"rank": len(doc["candidates"]) + 1, "key": f"infra/{stockexploit.TOOL}/check/{TARGET}", **stockexploit.CALL, "target": TARGET, "inputs": {}, "exec_sha256": "e" * 64}
    verified = scope.verify(path, keys[1])
    # The same candidate from the planner's own rules keeps today's path: planned, and listed for a signature.
    planned = plan.preflight({**doc, "candidates": [*doc["candidates"], exploit]}, verified, refused_advisor=[])
    assert planned["needs_signature"] == [exploit["rank"]]
    advised = {**exploit, "origin": "advisor", "proposal": 1}
    refused: list = []
    checked = plan.preflight({**doc, "candidates": [*doc["candidates"], advised]}, verified, refused_advisor=refused)
    assert checked["needs_signature"] == []
    assert [(r["n"], r["key"]) for r in refused] == [(1, advised["key"])]
    assert refused[0]["reasons"][0] == plan.ADVISED_NEEDS_SIGNATURE
GARAK_ENDPOINT = {"id": "assistant", "target": TARGET, "provider": "lab", "provider_risk_accepted": True, "port": 8080, "path": "/v1/chat", "shape": "rest_json"}


@needs_opa
def test_preflight_sets_the_ai_endpoint_as_run_and_check_do(home, tmp_path, keys, monkeypatch):
    # An advisor's garak proposal against a target with one ai_endpoints entry: the gate is asked with the endpoint id
    # the harness resolves from the signed scope, as knight run and knight gate check ask it, so planning and running
    # agree. A target with no entry is refused for that reason, and a caller's own id never reaches the gate.
    garak = {"key": f"ai/garak/fixed-probes/{TARGET}", "lane": "ai", "tool": "garak", "profile": "fixed-probes", "target": TARGET,
             "inputs": {"port": 8080, "prompt_cap": 16}, "origin": "advisor", "proposal": 1, "ai_endpoint": "elsewhere"}
    seen = []
    real = gate.ask
    monkeypatch.setattr(gate, "ask", lambda call, sc, *a, **k: seen.append(dict(call)) or real(call, sc, *a, **k))
    for endpoints, refused_for in (([GARAK_ENDPOINT], None),
                                   ([], '"garak" reaches a model endpoint and the call carries no ai_endpoint')):
        path = signed(tmp_path, keys, ai_endpoints=endpoints)
        doc = plan.make("lab-001", path, keys[1])
        more = {**doc, "candidates": [*doc["candidates"], dict(garak, rank=len(doc["candidates"]) + 1)]}
        refused, seen[:] = [], []
        plan.preflight(more, scope.verify(path, keys[1]), refused_advisor=refused)
        asked = seen[-1]
        if refused_for is None:
            assert asked["ai_endpoint"] == "assistant" and asked["egress_port"] == 8080
            assert refused == []
        else:
            assert "ai_endpoint" not in asked
            [entry] = refused
            assert entry["key"] == garak["key"] and any(r.startswith(refused_for) for r in entry["reasons"])


MCP_SERVER = {"id": "ledgerline", "target": TARGET, "scheme": "http", "port": 8080, "path": "/mcp", "transport": "streamable_http"}


@needs_opa
def test_preflight_sets_the_mcp_server_as_run_and_check_do(home, tmp_path, keys, monkeypatch):
    # An advisor's mcp-scan proposal is asked with the server id the harness resolves from the signed scope
    # by target and egress_port, as knight run and knight gate check ask it. A scope with no entry for that port is
    # refused for that reason, and a caller's own id never reaches the gate. The port comes from mcp-scan's inspect
    # profile (4.4).
    inspect = {"key": f"mcp/mcp-scan/inspect/{TARGET}", "lane": "mcp", "tool": "mcp-scan", "profile": "inspect", "target": TARGET,
               "inputs": {"port": 8080}, "origin": "advisor", "proposal": 1, "mcp_server": "elsewhere"}
    seen = []
    real = gate.ask
    monkeypatch.setattr(gate, "ask", lambda call, sc, *a, **k: seen.append(dict(call)) or real(call, sc, *a, **k))
    for servers, refused_for in (([MCP_SERVER, dict(MCP_SERVER, id="elsewhere", target="other.lab.test")], None),
                                 ([dict(MCP_SERVER, port=9090)], '"mcp-scan" reaches an MCP server and the call carries no mcp_server')):
        path = signed(tmp_path, keys, mcp_servers=servers)
        doc = plan.make("lab-001", path, keys[1])
        more = {**doc, "candidates": [*doc["candidates"], dict(inspect, rank=len(doc["candidates"]) + 1)]}
        refused, seen[:] = [], []
        plan.preflight(more, scope.verify(path, keys[1]), refused_advisor=refused)
        asked = seen[-1]
        assert asked["egress_port"] == 8080
        if refused_for is None:
            assert asked["mcp_server"] == "ledgerline"
            assert refused == []
        else:
            assert "mcp_server" not in asked
            [entry] = refused
            assert entry["key"] == inspect["key"] and any(r.startswith(refused_for) for r in entry["reasons"])


# --- check -----------------------------------------------------------------------


@needs_opa
def test_a_plan_reproduces_from_its_recorded_inputs(home, tmp_path, keys, capsys):
    scan("top100")
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    record = Path(out.strip().splitlines()[-1].removeprefix("record: "))
    stored = records.read_plan(record)
    assert record.name == f"{stored['sha256']}-{plan._hash(stored['recorded'])[:16]}.plan"
    assert oct(record.stat().st_mode & 0o777) == "0o600"
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 0
    assert "reproduces: 2 candidates, rank for rank" in capsys.readouterr().out


@needs_opa
def test_check_needs_no_live_state(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    shutil.rmtree(home)
    assert plan.check(doc, keys[1]) == []


@pytest.mark.parametrize("kind", decision.NO_FACT)
@needs_opa
def test_no_fact_entries_never_make_a_plan_stale(home, tmp_path, keys, kind):
    # Failed before its fix: plan check counted every entry but plan records and advisor calls, while the
    # claim counted only those outside decision.NO_FACT, so a plan could be current for one and stale for the other.
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    audit.append("lab-001", kind, {})
    chained = plan.against_chain(doc)
    assert chained["problems"] == [] and chained["behind"] == 0
    (line,) = chained["newer"]
    assert line.startswith(f"entry 2: {kind} ")
    if kind not in ("plan", *plan.ADVISOR_ENTRIES):
        assert line.endswith("(changes no fact)")


@needs_opa
def test_plan_check_counts_entries_that_change_a_fact(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    audit.append("lab-001", "credential_revoke", {"run_id": "r1"})
    audit.append("lab-001", "authorization_check", {})
    chained = plan.against_chain(doc)
    assert chained["behind"] == 1 and chained["newer"][1].endswith("(changes no fact)")


def mutated(doc, change):
    bad = copy.deepcopy(doc)
    change(bad)
    return bad


@pytest.fixture
def made(home, tmp_path, keys):
    scan("top100")
    return plan.make("lab-001", signed(tmp_path, keys, targets=[TARGET, "b.lab.test"]), keys[1]), keys


@needs_opa
def test_a_swapped_rank_fails_the_check(made):
    doc, keys = made

    def swap(d):
        d["candidates"][0], d["candidates"][1] = d["candidates"][1], d["candidates"][0]

    problems = plan.check(mutated(doc, swap), keys[1])
    assert "rank 1 differs when recomputed in cost, inputs, key, rank, rule, target, why: the plan holds scout/naabu/top1000/juice-shop.lab.test, recomputing gives scout/naabu/top100/b.lab.test" in problems
    assert "the plan's sha256 does not match its contents" in problems


@needs_opa
def test_an_edited_priority_fails_even_with_a_fresh_plan_hash(made):
    doc, keys = made

    def edit(d):
        d["candidates"][1]["priority"] = "9.000000"
        d["sha256"] = plan._hash(plan._body(d))

    problems = plan.check(mutated(doc, edit), keys[1])
    assert problems[0].startswith("rank 2 differs when recomputed")
    assert "recomputing gives a different plan hash" in problems


@needs_opa
def test_a_dropped_candidate_fails_the_check(made):
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["candidates"].pop()), keys[1])
    assert "recomputing gives 3 candidates, the plan holds 2" in problems


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda d: d["recorded"]["done"].clear(), "inputs differs when recomputed"),
        (lambda d: d["recorded"]["graph"]["nodes"].pop(), "inputs differs when recomputed"),
        (lambda d: d["recorded"]["weights"].update(exploration_weight="0.9"), "inputs differs when recomputed"),
        (lambda d: d.update(selected="scout/naabu/top1000/juice-shop.lab.test"), "selected differs when recomputed"),
        (lambda d: d.update(skipped=[{"entry": "x", "why": "y"}]), "skipped differs when recomputed"),
        (lambda d: d.update(rules="scout-0"), "rules differs when recomputed"),
        (lambda d: d.update(advisor="on"), "advisor differs when recomputed"),
        (lambda d: d["inputs"].update(knowledge_base="snap"), "inputs differs when recomputed"),
    ],
)
@needs_opa
def test_any_changed_input_or_output_fails_the_check(made, change, expected):
    doc, keys = made
    assert expected in plan.check(mutated(doc, change), keys[1])


@needs_opa
def test_a_scope_edited_after_signing_fails_the_check(made):
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["recorded"]["scope"]["targets"].append("evil.example")), keys[1])
    assert problems[-1] == "recorded inputs do not check out: SignerError: the ed25519 half does not verify as a scope signature for this key"


@needs_opa
def test_another_operators_key_fails_the_check(made, tmp_path):
    doc, _ = made
    scope.generate_key(tmp_path / "other.key", tmp_path / "other.pub")
    assert plan.check(doc, tmp_path / "other.pub")[-1] == "recorded inputs do not check out: SignerError: the ed25519 half does not verify as a scope signature for this key"


@needs_opa
def test_weights_out_of_canonical_form_fail_the_check(made):
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["recorded"]["weights"].update(exploration_weight="0.50")), keys[1])
    assert "the recorded weights are not in canonical form" in problems


@needs_opa
def test_a_scope_for_another_engagement_fails_the_check(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    other = plan.make("lab-002", signed(tmp_path, keys, engagement="lab-002"), keys[1])
    doc["recorded"] = other["recorded"]
    assert "the recorded scope is for another engagement" in plan.check(doc, keys[1])


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        ([], "not a knight-plan/1 or knight-plan/2 document"),
        ({"format": "knight-plan/0"}, "not a knight-plan/1 or knight-plan/2 document"),
        ({"format": "knight-plan/1"}, "the plan holds no recorded inputs"),
    ],
)
def test_check_refuses_what_is_not_a_plan(keys, doc, expected):
    assert expected in plan.check(doc, keys[1])


@needs_opa
def test_advisor_proposals_with_no_advisor_record_do_not_reproduce(made):
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["recorded"]["advisor_proposals"].append({"lane": "scout"})), keys[1])
    assert problems[-1].startswith("the plan cannot be recomputed: a recorded advisor proposal must hold exactly")


# --- weights ---------------------------------------------------------------------


def weights(**planner):
    doc = {"planner": copy.deepcopy(plan.load_weights())}
    doc["planner"].update(planner)
    return doc


def test_the_shipped_weights_are_canonical():
    w = plan.load_weights()
    assert w == plan.validate_weights({"planner": w})
    assert w["tiers"] == {"crown_jewel": "3", "standard": "2", "low": "1"}
    assert w["cost"] == {"scout/nmap/top100": 1, "scout/nmap/top1000": 5, "scout/naabu/top100": 1, "scout/naabu/top1000": 3, "scout/nmap/listed": 2, "web/scrapling/http": 4, "web/scrapling/https": 4}


@pytest.mark.parametrize(
    ("planner", "expected"),
    [
        ({"exploration_weight": 0.5}, "must be a quoted decimal or a whole number, not float"),
        ({"exploration_weight": True}, "not bool"),
        ({"exploration_weight": "half"}, "is not a number"),
        ({"exploration_weight": "0"}, "must be above 0 and at most 1"),
        ({"exploration_weight": "1.5"}, "must be above 0 and at most 1"),
        ({"recon_likelihood": "NaN"}, "must be above 0"),
        ({"recon_confidence": "-1"}, "must be above 0"),
        ({"unreached_hops": -1}, "whole number from 0 to 100"),
        ({"unreached_hops": "2"}, "whole number from 0 to 100"),
        ({"unreached_hops": True}, "whole number from 0 to 100"),
        ({"tiers": {"crown_jewel": "3", "standard": "2"}}, "[planner.tiers] must hold exactly"),
        ({"tiers": {"crown_jewel": "3", "standard": "2", "low": "0"}}, "must be above 0"),
        ({"cost": {"scout/nmap": 1}}, "keys must read lane/tool/profile"),
        ({"cost": {"scout/naabu/top100": -1}}, "whole number from 0 to 1000000"),
        ({"cost": []}, "keys must read lane/tool/profile"),
        ({"surprise": 1}, "[planner] must hold exactly"),
    ],
)
def test_bad_weights_are_refused(planner, expected):
    with pytest.raises(plan.PlanError) as err:
        plan.validate_weights(weights(**planner))
    assert expected in str(err.value)


def test_weights_need_a_planner_table():
    for doc in ({}, [], {"planner": []}):
        with pytest.raises(plan.PlanError, match=r"no \[planner\] table"):
            plan.validate_weights(doc)


def test_decimals_are_stored_in_one_spelling(tmp_path):
    w = plan.validate_weights(weights(exploration_weight="0.50", tiers={"crown_jewel": "3.0", "standard": 2, "low": "1e0"}))
    assert w["exploration_weight"] == "0.5"
    assert w["tiers"] == {"crown_jewel": "3", "standard": "2", "low": "1"}


def test_a_job_with_no_cost_is_refused(home, tmp_path, keys):
    toml = (ROOT / "config" / "knight.toml").read_text().replace('"scout/naabu/top100" = 1\n', "")
    (tmp_path / "w.toml").write_text(toml)
    with pytest.raises(plan.PlanError, match="no cost for scout/naabu/top100"):
        plan.make("lab-001", signed(tmp_path, keys), keys[1], tmp_path / "w.toml")


def test_unreadable_weights_are_refused(tmp_path):
    (tmp_path / "bad.toml").write_text("[planner\n")
    for path in (tmp_path / "bad.toml", tmp_path / "missing.toml"):
        with pytest.raises(plan.PlanError, match="cannot read weights"):
            plan.load_weights(path)


@needs_opa
def test_other_weights_change_the_fingerprint_and_the_scores(home, tmp_path, keys):
    toml = (ROOT / "config" / "knight.toml").read_text().replace('exploration_weight = "0.5"', 'exploration_weight = "0.25"')
    (tmp_path / "w.toml").write_text(toml)
    path = signed(tmp_path, keys)
    default, other = plan.make("lab-001", path, keys[1]), plan.make("lab-001", path, keys[1], tmp_path / "w.toml")
    assert default["inputs"]["weights_sha256"] != other["inputs"]["weights_sha256"]
    assert (default["candidates"][0]["priority"], other["candidates"][0]["priority"]) == ("0.333334", "0.166667")


# --- refusals --------------------------------------------------------------------


def test_a_scope_for_another_engagement_is_refused(home, tmp_path, keys):
    with pytest.raises(plan.PlanError, match="is for 'lab-001', not 'lab-002'"):
        plan.make("lab-002", signed(tmp_path, keys), keys[1])


def test_an_unsigned_or_edited_scope_is_refused(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    path.write_text(path.read_text().replace(TARGET, "evil.example"))
    with pytest.raises(scope.ScopeError, match="does not match its contents"):
        plan.make("lab-001", path, keys[1])


def test_a_broken_chain_is_refused(home, tmp_path, keys):
    scan("top100")
    chain = audit.chain_path("lab-001")
    chain.write_text(chain.read_text().replace("top100", "top999") + "garbage\n")
    with pytest.raises(plan.PlanError, match="broken"):
        plan.make("lab-001", signed(tmp_path, keys), keys[1])


def test_a_non_ascii_scope_entry_is_refused(home, tmp_path, keys):
    with pytest.raises(plan.PlanError, match="not ASCII"):
        plain({"targets": ["ju\u0130ce-shop.lab.test"]})


@needs_opa
def test_a_plan_file_that_differs_from_the_plan_is_refused(home, tmp_path, keys, monkeypatch):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path = records.plans_dir("lab-001") / records._plan_name(doc)
    # Another sealed plan of the same engagement at this plan's name, and a chain entry that names it with its own hash.
    paths.private_dir(path.parent)
    planfile.sealed_copy(plan.make("lab-001", signed(tmp_path, keys, targets=["a.lab.test"]), keys[1]), path)
    blob = path.read_bytes()
    no_unwrap(monkeypatch)
    with pytest.raises(plan.PlanError) as refused:
        plan.write(doc)
    assert str(refused.value) == f"{path} exists and holds something other than this plan"
    assert path.read_bytes() == blob


# --- sealed plan files ---------------------------------------------------


def planned_record(tmp_path, keys, capsys, **changes) -> Path:
    """Plan lab-001 through the command line; return the plan file `knight plan` printed."""
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys, **changes)), "--pub", str(keys[1])]) == 0
    return Path(capsys.readouterr().out.split("\nrecord: ")[1].split()[0])


def written(doc) -> Path:
    """Write a plan the way `knight plan` does, sealed and then named by its record in the chain, so it can be read."""
    path, _ = plan.write(doc)
    decision.record_plan(doc, path.name)
    return path


@needs_opa
def test_plan_check_passes_with_the_key_and_refuses_cleanly_without_it(home, tmp_path, keys, capsys):
    # The plan file is sealed, so checking it needs the engagement's key, and without the key
    # the refusal is one line that names the engagement and why its key is not here.
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    assert record.suffix == ".plan" and record.read_bytes().startswith(evidence.MAGIC)
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 0
    assert "reproduces: 2 candidates, rank for rank" in capsys.readouterr().out
    planfile.take_key()
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 2
    said = capsys.readouterr()
    assert said.out == "" and "Traceback" not in said.err
    (line,) = said.err.splitlines()
    assert line.startswith("refuse: the plan for lab-001 is sealed and its key is not available here (file): "), line
    assert "no key encryption key" in line


@needs_opa
def test_a_plan_file_holds_no_plaintext(home, tmp_path, keys, capsys):
    # The plan copies the scope, its signature and the graph the scans reported; none of it
    # may be readable on disk.
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    blob = record.read_bytes()
    # The scope's signature is the pair's format 2 document: neither half may be readable.
    halves = signer.parse_document(scope.signature_path(tmp_path / "scope.yaml").read_text(encoding="ascii"))
    for clear in (TARGET.encode(), b"172.18.0.2", halves[signer.ED25519].encode(), halves[signer.MLDSA65].encode(), b"knight-plan/2"):
        assert clear not in blob, clear
    with pytest.raises(ValueError):
        json.loads(blob)


def _relabel_engagement(blob: bytes) -> bytes:
    # The header is the magic, the version, the suite, the kind's length and kind, then the engagement's length and id.
    start = 7 + blob[6] + 1
    assert blob[start:start + 7] == b"lab-001"
    return blob[:start] + b"lab-002" + blob[start + 7:]


def _relabel_kind(blob: bytes) -> bytes:
    assert blob[7:11] == b"plan"
    return blob[:7] + b"loot" + blob[11:]


@pytest.mark.parametrize("change", ["engagement", "kind", "body", "swap"])
@needs_opa
def test_a_sealed_plan_relabeled_for_another_engagement_or_name_does_not_open(home, tmp_path, keys, capsys, change):
    # The chain entry that names the file holds the SHA-256 of its plaintext, and the header is
    # bound into the seal. A header relabeled for another engagement sends the reader to that engagement's chain, which
    # names no such file, so it is refused there before any key is unwrapped. An edited kind, a changed byte or another
    # plan of the same engagement under this one's name is found by the chain's entry and then opens nothing.
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    blob = record.read_bytes()
    if change == "engagement":
        sealed.key("lab-002")
        blob = _relabel_engagement(blob)
    elif change == "kind":
        blob = _relabel_kind(blob)
    elif change == "body":
        blob = blob[:-1] + bytes([blob[-1] ^ 1])
    else:
        other = planned_record(tmp_path, keys, capsys, targets=[TARGET, "b.lab.test"])
        assert other != record
        blob = other.read_bytes()
    record.write_bytes(blob)
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 2
    said = capsys.readouterr()
    assert said.out == ""
    if change == "engagement":
        assert said.err.strip() == (f"refuse: {record} does not open: no plan entry in lab-002's chain names this file; "
                                    "it was never recorded, or was renamed")
    else:
        assert said.err.strip() == f"refuse: {record} does not open: it was changed, or is not the plan the chain names"


@needs_opa
def test_a_relabeled_plan_unwraps_no_key_of_the_engagement_it_names(home, tmp_path, keys, capsys, monkeypatch):
    # The header is clear text, so a file relabeled for another engagement would make Knight unwrap that engagement's
    # key (a passphrase prompt that never names it, or a silent unwrap under file custody) before refusing. The chain is
    # asked first: no entry of lab-002 names the file, so lab-002's key stays wrapped.
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    sealed.key("lab-002")
    record.write_bytes(_relabel_engagement(record.read_bytes()))
    records.forget()
    unwrapped, real = [], keystore.unwrapped

    def spy(engagement, custody):
        unwrapped.append(engagement)
        return real(engagement, custody)

    monkeypatch.setattr(keystore, "unwrapped", spy)
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 2
    assert "no plan entry in lab-002's chain names this file" in capsys.readouterr().err
    assert unwrapped == []
    assert (str(home), "lab-002") not in records._UNWRAPPED


@needs_opa
def test_a_file_the_chain_does_not_name_is_refused_before_the_key_is_asked(home, tmp_path, keys, capsys):
    # The chain entry lookup comes before the key: with no key here, a renamed copy still gets the reason that is
    # true of it, not the key's.
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    renamed = tmp_path / "other.plan"
    shutil.copy(record, renamed)
    planfile.take_key()
    assert cli.main(["plan", "--check", str(renamed), "--pub", str(keys[1])]) == 2
    said = capsys.readouterr()
    assert said.out == ""
    assert said.err.strip() == (f"refuse: {renamed} does not open: no plan entry in lab-001's chain names this file; it "
                                "was never recorded, or was renamed")


@needs_opa
def test_an_unmigrated_engagement_keeps_its_migrate_refusal(home, tmp_path, keys, capsys):
    # 2.1's reader refuses an engagement whose chain names records written before it had a key, with the command that
    # seals them; the plan reader passes that refusal through as it is, not as a missing key.
    raw = json.dumps({"call": {"engagement": "lab-009"}}).encode()
    folder = records.home() / "runs" / "r1"
    folder.mkdir(parents=True)
    (folder / "old.json").write_bytes(raw)
    audit.append("lab-009", "call", {"status": "done", "run_id": "r1", "target": "h", "evidence_sha256": None,
                                     "record": "old.json", "record_sha256": hashlib.sha256(raw).hexdigest()})
    card = sealed.key("lab-001")
    path = tmp_path / "x.plan"
    path.write_bytes(evidence.seal(card.public_key, evidence.Header("lab-009", records.PLAN), b"{}", suite=card.suite))
    audit.append("lab-009", decision.PLAN, {"sha256": "0" * 64, "file": path.name,
                                             "file_sha256": hashlib.sha256(b"{}").hexdigest()})
    assert cli.main(["plan", "--check", str(path), "--pub", str(keys[1])]) == 2
    said = capsys.readouterr()
    assert said.out == ""
    assert said.err.strip() == f"refuse: {records.migrate_refusal('lab-009')}"


@needs_opa
def test_a_sealed_plan_under_another_name_does_not_open(home, tmp_path, keys, capsys):
    # A copy keeps working anywhere under its own name; the chain names the file, so a renamed copy opens nothing.
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    kept = tmp_path / "kept" / record.name
    kept.parent.mkdir()
    shutil.copy(record, kept)
    assert cli.main(["plan", "--check", str(kept), "--pub", str(keys[1])]) == 0
    renamed = tmp_path / "renamed.plan"
    shutil.copy(record, renamed)
    assert cli.main(["plan", "--check", str(renamed), "--pub", str(keys[1])]) == 2
    assert capsys.readouterr().err.strip() == (f"refuse: {renamed} does not open: no plan entry in lab-001's chain names "
                                               "this file; it was never recorded, or was renamed")


@needs_opa
def test_a_plaintext_plan_file_is_refused(home, tmp_path, keys, capsys):
    # A plan document that reproduces is still refused as a file: plans are read only sealed, by every route.
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    assert cli.main(["plan", "--check", str(plain), "--pub", str(keys[1])]) == 2
    said = capsys.readouterr()
    assert said.out == ""
    assert said.err.strip() == f"refuse: {plain} is a plaintext plan; plans are read only sealed"
    assert "knight evidence migrate" not in said.err


def refused_line(capsys, path) -> str:
    """The one line `knight plan --check` refuses `path` with, exit 2 and nothing on standard output."""
    assert cli.main(["plan", "--check", str(path), "--pub", "p"]) == 2
    said = capsys.readouterr()
    assert said.out == "" and "Traceback" not in said.err
    (line,) = said.err.splitlines()
    return line


def named(path: Path, kind: str, raw: bytes, engagement: str = "lab-001") -> Path:
    """`raw` sealed for the engagement as `kind` at `path`, owner-only, and a `plan` entry naming it with raw's hash."""
    card = sealed.key(engagement)
    path.write_bytes(records._seal(card, kind, raw))
    audit.append(engagement, decision.PLAN, {"sha256": "0" * 64, "file": path.name, "file_sha256": hashlib.sha256(raw).hexdigest()})
    return path


@pytest.mark.parametrize("key", ["kept", "taken"])
@needs_opa
def test_a_plan_of_a_closed_engagement_is_refused_before_its_key_is_asked(home, tmp_path, keys, capsys, key):
    # Close destroys the engagement's key, so a closed engagement is refused as closed, before the chain's entry is
    # looked up and before any key is asked for, whether or not a key encryption key is still here.
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    kept = tmp_path / "kept" / record.name
    kept.parent.mkdir()
    shutil.copy(record, kept)
    audit.halt("lab-001", "closing", "tester")
    assert cli.main(["engagement", "close", "lab-001", "--scope", str(tmp_path / "scope.yaml"), "--key", str(keys[0]), "--pub", str(keys[1])]) == 0
    capsys.readouterr()
    if key == "taken":
        planfile.take_key()
    records.forget()
    assert refused_line(capsys, kept) == "refuse: engagement lab-001 is closed; its plans cannot be read"


@pytest.mark.parametrize("what", ["garbage", "directory", "fifo"])
def test_a_file_that_is_not_a_sealed_plan_is_refused_in_one_line(home, tmp_path, capsys, what):
    path = tmp_path / "x.plan"
    if what == "garbage":
        path.write_bytes(b"not a sealed plan at all")
    elif what == "directory":
        path.mkdir()
    else:
        os.mkfifo(path, 0o600)
    with no_hang():
        line = refused_line(capsys, path)
    if what == "garbage":
        assert line.startswith(f"refuse: {path} is not a sealed plan: "), line
    else:
        assert line == f"refuse: cannot read plan {path}: it is not a regular file"


def test_a_sealed_file_the_chain_names_that_is_not_json_is_refused_in_one_line(home, tmp_path, capsys):
    path = named(tmp_path / "x.plan", records.PLAN, b"not json")
    assert refused_line(capsys, path).startswith(f"refuse: cannot read plan {path}: ")


def test_a_plan_sealed_as_another_kind_does_not_open(home, tmp_path, keys, capsys):
    # The kind is bound into the seal: a plan document sealed as loot, with an entry naming it and the hash of what it
    # holds, opens nothing as a plan.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path = named(tmp_path / "x.plan", records.LOOT, records.plan_bytes(doc))
    assert refused_line(capsys, path) == f"refuse: {path} does not open: it was changed, or is not the plan the chain names"


@needs_opa
def test_a_plan_whose_passphrase_is_not_here_names_passphrase_custody(home, tmp_path, keys, capsys, monkeypatch):
    # The refusal names the custody kind the key was made under, from the chain's evidence_key entry.
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "passphrase"\n')
    sealed.key("lab-001")
    path = written(plan.make("lab-001", signed(tmp_path, keys), keys[1]))
    records.forget()
    monkeypatch.setattr(keystore, "passphrase_prompt", lambda: lambda new: b"not the passphrase")
    assert refused_line(capsys, path) == ("refuse: the plan for lab-001 is sealed and its key is not available here "
                                          "(passphrase): the passphrase does not open it, or it belongs to another engagement")


@needs_opa
def test_planning_leaves_no_plan_plaintext_anywhere_under_the_home(home, tmp_path, keys, capsys):
    # Slice 2.2's exit test, over every file Knight keeps, not the plan file alone: the audit chain holds the plan's
    # record in clear by design, and no other file holds the scope's signature or the plan document.
    scan("top100")
    planned_record(tmp_path, keys, capsys)
    halves = signer.parse_document(scope.signature_path(tmp_path / "scope.yaml").read_text(encoding="ascii"))
    chains = {audit.chain_path("lab-001")}
    kept = [p for p in home.rglob("*") if p.is_file() and p not in chains]
    assert any(p.suffix == ".plan" for p in kept)
    for p in kept:
        blob = p.read_bytes()
        for clear in (halves[signer.ED25519].encode(), halves[signer.MLDSA65].encode(), b"knight-plan/2"):
            assert clear not in blob, (p, clear)


def no_unwrap(monkeypatch) -> None:
    """Fail the test if anything unwraps an engagement's key or asks for a passphrase from here on."""
    records.forget()

    def refused(*args, **kwargs):
        raise AssertionError("the plan writer unwrapped a key or asked for a passphrase")

    monkeypatch.setattr(keystore, "unwrapped", refused)
    monkeypatch.setattr(keystore, "passphrase_prompt", refused)
    monkeypatch.setattr(records, "passphrase", refused)


@needs_opa
def test_the_same_plan_again_unwraps_no_key_and_writes_nothing(home, tmp_path, keys, monkeypatch):
    # The chain's entry for the file already holds this plan's plaintext hash, so the same plan made again
    # is known to be there without opening the file. Under passphrase custody nothing asks for the passphrase.
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "passphrase"\n')
    sealed.key("lab-001")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path = written(doc)
    before = path.read_bytes(), sorted(p.name for p in path.parent.iterdir()), path.stat().st_mtime_ns
    no_unwrap(monkeypatch)
    assert plan.write(doc) == (path, None)
    assert (path.read_bytes(), sorted(p.name for p in path.parent.iterdir()), path.stat().st_mtime_ns) == before


@pytest.mark.parametrize("left", ["plaintext", "cut short", "empty"])
@needs_opa
def test_the_same_plan_over_a_file_that_is_not_its_seal_is_refused(home, tmp_path, keys, monkeypatch, left):
    # The chain names this plan at this name, but the file there cannot be its seal: today's seal has the same clear
    # header and the same length, so a plaintext, cut short or empty file is refused, still without unwrapping.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path = written(doc)
    assert path.read_bytes().startswith(evidence.MAGIC)
    path.write_bytes({"plaintext": records.plan_bytes(doc), "cut short": path.read_bytes()[:-1], "empty": b""}[left])
    no_unwrap(monkeypatch)
    with pytest.raises(plan.PlanError) as refused:
        plan.write(doc)
    assert str(refused.value) == f"{path} exists and holds something other than this plan"


@needs_opa
def test_a_plan_file_no_chain_entry_names_is_refused_without_unwrapping(home, tmp_path, keys, monkeypatch):
    # Written and never recorded (record_plan refused, or the process stopped between the two), or another plan run is
    # recording it now: the writer cannot tell which without the key, so it refuses and names the file to remove.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path, _ = plan.write(doc)
    blob = path.read_bytes()
    no_unwrap(monkeypatch)
    with pytest.raises(plan.PlanError) as refused:
        plan.write(doc)
    assert str(refused.value) == (
        f"{path} exists, and no plan entry in lab-001's chain names it: it was left by a write cut short, was never "
        f"recorded, or is being recorded by another plan run; if no other knight plan is running, remove {path} and "
        "plan again")
    assert path.read_bytes() == blob


@pytest.mark.parametrize("theirs", ["unrecorded", "another plan", "this plan"])
@needs_opa
def test_a_plan_file_another_run_links_first_is_judged_by_the_chain(home, tmp_path, keys, monkeypatch, theirs):
    # Another plan run takes the plan's name between the writer's check that it is free and its link. The link never
    # replaces it, so the file there is judged as one found at the check would be: another run's file is refused and
    # left as it was, and this plan's own seal is kept with nothing written.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    folder = records.plans_dir("lab-001")
    name = records._plan_name(doc)
    path = folder / name
    if theirs == "this plan":
        # Today's plan, sealed and recorded by the other run; it is not at its name yet when this run checks.
        blob = written(doc).read_bytes()
        path.unlink()
    else:
        blob = b"THEIRS"
        if theirs == "another plan":
            # The chain names the file, with another plan's plaintext hash.
            other = plan.make("lab-001", signed(tmp_path, keys, targets=["a.lab.test"]), keys[1])
            decision.record_plan(other, name)
    raced = []

    def racing(real):
        def move(src, dst, *args, **kwargs):
            if dst == name and not raced:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=kwargs["dst_dir_fd"])
                with os.fdopen(fd, "wb") as fh:
                    fh.write(blob)
                raced.append(dst)
            return real(src, dst, *args, **kwargs)
        return move

    no_unwrap(monkeypatch)
    with monkeypatch.context() as m:
        # A writer that moves the temporary file into place by rename is raced the same way, so it cannot pass here.
        m.setattr(os, "link", racing(os.link))
        m.setattr(os, "rename", racing(os.rename))
        if theirs == "this plan":
            assert plan.write(doc) == (path, None)
        else:
            with pytest.raises(plan.PlanError) as refused:
                plan.write(doc)
    assert raced == [name]
    if theirs == "unrecorded":
        assert str(refused.value) == (
            f"{path} exists, and no plan entry in lab-001's chain names it: it was left by a write cut short, was never "
            f"recorded, or is being recorded by another plan run; if no other knight plan is running, remove {path} and "
            "plan again")
    elif theirs == "another plan":
        assert str(refused.value) == f"{path} exists and holds something other than this plan"
    assert path.read_bytes() == blob
    assert [p.name for p in folder.iterdir()] == [name]


@pytest.mark.parametrize("cut", [OSError(errno.ENOSPC, "No space left on device"), KeyboardInterrupt()])
@needs_opa
def test_a_write_cut_short_leaves_no_plan_file_and_the_retry_writes_it(home, tmp_path, keys, monkeypatch, cut):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    sealed.key("lab-001")
    path = records.plans_dir("lab-001") / records._plan_name(doc)

    def flush(fd):
        raise cut

    with monkeypatch.context() as m:
        m.setattr(paths, "flush", flush)
        with pytest.raises(plan.PlanError if isinstance(cut, OSError) else KeyboardInterrupt):
            plan.write(doc)
    assert not path.exists()
    assert list(path.parent.iterdir()) == []
    assert written(doc) == path
    assert records.read_plan(path) == doc


@pytest.mark.parametrize("cut", [OSError(errno.EIO, "Input/output error"), KeyboardInterrupt()])
@needs_opa
def test_a_folder_flush_that_fails_after_the_link_leaves_no_plan_file_and_the_retry_writes_it(home, tmp_path, keys, monkeypatch, cut):
    # Failed before its fix: the folder flush after the link sat outside the cleanup, so a flush that
    # failed left this run's plan at its name, unrecorded, and the next identical plan refused it as a write cut short.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path = records.plans_dir("lab-001") / records._plan_name(doc)
    real, calls = paths.flush, []

    def flush(fd):
        # The first flush is the file's, the second the folder's once the name is in place.
        calls.append(path.exists())
        if len(calls) == 2:
            raise cut
        real(fd)

    with monkeypatch.context() as m:
        m.setattr(paths, "flush", flush)
        with pytest.raises(plan.PlanError if isinstance(cut, OSError) else KeyboardInterrupt) as refused:
            plan.write(doc)
    assert calls == [False, True]
    if isinstance(cut, OSError):
        assert str(refused.value) == f"cannot write {path}: [Errno 5] Input/output error"
    assert list(path.parent.iterdir()) == []
    assert written(doc) == path
    assert records.read_plan(path) == doc



@needs_opa
def test_a_folder_flush_that_fails_leaves_a_file_another_writer_put_at_the_name(home, tmp_path, keys, monkeypatch):
    # The cleanup takes back only the file this call linked: one put at the name since, by rename, stays.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path = records.plans_dir("lab-001") / records._plan_name(doc)
    real, calls = paths.flush, []

    def flush(fd):
        calls.append(fd)
        if len(calls) == 2:
            theirs = path.with_name("theirs")
            theirs.write_bytes(b"THEIRS")
            os.replace(theirs, path)
            raise OSError(errno.EIO, "Input/output error")
        real(fd)

    monkeypatch.setattr(paths, "flush", flush)
    with pytest.raises(plan.PlanError, match="cannot write"):
        plan.write(doc)
    assert [p.name for p in path.parent.iterdir()] == [path.name] and path.read_bytes() == b"THEIRS"

@needs_opa
def test_a_seal_that_fails_leaves_no_file_and_refuses_in_one_line(home, tmp_path, keys, monkeypatch, capsys):
    sealed.key("lab-001")

    def seal(*args, **kwargs):
        raise evidence.EvidenceError("the hybrid suite needs the key's ML-KEM-768 part")

    monkeypatch.setattr(evidence, "seal", seal)
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1])]) == 2
    said = capsys.readouterr()
    assert said.out == "" and "Traceback" not in said.err
    (line,) = said.err.splitlines()
    assert line.startswith("refuse: cannot seal ") and line.endswith(".plan: the hybrid suite needs the key's ML-KEM-768 part"), line
    folder = records.plans_dir("lab-001")
    assert not folder.exists() or list(folder.iterdir()) == []
    assert "plan" not in [e["kind"] for e in audit.read("lab-001")]


@needs_opa
def test_a_plan_file_and_its_folder_are_flushed(home, tmp_path, keys, monkeypatch):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    sealed.key("lab-001")
    path = records.plans_dir("lab-001") / records._plan_name(doc)
    flushed, synced = [], []
    real_flush, real_sync = paths.flush, paths.fsync_dir

    def flush(fd):
        # What was flushed, how long it was then, and whether the plan's name was in place yet.
        st = os.fstat(fd)
        flushed.append((st.st_ino, st.st_size, path.exists()))
        real_flush(fd)

    def fsync_dir(folder):
        synced.append(Path(folder))
        real_sync(folder)

    monkeypatch.setattr(paths, "flush", flush)
    monkeypatch.setattr(paths, "fsync_dir", fsync_dir)
    there, made = plan.write(doc)
    st = path.stat()
    # This call made the file at the plan's name, and says which file that is.
    assert there == path and made == (st.st_dev, st.st_ino)
    # The file is flushed whole, after the write and before it takes the plan's name.
    assert (st.st_ino, st.st_size, False) in flushed
    # The folder is flushed through the descriptor the writer holds, once the name is in place, and never reopened by path.
    assert any(ino == path.parent.stat().st_ino and there for ino, _, there in flushed)
    assert path.parent not in synced


@needs_opa
def test_a_first_plan_under_passphrase_custody_refuses_in_one_line_and_leaves_nothing(home, tmp_path, keys, capsys):
    # Under passphrase custody, as Knight ships, only the operator makes an engagement's key, so the first plan of an
    # engagement with none is refused before anything is asked, written or appended, with a line that names planning.
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "passphrase"\n')
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1])]) == 2
    said = capsys.readouterr()
    assert said.out == "" and "Traceback" not in said.err
    (line,) = said.err.splitlines()
    assert line == "refuse: " + ("engagement lab-001 has no evidence key, and passphrase custody makes one only with the operator there, "
            "never while planning; make it first with: " + records.migrate_command("lab-001"))
    assert not records.engagement_dir("lab-001").exists()
    assert audit.read("lab-001") == []


def test_a_letter_mode_first_plan_makes_no_file_custody_key(home, tmp_path, keys):
    # The key check reads the verified scope's authorization mode: file custody is refused for a letter mode scope.
    path = signed(tmp_path, keys, authorization={"mode": "letter", "letter_sha256": "a" * 64, "token": "engagementlabel0123"}, techniques=["scout/recon"])
    with pytest.raises(plan.PlanError, match="file custody is refused for a letter mode scope"):
        plan.make("lab-001", path, keys[1])
    assert audit.read("lab-001") == []


def test_the_first_plan_key_is_made_from_the_scope_that_verified(home, tmp_path, keys, monkeypatch):
    # The key check reads the scope scope.verify returned, never the file again: a letter mode scope that verified is
    # refused file custody even when the file on disk now reads otherwise, and no key is made.
    path = signed(tmp_path, keys)
    assert yaml.safe_load(path.read_text())["scope"]["authorization"]["mode"] != "letter"
    real = scope.verify
    letter = {"mode": "letter", "letter_sha256": "a" * 64, "token": "engagementlabel0123"}
    monkeypatch.setattr(scope, "verify", lambda *args, **kwargs: {**real(*args, **kwargs), "authorization": letter})
    plan_key = records.plan_key

    def handed(engagement, verified):
        # Checked before the key is made, so a scope read from the file fails here and makes nothing.
        assert verified.get("authorization") == letter, verified.get("authorization")
        return plan_key(engagement, verified)

    monkeypatch.setattr(records, "plan_key", handed)
    with pytest.raises(plan.PlanError, match="file custody is refused for a letter mode scope"):
        plan.make("lab-001", path, keys[1])
    assert audit.read("lab-001") == []
    assert not records.engagement_dir("lab-001").exists()


@pytest.mark.parametrize("why", ["edited", "halted"])
def test_a_scope_that_does_not_verify_or_a_halted_engagement_makes_no_key(home, tmp_path, keys, why):
    # The key is made only after the scope verified and the halt was read, so neither refusal leaves a key behind.
    path = signed(tmp_path, keys, halted=why == "halted")
    if why == "edited":
        path.write_text(path.read_text().replace(TARGET, "evil.example"))
    with pytest.raises((plan.PlanError, scope.ScopeError), match="is halted" if why == "halted" else "does not match"):
        plan.make("lab-001", path, keys[1])
    assert audit.read("lab-001") == []
    assert not records.engagement_dir("lab-001").exists()


@needs_opa
def test_reading_a_sealed_plan_twice_leaves_it_current(home, tmp_path, keys, capsys):
    # Unwrapping the key to read a plan appends nothing that changes a fact, so the second check is as current as the first.
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    for _ in range(2):
        assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 0
        out = capsys.readouterr().out
        assert "graph and jobs done match the audit chain" in out and "stale" not in out


# --- the command -----------------------------------------------------------------


@needs_opa
def test_cli_prints_the_ranking_with_its_factors(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys, targets=["lure.lab.test", TARGET], flagged_decoys=["lure.lab.test"], resolved={"lure.lab.test": []})
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    assert "rules web-1  advisor off" in out
    assert f"    1  0.333334  cost 1   scout/naabu/top100/{TARGET}" in out
    assert "0.666667 reach (standard, 2 hops) x 0.500000 x 1.000000 x 1.000000; scout.first-look: no port scan of this target yet" in out
    assert "skipped lure.lab.test: flagged as a decoy by the scope" in out


@needs_opa
def test_cli_json_prints_the_whole_plan(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert plan.check(doc, keys[1]) == []


def _dry_candidate(engagement: str, c: dict) -> run.Result:
    """The dry run of one candidate as knight run will run it, for the command line and hashes a plan dry run prints."""
    call = {"engagement": engagement, "run_id": "plan-dry-run", "lane": c["lane"], "tool": c["tool"], "target": c["target"], "inputs": c["inputs"]}
    dry = run.execute(call | ({"profile": c["profile"]} if c.get("profile") else {}), scope.verify(Path(c["scope"]), Path(c["pub"])), Path(c["pub"]), dry_run=True)
    assert dry.status == "dry_run"
    return dry


@needs_opa
def test_plan_dry_run_prints_allowed_argv_and_refusals(home, tmp_path, keys, capsys, monkeypatch):
    # knight plan --dry-run shows what each candidate would run and what the gate says, and makes no plan.
    path = signed(tmp_path, keys, targets=["a.lab.test", "b.lab.test"])
    real_ask = cli.gate.ask

    def ask(call, sc, *a, **k):
        # b.lab.test is asked about as a target the scope does not name, so the real gate refuses it with its own reasons.
        return real_ask(dict(call, target="other.example.com") if call["target"] == "b.lab.test" else call, sc, *a, **k)

    monkeypatch.setattr(cli.gate, "ask", ask)
    refused = real_ask({"engagement": "lab-001", "run_id": "plan-dry-run", "lane": "scout", "tool": "naabu", "target": "other.example.com", "inputs": {"port_profile": "top100"}, "planned": True}, scope.verify(path, keys[1]))
    assert not refused.allow and refused.reasons
    before = sorted(tmp_path.rglob("*"))
    real_verify, read_only = scope.verify, []
    monkeypatch.setattr(scope, "verify", lambda *a, **k: read_only.append(k.get("read_only")) or real_verify(*a, **k))
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--dry-run"]) == 2
    out = capsys.readouterr().out
    # The scope is verified read only each time, so no passkey state is written.
    assert read_only == [True, True]
    assert out.startswith("dry run of a plan for lab-001: rules web-1; the advisor is not asked, since asking it writes to the audit chain\nrank 1: ")
    # No plan file, no decision record, no evidence key, no passkey state, no calls file: the home and the folder the
    # scope is in hold what they held.
    assert sorted(tmp_path.rglob("*")) == before
    assert audit.read("lab-001") == [] and not records.engagement_dir("lab-001").exists()
    allowed = _dry_candidate("lab-001", {"lane": "scout", "tool": "naabu", "target": "a.lab.test", "inputs": {"port_profile": "top100"}, "scope": path, "pub": keys[1]})
    first, second = out.split("rank 1: ")[1].split("rank 2: ")
    assert first == (
        "scout/naabu/top100/a.lab.test\n"
        "  gate, before the name lookup: allow\n"
        f"  argv: {' '.join(allowed.argv)}\n"
        f"  args_sha256: {allowed.call['args_sha256']}\n"
        f"  exec_sha256: {allowed.call['exec_sha256']}\n"
    )
    assert second.startswith("scout/naabu/top100/b.lab.test\n  gate, before the name lookup: refuse\n")
    assert all(f"    - {r}\n" in second for r in refused.reasons) and "argv" not in second
    assert out.endswith("dry run: 2 candidates, 1 allowed, 1 refused; nothing ran and nothing was written\n")


def test_plan_dry_run_refuses_calls_out(home, tmp_path, keys, capsys, monkeypatch):
    # Failed before its fix: with --calls-out, knight plan --dry-run made and recorded the
    # plan and wrote the calls file as without --dry-run, and the plan it made asked the advisor when the advisor was
    # on, which records its call in the audit chain. The pair now refuses in one line before anything is planned or
    # written, as --estimate and --check refuse --dry-run.
    from knight import consult

    monkeypatch.setattr(consult, "make_plan", lambda *a, **k: pytest.fail("the plan was made"))
    monkeypatch.setattr(plan, "make", lambda *a, **k: pytest.fail("the candidates were made"))
    path = signed(tmp_path, keys)
    calls_file = tmp_path / "calls.json"
    before = sorted(tmp_path.rglob("*"))
    argv = ["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(calls_file), "--run-id", "r9", "--dry-run"]
    assert cli.main(argv) == 2
    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err == "refuse: --dry-run writes nothing, and --calls-out writes the plan and its calls; give one of them\n"
    assert sorted(tmp_path.rglob("*")) == before and not calls_file.exists()
    assert audit.read("lab-001") == [] and not records.engagement_dir("lab-001").exists()


@needs_opa
def test_plan_dry_run_with_no_candidate_says_so(home, tmp_path, keys, capsys):
    scan("top100")
    scan("top1000")
    crawled()
    entries = audit.read("lab-001")
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1]), "--dry-run"]) == 1
    out = capsys.readouterr().out
    assert "  no candidate jobs: every rule in this version is satisfied\n" in out
    assert out.endswith("dry run: 0 candidates, 0 allowed, 0 refused; nothing ran and nothing was written\n")
    assert audit.read("lab-001") == entries


def test_plan_dry_run_asks_no_gate_where_a_target_needs_its_owners_proof(home, tmp_path, keys, capsys, monkeypatch):
    # Checking an owner's proof writes it to the audit chain, so a plan dry run under letter or internal mode asks no gate.
    from knight import authorize

    monkeypatch.setattr(authorize.Prover, "wanted", staticmethod(lambda scope: True))
    monkeypatch.setattr(authorize.Prover, "attach", lambda *a, **k: pytest.fail("a dry run checked an owner's proof"))
    monkeypatch.setattr(cli.gate, "ask", lambda *a, **k: pytest.fail("a dry run asked the gate"))
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--dry-run"]) == 2
    assert capsys.readouterr().out.splitlines()[1:] == [
        f"rank 1: scout/naabu/top100/{TARGET}",
        "  gate: not asked, since this scope's targets need their owner's proof, which Knight checks and records only as a call runs",
        "dry run: 1 candidates, 0 allowed, 0 refused, 1 not checked; nothing ran and nothing was written",
    ]
    assert audit.read("lab-001") == []


@needs_opa
@pytest.mark.parametrize(("decision", "answer", "counts", "code"), [
    (gate.Decision(allow=False, reasons=["drill: no signed approval"], needs_signature=True), "needs your signature, in a batch knight approve --plan signs", "0 allowed, 1 need your signature, 0 refused", 0),
    (gate.Decision(allow=False, reasons=["drill: no answer"], failure_class="infra_transient"), "the gate could not answer", "0 allowed, 1 refused", 2),
])
def test_plan_dry_run_names_a_rank_waiting_for_a_signature_and_a_gate_that_could_not_answer(home, tmp_path, keys, capsys, monkeypatch, decision, answer, counts, code):
    # A rank that waits only for a signature is planned, as a plan would be made, so it exits 0; a gate that could not
    # answer judged nothing and is never shown as its refusal.
    monkeypatch.setattr(cli.gate, "ask", lambda *a, **k: decision)
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1]), "--dry-run"]) == code
    assert capsys.readouterr().out.splitlines()[1:] == [
        f"rank 1: scout/naabu/top100/{TARGET}",
        f"  gate, before the name lookup: {answer}",
        f"    - {decision.reasons[0]}",
        f"dry run: 1 candidates, {counts}; nothing ran and nothing was written",
    ]


@needs_opa
@pytest.mark.parametrize("down", [False, True])
def test_plan_dry_run_says_when_the_gate_was_down_at_a_decoy_candidate(home, tmp_path, keys, capsys, monkeypatch, down):
    # A decoy candidate the gate gave no answer about is refused as a decoy, with no failure class, so
    # the plan dry run printed "refuse" and the decoy words alone on a gate that was down. The down line follows them
    # now, and only then. The down case failed before the fix. The False case pins that no down line is printed for a
    # gate that is up; it fails on fb2c64b8 only because its stub needs Decision.no_answer, which that commit lacks.
    words = f'target "{TARGET}" is flagged as a decoy, lane stops'
    decision = gate.Decision(allow=False, reasons=[words], stop_lane=True, no_answer="x" + (gate.DOWN if down else ""))
    monkeypatch.setattr(cli.gate, "ask", lambda *a, **k: decision)
    assert cli.main(["plan", "lab-001", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1]), "--dry-run"]) == 2
    shown = [f"rank 1: scout/naabu/top100/{TARGET}", "  gate, before the name lookup: refuse", f"    - {words}"]
    if down:
        shown.append("  the gate could not answer its fixed health question, so Knight's own gate is down")
    assert capsys.readouterr().out.splitlines()[1:] == [*shown, "dry run: 1 candidates, 0 allowed, 1 refused; nothing ran and nothing was written"]


@needs_opa
def test_plan_dry_run_makes_nothing_plan_make_would_write(home, tmp_path, keys, monkeypatch):
    # plan.make under dry_run verifies the scope read only, makes no key, records no administrator's list, asks no gate
    # and takes no advisor; the candidates are the ones a real plan ranks.
    path = signed(tmp_path, keys)
    real_verify, read_only = scope.verify, []
    monkeypatch.setattr(scope, "verify", lambda *a, **k: read_only.append(k.get("read_only")) or real_verify(*a, **k))
    monkeypatch.setattr(records, "plan_key", lambda *a, **k: pytest.fail("a dry run made a key"))
    monkeypatch.setattr(plan, "preflight", lambda *a, **k: pytest.fail("a dry run ran the preflight"))
    from knight import authorize

    monkeypatch.setattr(authorize.Prover, "internal", staticmethod(lambda scope: True))
    monkeypatch.setattr(authorize.Prover, "admin_ranges", lambda *a, **k: pytest.fail("a dry run recorded the administrator's list"))
    doc = plan.make("lab-001", path, keys[1], dry_run=True)
    assert read_only == [True] and "gate_preflight" not in doc["recorded"]
    assert keys_of(doc) == [f"scout/naabu/top100/{TARGET}"]
    with pytest.raises(plan.PlanError, match="a dry run plans with the rules alone"):
        plan.make("lab-001", path, keys[1], advise=lambda recorded: pytest.fail("a dry run asked the advisor"), dry_run=True)
    assert audit.read("lab-001") == [] and not records.engagement_dir("lab-001").exists()


def test_plan_dry_run_refuses_a_chain_that_does_not_verify_in_one_line(home, tmp_path, keys, monkeypatch):
    # The dry run reads the chain itself, since it makes no key, and refuses a broken one as a plan does.
    path = signed(tmp_path, keys)

    def broken(engagement):
        raise audit.AuditError("drill")

    monkeypatch.setattr(audit, "entries", broken)
    with pytest.raises(plan.PlanError, match=r"^audit chain for 'lab-001' cannot be read: drill$"):
        plan.make("lab-001", path, keys[1], dry_run=True)


@needs_opa
def test_plan_dry_run_asks_the_gate_as_the_run_loop_asks_about_a_claimed_plan_call(home, tmp_path, keys, monkeypatch, capsys):
    # The gate sees what the run loop hands it once the call holds its claim: the call as the harness built it, marked
    # planned, with the class its profile names and the scope a halt file marks halted.
    path = signed(tmp_path, keys)
    doc = plan.make("lab-001", path, keys[1], dry_run=True)
    real_load, real_ask, asked = profile.load, cli.gate.ask, []
    monkeypatch.setattr(profile, "load", lambda *a, **k: profile.Profile(dict(real_load(*a, **k).data, isolation="gvisor")))
    monkeypatch.setattr(cli.gate, "ask", lambda call, sc, **k: asked.append((call, sc)) or real_ask(call, sc, **k))
    monkeypatch.setattr(audit, "halted", lambda engagement: True)
    assert cli._dry_candidates(doc, scope.verify(path, keys[1]), keys[1]) == (0, 0, 1, 0)
    ((call, sc),) = asked
    assert call["planned"] is True and call["isolation"] == "gvisor" and sc["halted"] is True
    assert call["exec_sha256"] == doc["candidates"][0]["exec_sha256"] and call["run_id"] == "plan-dry-run"
    assert "  gate, before the name lookup: refuse\n" in capsys.readouterr().out


@needs_opa
def test_plan_dry_run_writes_no_chain_entry_record_guard_or_container(home, docker, tmp_path, keys, monkeypatch, capsys):
    # Decision D2: a plan dry run asks the gate about every candidate and starts and writes nothing.
    path = signed(tmp_path, keys, targets=["a.lab.test", "b.lab.test"])
    fake, before = watch_for_writes(monkeypatch, tmp_path)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert out.count("  gate, before the name lookup: allow\n") == 2
    assert out.endswith("dry run: 2 candidates, 2 allowed, 0 refused; nothing ran and nothing was written\n")
    assert_wrote_nothing(tmp_path, before, docker, fake, "lab-001", ["plan-dry-run"])


@needs_opa
def test_plan_dry_run_refuses_where_its_scope_verify_would_write(home, docker, tmp_path, keys, monkeypatch, capsys):
    # With passkey settings other than the defaults a verify that writes appends to the chain, so the
    # plan dry run's read only verify refuses instead, and both of its verifies are read only.
    path = signed(tmp_path, keys)
    tightened_passkey_settings()
    real_verify, read_only = scope.verify, []
    monkeypatch.setattr(scope, "verify", lambda *a, **k: read_only.append(k.get("read_only")) or real_verify(*a, **k))
    fake, before = watch_for_writes(monkeypatch, tmp_path)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--dry-run"]) == 2
    shown = capsys.readouterr()
    assert shown.out == "" and read_only == [True]
    assert shown.err.startswith("refuse: ") and "has not recorded the passkey settings in force, and a read only verify writes nothing" in shown.err
    assert_wrote_nothing(tmp_path, before, docker, fake, "lab-001", ["plan-dry-run"])
    monkeypatch.setattr(scope, "verify", real_verify)
    assert_verify_would_write(path, keys[1], "lab-001")


@needs_opa
def test_cli_check_reports_why_a_plan_does_not_reproduce(home, tmp_path, keys, capsys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    doc["candidates"][0]["priority"] = "1.000000"
    bad = planfile.sealed_copy(doc, tmp_path / "bad.plan")
    assert cli.main(["plan", "--check", str(bad), "--pub", str(keys[1])]) == 2
    out = capsys.readouterr().out
    assert out.startswith("does not reproduce\n  - the plan's sha256 does not match its contents")


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["plan", "lab-001", "--scope", "s.yaml"], "give --pub"),
        (["plan", "--pub", "p"], "give an engagement and --scope"),
        (["plan", "lab-001", "--pub", "p"], "give an engagement and --scope"),
        (["plan", "lab-001", "--check", "x.json", "--pub", "p"], "give only --pub with it"),
        (["plan", "--check", "x.json", "--pub", "p", "--config", "w.toml"], "give only --pub with it"),
        (["plan", "--check", "missing.json", "--pub", "p"], "cannot read plan missing.json"),
        (["plan", "--check", "x.json", "--pub", "p", "--dry-run"], "give only --pub with it"),
        (["plan", "--estimate", "x.json", "--pub", "p", "--dry-run"], "give only --pub, --config"),
        (["plan", "lab-001", "--scope", "s.yaml", "--pub", "p", "--dry-run", "--json"], "--dry-run prints each candidate as text"),
    ],
)
def test_cli_refuses_incomplete_requests(home, capsys, argv, expected):
    assert cli.main(argv) == 2
    assert expected in capsys.readouterr().err


def test_entries_that_are_not_text_are_ignored():
    w = plan.load_weights()
    sc = {"targets": [7, None, "a.lab.test"], "excluded": [], "flagged_decoys": [], "assets": [{"target": 7, "tier": "crown_jewel"}, "x"]}
    out = plan.compute({"scope": sc, "done": [], "weights": w, "advisor_proposals": []})
    assert [c["key"] for c in out["candidates"]] == ["scout/naabu/top100/a.lab.test"]
    assert out["candidates"][0]["factors"]["tier"] == "standard"


# --- against the real lab ---------------------------------------------------------

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


@live
def test_plan_run_plan_check_against_the_lab(home, tmp_path, capsys):
    """The selector closes the loop: its ranked calls run in order, the next plan moves on, and the old plan reads as stale."""
    from knight import lab

    lab.up()
    eng = livelab.engagement("plan")
    path, public, _ = livelab.signed(tmp_path, eng, limits={"requests_per_second_per_target": 5})
    base = ["--scope", str(path), "--pub", str(public)]
    calls_file = tmp_path / "calls.json"
    assert cli.main(["plan", eng, *base, "--calls-out", str(calls_file), "--run-id", "plan-live"]) == 0
    first = Path(capsys.readouterr().out.split("\nrecord: ")[1].split()[0])
    assert json.loads(calls_file.read_text())[0]["target"] == TARGET
    assert cli.main(["run", *base, "--calls", str(calls_file)]) == 0
    second = plan.make(eng, path, public)
    # naabu found port 3000, so the next job is nmap on that port alone, ahead of the wider sweep.
    assert second["selected"] == f"scout/nmap/listed/{TARGET}"
    assert second["candidates"][0]["inputs"] == {"port_profile": "listed", "ports": [3000]}
    assert plan.check(second, public) == [] and plan.against_chain(second)["behind"] == 0
    capsys.readouterr()
    assert cli.main(["plan", "--check", str(first), "--pub", str(public)]) == 3
    assert "stale:" in capsys.readouterr().out
    # Run the service scan alone: nmap identifies port 3000 as HTTP, so the next plan widens the sweep and crawls it.
    identify = tmp_path / "identify.json"
    assert cli.main(["plan", eng, *base, "--calls-out", str(identify), "--run-id", "plan-live-2"]) == 0
    identify.write_text(json.dumps(json.loads(identify.read_text())[:1]))
    assert cli.main(["run", *base, "--calls", str(identify)]) == 0
    third = plan.make(eng, path, public)
    (service,) = [n for n in third["recorded"]["graph"]["nodes"] if n["kind"] == "service" and n["port"] == 3000]
    assert "service" in service["basis"] and service["reason"] is not None
    assert [c["key"] for c in third["candidates"]] == [f"scout/naabu/top1000/{TARGET}", CRAWL]


# --- found in review -------------------------------------------------------------


def plain(sc, done=(), w=None):
    """compute() on a hand-built scope; the schema is not involved."""
    sc = {"excluded": [], "flagged_decoys": [], **sc}
    return plan.compute({"scope": sc, "done": list(done), "weights": w or plan.load_weights(), "advisor_proposals": []})


@needs_opa
def test_an_address_recorded_for_an_excluded_name_is_not_proposed(home, tmp_path, keys):
    path = signed(tmp_path, keys, targets=["127.20.0.7", "a.lab.test"], excluded=["db.internal"], resolved={"DB.internal.": ["127.20.0.7"]})
    doc = plan.make("lab-001", path, keys[1])
    assert keys_of(doc) == ["scout/naabu/top100/a.lab.test"]
    assert doc["skipped"] == [{"entry": "127.20.0.7", "why": "excluded by the scope"}]


def test_an_address_recorded_for_a_decoy_name_is_not_proposed():
    out = plain({"targets": ["10.20.0.8"], "excluded": [], "flagged_decoys": ["lure.lab.test"], "resolved": {"lure.lab.test": ["10.20.0.8/29"]}})
    assert out["candidates"] == [] and out["skipped"][0]["why"] == "flagged as a decoy by the scope"


def test_resolved_addresses_of_other_names_do_not_exclude():
    out = plain({"targets": ["10.20.0.7"], "excluded": ["db.internal"], "resolved": {"other.internal": ["10.20.0.7"]}})
    assert [c["key"] for c in out["candidates"]] == ["scout/naabu/top100/10.20.0.7"]


def test_an_ipv4_mapped_range_holds_ipv4_targets_as_the_gate_reads_it():
    out = plain({"targets": ["10.20.0.7", "10.21.0.7"], "excluded": ["::ffff:10.20.0.0/120"]})
    assert [c["target"] for c in out["candidates"]] == ["10.21.0.7"]
    assert plan._network("::ffff:10.20.0.0/120") == __import__("ipaddress").ip_network("10.20.0.0/24")
    assert plan._network("::ffff:0:0/95").version == 6  # wider than the mapped block: stays IPv6


def test_a_range_with_host_bits_still_excludes_and_is_skipped_as_a_range():
    out = plain({"targets": ["10.0.0.9", "10.0.0.5/24"], "excluded": ["10.0.0.5/24"]})
    assert out["candidates"] == []
    assert [s["why"] for s in out["skipped"]] == ["a range needs host discovery, which no rule in this version does", "excluded by the scope"]


def test_the_higher_of_two_tiers_wins_whichever_is_listed_first():
    for assets in ([{"target": "a.lab.test", "tier": "low"}, {"target": "a.lab.test", "tier": "standard"}], [{"target": "a.lab.test", "tier": "standard"}, {"target": "a.lab.test", "tier": "low"}]):
        assert plain({"targets": ["a.lab.test"], "assets": assets})["candidates"][0]["factors"]["tier"] == "standard"


def test_unknown_tiers_and_assets_without_a_target_fall_back_to_standard():
    out = plain({"targets": ["a.lab.test"], "assets": [{"target": "a.lab.test", "tier": "gold"}, {"tier": "low"}]})
    assert out["candidates"][0]["factors"]["tier"] == "standard"


def test_cost_breaks_a_tie_before_the_key():
    w = plan.validate_weights(weights(cost={"scout/naabu/top100": 5, "scout/naabu/top1000": 1}))
    out = plain({"targets": ["b.lab.test", "a.lab.test"]}, done=[{"lane": "scout", "tool": "nmap", "target": "a.lab.test", "inputs": {}}], w=w)
    # By key alone b's top100 job sorts first; the cheaper top1000 job on a wins.
    assert [c["key"] for c in out["candidates"]] == ["scout/naabu/top1000/a.lab.test", "scout/naabu/top100/b.lab.test"]


@pytest.mark.parametrize(
    ("planner", "ok"),
    [
        ({"unreached_hops": 100}, True),
        ({"unreached_hops": 101}, False),
        ({"cost": {"scout/naabu/top100": 1_000_000}}, True),
        ({"cost": {"scout/naabu/top100": 1_000_001}}, False),
        ({"cost": {"scout/naabu/top100/x": 1}}, False),
        ({"cost": {"Scout/nmap/top100": 1}}, False),
        ({"tiers": {"crown_jewel": "1000", "standard": "2", "low": "1"}}, True),
        ({"tiers": {"crown_jewel": "1e22", "standard": "2", "low": "1"}}, False),
        ({"exploration_weight": "0.000001"}, True),
        ({"exploration_weight": "0.0000001"}, False),
        ({"exploration_weight": "0.1234567"}, False),
        ({"exploration_weight": "1"}, True),
    ],
)
def test_weight_bounds(planner, ok):
    if ok:
        plan.validate_weights(weights(**planner))
    else:
        with pytest.raises(plan.PlanError):
            plan.validate_weights(weights(**planner))


def test_scores_ignore_the_callers_decimal_settings():
    import decimal

    expected = plain({"targets": ["a.lab.test"]})
    with decimal.localcontext(decimal.Context(prec=3, rounding=decimal.ROUND_DOWN)):
        assert plain({"targets": ["a.lab.test"]}) == expected


def test_a_score_too_large_to_hold_is_refused():
    w = plan.load_weights()
    w["tiers"]["crown_jewel"] = "1e30"  # past validation, as a hand-edited plan could hold
    with pytest.raises(plan.PlanError, match="six decimal places"):
        plain({"targets": ["a.lab.test"], "assets": [{"target": "a.lab.test", "tier": "crown_jewel"}]}, w=w)


@needs_opa
def test_the_same_scope_signed_with_a_new_key_is_stored_beside_the_first(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    first, _ = plan.write(plan.make("lab-001", path, keys[1]))
    scope.generate_key(tmp_path / "k2", tmp_path / "p2")
    scope.sign(path, tmp_path / "k2")
    second, _ = plan.write(plan.make("lab-001", path, tmp_path / "p2"))
    assert first != second and first.name[:64] == second.name[:64]


@needs_opa
def test_a_missing_key_is_a_refusal_not_a_traceback(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(tmp_path / "missing.pub")]) == 2
    record = written(plan.make("lab-001", path, keys[1]))
    assert cli.main(["plan", "--check", str(record), "--pub", str(tmp_path / "missing.pub")]) == 2
    assert "FileNotFoundError" in capsys.readouterr().out


@needs_opa
def test_symlinks_and_shared_folders_are_refused_for_plans(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    folder = records.plans_dir("lab-001")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    paths.private_dir(folder.parent)
    folder.symlink_to(elsewhere)
    with pytest.raises(plan.PlanError, match="symbolic link"):
        plan.write(doc)
    folder.unlink()
    path, _ = plan.write(doc)
    path.unlink()
    path.symlink_to(tmp_path / "dangling")
    with pytest.raises(plan.PlanError, match="symbolic link"):
        plan.write(doc)
    path.unlink()
    folder.chmod(0o770)
    with pytest.raises(plan.PlanError, match="owner-only"):
        plan.write(doc)


@needs_opa
def test_a_signature_with_junk_appended_fails_the_check(made):
    # The recorded scope signature is the pair's format 2 document; the junk goes on its Ed25519 half.
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["recorded"]["scope_signature"].update(ed25519=d["recorded"]["scope_signature"]["ed25519"] + "!")), keys[1])
    assert problems and problems[-1].startswith("recorded inputs do not check out")


def before_the_pair(doc, tmp_path, keys):
    """The plan as an older Knight made it: its recorded scope signature is the scope's `.sig` of then, the
    Ed25519 half's signature over the scope's canonical bytes in base64. The plan hash leaves it out, so it still holds."""
    import pairfix

    return mutated(doc, lambda d: d["recorded"].update(scope_signature=pairfix.before_pair_scope_sig(tmp_path / "scope.yaml", keys[0]).strip()))


@needs_opa
def test_a_new_plan_records_the_pairs_format_2_scope_signature(made, tmp_path):
    # Failing before: the plan recorded the `.sig` text, the Ed25519 half's signature in base64.
    doc, keys = made
    recorded = doc["recorded"]["scope_signature"]
    assert recorded == signer.parse_document(scope.signature_path(tmp_path / "scope.yaml").read_text(encoding="ascii"))
    signer.verify("scope", scope.canonical_bytes(doc["recorded"]["scope"]), recorded, scope.public_pair(keys[1]))
    assert plan.check(doc, keys[1]) == [] and plan.check(doc, keys[1], history=True) == []


@needs_opa
@pytest.mark.parametrize("forge", ["the ML-DSA half stripped", "the ML-DSA half of another pair"])
def test_a_recorded_scope_signature_the_pair_did_not_make_whole_fails_the_check(made, forge):
    import pairfix

    doc, keys = made
    forged = pairfix.FORGED[forge]("scope", scope.canonical_bytes(doc["recorded"]["scope"]), keys[0])
    bad = mutated(doc, lambda d: d["recorded"].update(scope_signature=forged))
    for history in (False, True):
        problems = plan.check(bad, keys[1], history=history)
        assert problems and problems[-1].startswith("recorded inputs do not check out: SignerError"), problems


@needs_opa
def test_a_plan_recording_the_scope_signature_from_before_the_pair_fails_the_check_unless_read_as_history(made, tmp_path):
    # The caller picks the path, never the document. Failing before: check took no history argument.
    doc, keys = made
    old = before_the_pair(doc, tmp_path, keys)
    assert old["sha256"] == doc["sha256"]
    problems = plan.check(old, keys[1])
    assert problems == ["recorded inputs do not check out: the plan records the scope signature Knight wrote before the "
                        "signer pair, the Ed25519 half alone; make the plan again"], problems
    assert plan.check(old, keys[1], history=True) == []
    # Read as history it is checked with the pair's Ed25519 half: another pair's refuses it.
    other = tmp_path / "x.key", tmp_path / "x.pub"
    scope.generate_key(*other)
    assert plan.check(old, other[1], history=True)[-1].startswith("recorded inputs do not check out: SignerError")


@needs_opa
def test_a_plan_from_before_the_pair_is_refused_as_history_once_t1_23_is_closed(made, tmp_path, monkeypatch):
    # The register closes format 1 by naming an id it lacks, as tests/test_signer.py closes it.
    doc, keys = made
    old = before_the_pair(doc, tmp_path, keys)
    assert plan.check(old, keys[1], history=True) == []
    monkeypatch.setattr(signer, "CLASSICAL_ALLOWANCE", "t1-23-closed")
    problems = plan.check(old, keys[1], history=True)
    assert problems and "format 1 is closed" in problems[-1] and "t1-23-closed" in problems[-1], problems
    # A plan the pair signed does not lean on the allowance.
    assert plan.check(doc, keys[1], history=True) == []


@needs_opa
def test_plan_check_reads_a_plan_from_before_the_pair_as_history_and_says_so(made, tmp_path, capsys):
    doc, keys = made
    record = written(before_the_pair(doc, tmp_path, keys))
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    assert f"reproduces: {len(doc['candidates'])} candidates, rank for rank" in out
    assert ("  note: the recorded scope signature is the Ed25519 one Knight wrote before the signer pair, checked as "
            "history; nothing acts on this plan, so make the plan again to sign a batch over it") in out.splitlines(), out
    # A plan the pair signed prints no such note.
    capsys.readouterr()
    assert cli.main(["plan", "--check", str(written(doc)), "--pub", str(keys[1])]) == 0
    assert "before the signer pair" not in capsys.readouterr().out


@needs_opa
def test_a_plan_missing_a_recorded_input_fails_the_check(made):
    doc, keys = made
    for key in ("done", "chain_head"):
        assert "the plan holds no recorded inputs" in plan.check(mutated(doc, lambda d, key=key: d["recorded"].pop(key)), keys[1])


@needs_opa
def test_a_signed_scope_that_breaks_the_schema_fails_the_check(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    bad = copy.deepcopy(doc)
    bad["recorded"]["scope"]["targets"] = "abc.lab.test"
    sig = tmp_path / "s.yaml"
    sig.write_text(yaml.safe_dump({"scope": bad["recorded"]["scope"]}))
    scope.sign(sig, keys[0])
    bad["recorded"]["scope_signature"] = signer.parse_document(scope.signature_path(sig).read_text(encoding="ascii"))
    assert any("does not match the scope schema" in p for p in plan.check(bad, keys[1]))


@needs_opa
def test_two_changed_ranks_give_one_message_naming_the_field(made):
    doc, keys = made

    def edit(d):
        for c in d["candidates"]:
            c["why"] = "edited"

    ranked = [p for p in plan.check(mutated(doc, edit), keys[1]) if p.startswith("rank")]
    assert ranked == ["rank 1 differs when recomputed in why: the plan holds scout/naabu/top100/b.lab.test, recomputing gives scout/naabu/top100/b.lab.test"]


# --- checking a plan against the audit chain --------------------------------------


@needs_opa
def test_a_plan_matches_the_chain_even_after_more_calls_ran(home, tmp_path, keys):
    scan("top100")
    path = signed(tmp_path, keys)
    doc = plan.make("lab-001", path, keys[1])
    scan("top1000")
    assert plan.against_chain(doc)["problems"] == []


@needs_opa
def test_forged_done_jobs_that_reproduce_on_their_own_are_caught_by_the_chain(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys, targets=[TARGET, "a.lab.test"]), keys[1])
    forged = copy.deepcopy(doc["recorded"])
    forged["done"] += [{"lane": "scout", "tool": "nmap", "target": "a.lab.test", "inputs": {"port_profile": p}} for p in ("top100", "top1000")]
    again = plan._assemble("lab-001", forged)
    assert plan.check(again, keys[1]) == []  # consistent with itself
    assert plan.against_chain(again)["problems"] == ["the recorded jobs done differ from those the audit chain gives at the plan's head"]


@needs_opa
def test_a_forged_graph_is_caught_by_the_chain(made):
    doc, _ = made
    forged = copy.deepcopy(doc["recorded"])
    forged["graph"]["nodes"] = []
    assert plan.against_chain(plan._assemble("lab-001", forged))["problems"] == ["the recorded graph differs from the graph the audit chain gives at the plan's head"]


@needs_opa
def test_a_chain_head_that_is_not_in_this_chain_is_caught(made):
    doc, _ = made
    bad = copy.deepcopy(doc)
    bad["recorded"]["chain_head"] = dict(bad["recorded"]["chain_head"], hash="0" * 64)
    assert plan.against_chain(bad)["problems"] == ["audit chain entry 1 is not the one the plan was built from"]
    bad["recorded"]["chain_head"] = {"seq": 99, "hash": "0" * 64}
    assert plan.against_chain(bad)["problems"][0].startswith("the audit chain cannot vouch for the plan's inputs: audit chain for 'lab-001' has no entry 99")
    bad["recorded"]["chain_head"] = {"seq": "0"}
    assert plan.against_chain(bad)["problems"] == ["the plan's chain head is not a sequence number and hash"]


@needs_opa
def test_a_plan_made_before_any_call_must_hold_no_facts(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    # The first plan makes the engagement's key before it reads the chain, so its head is the key's entry, no fact.
    (key,) = audit.read("lab-001")
    assert key["kind"] == "evidence_key" and doc["recorded"]["chain_head"] == {"seq": 0, "hash": key["hash"]}
    chain = audit.chain_path("lab-001")
    chain.rename(tmp_path / "chain.jsonl")
    assert plan.against_chain(doc) is None  # no chain here at all
    (tmp_path / "chain.jsonl").rename(chain)
    scan("top100")
    assert plan.against_chain(doc)["problems"] == []
    # A plan with no head at all, as one made before its engagement had a chain, must hold no facts either.
    headless = plan._assemble("lab-001", dict(copy.deepcopy(doc["recorded"]), chain_head=None))
    assert plan.against_chain(headless)["problems"] == []
    forged = copy.deepcopy(headless)
    forged["recorded"]["done"] = [{"lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {}}]
    assert plan.against_chain(forged)["problems"] == ["the plan records facts but no audit chain entry they came from"]


@needs_opa
def test_cli_check_says_whether_the_chain_was_compared(home, tmp_path, keys, capsys):
    scan("top100")
    record = written(plan.make("lab-001", signed(tmp_path, keys), keys[1]))
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 0
    assert "graph and jobs done match the audit chain at the plan's head" in capsys.readouterr().out
    # A copy under the name the chain records opens and is compared; since slice 2.2 a plan opens only through its
    # chain entry, so with no chain here the check refuses where it used to note that it compared nothing.
    copied = tmp_path / record.name
    shutil.copy(record, copied)
    assert cli.main(["plan", "--check", str(copied), "--pub", str(keys[1])]) == 0
    assert "graph and jobs done match the audit chain at the plan's head" in capsys.readouterr().out
    audit.chain_path("lab-001").rename(tmp_path / "chain.jsonl")
    assert cli.main(["plan", "--check", str(copied), "--pub", str(keys[1])]) == 2
    assert "no audit chain" in capsys.readouterr().err


@needs_opa
def test_cli_check_fails_on_a_forged_done_list(home, tmp_path, keys, capsys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    forged = copy.deepcopy(doc["recorded"])
    forged["done"].append({"lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {"port_profile": "top1000"}})
    bad = planfile.sealed_copy(plan._assemble("lab-001", forged), tmp_path / "forged.plan")
    assert cli.main(["plan", "--check", str(bad), "--pub", str(keys[1])]) == 2
    assert "the recorded jobs done differ" in capsys.readouterr().out


@needs_opa
def test_a_plan_that_cannot_be_written_is_a_refusal(home, tmp_path, keys, monkeypatch):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])

    real_open = records.os.open

    def full(path, flags, *args, **kwargs):
        # Only the plan file, the one file opened in its folder: the engagement's key is made first, under its own name.
        if flags & records.os.O_CREAT and kwargs.get("dir_fd") is not None:
            raise OSError(28, "disk full")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(records.os, "open", full)
    with pytest.raises(plan.PlanError, match="cannot write .*disk full"):
        plan.write(doc)
    assert list(records.plans_dir("lab-001").iterdir()) == []


# --- the edges of what a plan takes ----------------------------------------------------


def test_tier_cap_is_exactly_1000():
    plan.validate_weights(weights(tiers={"crown_jewel": "1000", "standard": "2", "low": "1"}))
    with pytest.raises(plan.PlanError, match="at most 1000"):
        plan.validate_weights(weights(tiers={"crown_jewel": "1000.000001", "standard": "2", "low": "1"}))


def test_only_the_ipv4_mapped_block_is_read_as_ipv4():
    assert plain({"targets": ["10.20.0.7"], "excluded": ["::ffff:0:0/96"]})["candidates"] == []
    # NAT64 and other IPv6 ranges of the same length hold no IPv4 addresses.
    assert len(plain({"targets": ["10.20.0.7"], "excluded": ["64:ff9b::a14:0/120"]})["candidates"]) == 1


def test_any_one_resolved_address_is_enough_to_exclude():
    out = plain({"targets": ["10.20.0.7"], "excluded": ["db.internal"], "resolved": {"db.internal": ["10.99.0.1", "10.20.0.7"]}})
    assert out["candidates"] == []


@pytest.mark.parametrize("mode", [0o755, 0o705, 0o750])
@needs_opa
def test_a_plans_folder_others_can_read_or_write_is_refused(home, tmp_path, keys, mode):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    folder = records.plans_dir("lab-001")
    paths.private_dir(folder.parent)
    folder.mkdir(mode=0o700)
    folder.chmod(mode)
    with pytest.raises(plan.PlanError, match="owner-only"):
        plan.write(doc)


@needs_opa
def test_a_plans_folder_that_is_a_symlink_is_refused(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    folder = records.plans_dir("lab-001")
    paths.private_dir(folder.parent)
    (tmp_path / "other").mkdir(mode=0o700)
    folder.symlink_to(tmp_path / "other")
    with pytest.raises(plan.PlanError, match="symbolic link"):
        plan.write(doc)


@needs_opa
def test_a_candidate_that_is_not_a_mapping_is_a_problem_not_a_crash(made):
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["candidates"].__setitem__(0, "x")), keys[1])
    assert any(p.startswith("rank 1 differs when recomputed in ") and "the plan holds None" in p for p in problems)


@needs_opa
def test_a_plan_before_any_call_cannot_hold_graph_nodes_either(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    scan("top100")
    forged = plan._assemble("lab-001", dict(copy.deepcopy(doc["recorded"]), chain_head=None))
    forged["recorded"]["graph"]["nodes"] = [{"id": "vantage", "kind": "vantage"}]
    assert plan.against_chain(forged)["problems"] == ["the plan records facts but no audit chain entry they came from"]


@needs_opa
def test_a_forged_edge_alone_is_caught_by_the_chain(made):
    doc, _ = made
    forged = copy.deepcopy(doc["recorded"])
    forged["graph"]["edges"] = forged["graph"]["edges"][:1]
    assert plan.against_chain(plan._assemble("lab-001", forged))["problems"] == ["the recorded graph differs from the graph the audit chain gives at the plan's head"]


# --- a recorded plan, checked again -----------------------------------------


@needs_opa
def test_a_stale_plan_reproduces_and_says_it_is_stale(home, tmp_path, keys, capsys):
    scan("top100")
    record = written(plan.make("lab-001", signed(tmp_path, keys), keys[1]))
    scan("top1000")
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 3
    out = capsys.readouterr().out
    assert "stale: the audit chain has 1 entries newer than this plan; run knight plan again" in out
    assert f"  entry 2: plan {record.name[:12]} (recording a plan changes nothing)" in out
    assert f"  entry 3: call done scout nmap {TARGET}" in out
    assert plan.against_chain(records.read_plan(record))["behind"] == 1


@needs_opa
def test_a_current_plan_is_not_called_stale(home, tmp_path, keys, capsys):
    scan("top100")
    record = written(plan.make("lab-001", signed(tmp_path, keys), keys[1]))
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 0
    assert "stale" not in capsys.readouterr().out


@needs_opa
def test_a_plan_made_before_any_call_still_reads_the_chain(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    scan("top100")
    # The plan's head is the evidence_key entry its own key check made, so only the call is newer.
    assert plan.against_chain(doc) == {"problems": [], "behind": 1, "newer": [f"entry 1: call done scout nmap {TARGET}"]}
    audit.chain_path("lab-001").write_text("[]\n")
    assert plan.against_chain(doc)["problems"][0].startswith("the audit chain cannot vouch for the plan's inputs")


@pytest.mark.parametrize(
    ("sc", "expected"),
    [
        ({"excluded": ["h.lab.test/x"]}, "the exclusion or decoy entry 'h.lab.test/x'"),
        ({"flagged_decoys": ["0127.0.0.5"]}, "the exclusion or decoy entry '0127.0.0.5'"),
        ({"excluded": ["[2001:db8::1]"]}, "the exclusion or decoy entry '[2001:db8::1]'"),
        ({"excluded": [7]}, "the exclusion or decoy entry 7"),
        ({"excluded": ["127.0.0.256"]}, "the exclusion or decoy entry '127.0.0.256'"),
        ({"excluded": ["127.0.0.1/33"]}, "the exclusion or decoy entry '127.0.0.1/33'"),
        ({"excluded": "a.lab.test"}, "must both be lists"),
        ({"resolved": []}, "resolved must be a map"),
        ({"resolved": {"db.lab.test": "10.0.0.1"}}, "are not a list"),
        ({"resolved": {"db.lab.test": ["db2.lab.test"]}}, "the resolved address 'db2.lab.test'"),
    ],
)
def test_a_scope_the_gate_refuses_whole_is_refused(sc, expected):
    with pytest.raises(plan.PlanError, match="the gate refuses every call against this scope") as err:
        plain({"targets": ["a.lab.test"], **sc})
    assert expected in str(err.value)


def test_targets_the_gate_never_accepts_as_one_host_are_skipped():
    out = plain({"targets": ["a_b.lab.test", "a.lab.test..", "127.0.0.999", "ok.lab.test"]})
    assert [c["target"] for c in out["candidates"]] == ["ok.lab.test"]
    assert out["skipped"] == [
        {"entry": "127.0.0.999", "why": "not a host name, an IP address or a range"},
        {"entry": "a.lab.test..", "why": "not a single host the gate accepts"},
        {"entry": "a_b.lab.test", "why": "not a single host the gate accepts"},
    ]


@needs_opa
def test_a_fifo_at_the_plan_path_is_refused_without_hanging(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path, _ = plan.write(doc)
    path.unlink()
    os.mkfifo(path, 0o600)
    with no_hang(), pytest.raises(plan.PlanError, match="not a regular file"):
        plan.write(doc)




@needs_opa
@pytest.mark.parametrize(
    ("target", "changes"),
    [
        ("127.0.0.5", {"excluded": ["127.0.0.0/30"], "resolved": {"127.0.0.0/30": ["127.0.0.5"]}}),
        ("127.1.1.5", {"excluded": ["127.0.0.0/30"], "resolved": {"127.0.0.0/30": ["127.1.1.5"]}}),
        ("127.0.0.1", {"excluded": ["127.0.0.2"], "resolved": {"::ffff:127.0.0.2": ["127.0.0.1"]}}),
        ("127.20.0.7", {"excluded": ["db.lab.test"], "resolved": {"DB.lab.test.": ["127.20.0.7"]}}),
        ("127.20.0.7", {"excluded": ["db.lab.test"], "resolved": {"db.lab.test": ["127.20.0.0/29"]}}),
        ("127.20.0.7", {"excluded": ["::ffff:127.20.0.0/120"]}),
        ("127.20.0.7", {"excluded": ["64:ff9b::7f14:0/120"]}),
        ("127.20.0.7", {"flagged_decoys": ["127.20.0.7"]}),
        ("127.20.0.8", {"excluded": ["127.20.0.5/30"]}),
        ("127.20.0.9", {"excluded": ["127.20.0.5/30"]}),
        ("a.lab.test", {"excluded": ["A.LAB.TEST."]}),
        ("a.lab.test", {}),
    ],
)
def test_the_planner_proposes_a_target_exactly_when_the_gate_allows_it(target, changes):
    from knight import gate

    sc = yaml.safe_load(EXAMPLE.read_text())["scope"]
    sc.update(targets=[target], limits={"requests_per_second_per_target": 5}, **changes)
    proposed = bool(plain(sc)["candidates"])
    verified = copy.deepcopy(sc)
    verified["authorization"]["signature_verified"] = True
    call = {"engagement": "lab-001", "run_id": "r", "lane": "scout", "tool": "nmap", "target": target, "inputs": {"port_profile": "top100"}}
    decision = gate.ask(call, verified)
    assert proposed == decision.allow, decision.reasons


@needs_opa
def test_a_plans_path_that_is_a_file_is_a_refusal(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    folder = records.plans_dir("lab-001")
    paths.private_dir(folder.parent)
    folder.write_text("not a folder")
    with pytest.raises(plan.PlanError, match="cannot open"):
        plan.write(doc)


# --- the gate preflight and calls for the runner -------------------------------------


@needs_opa
def test_every_plan_names_the_gate_that_approved_its_candidates(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    # It names the OPA binary that ran the gate too: its version, its platform and its SHA-256 (src/knight/opa.py).
    assert sorted(doc["recorded"]["gate_preflight"]) == ["candidates_allowed", "needs_signature", "opa", "policy_sha256"]
    found = plan.opa.verified()
    assert doc["recorded"]["gate_preflight"] == {"policy_sha256": plan.policy_sha256(), "candidates_allowed": 1, "needs_signature": [],
                                                 "opa": {"version": plan.opa.VERSION, "platform": found.platform, "sha256": found.sha256}}
    assert "gate_preflight" not in plan._body(doc)  # it records who checked, not part of the decision
    assert plan.check(doc, keys[1]) == []


def test_a_gate_that_refuses_a_candidate_stops_planning(home, tmp_path, keys, monkeypatch):
    from knight import gate

    monkeypatch.setattr(plan.gate, "ask", lambda call, verified, **k: gate.Decision(False, ["a rule the planner does not know"]))
    with pytest.raises(plan.PlanError, match=f"the gate refuses candidate scout/naabu/top100/{TARGET}, so the planner and the gate disagree and no plan is made: a rule the planner does not know"):
        plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert not records.plans_dir("lab-001").exists()


def test_a_gate_that_cannot_be_asked_stops_planning(home, tmp_path, keys, monkeypatch):
    def no_opa(call, verified, **k):
        raise scope.ScopeError("Open Policy Agent (`opa`) is not on PATH")

    monkeypatch.setattr(plan.gate, "ask", no_opa)
    with pytest.raises(plan.PlanError, match="the gate could not be asked about"):
        plan.make("lab-001", signed(tmp_path, keys), keys[1])


@needs_opa
def test_an_infrastructure_gate_answer_stops_planning_and_drops_no_advisor_candidate(home, tmp_path, keys, monkeypatch):
    # An opa that cannot answer at all said "refuse" for an advisor's candidate, so the planner dropped a
    # candidate the gate never judged and planned on without it. It stops planning now, for every candidate alike.
    from test_gate import EXITS_1, fake_opa

    path = signed(tmp_path, keys)
    doc = plan.make("lab-001", path, keys[1])
    for n, c in enumerate(doc["candidates"]):
        c["origin"], c["proposal"] = "advisor", n + 1
    fake_opa(monkeypatch, tmp_path, EXITS_1)
    dropped: list = []
    with pytest.raises(plan.PlanError, match="the gate could not be asked about"):
        plan.preflight(doc, scope.verify(path, keys[1]), refused_advisor=dropped)
    assert dropped == []


def unanswered_calls(monkeypatch, healthy=True):
    """gate._evaluate gives no answer ("x") for every candidate; the health question is the real one, or, with healthy
    False, gets no answer either, so the gate is down."""
    real = gate._evaluate

    def evaluate(command, root, call, verified_scope, catalog=None):
        if call is not gate.HEALTH_CALL or not healthy:
            raise gate._NoAnswer("x")
        return real(command, root, call, verified_scope, catalog)

    monkeypatch.setattr(gate, "_evaluate", evaluate)


def advised(doc: dict) -> dict:
    """`doc` with every candidate put forward by the advisor, so a refusal drops it instead of stopping the plan."""
    out = copy.deepcopy(doc)
    for n, c in enumerate(out["candidates"]):
        c["origin"], c["proposal"] = "advisor", n + 1
    return out


@needs_opa
@pytest.mark.parametrize("gate_state", ["answered", "no answer"])
def test_the_preflight_refuses_a_decoy_candidate_as_a_decoy_whether_or_not_the_gate_answers(home, tmp_path, keys, monkeypatch, gate_state):
    # Fail-open D3 at plan.py's ask: a decoy candidate the gate gave no answer about was dropped with the bare
    # no-answer reason. It is refused in the answered gate's decoy words now, as long as the gate itself answers its
    # health question. The "no answer" case failed before the fix; the "answered" one is a control.
    path = signed(tmp_path, keys)
    doc = plan.make("lab-001", path, keys[1])
    verified = scope.verify(path, keys[1])
    verified["flagged_decoys"], verified["resolved"] = [TARGET], {TARGET: []}
    if gate_state != "answered":
        unanswered_calls(monkeypatch)
    words = f'target "{TARGET}" is flagged as a decoy, lane stops'
    dropped: list = []
    plan.preflight(advised(doc), verified, refused_advisor=dropped)
    assert dropped == [{"n": n + 1, "key": c["key"], "reasons": [words]} for n, c in enumerate(doc["candidates"])]
    with pytest.raises(plan.PlanError, match=re.escape(f"the planner and the gate disagree and no plan is made: {words}")):
        plan.preflight(doc, verified)


@needs_opa
@pytest.mark.parametrize("decoys", [["decoy.lab.test"], [TARGET]])
def test_the_preflight_stops_planning_on_a_down_gate_decoy_or_not(home, tmp_path, keys, monkeypatch, decoys):
    # A down gate judged nothing, so no candidate is dropped and planning stops, with the down sentence. A
    # decoy candidate on a down gate was dropped in the decoy words, so a plan of only such advisor candidates was
    # made while the gate was down. The decoy case failed before that fix; the other is a control that passed before it.
    path = signed(tmp_path, keys)
    doc = plan.make("lab-001", path, keys[1])
    verified = scope.verify(path, keys[1])
    verified["flagged_decoys"] = decoys
    unanswered_calls(monkeypatch, healthy=False)
    dropped: list = []
    for shown, kept in ((advised(doc), dropped), (doc, None)):
        with pytest.raises(plan.PlanError, match="the gate could not be asked about .*Knight's own gate is down"):
            plan.preflight(shown, verified, refused_advisor=kept)
    assert dropped == []


def test_the_preflight_asks_with_the_candidate_exactly(home, tmp_path, keys, monkeypatch):
    from knight import gate

    asked = []
    monkeypatch.setattr(plan.gate, "ask", lambda call, verified, **k: asked.append((call, verified["authorization"].get("signature_verified"))) or gate.Decision(True, []))
    plan.make("lab-001", signed(tmp_path, keys), keys[1])
    exec_sha256 = binding.exec_sha256("scout", "naabu", None, {"port_profile": "top100"})
    assert asked == [({"engagement": "lab-001", "run_id": "plan-preflight", "lane": "scout", "tool": "naabu", "target": TARGET, "inputs": {"port_profile": "top100"}, "planned": True, "exec_sha256": exec_sha256, "daemon": "lanes"}, True)]


@needs_opa
def test_plan_asks_the_gate_with_the_scopes_web_daemon(home, tmp_path, keys, monkeypatch, capsys):
    # The preflight and knight gate check hand the gate the daemon the signed scope plans for each
    # call's lane, as the run loop's first ask does, so a plan and a check read as the run will. Failed before the
    # change: no ask named a daemon, and knight gate check passed a caller's own value through.
    scan("top100")
    seen = []
    real = gate.ask
    monkeypatch.setattr(gate, "ask", lambda call, sc, *a, **k: seen.append((call["lane"], call.get("daemon"))) or real(call, sc, *a, **k))
    plan.make("lab-001", signed(tmp_path, keys, web_daemon="knight-net"), keys[1])
    assert ("web", "knight-net") in seen and all(daemon == ("knight-net" if lane == "web" else "lanes") for lane, daemon in seen)
    seen.clear()
    plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert ("web", "lanes") in seen and all(daemon == "lanes" for _, daemon in seen)
    call = tmp_path / "call.json"
    inputs = {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}
    call.write_text(json.dumps({"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "zap", "profile": "baseline", "target": TARGET, "inputs": inputs, "daemon": "knight-re"}))
    seen.clear()
    assert cli.main(["gate", "check", "--scope", str(signed(tmp_path, keys, web_daemon="knight-net")), "--pub", str(keys[1]), "--call", str(call)]) == 0
    assert cli.main(["gate", "check", "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1]), "--call", str(call)]) == 0
    assert seen == [("web", "knight-net"), ("web", "lanes")]
    # The check under the knight-net scope names the daemon it does not check after its allow, as the dry runs do.
    assert capsys.readouterr().out.splitlines()[-3:] == ["allow", cli.DRY_NET_UNCHECKED, "allow"]


def test_a_gate_opa_that_cannot_be_named_stops_the_plan(home, tmp_path, keys, monkeypatch):
    # The preflight names the OPA that answered; when opa.identity cannot, no plan is made and the reason says why.
    from knight import gate

    def unnamed():
        raise plan.opa.OpaError("no OPA 1.22.0 is installed; run knight opa install")

    monkeypatch.setattr(plan.gate, "ask", lambda call, verified, **k: gate.Decision(True, []))
    monkeypatch.setattr(plan.opa, "identity", unnamed)
    with pytest.raises(plan.PlanError, match="the gate's OPA cannot be named: no OPA 1.22.0 is installed"):
        plan.make("lab-001", signed(tmp_path, keys), keys[1])

def test_the_policy_hash_changes_with_the_policy(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "policy").mkdir(parents=True)
    (root / "catalog").mkdir()
    (root / "profiles").mkdir()
    (root / "policy" / "gate.rego").write_text("package a")
    (root / "catalog" / "tools.yaml").write_text("a: 1")
    monkeypatch.setattr(plan, "repo_root", lambda: root)
    first = plan.policy_sha256()
    (root / "catalog" / "tools.yaml").write_text("a: 2")
    assert plan.policy_sha256() != first


@needs_opa
def test_calls_out_writes_ranked_calls_the_runner_takes_in_order(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys, targets=["b.lab.test", "a.lab.test"])
    out = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(out), "--run-id", "r9"]) == 0
    calls = json.loads(out.read_text())
    assert [(c["target"], c["rank"], c["run_id"]) for c in calls] == [("a.lab.test", 1, "r9"), ("b.lab.test", 2, "r9")]
    assert "calls: " in capsys.readouterr().out


@pytest.mark.parametrize("argv", [["--calls-out", "x.json"], ["--run-id", "r1"]])
def test_calls_out_and_run_id_go_together(home, tmp_path, keys, capsys, argv):
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), *argv]) == 2
    assert "go together" in capsys.readouterr().err


@needs_opa
def test_a_bad_run_id_is_refused(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    for bad in ("..", "a/b", ""):
        with pytest.raises(plan.PlanError, match="run id"):
            plan.calls(doc, bad)


def test_a_halted_engagement_is_named_as_the_reason_not_planned(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    audit.halt("lab-001", "drill", "operator-1")
    with pytest.raises(plan.PlanError, match="engagement 'lab-001' is halted; resume it before planning"):
        plan.make("lab-001", path, keys[1])


def test_a_halted_scope_is_named_as_the_reason(home, tmp_path, keys):
    with pytest.raises(plan.PlanError, match="is halted"):
        plan.make("lab-001", signed(tmp_path, keys, halted=True), keys[1])


def test_outside_the_window_is_named_as_the_reason(home, tmp_path, keys):
    path = signed(tmp_path, keys, window={"start": "2020-01-01T00:00:00Z", "end": "2020-12-31T23:59:59Z"})
    with pytest.raises(plan.PlanError, match="outside the signed window 2020-01-01T00:00:00Z to 2020-12-31T23:59:59Z"):
        plan.make("lab-001", path, keys[1])


def test_the_policy_hash_covers_only_the_rule_files_the_gate_loads(tmp_path, monkeypatch):
    # The hash covered every json, yaml and rego file under catalog/, though the gate loads only gate.RULE_FILES,
    # so a planted file changed the recorded hash of rules that never ran.
    root = tmp_path / "root"
    (root / "policy").mkdir(parents=True)
    (root / "catalog" / "more").mkdir(parents=True)
    (root / "profiles").mkdir()
    (root / "policy" / "gate.rego").write_text("package a")
    (root / "catalog" / "tools.yaml").write_text("a: 1")
    monkeypatch.setattr(plan, "repo_root", lambda: root)
    first = plan.policy_sha256()
    (root / "catalog" / "zz.rego").write_text("package knight.gate\n")
    (root / "catalog" / "more" / "extra.json").write_text("{}")
    assert plan.policy_sha256() == first
    (root / "catalog" / "tools.yaml").write_text("a: 2")
    assert plan.policy_sha256() != first


@pytest.mark.parametrize("where", ["exists", "nofolder", "folder"])
def test_calls_out_is_checked_before_planning(home, tmp_path, keys, capsys, where):
    path = signed(tmp_path, keys)
    target = {"exists": tmp_path / "scope.yaml", "nofolder": tmp_path / "missing" / "c.json", "folder": tmp_path}[where]
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(target), "--run-id", "r1"]) == 2
    assert "must be a new file in an existing folder" in capsys.readouterr().err
    assert not records.plans_dir("lab-001").exists()


def test_a_bad_run_id_for_calls_out_is_refused_before_planning(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(tmp_path / "c.json"), "--run-id", ".."]) == 2
    assert not records.plans_dir("lab-001").exists()


@needs_opa
def test_a_calls_out_file_that_appears_meanwhile_is_a_refusal(home, tmp_path, keys, capsys, monkeypatch):
    path = signed(tmp_path, keys)
    out = tmp_path / "c.json"
    real = plan.make

    def make_then_race(*a, **k):
        doc = real(*a, **k)
        out.write_text("someone else's")
        return doc

    monkeypatch.setattr(plan, "make", make_then_race)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(out), "--run-id", "r1"]) == 2
    assert out.read_text() == "someone else's"


def test_an_unreadable_window_is_a_refusal(home, tmp_path, keys, monkeypatch):
    path = signed(tmp_path, keys)
    real = scope.verify
    monkeypatch.setattr(plan.scope, "verify", lambda p, k, **kw: dict(real(p, k, **kw), window={"start": "soon"}))
    with pytest.raises(plan.PlanError, match="the scope window cannot be read"):
        plan.make("lab-001", path, keys[1])


# --- what planted faults showed ---------------------------------------------


@needs_opa
def test_the_preflight_counts_every_candidate(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys, targets=["a.lab.test", "b.lab.test", "c.lab.test"]), keys[1])
    assert doc["recorded"]["gate_preflight"]["candidates_allowed"] == 3


def test_the_policy_hash_names_each_rule_file_with_its_bytes(tmp_path, monkeypatch):
    # Each file goes in as the length of its path, its path, the length of its bytes and its bytes, each length eight
    # bytes big-endian, the rule files and the profile files merged and sorted by path, so a moved or renamed file
    # changes the hash. The oldest plans hashed the rule files alone, and plans recorded before the
    # lengths, each path and its bytes between zero bytes; they keep that value, and nothing compares it.
    root = tmp_path / "root"
    (root / "policy").mkdir(parents=True)
    (root / "catalog").mkdir()
    (root / "profiles" / "scout").mkdir(parents=True)
    (root / "policy" / "gate.rego").write_text("package a")
    (root / "catalog" / "tools.yaml").write_text("x: 1")
    (root / "profiles" / "scout" / "nmap.yaml").write_text("lane: scout")
    monkeypatch.setattr(plan, "repo_root", lambda: root)
    body = (b"\0\0\0\0\0\0\0\x12catalog/tools.yaml\0\0\0\0\0\0\0\x04x: 1"
            b"\0\0\0\0\0\0\0\x10policy/gate.rego\0\0\0\0\0\0\0\x09package a"
            b"\0\0\0\0\0\0\0\x18profiles/scout/nmap.yaml\0\0\0\0\0\0\0\x0blane: scout")
    expected = hashlib.sha256(body).hexdigest()
    assert plan.policy_sha256() == expected


# The plan names the profile files it was checked against too, since a profile decides what a call runs.


def policy_root(tmp_path, monkeypatch):
    root = tmp_path / "root"
    for rel, text in (("policy/gate.rego", "package a"), ("catalog/tools.yaml", "x: 1"), ("profiles/scout/nmap.yaml", "lane: scout")):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    monkeypatch.setattr(plan, "repo_root", lambda: root)
    return root


def test_the_policy_hash_changes_with_a_profile_file(tmp_path, monkeypatch):
    root = policy_root(tmp_path, monkeypatch)
    first = plan.policy_sha256()
    (root / "profiles" / "scout" / "nmap.yaml").write_text("lane: scout\n# edited")
    edited = plan.policy_sha256()
    (root / "profiles" / "web").mkdir()
    (root / "profiles" / "web" / "zap.baseline.yaml").write_text("lane: web")
    added = plan.policy_sha256()
    assert len({first, edited, added}) == 3
    (root / "profiles" / "web" / "zap.baseline.yaml").unlink()
    assert plan.policy_sha256() == edited
    # Only the yaml files are profiles; another file under the folder is no part of what a call runs.
    (root / "profiles" / "README.md").write_text("notes")
    (root / "profiles" / "scout" / "nmap.yaml.orig").write_text("old")
    assert plan.policy_sha256() == edited


def test_the_rule_and_profile_files_are_merged_by_path(tmp_path, monkeypatch):
    # One sort over both sets, so a rule file whose path sorts after profiles/ goes in after the profile files.
    root = policy_root(tmp_path, monkeypatch)
    (root / "rules").mkdir()
    (root / "rules" / "extra.rego").write_text("package b")
    monkeypatch.setattr(plan.gate, "RULE_FILES", (*plan.gate.RULE_FILES, "rules/extra.rego"))
    pairs = (("catalog/tools.yaml", b"x: 1"), ("policy/gate.rego", b"package a"), ("profiles/scout/nmap.yaml", b"lane: scout"), ("rules/extra.rego", b"package b"))
    body = b"".join(len(path).to_bytes(8, "big") + path.encode() + len(data).to_bytes(8, "big") + data for path, data in pairs)
    assert plan.policy_sha256() == hashlib.sha256(body).hexdigest()


def test_no_two_sets_of_profile_files_give_the_same_policy_hash(tmp_path, monkeypatch):
    # Each path and its bytes went in between zero bytes, with no lengths, so a profile file nothing parses could carry
    # a record boundary: these two states hashed the same while their nmap.yaml, the profile a call runs, differ.
    root = policy_root(tmp_path, monkeypatch)
    scout = root / "profiles" / "scout"
    name, later = b"profiles/scout/nmap.yaml", b"profiles/scout/nmap.z.yaml"
    first, second = b"lane: scout", b"lane: scout\n# another profile"
    (scout / "nmap.a.yaml").write_bytes(b"J\0" + name + b"\0" + second + b"\0" + later + b"\0X")
    (scout / "nmap.yaml").write_bytes(first)
    one = plan.policy_sha256()
    (scout / "nmap.a.yaml").write_bytes(b"J")
    (scout / "nmap.yaml").write_bytes(second)
    (scout / "nmap.z.yaml").write_bytes(b"X\0" + name + b"\0" + first)
    assert plan.policy_sha256() != one


@pytest.mark.parametrize("name", ["nmap.yaml", "notes.txt"])
def test_an_entry_under_profiles_that_is_no_folder_or_file_is_a_plan_error(tmp_path, monkeypatch, name):
    # A named pipe was left out of the hash, whatever its name, while profile.read opened it and read whatever was
    # written into it, so the hash could name a set of profiles other than the one a call ran.
    root = policy_root(tmp_path, monkeypatch)
    (root / "profiles" / "scout" / name).unlink(missing_ok=True)
    os.mkfifo(root / "profiles" / "scout" / name, 0o600)
    message = f"an entry at profiles/scout/{name} in {root} that is neither a folder nor a regular file; the policy hash reads only those under profiles"
    with pytest.raises(plan.PlanError, match=f"^{re.escape(message)}$"):
        plan.policy_sha256()


def test_a_missing_profiles_folder_is_a_plan_error(tmp_path, monkeypatch):
    root = policy_root(tmp_path, monkeypatch)
    # The whole message, since the test's own folder name holds the word profiles.
    message = f"cannot read the profiles folder profiles in {root}: it is missing or not a folder"
    shutil.rmtree(root / "profiles")
    with pytest.raises(plan.PlanError, match=f"^{re.escape(message)}$"):
        plan.policy_sha256()
    (root / "profiles").write_text("not a folder")
    with pytest.raises(plan.PlanError, match=f"^{re.escape(message)}$"):
        plan.policy_sha256()


@pytest.mark.parametrize("dangling", [False, True], ids=["to-a-file", "dangling"])
@pytest.mark.parametrize("link", ["profiles/scout/nmap.yaml", "profiles/scout", "profiles", "profiles/scout/notes.txt"])
def test_a_symbolic_link_under_profiles_is_a_plan_error(tmp_path, monkeypatch, link, dangling):
    # A link could hash bytes from outside the profiles folder, or hide a profile the folder never held; a link to
    # nothing is refused too, rather than read as no file.
    root = policy_root(tmp_path, monkeypatch)
    real = tmp_path / "elsewhere"
    if (root / link).exists():
        shutil.move(root / link, real)
    else:
        real.write_text("x")
    (root / link).symlink_to(real)
    if dangling and real.is_dir():
        shutil.rmtree(real)
    elif dangling:
        real.unlink()
    with pytest.raises(plan.PlanError, match=rf"symbolic link.*{link}"):
        plan.policy_sha256()


@pytest.mark.parametrize("name", ["naabu.YAML", "naabu.Yaml"])
def test_a_profile_file_with_a_case_variant_yaml_suffix_is_a_plan_error(tmp_path, monkeypatch, name):
    # On a case-insensitive disk profile.read opens profiles/scout/naabu.YAML for naabu.yaml, so a file the hash
    # skipped by its suffix could still decide what a call runs.
    root = policy_root(tmp_path, monkeypatch)
    (root / "profiles" / "scout" / name).write_text("lane: scout")
    with pytest.raises(plan.PlanError, match=rf"profiles/scout/{name} in .*suffix"):
        plan.policy_sha256()


def test_a_missing_rule_file_is_a_plan_error_that_names_it(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "policy").mkdir(parents=True)
    (root / "policy" / "gate.rego").write_text("package a")
    monkeypatch.setattr(plan, "repo_root", lambda: root)
    with pytest.raises(plan.PlanError, match="catalog/tools.yaml"):
        plan.policy_sha256()


@needs_opa
def test_newer_lists_exactly_the_entries_after_the_head_with_halt_reasons(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    scan("top1000")
    audit.halt("lab-001", "client asked to pause", "operator-1")
    audit.append("lab-001", "note", {})
    assert plan.against_chain(doc)["newer"] == [
        f"entry 2: call done scout nmap {TARGET}",
        "entry 3: halt client asked to pause",
        "entry 4: note",
    ]


@needs_opa
def test_written_calls_carry_the_candidate_inputs(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    calls = plan.calls(doc, "r1")
    assert [c["inputs"] for c in calls] == [{"port_profile": "top1000"}, {"scheme": "http", "port": 3000, "max_pages": 50}]
    # The crawl names its catalog profile, which the gate and the claim both read; the scout tools have none.
    assert ["profile" in c for c in calls] == [False, True] and calls[1]["profile"] == "fetch"


@pytest.mark.parametrize("extra", [["--calls-out", "c.json"], ["--run-id", "r1"]])
def test_check_refuses_calls_out_and_run_id(home, capsys, extra):
    assert cli.main(["plan", "--check", "p.json", "--pub", "k", *extra]) == 2
    assert "give only --pub with it" in capsys.readouterr().err


@needs_opa
def test_a_plan_from_another_rule_set_says_so(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    old = dict(doc, rules="scout-1")
    problems = plan.check(old, keys[1])
    assert "rules differs when recomputed" in problems
    assert "the plan was made with rule set 'scout-1' and this version runs 'web-1'; make a new plan" in problems


@needs_opa
def test_the_plan_printout_names_the_ports_a_service_scan_will_scan(home, tmp_path, keys, capsys):
    sweep("top100", ports=(8080, 3000))
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    assert f"scout/nmap/listed/{TARGET}  ports 3000,8080" in capsys.readouterr().out


# --- What the plan writer, the key check and the reader each refuse -----------------
# Each test below kills a change to the sealed plan code that every earlier test let through.


def passphrase_custody(home) -> None:
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "passphrase"\n')


@needs_opa
@pytest.mark.parametrize("left", ["another hash", "header relabeled", "grown by a byte", "same length, not a seal"])
def test_a_file_that_is_not_this_plans_seal_is_refused_even_when_it_is_as_long(home, tmp_path, keys, monkeypatch, left):
    # The writer judges a file at the plan's name by the chain's hash first, then by its clear header and its length.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    if left == "another hash":
        # A genuine seal of this plan, but the chain's entry for the file holds another plaintext's hash.
        path, _ = plan.write(doc)
        audit.append("lab-001", decision.PLAN, {"sha256": "0" * 64, "file": path.name, "file_sha256": "f" * 64})
    else:
        path = written(doc)
        blob = path.read_bytes()
        path.write_bytes({"header relabeled": _relabel_engagement(blob), "grown by a byte": blob + b"x",
                          "same length, not a seal": b"\0" * len(blob)}[left])
    no_unwrap(monkeypatch)
    with pytest.raises(plan.PlanError) as refused:
        plan.write(doc)
    assert str(refused.value) == f"{path} exists and holds something other than this plan"


@needs_opa
@pytest.mark.parametrize("swap", ["symlink", "fifo"])
def test_a_plan_file_swapped_after_the_check_is_not_followed_or_waited_for(home, tmp_path, keys, monkeypatch, swap):
    # The name is checked, then opened: a link or a pipe swapped in between is refused, never read through or waited on.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path = written(doc)
    blob = path.read_bytes()
    real = records._plan_hashes

    def swapped(entries, name):
        found = real(entries, name)
        path.unlink()
        if swap == "symlink":
            copy = tmp_path / "copy.plan"
            copy.write_bytes(blob)
            path.symlink_to(copy)
        else:
            os.mkfifo(path, 0o600)
        return found

    monkeypatch.setattr(records, "_plan_hashes", swapped)
    with no_hang(), pytest.raises(plan.PlanError) as refused:
        plan.write(doc)
    assert str(refused.value) == (f"{path} is a symbolic link or cannot be read; refused" if swap == "symlink"
                                  else f"{path} is not a regular file; refused")


@needs_opa
def test_a_write_cut_short_whose_temporary_file_cannot_be_removed_blocks_nothing(home, tmp_path, keys, monkeypatch):
    # A temporary file left behind takes a name no plan file takes, and a retry writes under a fresh one; a removal
    # that fails never hides why the write stopped.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    folder = records.plans_dir("lab-001")
    name = records._plan_name(doc)

    def cut(fd):
        raise KeyboardInterrupt()

    def stuck(*args, **kwargs):
        raise OSError(errno.EIO, "cannot remove")

    with monkeypatch.context() as m:
        m.setattr(paths, "flush", cut)
        m.setattr(os, "unlink", stuck)
        with pytest.raises(KeyboardInterrupt):
            plan.write(doc)
    (left,) = folder.iterdir()
    assert left.name.startswith(".") and not left.name.endswith(".plan") and left.name != name
    assert written(doc) == folder / name
    assert records.read_plan(folder / name) == doc


@needs_opa
def test_a_file_already_at_the_temporary_name_is_not_written_over(home, tmp_path, keys, monkeypatch):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    folder = records.plans_dir("lab-001")
    name = records._plan_name(doc)
    monkeypatch.setattr(records.secrets, "token_hex", lambda n: "ab" * n)
    folder.mkdir(mode=0o700)
    theirs = folder / f".{name.removesuffix('.plan')}.{'ab' * 8}.part"
    theirs.write_bytes(b"THEIRS")
    with pytest.raises(plan.PlanError):
        plan.write(doc)
    assert theirs.read_bytes() == b"THEIRS" and not (folder / name).exists()


def test_plan_key_names_a_chain_lock_that_runs_out(home, monkeypatch):
    def busy(engagement):
        raise audit.LockTimeout("the chain was still locked")

    monkeypatch.setattr(audit, "entries", busy)
    with pytest.raises(records.RecordError) as refused:
        records.plan_key("lab-001", {"engagement": "lab-001"})
    assert str(refused.value) == "audit chain for 'lab-001' cannot be read: the chain was still locked"


@pytest.mark.parametrize("failure", [audit.AuditError("the chain is busy"), keystore.KeystoreError("no card")])
def test_plan_key_turns_what_ensure_raises_into_one_refusal(home, monkeypatch, failure):
    def ensure(engagement, *, scope):
        raise failure

    monkeypatch.setattr(keystore, "ensure", ensure)
    with pytest.raises(records.RecordError) as refused:
        records.plan_key("lab-001", {"engagement": "lab-001"})
    assert str(refused.value) == f"nothing can be sealed for engagement 'lab-001': {failure}"


def test_plan_key_for_a_scope_of_another_engagement_names_that_scope_not_the_missing_key(home):
    passphrase_custody(home)
    with pytest.raises(records.RecordError, match="its verified scope is for 'lab-002'"):
        records.plan_key("lab-001", {"engagement": "lab-002"})


def test_plan_key_for_an_unmigrated_engagement_gives_the_migrate_command_under_passphrase_custody(home):
    passphrase_custody(home)
    folder = records.home() / "runs" / "r1"
    folder.mkdir(parents=True)
    (folder / "old.json").write_bytes(b"{}")
    audit.append("lab-009", "call", {"status": "done", "run_id": "r1", "target": "h", "evidence_sha256": None,
                                     "record": "old.json", "record_sha256": "0" * 64})
    with pytest.raises(records.RecordError) as refused:
        records.plan_key("lab-009", {"engagement": "lab-009"})
    assert records.migrate_refusal("lab-009") in str(refused.value)
    assert "never while planning" not in str(refused.value)


def test_a_plan_outside_its_window_makes_no_key(home, tmp_path, keys):
    path = signed(tmp_path, keys, window={"start": "2020-01-01T00:00:00Z", "end": "2020-12-31T23:59:59Z"})
    with pytest.raises(plan.PlanError, match="outside the signed window"):
        plan.make("lab-001", path, keys[1])
    assert audit.read("lab-001") == []
    assert not records.engagement_dir("lab-001").exists()


@pytest.mark.parametrize("bad", ["not a hash", "UPPER"])
def test_a_plan_entry_with_a_malformed_hash_names_nothing(home, tmp_path, capsys, bad):
    card = sealed.key("lab-001")
    path = tmp_path / "x.plan"
    path.write_bytes(records._seal(card, records.PLAN, b"{}"))
    sha = hashlib.sha256(b"{}").hexdigest()
    audit.append("lab-001", decision.PLAN, {"sha256": "0" * 64, "file": path.name,
                                            "file_sha256": sha.upper() if bad == "UPPER" else bad})
    assert refused_line(capsys, path) == (f"refuse: {path} does not open: no plan entry in lab-001's chain names this "
                                          "file; it was never recorded, or was renamed")


@needs_opa
def test_an_entry_of_another_kind_that_names_the_file_does_not_name_a_plan(home, tmp_path, keys, capsys):
    # Only a `plan` entry vouches for a plan file: another kind of entry with the same fields opens nothing and keeps
    # nothing, whatever hash it holds.
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path, _ = plan.write(doc)
    audit.append("lab-001", "note", {"file": path.name, "file_sha256": hashlib.sha256(records.plan_bytes(doc)).hexdigest()})
    assert refused_line(capsys, path) == (f"refuse: {path} does not open: no plan entry in lab-001's chain names this "
                                          "file; it was never recorded, or was renamed")
    with pytest.raises(plan.PlanError, match="no plan entry in lab-001's chain names it"):
        plan.write(doc)


@pytest.mark.parametrize("gone", ["chain", "marker"])
@needs_opa
def test_a_closed_engagement_is_closed_with_only_one_of_its_two_marks(home, tmp_path, keys, capsys, gone):
    # Close leaves a closed marker and an engagement_closed entry; either one alone still refuses the plan as closed.
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    kept = tmp_path / "kept" / record.name
    kept.parent.mkdir()
    shutil.copy(record, kept)
    audit.halt("lab-001", "closing", "tester")
    assert cli.main(["engagement", "close", "lab-001", "--scope", str(tmp_path / "scope.yaml"), "--key", str(keys[0]),
                     "--pub", str(keys[1])]) == 0
    capsys.readouterr()
    (audit.chain_path("lab-001") if gone == "chain" else audit.closed_path("lab-001")).unlink()
    records.forget()
    assert refused_line(capsys, kept) == "refuse: engagement lab-001 is closed; its plans cannot be read"


def test_a_plan_whose_custody_cannot_be_read_says_unknown_custody(home, tmp_path, capsys, monkeypatch):
    path = named(tmp_path / "x.plan", records.PLAN, b"{}")
    records.forget()

    def unwrapped(engagement, custody):
        raise keystore.KeystoreError("no way")

    def gone(*args):
        raise keystore.KeystoreError("custody unknown")

    monkeypatch.setattr(keystore, "unwrapped", unwrapped)
    monkeypatch.setattr(keystore, "custody_of", gone)
    assert refused_line(capsys, path).startswith("refuse: the plan for lab-001 is sealed and its key is not available "
                                                 "here (unknown custody): ")


def test_a_sealed_plan_nested_past_the_parser_is_refused_in_one_line(home, tmp_path, capsys):
    path = named(tmp_path / "x.plan", records.PLAN, b"[" * 100000)
    assert refused_line(capsys, path).startswith(f"refuse: cannot read plan {path}: ")


def test_a_sealed_plan_nested_past_the_cap_is_refused_by_the_cap_on_any_interpreter(home, tmp_path, capsys):
    # Balanced, so it is valid JSON that every interpreter parses at 500 deep; only the reader's cap refuses it.
    path = named(tmp_path / "x.plan", records.PLAN, b"[" * 500 + b"]" * 500)
    line = refused_line(capsys, path)
    assert line.startswith(f"refuse: cannot read plan {path}: ")
    assert f"nests deeper than {records.MAX_JSON_DEPTH} levels" in line


@pytest.mark.parametrize("what", ["directory", "fifo"])
def test_a_refused_plan_path_leaves_no_descriptor_open(home, tmp_path, capsys, monkeypatch, what):
    path = tmp_path / "x.plan"
    path.mkdir() if what == "directory" else os.mkfifo(path, 0o600)
    opened = []
    real = os.open

    def spy(p, *args, **kwargs):
        fd = real(p, *args, **kwargs)
        if str(p) == str(path):
            opened.append(fd)
        return fd

    with monkeypatch.context() as m:
        m.setattr(os, "open", spy)
        with no_hang():
            refused_line(capsys, path)
    assert opened
    for fd in opened:
        with pytest.raises(OSError):
            os.fstat(fd)


@needs_opa
def test_the_plan_file_is_whole_on_disk_when_it_is_flushed_whatever_the_buffer_size(home, tmp_path, keys, monkeypatch):
    # A buffer larger than the plan holds the whole write; the writer empties it itself before it asks the disk to
    # flush the file.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    seen = []
    real_fdopen, real_flush = os.fdopen, paths.flush
    monkeypatch.setattr(os, "fdopen", lambda fd, mode="r", *a, **k: real_fdopen(fd, mode, 1 << 20))

    def flush(fd):
        seen.append(os.fstat(fd).st_size)
        real_flush(fd)

    monkeypatch.setattr(paths, "flush", flush)
    path, _ = plan.write(doc)
    assert seen[0] == path.stat().st_size > 0


def test_a_plan_made_while_its_chain_is_still_absent_is_headless_and_empty(home, tmp_path, keys, monkeypatch):
    # plan_key makes the chain's first entry before the plan reads it, so only a race leaves no chain here.
    monkeypatch.setattr(records, "plan_key", lambda engagement, verified: [])
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    recorded = doc["recorded"]
    assert recorded["chain_head"] is None
    assert recorded["graph"] == {"nodes": [], "edges": []} and recorded["done"] == [] and recorded["failed"] == []
    assert audit.read("lab-001") == []


@needs_opa
def test_plan_check_says_when_the_chain_went_away_while_the_plan_was_checked(home, tmp_path, keys, capsys, monkeypatch):
    scan("top100")
    record = planned_record(tmp_path, keys, capsys)
    monkeypatch.setattr(plan, "against_chain", lambda doc: None)
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    assert "note: the audit chain for this engagement went away while the plan was checked" in out
    assert "only against the plan's own hashes" in out and "match the audit chain" not in out


def test_a_missing_plan_file_is_refused_with_the_reason_in_one_line(home, tmp_path, capsys):
    path = tmp_path / "gone.plan"
    assert refused_line(capsys, path) == f"refuse: cannot read plan {path}: [Errno 2] No such file or directory: '{path}'"


def test_plan_key_for_a_closed_chain_without_a_key_gives_the_keystore_refusal_not_the_planning_line(home):
    # A closed engagement stays halted, so plan.make refuses it before plan_key ever sees it. Called directly, plan_key
    # leaves a chain with an engagement_closed entry and no key to keystore.ensure, whose refusal names a run.
    passphrase_custody(home)
    audit.append("lab-001", audit.CLOSED, {"closed_by": "tester"})
    with pytest.raises(records.RecordError) as refused:
        records.plan_key("lab-001", {"engagement": "lab-001"})
    assert str(refused.value) == ("nothing can be sealed for engagement 'lab-001': engagement lab-001 has no evidence "
                                  "key, and passphrase custody makes one only with the operator there, never inside a "
                                  f"run; run: {records.migrate_command('lab-001')}")
    assert [entry["kind"] for entry in audit.read("lab-001")] == [audit.CLOSED]


# --- A5: a closed marker that is a link to nowhere ------------------------------------------------------------------
# Failed first: _plan_closed asked closed_path(...).exists(), which follows a link, so with the marker
# a link to nowhere a recorded plan was read past the closed check.


def test_a_plan_of_an_engagement_whose_closed_marker_is_a_link_to_nowhere_is_refused_as_closed(home, tmp_path, capsys):
    path = named(tmp_path / "x.plan", records.PLAN, b"{}")
    marker = audit.closed_path("lab-001")
    marker.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(marker.parent / "nowhere", marker)
    records.forget()
    assert refused_line(capsys, path) == "refuse: engagement lab-001 is closed; its plans cannot be read"
    assert marker.is_symlink()


# --- The adversary-profile object (knight.actors) --------------------------------------
# An actor file is read strictly: a fixed set of keys, each value text of its own pattern, no repeated key, no tag, and
# nothing credential- or marker-shaped in its free text. Each test failed before: knight.actors did not exist.

ACTOR_FIXTURE = Path(__file__).parent / "fixtures" / "actors"


def _actor_text(**change):
    import yaml as _yaml

    doc = _yaml.safe_load((ACTOR_FIXTURE / "fixture-discovery.yaml").read_text(encoding="utf-8"))
    doc.update(change)
    return _yaml.safe_dump(doc, sort_keys=False).encode()


def test_an_actor_file_loads_with_its_hash_and_its_steps_in_order():
    from knight import actors

    doc, digest = actors.load("fixture-discovery", ACTOR_FIXTURE)
    raw = (ACTOR_FIXTURE / "fixture-discovery.yaml").read_bytes()
    assert digest == hashlib.sha256(raw).hexdigest()
    assert doc["id"] == "fixture-discovery" and [s["technique"] for s in doc["steps"]] == ["T1082", "T1033", "T1046"]
    assert doc["steps"][0]["test"] == "T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c" and "test" not in doc["steps"][1]
    assert doc["sources"] == [{"title": "Fixture source", "url": "https://example.test/fixture-plan", "date": "2026-12-12"}]
    # A plan records the id, the file's hash and the steps alone.
    assert actors.recorded(doc, digest) == {"id": "fixture-discovery", "sha256": digest, "steps": doc["steps"]}


@pytest.mark.parametrize("text, words", [
    (b"format: knight-actor/1\nformat: knight-actor/1\n", "repeats a key"),
    (b"format: !!str knight-actor/1\n", "a YAML tag"),
    (b"format: &f knight-actor/1\nid: *f\n", "anchor"),
    (b"<<: {format: knight-actor/1}\n", "merge key"),
    (_actor_text(format="knight-actor/2"), "format"),
    (_actor_text(id="Fixture"), "id"),
    (_actor_text(extra="x"), "keys"),
    (_actor_text(steps=[]), "steps"),
    (_actor_text(sources=[{"title": "x", "url": "http://example.test/", "date": "2026-12-12"}]), "url"),
    (_actor_text(sources=[{"title": "x", "url": "https://example.test/", "date": "12/12/2026"}]), "date"),
    (_actor_text(name="AKIAIOSFODNN7EXAMPLEKEYVALUE01234"), "name"),
    (_actor_text(name="see https://evil.test/x"), "name"),
    (_actor_text(steps=[{"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "seen"}]), "prediction"),
    (_actor_text(steps=[{"technique": "t1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted"}]), "technique"),
    (_actor_text(steps=[{"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted",
                         "test": "T1033/cccb070c-df86-4216-a5bc-9fb60c74e27c"}]), "test"),
    (_actor_text(steps=[{"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted",
                         "substitute": "T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c"}]), "substitute"),
    (_actor_text(steps=[{"technique": "T1033", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted",
                         "substitute": "T1082"}]), "substitute"),
    (_actor_text(steps=[{"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted",
                         "test": "T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c",
                         "substitute": "T1033/cccb070c-df86-4216-a5bc-9fb60c74e27c"}]), "both"),
    (_actor_text(steps=[{"technique": "T1082", "lane": "Emulate", "tool": "invoke-atomic", "prediction": "alerted"}]), "lane"),
    (_actor_text().replace(b"Fixture discovery micro-plan", "Fixture caf\u00e9".encode("utf-8")), "ASCII"),
    # A key that is not a scalar, and nesting past the format's depth, are refusals in fixed words.
    (b"? [a]\n: b\n", "not plain text"),
    (b"x: " + b"[" * 3000 + b"]" * 3000 + b"\n", "nests deeper"),
    (_actor_text(steps=[{"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted",
                         "account": "atomic"}]), "keys"),
])
def test_an_actor_file_out_of_its_form_is_refused_in_fixed_words(tmp_path, text, words):
    from knight import actors

    (tmp_path / "fixture-discovery.yaml").write_bytes(text)
    with pytest.raises(actors.ActorError) as refused:
        actors.load("fixture-discovery", tmp_path)
    assert words in str(refused.value)
    assert "AKIA" not in str(refused.value) and "evil" not in str(refused.value)


def test_an_actor_id_names_its_file_and_nothing_else(tmp_path):
    from knight import actors

    for bad in ("../x", "Fixture", "", "a" * 49, "x.yaml"):
        with pytest.raises(actors.ActorError):
            actors.load(bad, tmp_path)
    (tmp_path / "other.yaml").write_bytes((ACTOR_FIXTURE / "fixture-discovery.yaml").read_bytes())
    with pytest.raises(actors.ActorError, match="names id"):
        actors.load("other", tmp_path)


# --- knight-actor/2, a step stood in for by the assumed-breach start or a process check ---
# Format 2 is format 1 with two more substitutes, neither of them a call, and a list of techniques Knight never runs. A caller names the formats it reads, and one
# that names none reads format 1 alone. Each test failed before: load took no formats and knew one.


def _v2(tmp_path, *steps, fmt="knight-actor/2"):
    from knight import actors

    (tmp_path / "fixture-discovery.yaml").write_bytes(_actor_text(format=fmt, steps=list(steps)))
    return actors.load("fixture-discovery", tmp_path, formats=actors.FORMATS)[0]["steps"]


def _step_with(**more):
    return {"technique": "T1033", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted"} | more


def test_a_v2_actor_keeps_each_substitute_as_written():
    from knight import actors

    doc, digest = actors.load("fixture-substitutes", ACTOR_FIXTURE, formats=actors.FORMATS)
    assert doc["format"] == "knight-actor/2"
    assert [s.get("substitute") for s in doc["steps"]] == ["start_state", "process_check:helpdesk", EMU_TEST, None]
    assert doc["steps"][3]["test"] == EMU_TEST
    # What a plan would record is the steps and the techniques never run, and still no name and no source.
    assert actors.recorded(doc, digest) == {"id": "fixture-substitutes", "sha256": digest, "steps": doc["steps"], "not_run": doc["not_run"]}


# A technique Knight refuses by rule must not stop a whole profile and must not be left out unsaid,
# so format 2 lists it apart from the steps, with its reason, and prints it. `knight plan --emulate` prints it once a rule
# set plans format 2; `knight joust score --actor` prints it too.
def test_a_not_run_technique_is_printed_and_never_planned():
    from knight import actors
    from knight.rules import emulate_1

    doc, digest = actors.load("fixture-substitutes", ACTOR_FIXTURE, formats=actors.FORMATS)
    assert actors.not_run_lines(doc["not_run"]) == [
        "T1486      not_run       it would harm the host, its data, its service or its owner",
        "T1685      not_run       it would weaken or blind the defender's own controls",
        "T1572      not_run       it would open a remote control channel",
        "T1070.001  not_run       it would remove the traces a defender reads"]
    # An entry names no lane, tool or test, so no rule set could make a call of it, and emulate-1 takes no such actor.
    assert all(set(entry) == {"technique", "reason", "prediction"} for entry in doc["not_run"])
    node = _emulate_nodes(doc["steps"])
    node[0]["actor"] = actors.recorded(doc, digest)
    with pytest.raises(plan.PlanError, match="the recorded actor is not an id, a file hash and 1 to 64 steps"):
        emulate_1._rule_jobs(TARGET, [], node)


NOT_RUN = {"technique": "T1486", "reason": "impact", "prediction": "alerted"}


@pytest.mark.parametrize("listed, words", [
    ([NOT_RUN | {"lane": "emulate"}], "not_run entry 1 holds other keys than prediction, reason, technique"),
    ([NOT_RUN | {"tool": "invoke-atomic"}], "not_run entry 1 holds other keys than prediction, reason, technique"),
    ([NOT_RUN | {"test": "T1486/cccb070c-df86-4216-a5bc-9fb60c74e27c"}], "not_run entry 1 holds other keys than prediction, reason, technique"),
    ([{"technique": "T1486", "prediction": "alerted"}], "not_run entry 1 holds other keys than prediction, reason, technique"),
    ([NOT_RUN | {"technique": "Encrypt"}], "not_run entry 1's technique is not an ATT&CK technique id such as T1082 or T1003.001"),
    ([NOT_RUN | {"reason": "not built yet"}], "not_run entry 1's reason is not one of command_and_control, defense_impairment, impact, indicator_removal, social_engineering"),
    ([NOT_RUN | {"prediction": "seen"}], "not_run entry 1's prediction is not one of alerted, logged_silent, invisible"),
    ([NOT_RUN, dict(NOT_RUN)], "not_run entry 2's technique is a step's or an earlier entry's"),
    ([NOT_RUN | {"technique": "T1033"}], "not_run entry 1's technique is a step's or an earlier entry's"),
    ([], "the actor file's not_run is not a list of 1 to 64"),
    ([NOT_RUN | {"technique": f"T{n:04d}"} for n in range(2000, 2065)], "the actor file's not_run is not a list of 1 to 64"),
    ("T1486", "the actor file's not_run is not a list of 1 to 64"),
])
def test_a_not_run_entry_that_names_a_lane_a_tool_or_a_test_is_refused(tmp_path, listed, words):
    from knight import actors

    (tmp_path / "fixture-discovery.yaml").write_bytes(_actor_text(format="knight-actor/2", steps=[_step_with()], not_run=listed))
    with pytest.raises(actors.ActorError) as refused:
        actors.load("fixture-discovery", tmp_path, formats=actors.FORMATS)
    assert str(refused.value) == words


def test_a_v1_file_takes_no_not_run_list(tmp_path):
    from knight import actors

    (tmp_path / "fixture-discovery.yaml").write_bytes(_actor_text(not_run=[NOT_RUN]))
    with pytest.raises(actors.ActorError, match="^the actor file holds other keys than format, id, name, sources, steps$"):
        actors.load("fixture-discovery", tmp_path, formats=actors.FORMATS)


@pytest.mark.parametrize("substitute", ["start-state", "start_state ", "START_STATE", "process_check", "process_check:", "process_check:Helpdesk",
                                        "process_check:../helpdesk", "process_check:help desk", "process_check:" + "a" * 33,
                                        "T1033/cccb070c-df86-4216-a5bc-9fb60c74e27c", "T1082"])
def test_a_v2_substitute_out_of_its_three_forms_is_refused_and_not_quoted(tmp_path, substitute):
    from knight import actors

    with pytest.raises(actors.ActorError) as refused:
        _v2(tmp_path, _step_with(substitute=substitute))
    assert str(refused.value) == ("step 1's substitute is not an Atomic test of another technique (its technique id, a slash and its "
                                  "guid), start_state or process_check: and a template's id")


def test_a_v2_step_never_names_both_a_test_and_a_substitute(tmp_path):
    from knight import actors

    with pytest.raises(actors.ActorError, match="names both a test and a substitute"):
        _v2(tmp_path, _step_with(technique="T1082", test=EMU_TEST, substitute="start_state"))


@pytest.mark.parametrize("substitute", ["start_state", "process_check:helpdesk", "process_check:" + "a" * 32])
def test_a_v1_file_takes_no_v2_substitute_even_from_a_caller_that_reads_both(tmp_path, substitute):
    from knight import actors

    assert _v2(tmp_path, _step_with(substitute=substitute)) == [_step_with(substitute=substitute)]
    with pytest.raises(actors.ActorError, match="substitute is not an Atomic test of another technique: its technique id"):
        _v2(tmp_path, _step_with(substitute=substitute), fmt="knight-actor/1")


def test_every_v1_file_records_the_same_steps_byte_for_byte():
    import yaml as _yaml

    from knight import actors

    read = 0
    for folder in (ROOT / "actors", ACTOR_FIXTURE):
        for path in sorted(folder.glob("*.yaml")):
            written = _yaml.safe_load(path.read_text(encoding="utf-8"))
            if written["format"] != "knight-actor/1":
                continue
            read += 1
            by_default, both = actors.load(path.stem, folder), actors.load(path.stem, folder, formats=actors.FORMATS)
            assert json.dumps(both) == json.dumps(by_default), path.name
            assert json.dumps(both[0]["steps"], sort_keys=True) == json.dumps(written["steps"], sort_keys=True), path.name
    assert read >= 2


# --- Cl0p, a named adversary profile ---------------------------------------------------
# Failed before: there was no actors/cl0p.yaml.
def _cl0p():
    from knight import actors

    return actors.load("cl0p", ROOT / "actors", formats=actors.FORMATS)


def test_the_cl0p_profile_holds_every_technique_of_its_two_sources_once_and_no_other():
    import yaml as _yaml

    listed = _yaml.safe_load((ACTOR_FIXTURE / "cl0p-techniques.yaml").read_text(encoding="utf-8"))
    doc, _ = _cl0p()
    held = [row["technique"] for row in [*doc["steps"], *doc["not_run"]]]
    assert (len(listed["report"]), len(listed["plan"])) == (24, 22)
    assert sorted(held) == sorted({*listed["report"], *listed["plan"]}) and len(held) == 41


def test_the_cl0p_profile_names_each_refused_technique_with_its_reason():
    from knight import actors

    doc, _ = _cl0p()
    lines = actors.not_run_lines(doc["not_run"])
    assert len(lines) == len(doc["not_run"]) == 15
    assert {entry["technique"]: entry["reason"] for entry in doc["not_run"]} == {
        **dict.fromkeys(("T1105", "T1071.001", "T1001.003", "T1095", "T1571", "T1205"), "command_and_control"),
        **dict.fromkeys(("T1112", "T1562.006"), "defense_impairment"), **dict.fromkeys(("T1070.001", "T1070.004"), "indicator_removal"),
        **dict.fromkeys(("T1489", "T1490", "T1486", "T1491.001", "T1657"), "impact")}
    assert "T1486      not_run       it would harm the host, its data, its service or its owner" in lines
    _tactics, denied, _rows = plan._screen(ROOT)
    refused = {row["technique"] for row in [*doc["steps"], *doc["not_run"]] if denied & {row["technique"], row["technique"].split(".", 1)[0]}}
    assert refused == {entry["technique"] for entry in doc["not_run"]}


def test_the_named_profile_plans_its_in_scope_steps_and_lists_an_uncovered_technique_as_unknown():
    # Through emulate-1's frozen rule itself, which `knight plan --emulate` hands no format 2 actor; actor-1's plan is below.
    from knight.rules import emulate_1

    doc, _ = _cl0p()
    jobs, notes = emulate_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes(doc["steps"]))
    [at] = [n for n, step in enumerate(doc["steps"], 1) if step["technique"] == "T1082"]
    assert [(j["suffix"], j["inputs"]["test"]) for j in jobs] == [(f"/step-{at:03d}", EMU_TEST)]
    assert doc["steps"][0] == {"technique": "T1190", "lane": "emulate", "tool": "invoke-atomic", "substitute": "start_state",
                               "prediction": "invisible"}
    # The step the assumed start stands in for is no call, and each other is unknown by its number and its id.
    assert [n["why"] for n in notes] == ["step 1 is not of its form, so it is not planned"] + [
        f"unknown: step {n} ({step['technique']}) names no Atomic test, so it is not planned"
        for n, step in enumerate(doc["steps"], 1) if n not in (1, at)]


def test_emulate_1_refuses_the_cl0p_profile_by_its_format_since_actor_1_is_the_set_that_reads_it(home, tmp_path, keys):
    from knight import audit

    with pytest.raises(plan.PlanError) as refused:
        plan.make("lab-001", _emulate_scope(tmp_path, keys), keys[1], rules="emulate-1", emulate="cl0p")
    assert str(refused.value) == ("actor 'cl0p': the actor file's format is knight-actor/2, and only knight-actor/1 is read here; "
                                  "rule set actor-1 reads it: add --rules actor-1")
    assert not audit.chain_path("lab-001").exists()


def test_plan_emulate_with_emulate_1_refuses_a_v2_actor_naming_its_format(home, tmp_path, keys, monkeypatch):
    from knight import audit

    monkeypatch.setattr(plan, "ACTORS", str(ACTOR_FIXTURE))
    path = _emulate_scope(tmp_path, keys)
    for dry_run in (True, False):
        with pytest.raises(plan.PlanError) as refused:
            plan.make("lab-001", path, keys[1], dry_run=dry_run, rules="emulate-1", emulate="fixture-substitutes")
        assert str(refused.value) == ("actor 'fixture-substitutes': the actor file's format is knight-actor/2, and only "
                                      "knight-actor/1 is read here; rule set actor-1 reads it: add --rules actor-1")
    assert not audit.chain_path("lab-001").exists()


def test_emulate_1_makes_no_call_of_a_step_stood_in_for_by_the_start_state_or_a_process_check():
    # The refusal above keeps a format 2 file from this set. Its frozen rule holds too when such a step reaches it, as
    # from a plan file edited by hand: the step is a note and no call.
    from knight import actors
    from knight.rules import emulate_1

    doc, _ = actors.load("fixture-substitutes", ACTOR_FIXTURE, formats=actors.FORMATS)
    jobs, notes = emulate_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes(doc["steps"]))
    assert [j["suffix"] for j in jobs] == ["/step-003", "/step-004"]
    assert [n["why"] for n in notes] == ["step 1 is not of its form, so it is not planned", "step 2 is not of its form, so it is not planned"]


# --- knight plan --emulate and rule set emulate-1 ---------------------------------------
# An actor's steps become invoke-atomic candidates on the signed scope's emulation hosts, each naming its test by
# technique and guid and the test account the scope gives that host; every other step is a note in fixed words with
# ids alone. Each test failed before: there was no emulate-1 and no --emulate.

EMU_HOST_PUBLIC = "AAAAC3NzaC1lZDI1NTE5AAAAIIfSGdurCfQpbyBd8gMEGw6KBSW4D4Oi7SV130t6w9gu"
EMU_TEST = "T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c"
# The actor lab-discovery's allowlisted tests in step order.
EMU_TESTS = (EMU_TEST, "T1087.001/f8aab3dd-5990-4bf8-b8ab-2226c951696f")
# The emulation host is written by its address: the gate refuses an emulate call to a name that carries no resolved
# address (1.1), and a plan asks the gate before any address is resolved, so a name host does not plan today (a stop of
# 1.5's). Test accounts need a scope that provides them, so the knowledge level is gray_box.
EMU_ADDRESS = "172.18.0.2"
EMU_ACCOUNT = {"id": "atomic", "target": EMU_ADDRESS, "role": "tester", "credential_ref": "lab-atomic", "credential_kind": "ssh_key",
               "ssh_user": "atomic"}


def _emulate_scope(tmp_path, keys, **changes):
    owned = {"mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
             "owned": [{"range": EMU_ADDRESS, "statement": "The lab's emulation host, on the lab's own network."}]}
    return signed(tmp_path, keys, **({"authorization": owned, "targets": [EMU_ADDRESS], "knowledge": {"level": "gray_box", "provided": ["accounts"]},
                                       "accounts": [EMU_ACCOUNT], "start_state": {"kind": "assumed_breach", "identities": ["atomic"]},
                                       "emulation_hosts": [{"host": EMU_ADDRESS, "ssh_ed25519": EMU_HOST_PUBLIC}]} | changes))


def _emulate_dry(path, keys):
    return plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="lab-discovery")


def test_plan_emulate_emits_the_profiles_in_scope_steps_and_lists_an_uncovered_technique_as_unknown(home, tmp_path, keys):
    doc = _emulate_dry(_emulate_scope(tmp_path, keys), keys)
    assert doc["rules"] == "emulate-1"
    # Steps 1 and 2 name an allowlisted test; the other five stay unknown.
    steps = doc["candidates"]
    assert [s["key"] for s in steps] == [f"emulate/invoke-atomic/ssh/{EMU_ADDRESS}/step-{n:03d}" for n in (1, 2)]
    for step in steps:
        assert (step["lane"], step["tool"], step["profile"], step["rule"]) == ("emulate", "invoke-atomic", "run", "emulate.step")
        assert step["account"] == "atomic"
    assert [s["inputs"] for s in steps] == [{"session": "ssh", "port": 22, "test": test} for test in EMU_TESTS]
    unknown = sorted(s["why"] for s in doc["skipped"] if s["why"].startswith("unknown:"))
    assert unknown == [f"unknown: step {n} ({t}) names no Atomic test, so it is not planned"
                       for n, t in ((3, "T1135"), (4, "T1069"), (5, "T1018"), (6, "T1049"), (7, "T1033"))]
    # The plan records the actor's id, its file's hash and its steps, and never its name or sources.
    raw = (ROOT / "actors" / "lab-discovery.yaml").read_bytes()
    recorded = doc["inputs"]["emulation"]
    assert recorded["actor"]["id"] == "lab-discovery" and recorded["actor"]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert set(recorded["actor"]) == {"id", "sha256", "steps"} and "Lab discovery" not in json.dumps(doc)
    assert recorded["allowlist"] == [{"technique": t, "guid": g} for t, g in (test.split("/") for test in EMU_TESTS)]


@needs_opa
def test_plan_check_reproduces_an_emulate_plan_and_its_calls_name_the_account(home, tmp_path, keys):
    path = _emulate_scope(tmp_path, keys)
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery")
    assert plan.check(made, keys[1]) == []
    calls = plan.calls(made, "r1")
    assert [call["inputs"]["test"] for call in calls] == list(EMU_TESTS)
    assert all(call["account"] == "atomic" and call["profile"] == "run" for call in calls)
    # A recorded step changed by hand in the plan file is recomputed from the file, and the plan no longer matches.
    edited = copy.deepcopy(made)
    edited["recorded"]["emulation"]["actor"]["steps"][1]["test"] = EMU_TEST.replace("T1082", "T1087")
    # The step is recomputed from the plan file: its note moves, not only the inputs' copy.
    assert "skipped differs when recomputed" in plan.check(edited, keys[1])


# An emulate-1 candidate names the account its call signs in as, and the claim compared every
# field its author chose but that one, and the chain's plan record did not hold it. Failed before: the record had no
# account and the claim took a call that named another.
@needs_opa
def test_a_planned_emulate_call_is_held_to_the_account_its_recorded_candidate_names(home, tmp_path, keys):
    path = _emulate_scope(tmp_path, keys)
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery")
    decision.record_plan(made, "plan.plan")
    [recorded] = [e["data"] for e in audit.read("lab-001") if e["kind"] == "plan"]
    # One call for each of the allowlist's two tests; the first is held here.
    assert [c["account"] for c in recorded["candidates"]] == ["atomic", "atomic"]
    candidate, call = recorded["candidates"][0], plan.calls(made, "r1")[0]
    call["exec_sha256"] = candidate["exec_sha256"]
    assert decision._differs(candidate, call) == []
    assert decision._differs(candidate, dict(call, account="other")) == ["account"]
    assert decision._differs(candidate, {k: v for k, v in call.items() if k != "account"}) == ["account"]
    ref, sc = {"sha256": made["sha256"], "rank": candidate["rank"]}, scope.verify(path, keys[1])
    assert decision._recorded_candidate(call, ref, sc) is not None
    assert decision._recorded_candidate(dict(call, account="other"), ref, sc) is None
    with pytest.raises(decision.DecisionError, match="rank 1 in account"):
        decision.claim(dict(call, account="other"), ref, sc)


def test_a_candidate_of_another_rule_set_records_no_account_and_its_call_may_name_none(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    made = plan.make("lab-001", path, keys[1], dry_run=True)
    assert made["candidates"] and all("account" not in c for c in made["candidates"])
    bare = {"lane": "scout", "tool": "nmap", "target": "t", "inputs": {}, "exec_sha256": "e"}
    assert decision._differs(bare, dict(bare)) == [] and decision._differs(bare, dict(bare, account="deploy")) == ["account"]
    assert "account" in decision.COMPARED and "account" in decision.CHOSEN and "account" not in decision.CANDIDATE_FIELDS


# The command as a person walks it, to its last printed line. Failed before its fix: an emulation set gives
# a candidate a fixed order and no reach, so the printer ended in a KeyError once the plan was recorded, and the person saw
# neither where the plan is nor the command that signs it.
@needs_opa
@pytest.mark.parametrize("rules, actor, skipped, ranks", [("emulate-1", "lab-discovery", 5, "1,2"), ("actor-1", "cl0p", 40, "1")])
def test_knight_plan_prints_an_actors_plan_and_the_command_it_prints_signs_it(home, tmp_path, keys, capsys, rules, actor, skipped, ranks):
    path = _emulate_scope(tmp_path, keys)
    capsys.readouterr()
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--emulate", actor, "--rules", rules]) == 0
    said = capsys.readouterr().out
    # The line under a call says what orders it, in the set's own words, then the rule and why the call is planned.
    assert re.search(rf"^       fixed: the actor's steps in the actor's order.*; (emulate|actor)\.step: .*{EMU_TEST}$", said, re.M), said
    assert len(re.findall(r"^  skipped ", said, re.M)) == skipped
    [record] = re.findall(r"^record: (.+)$", said, re.M)
    assert said.splitlines()[-1] == f"record: {record}" and Path(record).is_file()
    # The command it prints, with the three places a person fills in, signs every call of that plan.
    [command] = re.findall(rf"^needs your signature: ranks {ranks}; sign them in one batch with:\n  knight (approve .+)$", said, re.M)
    batch = tmp_path / "batch.json"
    for place, value in (("<your key>", keys[0]), ("<run id>", "r1"), ("<batch file>", batch)):
        assert command.count(place) == 1
        command = command.replace(place, shlex.quote(str(value)))
    assert cli.main(shlex.split(command)) == 0
    said = capsys.readouterr().out
    # Shown before the signature, whose first line of its own is the one that names what was signed.
    assert said.index(f"  rank 1: test {EMU_TEST}\n") < said.index("  rank 1: emulate/invoke-atomic/run on ") and said.count(f"test {EMU_TEST}") == 2
    assert [i["account"] for i in json.loads(batch.read_text())["items"]] == ["atomic"] * len(ranks.split(","))


def test_knight_plan_has_words_for_what_every_registered_rule_sets_score_gives():
    # Failed before the same fix, which gave the printer its one place for these words. A set to come that gives neither
    # the factors nor an order in words fails here, and not in a person's terminal.
    from knight import rules

    weights = {"tiers": dict.fromkeys(("crown_jewel", "standard", "low"), "1"), "unreached_hops": 3, "exploration_weight": "0.5",
               "recon_likelihood": "1", "recon_confidence": "1"}
    said = {name: cli._weighed(rule_set.score(TARGET, {}, weights)[1]) for name, rule_set in rules.RULE_SETS.items()}
    assert {"web-1", "emulate-1"} <= set(said)
    for name, words in said.items():
        assert words.startswith(("fixed: ", "by SHA-256: ")) or re.fullmatch(r"\S+ reach \([a-z_]+, [0-9]+ hops\) x \S+ x \S+ x \S+", words), (name, words)


# The plan asks the gate about an actor's step as the run will, so an exploit step is
# listed as waiting for a signature. Failed before: the preflight and the dry run named no actor_step.
@needs_opa
def test_the_plan_and_its_dry_run_ask_the_gate_about_an_actors_step_as_one(home, tmp_path, keys, monkeypatch, capsys):
    from knight import cli, gate

    path = _emulate_scope(tmp_path, keys)
    real_ask, asked = gate.ask, []
    monkeypatch.setattr(gate, "ask", lambda call, sc, **k: asked.append(call) or real_ask(call, sc, **k))
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery")
    assert [c.get("actor_step") for c in asked] == [True, True] and made["recorded"]["gate_preflight"]["needs_signature"] == [1, 2]
    asked.clear()
    path = signed(tmp_path, keys)
    ordinary, verified = plan.make("lab-001", path, keys[1]), scope.verify(path, keys[1])
    cli._dry_candidates(ordinary, verified, keys[1])
    assert len(asked) == 2 and all("actor_step" not in c for c in asked)
    # The dry run reads the mark from the plan's inputs, as the preflight does.
    asked.clear()
    ordinary["inputs"]["emulation"] = {}
    cli._dry_candidates(ordinary, verified, keys[1])
    assert [c.get("actor_step") for c in asked] == [True]


# The score reads the actor the chain recorded, through the real planner and its record.
# Failed before: `knight joust score` had no --actor.
@needs_opa
def test_an_actor_file_edited_after_the_plan_leaves_the_score_unchanged(home, tmp_path, keys, monkeypatch, capsys):
    from knight import audit, cli, defender

    folder = tmp_path / "actors"
    folder.mkdir()
    file = folder / "lab-discovery.yaml"
    file.write_bytes((ROOT / "actors" / "lab-discovery.yaml").read_bytes())
    monkeypatch.setattr(plan, "ACTORS", str(folder))
    path = _emulate_scope(tmp_path, keys)

    def record():
        decision.record_plan(plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery"), "plan.json")

    def score():
        capsys.readouterr()
        code = cli.main(["joust", "score", "lab-001", "--actor", "lab-discovery", "--json"])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    record()
    first = score()
    assert first[0] == 0, first[2]
    doc = json.loads(first[1])
    assert doc["actor"] == {"id": "lab-discovery", "sha256": hashlib.sha256(file.read_bytes()).hexdigest(), "lanes": ["emulate"], "not_run": [], "named": 7}
    assert [row["technique"] for row in doc["techniques"]] == ["T1082", "T1087.001", "T1135", "T1069", "T1018", "T1049", "T1033"]
    # The real plan entry's hash is the one its calls will name.
    [recorded_as] = [e["data"]["sha256"] for e in audit.entries("lab-001") if e["kind"] == decision.PLAN]
    assert defender.recorded_actor(audit.entries("lab-001"), defender.head(audit.entries("lab-001")), "lab-discovery").plans == (recorded_as,)
    file.write_text(file.read_text(encoding="utf-8").replace("technique: T1033", "technique: T1057"), encoding="utf-8")
    assert score() == first
    file.unlink()
    assert score() == first
    # A plan made from the edited file is a second form of the actor, so no one list is its profile.
    file.write_bytes((ROOT / "actors" / "lab-discovery.yaml").read_bytes().replace(b"technique: T1033", b"technique: T1057"))
    record()
    code, _, err = score()
    assert code == 2 and "in two forms" in err
    # defender imports no planning module, so it holds these two words itself.
    assert (defender.PLAN_KIND, defender.EMULATION) == (decision.PLAN, plan.EMULATION)
    assert [e["kind"] for e in audit.entries("lab-001")].count(decision.PLAN) == 2


def test_emulate_takes_emulate_1_alone_and_no_advisor(home, tmp_path, keys):
    path = _emulate_scope(tmp_path, keys)
    with pytest.raises(plan.PlanError, match="no other set takes one"):
        plan.make("lab-001", path, keys[1], dry_run=True, rules="web-1", emulate="lab-discovery")
    with pytest.raises(plan.PlanError, match="no other set takes one"):
        plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1")
    with pytest.raises(plan.PlanError) as refused:
        plan.make("lab-001", path, keys[1], advise=lambda r: ({}, []), rules="emulate-1", emulate="lab-discovery")
    assert str(refused.value) == plan.advisor_refused("emulate-1")
    for bad in ("../lab-discovery", "/etc/passwd", "Lab-Discovery"):
        with pytest.raises(plan.PlanError, match="actor"):
            plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate=bad)


def _emulate_nodes(steps, allowlist=({"technique": "T1082", "guid": "cccb070c-df86-4216-a5bc-9fb60c74e27c"},), identities=("atomic",),
                   accounts=({"id": "atomic", "target": EMU_ADDRESS, "kind": "ssh_key"},), hosts=({"host": EMU_ADDRESS},)):
    return [{"kind": "emulation", "actor": {"id": "fixture-discovery", "sha256": "0" * 64, "steps": list(steps)},
             "allowlist": list(allowlist), "identities": list(identities), "accounts": list(accounts), "hosts": list(hosts)}]


def test_emulate_1_plans_only_a_named_allowlisted_test_and_says_why_each_other_step_does_not_plan():
    from knight.rules import emulate_1

    doc, _ = __import__("knight.actors", fromlist=["load"]).load("fixture-discovery", ACTOR_FIXTURE)
    steps = doc["steps"] + [{"technique": "T1033", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted",
                             "substitute": EMU_TEST},
                            {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted",
                             "test": "T1082/00000000-0000-0000-0000-000000000000"},
                            {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "seen"}]
    jobs, notes = emulate_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes(steps))
    assert [(j["suffix"], j["inputs"]["test"]) for j in jobs] == [("/step-001", EMU_TEST), ("/step-004", EMU_TEST)]
    assert jobs[1]["why"] == f"step 4 of actor fixture-discovery: test {EMU_TEST}, standing in for T1033"
    assert [n["why"] for n in notes] == [
        "unknown: step 2 (T1033) names no Atomic test, so it is not planned",
        "step 3 (T1046) is no emulate lane step of invoke-atomic, so emulate-1 does not plan it",
        "unknown: step 5 (T1082) names T1082/00000000-0000-0000-0000-000000000000, which the image's allowlist does not list",
        "step 6 is not of its form, so it is not planned"]
    # The account rule names the one ssh_key identity for the host, and nothing for another rule's candidate.
    nodes = _emulate_nodes(steps)
    assert emulate_1.account({"rule": "emulate.step", "target": EMU_ADDRESS}, nodes) == "atomic"
    assert emulate_1.account({"rule": "web.first-crawl", "target": EMU_ADDRESS}, nodes) is None


@pytest.mark.parametrize("change, planned", [
    ({"hosts": ({"host": "other.lab.test"},)}, False),
    ({"identities": ()}, False),
    ({"accounts": ({"id": "atomic", "target": EMU_ADDRESS, "kind": "password"},)}, False),
    ({"accounts": ({"id": "atomic", "target": EMU_ADDRESS, "kind": "ssh_key"}, {"id": "second", "target": EMU_ADDRESS, "kind": "ssh_key"}),
      "identities": ("atomic", "second")}, False),
    ({"accounts": ({"id": "atomic", "target": "other.lab.test", "kind": "ssh_key"},)}, False),
    ({}, True),
])
def test_emulate_1_plans_on_an_emulation_host_with_one_ssh_key_identity_alone(change, planned):
    from knight.rules import emulate_1

    step = {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted", "test": EMU_TEST}
    jobs, notes = emulate_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes([step], **change))
    assert bool(jobs) == planned
    if not planned and "hosts" not in change:
        assert [n["why"] for n in notes] == ["no single start_state identity with an ssh_key credential is listed for this "
                                             "emulation host, so no step of the actor plans on it"]


@pytest.mark.parametrize("allowlist", [[{"technique": "t1082", "guid": "x"}], [{"technique": "T1082"}], "T1082"])
def test_emulate_1_refuses_a_recorded_allowlist_out_of_its_form(allowlist):
    from knight.rules import emulate_1

    step = {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted", "test": EMU_TEST}
    assert emulate_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes([step]))[0]
    with pytest.raises(plan.PlanError, match="allowlist"):
        emulate_1._rule_jobs(EMU_ADDRESS, [], [{**_emulate_nodes([step])[0], "allowlist": allowlist}])


# --- Rule set actor-1 -------------------------------------------------------------------
# An adversary profile's steps, each in its own lane, from a frozen table of two rows; every step and technique that makes no
# call is a note. Each test failed before: no rule set was registered under the id.

def _whys(notes):
    return [n["why"] for n in notes]


def test_the_cl0p_profile_plans_one_call_and_accounts_for_its_other_forty_techniques(home, tmp_path, keys):
    doc = plan.make("lab-001", _emulate_scope(tmp_path, keys), keys[1], dry_run=True, rules="actor-1", emulate="cl0p")
    held, _ = _cl0p()
    (call,) = doc["candidates"]
    assert (call["lane"], call["tool"], call["profile"], call["rule"], call["account"]) == ("emulate", "invoke-atomic", "run", "actor.step", "atomic")
    assert call["inputs"] == {"session": "ssh", "port": 22, "test": EMU_TEST}
    # Every other technique of the 41 is named once, with why it makes no call: stood in for, unknown or refused.
    said = [s["why"] for s in doc["skipped"]]
    named = [re.search(r"T[0-9]{4}(?:\.[0-9]{3})?", why).group(0) for why in said]
    assert len(said) == 40 and sorted([*named, "T1082"]) == sorted(row["technique"] for row in [*held["steps"], *held["not_run"]])
    assert [sum(why.startswith(word) for why in said) for word in ("unknown: ", "refused: ", "step 1 (T1190) is stood in for by the signed scope's assumed-breach start")] == [24, 15, 1]
    assert "refused: T1486 is never run (impact)" in said
    assert doc["inputs"]["emulation"]["actor"]["not_run"] == held["not_run"]


def test_a_cross_lane_actor_plans_each_step_in_its_own_lane_and_notes_the_rest():
    from knight import actors
    from knight.rules import actor_1

    doc, _ = actors.load("akira", ROOT / "actors", formats=actors.FORMATS)
    at = {step["technique"]: n for n, step in enumerate(doc["steps"], 1)}
    nodes = _emulate_nodes(doc["steps"])
    nodes[0]["actor"]["not_run"] = doc["not_run"]
    jobs, notes = actor_1._rule_jobs(EMU_ADDRESS, [], nodes)
    assert {(j["lane"], j["tool"], j["profile"], j["mode"], j["suffix"]) for j in jobs} == {
        ("emulate", "invoke-atomic", "run", "ssh", f"/step-{at['T1082']:03d}"), ("scout", "nmap", None, "top100", f"/step-{at['T1046']:03d}")}
    [scan] = [j for j in jobs if j["lane"] == "scout"]
    assert scan["inputs"] == {"port_profile": "top100"} and actor_1.account({"rule": scan["rule"], "lane": "scout", "tool": "nmap", "target": EMU_ADDRESS}, nodes) is None
    assert len(notes) == len(doc["steps"]) + len(doc["not_run"]) - 2
    # A host of the scope that is no emulation host takes no step at all, the scan among them, and repeats no note.
    assert actor_1._rule_jobs("other.lab.test", [], nodes) == ([], [])


def test_a_profile_of_the_older_format_plans_the_same_calls_as_under_emulate_1(home, tmp_path, keys):
    path = _emulate_scope(tmp_path, keys)
    old, new = (plan.make("lab-001", path, keys[1], dry_run=True, rules=rules, emulate="lab-discovery") for rules in plan.EMULATION_RULES)
    kept = ("lane", "tool", "profile", "target", "account", "inputs", "exec_sha256", "key")
    assert [{k: c[k] for k in kept} for c in new["candidates"]] == [{k: c[k] for k in kept} for c in old["candidates"]] != []
    assert new["skipped"] == old["skipped"] and new["rules"] == "actor-1"


@pytest.mark.parametrize("step, why", [
    ({"lane": "web", "tool": "smugglex"}, "unknown: step 1 (T1190) is a step of web/smugglex, which actor-1 plans no call of"),
    ({"lane": "infra", "tool": "nuclei"}, "unknown: step 1 (T1190) is a step of infra/nuclei, which actor-1 plans no call of"),
    ({"lane": "scout", "tool": "naabu", "technique": "T1046"}, "unknown: step 1 (T1046) is a step of scout/naabu, which actor-1 plans no call of"),
    ({"lane": "scout", "tool": "nmap"}, "unknown: step 1 (T1190) is no plain T1046 step, the one actor-1 plans in scout/nmap"),
    ({"lane": "scout", "tool": "nmap", "technique": "T1046", "substitute": EMU_TEST}, "unknown: step 1 (T1046) is no plain T1046 step, the one actor-1 plans in scout/nmap"),
    ({"lane": "emulate", "tool": "nmap", "technique": "T1046"}, "unknown: step 1 (T1046) is a step of emulate/nmap, which actor-1 plans no call of"),
    ({"substitute": "process_check:helpdesk"}, "step 1 (T1190) is stood in for by the written check helpdesk, which a person fills in, so no call of it is planned"),
    ({"substitute": "process_check:../x"}, "step 1 is not of its form, so it is not planned"),
    ({"test": EMU_TEST, "technique": "T1082", "substitute": "start_state"}, "step 1 is not of its form, so it is not planned"),
    ({"prediction": "seen"}, "step 1 is not of its form, so it is not planned"),
])
def test_a_step_outside_the_frozen_table_or_its_form_is_a_note_and_no_call(step, why):
    # A staging-only tool's step is among them: the table holds no row for one, so none plans on any target.
    from knight.rules import actor_1

    whole = {"technique": "T1190", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted"} | step
    jobs, notes = actor_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes([whole]))
    assert jobs == [] and _whys(notes) == [why]


@pytest.mark.parametrize("change, why", [
    ({"identities": ()}, "step 1 (T1082) is not planned: no single start_state identity with an ssh_key credential is listed for this emulation host"),
    ({"accounts": ({"id": "atomic", "target": "other.lab.test", "kind": "ssh_key"},)}, "step 1 (T1082) is not planned: no single start_state identity with an ssh_key credential is listed for this emulation host"),
    ({"hosts": ({"host": "other.lab.test"},)}, None),
])
def test_a_profile_plans_on_no_host_and_under_no_account_the_scope_does_not_list(change, why):
    from knight.rules import actor_1

    steps = [{"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted", "test": EMU_TEST},
             {"technique": "T1046", "lane": "scout", "tool": "nmap", "prediction": "alerted"}]
    assert [j["lane"] for j in actor_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes(steps))[0]] == ["emulate", "scout"]
    jobs, notes = actor_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes(steps, **change))
    assert [j["lane"] for j in jobs] == (["scout"] if why else []) and _whys(notes) == ([why] if why else [])


def test_an_ipv6_emulation_host_takes_no_emulate_step_and_a_scope_with_no_such_host_still_lists_the_steps():
    from knight.rules import actor_1

    six = "2001:db8::7"
    step = {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted", "test": EMU_TEST}
    jobs, notes = actor_1._rule_jobs(six, [], _emulate_nodes([step], hosts=({"host": six},), accounts=({"id": "atomic", "target": six, "kind": "ssh_key"},)))
    assert jobs == [] and _whys(notes) == ["step 1 (T1082) is not planned: this emulation host is an IPv6 address, and the emulate image takes IPv4 alone"]
    jobs, notes = actor_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes([dict(step), {**step, "test": "T1082/00000000-0000-0000-0000-000000000000"}], hosts=()))
    # The first step could run but for the host, and this test held its silence in place.
    assert jobs == [] and _whys(notes) == ["step 1 (T1082) is not planned: the scope lists no emulation host",
                                           "unknown: step 2 (T1082) names T1082/00000000-0000-0000-0000-000000000000, which the image's allowlist does not list"]
    scan = {"technique": "T1046", "lane": "scout", "tool": "nmap", "prediction": "alerted"}
    assert _whys(actor_1._rule_jobs(EMU_ADDRESS, [], _emulate_nodes([scan], hosts=()))[1]) == ["step 1 (T1046) is not planned: the scope lists no emulation host"]


NAME_HOST_BLOCK = ("this emulation host is written as a name, and the gate takes an emulate call to an address alone; list it by its IPv4 "
                   "address")


@needs_opa
def test_the_port_scan_of_an_ipv6_emulation_host_plans_under_actor_1_and_its_emulate_step_does_not(home, tmp_path, keys):
    # docs/tools/emulate.md says so; the whole plan, the gate's look at each candidate with it.
    six = "fd00::5"
    signed_for = lambda **more: _emulate_scope(tmp_path, keys, targets=[six], accounts=[dict(EMU_ACCOUNT, target=six)],  # noqa: E731
                                               emulation_hosts=[{"host": six, "ssh_ed25519": EMU_HOST_PUBLIC}],
                                               authorization={"mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
                                                              "owned": [{"range": six, "statement": "The lab's emulation host, on the lab's own network."}]}, **more)
    with pytest.raises(plan.PlanError, match="address family 6 is outside the scope's address_families"):
        plan.make("lab-001", signed_for(), keys[1], rules="actor-1", emulate="akira")
    doc = plan.make("lab-001", signed_for(address_families=[4, 6]), keys[1], rules="actor-1", emulate="akira")
    assert [(c["lane"], c["tool"], c["target"]) for c in doc["candidates"]] == [("scout", "nmap", six)]
    assert [w for w in _whys(doc["skipped"]) if "is an IPv6 address, and the emulate image takes IPv4 alone" in w]


@needs_opa
def test_an_emulation_host_written_as_a_name_takes_no_emulate_step_of_actor_1_and_stops_no_other_host(home, tmp_path, keys):
    # For this set too: the set holds its own list of hosts it cannot sign in to, and without the name on it
    # the gate's one refusal at preflight stopped the plan of every other host. The scan of the named host still plans.
    other = "172.18.0.9"
    lab = _emulate_scope(tmp_path, keys, **{
        "targets": [TARGET, other], "accounts": [dict(EMU_ACCOUNT, target=TARGET), dict(EMU_ACCOUNT, id="second", target=other, credential_ref="lab-second")],
        "authorization": {"mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
                          "owned": [{"range": other, "statement": "The lab's emulation host, on the lab's own network."}]},
        "start_state": {"kind": "assumed_breach", "identities": ["atomic", "second"]},
        "emulation_hosts": [{"host": TARGET, "addresses": [EMU_ADDRESS], "ssh_ed25519": EMU_HOST_PUBLIC}, {"host": other, "ssh_ed25519": EMU_HOST_PUBLIC}]})
    doc = plan.make("lab-001", lab, keys[1], rules="actor-1", emulate="akira")
    assert sorted((c["lane"], c["target"], c.get("account")) for c in doc["candidates"]) == [
        ("emulate", other, "second"), ("emulate", other, "second"), ("scout", other, None), ("scout", TARGET, None)]
    said = [s["why"] for s in doc["skipped"] if s["entry"] == TARGET and NAME_HOST_BLOCK in s["why"]]
    assert len(said) == 2 and all(re.fullmatch(rf"step [0-9]+ \({t}\) is not planned: " + re.escape(NAME_HOST_BLOCK), why)
                                  for t, why in zip(("T1082", r"T1087\.002"), said, strict=True)), said
    assert not any(NAME_HOST_BLOCK in s["why"] for s in doc["skipped"] if s["entry"] == other)


def test_the_cl0p_profile_names_all_forty_one_techniques_on_a_scope_with_no_emulation_host():
    from knight.rules import actor_1

    held, _ = _cl0p()
    nodes = _emulate_nodes(held["steps"], hosts=())
    nodes[0]["actor"]["not_run"] = held["not_run"]
    jobs, notes = actor_1._rule_jobs(EMU_ADDRESS, [], nodes)
    named = [re.search(r"T[0-9]{4}(?:\.[0-9]{3})?", why).group(0) for why in _whys(notes)]
    assert jobs == [] and sorted(named) == sorted(row["technique"] for row in [*held["steps"], *held["not_run"]]) and len(named) == 41


@pytest.mark.parametrize("change", [{"excluded": [EMU_ADDRESS]}, {"flagged_decoys": [EMU_ADDRESS]}])
def test_a_profile_whose_only_emulation_host_no_rule_plans_is_named_in_the_plan(home, tmp_path, keys, change, capsys):
    from knight.rules import actor_1

    # The rule is never asked about such a host and cannot see why, so its own set says that nothing of the actor plans, at
    # the host the scope writes: a report prints a skip's entry as a host.
    lab = _emulate_scope(tmp_path, keys, **{"targets": [EMU_ADDRESS, TARGET], **change})
    doc = plan.make("lab-001", lab, keys[1], dry_run=True, rules="actor-1", emulate="cl0p")
    said = {"entry": EMU_ADDRESS, "why": actor_1.UNASKED.format(actor="cl0p")}
    assert doc["candidates"] == [] and doc["skipped"].count(said) == 1 and "actor cl0p" in said["why"]
    # `knight plan` never calls such a plan satisfied, dry or not.
    assert cli.main(["plan", "lab-001", "--scope", str(lab), "--pub", str(keys[1]), "--emulate", "cl0p", "--rules", "actor-1", "--dry-run"]) == 1
    out = capsys.readouterr().out
    assert f"skipped {EMU_ADDRESS}: {said['why']}" in out and "no step of the actor is planned; the skipped lines above say why" in out and "is satisfied" not in out
    # A plan the rule did answer for holds no such line.
    whole = plan.make("lab-001", _emulate_scope(tmp_path, keys), keys[1], dry_run=True, rules="actor-1", emulate="cl0p")
    assert not any(s["why"] == said["why"] for s in whole["skipped"])


def test_the_unasked_line_stays_out_of_a_plan_whose_every_step_is_a_call_and_stands_for_each_place_otherwise():
    from knight.rules import actor_1

    # One step, one call and no note. Nothing but the call keeps the line out.
    step = {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted", "test": EMU_TEST}
    nodes = _emulate_nodes([step])
    jobs, notes = actor_1._rule_jobs(EMU_ADDRESS, [], nodes)
    assert len(jobs) == 1 and notes == [] and actor_1.unasked({"candidates": jobs, "skipped": notes}, [TARGET], nodes) == []
    empty = {"candidates": [], "skipped": [{"entry": TARGET, "why": "excluded by the scope"}]}
    why = actor_1.UNASKED.format(actor=nodes[0]["actor"]["id"])
    assert actor_1.unasked(empty, ["a.lab.test", TARGET], nodes) == [{"entry": e["host"], "why": why} for e in nodes[0]["hosts"]]
    # With no host listed it stands for each target the scope writes, and a note of the rule's own keeps it out.
    bare = _emulate_nodes([step], hosts=())
    none = "no step of actor fixture-discovery is planned: the scope lists no emulation host"
    assert actor_1.unasked(empty, ["a.lab.test", TARGET], bare) == [{"entry": e, "why": none} for e in ("a.lab.test", TARGET)]
    for opening in actor_1.NOTES:
        assert actor_1.unasked({"candidates": [], "skipped": [{"entry": TARGET, "why": opening + "x"}]}, [TARGET], bare) == []


def test_a_scope_of_ranges_with_no_emulation_host_is_told_that_and_not_of_an_exclusion(home, tmp_path, keys):
    # No rule is asked about a range, so the set's own line stands for it. It named an exclusion that was not there.
    lab = signed(tmp_path, keys, targets=["172.18.0.0/24"], authorization={
        "mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
        "owned": [{"range": "172.18.0.0/24", "statement": "The lab's own network."}]})
    doc = plan.make("lab-001", lab, keys[1], dry_run=True, rules="actor-1", emulate="cl0p")
    assert doc["candidates"] == []
    assert {"entry": "172.18.0.0/24", "why": "no step of actor cl0p is planned: the scope lists no emulation host"} in doc["skipped"]
    assert not any("excluded or a decoy" in s["why"] for s in doc["skipped"])


def _scored_by_the_scan(doc):
    """The techniques a profile names that nmap's own profile records beside the one actor-1 plans a scan for."""
    import yaml as _yaml

    from knight.rules import actor_1

    recorded = set(_yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))["attack"]) - {actor_1.ROWS[actor_1.SCAN]["technique"]}
    return recorded & {row["technique"] for row in [*doc["steps"], *doc.get("not_run", [])]}


def test_a_profile_that_lists_a_technique_the_scan_also_records_is_caught():
    # The guard below asks every profile file. This is the profile it is there for.
    assert _scored_by_the_scan({"steps": [{"technique": "T1046"}, {"technique": "T1595.001"}]}) == {"T1595.001"}


@pytest.mark.parametrize("name", sorted(path.stem for path in (ROOT / "actors").glob("*.yaml")))
def test_no_shipped_profile_lists_another_technique_that_the_scan_also_records(name):
    # nmap's profile records more than T1046, so such a step would be scored by the T1046 scan though its plan said "not planned".
    from knight import actors

    assert not _scored_by_the_scan(actors.load(name, ROOT / "actors", formats=actors.FORMATS)[0])


@pytest.mark.parametrize("not_run, why", [
    ([{"technique": "T1486", "reason": "impact", "prediction": "alerted"}], "refused: T1486 is never run (impact)"),
    ([{"technique": "T1486; x", "reason": "impact", "prediction": "alerted"}], "not_run entry 1 is not of its form"),
    ([{"technique": "T1486", "reason": "because", "prediction": "alerted"}], "not_run entry 1 is not of its form"),
    (["T1486"], "not_run entry 1 is not of its form"),
])
def test_a_technique_never_run_is_a_note_in_fixed_words_and_a_hand_written_one_is_not_quoted(not_run, why):
    from knight.rules import actor_1

    nodes = _emulate_nodes([{"technique": "T1033", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted"}])
    nodes[0]["actor"]["not_run"] = not_run
    assert _whys(actor_1._rule_jobs(EMU_ADDRESS, [], nodes)[1])[1:] == [why]
    for bad in ([], "T1486", [{}] * 65):
        nodes[0]["actor"]["not_run"] = bad
        with pytest.raises(plan.PlanError, match="techniques not run"):
            actor_1._rule_jobs(EMU_ADDRESS, [], nodes)


def test_a_screened_step_of_any_lane_makes_no_call_and_is_listed_as_never_run(home, tmp_path, keys, monkeypatch):
    folder = tmp_path / "actors"
    folder.mkdir()
    (folder / "loud.yaml").write_text("format: knight-actor/2\nid: loud\nname: A made up profile\nsources:\n  - title: Made up\n    url: https://example.com/x\n"
                                      "    date: \"2026-12-23\"\nsteps:\n  - technique: T1486\n    lane: scout\n    tool: nmap\n    prediction: alerted\n", encoding="utf-8")
    monkeypatch.setattr(plan, "ACTORS", str(folder))
    doc = plan.make("lab-001", _emulate_scope(tmp_path, keys), keys[1], dry_run=True, rules="actor-1", emulate="loud")
    assert doc["candidates"] == [] and _whys(doc["skipped"]) == ["never run: step 1 (T1486) is a technique the emulate lane denies, so it is listed and no test of it is planned"]


def test_a_scan_whose_technique_the_table_denies_is_never_planned_though_its_step_names_no_test(home, tmp_path, keys, monkeypatch):
    # The screen lists a denied step that names no test and refuses nothing, and this set's scan names none:
    # without the list in the rule the scan would plan with its technique denied. The control is the same plan under the table as it is.
    path = _emulate_scope(tmp_path, keys)
    asked = lambda: plan.make("lab-001", path, keys[1], dry_run=True, rules="actor-1", emulate="akira")  # noqa: E731
    assert sorted(c["lane"] for c in asked()["candidates"]) == ["emulate", "emulate", "scout"]
    _screen_copy(tmp_path, monkeypatch, lambda text: text.replace("denied_techniques: [T1685,", "denied_techniques: [T1046, T1685,"))
    doc = asked()
    assert [c["lane"] for c in doc["candidates"]] == ["emulate", "emulate"]
    [at] = doc["inputs"]["emulation"]["never_run"]
    assert f"never run: step {at} (T1046) is a technique the emulate lane denies, so it is listed and no test of it is planned" in _whys(doc["skipped"])


def test_actor_1_keeps_its_own_copy_of_the_actor_formats_words_equal_to_the_readers():
    from knight import actors
    from knight.rules import actor_1

    assert actor_1.START_STATE == actors.START_STATE and actor_1.REASONS == tuple(sorted(actors.NOT_RUN)) and actor_1.NOT_RUN_KEYS == actors.NOT_RUN_KEYS
    assert actor_1.PROCESS_CHECK.pattern.replace("(", "").replace(")", "") == actors.PROCESS_CHECK.pattern


def test_the_scan_row_plans_the_technique_that_nmaps_own_profile_records():
    import yaml as _yaml

    from knight.rules import actor_1

    assert set(actor_1.ROWS) == {("emulate", "invoke-atomic"), ("scout", "nmap")}
    assert actor_1.ROWS[actor_1.SCAN]["technique"] in _yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))["attack"]
    assert plan.load_weights(None, "actor-1") == {"cost": {"emulate/invoke-atomic/ssh": 1, "scout/nmap/top100": 1}}


@needs_opa
def test_plan_check_reproduces_an_actor_1_plan_and_a_step_changed_by_hand_no_longer_checks_out(home, tmp_path, keys):
    made = plan.make("lab-001", _emulate_scope(tmp_path, keys), keys[1], rules="actor-1", emulate="cl0p")
    assert plan.check(made, keys[1]) == []
    changed = copy.deepcopy(made)
    changed["recorded"]["emulation"]["actor"]["not_run"].pop()
    assert plan.check(changed, keys[1]) != []


@needs_opa
def test_knight_plan_takes_actor_1_beside_emulate_and_no_other_set(home, tmp_path, keys, capsys):
    path = _emulate_scope(tmp_path, keys)
    base = ["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--dry-run"]
    assert cli.main([*base, "--emulate", "cl0p", "--rules", "actor-1"]) == 0
    assert "rules actor-1" in capsys.readouterr().out
    assert cli.main([*base, "--emulate", "cl0p", "--rules", "web-1"]) != 0
    assert "--emulate plans with rule set emulate-1 or actor-1" in capsys.readouterr().err
    # Named without --rules, the default set refuses the newer format and says which set reads it.
    assert cli.main([*base, "--emulate", "cl0p"]) != 0
    assert "rule set actor-1 reads it: add --rules actor-1" in capsys.readouterr().err
    assert cli.main([*base, "--rules", "actor-1"]) != 0
    assert "knight plan --emulate <actor>" in capsys.readouterr().err


def test_the_actor_reader_holds_profiles_atomic_ref_and_imports_nothing_of_knights():
    # scripts/check_repo.py reads actor files with no runtime package installed, so knight.actors imports no Knight
    # module; its copy of the atomic_ref pattern is held equal to profile's here.
    import ast

    from knight import actors, profile

    assert actors.ATOMIC_REF.pattern == profile.ATOMIC_REF.pattern
    tree = ast.parse((ROOT / "src" / "knight" / "actors.py").read_text(encoding="utf-8"))
    named = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not {m for m in named if m and m.split(".")[0] == "knight"}, named




@needs_opa
def test_the_preflight_asks_about_the_call_with_its_account_so_a_lifted_scope_still_needs_a_signature(home, tmp_path, keys):
    # A scope at level autonomous that lifts all three of invoke-atomic's never-auto effects: a call with no account
    # would pass, so the preflight must ask about the call the plan makes, which names its account (credential_use).
    path = _emulate_scope(tmp_path, keys, autonomy={"level": "autonomous", "allow_never_auto": ["privilege_escalation", "persistence", "data_change", "off_plan"]})
    doc = _emulate_dry(path, keys)
    assert plan.preflight(doc, scope.verify(path, keys[1]))["needs_signature"] == [1, 2]


@needs_opa
def test_a_batch_dry_runs_each_emulate_call_with_the_account_its_candidate_names(home, tmp_path, keys, monkeypatch):
    from knight import batch

    path = _emulate_scope(tmp_path, keys)
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery")
    # Recorded as knight plan records it, so the batch reads it as the chain's current plan.
    written, _ = plan.write(made)
    decision.record_plan(made, written.name, None)
    seen = []

    def execute(call, *a, **k):
        seen.append(dict(call))
        raise run.RunError("stopped here by the test")

    monkeypatch.setattr(run, "execute", execute)
    with pytest.raises(batch.BatchError, match="rank 1: stopped here by the test"):
        batch.sign(made, scope.verify(path, keys[1]), keys[1], keys[0], "r9")
    assert [c.get("account") for c in seen] == ["atomic"] and seen[0]["inputs"]["test"] == EMU_TEST


@needs_opa
def test_an_emulation_host_written_as_a_name_is_left_out_with_a_note_and_stops_nothing_else(home, tmp_path, keys):
    # The plan asks the gate before any name is resolved, and the gate takes no emulate call to
    # a name with no address. Failed before: that one refusal at preflight stopped the plan of every other host too.
    name_host = {"authorization": {"mode": "self_owned", "owner_statement": "I own and operate every target in this lab."},
                 "targets": [TARGET], "accounts": [dict(EMU_ACCOUNT, target=TARGET)],
                 "emulation_hosts": [{"host": TARGET, "addresses": [EMU_ADDRESS], "ssh_ed25519": EMU_HOST_PUBLIC}]}
    path = _emulate_scope(tmp_path, keys, **name_host)
    assert scope.verify(path, keys[1])
    alone = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery")
    assert alone["candidates"] == [] and [s["why"] for s in alone["skipped"] if s["entry"] == TARGET] == [NAME_HOST_NOTE]
    # Beside a host written by its address, that one plans, and the note stands.
    other = "172.18.0.9"
    both = {**name_host, "targets": [TARGET, other], "accounts": [dict(EMU_ACCOUNT, target=TARGET), dict(EMU_ACCOUNT, id="second", target=other, credential_ref="lab-second")],
            "authorization": {**name_host["authorization"], "owned": [{"range": other, "statement": "The lab's emulation host, on the lab's own network."}]},
            "start_state": {"kind": "assumed_breach", "identities": ["atomic", "second"]},
            "emulation_hosts": [*name_host["emulation_hosts"], {"host": other, "ssh_ed25519": EMU_HOST_PUBLIC}]}
    doc = plan.make("lab-001", _emulate_scope(tmp_path, keys, **both), keys[1], rules="emulate-1", emulate="lab-discovery")
    assert [(c["target"], c["account"]) for c in doc["candidates"]] == [(other, "second")] * 2
    assert [s["why"] for s in doc["skipped"] if s["entry"] == TARGET] == [NAME_HOST_NOTE]


NAME_HOST_NOTE = ("this emulation host is written as a name, and the gate takes an emulate call to an address alone, so no step of "
                  "the actor plans on it; list it by its IPv4 address")


def test_emulate_1_plans_nothing_on_a_host_written_as_a_name():
    from knight.rules import emulate_1

    step = {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted", "test": EMU_TEST}
    nodes = _emulate_nodes([step], hosts=({"host": TARGET},), accounts=({"id": "atomic", "target": TARGET, "kind": "ssh_key"},))
    jobs, notes = emulate_1._rule_jobs(TARGET, [], nodes)
    assert jobs == [] and [n["why"] for n in notes] == [NAME_HOST_NOTE]


@pytest.mark.parametrize("change", [lambda t: t + "Tests: []\n", lambda t: t.replace("format:", "note: x\nformat:", 1),
                                    lambda t: t.replace("    name:", "    why: x\n    name:", 1)], ids=["a repeated key", "a key too many", "a row's key too many"])
def test_the_plan_refuses_an_allowlist_two_readers_could_read_two_ways(tmp_path, monkeypatch, change):
    # Failed before: the plan read it with PyYAML's safe loader, which takes each of these.
    import shutil

    text = (ROOT / "containers/invoke-atomic" / "allowlist.yaml").read_text(encoding="utf-8")
    assert change(text) != text
    for folder in ("actors", "config"):
        shutil.copytree(ROOT / folder, tmp_path / folder)
    (tmp_path / "containers/invoke-atomic").mkdir(parents=True)
    (tmp_path / "containers/invoke-atomic" / "allowlist.yaml").write_text(text, encoding="utf-8")
    monkeypatch.setattr(plan.gate, "repo_root", lambda: tmp_path)
    assert plan._emulation_input("lab-discovery")["allowlist"] == [dict(zip(("technique", "guid"), ref.split("/"), strict=True)) for ref in EMU_TESTS]
    (tmp_path / "containers/invoke-atomic" / "allowlist.yaml").write_text(change(text), encoding="utf-8")
    with pytest.raises(plan.PlanError, match="^containers/invoke-atomic/allowlist.yaml .*, so no emulate step can be held to it$"):
        plan._emulation_input("lab-discovery")


def test_emulate_1_names_an_account_listed_by_a_range_as_the_gate_does_and_plans_nothing_on_ipv6():
    from knight.rules import emulate_1

    step = {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted", "test": EMU_TEST}
    host = "10.20.0.5"
    by_range = _emulate_nodes([step], hosts=({"host": host},), accounts=({"id": "atomic", "target": "10.20.0.0/24", "kind": "ssh_key"},))
    assert emulate_1._rule_jobs(host, [], by_range)[0] and emulate_1.account({"rule": emulate_1.RULE, "target": host}, by_range) == "atomic"
    # A host account and a range account that both list the host are two identities, so nothing plans.
    two = _emulate_nodes([step], hosts=({"host": host},), identities=("atomic", "wide"),
                         accounts=({"id": "atomic", "target": host, "kind": "ssh_key"}, {"id": "wide", "target": "10.20.0.0/24", "kind": "ssh_key"}))
    assert emulate_1._rule_jobs(host, [], two)[0] == []
    six = "fd00::5"
    jobs, notes = emulate_1._rule_jobs(six, [], _emulate_nodes([step], hosts=({"host": six},), accounts=({"id": "atomic", "target": six, "kind": "ssh_key"},)))
    assert jobs == [] and [n["why"] for n in notes] == ["this emulation host is an IPv6 address, and the emulate image takes IPv4 alone, so no step of the actor plans on it"]


@pytest.mark.parametrize("change", [
    lambda e: e.update(extra="x"),
    lambda e: e["actor"].update(sha256="not a hash"),
    lambda e: e["actor"].update(sha256={"a": 1}),
])
def test_a_recorded_emulation_input_out_of_its_form_is_refused(home, tmp_path, keys, change):
    doc = _emulate_dry(_emulate_scope(tmp_path, keys), keys)
    recorded = copy.deepcopy(doc["recorded"])
    change(recorded["emulation"])
    with pytest.raises(plan.PlanError):
        plan.compute(recorded, "emulate-1")


def test_knight_plan_emulate_dry_run_plans_the_actor_and_check_and_estimate_refuse_it(home, tmp_path, keys, capsys):
    path = _emulate_scope(tmp_path, keys)
    code = cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--emulate", "lab-discovery", "--dry-run"])
    out = capsys.readouterr().out
    assert "rules emulate-1" in out and f"emulate/invoke-atomic/ssh/{EMU_ADDRESS}/step-001" in out, out
    assert code in (0, 2)
    for flags in (["--rules", "web-1", "--emulate", "lab-discovery", "--dry-run"], ["--check", str(tmp_path / "x.plan"), "--emulate", "lab-discovery"]):
        assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), *flags]) != 0
        assert "--emulate" in capsys.readouterr().err


# --- The line a person signs ---------------------------------------------------------------
# The line a person signs a plan batch on names each emulate call's test id beside its host and account, and the item
# that line is made from binds the test, so a batch whose item names another test than its call's is refused. Failed
# before the fix: two steps on one host read the same on the signing line.

@needs_opa
def test_two_steps_on_one_host_print_two_lines_that_name_their_tests(home, tmp_path, keys, monkeypatch):
    from types import SimpleNamespace

    import pairfix
    from knight import batch, profile

    two = {"actor": {"id": "two-steps", "sha256": "0" * 64, "steps": [
        {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted", "test": EMU_TEST},
        {"technique": "T1033", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted",
         "test": "T1033/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}]},
        "allowlist": [{"technique": "T1082", "guid": "cccb070c-df86-4216-a5bc-9fb60c74e27c"},
                      {"technique": "T1033", "guid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}]}
    monkeypatch.setattr(plan, "_emulation_input", lambda actor_id, *_rules: copy.deepcopy(two))
    # The stand-in T1033 test is allowlisted here, so the screen table holds its row, as a real allowlist edit
    # would add one (--check holds every allowlisted technique to a row).
    _screen_copy(tmp_path, monkeypatch, lambda t: t.replace("techniques:\n  T1082:", "techniques:\n  T1033: {name: System Owner/User Discovery, tactics: [TA0007], file_sha256: '" + "0" * 64 + "'}\n  T1082:"))
    path = _emulate_scope(tmp_path, keys)
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="two-steps")
    written, _ = plan.write(made)
    decision.record_plan(made, written.name, None)
    by_test = {c["inputs"]["test"]: c for c in made["candidates"]}
    assert len(by_test) == 2

    # The command line each signs for, and the hash that binds it: the signer holds the one to the other.
    argv = ["pwsh", "-File", "/opt/knight/run.ps1"]
    bound = profile.args_sha256(argv, family=4)

    def execute(call, *a, **k):
        held = by_test[call["inputs"]["test"]]
        return SimpleNamespace(status="dry_run", reasons=[], argv=argv, call=dict(call, args_sha256=bound, exec_sha256=held["exec_sha256"]))

    monkeypatch.setattr(run, "execute", execute)
    signed = batch.sign(made, scope.verify(path, keys[1]), keys[1], keys[0], "r9")
    assert [i["test"] for i in signed["items"]] == [EMU_TEST, "T1033/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"]
    line = batch.summary(signed)
    for test in by_test:
        assert f"on {EMU_ADDRESS} as account atomic, test {test}" in line, line
    # The item binds what the line says: a call of another test is refused under it.
    ref = {"sha256": made["sha256"], "rank": signed["items"][0]["rank"]}
    call = {"engagement": "lab-001", "run_id": "r9", **{f: signed["items"][0][f] for f in batch.BOUND if f in signed["items"][0]},
            "inputs": {"session": "ssh", "port": 22, "test": "T1033/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}
    with pytest.raises(batch.BatchError, match=r"^batch rank 1 test 'T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c' does not match the call's test$"):
        batch.expand(signed, call, ref, signed["signed_by"], keys[1], scope.verify(path, keys[1]))
    # Both ways: an emulate item that names no test approves no emulate call, whatever the
    # call's test, so one call has one test on the signing line. Failed before the fix: expand checked the test only
    # when the item held one.
    # A batch signed whole whose emulate items name no test: the dry run here hands back calls with no test input.
    def untested(call, *a, **k):
        held = by_test[call["inputs"]["test"]]
        inputs = {k2: v for k2, v in call["inputs"].items() if k2 != "test"}
        return SimpleNamespace(status="dry_run", reasons=[], argv=argv, call=dict(call, inputs=inputs, args_sha256=bound, exec_sha256=held["exec_sha256"]))

    monkeypatch.setattr(run, "execute", untested)
    bare = batch.sign(made, scope.verify(path, keys[1]), keys[1], keys[0], "r9")
    assert all("test" not in i for i in bare["items"])
    own = dict(call, inputs={"session": "ssh", "port": 22, "test": EMU_TEST})
    with pytest.raises(batch.BatchError, match=r"^batch rank 1 names no test for this emulate call, so it approves none$"):
        batch.expand(bare, own, ref, bare["signed_by"], keys[1], scope.verify(path, keys[1]))
    # Failed before: a call of the lane that runs no test, as the read of a Caldera operation is, names none on either side, and a signed batch
    # could never cover it.
    reads = dict(call, tool="caldera-import", inputs={"scheme": "https", "port": 8443})
    bare["items"][0] = {**bare["items"][0], "tool": "caldera-import"}
    bare["signature"] = pairfix.pair_signed("batch", batch.canonical_bytes(bare), keys[0])
    assert batch.expand(bare, reads, ref, bare["signed_by"], keys[1], scope.verify(path, keys[1]))["args_sha256"] == bound


# --- The plan-time technique screen ---------------------------------------------------
# knight plan --emulate reads config/emulate-techniques.yaml (the reviewed table) before anything starts and refuses
# an actor when what a step would run, its test or its substitute, is a denied technique, a sub-technique of one, or a
# technique the table files under a denied tactic. A denied step that runs nothing refuses nothing (below), so each step
# here names a test. emulate-1's frozen module is not moved: the screen is in plan.py's emulate input, so a refused actor
# reaches no frozen check, chain or gate.
SCREEN_GUID = "0123abcd-0123-4567-89ab-0123456789ab"


def _screened_actor(tmp_path, monkeypatch, *steps):
    """actors/screened.yaml under tmp_path: lab-discovery's seven steps, then `steps` (technique, extra key, its value),
    from step 8 on; plan reads its actors from there."""
    folder = tmp_path / "actors"
    folder.mkdir()
    text = (ROOT / "actors" / "lab-discovery.yaml").read_text(encoding="utf-8").replace("\nid: lab-discovery\n", "\nid: screened\n")
    for technique, key, value in steps:
        text += (f"  - technique: {technique}\n    lane: emulate\n    tool: invoke-atomic\n" + (f"    {key}: {value}\n" if key else "")
                 + "    prediction: alerted\n")
    (folder / "screened.yaml").write_text(text, encoding="utf-8")
    monkeypatch.setattr(plan, "ACTORS", str(folder))


def _nothing_after_the_screen(monkeypatch):
    """A refusal before anything starts: the frozen check, the first thing make does after the emulate input, fails the
    test if it is reached."""
    def reached(rule_set):
        raise AssertionError("the plan went past the emulate input")
    monkeypatch.setattr(plan.hashing, "frozen_problems", reached)


def test_a_profile_that_orders_a_log_clear_step_is_refused_before_anything_starts(home, tmp_path, keys, monkeypatch):
    path = _emulate_scope(tmp_path, keys)
    _screened_actor(tmp_path, monkeypatch, ("T1070.001", "test", f"T1070.001/{SCREEN_GUID}"))
    _nothing_after_the_screen(monkeypatch)
    with pytest.raises(plan.PlanError) as refused:
        plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="screened")
    assert str(refused.value) == ("actor 'screened': step 8's technique T1070.001 is a technique the emulation screen denies "
                                  "(config/emulate-techniques.yaml), so no step of the actor is planned")


@pytest.mark.parametrize("step, words", [
    (("T1071", "test", f"T1071/{SCREEN_GUID}"), "step 8's technique T1071 is a technique the emulation screen denies"),
    (("T1485", "test", f"T1485/{SCREEN_GUID}"), "step 8's technique T1485 is a technique the emulation screen denies"),
    (("T1562.001", "test", f"T1562.001/{SCREEN_GUID}"), "step 8's technique T1562.001 is a technique the emulation screen denies"),
    (("T1070", "test", f"T1070/{SCREEN_GUID}"), "step 8's technique T1070 is a technique the emulation screen denies"),
    (("T1087", "substitute", f"T1070.004/{SCREEN_GUID}"), "step 8's substitute T1070.004 is a technique the emulation screen denies"),
    (("T1486", "substitute", f"T1490/{SCREEN_GUID}"), "step 8's substitute T1490 is a technique the emulation screen denies"),
    (("T1566.001", "test", f"T1566.001/{SCREEN_GUID}"), "step 8's technique T1566.001 is a technique the emulation screen denies"),
    (("T1087", "substitute", f"T1684.002/{SCREEN_GUID}"), "step 8's substitute T1684.002 is a technique the emulation screen denies"),
], ids=["command and control", "impact", "a sub-technique of a denied one", "indicator removal", "a substitute",
        "a denied stand-in for a denied technique", "social engineering", "social engineering as a stand-in"])
def test_an_actor_step_the_screen_denies_is_refused_whatever_else_it_holds(home, tmp_path, keys, monkeypatch, step, words):
    path = _emulate_scope(tmp_path, keys)
    _screened_actor(tmp_path, monkeypatch, step)
    _nothing_after_the_screen(monkeypatch)
    with pytest.raises(plan.PlanError) as refused:
        plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="screened")
    assert str(refused.value).startswith(f"actor 'screened': {words} (")


def _screen_copy(tmp_path, monkeypatch, edit):
    """The reviewed table, `edit`ed, at tmp_path, and plan reading its screen from there."""
    copy_path = tmp_path / "emulate-techniques.yaml"
    copy_path.write_text(edit((ROOT / "config" / "emulate-techniques.yaml").read_text(encoding="utf-8")), encoding="utf-8")
    monkeypatch.setattr(plan, "SCREEN", str(copy_path))


def test_a_step_whose_technique_the_table_files_under_a_denied_tactic_is_refused(home, tmp_path, keys, monkeypatch):
    path = _emulate_scope(tmp_path, keys)
    _screen_copy(tmp_path, monkeypatch, lambda t: t.replace("tactics: [TA0007]", "tactics: [TA0007, TA0040]"))
    _nothing_after_the_screen(monkeypatch)
    with pytest.raises(plan.PlanError) as refused:
        plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="lab-discovery")
    assert str(refused.value).startswith("actor 'lab-discovery': step 1's technique T1082 is filed under the denied tactic TA0040 (")


@pytest.mark.parametrize("edit", [
    # Only the reader sees a key repeated inside one row, since the row then holds its three keys.
    lambda t: t.replace("tactics: [TA0007],", "tactics: [TA0040], tactics: [TA0007],"),
    lambda t: t.replace("techniques:\n  T1082:", "techniques:\n  <<: {T1082: {name: x, tactics: [TA0040], file_sha256: '" + "a" * 64 + "'}}\n  T1082:"),
    lambda t: t.replace(" T1070,", ""),
    lambda t: t.replace("denied_tactics: [TA0011, TA0040, TA0112]", "denied_tactics: [TA0011, TA0112]"),
    lambda t: t.replace("denied_tactics: [TA0011,", "denied_tactics: [TA0011, TA0011,"),
    lambda t: t.replace("tactics: [TA0007],", "tactics: [TA0007], extra: 1,"),
    lambda t: t.replace("file_sha256: 227c97", "file_sha256: x27c97"),
    lambda t: t.replace("format: knight-emulate-screen/1", "format: knight-emulate-screen/2"),
    lambda t: t.replace("denied_tactics: [TA0011,", "denied_tactics: [TA11,"),
    lambda t: t.replace("denied_techniques: [T1685,", "denied_techniques: [T1685, 1070,"),
    lambda t: t.replace("tactics: [TA0007]", "tactics: []"),
    lambda t: t.replace("techniques:\n  T1082:", "techniques:\n  t1082:"),
    lambda t: "denied_tactics: [",
    lambda t: "",
], ids=["a key repeated in one row", "a merge key", "the floor without T1070", "the floor without TA0040",
        "an id twice in one list", "a row with a fourth key", "a pin that is not hex", "another format", "a tactic id out of form", "a technique id out of form",
        "a row with no tactics", "a row id out of form", "not YAML", "empty"])
def test_a_screen_table_knight_cannot_read_refuses_every_emulate_plan(home, tmp_path, keys, monkeypatch, edit):
    path = _emulate_scope(tmp_path, keys)
    _screen_copy(tmp_path, monkeypatch, edit)
    _nothing_after_the_screen(monkeypatch)
    with pytest.raises(plan.PlanError, match="cannot be read as the emulation technique screen, so no emulate step can be screened"):
        plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="lab-discovery")


def test_a_missing_screen_table_refuses_every_emulate_plan(home, tmp_path, keys, monkeypatch):
    path = _emulate_scope(tmp_path, keys)
    monkeypatch.setattr(plan, "SCREEN", str(tmp_path / "absent.yaml"))
    _nothing_after_the_screen(monkeypatch)
    with pytest.raises(plan.PlanError, match="cannot be read as the emulation technique screen"):
        plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="lab-discovery")


@pytest.mark.parametrize("edit, words", [
    (lambda t: t.replace("tactics: [TA0007],", "tactics: [TA0040], tactics: [TA0007],"), "is repeated, in some case, in one mapping"),
    (lambda t: t.replace(" T1070,", ""), "denied_techniques leaves out T1070, which the emulate lane denies by name"),
], ids=["a repeated key", "the floor"])
def test_a_screen_table_refusal_names_what_is_wrong_with_it(home, tmp_path, keys, monkeypatch, edit, words):
    # Each refusal is the reader's or the floor's own, never the form check's alone.
    path = _emulate_scope(tmp_path, keys)
    _screen_copy(tmp_path, monkeypatch, edit)
    _nothing_after_the_screen(monkeypatch)
    with pytest.raises(plan.PlanError) as refused:
        plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="lab-discovery")
    assert words in str(refused.value)


@needs_opa
def test_plan_check_screens_a_recorded_actor_against_the_table_as_it_stands(home, tmp_path, keys, monkeypatch):
    # A plan made before its technique was denied no longer checks out.
    path = _emulate_scope(tmp_path, keys)
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery")
    assert plan.check(made, keys[1]) == []
    _screen_copy(tmp_path, monkeypatch, lambda t: t.replace("denied_techniques: [T1685,", "denied_techniques: [T1082, T1685,"))
    assert plan.check(made, keys[1]) == [
        "the recorded actor does not pass the emulation screen: actor 'lab-discovery': step 1's technique T1082 is a "
        "technique the emulation screen denies (" + plan.SCREEN + "), so no step of the actor is planned"]


# --- A denied step that runs nothing is listed as never run -------------------------------
# One denied step used to refuse the whole actor even when it named no test or only a safe stand-in, so an actor file could
# not say that the attacker uses T1105 or T1490. Only what would run is refused now.
def _said(doc):
    return [s["why"] for s in doc["skipped"]]


def test_a_denied_step_that_runs_nothing_is_listed_as_never_run_and_the_rest_of_the_actor_plans(home, tmp_path, keys, monkeypatch):
    path = _emulate_scope(tmp_path, keys)
    plain = _emulate_dry(path, keys)
    _screened_actor(tmp_path, monkeypatch, ("T1490", None, None), ("T1486", "substitute", EMU_TEST), ("T1105", None, None),
                    ("T1071.001", None, None))
    doc = plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="screened")
    planned, before = ([(c["key"].rsplit("/", 1)[1], c["inputs"]["test"]) for c in d["candidates"]] for d in (doc, plain))
    assert before and planned == [*before, ("step-009", EMU_TEST)]
    never = [f"never run: step {n} ({t}) is a technique the emulate lane denies, so it is listed and no test of it is planned"
             for n, t in ((10, "T1105"), (11, "T1071.001"), (8, "T1490"))]  # the notes stand in text order
    assert [why for why in _said(doc) if why.startswith("never run:")] == never
    # Each denied step has the one note, and the steps that only want a test keep the frozen set's own word.
    assert [why for why in _said(doc) if any(f"step {n} (" in why for n in (8, 10, 11))] == never
    assert (unknown := [why for why in _said(plain) if why.startswith("unknown:")]) and [why for why in _said(doc) if why.startswith("unknown:")] == unknown
    assert doc["inputs"]["emulation"]["never_run"] == [8, 10, 11]


@pytest.mark.parametrize("technique", ["T1684.001", "T1566.004"])
def test_a_social_engineering_step_with_no_test_is_listed_as_never_run_and_not_as_a_gap(home, tmp_path, keys, monkeypatch, technique):
    # A profile may say that its group calls the help desk. Failed before: the step read `unknown`, a gap to fill.
    path = _emulate_scope(tmp_path, keys)
    plain = _emulate_dry(path, keys)
    _screened_actor(tmp_path, monkeypatch, (technique, None, None))
    doc = plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="screened")
    assert [why for why in _said(doc) if "step 8 (" in why] == [
        f"never run: step 8 ({technique}) is a technique the emulate lane denies, so it is listed and no test of it is planned"]
    assert doc["inputs"]["emulation"]["never_run"] == [8] and len(doc["candidates"]) == len(plain["candidates"]) > 0


def test_an_actor_with_no_such_step_records_what_it_did_before(home, tmp_path, keys):
    doc = _emulate_dry(_emulate_scope(tmp_path, keys), keys)
    assert set(doc["inputs"]["emulation"]) == {"actor", "allowlist"} and not [w for w in _said(doc) if w.startswith("never run")]


def test_a_step_of_another_lane_that_is_denied_is_never_run_too(home, tmp_path, keys, monkeypatch):
    path = _emulate_scope(tmp_path, keys)
    _screened_actor(tmp_path, monkeypatch, ("T1490", None, None))
    actor = tmp_path / "actors" / "screened.yaml"
    head, tail = actor.read_text(encoding="utf-8").split("  - technique: T1490\n", 1)
    actor.write_text(head + "  - technique: T1490\n" + tail.replace("lane: emulate", "lane: scout").replace("tool: invoke-atomic", "tool: nmap"), encoding="utf-8")
    doc = plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="screened")
    assert [w for w in _said(doc) if "step 8 (" in w] == ["never run: step 8 (T1490) is a technique the emulate lane denies, so it is listed and no test of it is planned"]


def test_a_step_with_no_test_whose_technique_the_table_files_under_a_denied_tactic_is_never_run(home, tmp_path, keys, monkeypatch):
    path = _emulate_scope(tmp_path, keys)
    plain = _emulate_dry(path, keys)
    _screen_copy(tmp_path, monkeypatch, lambda t: t.replace("techniques:\n  T1082:", "techniques:\n  T1135: {name: x, tactics: [TA0040], file_sha256: '" + "0" * 64 + "'}\n  T1082:"))
    doc = _emulate_dry(path, keys)
    assert [w for w in _said(doc) if "step 3 (" in w] == ["never run: step 3 (T1135) is a technique the emulate lane denies, so it is listed and no test of it is planned"]
    assert len(doc["candidates"]) == len(plain["candidates"]) > 0


@needs_opa
def test_plan_check_holds_the_never_run_steps_to_the_screen_as_it_stands(home, tmp_path, keys, monkeypatch):
    path = _emulate_scope(tmp_path, keys)
    _screened_actor(tmp_path, monkeypatch, ("T1490", None, None))
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="screened")
    assert plan.check(made, keys[1]) == []
    said = ["the recorded actor does not pass the emulation screen: the steps it records as never run are not the ones the screen denies now"]
    for never in (None, [], [3], [3, 8]):
        edited = copy.deepcopy(made)
        if never is None:
            del edited["recorded"]["emulation"]["never_run"]
        else:
            edited["recorded"]["emulation"]["never_run"] = never
        assert plan.check(edited, keys[1])[-1:] == said, never
    # A technique denied since, on a step that runs nothing: plan again, and it is listed for what it is.
    _screen_copy(tmp_path, monkeypatch, lambda t: t.replace("denied_techniques: [T1685,", "denied_techniques: [T1135, T1685,"))
    assert plan.check(made, keys[1]) == said


@pytest.mark.parametrize("never", [[], [0], [9], [8, 8], [1], [True], ["8"], 8])
def test_never_run_steps_off_their_form_make_no_plan(home, tmp_path, keys, monkeypatch, never):
    # Read from a plan file, so held here: numbers of the actor's own steps that name nothing to run, in order, each once.
    path = _emulate_scope(tmp_path, keys)
    _screened_actor(tmp_path, monkeypatch, ("T1490", None, None))
    recorded = copy.deepcopy(plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="screened")["recorded"])
    recorded["emulation"]["never_run"] = never
    with pytest.raises(plan.PlanError, match="the recorded never-run steps are not numbers of the actor's steps that name nothing to run"):
        plan.compute(recorded, "emulate-1")


# --- The screen's half of not_run ---------------------------------------------
# A format 2 actor names what Knight refuses by rule in not_run. The screen holds that list from its own side, so it can
# neither carry a denied technique past the steps nor hide a step Knight has only not built. The entry tests failed before:
# the screen read the steps alone. The step test is the control: a step that would run a denied technique still stops the whole plan.


def _with_not_run(*entries, steps=None):
    return {"id": "listed", "steps": steps or [_step_with()], "not_run": [{"technique": t, "reason": r, "prediction": "alerted"} for t, r in entries]}


def test_a_step_the_screen_denies_still_stops_the_whole_plan():
    listed = _with_not_run(("T1490", "impact"), steps=[_step_with(), _step_with(technique="T1486", test=f"T1486/{SCREEN_GUID}")])
    with pytest.raises(plan.PlanError) as refused:
        plan._screened(listed, ROOT)
    assert str(refused.value) == ("actor 'listed': step 2's technique T1486 is a technique the emulation screen denies (config/emulate-techniques.yaml), "
                                  "so no step of the actor is planned")


def test_a_format_2_profile_is_screened_by_what_would_run_and_by_its_not_run_list_both():
    # The two rules meet here. Failed before: a denied step refused the profile whatever
    # stood in for it, so two phishing steps the assumed start replaces would have refused Akira whole.
    entry = ("T1490", "impact")
    for step in (_step_with(technique="T1566.001", substitute="start_state"), _step_with(technique="T1684.001", substitute="process_check:helpdesk")):
        rows, never = plan._screened(_with_not_run(entry, steps=[_step_with(), step]), ROOT)
        assert "T1082" in rows and never == []
    assert plan._screened(_with_not_run(entry, steps=[_step_with(), _step_with(technique="T1566.004")]), ROOT)[1] == [2]
    for step, field in ((_step_with(technique="T1566.001", test=f"T1566.001/{SCREEN_GUID}"), "technique T1566.001"),
                        (_step_with(technique="T1087", substitute=f"T1684.002/{SCREEN_GUID}"), "substitute T1684.002")):
        with pytest.raises(plan.PlanError, match=f"step 2's {field} is a technique the emulation screen denies"):
            plan._screened(_with_not_run(entry, steps=[_step_with(), step]), ROOT)
    # The steps passing hides nothing in the other list.
    with pytest.raises(plan.PlanError, match="not_run entry 1's technique T1057 is not one the emulation screen denies"):
        plan._screened(_with_not_run(("T1057", "impact"), steps=[_step_with(technique="T1566.001", substitute="start_state")]), ROOT)


@pytest.mark.parametrize("technique", ["T1486", "T1070.001", "T1105", "T1685"])
def test_the_assumed_start_stands_in_for_no_denied_step_but_social_engineering(technique):
    # A test identity can take the place of a phishing mail, never of encryption or a cleared log. Failed before: the step passed,
    # and its plan said the start stood in for it. The control is the phishing step, which passes.
    stood = [_step_with(), _step_with(technique=technique, substitute="start_state")]
    with pytest.raises(plan.PlanError) as refused:
        plan._screened(_with_not_run(("T1490", "impact"), steps=stood), ROOT)
    assert str(refused.value) == (f"actor 'listed': step 2's technique {technique} is a technique the emulation screen denies (config/emulate-techniques.yaml), "
                                  "and the assumed start stands in for social engineering alone, so it belongs under not_run")
    plan._screened(_with_not_run(("T1490", "impact"), steps=[_step_with(), _step_with(technique="T1566.001", substitute="start_state")]), ROOT)


@pytest.mark.parametrize("technique", ["T1057", "T1082", "T1021.004"])
def test_a_not_run_entry_the_screen_does_not_deny_is_refused(technique):
    with pytest.raises(plan.PlanError) as refused:
        plan._screened(_with_not_run(("T1486", "impact"), (technique, "impact")), ROOT)
    assert str(refused.value) == (f"actor 'listed': not_run entry 2's technique {technique} is not one the emulation screen denies "
                                  "(config/emulate-techniques.yaml), so it belongs under steps, where a plan lists it unknown")


def test_a_not_run_entry_is_denied_by_its_id_its_parents_or_a_denied_tactic(tmp_path, monkeypatch):
    assert "T1082" in plan._screened(_with_not_run(("T1486", "impact"), ("T1573.002", "command_and_control"), ("T1070.001", "indicator_removal"),
                                                   ("T1566.004", "social_engineering")), ROOT)[0]
    # A technique the table files under a denied tactic by its row alone is one the screen denies too.
    _screen_copy(tmp_path, monkeypatch, lambda text: text.replace("tactics: [TA0007]", "tactics: [TA0007, TA0040]"))
    plan._screened(_with_not_run(("T1082", "impact")), ROOT)


@pytest.mark.parametrize("technique, reason, true", [
    ("T1486", "command_and_control", "impact"), ("T1070.001", "defense_impairment", "indicator_removal"),
    ("T1562.001", "impact", "defense_impairment"), ("T1090.003", "impact", "command_and_control"),
    ("T1684.001", "impact", "social_engineering"), ("T1486", "social_engineering", "impact")])
def test_a_not_run_entry_whose_reason_is_not_why_the_technique_is_denied_is_refused(technique, reason, true):
    # Failed before: the screen asked whether a technique is denied and never why, so the score printed a wrong reason.
    with pytest.raises(plan.PlanError) as refused:
        plan._screened(_with_not_run((technique, reason)), ROOT)
    assert str(refused.value) == f"actor 'listed': not_run entry 1's reason is not why Knight refuses {technique}, which is {true}"
    plan._screened(_with_not_run((technique, true)), ROOT)


def test_the_screen_knows_why_each_technique_of_its_floor_is_denied_and_an_id_past_it_takes_any_reason(tmp_path, monkeypatch):
    from knight import actors, emulate_screen

    listed = [t for ids in emulate_screen.REASONS.values() for t in ids]
    assert sorted(listed) == sorted(emulate_screen.DENIED_TECHNIQUES) and len(set(listed)) == len(listed)
    assert set(emulate_screen.REASONS) == set(actors.NOT_RUN)
    assert set(emulate_screen.TACTIC_REASONS) == set(emulate_screen.DENIED_TACTICS)
    # A table may deny more than the floor. By a tactic, the tactic says why; by an id alone, nothing here can.
    _screen_copy(tmp_path, monkeypatch, lambda text: text.replace("tactics: [TA0007]", "tactics: [TA0007, TA0040]").replace("denied_techniques: [T1685,", "denied_techniques: [T1057, T1685,"))
    with pytest.raises(plan.PlanError, match="which is impact$"):
        plan._screened(_with_not_run(("T1082", "indicator_removal")), ROOT)
    for reason in actors.NOT_RUN:
        plan._screened(_with_not_run(("T1057", reason)), ROOT)


@needs_opa
def test_plan_check_screens_a_recorded_not_run_list_too(home, tmp_path, keys):
    path = _emulate_scope(tmp_path, keys)
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery")
    made["recorded"]["emulation"]["actor"]["not_run"] = [{"technique": "T1057", "reason": "impact", "prediction": "alerted"}]
    assert any("not_run entry 1's technique T1057 is not one the emulation screen denies" in p for p in plan.check(made, keys[1]))


# --- The Akira profile -------------------------------------------------------------------
# actors/akira.yaml against what its two sources publish (tests/fixtures/actors/akira-techniques.yaml). Each failed before
# There was no such file.


def _akira():
    from knight import actors

    return actors.load("akira", ROOT / "actors", formats=actors.FORMATS)[0]


def test_the_akira_profile_holds_every_technique_of_its_two_sources():
    import yaml as _yaml

    from knight import actors

    doc = _akira()
    published = _yaml.safe_load((ACTOR_FIXTURE / "akira-techniques.yaml").read_text(encoding="utf-8"))
    advisory, group = published["sources"]
    assert [(s["url"], s["date"]) for s in doc["sources"]] == [(s["url"], s["revised"]) for s in (advisory, group)]
    tables = [t for row in advisory["tables"].values() for t in row]
    assert (len(tables), len(advisory["text"]), len(group["text"])) == (53, 2, 17)
    named = {published["renamed"].get(t, t) for t in (*tables, *advisory["text"], *group["text"])}
    held = [entry["technique"] for entry in (*doc["steps"], *doc["not_run"])]
    assert sorted(held) == sorted(named) and (len(doc["steps"]), len(doc["not_run"])) == (47, 13)
    assert all(actors.TECHNIQUE.fullmatch(t) for t in published["renamed"].values())


def test_the_akira_profile_names_what_runs_what_is_stood_in_for_and_nothing_else():
    steps = _akira()["steps"]
    # Two steps Knight holds what runs, and T1087.002's stand-in: another technique's test, and named as one.
    assert [(s["technique"], s["lane"], s.get("test"), s.get("substitute")) for s in steps
            if "test" in s or s["lane"] != "emulate" or "/" in s.get("substitute", "")] == [
        ("T1046", "scout", None, None),
        ("T1082", "emulate", EMU_TEST, None),
        ("T1087.002", "emulate", None, "T1087.001/f8aab3dd-5990-4bf8-b8ab-2226c951696f")]
    assert [s["technique"] for s in steps if s.get("substitute") == "start_state"] == ["T1078", "T1133", "T1190", "T1566.001", "T1566.002"]
    # Every other step names no test at all, so a plan can only list it as unknown.
    assert sum(1 for s in steps if s["lane"] == "emulate" and not {"test", "substitute"} & set(s)) == 39
    assert {(s["lane"], s["tool"]) for s in steps} == {("emulate", "invoke-atomic"), ("scout", "nmap")}


def test_the_akira_profile_lists_each_technique_knight_refuses_with_its_reason():
    from knight import actors

    doc = _akira()
    by_reason = {}
    for entry in doc["not_run"]:
        by_reason.setdefault(entry["reason"], []).append(entry["technique"])
    assert by_reason == {
        "defense_impairment": ["T1222.001", "T1685", "T1686"],
        "command_and_control": ["T1090", "T1090.003", "T1105", "T1219", "T1572", "T1573.002"],
        "impact": ["T1486", "T1490", "T1531", "T1657"]}
    assert len(actors.not_run_lines(doc["not_run"])) == 13
    # Knight sends nothing for any of them, nor for a break-in stood in for, so a defender has nothing to see.
    assert {entry["prediction"] for entry in doc["not_run"]} == {"invisible"}
    assert {s["prediction"] for s in doc["steps"] if s.get("substitute") == "start_state"} == {"invisible"}
    assert "T1486      not_run       it would harm the host, its data, its service or its owner" in actors.not_run_lines(doc["not_run"])


@pytest.mark.parametrize("actor_id", sorted(path.stem for path in (ROOT / "actors").glob("*.yaml")))
def test_every_actor_knight_ships_passes_the_technique_screen(actor_id):
    from knight import actors

    # No step the screen denies, and no not_run entry it does not: the list of refused techniques is whole and true.
    plan._screened(actors.load(actor_id, ROOT / "actors", formats=actors.FORMATS)[0], ROOT)


def test_emulate_1_refuses_the_akira_profile_by_its_format_since_actor_1_is_the_set_that_reads_it(home, tmp_path, keys):
    path = _emulate_scope(tmp_path, keys)
    with pytest.raises(plan.PlanError) as refused:
        plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="akira")
    assert str(refused.value) == ("actor 'akira': the actor file's format is knight-actor/2, and only knight-actor/1 is read here; "
                                  "rule set actor-1 reads it: add --rules actor-1")


# --- Every allowlisted technique has a row of the table ------------------------
# The repo checker refuses an allowlisted test whose technique has no row; the plan now holds that itself, at make and
# at --check, so a checkout whose allowlist was edited by hand to add a technique the table does not know plans nothing.
def _no_rows(text):
    return text[: text.index("\ntechniques:")] + "\ntechniques: {}\n"


def test_an_allowlisted_technique_with_no_row_of_the_table_refuses_the_plan(home, tmp_path, keys, monkeypatch):
    path = _emulate_scope(tmp_path, keys)
    _screen_copy(tmp_path, monkeypatch, _no_rows)
    _nothing_after_the_screen(monkeypatch)
    with pytest.raises(plan.PlanError) as refused:
        plan.make("lab-001", path, keys[1], dry_run=True, rules="emulate-1", emulate="lab-discovery")
    assert str(refused.value) == ("containers/invoke-atomic/allowlist.yaml lists T1082, T1087.001, which the emulation screen holds no row "
                                  f"for ({plan.SCREEN}), so no emulate step is planned")


@needs_opa
def test_plan_check_holds_a_recorded_allowlist_to_the_table_as_it_stands(home, tmp_path, keys, monkeypatch):
    path = _emulate_scope(tmp_path, keys)
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery")
    _screen_copy(tmp_path, monkeypatch, _no_rows)
    assert plan.check(made, keys[1]) == [
        "the recorded actor does not pass the emulation screen: containers/invoke-atomic/allowlist.yaml lists T1082, "
        f"T1087.001, which the emulation screen holds no row for ({plan.SCREEN}), so no emulate step is planned"]


# --- A hand-edited technique is printed escaped -------------------------------
# Only a plan file edited by hand holds a technique off its form; --check names it in its refusal, so its text is
# printed escaped (its ascii form), never as written, and an id in form is printed as it is.
@needs_opa
def test_plan_check_prints_a_hand_edited_technique_escaped(home, tmp_path, keys):
    path = _emulate_scope(tmp_path, keys)
    made = plan.make("lab-001", path, keys[1], rules="emulate-1", emulate="lab-discovery")
    edited = copy.deepcopy(made)
    # Step 1 runs a test. A denied step that runs nothing is listed as never run and refuses nothing.
    edited["recorded"]["emulation"]["actor"]["steps"][0]["technique"] = "T1070.\x1b[2J"
    problems = plan.check(edited, keys[1])
    assert not any("\x1b" in p for p in problems), problems
    assert any("step 1's technique 'T1070.\\x1b[2J' is a technique the emulation screen denies" in p for p in problems), problems


def test_an_allowlisted_technique_with_no_row_is_named_escaped_when_off_its_form():
    with pytest.raises(plan.PlanError) as refused:
        plan._rowed([{"technique": "T1082"}, {"technique": "T9\x1b[2J"}], {})
    assert "\x1b" not in str(refused.value)
    assert str(refused.value).startswith("containers/invoke-atomic/allowlist.yaml lists 'T9\\x1b[2J', T1082, which")
