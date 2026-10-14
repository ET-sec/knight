import copy
import os
import json
import shutil
from decimal import Decimal
from pathlib import Path

import pytest
import yaml

from knight import audit, cli, graph, parse, plan, profile, run, scope

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
FIXTURE = ROOT / "tests" / "fixtures" / "nmap" / "juice-shop.xml"
TARGET = "juice-shop.lab.test"
# A change to the rules, the formula, the weights or the plan's shape changes this value; update it on purpose, never by accident.
PINNED_LAB_PLAN = "2e4818779a467669b684ab1c630805cc89dcccd5b6065ac2d6d1afc2f1ae326b"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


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
    result = run.Result(status="done", call=call)
    data = output if output is not None else FIXTURE.read_bytes()
    result.evidence_sha256 = run.store_evidence(data)
    result.assets = [{"target": target, **a} for a in parse.parse("nmap_xml_v1", data)]
    run.write_record(result, {})


def keys_of(doc) -> list[str]:
    return [c["key"] for c in doc["candidates"]]


# --- the rules -------------------------------------------------------------------


def test_a_fresh_engagement_gets_a_first_look_at_every_target(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys, targets=["b.lab.test", "a.lab.test"]), keys[1])
    assert keys_of(doc) == ["scout/nmap/top100/a.lab.test", "scout/nmap/top100/b.lab.test"]
    assert doc["candidates"][0]["rule"] == "scout.first-look"
    assert doc["candidates"][0]["inputs"] == {"port_profile": "top100"}
    assert doc["selected"] == "scout/nmap/top100/a.lab.test"
    assert doc["recorded"]["graph"] == {"nodes": [], "edges": []} and doc["recorded"]["done"] == []


def test_after_a_top100_scan_the_next_job_widens_the_ports(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert keys_of(doc) == [f"scout/nmap/top1000/{TARGET}"]
    assert doc["candidates"][0]["rule"] == "scout.wider-ports"


def test_a_call_with_no_port_profile_counts_as_the_profile_default(home, tmp_path, keys):
    scan(None)
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [f"scout/nmap/top1000/{TARGET}"]
    # The rule's default must be what the nmap profile actually runs.
    assert profile.load("scout", "nmap").data["inputs"]["port_profile"]["default"] == plan.DEFAULT_PORT_PROFILE


def test_once_both_scans_ran_there_is_nothing_left(home, tmp_path, keys, capsys):
    scan("top100")
    scan("top1000")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert doc["candidates"] == [] and doc["selected"] is None
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 1
    assert "no candidate jobs" in capsys.readouterr().out


def test_only_a_top1000_scan_is_enough(home, tmp_path, keys):
    scan("top1000")
    assert plan.make("lab-001", signed(tmp_path, keys), keys[1])["candidates"] == []


def test_a_scan_that_found_nothing_is_not_proposed_again(home, tmp_path, keys):
    scan("top100", output=b'<nmaprun><host><address addr="10.0.0.9" addrtype="ipv4"/><ports></ports></host></nmaprun>')
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert doc["recorded"]["graph"]["nodes"] == []
    assert keys_of(doc) == [f"scout/nmap/top1000/{TARGET}"]


def test_other_lanes_tools_and_targets_do_not_count_as_a_scan(home, tmp_path, keys):
    run.write_record(run.Result(status="done", call={"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "nmap", "target": TARGET}), {})
    run.write_record(run.Result(status="done", call={"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "zap", "target": TARGET}), {})
    scan("top100", target="other.lab.test", output=b"<nmaprun></nmaprun>")
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [f"scout/nmap/top100/{TARGET}"]


def test_refused_and_failed_calls_do_not_count_as_a_scan(home, tmp_path, keys):
    for status in ("refused", "failed"):
        run.write_record(run.Result(status=status, call={"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {"port_profile": "top100"}}), {})
    assert keys_of(plan.make("lab-001", signed(tmp_path, keys), keys[1])) == [f"scout/nmap/top100/{TARGET}"]


def test_spellings_of_one_target_are_one_job(home, tmp_path, keys):
    scan("top100", target="JUICE-SHOP.lab.test.")
    doc = plan.make("lab-001", signed(tmp_path, keys, targets=[TARGET, "Juice-Shop.Lab.Test"]), keys[1])
    assert keys_of(doc) == [f"scout/nmap/top1000/{TARGET}"]


def test_ranges_exclusions_and_decoys_are_skipped_with_the_reason(home, tmp_path, keys):
    path = signed(
        tmp_path,
        keys,
        targets=["10.0.0.0/24", "10.0.0.5", "10.9.0.7", "kept.lab.test", "gone.lab.test", "lure.lab.test", "a/b"],
        excluded=["10.0.0.0/28", "GONE.lab.test"],
        flagged_decoys=["lure.lab.test."],
    )
    doc = plan.make("lab-001", path, keys[1])
    assert keys_of(doc) == ["scout/nmap/top100/10.9.0.7", "scout/nmap/top100/kept.lab.test"]
    assert doc["skipped"] == [
        {"entry": "10.0.0.0/24", "why": "a range needs host discovery, which no rule in this version does"},
        {"entry": "10.0.0.5", "why": "excluded by the scope"},
        {"entry": "a/b", "why": "not a host name, an IP address or a range"},
        {"entry": "gone.lab.test", "why": "excluded by the scope"},
        {"entry": "lure.lab.test", "why": "flagged as a decoy by the scope"},
    ]


# --- the formula and the order ---------------------------------------------------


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


def test_a_crown_jewel_outranks_a_standard_and_a_low_asset(home, tmp_path, keys):
    path = signed(
        tmp_path,
        keys,
        targets=["a.lab.test", "b.lab.test", "c.lab.test"],
        assets=[{"target": "c.lab.test", "tier": "crown_jewel"}, {"target": "a.lab.test", "tier": "low"}],
    )
    doc = plan.make("lab-001", path, keys[1])
    assert keys_of(doc) == ["scout/nmap/top100/c.lab.test", "scout/nmap/top100/b.lab.test", "scout/nmap/top100/a.lab.test"]
    assert [c["priority"] for c in doc["candidates"]] == ["1.500000", "0.333334", "0.166666"]
    assert doc["candidates"][0]["factors"]["hops_basis"] == "the asset is a crown jewel"


def test_the_highest_tier_wins_and_ranges_name_ip_assets(home, tmp_path, keys):
    path = signed(
        tmp_path,
        keys,
        targets=["10.1.0.4"],
        assets=[{"target": "10.1.0.4", "tier": "low"}, {"target": "10.1.0.0/24", "tier": "crown_jewel"}],
    )
    assert plan.make("lab-001", path, keys[1])["candidates"][0]["factors"]["tier"] == "crown_jewel"


def test_equal_priority_breaks_by_cost_then_by_key(home, tmp_path, keys):
    scan("top100", target="b.lab.test", output=b"<nmaprun></nmaprun>")
    doc = plan.make("lab-001", signed(tmp_path, keys, targets=["c.lab.test", "b.lab.test", "a.lab.test"]), keys[1])
    assert keys_of(doc) == ["scout/nmap/top100/a.lab.test", "scout/nmap/top100/c.lab.test", "scout/nmap/top1000/b.lab.test"]
    assert [c["rank"] for c in doc["candidates"]] == [1, 2, 3]
    assert len({c["priority"] for c in doc["candidates"]}) == 1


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


def test_the_same_inputs_give_the_same_plan_on_another_machine(home, tmp_path, keys, monkeypatch):
    path = signed(tmp_path, keys)
    scan("top100")
    first = plan.make("lab-001", path, keys[1])
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "elsewhere"))
    scan("top100", run_id="another-run")
    second = plan.make("lab-001", path, keys[1])
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_inputs_are_fingerprinted(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    g = graph.build("lab-001")
    assert doc["inputs"]["graph_sha256"] == g["sha256"]
    assert doc["inputs"]["done_sha256"] == g["done_sha256"]
    assert doc["inputs"]["weights_sha256"] == plan._hash(plan.load_weights())
    assert doc["inputs"]["advisor_proposals_sha256"] == plan._hash([])
    assert doc["inputs"]["knowledge_base"] is None
    assert (doc["rules"], doc["advisor"], doc["format"]) == ("scout-1", "off", "knight-plan/1")


def test_the_lab_plan_hash_is_pinned(home, tmp_path, keys):
    # The signature is recorded beside the plan, not in it, so a new key per test run leaves the hash alone.
    scan("top100")
    assert plan.make("lab-001", signed(tmp_path, keys), keys[1])["sha256"] == PINNED_LAB_PLAN


# --- check -----------------------------------------------------------------------


def test_a_plan_reproduces_from_its_recorded_inputs(home, tmp_path, keys, capsys):
    scan("top100")
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    record = Path(out.strip().splitlines()[-1].removeprefix("record: "))
    assert record.name == json.loads(record.read_text())["sha256"] + ".json"
    assert oct(record.stat().st_mode & 0o777) == "0o600"
    assert cli.main(["plan", "--check", str(record), "--pub", str(keys[1])]) == 0
    assert "reproduces: 1 candidates, rank for rank" in capsys.readouterr().out


def test_check_needs_no_live_state(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    shutil.rmtree(home)
    assert plan.check(doc, keys[1]) == []


def mutated(doc, change):
    bad = copy.deepcopy(doc)
    change(bad)
    return bad


@pytest.fixture
def made(home, tmp_path, keys):
    scan("top100")
    return plan.make("lab-001", signed(tmp_path, keys, targets=[TARGET, "b.lab.test"]), keys[1]), keys


def test_a_swapped_rank_fails_the_check(made):
    doc, keys = made

    def swap(d):
        d["candidates"][0], d["candidates"][1] = d["candidates"][1], d["candidates"][0]

    problems = plan.check(mutated(doc, swap), keys[1])
    assert "rank 1 differs when recomputed: the plan holds scout/nmap/top1000/juice-shop.lab.test, recomputing gives scout/nmap/top100/b.lab.test" in problems
    assert "the plan's sha256 does not match its contents" in problems


def test_an_edited_priority_fails_even_with_a_fresh_plan_hash(made):
    doc, keys = made

    def edit(d):
        d["candidates"][1]["priority"] = "9.000000"
        d["sha256"] = plan._hash(plan._body(d))

    problems = plan.check(mutated(doc, edit), keys[1])
    assert problems[0].startswith("rank 2 differs when recomputed")
    assert "recomputing gives a different plan hash" in problems


def test_a_dropped_candidate_fails_the_check(made):
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["candidates"].pop()), keys[1])
    assert "recomputing gives 2 candidates, the plan holds 1" in problems


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda d: d["recorded"]["done"].clear(), "inputs differs when recomputed"),
        (lambda d: d["recorded"]["graph"]["nodes"].pop(), "inputs differs when recomputed"),
        (lambda d: d["recorded"]["weights"].update(exploration_weight="0.9"), "inputs differs when recomputed"),
        (lambda d: d.update(selected="scout/nmap/top1000/juice-shop.lab.test"), "selected differs when recomputed"),
        (lambda d: d.update(skipped=[{"entry": "x", "why": "y"}]), "skipped differs when recomputed"),
        (lambda d: d.update(rules="scout-0"), "rules differs when recomputed"),
        (lambda d: d.update(advisor="on"), "advisor differs when recomputed"),
        (lambda d: d["inputs"].update(knowledge_base="snap"), "inputs differs when recomputed"),
    ],
)
def test_any_changed_input_or_output_fails_the_check(made, change, expected):
    doc, keys = made
    assert expected in plan.check(mutated(doc, change), keys[1])


def test_a_scope_edited_after_signing_fails_the_check(made):
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["recorded"]["scope"]["targets"].append("evil.example")), keys[1])
    assert problems[-1].startswith("recorded inputs do not check out: InvalidSignature")


def test_another_operators_key_fails_the_check(made, tmp_path):
    doc, _ = made
    scope.generate_key(tmp_path / "other.key", tmp_path / "other.pub")
    assert plan.check(doc, tmp_path / "other.pub")[-1].startswith("recorded inputs do not check out: InvalidSignature")


def test_weights_out_of_canonical_form_fail_the_check(made):
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["recorded"]["weights"].update(exploration_weight="0.50")), keys[1])
    assert "the recorded weights are not in canonical form" in problems


def test_a_scope_for_another_engagement_fails_the_check(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    other = plan.make("lab-002", signed(tmp_path, keys, engagement="lab-002"), keys[1])
    doc["recorded"] = other["recorded"]
    assert "the recorded scope is for another engagement" in plan.check(doc, keys[1])


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        ([], "not a knight-plan/1 document"),
        ({"format": "knight-plan/0"}, "not a knight-plan/1 document"),
        ({"format": "knight-plan/1"}, "the plan holds no recorded inputs"),
    ],
)
def test_check_refuses_what_is_not_a_plan(keys, doc, expected):
    assert expected in plan.check(doc, keys[1])


def test_advisor_proposals_are_refused_until_the_advisor_exists(made):
    doc, keys = made
    problems = plan.check(mutated(doc, lambda d: d["recorded"]["advisor_proposals"].append({"lane": "scout"})), keys[1])
    assert problems[-1] == "the plan cannot be recomputed: the advisor is not built; a plan cannot hold advisor proposals yet"


# --- weights ---------------------------------------------------------------------


def weights(**planner):
    doc = {"planner": copy.deepcopy(plan.load_weights())}
    doc["planner"].update(planner)
    return doc


def test_the_shipped_weights_are_canonical():
    w = plan.load_weights()
    assert w == plan.validate_weights({"planner": w})
    assert w["tiers"] == {"crown_jewel": "3", "standard": "2", "low": "1"}
    assert w["cost"] == {"scout/nmap/top100": 1, "scout/nmap/top1000": 5}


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
        ({"cost": {"scout/nmap/top100": -1}}, "whole number from 0 to 1000000"),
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
    toml = (ROOT / "config" / "knight.toml").read_text().replace('"scout/nmap/top100" = 1\n', "")
    (tmp_path / "w.toml").write_text(toml)
    with pytest.raises(plan.PlanError, match="no cost for scout/nmap/top100"):
        plan.make("lab-001", signed(tmp_path, keys), keys[1], tmp_path / "w.toml")


def test_unreadable_weights_are_refused(tmp_path):
    (tmp_path / "bad.toml").write_text("[planner\n")
    for path in (tmp_path / "bad.toml", tmp_path / "missing.toml"):
        with pytest.raises(plan.PlanError, match="cannot read weights"):
            plan.load_weights(path)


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
        plan.compute({"scope": {"targets": ["juİce-shop.lab.test"]}, "done": [], "weights": plan.load_weights(), "advisor_proposals": []})


def test_a_plan_file_that_differs_from_the_plan_is_refused(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path = plan.write(doc)
    assert plan.write(doc) == path  # the same plan is stored once
    path.chmod(0o600)
    path.write_text("{}")
    with pytest.raises(plan.PlanError, match="holds something other than this plan"):
        plan.write(doc)


# --- the command -----------------------------------------------------------------


def test_cli_prints_the_ranking_with_its_factors(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys, targets=["10.0.0.0/24", TARGET])
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    assert "rules scout-1  advisor off" in out
    assert f"    1  0.333334  cost 1   scout/nmap/top100/{TARGET}" in out
    assert "0.666667 reach (standard, 2 hops) x 0.500000 x 1.000000 x 1.000000; scout.first-look: no scan of this target yet" in out
    assert "skipped 10.0.0.0/24: a range needs host discovery" in out


def test_cli_json_prints_the_whole_plan(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert plan.check(doc, keys[1]) == []


def test_cli_check_reports_why_a_plan_does_not_reproduce(home, tmp_path, keys, capsys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    doc["candidates"][0]["priority"] = "1.000000"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc))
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
    ],
)
def test_cli_refuses_incomplete_requests(home, capsys, argv, expected):
    assert cli.main(argv) == 2
    assert expected in capsys.readouterr().err


def test_entries_that_are_not_text_are_ignored():
    w = plan.load_weights()
    sc = {"targets": [7, None, "a.lab.test"], "excluded": [7], "flagged_decoys": [], "assets": [{"target": 7, "tier": "crown_jewel"}, "x"]}
    out = plan.compute({"scope": sc, "done": [], "weights": w, "advisor_proposals": []})
    assert [c["key"] for c in out["candidates"]] == ["scout/nmap/top100/a.lab.test"]
    assert out["candidates"][0]["factors"]["tier"] == "standard"


# --- against the real lab ---------------------------------------------------------

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


@live
def test_plan_run_plan_check_against_the_lab(home, tmp_path, keys, capsys):
    """The selector closes the loop: its top job runs, the next plan moves on, and both plans reproduce."""
    from knight import lab

    lab.up()
    path = signed(tmp_path, keys, limits={"requests_per_second_per_target": 5})
    first = plan.make("lab-001", path, keys[1])
    assert first["selected"] == f"scout/nmap/top100/{TARGET}"
    top = first["candidates"][0]
    call = {"engagement": "lab-001", "run_id": "plan-live", "lane": top["lane"], "tool": top["tool"], "target": top["target"], "inputs": top["inputs"]}
    (tmp_path / "call.json").write_text(json.dumps(call))
    assert cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--call", str(tmp_path / "call.json")]) == 0
    second = plan.make("lab-001", path, keys[1])
    assert second["selected"] == f"scout/nmap/top1000/{TARGET}"
    assert any(n["kind"] == "service" and n["port"] == 3000 for n in second["recorded"]["graph"]["nodes"])
    for doc in (first, second):
        assert plan.check(doc, keys[1]) == []
