import copy
import shutil

import pytest

from knight import cli, gate, plan, scope
from test_plan import TARGET, home, keys, signed  # noqa: F401 - fixtures

pytestmark = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")


def with_candidate(doc, **fields):
    """The plan with one more candidate, the way a rule set that plans exploit work would add it."""
    more = copy.deepcopy(doc)
    c = {"rank": len(more["candidates"]) + 1, "key": f"{fields['lane']}/{fields['tool']}/{fields.get('profile', '-')}/{fields.get('target', TARGET)}", "inputs": {}, "target": TARGET} | fields
    more["candidates"].append(c)
    return more


def made(tmp_path, keys, **changes):
    path = signed(tmp_path, keys, **changes)
    return plan.make("lab-001", path, keys[1]), scope.verify(path, keys[1])


def test_exploit_work_nobody_has_signed_is_planned_and_listed(home, tmp_path, keys):
    doc, verified = made(tmp_path, keys)
    more = with_candidate(doc, lane="infra", tool="metasploit", profile="check")
    checked = plan.preflight(more, verified)
    assert checked["needs_signature"] == [2] and checked["candidates_allowed"] == 1


def test_capture_in_a_listed_segment_is_planned_and_listed(home, tmp_path, keys):
    doc, verified = made(tmp_path, keys, capture=[TARGET])
    assert plan.preflight(with_candidate(doc, lane="capture", tool="tshark"), verified)["needs_signature"] == [2]


def test_work_a_signature_could_not_save_still_stops_planning(home, tmp_path, keys):
    doc, verified = made(tmp_path, keys)
    # Capture with no segment listed: signing alone would not let it through.
    with pytest.raises(plan.PlanError, match="the gate refuses candidate capture/tshark"):
        plan.preflight(with_candidate(doc, lane="capture", tool="tshark"), verified)
    # A tool the catalog has not cleared.
    with pytest.raises(plan.PlanError, match="the gate refuses candidate scout/dnsx"):
        plan.preflight(with_candidate(doc, lane="scout", tool="dnsx"), verified)
    # Exploit work against a target the scope does not name.
    with pytest.raises(plan.PlanError, match="the gate refuses candidate infra/metasploit"):
        plan.preflight(with_candidate(doc, lane="infra", tool="metasploit", profile="check", target="other.lab.test"), verified)


def test_the_gate_reports_a_missing_signature_and_nothing_else(home, tmp_path, keys):
    _, verified = made(tmp_path, keys)
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "infra", "tool": "metasploit", "profile": "check", "target": TARGET, "planned": True}
    unsigned = gate.ask(call, verified)
    assert not unsigned.allow and unsigned.needs_signature
    recon = gate.ask({"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": TARGET}, verified)
    assert recon.allow and not recon.needs_signature


def test_knight_plan_names_the_ranks_that_need_a_signature(home, tmp_path, keys, capsys, monkeypatch):
    path = signed(tmp_path, keys)
    monkeypatch.setattr(plan, "preflight", lambda doc, verified, prover=None: {"policy_sha256": "x", "candidates_allowed": 0, "needs_signature": [1]})
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    assert "needs your signature: ranks 1; sign them in one batch with knight approve --plan --ranks 1" in capsys.readouterr().out
    from knight import audit, decision
    record = [e for e in audit.read("lab-001") if e["kind"] == decision.PLAN][-1]
    assert record["data"]["needs_signature"] == [1]
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    assert "needs your signature: ranks 1" in capsys.readouterr().out


def lab_with_effect(tmp_path, monkeypatch):
    """A copy of the gate and catalog where nmap carries a never-auto effect, so a planned scan needs a signature."""
    import yaml
    from pathlib import Path

    repo = Path(__file__).resolve().parents[1]
    root = tmp_path / "gate-root"
    shutil.copytree(repo / "policy", root / "policy")
    for part in ("catalog", "schemas", "config"):
        shutil.copytree(repo / part, root / part)
    cat = root / "catalog" / "tools.yaml"
    data = yaml.safe_load(cat.read_text())
    data["catalog"]["tools"]["nmap"]["never_auto"] = ["data_change"]
    cat.write_text(yaml.safe_dump(data))
    monkeypatch.setattr(gate, "repo_root", lambda: root)


def test_a_planned_call_refused_only_for_want_of_a_signature_is_marked(home, tmp_path, keys, monkeypatch):
    from knight import run

    lab_with_effect(tmp_path, monkeypatch)
    path = signed(tmp_path, keys)
    verified = scope.verify(path, keys[1])
    base = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {"port_profile": "top100"}}
    planned = run.execute(base | {"plan_sha256": "0" * 64, "rank": 1}, verified, keys[1])
    assert planned.status == "refused" and planned.gate_refused and planned.unsigned_planned
    # Off-plan work refused for want of a signature still counts: planted content could have asked for it.
    off_plan = run.execute(dict(base), verified, keys[1])
    assert off_plan.status == "refused" and off_plan.gate_refused and not off_plan.unsigned_planned
