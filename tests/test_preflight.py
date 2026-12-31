import copy
import shutil

import gitrepo
import pytest
import stockexploit
from opabin import needs_opa

from knight import binding, cli, gate, plan, scope, tools
from test_plan import TARGET, home, keys, signed  # noqa: F401 - fixtures

pytestmark = needs_opa


def with_candidate(doc, **fields):
    """The plan with one more candidate, the way a rule set that plans exploit work would add it."""
    more = copy.deepcopy(doc)
    c = {"rank": len(more["candidates"]) + 1, "key": f"{fields['lane']}/{fields['tool']}/{fields.get('profile', '-')}/{fields.get('target', TARGET)}", "inputs": {}, "target": TARGET} | fields
    more["candidates"].append(c)
    return more


def made(tmp_path, keys, **changes):
    path = signed(tmp_path, keys, **changes)
    return plan.make("lab-001", path, keys[1]), scope.verify(path, keys[1])


def test_exploit_work_nobody_has_signed_is_planned_and_listed(home, tmp_path, keys, monkeypatch):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    doc, verified = made(tmp_path, keys)
    more = with_candidate(doc, **stockexploit.CALL)
    checked = plan.preflight(more, verified)
    assert checked["needs_signature"] == [2] and checked["candidates_allowed"] == 1


SENSOR = {"name": "sensor-a", "host": "192.0.2.9", "daemon_id": "sensor-1", "interface": "eth1", "segments": [TARGET]}
CONSENT = {"segment": TARGET, "owner_consent_ref": "consent-1"}


def test_capture_in_a_listed_segment_on_its_sensor_is_planned_and_listed(home, tmp_path, keys):
    # Failed before: the preflight named the lanes daemon and no sensor, so no capture could be planned.
    doc, verified = made(tmp_path, keys, capture=[TARGET], capture_sensors=[SENSOR], capture_consent=[CONSENT])
    asked = {"sensor": "sensor-a", "keep": "first_128_bytes"}
    assert plan.preflight(with_candidate(doc, lane="capture", tool="tshark", inputs=asked), verified)["needs_signature"] == [2]
    with pytest.raises(plan.PlanError, match="the gate refuses candidate capture/tshark"):
        plan.preflight(with_candidate(doc, lane="capture", tool="tshark", inputs={**asked, "keep": "full"}), verified)


def test_a_capture_in_a_listed_segment_with_no_sensor_named_stops_planning(home, tmp_path, keys):
    # A listed segment alone was enough before; the gate now also asks for the sensor and the owner's consent.
    doc, verified = made(tmp_path, keys, capture=[TARGET], capture_sensors=[SENSOR], capture_consent=[CONSENT])
    with pytest.raises(plan.PlanError, match="the gate refuses candidate capture/tshark"):
        plan.preflight(with_candidate(doc, lane="capture", tool="tshark"), verified)


def test_work_a_signature_could_not_save_still_stops_planning(home, tmp_path, keys, monkeypatch):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    doc, verified = made(tmp_path, keys)
    # Capture with no segment listed: signing alone would not let it through.
    with pytest.raises(plan.PlanError, match="the gate refuses candidate capture/tshark"):
        plan.preflight(with_candidate(doc, lane="capture", tool="tshark"), verified)
    # A tool the catalog has not cleared.
    with pytest.raises(plan.PlanError, match="the gate refuses candidate scout/testssl"):
        plan.preflight(with_candidate(doc, lane="scout", tool="testssl"), verified)
    # Exploit work against a target the scope does not name.
    with pytest.raises(plan.PlanError, match="the gate refuses candidate infra/stock-exploit"):
        plan.preflight(with_candidate(doc, **stockexploit.CALL, target="other.lab.test"), verified)


def test_the_gate_reports_a_missing_signature_and_nothing_else(home, tmp_path, keys, monkeypatch):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    _, verified = made(tmp_path, keys)
    call = {"engagement": "lab-001", "run_id": "r1", **stockexploit.CALL, "target": TARGET, "planned": True}
    unsigned = gate.ask(call, verified)
    assert not unsigned.allow and unsigned.needs_signature
    recon = gate.ask({"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": TARGET}, verified)
    assert recon.allow and not recon.needs_signature


def test_knight_plan_names_the_ranks_that_need_a_signature(home, tmp_path, keys, capsys, monkeypatch):
    path = signed(tmp_path, keys)
    monkeypatch.setattr(plan, "preflight", lambda doc, verified, prover=None: {"policy_sha256": "x", "candidates_allowed": 0, "needs_signature": [1]})
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    assert "needs your signature: ranks 1; sign them in one batch with:" in capsys.readouterr().out
    from knight import audit, decision
    record = [e for e in audit.read("lab-001") if e["kind"] == decision.PLAN][-1]
    assert record["data"]["needs_signature"] == [1]
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    assert "needs your signature: ranks 1" in capsys.readouterr().out


def lab_with_effect(tmp_path, monkeypatch):
    """A copy of the gate and catalog where naabu, the planned first look, carries a never-auto effect, so it needs a signature.

    The effect is privilege_escalation, which the gate holds to a signature like every never-auto effect and nothing in
    the harness reads otherwise. It was data_change until the change log came: a call whose catalog row carries
    data_change and has no change log kind (changelog.KINDS, a scout tool has none) is refused before the dry run
    returns (changelog.NO_KIND), ahead of the plan's own bookkeeping, a shape no shipped profile has."""
    import yaml
    from pathlib import Path

    repo = Path(__file__).resolve().parents[1]
    root = tmp_path / "gate-root"
    shutil.copytree(repo / "policy", root / "policy")
    for part in ("catalog", "config"):
        shutil.copytree(repo / part, root / part)
    cat = root / "catalog" / "tools.yaml"
    data = yaml.safe_load(cat.read_text())
    data["catalog"]["tools"]["naabu"]["never_auto"] = ["privilege_escalation"]
    cat.write_text(yaml.safe_dump(data))
    # The gate loads its rule files only from a root where git tracks them.
    (root / "scripts").mkdir()
    shutil.copy(repo / "scripts" / "tracked.py", root / "scripts" / "tracked.py")
    gitrepo.init(root)
    gitrepo.stage(root, *gate.RULE_FILES, "scripts/tracked.py")
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    # The harness reads the catalog once per call and hands those bytes to the gate (binding.read_catalog), so the
    # copy has to be the catalog the hash reads as well.
    monkeypatch.setattr(tools, "repo_root", lambda: root)


def test_a_rank_waiting_for_a_signature_is_plan_bookkeeping_and_a_forged_one_is_not(home, tmp_path, keys, capsys, monkeypatch):
    import json

    from knight import audit, credential, dispatch, run

    lab_with_effect(tmp_path, monkeypatch)
    path = signed(tmp_path, keys)
    out = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(out), "--run-id", "r1"]) == 0
    said = capsys.readouterr().out
    assert "needs your signature: ranks 1; sign them in one batch with:" in said and "--ranks 1 --out <batch file>" in said
    calls = json.loads(out.read_text())
    verified = scope.verify(path, keys[1])
    waiting = run.execute(calls[0], verified, keys[1])
    assert waiting.status == "refused" and not waiting.gate_refused
    assert "rank 1 waits for your signature" in waiting.reasons[0]
    assert [e["data"]["claim_refused"] for e in audit.read("lab-001") if e["kind"] == "call"] == [True]
    # Many waiting ranks never pause the run, and the run credential does not count them at renewal.
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: verified, verified)
    results = dispatch.execute_many([dict(calls[0]) for _ in range(4)], verified, keys[1], workers=1)
    assert results.paused is None and all("waits for your signature" in r.reasons[0] for r in results)
    assert cred._refused_since_renewal() == 0
    assert cred.renew() is True
    # A rank of the real plan with another target is not that rank: the gate answers it, and that counts.
    other = run.execute(dict(calls[0], target="other.lab.test"), verified, keys[1])
    assert other.status == "refused" and other.gate_refused
    # A plan gone stale since (that refusal moved the chain) still lists the same waiting rank.
    again = run.execute(dict(calls[0]), verified, keys[1])
    assert "waits for your signature" in again.reasons[0] and not again.gate_refused
    # A made-up plan reference reaches the gate and counts: three of them pause the run.
    forged = dispatch.execute_many([dict(calls[0], plan_sha256=f"{n:064x}") for n in range(3)], verified, keys[1], workers=1)
    assert forged.paused is not None and all(r.gate_refused for r in forged)


def with_hash(call):
    """The call with the exec_sha256 the harness computes for it, as run.execute sets it before these checks."""
    return call | {"exec_sha256": binding.exec_sha256(call["lane"], call["tool"], call.get("profile"), call["inputs"])}


def test_a_waiting_rank_whose_exec_hash_moved_is_refused_at_claim_and_never_counted(home, tmp_path, keys, capsys, monkeypatch):
    import json

    from knight import audit, credential, dispatch, run

    lab_with_effect(tmp_path, monkeypatch)
    path = signed(tmp_path, keys)
    out = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(out), "--run-id", "r1"]) == 0
    calls = json.loads(out.read_text())
    verified = scope.verify(path, keys[1])
    # After planning, a limit the hash covers moves: the harness's hash for the waiting rank is no longer its candidate's.
    monkeypatch.setattr(binding, "CPUS", "2")
    drifted = run.execute(dict(calls[0]), verified, keys[1])
    assert drifted.status == "refused" and not drifted.gate_refused
    assert drifted.failure_class == "policy"
    assert "in exec_sha256" in drifted.reasons[0] and "plan again" in drifted.reasons[0]
    assert [e["data"]["claim_refused"] for e in audit.read("lab-001") if e["kind"] == "call"] == [True]
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: verified, verified)
    results = dispatch.execute_many([dict(calls[0]) for _ in range(4)], verified, keys[1], workers=1)
    assert results.paused is None and all("plan again" in r.reasons[0] and not r.gate_refused for r in results)
    assert cred._refused_since_renewal() == 0


def test_exec_drift_answers_only_a_call_its_plan_chose(home, tmp_path, keys, capsys, monkeypatch):
    import json

    from knight import audit, decision

    lab_with_effect(tmp_path, monkeypatch)
    path = signed(tmp_path, keys)
    out = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(out), "--run-id", "r1"]) == 0
    call = with_hash(json.loads(out.read_text())[0])
    verified = scope.verify(path, keys[1])
    ref = {"sha256": call["plan_sha256"], "rank": call["rank"]}
    assert decision.exec_drift(call, ref, verified) is None
    moved = dict(call, exec_sha256="0" * 64)
    assert "in exec_sha256; the profile, catalog entry, images or limits changed since the plan was made: plan again" in decision.exec_drift(moved, ref, verified)
    # A call that is not the candidate in what its author chose goes on to the gate, whatever its hash.
    assert decision.exec_drift(dict(moved, target="other.lab.test"), ref, verified) is None
    # A plan recorded before candidates carried the hash: plan again.
    entries = audit.read("lab-001")
    for c in next(e for e in entries if e["kind"] == decision.PLAN)["data"]["candidates"]:
        c.pop("exec_sha256")
    monkeypatch.setattr(audit, "verified_entries", lambda text, engagement=None: entries)
    assert "records no exec_sha256, so it was made before plans bound what a call runs: plan again" in decision.exec_drift(call, ref, verified)


def test_a_waiting_list_that_is_not_a_list_matches_nothing(home, tmp_path, keys, capsys, monkeypatch):
    import json

    from knight import audit, decision

    lab_with_effect(tmp_path, monkeypatch)
    path = signed(tmp_path, keys)
    out = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(out), "--run-id", "r1"]) == 0
    call = with_hash(json.loads(out.read_text())[0])
    entries = audit.read("lab-001")
    plan_entry = next(e for e in entries if e["kind"] == decision.PLAN)
    ref = {"sha256": call["plan_sha256"], "rank": call["rank"]}
    # The control: the record as written lists the rank, so the None below comes from the changed list alone.
    assert "waits for your signature" in decision.awaiting_signature(call, ref, scope.verify(path, keys[1]))
    plan_entry["data"]["needs_signature"] = "1"
    monkeypatch.setattr(audit, "verified_entries", lambda text, engagement=None: entries)
    assert decision.awaiting_signature(call, ref, scope.verify(path, keys[1])) is None
    # Another scope's record matches nothing either.
    other = signed(tmp_path, keys, targets=["juice-shop.lab.test", "other.lab.test"])
    assert decision.awaiting_signature(call, ref, scope.verify(other, keys[1])) is None


def test_records_of_one_plan_that_disagree_match_nothing(home, tmp_path, keys, capsys, monkeypatch):
    import copy
    import json

    from knight import audit, decision

    lab_with_effect(tmp_path, monkeypatch)
    path = signed(tmp_path, keys)
    out = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(out), "--run-id", "r1"]) == 0
    call = with_hash(json.loads(out.read_text())[0])
    entries = audit.read("lab-001")
    first = next(e for e in entries if e["kind"] == decision.PLAN)
    ref = {"sha256": call["plan_sha256"], "rank": call["rank"]}
    # The control: an identical second record still matches, so the None below comes from the disagreement alone.
    same = copy.deepcopy(first)
    same["seq"] = first["seq"] + 100
    monkeypatch.setattr(audit, "verified_entries", lambda text, engagement=None: [*entries, same])
    assert "waits for your signature" in decision.awaiting_signature(call, ref, scope.verify(path, keys[1]))
    forged = copy.deepcopy(first)
    forged["seq"] = first["seq"] + 100
    forged["data"]["selected"] = "something else"
    monkeypatch.setattr(audit, "verified_entries", lambda text, engagement=None: [*entries, forged])
    assert decision.awaiting_signature(call, ref, scope.verify(path, keys[1])) is None


def test_awaiting_signature_reads_only_a_verified_chain(home, tmp_path, keys, monkeypatch):
    from knight import audit, decision

    monkeypatch.setattr(audit, "read_text", lambda engagement: (_ for _ in ()).throw(audit.AuditError("broken")))
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {}}
    assert decision.awaiting_signature(call, {"sha256": "0" * 64, "rank": 1}, {}) is None


def test_a_batch_dry_run_names_a_rank_waiting_for_a_signature_before_the_gate(home, tmp_path, keys, capsys, monkeypatch):
    # Failed before its fix: knight run --calls --dry-run asked the gate about a rank its plan lists as
    # waiting for a signature, where the real run refuses it before the gate as plan bookkeeping.
    import json

    from knight import audit

    lab_with_effect(tmp_path, monkeypatch)
    path = signed(tmp_path, keys)
    out = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(out), "--run-id", "r1"]) == 0
    capsys.readouterr()
    calls = json.loads(out.read_text())
    entries = audit.read("lab-001")
    monkeypatch.setattr(cli.gate, "ask", lambda *a, **k: pytest.fail("the dry run asked the gate about a rank waiting for a signature"))
    assert cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(out), "--dry-run"]) == 2
    shown = capsys.readouterr().out
    assert "  refused before the gate:\n    - plan " in shown and " rank 1 waits for your signature: sign it with knight approve --plan and run it with --batch\n" in shown
    assert shown.endswith(f"dry run: {len(calls)} calls, 0 allowed, {len(calls)} refused; nothing ran and nothing was written\n")
    assert audit.read("lab-001") == entries


# --- Identity exploit work is planned on knight-net under a knight-net scope alone --
# jwt_tool live runs only on knight-net, which a call reaches only when the signed scope names it as its web_daemon, and
# the planner places it there by the candidate's class. Each test failed before: the
# preflight named no class, and the gate allowed identity exploit work on lanes.
def test_preflight_names_each_candidates_class_to_the_planner(home, tmp_path, keys, monkeypatch):
    from knight import daemons

    stockexploit.in_catalog(monkeypatch, tmp_path)
    seen = set()
    planned = daemons.planned_role
    monkeypatch.setattr(daemons, "planned_role", lambda lane, s, cls="": seen.add((lane, cls)) or planned(lane, s, cls))
    doc, verified = made(tmp_path, keys)
    seen.clear()
    plan.preflight(with_candidate(doc, **stockexploit.CALL), verified)
    assert ("infra", "exploit") in seen and all(cls for _, cls in seen), seen


def test_identity_exploit_work_is_planned_under_a_knight_net_scope_alone(home, tmp_path, keys):
    # Under a scope that names no knight-net no signature saves it, so planning stops, in the gate's identity words.
    doc, verified = made(tmp_path, keys)
    with pytest.raises(plan.PlanError, match="the gate refuses candidate identity/jwt_tool") as refused:
        plan.preflight(with_candidate(doc, lane="identity", tool="jwt_tool", profile="live"), verified)
    assert "exploit class identity work, which runs only on knight-net" in str(refused.value)
    # Under a knight-net scope it is planned there and listed for a signature.
    (tmp_path / "net").mkdir()
    doc, verified = made(tmp_path / "net", keys, web_daemon="knight-net")
    inputs = {"scheme": "http", "port": 3000, "attack": "alg_none", "check": "whoami"}
    more = with_candidate(doc, lane="identity", tool="jwt_tool", profile="live", inputs=inputs)
    assert plan.preflight(more, verified)["needs_signature"] == [more["candidates"][-1]["rank"]]
