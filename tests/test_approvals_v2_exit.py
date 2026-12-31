"""Approvals bind what a call runs, through exec_sha256.

1. An approval signed before a profile `memory` edit is refused.
2. A standing approval stops covering an exploit profile once a memory or an
   image edit lands after its plan record: the planned call is refused at
   claim, before the gate, so no run pauses for it, and the same call off
   the plan finds no entry at the gate. No epoch profile exists before
   Phase 5, so the test drives a test-only exploit profile (tests/test_run.py
   `check_profile`); the real epoch profile gets the same test when it lands.
3. A planned call whose recomputed `exec_sha256` differs from its candidate
   is refused at claim.
4. A `last_reviewed` bump leaves `exec_sha256` unchanged, and an approval
   signed before it still holds.
5. A caller-supplied `isolation`, `exec_sha256` or `artifact_proofs` is
   replaced by the harness value in the gate input, for `knight run` and for
   `knight gate check`.
6. GA-305a: a tool lock edit in a build folder moves the exec_sha256 of the
   calls built from it, so a standing entry, a per-call approval and a plan
   candidate bound to the old hash each refuse.

Each runs through the harness's own path (run.execute, the command line and
the real gate where the gate decides) on the fake container backend of
tests/test_run.py, so no Docker daemon is reached. The hash itself, input by
input, is tested in tests/test_binding.py; decision 0021 records the design.
"""

import json
import re
import shutil
from pathlib import Path

import fakebackend
import pytest
import sealed
import yaml
from opabin import needs_opa

from knight import approval, audit, binding, cli, credential, decision, dispatch, failure, layout, plan, profile, run, scope
from test_binding import read_from
from test_decision import planned
from test_run import CHECK, EXAMPLE, SCAN, TEST_TAG, check_profile, docker, home, verified  # noqa: F401 - fixtures

ROOT = Path(__file__).resolve().parents[1]
FORGED = {"exec_sha256": "f" * 64, "isolation": "none", "network_mode": "host", "effective_class": "free", "artifact_proofs": [{"sha256": "0" * 64}]}
HARNESS_ONLY = {"isolation", "network_mode", "effective_class", "artifact_proofs"}
# What the gate says when an exploit class call reaches it with no approval that covers it.
NEEDS_SIGNATURE = "\"stock-exploit\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"


def copy_root(tmp_path: Path) -> Path:
    """A copy of what the hash reads: the catalog, the profiles, every build folder and the wrapper tree that nmap's
    and naabu's folders build in (images.WRAPPED)."""
    root = tmp_path / "repo"
    folders = ["catalog", "profiles", "sandbox/wrapper"] + [layout.place(n) for n in layout.holding(ROOT)]
    for name in folders:
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    return root


def hash_from(root: Path, monkeypatch) -> None:
    """Every exec_sha256 the harness, the planner and the CLI compute, and every profile the harness runs, reads `root`
    in place of the checkout."""
    read_from(root, monkeypatch)


def set_memory(path: Path, value: str) -> None:
    text, n = re.subn(r"(?m)^memory: .*$", f"memory: {value}", path.read_text(encoding="utf-8"))
    path.write_text(text if n else text + f"memory: {value}\n", encoding="utf-8")


def standing_scope(tmp_path: Path, exec_sha256: str):
    """The lab scope at autonomy `standing`, with one entry for the stock exploit call bound to `exec_sha256`, signed with a throwaway key."""
    entry = {"lane": "infra", "tool": "stock-exploit", "profile": "check", "target": CHECK["target"], "exec_sha256": exec_sha256, "expires": "2027-12-31T23:59:59Z"}
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"] |= {"autonomy": {"level": "standing"}, "standing_approvals": [entry]}
    path = tmp_path / "standing.yaml"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "standing.key", tmp_path / "standing.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), private, public


# 1 ---------------------------------------------------------------------------------------------------------------------


@needs_opa
def test_exit_an_approval_signed_before_a_memory_edit_is_refused(verified, home, docker, check_profile, rootless_daemon):
    signed = approval.sign(run.execute(dict(CHECK), verified[0], verified[2], dry_run=True).call, "operator-1", verified[1])
    # The memory edit leaves the command line, and so args_sha256, alone.
    check_profile["memory"] = "2g"
    refused = run.execute(dict(CHECK), verified[0], verified[2], approval_doc=signed)
    assert refused.status == "refused"
    assert any("approval exec_sha256" in reason for reason in refused.reasons), refused.reasons
    assert refused.call["args_sha256"] == signed["args_sha256"] and refused.call["exec_sha256"] != signed["exec_sha256"]
    assert docker.calls == []
    # Refused before its spend: the nonce stays unspent.
    assert approval.spent_at(audit.entries("lab-001"), signed["nonce"]) is None
    # The control: an approval signed over the edited profile runs the same call.
    again = approval.sign(run.execute(dict(CHECK, run_id="s2"), verified[0], verified[2], dry_run=True).call, "operator-1", verified[1])
    ran = run.execute(dict(CHECK, run_id="s2"), verified[0], verified[2], approval_doc=again)
    assert ran.status == "done", ran.reasons


# 2 ---------------------------------------------------------------------------------------------------------------------


def _image_edit(data):
    # The profile moves from the image Knight builds from its folder to another image, pinned by digest.
    data.pop("build", None)
    data["image"] = "example.test/check@sha256:" + "a" * 64


EDITS = {"memory": lambda data: data.update(memory="2g"), "image": _image_edit}


@needs_opa
@pytest.mark.parametrize("edit", sorted(EDITS))
def test_exit_a_standing_approval_stops_covering_an_exploit_profile_once_an_edit_lands_after_its_plan_record(tmp_path, home, docker, check_profile, rootless_daemon, edit):
    signed_hash = binding.exec_sha256("infra", "stock-exploit", "check", {})
    verified_scope, _, public = standing_scope(tmp_path, signed_hash)
    candidate = {"rank": 1, "key": f"infra/stock-exploit/check/{CHECK['target']}", **{k: CHECK[k] for k in ("lane", "tool", "profile", "target", "inputs")}, "exec_sha256": signed_hash}
    sha = "5" * 64
    audit.append("lab-001", "plan", {"sha256": sha, "scope_sha256": decision.scope_sha256(verified_scope), "chain_head": None, "inputs": {"scope_sha256": decision.scope_sha256(verified_scope)}, "candidates": [candidate]})
    ran = run.execute(dict(CHECK, plan_sha256=sha, rank=1), verified_scope, public)
    assert ran.status == "done", ran.reasons
    assert sealed.body(ran.record)["approval_basis"] == "standing"
    # The edit lands after the plan record: the harness's hash for the call moves, and the entry names the old one.
    EDITS[edit](check_profile)
    assert binding.exec_sha256("infra", "stock-exploit", "check", {}) != signed_hash
    started = len(docker.calls)
    refused = run.execute(dict(CHECK, run_id="s2", plan_sha256=sha, rank=1), verified_scope, public)
    # Refused at claim, before the gate, as plan bookkeeping: the operator's edit never reads as injection.
    assert refused.status == "refused" and not refused.gate_refused
    assert refused.failure_class == failure.POLICY
    assert f"the call differs from plan {sha[:12]} rank 1 in exec_sha256" in refused.reasons[0] and "plan again" in refused.reasons[0]
    assert sealed.body(refused.record)["claim_refused"] is True
    assert len(docker.calls) == started
    # The entry itself stopped covering the call: the same call off the plan reaches the gate, which finds no entry
    # for the new hash.
    off_plan = run.execute(dict(CHECK, run_id="s3"), verified_scope, public)
    assert off_plan.status == "refused" and off_plan.gate_refused
    assert NEEDS_SIGNATURE in off_plan.reasons
    assert len(docker.calls) == started


@needs_opa
def test_drifted_standing_calls_never_pause_the_run(tmp_path, home, docker, check_profile, rootless_daemon):
    signed_hash = binding.exec_sha256("infra", "stock-exploit", "check", {})
    verified_scope, _, public = standing_scope(tmp_path, signed_hash)
    candidate = {"rank": 1, "key": f"infra/stock-exploit/check/{CHECK['target']}", **{k: CHECK[k] for k in ("lane", "tool", "profile", "target", "inputs")}, "exec_sha256": signed_hash}
    sha = "5" * 64
    audit.append("lab-001", "plan", {"sha256": sha, "scope_sha256": decision.scope_sha256(verified_scope), "chain_head": None, "candidates": [candidate]})
    check_profile["memory"] = "2g"
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: verified_scope, verified_scope)
    calls = [dict(CHECK, run_id="r1", plan_sha256=sha, rank=1) for _ in range(dispatch.PAUSE_AFTER_REFUSALS + 1)]
    results = dispatch.execute_many(calls, verified_scope, public, workers=1)
    assert results.paused is None
    assert all(r.status == "refused" and not r.gate_refused and "plan again" in r.reasons[0] for r in results)
    assert not [e for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]
    assert cred._refused_since_renewal() == 0
    assert docker.calls == []


# 3 ---------------------------------------------------------------------------------------------------------------------


@needs_opa
def test_exit_a_planned_call_whose_recomputed_hash_differs_from_its_candidate_is_refused_at_claim(tmp_path, home, docker, capsys, monkeypatch):
    root = copy_root(tmp_path)
    hash_from(root, monkeypatch)
    keys = (tmp_path / "op.key", tmp_path / "op.pub")
    scope.generate_key(*keys)
    path, doc, calls = planned(tmp_path, keys, capsys)
    call = calls[0]
    (candidate,) = [c for c in doc["candidates"] if c["rank"] == call["rank"]]
    assert candidate["exec_sha256"] == call["exec_sha256"]
    # After planning, the planned profile's file gains a memory line: the harness recomputes the hash at claim.
    _, rel, _ = profile.read(call["lane"], call["tool"], root, call.get("profile"))
    set_memory(root / rel, "2g")
    result = run.execute(dict(call), scope.verify(path, keys[1]), keys[1])
    assert result.status == "refused" and not result.gate_refused
    assert f"the call differs from plan {doc['sha256'][:12]} rank {call['rank']} in exec_sha256" in result.reasons[0]
    assert "plan again" in result.reasons[0]
    assert result.call["exec_sha256"] != candidate["exec_sha256"]
    last = audit.read("lab-001")[-1]["data"]
    assert last["status"] == "refused" and last["claim_refused"] is True
    assert not list(decision.claims(audit.read("lab-001")))


# 4 ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("key,value", [("last_reviewed", "2099-01-01"), ("notes", "reviewed again")])
def test_exit_a_last_reviewed_bump_leaves_exec_sha256_and_the_approval(tmp_path, verified, home, monkeypatch, key, value):
    root = copy_root(tmp_path)
    hash_from(root, monkeypatch)
    before = run.execute(dict(SCAN), verified[0], verified[2], dry_run=True)
    signed = approval.sign(before.call, "operator-1", verified[1])
    catalog = root / "catalog" / "tools.yaml"
    doc = yaml.safe_load(catalog.read_text(encoding="utf-8"))
    assert doc["catalog"]["tools"]["nmap"].get(key) != value
    doc["catalog"]["tools"]["nmap"][key] = value
    catalog.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    after = run.execute(dict(SCAN), verified[0], verified[2], dry_run=True)
    assert after.call["exec_sha256"] == before.call["exec_sha256"]
    assert approval.verify(signed, after.call, "operator-1", verified[2])["signature_verified"] is True
    # The control: an edit the gate reads, the tool's status, moves the hash and refuses the same approval.
    doc["catalog"]["tools"]["nmap"]["status"] = "deprecated"
    catalog.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    moved = run.execute(dict(SCAN), verified[0], verified[2], dry_run=True)
    assert moved.call["exec_sha256"] != before.call["exec_sha256"]
    with pytest.raises(approval.ApprovalError, match="approval exec_sha256"):
        approval.verify(signed, moved.call, "operator-1", verified[2])


# 5 ---------------------------------------------------------------------------------------------------------------------


@needs_opa
def test_exit_a_caller_value_is_replaced_by_the_harness_value_in_the_gate_input(tmp_path, verified, home, docker, monkeypatch):
    want = binding.exec_sha256("scout", "nmap", None, SCAN["inputs"])
    asked = []
    real_ask = run.gate.ask
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(dict(call)) or real_ask(call, s, **k))
    ran = run.execute(dict(SCAN, **FORGED), verified[0], verified[2])
    assert ran.status == "done", ran.reasons
    assert asked and all(seen["exec_sha256"] == want and not HARNESS_ONLY & seen.keys() for seen in asked)
    record = sealed.body(ran.record)
    assert record["exec_sha256"] == want and record["call"]["exec_sha256"] == want
    assert not HARNESS_ONLY & record["call"].keys()
    # knight gate check hands the gate the same input from a call file that carries the forged values.
    asked.clear()
    call = tmp_path / "forged.json"
    call.write_text(json.dumps(dict(SCAN, **FORGED)))
    assert cli.main(["gate", "check", "--scope", str(verified[3]), "--pub", str(verified[2]), "--call", str(call)]) == 0
    (seen,) = asked
    assert seen["exec_sha256"] == want and not HARNESS_ONLY & seen.keys()


# 6 (GA-305a) -----------------------------------------------------------------------------------------------------------
# Each third-party build folder carries a tool lock, and the folder hash covers it (launch plan D3, option A), so a
# lock edit moves the exec_sha256 of every call built from the folder (tests/test_binding.py) and whatever bound the
# old hash refuses: a standing entry, a per-call approval and a plan candidate. These run here, beside the other
# approval exits, because they drive the harness on tests/test_run.py's fixtures, and tests/test_run.py imports
# tests/test_binding.py. the stock exploit call here is nmap's profile (tests/test_run.py `check_profile`), built from containers/nmap/.


def edit_tool_lock(root: Path, folder: str) -> None:
    """Move the folder's tool lock to another upstream release date, written canonically as a lock is."""
    path = layout.folder(folder, root) / "tool.lock"
    assert path.is_file(), f"build folder {folder} has no tool lock"
    entry = json.loads(path.read_bytes())
    entry["released"] = "2099-01-01"
    path.write_bytes(binding.canonical_bytes(entry))


@needs_opa
def test_a_standing_entry_bound_before_a_lock_edit_refuses(tmp_path, home, docker, check_profile, rootless_daemon, monkeypatch):
    root = copy_root(tmp_path)
    hash_from(root, monkeypatch)
    assert check_profile["build"] == "nmap"
    signed_hash = binding.exec_sha256("infra", "stock-exploit", "check", {})
    # The scope allows off-plan work, so the gate's standing_ok alone decides whether the entry covers the call.
    entry = {"lane": "infra", "tool": "stock-exploit", "profile": "check", "target": CHECK["target"], "exec_sha256": signed_hash, "expires": "2027-12-31T23:59:59Z"}
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"] |= {"autonomy": {"level": "standing", "allow_never_auto": ["off_plan"]}, "standing_approvals": [entry]}
    path = tmp_path / "standing.yaml"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "standing.key", tmp_path / "standing.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    verified_scope = scope.verify(path, public)
    # The control: before the edit the standing entry covers the call.
    ran = run.execute(dict(CHECK), verified_scope, public)
    assert ran.status == "done", ran.reasons
    assert sealed.body(ran.record)["approval_basis"] == "standing"
    edit_tool_lock(root, "nmap")
    assert binding.exec_sha256("infra", "stock-exploit", "check", {}) != signed_hash
    started = len(docker.calls)
    refused = run.execute(dict(CHECK, run_id="s2"), verified_scope, public)
    # standing_ok finds no entry for the new hash, so the exploit call needs a signature.
    assert refused.status == "refused" and refused.gate_refused
    assert refused.reasons == [NEEDS_SIGNATURE]
    assert len(docker.calls) == started


@needs_opa
def test_a_per_call_approval_signed_before_a_lock_edit_refuses(tmp_path, verified, home, docker, check_profile, rootless_daemon, monkeypatch):
    root = copy_root(tmp_path)
    hash_from(root, monkeypatch)
    signed = approval.sign(run.execute(dict(CHECK), verified[0], verified[2], dry_run=True).call, "operator-1", verified[1])
    # The lock edit leaves the command line, and so args_sha256, alone.
    edit_tool_lock(root, "nmap")
    refused = run.execute(dict(CHECK), verified[0], verified[2], approval_doc=signed)
    assert refused.status == "refused"
    assert any("approval exec_sha256" in reason for reason in refused.reasons), refused.reasons
    assert refused.call["args_sha256"] == signed["args_sha256"] and refused.call["exec_sha256"] != signed["exec_sha256"]
    assert docker.calls == []
    assert approval.spent_at(audit.entries("lab-001"), signed["nonce"]) is None
    # The control: once knight tools install has built the edited lock (GA-305a), an approval signed over it runs
    # the same call.
    fakebackend.installed("nmap", tag=TEST_TAG)
    again = approval.sign(run.execute(dict(CHECK, run_id="s2"), verified[0], verified[2], dry_run=True).call, "operator-1", verified[1])
    ran = run.execute(dict(CHECK, run_id="s2"), verified[0], verified[2], approval_doc=again)
    assert ran.status == "done", ran.reasons


@needs_opa
def test_a_plan_candidate_recorded_before_a_lock_edit_refuses_with_plan_again(tmp_path, verified, home, docker, monkeypatch):
    root = copy_root(tmp_path)
    hash_from(root, monkeypatch)
    candidate = {"rank": 1, "key": "scout/nmap", **{k: SCAN[k] for k in ("lane", "tool", "target", "inputs")}}
    # The hash the planner records for the candidate, as plan.make does.
    candidate["exec_sha256"] = plan._exec_hashes([candidate])["scout/nmap"]
    sha = "6" * 64
    audit.append("lab-001", "plan", {"sha256": sha, "scope_sha256": decision.scope_sha256(verified[0]), "chain_head": None, "candidates": [candidate]})
    ran = run.execute(dict(SCAN, plan_sha256=sha, rank=1), verified[0], verified[2])
    assert ran.status == "done", ran.reasons
    edit_tool_lock(root, "nmap")
    started = len(docker.calls)
    refused = run.execute(dict(SCAN, run_id="r2", plan_sha256=sha, rank=1), verified[0], verified[2])
    # Refused at claim, before the gate, as plan bookkeeping.
    assert refused.status == "refused" and not refused.gate_refused
    assert refused.failure_class == failure.POLICY
    assert f"the call differs from plan {sha[:12]} rank 1 in exec_sha256" in refused.reasons[0] and "plan again" in refused.reasons[0]
    assert sealed.body(refused.record)["claim_refused"] is True
    assert len(docker.calls) == started
