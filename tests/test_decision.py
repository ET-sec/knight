import json
import os
import shutil
import subprocess
import threading
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

import dockerargv
import dockerinfo
import fakebackend
import planfile
import sealed
from knight import audit, binding, cli, decision, gate, notes, plan, run, scope, records

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
REAL_RUN = subprocess.run
REAL_WHICH = shutil.which
NMAP_XML = (
    b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/><ports>'
    b'<port protocol="tcp" portid="3000"><state state="open"/><service name="ppp" method="table" conf="3"/></port>'
    b"</ports></host></nmaprun>"
)
# What naabu prints for the same open port: one JSON line per port.
NAABU_JSON = b'{"host":"172.18.0.2","ip":"172.18.0.2","port":3000,"protocol":"tcp","tls":false}\n'
pytestmark = needs_opa
# The test daemon every call reaches in unit tests (tests/conftest.py), as a claim and a call name it.
DAEMON = {"name": "test", "host": "unix:///knight-test/docker.sock", "id": "test-daemon"}


@pytest.fixture
def home(tmp_path, monkeypatch, idle_daemons):
    # A halt here is about the chain and the claims it closes: every daemon it sweeps runs nothing.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


def signed(tmp_path, keys, **changes) -> Path:
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"].update(changes)
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path


@pytest.fixture
def docker(monkeypatch):
    """Answers the resolve list scan, the tool run and the kill at a timeout without Docker, and fails on anything else.

    A wrapped tool run is answered for the argv of its control header and framed as the wrapper frames it
    (fakebackend.docker_reply)."""
    seen = []
    built = fakebackend.control_headers(monkeypatch)

    def fake(cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker":
            return REAL_RUN(cmd, **kwargs)  # the gate's own opa call
        seen.append(cmd)
        sub = dockerargv.sub(cmd)
        if sub == "kill":
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        if sub != "run":
            # A docker command the fake does not know fails the test rather than getting a scan back.
            pytest.fail(f"the fake docker answers run and kill, not {cmd!r}")
        if "-sL" in cmd:
            return subprocess.CompletedProcess(cmd, 0, b'<address addr="172.18.0.2" addrtype="ipv4"/>', b"")
        # A planned first look is a naabu sweep; nmap spells the same option --top-ports.
        return fakebackend.docker_reply(cmd, built, lambda argv: (0, NAABU_JSON if "-top-ports" in argv else NMAP_XML))[1]

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else REAL_WHICH(name))
    monkeypatch.setattr(run.subprocess, "run", fake)
    # Each tool container's State read and its removal, which follow its docker run: every run above exits 0.
    monkeypatch.setattr(run.subprocess, "Popen", dockerinfo.popen)
    monkeypatch.setattr(run.guard, "start", lambda address, network, name, run_id, engagement, lane="", port=None, image=None, network_ready=False, **_: name)
    monkeypatch.setattr(run.guard, "stop", lambda name, **_: None)
    # The guard's own address, which the daemon would give before the commit, without a docker inspect: the fixed one
    # the fake backend gives, in the family of the address the guard opened.
    monkeypatch.setattr(run.guard, "source_address", lambda name, network, toward, **_: fakebackend.SOURCE_ADDRESSES[6 if ":" in toward else 4])
    monkeypatch.setattr(run, "network_for", lambda target, box: "knight-lab")
    # Tool runs go through the bounded reader; in these tests they reach the fake through subprocess.run.
    monkeypatch.setattr(run.container, "_capture", lambda cmd, name, timeout, **_: run.subprocess.run(cmd, capture_output=True, timeout=timeout, check=False))
    monkeypatch.setattr(run.guard, "ensure_image", lambda **_: "knight-guard:test")
    # nmap and naabu are built from folders in the repository; here no image is built at all.
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    # Each image's id, as the daemon would give it before the run, made from its name as the fake backend's is.
    monkeypatch.setattr(run.images, "image_id", lambda wanted, **_: fakebackend.fake_image_id(wanted))
    # Every third-party tool installed on this daemon: the manifest holds the id it gives each tool's image (GA-305a).
    fakebackend.installed(tag="knight-{folder}:test")

    return seen


def planned(tmp_path, keys, capsys, run_id="r9", **changes):
    """Plan through the command line; return the scope path, the plan document and its calls.

    Each call carries the exec_sha256 the harness would set on it (run._execute), so a test that claims through
    decision.claim holds the call the run loop would; run.execute drops it and computes its own.
    """
    path = signed(tmp_path, keys, **changes)
    out = tmp_path / f"calls-{run_id}.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(out), "--run-id", run_id, "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    calls = [c | {"exec_sha256": binding.exec_sha256(c["lane"], c["tool"], c.get("profile"), c.get("inputs"))} for c in json.loads(out.read_text())]
    return path, doc, calls


def kinds() -> list[str]:
    return [e["kind"] for e in audit.read("lab-001")]


# --- recording plans ----------------------------------------------------------------


def test_knight_plan_records_its_decision_in_the_audit_chain(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys, targets=["b.lab.test", "a.lab.test"])
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    # The engagement's first plan makes its evidence key before it reads the chain, so the key's entry comes first
    # and is the plan's head.
    assert "decision record: audit chain entry 1" in out
    key, entry = audit.read("lab-001")
    assert key["kind"] == "evidence_key"
    data = entry["data"]
    assert entry["kind"] == "plan" and data["chain_head"] == {"seq": 0, "hash": key["hash"]} and data["selected"] == "scout/naabu/top100/a.lab.test"
    assert [(c["rank"], c["target"]) for c in data["candidates"]] == [(1, "a.lab.test"), (2, "b.lab.test")]
    assert data["candidates"][0]["factors"]["tier"] and data["policy_sha256"] == plan.policy_sha256()
    assert data["scope_sha256"] == decision.scope_sha256(scope.verify(path, keys[1]))
    assert Path(out.split("\nrecord: ")[1].split()[0]).name == data["file"]


def test_a_plan_is_not_recorded_when_the_chain_moved_while_planning(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    audit.append("lab-001", "note", {})
    with pytest.raises(decision.DecisionError, match="moved while planning"):
        decision.record_plan(doc, "x.json")
    assert kinds() == ["evidence_key", "note"]


def test_the_first_plan_after_the_administrators_list_changes_is_recorded(home, tmp_path, keys, monkeypatch):
    # Preflight wrote the administrator's list into the chain after the plan read its head, so the
    # first plan after the list was set or changed was refused as "the audit chain moved while planning".
    from knight import passkey

    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    admin = folder / "knight.toml"
    admin.write_text('[internal]\nranges = ["198.51.100.0/24"]\n')
    monkeypatch.setattr(passkey, "admin_path", lambda: admin)
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    path = signed(tmp_path, keys, targets=["b.lab.test", "a.lab.test"], authorization={"mode": "internal", "approver": "ciso", "ticket": "SEC-1"})
    decision.record_plan(plan.make("lab-001", path, keys[1]), "x.json")
    # The administrator's file also carries the passkey policy, which the chain records on its own, before the key, so the
    # key's intent goes in ahead of it.
    assert [k for k in kinds() if k != "passkey_policy"] == ["evidence_key_intent", "evidence_key", "internal_ranges", "plan"]
    admin.write_text('[internal]\nranges = ["198.51.100.0/24", "192.0.2.0/24"]\n')
    decision.record_plan(plan.make("lab-001", path, keys[1]), "y.json")
    assert [k for k in kinds() if k != "passkey_policy"] == ["evidence_key_intent", "evidence_key", "internal_ranges", "plan", "internal_ranges", "plan"]


def test_planning_twice_is_fine_because_a_plan_record_changes_nothing(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    for _ in range(2):
        assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    assert kinds() == ["evidence_key", "plan", "plan"]
    plans = sorted(records.plans_dir("lab-001").iterdir())
    capsys.readouterr()
    for p in plans:
        assert cli.main(["plan", "--check", str(p), "--pub", str(keys[1])]) == 0
    assert "stale" not in capsys.readouterr().out


def test_the_egress_authoritys_make_and_end_entries_never_make_a_plan_stale(home):
    # Failed before the fix: egress.py named neither kind. A proxied call writes both between its plan's
    # head and its claim, and they say what the call's authority was, nothing a plan is made from.
    from knight import egress

    assert {egress.AUTHORITY, egress.AUTHORITY_END} <= set(decision.NO_FACT)
    audit.append("lab-001", "note", {})
    head = audit.read("lab-001")[0]
    audit.append("lab-001", egress.AUTHORITY, {"call_id": "0" * 32})
    audit.append("lab-001", egress.AUTHORITY_END, {"call_id": "0" * 32, "leaves": 1, "zeroed": True})
    assert decision.moved(audit.read("lab-001"), {"seq": head["seq"], "hash": head["hash"]}) == []


# The campaign loop writes seven entry kinds of its own (the campaign loop's decision record, point 5). Each records
# what the loop is about to do or has done and changes no fact a plan was made from, so each is in decision.NO_FACT.
LOOP_KINDS = ("loop_started", "loop_turn", "loop_reserve", "loop_turn_end", "loop_paused", "loop_resumed", "loop_stopped")


def test_a_loop_reserve_between_a_plan_record_and_its_claim_does_not_make_the_plan_stale(home, tmp_path, keys, capsys, docker):
    # Failed before: the loop writes its reserve after the plan is recorded and before the run child claims the plan's
    # first call, so the claim was refused with "is stale: entry 3 (loop_reserve) landed after it was made" and no
    # plan the loop made could ever run.
    path, _, calls = planned(tmp_path, keys, capsys)
    plan_entry = next(e for e in audit.read("lab-001") if e["kind"] == "plan")
    reserve = audit.append("lab-001", "loop_reserve", {"loop": "l1", "turn": 1, "step": "run", "plan_sha256": plan_entry["data"]["sha256"],
                                                      "plan_entry": plan_entry["seq"], "ranks": [1], "run_id": "r9"})
    assert reserve["seq"] > plan_entry["seq"]
    result = run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
    assert result.status == "done", result.reasons
    after = [e["kind"] for e in audit.read("lab-001") if e["seq"] > reserve["seq"]]
    assert after.count("call_started") == 1 and after[-1] == "call", after


@pytest.mark.parametrize("kind", LOOP_KINDS)
def test_each_loop_kind_is_skipped_by_moved(home, kind):
    assert decision.NO_FACT.count(kind) == 1
    audit.append("lab-001", "note", {})
    head = audit.read("lab-001")[0]
    audit.append("lab-001", kind, {"loop": "l1"})
    entries = audit.read("lab-001")
    assert [e["kind"] for e in entries] == ["note", kind]
    assert decision.moved(entries, {"seq": head["seq"], "hash": head["hash"]}) == []


def test_a_signer_pair_entry_stales_no_plan(home, keys):
    # Failing before W2's last part: signer_pair was not in decision.NO_FACT, so the entry the pair's first statement
    # (or knight scope keygen --upgrade) writes made every plan before it stale. It names the key that signs from then
    # on, nothing a plan is made from.
    assert decision.NO_FACT.count(audit.SIGNER_PAIR) == 1
    audit.append("lab-001", "note", {})
    head = audit.read("lab-001")[0]
    audit.append("lab-001", audit.SIGNER_PAIR, audit.pair_entry("lab-001", "operator-1", *keys, follows={"seq": head["seq"], "hash": head["hash"]}))
    entries = audit.read("lab-001")
    assert [e["kind"] for e in entries] == ["note", audit.SIGNER_PAIR]
    assert decision.moved(entries, {"seq": head["seq"], "hash": head["hash"]}) == []


def test_the_loop_kinds_in_the_list_are_the_seven_and_no_other():
    assert tuple(kind for kind in decision.NO_FACT if kind.startswith("loop")) == LOOP_KINDS


@pytest.mark.parametrize("kind", ["loop_note", "loop", "loop_", "loop_reserved", "loop_reserve ", "loop_turn_ended", "LOOP_TURN", "loopturn", "a_loop_turn"])
def test_an_unknown_kind_that_starts_with_loop_still_makes_a_plan_stale(home, kind):
    # The list holds whole kinds. A kind that only looks like one of the loop's is a fact, as any unknown kind is, so
    # nothing can pass as the loop's bookkeeping by its name's first letters.
    assert kind not in decision.NO_FACT
    audit.append("lab-001", "note", {})
    head = audit.read("lab-001")[0]
    audit.append("lab-001", kind, {"loop": "l1"})
    entries = audit.read("lab-001")
    assert [e["kind"] for e in decision.moved(entries, {"seq": head["seq"], "hash": head["hash"]})] == [kind]


# A second tier call's seal writes one tool_key added entry and a confirm's
# spend one tool_key removed entry. Each carries the plan reference of the call that wrote it, and a tool_key entry is
# the plan's own work only when that reference names the plan record the claim is checked against, by its entry and
# its hash. Any other tool_key entry is a fact: one with no reference, one naming another plan or another record of it,
# and the operator's own knight mcp key add, which writes none. tool_key stays out of decision.NO_FACT.
OBTAIN_SLOT = "obtain--billing-api-key"


def _head_and_plan(sha256="a" * 64):
    """A chain of one note, the plan's head, and one plan record after it: the head and the record."""
    audit.append("lab-001", "note", {})
    head = audit.read("lab-001")[0]
    return {"seq": head["seq"], "hash": head["hash"]}, audit.append("lab-001", "plan", {"sha256": sha256})


def _key_entry(op, **more):
    data = {"op": op, "source": OBTAIN_SLOT, "key_id": "0123456789abcdef"}
    return data | ({"replaced": None} if op == "added" else {}) | more


@pytest.mark.parametrize("op", ["added", "removed"])
def test_a_tool_key_entry_naming_this_plan_record_is_its_own_work(home, op):
    # Failed before 22a: decision.moved counted every tool_key entry, so a second tier call's seal or a confirm's spend
    # made every later rank of its own plan stale.
    assert "tool_key" not in decision.NO_FACT
    head, own = _head_and_plan()
    audit.append("lab-001", "tool_key", _key_entry(op, plan={"sha256": own["data"]["sha256"], "rank": 3, "entry": own["seq"]}))
    entries = audit.read("lab-001")
    assert decision.moved(entries, head, own) == []
    # Without a plan record to vouch for it, as plan check and the estimate count, it is a fact as before.
    assert [e["kind"] for e in decision.moved(entries, head)] == ["tool_key"]


@pytest.mark.parametrize("op", ["added", "removed"])
@pytest.mark.parametrize("ref", ["none", "other_plan", "other_record", "other_sha", "not_a_dict", "entry_as_text", "entry_as_true", "no_sha"])
def test_a_tool_key_entry_that_names_no_plan_or_another_still_makes_the_plan_stale(home, op, ref):
    head, own = _head_and_plan()
    other = audit.append("lab-001", "plan", {"sha256": "b" * 64})
    plans = {
        "none": {},
        "other_plan": {"plan": {"sha256": "b" * 64, "rank": 3, "entry": other["seq"]}},
        # Another record of the same plan, recorded again: its own work is that record's, not this one's.
        "other_record": {"plan": {"sha256": "a" * 64, "rank": 3, "entry": other["seq"]}},
        "other_sha": {"plan": {"sha256": "b" * 64, "rank": 3, "entry": own["seq"]}},
        "not_a_dict": {"plan": f"{'a' * 64}:{own['seq']}"},
        "entry_as_text": {"plan": {"sha256": "a" * 64, "rank": 3, "entry": str(own["seq"])}},
        "entry_as_true": {"plan": {"sha256": "a" * 64, "rank": 3, "entry": True}},
        "no_sha": {"plan": {"rank": 3, "entry": own["seq"]}},
    }
    key = audit.append("lab-001", "tool_key", _key_entry(op, **plans[ref]))
    assert [e["seq"] for e in decision.moved(audit.read("lab-001"), head, own)] == [key["seq"]]


# decision.moved and run.sealed_by_plan each wrote the typed test of a tool_key entry's plan
# reference, and sealed_by_plan wrote toolkey.live_keys' walk of the live entry again, so the two could drift apart.
# decision.names_record is the one test and toolkey.live_entries the one walk. Failed before: decision had no
# names_record and toolkey no live_entries.
@pytest.mark.parametrize("ref", ["own", "none", "other_plan", "other_record", "other_sha", "not_a_dict", "entry_as_text",
                                 "entry_as_true", "entry_as_float", "no_sha", "sha_as_none"])
def test_the_stale_check_and_the_confirm_s_seal_check_read_one_plan_reference_by_one_rule(home, ref):
    from knight import toolkey

    head, own = _head_and_plan()
    other = audit.append("lab-001", "plan", {"sha256": "b" * 64})
    sha, seq = own["data"]["sha256"], own["seq"]
    plans = {
        "own": {"sha256": sha, "rank": 3, "entry": seq},
        "none": None,
        "other_plan": {"sha256": "b" * 64, "rank": 3, "entry": other["seq"]},
        "other_record": {"sha256": sha, "rank": 3, "entry": other["seq"]},
        "other_sha": {"sha256": "b" * 64, "rank": 3, "entry": seq},
        "not_a_dict": f"{sha}:{seq}",
        "entry_as_text": {"sha256": sha, "rank": 3, "entry": str(seq)},
        "entry_as_true": {"sha256": sha, "rank": 3, "entry": True},
        "entry_as_float": {"sha256": sha, "rank": 3, "entry": float(seq)},
        "no_sha": {"rank": 3, "entry": seq},
        "sha_as_none": {"sha256": None, "rank": 3, "entry": seq},
    }
    held = plans[ref]
    key = audit.append("lab-001", "tool_key", _key_entry("added", **({} if held is None else {"plan": held})))
    entries = audit.entries("lab-001")
    own_work = decision.moved(entries, head, own) == []
    try:
        run.sealed_by_plan(entries, OBTAIN_SLOT, sha, seq)
        sealed = True
    except toolkey.ToolKeyError:
        sealed = False
    assert decision.names_record(held, seq, sha) is own_work is sealed is (ref == "own"), (own_work, sealed)
    # One walk: live_keys is live_entries' key ids, and the live entry sealed_by_plan reads is the seal itself.
    assert toolkey.live_keys(entries) == {source: e["data"]["key_id"] for source, e in toolkey.live_entries(entries).items()}
    assert run.live_seal(entries, OBTAIN_SLOT) == key
    # An entry whose data is no mapping adds and removes nothing: the seal check reads past it as it always did.
    odd = [*entries, {"seq": len(entries), "kind": "tool_key", "data": ["not", "a", "mapping"]}]
    assert run.live_seal(odd, OBTAIN_SLOT) == key


def test_a_stale_plan_is_named_stale_for_a_kind_that_only_looks_like_the_loops(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    audit.append("lab-001", "loop_reserved", {"loop": "l1"})
    result = run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
    assert result.status == "refused" and "(loop_reserved) landed after it was made" in result.reasons[0]


def test_how_knight_decides_and_the_glossary_name_the_loop_entries_among_those_that_change_no_fact():
    root = Path(__file__).resolve().parents[1]
    [line] = [row for row in (root / "docs" / "how-knight-decides.md").read_text(encoding="utf-8").splitlines() if row.startswith("  - A plan that reproduces can still be stale.")]
    listed = ", ".join(f"`{kind}`" for kind in LOOP_KINDS[:-1]) + f" and `{LOOP_KINDS[-1]}`"
    assert f"and the campaign loop's seven entries ({listed}; `knight campaign start` writes them all), the one list `decision.NO_FACT` that claims use too" in line
    [row] = [row for row in (root / "docs" / "glossary.md").read_text(encoding="utf-8").splitlines() if row.startswith("| Stale plan |")]
    assert "the campaign loop's own entries" in row


def test_a_plan_head_that_is_not_in_the_chain_is_refused(home):
    audit.append("lab-001", "note", {})
    entries = audit.read("lab-001")
    with pytest.raises(decision.DecisionError, match="not in this audit chain"):
        decision.moved(entries, {"seq": 0, "hash": "0" * 64})
    with pytest.raises(decision.DecisionError, match="not in this audit chain"):
        decision.moved(entries, {"seq": 5, "hash": entries[0]["hash"]})
    with pytest.raises(decision.DecisionError, match="sequence number"):
        decision.moved(entries, {"seq": "0"})
    assert decision.moved(entries, {"seq": 0, "hash": entries[0]["hash"]}) == []


# --- claiming planned calls -----------------------------------------------------------


def test_a_planned_call_is_claimed_then_run_and_both_are_recorded(home, tmp_path, keys, capsys, docker):
    path, doc, calls = planned(tmp_path, keys, capsys)
    result = run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
    assert result.status == "done", result.reasons
    entries = audit.read("lab-001")
    # The claim sits inside the call's one start entry, its commit, with the run and daemon beside it.
    # The engagement's evidence key lands at its first plan, right before the plan record. The tools in force come
    # before the call's start (GA-305a).
    assert [e["kind"] for e in entries] == ["evidence_key", "plan", "tool_set", "call_started", "call"]
    assert entries[3]["data"]["claim"] == {"plan_sha256": doc["sha256"], "plan_entry": 1, "rank": 1, "key": "scout/naabu", "target": calls[0]["target"]}
    assert entries[3]["data"]["run_id"] == "r9" and entries[3]["data"]["daemon"] == DAEMON
    # The start names the plan record its claim was checked against, so it is the plan's own work.
    assert entries[3]["data"]["plan"] == entries[4]["data"]["plan"] == {"sha256": doc["sha256"], "rank": 1, "entry": 1}
    record = sealed.body(records.run_dir("lab-001", "r9") / entries[4]["data"]["record"])
    assert record["plan"] == {"sha256": doc["sha256"], "rank": 1, "entry": 1}
    assert "plan_sha256" not in record["call"] and "rank" not in record["call"]


def test_a_claim_records_the_daemon_its_call_runs_on(home, tmp_path, keys, capsys, docker):
    # A claim said nothing of where its work would run, so a halt could never tell whether it had reached that work;
    # the claim now names the daemon the call asked before claiming, the same one its call entry names.
    path, _, calls = planned(tmp_path, keys, capsys)
    assert run.execute(calls[0], scope.verify(path, keys[1]), keys[1]).status == "done"
    start, call = [e["data"] for e in audit.read("lab-001") if e["kind"] in ("call_started", "call")]
    assert "claim" in start and start.get("daemon") == DAEMON and call.get("daemon") == DAEMON


def test_the_gate_never_sees_the_plan_reference(home, tmp_path, keys, capsys, docker, monkeypatch):
    path, _, calls = planned(tmp_path, keys, capsys)
    seen = []
    real = gate.ask
    monkeypatch.setattr(gate, "ask", lambda call, sc, **k: seen.append(dict(call)) or real(call, sc, **k))
    run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
    assert seen and all("plan_sha256" not in c and "rank" not in c for c in seen)


def test_a_planned_job_runs_once(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    assert run.execute(calls[0], verified, keys[1]).status == "done"
    again = run.execute(calls[0], verified, keys[1])
    assert again.status == "refused" and "already claimed at entry 3 by run r9" in again.reasons[0]
    assert kinds() == ["evidence_key", "plan", "tool_set", "call_started", "call", "call"]


def test_two_runs_racing_for_one_planned_job_claim_it_once(home, tmp_path, keys, capsys, docker, monkeypatch):
    # A planned call claims its job in its commit, so the race is run through
    # run.execute. Every run passes the early read-only check, which is shown a chain with no claims in it, so the
    # check under the chain's write lock in the commit decides; exactly one start holds the claim.
    from concurrent.futures import ThreadPoolExecutor

    path, doc, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    real_entries = audit.entries

    def unclaimed(engagement):
        return [e for e in real_entries(engagement) if not list(decision.claims([e]))]

    monkeypatch.setattr(audit, "entries", unclaimed)
    barrier = threading.Barrier(4)

    def go(_):
        barrier.wait()
        return run.execute(dict(calls[0]), verified, keys[1])

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(go, range(4)))
    assert sorted(r.status for r in results) == ["done", "refused", "refused", "refused"], [r.reasons for r in results]
    for r in results:
        if r.status == "refused":
            assert len(r.reasons) == 1 and ("was already claimed at entry" in r.reasons[0] or "is still running under the claim at entry" in r.reasons[0]), r.reasons
    entries = audit.read("lab-001")
    (held,) = decision.claims(entries)
    assert held["kind"] == audit.CALL_STARTED and held["data"]["rank"] == 1
    assert [e["kind"] for e in entries].count(audit.CALL_STARTED) == 1 and decision.open_claims(entries) == []


def test_legacy_two_claims_racing_for_one_planned_job_through_decision_claim_claim_it_once(home, tmp_path, keys, capsys):
    # The pin for decision.claim, the older plan_claim writer, which run.execute no longer calls.
    path, doc, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    won, lost = [], []
    barrier = threading.Barrier(8)

    def go():
        barrier.wait()
        try:
            won.append(decision.claim(calls[0], {"sha256": doc["sha256"], "rank": 1}, verified))
        except decision.DecisionError as exc:
            lost.append(str(exc))

    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(won) == 1 and len(lost) == 7
    assert audit.verify(audit.chain_path("lab-001")) == 3


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"target": "b.lab.test"}, "differs from plan"),
        ({"inputs": {"port_profile": "top1000"}}, "in inputs"),
        ({"rank": 7}, "no candidate at rank 7"),
        ({"plan_sha256": "a" * 64}, "is not recorded in the audit chain"),
    ],
)
def test_a_call_that_does_not_match_its_recorded_plan_is_refused(home, tmp_path, keys, capsys, docker, change, reason):
    path, _, calls = planned(tmp_path, keys, capsys, targets=["a.lab.test", "b.lab.test"])
    result = run.execute({**calls[0], **change}, scope.verify(path, keys[1]), keys[1])
    assert result.status == "refused" and reason in result.reasons[0]
    assert docker == []
    # The refusal is an attempt, and the attempt log shows it with the plan it named.
    assert audit.read("lab-001")[-1]["data"]["status"] == "refused"


ACCOUNTS = {"account": "other", "owner_account": "owner"}


@pytest.mark.parametrize("added", [{"account": "other"}, {"owner_account": "owner"}, ACCOUNTS], ids=["account", "owner-account", "both"])
def test_a_planned_call_that_names_an_account_its_candidate_does_not_is_refused_at_claim(home, tmp_path, keys, capsys, added):
    # A calls file is the operator's to edit: an account added under a recorded rank is not the planned job, so the
    # claim refuses it as it refuses a changed target or inputs.
    path, doc, calls = planned(tmp_path, keys, capsys)
    verified, ref = scope.verify(path, keys[1]), {"sha256": doc["sha256"], "rank": 1}
    assert decision.claim_check(audit.read("lab-001"), calls[0], ref, verified)[0] is None
    reason, claim = decision.claim_check(audit.read("lab-001"), {**calls[0], **added}, ref, verified)
    assert reason == f"the call differs from plan {doc['sha256'][:12]} rank 1 in {', '.join(added)}"
    assert claim["plan_entry"] is None


def with_accounts(entries: list[dict], sha: str, accounts: dict) -> list[dict]:
    """The chain as read, its record of plan `sha` holding these accounts on the rank 1 candidate, as a plan whose rule
    named them records it."""
    (record,) = [e for e in entries if e["kind"] == decision.PLAN and e["data"]["sha256"] == sha]
    record["data"]["candidates"][0].update(accounts)
    return entries


@pytest.mark.parametrize(
    "call_accounts",
    [{"account": "owner", "owner_account": "other"}, {"account": "other"}, {"owner_account": "owner"}, {}],
    ids=["swapped", "no-owner", "no-actor", "none"],
)
def test_a_planned_call_that_changes_or_drops_its_candidates_accounts_is_refused_at_claim(home, tmp_path, keys, capsys, call_accounts):
    path, doc, calls = planned(tmp_path, keys, capsys)
    verified, ref = scope.verify(path, keys[1]), {"sha256": doc["sha256"], "rank": 1}
    entries = with_accounts(audit.read("lab-001"), doc["sha256"], ACCOUNTS)
    assert decision.claim_check(entries, {**calls[0], **ACCOUNTS}, ref, verified)[0] is None
    reason, _ = decision.claim_check(entries, {**calls[0], **call_accounts}, ref, verified)
    differs = [f for f in ("account", "owner_account") if call_accounts.get(f) != ACCOUNTS[f]]
    assert reason == f"the call differs from plan {doc['sha256'][:12]} rank 1 in {', '.join(differs)}"


def test_a_call_with_another_account_does_not_match_its_recorded_candidate(home, tmp_path, keys, capsys):
    # The match exec_drift and awaiting_signature ask (CHOSEN) holds the accounts too: a call with another account is
    # not the planned job, so it goes on to the gate like any call.
    path, doc, calls = planned(tmp_path, keys, capsys)
    verified, ref = scope.verify(path, keys[1]), {"sha256": doc["sha256"], "rank": 1}
    assert decision._recorded_candidate(calls[0], ref, verified) is not None
    assert decision._recorded_candidate({**calls[0], "account": "other"}, ref, verified) is None
    assert {"account", "owner_account"} <= set(decision.CHOSEN) and set(decision.CHOSEN) | {"exec_sha256"} == set(decision.COMPARED)


@pytest.mark.parametrize("accounts", [ACCOUNTS, {"account": "other"}, {}], ids=["both", "actor", "none"])
def test_the_plan_record_keeps_a_candidates_accounts_and_adds_none(accounts):
    candidate = {f: f for f in decision.CANDIDATE_FIELDS} | {"factors": {}, "why": "not recorded"} | accounts
    kept = decision.recorded_candidate(candidate)
    assert kept == {f: f for f in decision.CANDIDATE_FIELDS} | {"factors": {}} | accounts
    assert "profile" not in kept and decision.recorded_candidate(candidate | {"profile": "swap"})["profile"] == "swap"


def test_a_plan_made_under_another_scope_is_refused(home, tmp_path, keys, capsys, docker):
    _, _, calls = planned(tmp_path, keys, capsys)
    other = signed(tmp_path, keys, targets=["juice-shop.lab.test", "extra.lab.test"])
    result = run.execute(calls[0], scope.verify(other, keys[1]), keys[1])
    assert result.status == "refused" and "made from another scope" in result.reasons[0]


def test_work_from_another_run_makes_the_plan_stale(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    off_plan = {k: v for k, v in calls[0].items() if k not in ("plan_sha256", "rank")} | {"run_id": "r2"}
    assert run.execute(off_plan, verified, keys[1]).status == "done"
    result = run.execute(calls[0], verified, keys[1])
    # Another run's call start is new work too, and the first entry after the plan's head that is a fact: the tool set
    # before it (GA-305a) is not (decision.NO_FACT).
    assert result.status == "refused" and "is stale: entry 3 (call_started) landed after it was made" in result.reasons[0]


def test_work_from_the_same_run_does_not_make_its_plan_stale(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys, targets=["a.lab.test", "b.lab.test"])
    verified = scope.verify(path, keys[1])
    assert [run.execute(c, verified, keys[1]).status for c in calls] == ["done", "done"]


def test_a_halt_and_resume_make_the_plan_stale(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    audit.halt("lab-001", "drill", "tester")
    audit.resume("lab-001", "operator", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    result = run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
    assert result.status == "refused" and "(halt) landed after it was made" in result.reasons[0]


def test_a_stale_plan_names_the_claims_and_calls_but_not_plan_records(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
    (first,) = sorted(records.plans_dir("lab-001").iterdir())
    assert cli.main(["plan", "--check", str(first), "--pub", str(keys[1])]) == 3
    out = capsys.readouterr().out
    assert "stale: the audit chain has 2 entries newer than this plan" in out
    # The key's entry is the plan's head, so it is not newer; the tool set (GA-305a) is listed as changing no fact.
    assert "entry 0: evidence_key" not in out and "entry 1: plan" in out and "entry 2: tool_set (changes no fact)" in out
    assert "entry 3: call_started scout naabu" in out and "claims " in out and "entry 4: call done scout naabu" in out


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"plan_sha256": "ABC"}, "64 lower-case hex digits"),
        ({"plan_sha256": "a" * 64, "rank": None}, "needs its rank"),
        ({"plan_sha256": "a" * 64, "rank": 0}, "needs its rank"),
        ({"plan_sha256": "a" * 64, "rank": True}, "needs its rank"),
    ],
)
def test_a_malformed_plan_reference_is_refused_before_anything_runs(home, change, reason):
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", **change}
    with pytest.raises(run.RunError, match=reason):
        run.execute(call, {}, Path("x"))


def test_an_off_plan_call_is_recorded_as_such(home, tmp_path, keys, docker):
    path = signed(tmp_path, keys)
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "rank": 3}
    assert run.execute(call, scope.verify(path, keys[1]), keys[1]).status == "done"
    _, tools, start, entry = audit.read("lab-001")
    assert tools["kind"] == "tool_set" and start["kind"] == "call_started" and start["data"]["plan"] is None
    assert entry["kind"] == "call" and entry["data"]["plan"] is None


def test_a_plan_entry_with_a_broken_head_refuses_claims(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    audit.append("lab-001", "plan", {"sha256": "b" * 64, "scope_sha256": decision.scope_sha256(scope.verify(path, keys[1])), "chain_head": {"seq": 9, "hash": "x"}, "candidates": [{"rank": 1, "lane": "scout", "tool": "nmap", "target": "t.lab.test", "inputs": {}}]})
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "t.lab.test"}
    with pytest.raises(decision.DecisionError, match="not in this audit chain"):
        decision.claim(call, {"sha256": "b" * 64, "rank": 1}, scope.verify(path, keys[1]))


# --- the views -------------------------------------------------------------------------


def test_audit_decisions_shows_every_candidate_and_what_became_of_it(home, tmp_path, keys, capsys, docker):
    path, doc, calls = planned(tmp_path, keys, capsys, targets=["a.lab.test", "b.lab.test"], excluded=["c.lab.test"], resolved={"c.lab.test": []})
    run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert f"plan {doc['sha256']}" in out and "built from chain entry 0" in out
    assert "scout/naabu/top100/a.lab.test  claimed by run r9 (entry 3); done in run r9 (entry 4)" in out
    assert "scout/naabu/top100/b.lab.test  not run" in out
    assert cli.main(["audit", "decisions", "lab-001", "--json"]) == 0
    (rec,) = json.loads(capsys.readouterr().out)
    assert rec["outcomes"] == {"1": ["claimed by run r9 (entry 3)", "done in run r9 (entry 4)"], "2": ["not run"]}


def test_a_call_that_stopped_halfway_is_not_shown_as_done_under_its_plan(home, tmp_path, keys, capsys):
    _, doc, _ = planned(tmp_path, keys, capsys)
    committed(doc["sha256"], 1, 1)
    audit.append("lab-001", "call", {"run_id": "r9", "status": "done", "partial": {"step": 3, "of": 5}, "plan": {"sha256": doc["sha256"], "rank": 1, "entry": 1}})
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "stopped at step 3 of 5, the rest was not looked at in run r9 (entry 3)" in out and "done in run r9" not in out


def test_a_claim_without_its_call_shows_as_claimed(home, tmp_path, keys, capsys):
    _, doc, _ = planned(tmp_path, keys, capsys)
    committed(doc["sha256"], 1, 1)
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    assert "claimed by run r9 (entry 2)" in capsys.readouterr().out


def test_audit_attempts_lists_every_call_with_its_plan(home, tmp_path, keys, capsys, docker):
    path, doc, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    run.execute(calls[0], verified, keys[1])
    run.execute(calls[0], verified, keys[1])
    run.execute({k: v for k, v in calls[0].items() if k not in ("plan_sha256", "rank")} | {"target": "keycloak.lab.test"}, verified, keys[1])
    assert cli.main(["audit", "attempts", "lab-001"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].endswith(f"plan {doc['sha256'][:12]} rank 1") and " done " in lines[0]
    assert " refused " in lines[1] and "already claimed" in lines[2]
    assert lines[3].endswith("off-plan") and "not in scope" in lines[4]
    assert cli.main(["audit", "attempts", "lab-001", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 3


def test_the_views_refuse_a_missing_or_broken_chain_and_say_when_empty(home, capsys):
    assert cli.main(["audit", "decisions", "lab-001"]) == 2
    assert "no audit chain" in capsys.readouterr().err
    audit.append("lab-001", "note", {})
    assert cli.main(["audit", "decisions", "lab-001"]) == 1
    assert cli.main(["audit", "attempts", "lab-001"]) == 1
    assert cli.main(["audit", "decisions", "lab-001", "--json"]) == 1
    assert cli.main(["audit", "attempts", "lab-001", "--json"]) == 1
    out = capsys.readouterr().out
    assert "no decision records" in out and "no attempts recorded" in out
    path = audit.chain_path("lab-001")
    path.write_text(path.read_text().replace('"note"', '"edit"'))
    assert cli.main(["audit", "attempts", "lab-001"]) == 2
    assert "changed after it was written" in capsys.readouterr().err


def test_audit_show_names_plans_and_claims(home, tmp_path, keys, capsys):
    path, doc, calls = planned(tmp_path, keys, capsys)
    decision.claim(calls[0], {"sha256": doc["sha256"], "rank": 1}, scope.verify(path, keys[1]))
    assert cli.main(["audit", "show", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert f"{doc['sha256']} selected {doc['selected']}" in out and f"{doc['sha256'][:12]} rank 1 run r9" in out


@pytest.mark.parametrize("gone", ["file", "key"])
def test_a_claim_needs_no_plan_file_and_no_plan_key(home, tmp_path, keys, capsys, docker, gone):
    # Slice 2.2 pin: a planned call is checked against the plan's chain record, never its file, so it runs with the
    # plan file gone, and with the file there and no key here that could open it.
    path, doc, calls = planned(tmp_path, keys, capsys)
    (record,) = [e for e in audit.read("lab-001") if e["kind"] == "plan"]
    (plan_file,) = home.rglob(record["data"]["file"])
    if gone == "file":
        plan_file.unlink()
    else:
        planfile.take_key()
        with pytest.raises(records.RecordError, match="key is not available here"):
            records.read_plan(plan_file)
    result = run.execute(dict(calls[0]), scope.verify(path, keys[1]), keys[1])
    assert result.status == "done", result.reasons
    (started,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call_started"]
    assert started["plan"]["sha256"] == doc["sha256"] and started["plan"]["rank"] == calls[0]["rank"] and started["claim"]


def test_a_refusing_check_leaves_the_chain_untouched(home):
    audit.append("lab-001", "note", {})
    with pytest.raises(audit.AuditError, match="no"):
        audit.append("lab-001", "x", {}, check=lambda entries: "no" if len(entries) == 1 else None)
    assert kinds() == ["note"]


def test_a_plan_whose_head_is_not_in_the_chain_is_not_recorded(home, tmp_path, keys):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    audit.append("lab-001", "note", {})
    doc["recorded"]["chain_head"] = {"seq": 0, "hash": "f" * 64}
    with pytest.raises(decision.DecisionError, match="not in this audit chain"):
        decision.record_plan(doc, "x.json")


def test_check_says_so_when_the_chain_cannot_be_read_a_second_time(home, tmp_path, keys, monkeypatch):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    audit.append("lab-001", "note", {})
    real, reads = audit.read_text, []

    def second_read_fails(engagement):
        reads.append(engagement)
        if len(reads) > 1:
            raise OSError("disk gone")
        return real(engagement)

    monkeypatch.setattr(audit, "read_text", second_read_fails)
    assert plan.against_chain(doc)["problems"] == ["the audit chain cannot vouch for the plan's inputs: disk gone"]


# --- second pass -----------------------------------------------------


def test_planning_again_after_a_halt_records_the_plan_anew_and_it_runs(home, tmp_path, keys, capsys, docker):
    path, doc, calls = planned(tmp_path, keys, capsys)
    audit.halt("lab-001", "drill", "tester")
    audit.resume("lab-001", "operator", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    verified = scope.verify(path, keys[1])
    assert "landed after it was made" in run.execute(calls[0], verified, keys[1]).reasons[0]
    # The facts did not change, so the new plan has the same hash; its newer record is current.
    _, again, calls2 = planned(tmp_path, keys, capsys, run_id="r10")
    assert again["sha256"] == doc["sha256"]
    assert run.execute(calls2[0], verified, keys[1]).status == "done"


def test_a_reused_run_id_does_not_keep_an_old_plan_fresh(home, tmp_path, keys, capsys, docker):
    path = signed(tmp_path, keys)
    verified = scope.verify(path, keys[1])
    off_plan = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}
    _, _, calls = planned(tmp_path, keys, capsys, run_id="r1")
    # Work under the same run id, but outside the plan, still changes the facts.
    assert run.execute(off_plan, verified, keys[1]).status == "done"
    result = run.execute(calls[0], verified, keys[1])
    assert result.status == "refused" and "is stale" in result.reasons[0]


def test_a_refused_duplicate_from_another_run_does_not_stop_the_plan(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys, targets=["a.lab.test", "b.lab.test"])
    verified = scope.verify(path, keys[1])
    assert run.execute(calls[0], verified, keys[1]).status == "done"
    assert run.execute({**calls[0], "run_id": "r2"}, verified, keys[1]).status == "refused"
    assert run.execute(calls[1], verified, keys[1]).status == "done"


def test_a_lane_stop_or_revoked_credential_makes_the_plan_stale(home, tmp_path, keys, capsys, docker):
    for n, kind in enumerate(("lane_stopped", "credential_revoke")):
        path, _, calls = planned(tmp_path, keys, capsys, run_id=f"r{n}")
        audit.append("lab-001", kind, {"run_id": "r9"})
        result = run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
        assert f"({kind}) landed after it was made" in result.reasons[0]


def test_credential_issue_and_renewal_change_no_fact(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    audit.append("lab-001", "credential_issue", {"run_id": "other"})
    audit.append("lab-001", "credential_renew", {"run_id": "other"})
    assert run.execute(calls[0], scope.verify(path, keys[1]), keys[1]).status == "done"


def test_a_call_the_gate_refuses_spends_no_claim(home, tmp_path, keys, capsys, docker, monkeypatch):
    path, doc, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    with monkeypatch.context() as m:
        m.setattr(gate, "ask", lambda call, sc, **k: gate.Decision(False, ["closed for the test"]))
        assert run.execute(calls[0], verified, keys[1]).reasons == ["closed for the test"]
    assert "plan_claim" not in kinds()
    assert audit.read("lab-001")[-1]["data"]["plan"] == {"sha256": doc["sha256"], "rank": 1}


def test_a_profile_refusal_keeps_its_plan_in_the_attempt_log(home, tmp_path, keys, capsys):
    path, doc, calls = planned(tmp_path, keys, capsys)
    result = run.execute({**calls[0], "tool": "nope"}, scope.verify(path, keys[1]), keys[1])
    assert result.status == "refused"
    assert audit.read("lab-001")[-1]["data"]["plan"] == {"sha256": doc["sha256"], "rank": 1}


def test_plan_records_that_disagree_refuse_every_claim(home, tmp_path, keys, capsys):
    path, doc, calls = planned(tmp_path, keys, capsys)
    forged = dict(audit.read("lab-001")[1]["data"])
    forged["candidates"] = [{**forged["candidates"][0], "target": "evil.lab.test"}]
    audit.append("lab-001", "plan", forged)
    with pytest.raises(decision.DecisionError, match="that disagree"):
        decision.claim({**calls[0], "target": "evil.lab.test"}, {"sha256": doc["sha256"], "rank": 1}, scope.verify(path, keys[1]))


def test_only_a_plan_entry_can_vouch_for_a_plan(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    verified = scope.verify(path, keys[1])
    audit.append("lab-001", "note", {"sha256": "c" * 64, "scope_sha256": decision.scope_sha256(verified), "chain_head": None, "candidates": [{"rank": 1, "lane": "scout", "tool": "nmap", "target": "t.lab.test", "inputs": {}}]})
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "t.lab.test"}
    with pytest.raises(decision.DecisionError, match="is not recorded"):
        decision.claim(call, {"sha256": "c" * 64, "rank": 1}, verified)


def test_a_negative_chain_head_is_refused(home):
    audit.append("lab-001", "halt", {})
    with pytest.raises(decision.DecisionError, match="sequence number"):
        decision.moved(audit.read("lab-001"), {"seq": -3, "hash": "x"})


def test_inputs_compare_as_json(home, tmp_path, keys, capsys):
    path, doc, calls = planned(tmp_path, keys, capsys)
    entry = audit.read("lab-001")[1]
    assert decision._same({"n": 1}, {"n": 1}) and not decision._same({"n": True}, {"n": 1}) and not decision._same(80, 80.0)
    with pytest.raises(decision.DecisionError, match="in inputs"):
        decision.claim({**calls[0], "inputs": {"port_profile": True}}, {"sha256": doc["sha256"], "rank": 1}, scope.verify(path, keys[1]))
    assert entry["data"]["candidates"][0]["inputs"] == {"port_profile": "top100"}


def test_plan_ref_bounds_and_full_hash():
    assert decision.plan_ref({"plan_sha256": "a" * 64, "rank": decision.MAX_RANK}) == {"sha256": "a" * 64, "rank": decision.MAX_RANK}
    with pytest.raises(decision.DecisionError, match="needs its rank"):
        decision.plan_ref({"plan_sha256": "a" * 64, "rank": decision.MAX_RANK + 1})
    with pytest.raises(decision.DecisionError, match="64 lower-case hex"):
        decision.plan_ref({"plan_sha256": "a" * 65, "rank": 1})


@pytest.mark.parametrize("field", ["lane", "tool"])
def test_a_claim_with_another_lane_or_tool_is_refused(home, tmp_path, keys, capsys, field):
    path, doc, calls = planned(tmp_path, keys, capsys)
    with pytest.raises(decision.DecisionError, match=f"in {field}"):
        decision.claim({**calls[0], field: "other"}, {"sha256": doc["sha256"], "rank": 1}, scope.verify(path, keys[1]))


def test_a_claim_under_one_plan_makes_another_plan_from_before_it_stale(home, tmp_path, keys, capsys):
    pa, a, ca = planned(tmp_path, keys, capsys)
    scope_a = scope.verify(pa, keys[1])
    pb, b, cb = planned(tmp_path, keys, capsys, run_id="r8", targets=["a.lab.test"])
    assert a["sha256"] != b["sha256"]
    decision.claim(ca[0], {"sha256": a["sha256"], "rank": 1}, scope_a)
    # Plan A's claim landed after B's head, so B is stale; that is the point: B is refused for staleness, never as already claimed.
    with pytest.raises(decision.DecisionError, match="is stale"):
        decision.claim(cb[0], {"sha256": b["sha256"], "rank": 1}, scope.verify(pb, keys[1]))


def test_check_lists_plan_and_claim_lines_in_full(home, tmp_path, keys, capsys):
    path, doc, calls = planned(tmp_path, keys, capsys)
    decision.claim(calls[0], {"sha256": doc["sha256"], "rank": 1}, scope.verify(path, keys[1]))
    lines = plan._newer(audit.read("lab-001"))
    assert lines[1] == f"entry 1: plan {doc['sha256'][:12]} (recording a plan changes nothing)"
    assert lines[2] == f"entry 2: plan_claim {doc['sha256'][:12]} rank 1 run r9"


def test_check_says_so_when_the_chain_disappears_while_read(home, tmp_path, keys, monkeypatch):
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    audit.append("lab-001", "note", {})
    real, reads = audit.read_text, []
    monkeypatch.setattr(audit, "read_text", lambda e: reads.append(e) or (real(e) if len(reads) == 1 else None))
    assert "disappeared" in plan.against_chain(doc)["problems"][0]


# --- third pass -------------------------------------------------------


def test_planning_while_a_claimed_job_runs_is_refused_until_it_finishes_or_a_halt(home, tmp_path, keys, capsys):
    path, doc, _ = planned(tmp_path, keys, capsys)
    committed(doc["sha256"], 1, 1)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 2
    assert "claimed work is still running (entry 2)" in capsys.readouterr().err
    audit.halt("lab-001", "drill", "tester")
    audit.resume("lab-001", "operator", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0


# --- A halt closes only the claims whose daemon it reached ------------------------
# Each test below failed before its fix.


def test_a_halt_that_did_not_reach_a_claims_daemon_leaves_the_claim_open(home):
    # Any halt closed every claim before it, even one that reached no daemon at all, so planning resumed while the
    # claimed job could still be running on a daemon the halt never touched.
    re = {"name": "knight-re", "host": "unix:///knight-test/re.sock", "id": "re-1"}
    gone = {"name": "old", "host": "unix:///knight-test/old.sock", "id": "re-0"}
    for rank, daemon in ((1, re), (2, DAEMON), (3, None), (4, gone)):
        audit.append("lab-001", "plan_claim", {"plan_sha256": "e" * 64, "plan_entry": 9, "rank": rank, **({"daemon": daemon} if daemon else {})})
    audit.append("lab-001", "halt", {"halted": True, "daemons": [
        {"name": "test", "host": DAEMON["host"], "reached": True, "id": "test-daemon"},
        {"name": "knight-re", "host": re["host"], "reached": False, "id": None},
        {"name": "old", "host": gone["host"], "reached": True, "id": "re-9"},
    ]})
    # The daemon now at rank 4's socket is not the one it ran on: reported once, that claim closes
    # (docs/architecture.md, on halt).
    audit.append("lab-001", "halt_incomplete", {"halt_entry": 4, "reason": "drill", "daemons": [
        {"name": "knight-re", "host": re["host"], "recorded_id": "re-1", "reported_id": None, "why": "did not answer", "entries": [0]},
        {"name": "old", "host": gone["host"], "recorded_id": "re-0", "reported_id": "re-9", "why": "id changed", "entries": [3]},
    ], "none_reached": False, "chain_verified": True})
    # Rank 1 ran on a daemon the halt did not reach; rank 2's daemon was reached, rank 3 predates daemon records.
    assert [c["data"]["rank"] for c in decision.open_claims(audit.read("lab-001"))] == [1]


def test_planning_refused_by_an_open_claim_says_its_halt_must_reach_the_claims_daemon(home, tmp_path, keys, capsys):
    # Failed before its fix: the refusal still said "or halt", but a halt closes a claim only when it
    # reaches the claim's daemon, so an operator whose daemon did not answer halted again and again to no effect.
    path, doc, _ = planned(tmp_path, keys, capsys)
    committed(doc["sha256"], 1, 1)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 2
    err = capsys.readouterr().err
    assert f"claimed work is still running (entry 2); wait for it to finish, or halt once the Docker daemon it runs on (test at {DAEMON['host']}) answers, then plan again" in err


def test_planning_while_claimed_work_runs_names_the_claim_every_time_and_leaves_no_plan_file(home, tmp_path, keys, capsys, monkeypatch):
    # Failed before its fix: the plan file was written before record_plan refused the claimed work,
    # so the next identical plan found that file at its name and refused it as a write cut short, hiding the claim.
    path, doc, _ = planned(tmp_path, keys, capsys)
    claimed = committed(doc["sha256"], 1, 1)
    folder = records.plans_dir("lab-001")
    before = sorted(p.name for p in folder.iterdir())
    for _ in range(2):
        assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 2
        said = capsys.readouterr()
        assert said.out == ""
        assert said.err.splitlines() == [f"refuse: claimed work is still running (entry {claimed['seq']}); wait for it to "
                                         f"finish, or halt once the Docker daemon it runs on (test at {DAEMON['host']}) "
                                         "answers, then plan again"]
        assert sorted(p.name for p in folder.iterdir()) == before
    # Refused from the chain the key check read, before the gate or the advisor is asked about any candidate.

    def asked(*args, **kwargs):
        raise AssertionError("the gate was asked about a plan that claimed work refuses")

    monkeypatch.setattr(plan, "preflight", asked)
    with pytest.raises(plan.PlanError, match=r"claimed work is still running \(entry "):
        plan.make("lab-001", path, keys[1])


def test_a_plan_whose_record_is_refused_leaves_no_plan_file_and_the_next_plan_writes_its_own(home, tmp_path, keys, capsys, monkeypatch):
    # Failed before its fix: a plan file the chain refused to record stayed at its name, which no
    # entry names, so only a person removing it by hand could tell it from another run's file.
    path = signed(tmp_path, keys)
    folder = records.plans_dir("lab-001")
    real = notes.for_plan

    def moved(doc, *args, **kwargs):
        # Another writer's entry lands after the plan's head, between the plan file and its record.
        audit.append("lab-001", "note", {"by": "another writer"})
        return real(doc, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(notes, "for_plan", moved)
        assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 2
    said = capsys.readouterr()
    (line,) = said.err.splitlines()
    assert line.startswith("refuse: the plan was not recorded: the audit chain moved while planning (entry ") and line.endswith(": note); plan again"), line
    assert list(folder.iterdir()) == []
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    record = Path(capsys.readouterr().out.split("\nrecord: ")[1].split()[0])
    assert [p.name for p in folder.iterdir()] == [record.name]
    assert records.read_plan(record)["engagement"] == "lab-001"


def test_a_plan_file_another_run_made_stays_when_this_runs_record_is_refused(home, tmp_path, keys, capsys, monkeypatch):
    # The same plan, already sealed and recorded by another run: this run writes nothing, so its refused record removes
    # nothing either, and the other run's plan still opens.
    path = signed(tmp_path, keys)
    doc = plan.make("lab-001", path, keys[1])
    kept, made = plan.write(doc)
    assert made is not None
    decision.record_plan(doc, kept.name)
    # Another writer's entry after both, so this run's record of the same plan is refused as the chain having moved.
    audit.append("lab-001", "note", {"by": "another writer"})
    blob = kept.read_bytes()
    from knight import consult

    monkeypatch.setattr(consult, "make_plan", lambda *args, **kwargs: doc)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 2
    assert "the audit chain moved while planning" in capsys.readouterr().err
    assert [p.name for p in kept.parent.iterdir()] == [kept.name] and kept.read_bytes() == blob
    assert records.read_plan(kept) == doc


@pytest.mark.parametrize("there", ["another file", "a recorded plan"])
def test_removing_a_plan_file_leaves_anything_but_the_unrecorded_file_this_run_made(home, tmp_path, keys, there):
    # records.remove_plan takes only the file write_plan reported making: another file now at the name, or a file a
    # verified plan entry names, is left as it is.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path, made = plan.write(doc)
    if there == "another file":
        # Made before the plan file goes, so it cannot be given the same inode.
        theirs = path.with_name("theirs.part")
        theirs.write_bytes(b"THEIRS")
        os.replace(theirs, path)
    else:
        decision.record_plan(doc, path.name)
    blob = path.read_bytes()
    assert records.remove_plan("lab-001", path.name, made) is False
    assert path.read_bytes() == blob
    if there == "a recorded plan":
        assert records.read_plan(path) == doc


def test_removing_a_plan_file_never_follows_a_symlinked_plans_folder(home, tmp_path, keys):
    # A remove_plan that opened the folders without O_NOFOLLOW passed every test before this one.
    # The plans folder moved to a sibling and a symbolic link at its old path: the unrecorded file this run made is
    # reached only through the link, so it stays.
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    path, made = plan.write(doc)
    assert made is not None
    blob = path.read_bytes()
    folder = path.parent
    elsewhere = folder.with_name("elsewhere")
    folder.rename(elsewhere)
    folder.symlink_to(elsewhere)
    assert records.remove_plan("lab-001", path.name, made) is False
    assert (elsewhere / path.name).read_bytes() == blob
    # The same file at the real folder, still unrecorded, is removed: only the link kept it.
    folder.unlink()
    elsewhere.rename(folder)
    assert records.remove_plan("lab-001", path.name, made) is True
    assert not path.exists()


@pytest.mark.parametrize("stop", [audit.AuditError("the chain cannot be read"), KeyboardInterrupt()], ids=["AuditError", "KeyboardInterrupt"])
def test_a_plan_cut_short_by_any_exception_before_its_record_leaves_no_plan_file(home, tmp_path, keys, capsys, monkeypatch, stop):
    # A knight plan that removed the file it made only when the record was refused with a
    # DecisionError passed every test before this one. Any other exception between the file and its record leaves no
    # file either, and still reaches the caller as it did: an AuditError as the one refusal line, an interrupt raised
    # again.
    path = signed(tmp_path, keys)
    folder = records.plans_dir("lab-001")

    def stopped(*args, **kwargs):
        raise stop

    monkeypatch.setattr(notes, "for_plan", stopped)
    argv = ["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]
    if isinstance(stop, KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            cli.main(argv)
        assert capsys.readouterr().err == ""
    else:
        assert cli.main(argv) == 2
        assert capsys.readouterr().err.splitlines() == ["refuse: the chain cannot be read"]
    assert folder.is_dir()
    assert [p.name for p in folder.iterdir() if p.suffix == ".plan"] == []
    assert "plan" not in kinds()


def test_a_claim_whose_call_was_not_stopped_stays_open_until_a_halt(home, tmp_path, keys, capsys):
    # Failed before its fix: a call entry closed its claim even when it said a container of the call may
    # still run, so a new plan could fire the same job again while the first container ran.
    path, doc, _ = planned(tmp_path, keys, capsys)
    claimed = committed(doc["sha256"], 1, 1)
    # The call's outcome as knight run records it: a sealed run record, and a call entry that names it and its lane.
    # A Docker failure is Knight's own, so it counts against no job.
    call = {"engagement": "lab-001", "run_id": "r9", "lane": "scout", "tool": "naabu", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}
    run.write_record(run.Result(status="failed", call=call, reasons=["the container could not be stopped"]),
                     {"failure": "docker", "unstopped": True, "plan": {"sha256": doc["sha256"], "rank": 1, "entry": 1}, "start_entry": claimed["seq"], "daemon": DAEMON})
    assert [c["seq"] for c in decision.open_claims(audit.read("lab-001"))] == [claimed["seq"]]
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 2
    assert f"claimed work is still running (entry {claimed['seq']})" in capsys.readouterr().err
    # A halt that did not reach the claim's daemon leaves it open; one that did closes it.
    audit.append("lab-001", "halt", {"halted": True, "daemons": [{"name": "test", "host": DAEMON["host"], "reached": False, "id": None}]})
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 2
    capsys.readouterr()
    audit.append("lab-001", "halt", {"halted": True, "daemons": [{"name": "test", "host": DAEMON["host"], "reached": True, "id": DAEMON["id"]}]})
    assert decision.open_claims(audit.read("lab-001")) == []
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0


def test_a_call_started_entry_is_its_own_plans_work(home, tmp_path, keys, capsys):
    # A batch's own call starts are the plan's work, like its claims and its calls: counted as new facts, the first
    # start would make the plan stale for every later rank of the same batch.
    path, doc, calls = planned(tmp_path, keys, capsys, targets=["a.lab.test", "b.lab.test"])
    verified = scope.verify(path, keys[1])
    first = decision.claim(calls[0], {"sha256": doc["sha256"], "rank": 1}, verified)
    audit.append("lab-001", "call_started", {"run_id": "r9", "lane": "scout", "tool": "naabu", "plan": {"sha256": doc["sha256"], "rank": 1, "entry": first["data"]["plan_entry"]}, "daemon": DAEMON})
    assert decision.claim(calls[1], {"sha256": doc["sha256"], "rank": 2}, verified)["data"]["rank"] == 2


def test_a_finished_call_closes_its_claim(home, tmp_path, keys, capsys, docker):
    path, doc, calls = planned(tmp_path, keys, capsys)
    run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
    assert decision.open_claims(audit.read("lab-001")) == []
    audit.append("lab-001", "plan_claim", {"plan_sha256": "e" * 64, "plan_entry": 9, "rank": 1})
    assert len(decision.open_claims(audit.read("lab-001"))) == 1
    assert decision.open_claims(audit.read("lab-001"), doc["sha256"]) == []


def test_a_job_still_running_under_an_older_plan_record_is_not_claimed_again(home, tmp_path, keys, capsys):
    path, doc, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    decision.claim(calls[0], {"sha256": doc["sha256"], "rank": 1}, verified)
    # A newer record of the same plan, written past the guard in record_plan.
    audit.append("lab-001", "plan", dict(audit.read("lab-001")[1]["data"], chain_head={"seq": 2, "hash": audit.read("lab-001")[2]["hash"]}))
    with pytest.raises(decision.DecisionError, match="still running under the claim at entry 2"):
        decision.claim({**calls[0], "run_id": "r2"}, {"sha256": doc["sha256"], "rank": 1}, verified)


def test_a_lost_claim_is_marked_so_no_run_credential_counts_it(home, tmp_path, keys, capsys, docker):
    from knight import credential

    path, _, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    assert run.execute(calls[0], verified, keys[1]).status == "done"
    lost = dict(calls[0], run_id="r2")
    cred = credential.RunCredential("lab-001", {"r2"}, lambda: verified)
    assert run.execute(lost, verified, keys[1]).status == "refused"
    last = audit.read("lab-001")[-1]["data"]
    assert last["claim_refused"] is True
    assert cred._refused_since_renewal() == 0


def test_a_refused_claim_shows_under_its_plan_in_decisions(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    run.execute(calls[0], verified, keys[1])
    run.execute(dict(calls[0], run_id="r2"), verified, keys[1])
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    assert "done in run r9 (entry 4); refused in run r2 (entry 5)" in capsys.readouterr().out


# --- A claim, a spend and a start in one call_started entry ------------------------
# The commit point writes a planned call's claim and its approval spend inside its call start. The readers read
# both shapes for ever, so an old chain and a new one with the same story read alike.


def committed(sha, plan_entry, rank, run_id="r9", daemon=DAEMON, nonce=None, lane="scout", tool="naabu", target="juice-shop.lab.test"):
    """A call start in the shape the commit writes, through plain append, so the setup runs on code from before it too."""
    data = {
        "run_id": run_id, "lane": lane, "tool": tool, "plan": {"sha256": sha, "rank": rank, "entry": plan_entry}, "daemon": daemon, "target": target,
        "claim": {"plan_sha256": sha, "plan_entry": plan_entry, "rank": rank, "key": f"{lane}/{tool}", "target": target},
    }
    if nonce is not None:
        data["spend"] = {"nonce": nonce, "batch": None, "signer": None}
    return audit.append("lab-001", "call_started", data)


def test_a_claim_inside_a_start_is_an_open_claim(home):
    # Failed before the fix: open_claims opened on plan_claim entries only, so a claim inside a call start was not
    # open work, and planning would have run the same job again while it ran.
    start = committed("e" * 64, 9, 1)
    (found,) = decision.open_claims(audit.read("lab-001"))
    assert found["seq"] == start["seq"]
    assert {k: found["data"].get(k) for k in ("plan_sha256", "plan_entry", "rank", "run_id", "daemon")} == {"plan_sha256": "e" * 64, "plan_entry": 9, "rank": 1, "run_id": "r9", "daemon": DAEMON}
    assert decision.open_claims(audit.read("lab-001"), "f" * 64) == []
    # A halt that did not reach the start's daemon leaves the claim open; one that did closes it.
    audit.append("lab-001", "halt", {"halted": True, "daemons": [{"name": "test", "host": DAEMON["host"], "reached": False, "id": None}]})
    assert [c["seq"] for c in decision.open_claims(audit.read("lab-001"))] == [start["seq"]]
    audit.append("lab-001", "halt", {"halted": True, "daemons": [{"name": "test", "host": DAEMON["host"], "reached": True, "id": DAEMON["id"]}]})
    assert decision.open_claims(audit.read("lab-001")) == []


@pytest.mark.parametrize("shape", ["plan_claim", "call_started"])
def test_a_rank_claimed_in_either_shape_cannot_be_claimed_again(home, tmp_path, keys, capsys, shape):
    # Failed before the fix for a claim inside a call start: the already-claimed loop read plan_claim entries only.
    path, doc, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    ref = {"sha256": doc["sha256"], "rank": 1}
    first = decision.claim(calls[0], ref, verified, daemon=DAEMON) if shape == "plan_claim" else committed(doc["sha256"], 1, 1)
    # The first call finished, so only the already-claimed rule can refuse the second.
    audit.append("lab-001", "call", {"status": "done", "run_id": "r9", "plan": {"sha256": doc["sha256"], "rank": 1, "entry": 1}, "start_entry": first["seq"]})
    assert decision.open_claims(audit.read("lab-001")) == []
    with pytest.raises(decision.DecisionError, match=f"plan {doc['sha256'][:12]} rank 1 was already claimed at entry {first['seq']} by run r9; plan again to retry"):
        decision.claim({**calls[0], "run_id": "r2"}, ref, verified)


def test_a_call_refused_on_a_rank_leaves_the_commit_that_holds_it_open(home):
    # Failed before its fix: open_claims closed a claim on any `call` naming its plan entry and rank, so
    # a call refused at the commit, after the call that won the rank committed, closed the winner's claim while its tool
    # still ran. A claim inside a start closes only by the outcome or the slot release naming that start; a plan_claim
    # keeps the plan entry and rank rule its calls have always met.
    start = committed("e" * 64, 9, 1)
    audit.append("lab-001", "call", {"status": "refused", "run_id": "r2", "plan": {"sha256": "e" * 64, "rank": 1, "entry": 9}, "start_entry": None, "claim_refused": True})
    assert [c["seq"] for c in decision.open_claims(audit.read("lab-001"))] == [start["seq"]]
    audit.append("lab-001", "call", {"status": "done", "run_id": "r9", "plan": {"sha256": "e" * 64, "rank": 1, "entry": 9}, "start_entry": start["seq"]})
    assert decision.open_claims(audit.read("lab-001")) == []
    audit.append("lab-001", "plan_claim", {"plan_sha256": "e" * 64, "plan_entry": 9, "rank": 2, "run_id": "r9", "daemon": DAEMON})
    legacy = audit.append("lab-001", "call_started", {"run_id": "r9", "lane": "scout", "tool": "naabu", "plan": {"sha256": "e" * 64, "rank": 2, "entry": 9}, "daemon": DAEMON})
    assert [c["data"]["rank"] for c in decision.open_claims(audit.read("lab-001"))] == [2]
    audit.append("lab-001", "call", {"status": "done", "run_id": "r9", "plan": {"sha256": "e" * 64, "rank": 2, "entry": 9}, "start_entry": legacy["seq"]})
    assert decision.open_claims(audit.read("lab-001")) == []


def _story(shape):
    """One story in either chain shape: rank 1 claimed, spent, started and done; rank 2 claimed, spent and still running."""
    sha = "a" * 64
    audit.append("lab-001", "plan", {"sha256": sha, "chain_head": None})
    for rank, nonce, done in ((1, "n1", True), (2, "n2", False)):
        ref = {"sha256": sha, "rank": rank, "entry": 0}
        if shape == "old":
            audit.append("lab-001", "plan_claim", {"plan_sha256": sha, "plan_entry": 0, "rank": rank, "key": "scout/naabu", "target": "juice-shop.lab.test", "run_id": "r9", "daemon": DAEMON})
            start = audit.append("lab-001", "call_started", {"run_id": "r9", "lane": "scout", "tool": "naabu", "plan": ref, "daemon": DAEMON})
            audit.append("lab-001", "approval_spent", {"nonce": nonce, "batch": None, "run_id": "r9", "tool": "naabu", "target": "juice-shop.lab.test", "plan": ref, "signer": None})
        else:
            start = committed(sha, 0, rank, nonce=nonce)
        if done:
            audit.append("lab-001", "call", {"status": "done", "run_id": "r9", "plan": ref, "start_entry": start["seq"]})
    return audit.read("lab-001")


@pytest.mark.parametrize("shape", ["old", "new"])
def test_old_and_new_chains_with_one_story_read_alike(home, shape):
    # A pin for the old shape, which every older chain holds; the new shape must read the same.
    from knight import approval

    entries = _story(shape)
    assert [(c["data"]["plan_entry"], c["data"]["rank"], c["data"]["run_id"], c["data"]["daemon"]) for c in decision.open_claims(entries)] == [(0, 2, "r9", DAEMON)]
    for nonce in ("n1", "n2"):
        seq = approval.spent_at(entries, nonce)
        assert seq is not None
        data = entries[seq]["data"]
        assert (data.get("spend") or data).get("nonce") == nonce
    assert approval.spent_at(entries, "n3") is None
    assert decision.moved(entries, None, entries[0]) == []
    assert [e["seq"] for e in decision.moved(entries, None)] == [e["seq"] for e in entries[1:]]


def test_the_chain_views_show_a_claim_and_a_spend_inside_a_start(home, tmp_path, keys, capsys):
    # audit show, audit decisions and plan check read a claim and a spend through the same views in either shape.
    path, doc, calls = planned(tmp_path, keys, capsys)
    start = committed(doc["sha256"], 1, 1, nonce="n1")
    assert cli.main(["audit", "show", "lab-001"]) == 0
    assert f"scout/naabu run r9 on test; claims {doc['sha256'][:12]} rank 1; spends approval nonce n1" in capsys.readouterr().out
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    assert f"claimed by run r9 (entry {start['seq']})" in capsys.readouterr().out
    lines = plan._newer(audit.read("lab-001"))
    assert lines[2] == f"entry 2: call_started scout naabu juice-shop.lab.test; claims {doc['sha256'][:12]} rank 1 run r9"


# --- third pass, mutants ------------------------------------------------


def _chain(*specs):
    for kind, data in specs:
        audit.append("lab-001", kind, data)
    return audit.read("lab-001")


def test_a_call_from_an_older_record_of_the_same_plan_is_stale(home):
    entries = _chain(("plan", {"sha256": "a" * 64}), ("plan", {"sha256": "a" * 64}), ("call", {"status": "done", "plan": {"sha256": "a" * 64, "rank": 1, "entry": 0}}))
    head = {"seq": 0, "hash": entries[0]["hash"]}
    assert [e["seq"] for e in decision.moved(entries, head, entries[1])] == [2]


def test_only_refused_calls_naming_the_plan_are_exempt(home):
    entries = _chain(("plan", {"sha256": "a" * 64}), ("call", {"status": "done", "plan": {"sha256": "a" * 64, "rank": 1}}), ("call", {"status": "refused", "plan": {"sha256": "a" * 64, "rank": 1}}), ("approval_spent", {"plan": {"sha256": "a" * 64, "rank": 1, "entry": 0}}))
    assert [e["seq"] for e in decision.moved(entries, None, entries[0])] == [1]


def test_an_authority_check_makes_a_plan_stale(home):
    # Decision 0030, OQ6: a phone callback recorded after a plan, confirming or withdrawing the signer's authority, is
    # a new fact, so the plan made before it is stale and is made again.
    from knight import callback

    entries = _chain(("plan", {"sha256": "a" * 64}), (callback.KIND, {"fields": {"outcome": "not_confirmed"}}))
    assert callback.KIND not in decision.NO_FACT
    assert [e["kind"] for e in decision.moved(entries, None, entries[0])] == ["authority_check"]


def test_passkey_bookkeeping_does_not_make_a_plan_stale(home):
    entries = _chain(("plan", {"sha256": "a" * 64}), ("approver_added", {}), ("passkey_policy", {}), ("passkey_policy_changed", {}), ("passkey_fresh_engagement", {}), ("passkey_pin_moved", {}), ("passkey_pin_dropped", {}), ("halt", {}))
    assert [e["kind"] for e in decision.moved(entries, None, entries[0])] == ["halt"]

@pytest.mark.parametrize("field", ["scope_sha256", "selected"])
def test_records_that_disagree_on_any_field_refuse(home, tmp_path, keys, capsys, field):
    path, doc, calls = planned(tmp_path, keys, capsys)
    audit.append("lab-001", "plan", dict(audit.read("lab-001")[1]["data"], **{field: "forged"}))
    with pytest.raises(decision.DecisionError, match="that disagree"):
        decision.claim(calls[0], {"sha256": doc["sha256"], "rank": 1}, scope.verify(path, keys[1]))


def test_only_plan_entries_count_as_records_of_a_plan(home, tmp_path, keys, capsys):
    path, doc, calls = planned(tmp_path, keys, capsys)
    audit.append("lab-001", "credential_issue", {"sha256": doc["sha256"], "candidates": []})
    assert decision.claim(calls[0], {"sha256": doc["sha256"], "rank": 1}, scope.verify(path, keys[1]))["kind"] == "plan_claim"


def test_a_rank_claimed_under_an_older_record_can_be_claimed_under_a_newer_one(home, tmp_path, keys, capsys):
    path, doc, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    decision.claim(calls[0], {"sha256": doc["sha256"], "rank": 1}, verified)
    audit.halt("lab-001", "drill", "tester")
    audit.resume("lab-001", "operator", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    _, again, calls2 = planned(tmp_path, keys, capsys, run_id="r10")
    assert again["sha256"] == doc["sha256"]
    # The newer record is the last plan entry; the resume wrote the chain's signer_pair entry ahead of itself (W2).
    newest = [e["seq"] for e in audit.entries("lab-001") if e["kind"] == "plan"][-1]
    assert decision.claim(calls2[0], {"sha256": doc["sha256"], "rank": 1}, verified)["data"]["plan_entry"] == newest == 6


def test_a_candidate_with_integer_inputs_does_not_match_true(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    verified = scope.verify(path, keys[1])
    audit.append("lab-001", "plan", {"sha256": "f" * 64, "scope_sha256": decision.scope_sha256(verified), "chain_head": None, "candidates": [{"rank": 1, "lane": "scout", "tool": "nmap", "target": "t.lab.test", "inputs": {"n": 1}}]})
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "t.lab.test", "inputs": {"n": True}}
    with pytest.raises(decision.DecisionError, match="in inputs"):
        decision.claim(call, {"sha256": "f" * 64, "rank": 1}, verified)


def test_a_planned_call_with_an_owners_proof_check_is_still_current(home, tmp_path, keys, capsys, docker, monkeypatch):
    # The owner's proof writes authorization_check entries while planning and before the claim; they change no fact.
    import functools

    import test_authorize as ta
    from knight import authorize

    # Letter mode, whose proofs every call needs: internal mode checks none for the lab's private addresses (decision 0030).
    auth = {**ta.lab_letter()["authorization"], "token": ta.LABEL}
    sc = {**yaml.safe_load(EXAMPLE.read_text())["scope"], "authorization": auth, "techniques": ta.TECHNIQUES}
    world = ta.World({ta.rec("lab.test"): [ta.value(sc)]}, extra_zones=(ta.LAB,))
    monkeypatch.setattr(authorize, "Prover", functools.partial(authorize.Prover, fetch=world.web, now=lambda: world.clock[0], resolver_urls=[ta.R1, ta.R2], anchors=world.h.anchors()))
    # A letter mode scope refuses file custody, so the engagement's key is made under passphrase custody first, as the
    # operator would before its first run (decision 0022); the evidence_key entry changes no fact either.
    sealed.key("lab-001", {"authorization": auth})
    # Letter mode also needs the signed phone callback for the scope's summary, recorded before the plan is made.
    ta.confirm(keys[1], scope.verify(signed(tmp_path, keys, authorization=auth, techniques=ta.TECHNIQUES), keys[1]))
    path, doc, calls = planned(tmp_path, keys, capsys, authorization=auth, techniques=ta.TECHNIQUES)
    result = run.execute(calls[0], scope.verify(path, keys[1]), keys[1])
    assert result.status == "done", result.reasons
    assert kinds().count("authorization_check") >= 2 and len(list(decision.claims(audit.read("lab-001")))) == 1


# --- A candidate binds what its call runs --------------------------------------
# A plan records each candidate's exec_sha256 (binding.py), and the claim compares it with the hash the harness
# computes for the call just before its tool starts, so an edit to the profile, the catalog entry, the images or the
# limits after planning refuses the planned call.


def test_a_planned_call_whose_hash_differs_from_its_candidate_is_refused_at_claim(home, tmp_path, keys, capsys, docker, monkeypatch):
    from knight import binding, credential

    path, doc, calls = planned(tmp_path, keys, capsys)
    verified = scope.verify(path, keys[1])
    # What the call runs changes after planning: the processor limit every container runs with, a member of the hash.
    monkeypatch.setattr(binding, "CPUS", "2")
    cred = credential.RunCredential("lab-001", {"r9"}, lambda: verified)
    result = run.execute(calls[0], verified, keys[1])
    assert result.status == "refused" and not result.gate_refused
    assert f"the call differs from plan {doc['sha256'][:12]} rank 1 in exec_sha256" in result.reasons[0]
    assert "plan again" in result.reasons[0]
    assert docker == []
    # The claim refusal: marked, so neither the run credential nor the injection pause counts it.
    last = audit.read("lab-001")[-1]["data"]
    assert last["status"] == "refused" and last["claim_refused"] is True
    assert cred._refused_since_renewal() == 0
    assert not list(decision.claims(audit.read("lab-001")))


def test_a_batch_dry_run_asks_the_gate_about_a_planned_call_as_planned_and_refuses_one_whose_hash_moved(home, tmp_path, keys, capsys, docker, monkeypatch):
    # Failed before its fix: knight run --calls --dry-run asked the gate about a call of a plan's calls
    # file as an off-plan call and never asked the claim's own refusals, so after a profile, catalog, image or limit
    # edit it printed allow for every call where the real run refuses each one with "plan again".
    path, doc, calls = planned(tmp_path, keys, capsys)
    out = tmp_path / "calls-r9.json"
    entries = audit.read("lab-001")
    real_ask, asked = cli.gate.ask, []
    monkeypatch.setattr(cli.gate, "ask", lambda call, scope_doc, **k: asked.append(call) or real_ask(call, scope_doc, **k))
    base = ["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(out), "--dry-run"]
    # As planned: each call reaches the gate as the run loop hands it once the call holds its plan claim.
    assert cli.main(base) == 0
    assert len(asked) == len(calls) and all(c["planned"] is True for c in asked)
    assert capsys.readouterr().out.endswith(f"dry run: {len(calls)} calls, {len(calls)} allowed, 0 refused; nothing ran and nothing was written\n")
    # What each call runs moves after planning: the processor limit every container runs with, a member of the hash.
    monkeypatch.setattr(binding, "CPUS", "2")
    asked.clear()
    assert cli.main(base) == 2
    shown = capsys.readouterr().out
    assert asked == []
    assert shown.count("  refused before the gate:\n") == len(calls)
    assert f"    - the call differs from plan {doc['sha256'][:12]} rank 1 in exec_sha256; the profile, catalog entry, images or limits changed since the plan was made: plan again\n" in shown
    assert shown.endswith(f"dry run: {len(calls)} calls, 0 allowed, {len(calls)} refused; nothing ran and nothing was written\n")
    # Read only: the chain holds what planning wrote, and nothing ran.
    assert audit.read("lab-001") == entries and docker == []


def test_a_candidate_recorded_without_exec_sha256_reads_plan_again(home, tmp_path, keys):
    # A plan recorded before candidates carried the hash: no migration, the claim says to plan again.
    path = signed(tmp_path, keys)
    verified = scope.verify(path, keys[1])
    candidate = {"rank": 1, "lane": "scout", "tool": "naabu", "target": "t.lab.test", "inputs": {"port_profile": "top100"}}
    audit.append("lab-001", "plan", {"sha256": "f" * 64, "scope_sha256": decision.scope_sha256(verified), "chain_head": None, "candidates": [candidate]})
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "naabu", "target": "t.lab.test", "inputs": {"port_profile": "top100"}, "exec_sha256": "e" * 64}
    with pytest.raises(decision.DecisionError, match="in exec_sha256; .*records no exec_sha256.*plan again"):
        decision.claim(call, {"sha256": "f" * 64, "rank": 1}, verified)


def test_the_relay_entry_kinds_are_in_no_fact_and_a_signed_plan_batch_survives_the_first_pyrit_call(home):
    # Failed before: modelpipe.py did not exist, and NO_FACT named neither kind. A tool's model calls
    # are written between its plan's head and its later calls, and each says what a model was asked and answered, by
    # hash and count, nothing a plan is made from; a batch signed for a plan must survive the first such call.
    from knight import modelpipe

    assert {modelpipe.CALL, modelpipe.REPLY} <= set(decision.NO_FACT)
    audit.append("lab-001", "note", {})
    head = audit.read("lab-001")[0]
    call = audit.append("lab-001", modelpipe.CALL, {"call_id": "0" * 32, "worst": {"input_tokens": 1, "output_tokens": 1, "usd": None, "seconds": 1}})
    audit.append("lab-001", modelpipe.REPLY, {"call": call["seq"], "call_id": "0" * 32, "status": "answered"})
    assert decision.moved(audit.read("lab-001"), {"seq": head["seq"], "hash": head["hash"]}) == []


# --- the targets a finished sweep found nothing open on -------------------------------------------


def _recorded(nodes=(), edges=(), done=(("naabu", "top1000"),), targets=("a.lab.test",), **scope_fields):
    return {"scope": {"targets": list(targets), **scope_fields}, "graph": {"nodes": list(nodes), "edges": list(edges)},
            "done": [{"lane": "scout", "tool": tool, "target": "a.lab.test", "inputs": {"port_profile": width} if width else {}} for tool, width in done]}


def _service(state):
    node = {"id": "service:a.lab.test@10.0.0.5:22/tcp", "kind": "service", "host": "host:a.lab.test", "port": 22, "state": state}
    return [node], [{"from": "host:a.lab.test", "to": node["id"], "kind": "exposes"}]


def test_a_swept_target_nothing_answered_from_is_silent_and_any_answer_ends_that():
    assert decision.silent_targets(_recorded()) == ["a.lab.test"]
    # nmap's sweep counts, by its default width too.
    assert decision.silent_targets(_recorded(done=[("nmap", None)])) == ["a.lab.test"]
    # So does a sweep of every port.
    # Failed before the `all` mode counted as a sweep: a host that kept silent on all 65,535 ports was named nowhere.
    every = _recorded(done=[("naabu", "all")])
    assert decision.silent_targets(every) == ["a.lab.test"]
    # And so does one slice of a sweep, or one with ports left out. web-1 reads the width alone, so it plans no second look
    # after either. Failed before: a host asked on a quarter of its ports was neither planned nor named, and read as tested.
    for width in ("top100", "top1000", "all"):
        for part in ({"slice": "1/4"}, {"exclude_ports": [22, 80]}):
            cut = _recorded(done=[("naabu", width)])
            cut["done"][0]["inputs"].update(part)
            assert decision.silent_targets(cut) == ["a.lab.test"], (width, part)
    # An open port answers, and so does one the target refused. A filtered one, or a word nobody knows, does not.
    for state, silent in (("open", False), ("closed", False), ("unfiltered", False), ("filtered", True), ("open|filtered", True), (None, True)):
        assert bool(decision.silent_targets(_recorded(*_service(state)))) is silent, state
    # Anything else a call reached on the target answered, with no port scan's word for it.
    app = {"id": "web_app:a", "kind": "web_app", "host": "host:a.lab.test"}
    assert decision.silent_targets(_recorded([app], [{"from": "host:a.lab.test", "to": app["id"], "kind": "exposes"}])) == []
    # A call that ended done with no answer in it is none (the first of each pair read as an answer): an
    # inspect whose server never started, and a garak run whose prompts got no reply.
    for node, silent in (({"kind": "mcp_server", "error": "server_startup"}, True), ({"kind": "mcp_server", "error": None}, False),
                         ({"kind": "mcp_server", "error": "server_http_error"}, False),
                         ({"kind": "ai_endpoint", "probes": [{"probe": "encoding.InjectBase64", "replies": 0}]}, True), ({"kind": "ai_endpoint", "probes": []}, True),
                         ({"kind": "ai_endpoint", "probes": [{"probe": "encoding.InjectBase64", "replies": 0}, {"probe": "encoding.InjectHex", "replies": 3}]}, False),
                         ({"kind": "agent_platform"}, False), ({"kind": "sixth"}, True)):
        reached = {"id": "x:a", "host": "host:a.lab.test", **node}
        assert bool(decision.silent_targets(_recorded([reached], [{"from": "host:a.lab.test", "to": "x:a", "kind": "exposes"}]))) is silent, node
    # Another target's answer is not this one's.
    nodes, edges = _service("open")
    assert decision.silent_targets(_recorded(nodes, [dict(edges[0], **{"from": "host:b.lab.test"})])) == ["a.lab.test"]


def test_a_target_no_sweep_finished_on_or_the_scope_leaves_out_is_not_silent():
    # Its sweep is still planned, so nothing is closed yet; a scan of listed ports is no sweep.
    assert decision.silent_targets(_recorded(done=[])) == [] and decision.silent_targets(_recorded(done=[("nmap", "listed")])) == []
    assert decision.silent_targets(_recorded(targets=["a.lab.test", "b.lab.test"])) == ["a.lab.test"]
    assert decision.silent_targets(_recorded(excluded=["a.lab.test"])) == []


def _swept_in_part(*sweeps, **scope_fields):
    """The recorded facts of a.lab.test, which answered on one port, after these finished sweeps: a tool, a width and what else the call named."""
    recorded = _recorded(*_service("open"), done=[(tool, width) for tool, width, _ in sweeps], **scope_fields)
    for job, (_, _, inputs) in zip(recorded["done"], sweeps, strict=True):
        job["inputs"].update(inputs)
    return recorded


SLICE, LEFT_OUT = {"slice": "1/4"}, {"exclude_ports": [443, 8080]}


@pytest.mark.parametrize("sweeps", [
    [("naabu", "top1000", SLICE)], [("naabu", "top1000", LEFT_OUT)], [("nmap", "top1000", LEFT_OUT)],
    [("naabu", "top100", {}), ("naabu", "top1000", SLICE)],
    [("naabu", "top1000", {"slice": f"{n}/4"}) for n in (1, 2, 3)],
    [("naabu", "top1000", {"slice": "1/2"}), ("naabu", "top1000", {"slice": "2/4"})],
    [("naabu", "top1000", {"slice": "1/2"}), ("naabu", "top1000", {"slice": "2/2", **LEFT_OUT})],
    [("naabu", "top1000", {"slice": "1/2"}), ("naabu", "all", {"slice": "2/2"})],
    [("naabu", "top1000", SLICE), ("naabu", "all", LEFT_OUT)],
], ids=["a slice", "ports left out", "ports left out of nmap's", "after a whole top100", "three of four", "slices of two sets", "a slice with ports left out",
        "slices of two widths", "and part of every port"])
def test_a_target_that_answered_and_was_swept_in_part_is_named(sweeps):
    # Failed before: web-1 reads the width alone and plans no other sweep, and a host that answered is not silent, so
    # nothing said that most of its ports were never tried.
    assert decision.part_swept(_swept_in_part(*sweeps)) == ["a.lab.test"]


@pytest.mark.parametrize("sweeps", [
    [], [("naabu", "top1000", {})], [("naabu", "top1000", {"exclude_ports": []})], [("nmap", "top1000", {})],
    [("naabu", "top1000", SLICE), ("naabu", "top1000", {})], [("naabu", "top1000", LEFT_OUT), ("nmap", "all", {})],
    [("naabu", "top1000", {"slice": f"{n}/4"}) for n in (3, 1, 4, 2)],
    [("naabu", "top1000", LEFT_OUT), *(("naabu", "all", {"slice": f"{n}/2"}) for n in (1, 2))],
    [("naabu", "top100", SLICE)], [("naabu", "all", SLICE)], [("nmap", "listed", {"ports": [22]})],
], ids=["no sweep", "a whole one", "nothing left out", "nmap's whole one", "a whole one too", "every port too", "each slice of a set", "each slice of every port",
        "a top100", "every port in part", "listed ports"])
def test_a_target_swept_whole_or_with_a_sweep_still_to_come_is_not_named(sweeps):
    # After a top100 or `all` in part web-1 plans the wider sweep itself, whole, so nothing is closed yet.
    assert decision.part_swept(_swept_in_part(*sweeps)) == []


def test_a_target_swept_in_part_is_named_once_and_only_when_the_scope_holds_it():
    quiet = _swept_in_part(("naabu", "top1000", SLICE))
    quiet["graph"] = {"nodes": [], "edges": []}
    # Nothing answered there, so it is silent, and one line about it is enough.
    assert decision.silent_targets(quiet) == ["a.lab.test"] and decision.part_swept(quiet) == []
    assert decision.part_swept(_swept_in_part(("naabu", "top1000", SLICE), excluded=["a.lab.test"])) == []
    assert decision.part_swept(_swept_in_part(("naabu", "top1000", SLICE), targets=["b.lab.test"])) == []


def test_the_graph_exposes_the_five_kinds_of_node_silent_targets_was_written_for():
    # A new kind reads as no answer until _no_answer says when it is one. Whoever adds one decides
    # that there, with a case in the test above, and then adds it here.
    import ast

    from knight import graph

    tree = ast.parse(Path(graph.__file__).read_text(encoding="utf-8"))
    made = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            held = {k.value: v for k, v in zip(node.keys, node.values, strict=True) if isinstance(k, ast.Constant)}
            if "id" in held and isinstance(held.get("kind"), ast.Constant):
                made.add(held["kind"].value)
    # No edge exposes the vantage point, a host, a page (its application is), a fact about an endpoint, a candidate, a
    # signed-in workflow's map and steps, or a file and what was read of it, which name no host (M7).
    exposed = made - {"vantage", "host", "page", "artifact", "sink_stage", "sink_candidate", *graph.FACT_KINDS, *graph.CANDIDATE_KINDS, *graph.WORKFLOW_KINDS}
    assert exposed == {"service", "web_app", "ai_endpoint", "mcp_server", "agent_platform"}


# --- the open ports no rule took --------------------------------------------------


def _port(name, basis="derived", state="open", port=3000, **more):
    said = {"state": "observed", **({"service": basis} if basis else {})}
    return {"id": f"service:a.lab.test@10.0.0.5:{port}/tcp", "kind": "service", "host": "host:a.lab.test", "address": "10.0.0.5", "port": port,
            "protocol": "tcp", "state": state, "service": name, "basis": said, **more}


def _asked(*nodes, ports=(3000,), **more):
    recorded = _recorded(nodes, **more)
    recorded["done"].append({"lane": "scout", "tool": "nmap", "target": "a.lab.test", "inputs": {"port_profile": "listed", "ports": list(ports)}})
    return recorded


OVER = [{"target": "a.lab.test", "ports": [3000]}]


@pytest.mark.parametrize("name, basis, state, said", [
    ("http", "derived", "open", []), ("https-alt", "derived", "open", []), ("ssl/http", "derived", "open", []),
    # Any other name is the target's to choose, by its first words or by none, and no rule works on it.
    ("ssh", "derived", "open", OVER), ("ssl/smtp", "derived", "open", OVER), ("jetdirect", "inferred", "open", OVER), ("http", "inferred", "open", OVER),
    # A guess from nmap's port table is no name, and neither is a word nmap writes when nothing was said to it.
    ("ppp", "inferred", "open", OVER), (None, "inferred", "open", OVER), (None, None, "open", OVER),
    ("unknown", "derived", "open", OVER), ("tcpwrapped", "derived", "open", OVER), ("ssl/unknown", "derived", "open", OVER),
    # A rule asks only about a port a sweep found open, so one that is shut now was open before.
    (None, "inferred", "filtered", OVER), (None, "inferred", "closed", OVER),
])
def test_a_port_a_service_scan_ended_on_is_passed_over_unless_nmap_named_http_there(name, basis, state, said):
    assert decision.passed_over(_asked(_port(name, basis, state))) == said


def test_only_a_port_the_rules_are_done_with_is_passed_over():
    # Its service scan is still planned, so nothing is closed yet.
    assert decision.passed_over(_recorded([_port(None, None)])) == []
    # nmap's own sweep asks every open port what it is, and lists shut ones nobody saw open.
    assert decision.passed_over(_recorded([_port("ssh")])) == OVER
    assert decision.passed_over(_recorded([_port("ppp", "inferred", "filtered")])) == []
    # A scan of other ports, of another target or that nobody finished says nothing of this one.
    assert decision.passed_over(_asked(_port(None, None), ports=(80,))) == []
    assert decision.passed_over(_asked(_port(None, None), targets=["b.lab.test"])) == []
    assert decision.passed_over(_asked(_port(None, None), excluded=["a.lab.test"])) == []
    assert decision.passed_over(_asked(_port(None, None), {"id": "u", "kind": "service", "host": "host:a.lab.test", "port": 53, "protocol": "udp", "state": "open"},
                                         ports=(53, 3000))) == OVER
    # The scope lists it for the ai and the mcp lane and no call asked: named. A call of either lane that finished there, whatever
    # it heard, takes it off; one at another port, on another target or of another lane does not.
    entry = {"id": "x", "target": "a.lab.test", "port": 3000}
    assert decision.passed_over(_asked(_port(None, None), ai_endpoints=[entry], mcp_servers=[entry])) == OVER
    for lane, target, port, said in (("mcp", "a.lab.test", 3000, []), ("ai", "a.lab.test", 3000, []), ("mcp", "a.lab.test", 80, OVER),
                                     ("mcp", "b.lab.test", 3000, OVER), ("web", "a.lab.test", 3000, OVER)):
        dead = {"id": "m", "kind": "mcp_server", "host": "host:a.lab.test", "address": "10.0.0.5", "port": 3000, "error": "server_startup"}
        recorded = _asked(_port(None, None), dead)
        recorded["done"].append({"lane": lane, "tool": "x", "target": target, "inputs": {"port": port}})
        assert decision.passed_over(recorded) == said, (lane, target, port)
    # Each target once, its ports in order.
    assert decision.passed_over(_asked(_port(None, None, port=9000), _port(None, None), _port("http", port=80), ports=(80, 3000, 9000))) == [
        {"target": "a.lab.test", "ports": [3000, 9000]}]


@pytest.mark.parametrize("node, said", [
    ({"kind": "web_app"}, []), ({"kind": "agent_platform"}, []), ({"kind": "mcp_server", "error": None}, []),
    ({"kind": "mcp_server", "error": "server_startup"}, OVER), ({"kind": "ai_endpoint", "probes": [{"replies": 0}]}, OVER),
    ({"kind": "web_app", "port": 80}, OVER), ({"kind": "web_app", "address": "10.0.0.6"}, OVER), ({"kind": "web_app", "host": "host:b.lab.test"}, OVER),
])
def test_a_port_another_call_got_an_answer_from_was_looked_at(node, said):
    reached = {"id": "x", "host": "host:a.lab.test", "address": "10.0.0.5", "port": 3000, **node}
    assert decision.passed_over(_asked(_port(None, None), reached)) == said


@pytest.mark.parametrize("lane, tool", [("ai", "garak"), ("mcp", "mcp-scan"), ("infra", "nuclei"), ("identity", "jwt_tool"), ("emulate", "invoke-atomic")])
def test_a_port_a_finished_call_asked_is_never_said_to_be_one_no_rule_took(lane, tool):
    """Failed before for the last three: the loop named the port and ended with a gap, though a call had asked the service there."""
    node = {"kind": "service", "host": "host:a.lab.test", "address": "192.0.2.10", "port": 2222, "protocol": "tcp", "state": "open", "name": "ssh",
            "basis": {"service": "probed"}}
    recorded = {"graph": {"nodes": [node]}, "done": [], "scope": {"targets": ["a.lab.test"], "excluded": [], "flagged_decoys": []}}
    assert decision.passed_over(recorded) == [{"target": "a.lab.test", "ports": [2222]}]
    job = {"lane": lane, "tool": tool, "target": "a.lab.test", "inputs": {"port": 2222}}
    assert decision.passed_over({**recorded, "done": [job]}) == []
    assert decision.passed_over({**recorded, "done": [{**job, "inputs": {"port": 22}}]}) == [{"target": "a.lab.test", "ports": [2222]}]


def _alone(tmp_path, keys, monkeypatch, meanwhile, *options) -> tuple[int, dict, list]:
    """One `knight run --call` whose first image takes its time: `meanwhile(path)` happens to the scope file while it is built. Gives the
    exit, the data of the call's entry and the docker commands of the tool's own run."""
    import json

    from knight import run

    path, call = signed(tmp_path, keys), tmp_path / "alone.json"
    call.write_text(json.dumps({"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}))
    built: list[str] = []

    def build(folder, root=None, **_):
        built.append(folder)
        if len(built) == 1:
            meanwhile(path)
        return f"knight-{folder}:test"

    monkeypatch.setattr(run.images, "ensure", build)
    code = cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--call", str(call), *options])
    assert built, "no image was asked for"
    return code, [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1], [e for e in audit.read("lab-001") if e["kind"] == "call_started"]


def _signs_again(keys, **changes):
    def again(path):
        doc = yaml.safe_load(path.read_text())
        doc["scope"].update(changes)
        path.write_text(yaml.safe_dump(doc))
        scope.sign(path, keys[0])
    return again


def test_one_call_alone_whose_scope_stays_runs(home, docker, keys, tmp_path, monkeypatch):
    for n, meanwhile in enumerate((lambda path: None, _signs_again(keys))):
        # Signed anew with the same content, it is the same scope.
        code, entry, started = _alone(tmp_path, keys, monkeypatch, meanwhile)
        assert (code, entry["status"], len(started)) == (0, "done", n + 1), entry


def test_one_call_alone_does_not_scan_a_machine_taken_out_while_its_image_was_built(home, docker, keys, tmp_path, monkeypatch):
    from knight import credential

    out = _signs_again(keys, targets=["other.lab.test"], excluded=["juice-shop.lab.test"], resolved={"juice-shop.lab.test": ["172.18.0.2"]})
    code, entry, started = _alone(tmp_path, keys, monkeypatch, out)
    assert (code, entry["status"], entry["reasons"], started) == (2, "refused", [credential.SCOPE_MOVED], [])


@pytest.mark.parametrize("meanwhile, says", [
    (lambda path: path.write_text(path.read_text().replace("juice-shop.lab.test", "other.lab.test")), "signature"),
    (lambda path: path.unlink(), "scope.yaml"),
    (lambda path: path.write_bytes(b"\xff\xfe scope"), "utf-8"),
], ids=["edited-and-not-signed", "gone", "no-text"])
def test_one_call_alone_whose_scope_no_longer_verifies_does_not_start(home, docker, keys, tmp_path, monkeypatch, meanwhile, says):
    code, entry, started = _alone(tmp_path, keys, monkeypatch, meanwhile)
    assert (code, entry["status"], started) == (2, "refused", [])
    assert entry["reasons"][0].startswith("the scope was read again before the call started, and it does not hold: ") and says in entry["reasons"][0], entry


def test_one_call_alone_held_to_an_expected_scope_does_not_start_under_another(home, docker, keys, tmp_path, monkeypatch):
    expected = decision.scope_sha256(scope.verify(signed(tmp_path, keys), keys[1]))
    code, entry, started = _alone(tmp_path, keys, monkeypatch, _signs_again(keys, targets=["juice-shop.lab.test", "other.lab.test"]), "--expect-scope", expected)
    assert (code, entry["status"], started) == (2, "refused", []) and "--expect-scope" in entry["reasons"][0], entry
