import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

import childenv
import planfile
from knight import audit, binding, cli, daemons, decision, estimate, gate, opa, plan, profile, records, scope
from test_decision import EXAMPLE, docker, home, keys, planned, signed  # noqa: F401 - fixtures
from test_plan import crawled, scan

pytestmark = needs_opa

ROOT = Path(__file__).resolve().parents[1]
TARGET = "juice-shop.lab.test"
# A change to the estimate's shape or figures, or to the lab plan, changes this value; update it on purpose.
# The file hashes are left out, so editing the catalog for another tool does not move it.
PINNED_LAB_FIGURES = "62e34a809fe2077be044de3cadf3c827b7c972d49ba72ac14f63fdebadf6c6af"


def plan_file(tmp_path, keys, capsys, **changes):
    path, doc, _ = planned(tmp_path, keys, capsys, **changes)
    # The file knight plan sealed, which the plan's newest record in the chain names.
    out = records.plans_dir(doc["engagement"]) / decision.plan_entry(audit.read(doc["engagement"]), doc["sha256"])["data"]["file"]
    return path, doc, out


def est_cli(out, keys, capsys, *extra):
    code = cli.main(["plan", "--estimate", str(out), "--pub", str(keys[1]), *extra])
    return code, capsys.readouterr()


# --- the lab plan ----------------------------------------------------------------


def test_the_lab_plan_estimate_runs_nothing_and_says_what_it_would_send(home, tmp_path, keys, capsys):
    _, doc, out = plan_file(tmp_path, keys, capsys)
    code, said = est_cli(out, keys, capsys)
    assert code == 0, said.err
    text = said.out
    assert f"for plan {doc['sha256'][:12]} (lab-001): runs nothing, sends nothing" in text
    assert f"rank 1  scout/naabu/top100/{TARGET}" in text
    assert "requests   at least 100; naabu retries each port that does not answer, up to 3 times" in text
    # 100 attempts at the default 50 a second: 1.98 seconds from the first to the last, rounded down.
    assert "wall time  at least 1 s at 50 requests per second (timeout 900 s)" in text
    assert "bytes out  not estimated: the profile declares no per-request bound" in text
    assert "approval   none: recon class runs without asking" in text
    assert "batch of 1 on 4 workers, 1 per target" in text
    assert "wall time  at least 1 s in any order, likely 1 s; at most 900 s if every tool runs to its timeout, plus resolving, image and guard setup" in text
    assert f"{TARGET}  at least 100 requests" in text
    assert "approvals  none needed" in text
    assert "model use  advisor off: 0 calls, 0 input tokens, spend none: the advisor is off" in text
    assert "profiles/scout/naabu.yaml" in text and "catalog/tools.yaml" in text
    # Nothing was written: the audit chain holds the key the plan was sealed under, the plan entry and nothing after.
    assert [e["kind"] for e in __import__("knight").audit.read("lab-001")] == ["evidence_key", "plan"]


def test_the_json_estimate_hashes_every_input_it_read(home, tmp_path, keys, capsys):
    _, doc, out = plan_file(tmp_path, keys, capsys)
    code, said = est_cli(out, keys, capsys, "--json")
    assert code == 0
    est = json.loads(said.out)
    assert est["format"] == "knight-estimate/1" and est["plan_sha256"] == doc["sha256"]
    files = est["inputs"]["files"]
    assert files["profiles/scout/naabu.yaml"] == estimate._sha256((ROOT / "profiles" / "scout" / "naabu.yaml").read_bytes())
    assert files["catalog/tools.yaml"] == estimate._sha256((ROOT / "catalog" / "tools.yaml").read_bytes())
    assert est["inputs"]["scope_sha256"] == doc["inputs"]["scope_sha256"]
    assert est["inputs"]["weights_sha256"] == doc["inputs"]["weights_sha256"]
    assert est["inputs"]["knight_version"] == __import__("knight").__version__
    assert est["inputs"]["defaults"] == {"rate": profile.DEFAULT_RATE, "timeout_seconds": profile.DEFAULT_TIMEOUT_SECONDS}
    assert est["sha256"] == estimate._hash({k: v for k, v in est.items() if k != "sha256"})


def test_the_same_files_give_the_same_estimate_on_another_machine(home, tmp_path, keys, capsys, monkeypatch):
    # Building the plan runs the real gate (opa eval) once per candidate, the one wall clock in this test's setup. Under
    # a loaded box an eval that answers in a tenth of a second alone can take longer than gate.ASK_SECONDS, and the
    # planner then refuses "the gate did not answer within 10 seconds": knight plan exits non-zero and the setup fails
    # before the estimate is ever compared (a row 13 load flake, once under a whole suite). With no ASK_SECONDS the gate
    # waits on the condition that its eval returned, not a wall-clock bound a busy box can outrun; the plan it builds is
    # the real one, on the real policy.
    monkeypatch.setattr(gate, "ASK_SECONDS", None)
    _, doc, out = plan_file(tmp_path, keys, capsys)
    stored = records.read_plan(out)
    first = estimate.estimate(stored, keys[1])
    # Another machine: no audit chain at all, so only the plan's own hashes vouch for it.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "elsewhere"))
    assert estimate.estimate(stored, keys[1]) == first


def test_the_lab_estimate_hash_is_pinned(home, tmp_path, keys, capsys, monkeypatch):
    # The plan's exec_sha256 per candidate is held fixed, as in test_plan's pin, so a profile or build folder edit leaves it.
    monkeypatch.setattr(binding, "exec_sha256", lambda *a, **k: "e" * 64)
    _, doc, out = plan_file(tmp_path, keys, capsys)
    est = estimate.estimate(records.read_plan(out), keys[1])
    assert est["plan_sha256"] == "5408b9a838583fa2f15633cdf356e3c9630a249b7a9e69e9f26ae05adc5e5830"
    assert estimate._hash({k: v for k, v in est.items() if k not in ("inputs", "sha256")}) == PINNED_LAB_FIGURES


def test_the_rate_comes_from_the_signed_scope_and_rounds_up(home, tmp_path, keys, capsys):
    doc_scope = yaml.safe_load(EXAMPLE.read_text())["scope"]
    _, _, out = plan_file(tmp_path, keys, capsys, limits={**(doc_scope.get("limits") or {}), "requests_per_second_per_target": 7})
    est = estimate.estimate(records.read_plan(out), keys[1])
    assert est["rate"] == 7 and est["jobs"][0]["seconds"] == 14  # 99 gaps at 7 a second, rounded down


def test_the_wider_scan_counts_a_thousand_attempts(home, tmp_path, keys, capsys):
    scan("top100")
    _, _, out = plan_file(tmp_path, keys, capsys)
    job = estimate.estimate(records.read_plan(out), keys[1])["jobs"][0]
    assert job["key"] == f"scout/naabu/top1000/{TARGET}"
    assert (job["requests"], job["requests_bound"], job["seconds"]) == (1000, "at_least", 19)


@pytest.mark.parametrize("tool, option", [("nmap", "--top-ports"), ("naabu", "-top-ports")])
def test_the_floors_are_the_ports_each_command_scans(tool, option):
    prof = profile.load("scout", tool)
    for mode, argv in prof.data["argv_by_profile"].items():
        if mode == "listed":
            # A listed mode scans the ports it is given, one attempt each at the least.
            assert prof.data["estimate"]["requests_at_least"][mode] == "ports" and argv[argv.index("-p") + 1] == "{inputs.ports}"
        elif mode == "all":
            # Every TCP port: nmap writes that as -p-, naabu as the word full after its own option.
            assert "-p-" in argv or argv[argv.index(option) + 1] == "full"
            assert prof.data["estimate"]["requests_at_least"][mode] == 65535
        elif mode == "udp_listed":
            assert prof.data["estimate"]["requests_at_least"][mode] == "udp_ports" and argv[argv.index("-p") + 1] == "{inputs.udp_ports}"
        elif mode == "udp_common":
            assert prof.data["estimate"]["requests_at_least"][mode] == len(argv[argv.index("-p") + 1].split(","))
        else:
            assert prof.data["estimate"]["requests_at_least"][mode] == int(argv[argv.index(option) + 1])


def test_an_empty_plan_estimates_nothing(home, tmp_path, keys, capsys):
    scan("top100")
    scan("top1000")
    crawled()
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--json"]) == 1
    out = tmp_path / "plan.json"
    out.write_text(capsys.readouterr().out)
    est = estimate.estimate(json.loads(out.read_text()), keys[1])
    assert est["jobs"] == [] and est["batch"]["targets"] == {}
    assert est["batch"]["seconds_at_least"] == est["batch"]["seconds_likely"] == est["batch"]["seconds_at_most_if_every_tool_times_out"] == 0


# --- refusals --------------------------------------------------------------------


def test_a_stale_plan_is_not_estimated(home, tmp_path, keys, capsys):
    _, _, out = plan_file(tmp_path, keys, capsys)
    scan("top100")
    code, said = est_cli(out, keys, capsys)
    assert code == 2
    assert "the plan is stale: the audit chain has 1 entries newer than it" in said.err


def test_a_plan_that_does_not_reproduce_is_not_estimated(home, tmp_path, keys, capsys):
    _, doc, out = plan_file(tmp_path, keys, capsys)
    bad = copy.deepcopy(doc)
    bad["candidates"][0]["priority"] = "9.000000"
    out = planfile.sealed_copy(bad, tmp_path / "bad.plan")
    code, said = est_cli(out, keys, capsys)
    assert code == 2 and "the plan does not reproduce, so there is nothing to estimate" in said.err


def test_a_plan_the_chain_contradicts_is_not_estimated(home, tmp_path, keys, capsys, monkeypatch):
    _, doc, _ = plan_file(tmp_path, keys, capsys)
    monkeypatch.setattr(plan, "against_chain", lambda d: {"problems": ["audit chain entry 0 is not the one the plan was built from"], "behind": 0, "newer": []})
    with pytest.raises(estimate.EstimateError, match="does not match the audit chain: audit chain entry 0"):
        estimate.estimate(doc, keys[1])


@pytest.mark.parametrize(
    "extra, expected",
    [
        (["--scope", "s.yaml"], "--estimate reads everything from the plan file"),
        (["--check", "p.json"], "--estimate reads everything from the plan file"),
        (["--workers", "0"], "workers must be 1 to 32"),
        (["--workers", "33"], "workers must be 1 to 32"),
        (["--workers", "2", "--per-target", "3"], "per_target must be at least 1 and no more than workers"),
    ],
)
def test_bad_estimate_requests_are_refused(home, tmp_path, keys, capsys, extra, expected):
    _, _, out = plan_file(tmp_path, keys, capsys)
    code, said = est_cli(out, keys, capsys, *extra)
    assert code == 2 and expected in said.err


def test_workers_and_per_target_shape_the_batch(home, tmp_path, keys, capsys):
    _, _, out = plan_file(tmp_path, keys, capsys, targets=["a.lab.test", "b.lab.test"])
    code, said = est_cli(out, keys, capsys, "--workers", "1", "--per-target", "1", "--json")
    assert code == 0
    one = json.loads(said.out)
    code, said = est_cli(out, keys, capsys, "--workers", "2", "--per-target", "2", "--json")
    two = json.loads(said.out)
    assert (one["workers"], one["batch"]["seconds_likely"], two["workers"], two["per_target"], two["batch"]["seconds_likely"]) == (1, 2, 2, 2, 1)


def test_workers_and_per_target_go_only_with_estimate(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--workers", "2"]) == 2
    assert "--workers and --per-target go with --estimate" in capsys.readouterr().err


def test_an_unreadable_plan_is_refused(home, tmp_path, keys, capsys):
    bad = tmp_path / "missing.plan"
    code, said = est_cli(bad, keys, capsys)
    assert code == 2 and "cannot read plan" in said.err


# --- the layout on the worker pool -------------------------------------------------


@pytest.mark.parametrize(
    "jobs, workers, per_target, seconds",
    [
        ([], 4, 1, 0),
        ([("a", 10)], 4, 1, 10),
        # The second job on a waits for the first; b goes to the worker free first.
        ([("a", 10), ("a", 10), ("b", 5)], 2, 1, 20),
        ([("a", 10), ("a", 10), ("b", 5)], 2, 2, 15),
        # One worker runs everything in rank order.
        ([("a", 10), ("b", 5), ("c", 1)], 1, 1, 16),
        # A worker holding a job for a busy target holds it: c waits behind the second a, so d starts at 11 (25 if c overtook).
        ([("a", 10), ("a", 10), ("c", 1), ("d", 15)], 2, 1, 26),
        # Spellings of one target share its slots, as the dispatcher keys them.
        ([("A.lab.test.", 10), ("a.lab.test", 10)], 2, 1, 20),
        ([("a", 3), ("b", 3), ("c", 3), ("d", 3), ("e", 3)], 4, 1, 6),
    ],
)
def test_jobs_are_laid_out_the_way_the_dispatcher_starts_them(jobs, workers, per_target, seconds):
    assert estimate._layout(jobs, workers, per_target) == seconds


def every_finish(jobs, workers, per_target):
    """Every finish time the dispatcher's threads allow: workers take jobs in rank order and hold them,
    and a freed slot of a target may go to any job waiting for it, a new one included."""
    from itertools import combinations

    seen = set()

    def step(t, running, waiting, nxt, free):
        while free and nxt < len(jobs):
            waiting, nxt, free = waiting + (nxt,), nxt + 1, free - 1
        targets = sorted({jobs[i][0] for i in waiting})
        def grant(k, waiting, running):
            if k == len(targets):
                if not running:
                    seen.add(t)
                    return
                end = min(e for e, _, _ in running)
                done = [r for r in running if r[0] == end]
                step(end, tuple(r for r in running if r[0] != end), waiting, nxt, free + len(done))
                return
            tgt = targets[k]
            busy = sum(1 for _, g, _ in running if g == tgt)
            wait = [i for i in waiting if jobs[i][0] == tgt]
            room = min(per_target - busy, len(wait))
            for chosen in combinations(wait, room):
                grant(k + 1, tuple(i for i in waiting if i not in chosen), running + tuple((t + jobs[i][1], tgt, i) for i in chosen))
        grant(0, waiting, running)

    step(0, (), (), 0, min(workers, len(jobs)))
    return seen


def test_the_floor_likely_and_ceiling_hold_against_every_start_order():
    rng = __import__("random").Random(23)
    for _ in range(400):
        jobs = [(rng.choice("ab"), rng.randint(0, 9)) for _ in range(rng.randint(1, 5))]
        w = rng.randint(1, 3)
        p = rng.randint(1, w)
        finishes = every_finish(jobs, w, p)
        assert estimate._floor(jobs, w, p) <= min(finishes)
        assert max(finishes) <= sum(s for _, s in jobs)
        # The likely figure is one order the threads really allow: waiting jobs served first come, first served.
        assert estimate._layout(jobs, w, p) in finishes


def test_the_floor_holds_for_any_start_order():
    # The dispatcher's semaphore promises no order: if the third job wins target a's slot at 1, the run ends at 12.
    jobs = [("a", 1), ("a", 10), ("a", 1), ("c", 10), ("d", 10)]
    assert estimate._layout(jobs, 3, 1) == 21 and estimate._floor(jobs, 3, 1) == 12
    assert estimate._floor([], 4, 1) == 0
    assert estimate._floor([("a", 5), ("b", 5), ("c", 5)], 2, 1) == 7  # 15 seconds of work on 2 workers
    rng = __import__("random").Random(17)
    for _ in range(2000):
        some = [(rng.choice("abc"), rng.randint(0, 9)) for _ in range(rng.randint(1, 7))]
        w = rng.randint(1, 4)
        p = rng.randint(1, w)
        assert estimate._floor(some, w, p) <= estimate._layout(some, w, p)


# --- synthetic plans: other tools, approvals and budgets -----------------------------


def candidate(rank, lane, tool, inputs=None, prof=None, target=TARGET):
    c = {"rank": rank, "key": f"{lane}/{tool}/{prof or '-'}/{target}", "lane": lane, "tool": tool, "inputs": inputs or {}, "target": target}
    return c | ({"profile": prof} if prof else {})


def doc_with(candidates, **scope_fields):
    sc = yaml.safe_load(EXAMPLE.read_text())["scope"] | scope_fields
    return {
        "engagement": "lab-001",
        "sha256": "0" * 64,
        "advisor": "off",
        "inputs": {"scope_sha256": "1" * 64, "weights_sha256": "2" * 64},
        "candidates": candidates,
        "recorded": {"scope": sc},
    }


NMAP = candidate(1, "scout", "nmap", {"port_profile": "top100"})
CRAWL = candidate(2, "web", "scrapling", {"scheme": "http", "port": 80, "max_pages": 50}, "fetch")
# The exec_sha256 a plan records for the candidate; a standing entry covers it only by naming the same hash.
EXEC = "e" * 64
# The lab scope's window end, which every standing entry here expires at.
END = "2027-12-31T23:59:59Z"
JWT_LIVE = candidate(3, "identity", "jwt_tool", {"scheme": "http", "port": 3000, "attack": "alg_none", "check": "whoami"}, "live") | {"exec_sha256": EXEC}
# The same with no input, for a stand-in profile that takes none and for the refusal of a candidate its profile cannot read.
JWT_BARE = candidate(3, "identity", "jwt_tool", prof="live") | {"exec_sha256": EXEC}
JWT_OFFLINE = candidate(3, "identity", "jwt_tool", prof="offline")
# Identity exploit work runs only on knight-net, which a call reaches only when the
# signed scope names it as its web_daemon, so every jwt_tool live estimate of an approval basis names it too.
NET = {"web_daemon": "knight-net"}
ZAP_ACTIVE = candidate(4, "web", "zap", prof="active")
ZAP_BASELINE = candidate(4, "web", "zap", prof="baseline")
TSHARK = candidate(5, "capture", "tshark", {"sensor": "sensor-a", "keep": "first_128_bytes"})


def capturing(segment, **more):
    """The scope fields that let a capture of `segment` be asked for: the segment, its sensor and its owner's consent."""
    return {"capture": [segment], "capture_sensors": [{"name": "sensor-a", "host": "192.0.2.9", "daemon_id": "sensor-1", "interface": "eth1", "segments": [segment]}],
            "capture_consent": [{"segment": segment, "owner_consent_ref": "consent-1"}], **more}


# A replay as the harness asks for it, with the work it repeats in replay_of; a candidate in a plan carries none.
FINDING = "F-0123456789abcdef01234567"
REPLAY_OF_ACTIVE = candidate(6, "web", "replay", {"finding": FINDING, "port": 3000}, "request") | {
    "exec_sha256": EXEC,
    "replay_of": {"finding": FINDING, "tool": "zap", "profile": "active", "request_sha256": "5" * 64},
}
REPLAY_OF_BASELINE = REPLAY_OF_ACTIVE | {"replay_of": REPLAY_OF_ACTIVE["replay_of"] | {"profile": "baseline"}}
CAPTURE_ENTRY = {"lane": "capture", "tool": "tshark", "target": TARGET, "exec_sha256": EXEC, "expires": END}
ACTIVE_ENTRY = {"lane": "web", "tool": "zap", "profile": "active", "target": TARGET, "exec_sha256": EXEC, "expires": END}
REPLAY_ENTRY = {"lane": "web", "tool": "replay", "profile": "request", "target": TARGET, "exec_sha256": EXEC, "expires": END}
# An emulate call on a host written by its address, with every effect the catalog gives its tool lifted, so the signed-only
# rule alone decides. It names no account, which would ask for a signature itself.
EMU_ADDRESS = "172.18.0.2"
ATOMIC = candidate(7, "emulate", "invoke-atomic", {"session": "ssh", "port": 22, "test": "T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c"},
                   "run", EMU_ADDRESS) | {"exec_sha256": EXEC}
EMULATE_SCOPE = {
    "authorization": {"mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
                      "owned": [{"range": EMU_ADDRESS, "statement": "The lab's emulation host, on the lab's own network."}]},
    "targets": [EMU_ADDRESS],
    "emulation_hosts": [{"host": EMU_ADDRESS, "ssh_ed25519": "AAAAC3NzaC1lZDI1NTE5AAAAIIfSGdurCfQpbyBd8gMEGw6KBSW4D4Oi7SV130t6w9gu"}],
}
LIFTED = ["privilege_escalation", "persistence", "data_change"]
ATOMIC_ENTRY = {"lane": "emulate", "tool": "invoke-atomic", "profile": "run", "target": EMU_ADDRESS, "exec_sha256": EXEC, "expires": END}
# Failed before: the estimate said the standing entry, then the autonomous level, would run the call the gate refuses.
EMULATE_CASES = [
    (ATOMIC, EMULATE_SCOPE | {"autonomy": {"level": "standing", "allow_never_auto": LIFTED}, "standing_approvals": [ATOMIC_ENTRY]}),
    (ATOMIC, EMULATE_SCOPE | {"autonomy": {"level": "autonomous", "allow_never_auto": LIFTED}}),
]


def approval_of(c, **scope_fields):
    sc = doc_with([], **scope_fields)["recorded"]["scope"]
    return estimate._approval(c, sc, estimate.yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"]["tools"])


# The gate's nuclei_exploit and oidcflow_exploit run no exploit class work of either tool but on its own signature.
# Failed before for oidcflow: the estimate said the standing entry, or the autonomous level, would run the walk.
@pytest.mark.parametrize(("lane", "tool", "name"), [("infra", "nuclei", "default-logins"), ("infra", "nuclei", "file-read"), ("infra", "nuclei", "kev-verify"), ("identity", "oidcflow", "flow")])
@pytest.mark.parametrize("level", ["ask", "standing", "autonomous"])
def test_exploit_class_work_of_nuclei_and_oidcflow_needs_a_signature_at_every_level_whatever_the_scope_lifts(level, lane, tool, name):
    catalog = estimate.yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]
    catalog[tool]["status"] = "current"  # as on the day the catalog calls it so: a proposed tool is refused before this rule
    c = candidate(1, lane, tool, {"scheme": "http", "port": 3000}, name) | {"exec_sha256": EXEC}
    entry = {"lane": lane, "tool": tool, "profile": name, "target": TARGET, "exec_sha256": EXEC, "expires": END}
    autonomy = {"level": level, "allow_never_auto": ["credential_use"]}
    sc = doc_with([], **NET, autonomy=autonomy, standing_approvals=[] if level == "ask" else [entry])["recorded"]["scope"]
    got = estimate._approval(c, sc, catalog)
    assert (got["class"], got["basis"]) == ("exploit", "signature") and "signed-only" in got["why"], got


@pytest.mark.parametrize(
    "c, fields, basis, why",
    [
        (NMAP, {}, "none", "recon class runs without asking"),
        (ZAP_BASELINE, {}, "none", "scan class runs without asking"),
        (JWT_OFFLINE, {}, "none", "analyze class runs without asking"),
        (JWT_LIVE, NET | {}, "signature", "never-auto effects the scope does not lift: credential_use"),
        (JWT_LIVE, NET | {"autonomy": {"level": "autonomous"}}, "signature", "credential_use"),
        (JWT_LIVE, NET | {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}}, "autonomous", "autonomy level is autonomous"),
        (JWT_LIVE, NET | {"autonomy": {"level": "ask", "allow_never_auto": ["credential_use"]}}, "signature", "exploit class under autonomy level ask"),
        (JWT_LIVE, NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}}, "signature", "exploit class under autonomy level standing"),
        (
            JWT_LIVE,
            NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]},
            "standing",
            "a standing approval in the signed scope",
        ),
        # A standing entry never covers a never-auto effect the scope does not lift. Failed before: no case held
        # the never-auto check before the standing one.
        (
            JWT_LIVE,
            NET | {"autonomy": {"level": "standing"}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]},
            "signature",
            "never-auto effects the scope does not lift: credential_use",
        ),
        (
            JWT_LIVE,
            NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "offline", "target": TARGET, "exec_sha256": EXEC, "expires": END}]},
            "signature",
            "exploit class under autonomy level standing",
        ),
        (
            JWT_LIVE,
            NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": "other.lab.test", "exec_sha256": EXEC, "expires": END}]},
            "signature",
            "exploit class under autonomy level standing",
        ),
        # As in the gate, exploit class web work that changes data or uses credentials runs only with its own signature.
        (ZAP_ACTIVE, {"autonomy": {"level": "autonomous", "allow_never_auto": ["data_change"]}, "web_daemon": "knight-net"}, "signature", "needs its own signed approval"),
        (
            ZAP_ACTIVE | {"exec_sha256": EXEC},
            {"autonomy": {"level": "standing", "allow_never_auto": ["data_change"]}, "web_daemon": "knight-net", "standing_approvals": [ACTIVE_ENTRY]},
            "signature",
            "needs its own signed approval",
        ),
        (REPLAY_OF_ACTIVE, {"autonomy": {"level": "autonomous", "allow_never_auto": ["off_plan"]}, "web_daemon": "knight-net"}, "signature", "needs its own signed approval"),
        (REPLAY_OF_ACTIVE, {"autonomy": {"level": "autonomous"}}, "refused", "runs only on knight-net"),
        (REPLAY_OF_BASELINE, {"autonomy": {"level": "autonomous"}}, "none", "verify class runs without asking"),
        # Exploit class web work runs only on knight-net, so under a scope that does not name it no approval lets it run.
        (ZAP_ACTIVE, {"autonomy": {"level": "autonomous", "allow_never_auto": ["data_change"]}}, "refused", "runs only on knight-net"),
        (ZAP_ACTIVE, {"web_daemon": "lanes"}, "refused", "runs only on knight-net"),
        # So does identity exploit work, in words of its own; identity work below exploit does not.
        # Each failed before, which gave the estimate no identity rule.
        (JWT_LIVE, {}, "refused", "exploit class identity work runs only on knight-net, and the scope does not name knight-net as its web_daemon"),
        (JWT_LIVE, {"web_daemon": "lanes", "autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}}, "refused", "exploit class identity work runs only on knight-net"),
        (JWT_OFFLINE, NET, "none", "analyze class runs without asking"),
        (JWT_OFFLINE, {"web_daemon": "lanes"}, "none", "analyze class runs without asking"),
        # The gate names a standing approval before the autonomous level.
        (
            JWT_LIVE,
            NET | {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]},
            "standing",
            "a standing approval in the signed scope",
        ),
        # An address with a zone is an entry the gate cannot read, so it matches nothing.
        (TSHARK, {"capture": ["fe80::1%eth0"]}, "refused", "capture needs a segment"),
        (
            JWT_LIVE,
            NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": "fe80::1%eth0", "exec_sha256": EXEC, "expires": END}]},
            "signature",
            "exploit class under autonomy level standing",
        ),
        (TSHARK, {}, "refused", "capture needs a segment listed under capture"),
        (TSHARK, capturing(TARGET), "signature", "signed-only and needs its own signed approval at every autonomy level"),
        # Each failed before: the estimate asked for the segment alone and said a signature was all a capture
        # needed, where the gate refuses one with no sensor, another segment's sensor, no consent, or a consent that
        # covers less of each packet than the call keeps.
        (TSHARK, {"capture": [TARGET]}, "refused", "capture needs a sensor the scope names"),
        (candidate(5, "capture", "tshark"), capturing(TARGET), "refused", "capture needs a sensor the scope names"),
        (TSHARK, capturing(TARGET, capture_sensors=[{"name": "sensor-a", "host": "192.0.2.9", "daemon_id": "sensor-1", "interface": "eth1", "segments": ["10.9.0.0/16"]}]), "refused", "capture needs a sensor"),
        (TSHARK, capturing(TARGET, capture_consent=[]), "refused", "capture needs the segment owner's consent"),
        (candidate(5, "capture", "tshark", {"sensor": "sensor-a", "keep": "full"}), capturing(TARGET), "refused", "capture needs the segment owner's consent"),
        (candidate(5, "capture", "tshark", {"sensor": "sensor-a"}), capturing(TARGET), "refused", "capture needs the segment owner's consent"),
        (candidate(5, "capture", "tshark", {"sensor": "sensor-a", "keep": "full"}),
         capturing(TARGET, capture_consent=[{"segment": TARGET, "owner_consent_ref": "consent-1", "keep": "full"}]), "signature", "signed-only and needs its own signed approval at every autonomy level"),
        # A range holds an address target; the gate never looks a name up in `resolved` for a segment.
        (TSHARK | {"target": "172.18.0.2"}, capturing("172.18.0.0/16", targets=["172.18.0.0/16"]), "signature", "signed-only and needs its own signed approval at every autonomy level"),
        # Failed before: the capture records the whole segment, so one targets entry must hold all of it.
        (TSHARK | {"target": "172.18.0.2"}, capturing("172.18.0.0/16", targets=["172.18.0.2"]), "refused", "capture needs a segment that one targets entry holds whole"),
        (TSHARK, {"capture": ["172.18.0.0/16"], "resolved": {TARGET: ["172.18.0.2"]}}, "refused", "capture needs a segment"),
        (TSHARK, capturing(TARGET, autonomy={"level": "autonomous"}), "signature", "signed-only and needs its own signed approval at every autonomy level"),
        (candidate(6, "scout", "nmap", prof="top100"), {}, "refused", "the catalog gives this candidate no class"),
        (candidate(6, "web", "zap", prof="nosuch"), {}, "refused", "the catalog gives this candidate no class"),
        (candidate(6, "web", "nosuch"), {}, "refused", "the catalog does not let lane web run nosuch"),
        (candidate(6, "scout", "testssl"), {}, "refused", "the catalog does not let lane scout run testssl (status proposed)"),
        (candidate(6, "web", "nmap", {"port_profile": "top100"}), {}, "refused", "the catalog does not let lane web run nmap"),
        (TSHARK, {"capture": ["bücher.example"]}, "refused", "capture needs a segment"),
        (
            JWT_LIVE,
            NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": "bücher.example", "exec_sha256": EXEC, "expires": END}]},
            "signature",
            "exploit class under autonomy level standing",
        ),
    ],
)
def test_each_candidate_gets_the_approval_basis_the_gate_would_give(c, fields, basis, why):
    got = approval_of(c, **fields)
    assert got["basis"] == basis and why in got["why"]


@pytest.mark.parametrize("c, fields", EMULATE_CASES, ids=["standing", "autonomous"])
def test_an_emulate_call_is_estimated_as_signed_only(c, fields):
    got = approval_of(c, **fields)
    assert got["uncovered"] == [] and (got["basis"], got["why"]) == (
        "signature", "this call is signed-only and needs its own signed approval at every autonomy level")


# The gate holds an adversary profile's exploit step to its own signature (actor_exploit_step).
# Failed before: the estimate said the autonomous level, then the standing entry, would run the step the gate refuses.
@pytest.mark.parametrize("fields, covered", [
    ({"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}}, "autonomous"),
    ({"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]},
      "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]}, "standing"),
], ids=["autonomous", "standing"])
def test_an_adversary_profiles_exploit_step_is_estimated_as_signed_only(tmp_path, fields, covered):
    root = a_repo(tmp_path)
    fake_profile(root, "identity", "jwt_tool", "live")
    # Identity exploit work runs only on knight-net, so the scope names it.
    doc = doc_with([NMAP, JWT_BARE], web_daemon="knight-net", **fields)
    _, ordinary = estimate.summarize(doc, root=root)["jobs"]
    assert ordinary["approval"]["basis"] == covered
    # The same plan made from an adversary profile: its exploit step waits for a signature, its recon step for nothing.
    doc["inputs"]["emulation"] = {"actor": {}, "allowlist": []}
    est = estimate.summarize(doc, root=root)
    scan, step = est["jobs"]
    assert scan["approval"]["basis"] == "none"
    assert (step["approval"]["basis"], step["approval"]["why"]) == (
        "signature", "this call is signed-only and needs its own signed approval at every autonomy level")
    assert est["batch"]["approvals_needed"] == [JWT_BARE["rank"]]


def test_standing_approvals_that_are_not_mappings_are_ignored():
    assert approval_of(JWT_LIVE, web_daemon="knight-net", autonomy={"level": "standing", "allow_never_auto": ["credential_use"]}, standing_approvals=["identity/jwt_tool"])["basis"] == "signature"


# As in the gate, a standing entry covers a candidate only for the exec_sha256 it names and its subject kind.
def test_a_standing_entry_counts_only_for_its_exec_sha256_and_subject_kind():
    level = NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}}
    entry = {"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}

    def basis(c, e):
        return approval_of(c, **level, standing_approvals=[e])["basis"]

    assert basis(JWT_LIVE, entry) == "standing"
    assert basis(JWT_LIVE, entry | {"exec_sha256": "f" * 64}) == "signature"
    assert basis(JWT_LIVE, {k: v for k, v in entry.items() if k != "exec_sha256"}) == "signature"
    # A candidate from a plan that bound no hash is covered by no entry.
    assert basis(JWT_LIVE | {"exec_sha256": None}, entry | {"exec_sha256": None}) == "signature"
    assert basis({k: v for k, v in JWT_LIVE.items() if k != "exec_sha256"}, entry) == "signature"
    assert basis(JWT_LIVE, entry | {"subject_kind": "host"}) == "standing"
    assert basis(JWT_LIVE, entry | {"subject_kind": "artifact"}) == "signature"


# As in the gate, an entry covers nothing without an expires it can read that is no later than the window's end.
@pytest.mark.parametrize(
    "fields",
    [
        {"expires": None},
        {"expires": "2028-01-01T00:00:00Z"},
        {"expires": "2027-12-31T23:59:59.5Z"},
        {"expires": "2028-01-01T01:00:00+01:00"},
        {"expires": "2027-12-31"},
        {"expires": "2027-12-31 23:59:59Z"},
        {"expires": "soon"},
        {"expires": 1830297599},
        {"window": {"start": "2026-10-13T00:00:00Z", "end": "soon"}},
        {"window": {"start": "2026-10-13T00:00:00Z"}},
        {"window": "always"},
    ],
)
def test_a_standing_entry_without_expires_or_past_the_window_names_nothing(fields):
    level = NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}}
    entry = {"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}
    assert approval_of(JWT_LIVE, **level, standing_approvals=[entry])["basis"] == "standing"
    changed = entry | {k: v for k, v in fields.items() if k == "expires"}
    window = {k: v for k, v in fields.items() if k == "window"}
    assert approval_of(JWT_LIVE, **level, **window, standing_approvals=[changed])["basis"] == "signature"
    assert approval_of(JWT_LIVE, **level, standing_approvals=[{k: v for k, v in entry.items() if k != "expires"}])["basis"] == "signature"


def test_a_standing_entry_up_to_the_window_end_names_itself_and_the_estimate_reads_no_clock():
    level = NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}}
    entry = {"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC}
    # The window's end in another offset, and a time before it, both count.
    for expires in ("2028-01-01T00:59:59+01:00", "2027-06-30T00:00:00Z", "2027-12-31T23:59:58.999Z"):
        assert approval_of(JWT_LIVE, **level, standing_approvals=[entry | {"expires": expires}])["basis"] == "standing"
    # An entry whose own expires has passed still reads as standing: the estimate runs no clock, and the gate refuses it when it runs.
    assert approval_of(JWT_LIVE, **level, standing_approvals=[entry | {"expires": "2026-10-20T00:00:00Z"}])["basis"] == "standing"


@needs_opa
def test_the_estimate_reads_a_time_as_the_gate_does():
    # The gate reads a time in its one form (gate.rego time_form: an offset up to 23 hours and 59 minutes) with OPA's reader, nanoseconds in a
    # signed 64-bit number, no leap second, and an error that leaves the rule undefined for anything else.
    stamps = [
        "2027-12-31T23:59:59Z", "2028-01-01T00:59:59+01:00", "2027-12-31T18:59:59-05:00", "2027-12-31T23:59:59-00:00",
        "2027-12-31T23:59:59.5Z", "2027-12-31T23:59:59.1234567891Z", "2024-02-29T12:00:00Z", "2023-02-29T12:00:00Z",
        "2027-12-31T24:00:00Z", "2027-12-31T23:59:60Z", "2027-12-31T23:59:59+24:00", "2027-12-31T23:59:59+24:01",
        "2027-12-31T23:59:59+23:60", "2027-12-31T23:59:59+25:00", "2027-12-31T23:59:59+23:61", "2027-12-31T23:59:59.Z",
        "2262-04-11T23:47:16Z", "2262-04-11T23:47:17Z", "1677-09-21T00:12:44Z", "1677-09-21T00:12:43Z",
        "0001-01-01T00:00:00Z", "2027-12-31t23:59:59z", "2027-12-31", "2027-12-31 23:59:59Z",
        # The first and last nanosecond a signed 64-bit number holds, and one past each.
        "1677-09-21T00:12:43.145224192Z", "2262-04-11T23:47:16.854775807Z", "1677-09-21T00:12:43.145224191Z",
        "2262-04-11T23:47:16.854775808Z",
        # The zone letter is upper case alone, and nothing may follow the zone.
        "2027-12-31T23:59:59z", "2027-12-31T23:59:59Zjunk",
    ]
    ran = subprocess.run(
        [*opa.argv(), "eval", "--format", "json", "--stdin-input", "--data", str(ROOT / "policy" / "gate.rego"),
         "{s: time.parse_rfc3339_ns(s) | some s in input; data.knight.gate.time_form(s)}"],
        input=json.dumps(stamps), capture_output=True, text=True, check=True, env={},
    )
    read = json.loads(ran.stdout)["result"][0]["expressions"][0]["value"]
    assert {s: estimate._instant(s) for s in stamps} == {s: read.get(s) for s in stamps}
    assert 6 <= len(read) < len(stamps)


@pytest.mark.parametrize(
    "c, fields",
    [
        (JWT_LIVE, NET | {}),
        (JWT_LIVE, NET | {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}}),
        (JWT_LIVE, NET | {"autonomy": {"level": "autonomous"}}),
        (JWT_LIVE, NET | {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]}),
        (JWT_LIVE, NET | {"autonomy": {"level": "standing"}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]}),
        (JWT_LIVE, NET | {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]}),
        # Under a scope that names no knight-net the gate and the estimate both refuse jwt_tool live.
        (JWT_LIVE, {}),
        (JWT_LIVE, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}}),
        (JWT_OFFLINE, {}),
        (JWT_OFFLINE, NET),
        (ZAP_BASELINE, {}),
        (ZAP_ACTIVE, {"autonomy": {"level": "autonomous"}}),
        (ZAP_ACTIVE, {"autonomy": {"level": "autonomous"}, "web_daemon": "knight-net"}),
        # Signed-only calls: no autonomy level and no standing entry approves them.
        (ZAP_ACTIVE | {"exec_sha256": EXEC}, {"autonomy": {"level": "autonomous", "allow_never_auto": ["data_change"]}, "web_daemon": "knight-net"}),
        (ZAP_ACTIVE | {"exec_sha256": EXEC}, {"autonomy": {"level": "standing", "allow_never_auto": ["data_change"]}, "web_daemon": "knight-net", "standing_approvals": [ACTIVE_ENTRY]}),
        (REPLAY_OF_ACTIVE, {"autonomy": {"level": "autonomous", "allow_never_auto": ["off_plan"]}, "web_daemon": "knight-net"}),
        (REPLAY_OF_ACTIVE, {"autonomy": {"level": "standing"}, "web_daemon": "knight-net", "standing_approvals": [REPLAY_ENTRY]}),
        (REPLAY_OF_ACTIVE, {"web_daemon": "knight-net"}),
        (REPLAY_OF_BASELINE, {"autonomy": {"level": "autonomous"}, "web_daemon": "knight-net"}),
        (REPLAY_OF_BASELINE, {}),
        (TSHARK, {}),
        (TSHARK, {"capture": [TARGET], "autonomy": {"level": "autonomous"}}),
        (TSHARK, capturing(TARGET, autonomy={"level": "autonomous"})),
        # Signed-only: no level and no standing entry approves a capture either.
        (TSHARK | {"exec_sha256": EXEC}, capturing(TARGET, autonomy={"level": "standing"}, standing_approvals=[CAPTURE_ENTRY])),
        (TSHARK, capturing(TARGET)),
        (TSHARK, capturing(TARGET, capture_consent=[], autonomy={"level": "autonomous"})),
        (TSHARK, {"targets": [TARGET, "172.18.0.0/16"], "capture": ["172.18.0.0/16"], "resolved": {TARGET: ["172.18.0.2"]}, "autonomy": {"level": "autonomous"}}),
        (candidate(6, "scout", "testssl"), {}),
        (candidate(6, "web", "nmap", {"port_profile": "top100"}), {}),
        *EMULATE_CASES,
    ],
)
def test_the_basis_agrees_with_the_real_gate(home, tmp_path, keys, c, fields):
    """The estimate reads the gate's rules the way the planner does; the gate itself is the check."""
    verified = scope.verify(signed(tmp_path, keys, **fields), keys[1])
    call = {"engagement": "lab-001", "run_id": "est", "lane": c["lane"], "tool": c["tool"], "target": c["target"], "inputs": c["inputs"], "planned": True} | ({"profile": c["profile"]} if c.get("profile") else {})
    # The hash the harness sets on the call; the plan records the same one on the candidate.
    call |= {"exec_sha256": c["exec_sha256"]} if c.get("exec_sha256") else {}
    # The work a replay repeats, which the harness names from the finding.
    call |= {"replay_of": c["replay_of"]} if c.get("replay_of") else {}
    # The run loop hands the gate a one-port profile's port; the gate check here does the same.
    call |= profile.egress_fields(c["lane"], c["tool"], c.get("profile"), c["inputs"])
    # The daemon the signed scope plans for the candidate's lane and class, as the planner's preflight names it.
    call["daemon"] = daemons.planned_role(c["lane"], verified, profile.planned_class(c["tool"], c.get("profile")))
    if c["tool"] == "tshark" and "capture_sensors" in fields:
        # The run loop hands the gate a capture call's sensor and keep word, and runs it on that sensor's daemon.
        call |= {"sensor_ref": c["inputs"]["sensor"], "keep": c["inputs"]["keep"], "daemon": c["inputs"]["sensor"]}
    decision = gate.ask(call, verified)
    basis = approval_of(c, **fields)["basis"]
    if basis in ("none", "standing", "autonomous"):
        assert decision.allow and decision.approval_basis == basis, decision.reasons
    elif basis == "signature":
        # Refused only for want of a signature: every reason asks for one.
        assert not decision.allow and all("approv" in r or "sign it" in r for r in decision.reasons), decision.reasons
    else:
        assert not decision.allow, basis
        if c["tool"] != "tshark":
            # Something other than a signature stands in the way.
            assert any("approv" not in r for r in decision.reasons), decision.reasons


# A profile the catalog marks under browser_profiles runs only on knight-net, in the web
# lane. Both the estimate and the real gate read a catalog that gives Playwright a marked browse profile in the three
# lanes it once had and no one-port rule, so a refusal outside the web lane is the mark's alone, and are asked the
# same browser candidates.
def browser_catalog() -> dict:
    doc = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())
    doc["catalog"]["tools"]["playwright"] |= {"lanes": ["web", "ai", "identity"], "profiles": {"browse": "scan"}, "single_port": [],
                                              "browser_profiles": ["browse"]}
    return doc


@pytest.mark.parametrize(
    "lane, fields, basis",
    [
        ("web", {"web_daemon": "knight-net"}, "none"),
        ("web", {}, "refused"),
        ("web", {"web_daemon": "lanes"}, "refused"),
        ("web", {"web_daemon": "knight-net", "autonomy": {"level": "autonomous"}}, "none"),
        ("identity", {"web_daemon": "knight-net"}, "refused"),
        ("identity", {}, "refused"),
        ("ai", {"web_daemon": "knight-net"}, "refused"),
    ],
)
def test_a_browser_profile_gets_the_basis_the_real_gate_gives(home, tmp_path, keys, lane, fields, basis):
    doc = browser_catalog()
    c = candidate(7, lane, "playwright", prof="browse")
    got = estimate._approval(c, doc_with([], **fields)["recorded"]["scope"], doc["catalog"]["tools"])
    assert got["basis"] == basis
    if basis == "refused":
        assert got["why"] == "a browser profile runs only on knight-net and only in the web lane, of a scope that names knight-net as its web_daemon"
    verified = scope.verify(signed(tmp_path, keys, **fields), keys[1])
    call = {"engagement": "lab-001", "run_id": "est", "lane": lane, "tool": "playwright", "profile": "browse", "target": c["target"], "inputs": {}, "planned": True}
    call["daemon"] = daemons.planned_role(lane, verified)
    decision = gate.ask(call, verified, catalog=yaml.safe_dump(doc).encode())
    assert decision.allow == (basis == "none"), decision.reasons
    if basis == "refused":
        assert any("drives a browser" in r or "never runs on knight-net" in r for r in decision.reasons), decision.reasons
    # The same candidate unmarked is allowed on every daemon its lane plans, so the mark is what refuses it.
    del doc["catalog"]["tools"]["playwright"]["browser_profiles"]
    assert estimate._approval(c, doc_with([], **fields)["recorded"]["scope"], doc["catalog"]["tools"])["basis"] == "none"
    assert gate.ask(call, verified, catalog=yaml.safe_dump(doc).encode()).allow


def test_an_identity_exploit_browser_profile_is_refused_where_the_planner_sends_it(home, tmp_path, keys):
    """The one input where the identity exploit rule and the browser rule both apply. Under a scope that names
    knight-net, the planner sends identity
    exploit work there, and a browser profile of exploit class must still be refused, in the estimate and in the gate,
    for its browser alone."""
    doc = browser_catalog()
    doc["catalog"]["tools"]["playwright"] |= {"profiles": {"browse": "exploit"}}
    c = candidate(7, "identity", "playwright", prof="browse")
    got = estimate._approval(c, doc_with([], web_daemon="knight-net")["recorded"]["scope"], doc["catalog"]["tools"])
    assert (got["class"], got["basis"]) == ("exploit", "refused"), got
    assert got["why"] == "a browser profile runs only on knight-net and only in the web lane, of a scope that names knight-net as its web_daemon"
    verified = scope.verify(signed(tmp_path, keys, web_daemon="knight-net"), keys[1])
    assert daemons.planned_role("identity", verified, "exploit") == "knight-net"
    call = {"engagement": "lab-001", "run_id": "est", "lane": "identity", "tool": "playwright", "profile": "browse", "target": c["target"],
            "inputs": {}, "planned": True, "daemon": daemons.planned_role("identity", verified, "exploit")}
    decision = gate.ask(call, verified, catalog=yaml.safe_dump(doc).encode())
    assert not decision.allow
    assert "playwright/browse drives a browser, which runs only on knight-net and only in the web lane" in decision.reasons, decision.reasons
    assert not any("is not exploit class" in r or "never runs on knight-net" in r for r in decision.reasons), decision.reasons


@pytest.mark.parametrize("mark", ["browse", {"browse": True}, 3, ["browse", 3], None])
@pytest.mark.parametrize("prof", ["browse", "trace"])
def test_a_browser_mark_the_gate_cannot_read_gets_the_basis_the_real_gate_gives(home, tmp_path, keys, mark, prof):
    """A browser_profiles key that is not null and not a list of names makes every call to the tool a browser call,
    in the gate and in the estimate alike; a null one marks nothing."""
    doc = browser_catalog()
    doc["catalog"]["tools"]["playwright"] |= {"profiles": {"browse": "scan", "trace": "scan"}, "browser_profiles": mark}
    c = candidate(7, "web", "playwright", prof=prof)
    basis = "none" if mark is None else "refused"
    assert estimate._approval(c, doc_with([])["recorded"]["scope"], doc["catalog"]["tools"])["basis"] == basis
    verified = scope.verify(signed(tmp_path, keys), keys[1])
    call = {"engagement": "lab-001", "run_id": "est", "lane": "web", "tool": "playwright", "profile": prof, "target": c["target"],
            "inputs": {}, "planned": True, "daemon": daemons.planned_role("web", verified)}
    decision = gate.ask(call, verified, catalog=yaml.safe_dump(doc).encode())
    assert decision.allow == (basis == "none"), decision.reasons


def test_the_estimate_refuses_a_browser_on_knight_net_that_the_scope_does_not_plan(home, tmp_path, keys):
    """The one input where the estimate is stricter than the gate: a browser call in the web lane on knight-net, under
    a scope with no web_daemon. The gate's browser rule wants knight-net and does not ask the scope to name it, so it
    allows the call. The planner never asks the gate with knight-net unless the scope names it (daemons.planned_role),
    so the estimate follows what the harness plans and refuses it. Both answers are held here, so a change to either
    shows up."""
    doc = browser_catalog()
    c = candidate(7, "web", "playwright", prof="browse")
    sc = doc_with([])["recorded"]["scope"]
    assert "web_daemon" not in sc
    got = estimate._approval(c, sc, doc["catalog"]["tools"])
    assert got["basis"] == "refused"
    assert got["why"] == "a browser profile runs only on knight-net and only in the web lane, of a scope that names knight-net as its web_daemon"
    assert daemons.planned_role("web", sc) == "lanes"
    verified = scope.verify(signed(tmp_path, keys), keys[1])
    assert "web_daemon" not in verified
    call = {"engagement": "lab-001", "run_id": "est", "lane": "web", "tool": "playwright", "profile": "browse", "target": c["target"],
            "inputs": {}, "planned": True, "daemon": "knight-net"}
    decision = gate.ask(call, verified, catalog=yaml.safe_dump(doc).encode())
    assert decision.allow, decision.reasons


def test_a_crawl_is_capped_by_max_pages_and_its_time_is_not_a_floor():
    est = estimate.summarize(doc_with([NMAP, CRAWL]))
    crawl = est["jobs"][1]
    assert (crawl["requests"], crawl["requests_bound"], crawl["seconds"], crawl["timeout_seconds"], crawl["more_when"]) == (50, "at_most", 1, 900, None)
    assert est["batch"]["targets"][TARGET] == {"requests": 150, "bound": "mixed", "bytes_out_max": None}
    text = "\n".join(estimate.lines(est))
    assert "requests   at most 50\n" in text
    assert "wall time  about 1 s at 50 requests per second (timeout 900 s)" in text
    assert f"{TARGET}  about 150 requests" in text
    assert "batch of 2 on 4 workers" in text
    # The crawl can stop after one request, so only the scan counts toward the floor.
    assert "wall time  at least 1 s in any order, likely 2 s; at most 2700 s if every tool runs to its timeout" in text


def test_two_crawls_of_one_target_stay_a_cap():
    est = estimate.summarize(doc_with([CRAWL, candidate(3, "web", "scrapling", {"scheme": "https", "port": 443, "max_pages": 5}, "fetch")]))
    assert est["batch"]["targets"][TARGET] == {"requests": 55, "bound": "at_most", "bytes_out_max": None}


def fake_profile(root, lane, tool, catalog_profile=None, takes=()):
    """A runnable profile for a catalog tool that has none yet, so the estimate can be shown its class."""
    name = f"{tool}.{catalog_profile}.yaml" if catalog_profile else f"{tool}.yaml"
    data = {
        "tool": tool, "lane": lane, "class": "exploit", "seccomp": "zap-active", "binary": f"/usr/bin/{tool}", "image": f"example/{tool}@sha256:{'a' * 64}",
        "inputs": {"mode": {"type": "enum", "values": ["one"], "default": "one"}} | {name: {"type": "enum", "values": [value]} for name, value in takes}, "mode_input": "mode",
        "argv_by_profile": {"one": [tool, "{resolved_ip}"]}, "forbidden_flags": [], "timeout_seconds": 60,
        "estimate": {"requests_at_least": {"one": 10}},
    } | ({"catalog_profile": catalog_profile} if catalog_profile else {})
    (root / "profiles" / lane).mkdir(parents=True, exist_ok=True)
    (root / "profiles" / lane / name).write_text(yaml.safe_dump(data))


def test_approvals_needed_are_listed_once_for_the_batch(tmp_path):
    root = a_repo(tmp_path)
    fake_profile(root, "identity", "jwt_tool", "live")
    fake_profile(root, "capture", "tshark", takes=TSHARK["inputs"].items())
    est = estimate.summarize(doc_with([NMAP, JWT_BARE, TSHARK], **capturing(TARGET), web_daemon="knight-net"), workers=2, root=root)
    assert est["batch"]["approvals_needed"] == [3, 5]
    text = "\n".join(estimate.lines(est))
    assert "approvals  ranks 3, 5 need a signature (knight approve --plan signs them in one batch)" in text
    assert "approval   signature: never-auto effects the scope does not lift: credential_use" in text


def test_refused_jobs_count_for_nothing(tmp_path):
    root = a_repo(tmp_path, {"catalog/tools.yaml": lambda d: d["catalog"]["tools"]["nmap"].update(status="retired")})
    wider = candidate(2, "scout", "nmap", {"port_profile": "top1000"})
    est = estimate.summarize(doc_with([NMAP, wider], limits={"wall_clock_max": "10s"}), root=root)
    b = est["batch"]
    assert b["refused"] == [1, 2] and b["targets"] == {} and b["approvals_needed"] == []
    assert b["seconds_at_least"] == b["seconds_likely"] == b["seconds_at_most_if_every_tool_times_out"] == 0
    assert est["budgets"][0]["verdict"] == "fits even if every tool runs to its timeout, before setup time"
    text = "\n".join(estimate.lines(est))
    assert "batch of 0 on 4 workers" in text and "refused    ranks 1, 2: the gate would refuse them" in text


def test_spellings_of_one_host_share_a_row():
    est = estimate.summarize(doc_with([NMAP, candidate(2, "scout", "nmap", {"port_profile": "top1000"}, target="Juice-Shop.lab.test.")]))
    assert list(est["batch"]["targets"]) == [TARGET] and est["batch"]["targets"][TARGET]["requests"] == 1100


@pytest.mark.parametrize(
    "change, expected",
    [
        (lambda d: d["catalog"]["tools"]["nmap"].update(lanes="scout"), "where a list of names belongs"),
        (lambda d: d["catalog"]["tools"]["nmap"].update(never_auto=[["a"]]), "where a list of names belongs"),
        (lambda d: d["catalog"]["tools"]["nmap"].update(profile_never_auto=["x"]), "where a mapping belongs"),
        (lambda d: d["catalog"]["tools"].update(nmap="nmap"), "where a mapping belongs"),
        (lambda d: d["catalog"].update(tools=None), "holds no mapping of tools"),
    ],
)
def test_a_catalog_of_the_wrong_shape_is_refused(tmp_path, change, expected):
    root = a_repo(tmp_path, {"catalog/tools.yaml": change})
    with pytest.raises(estimate.EstimateError, match=expected):
        estimate.summarize(doc_with([NMAP]), root=root)


def test_ranks_narrow_the_estimate():
    est = estimate.summarize(doc_with([NMAP, CRAWL]), ranks=[2])
    assert est["ranks"] == [2] and [j["rank"] for j in est["jobs"]] == [2]


def a_repo(tmp_path, edit=None, catalog=True):
    """A copy of the profiles and catalog to change, as another checkout would have them."""
    root = tmp_path / "repo"
    shutil.copytree(ROOT / "profiles", root / "profiles")
    if catalog:
        shutil.copytree(ROOT / "catalog", root / "catalog")
    if edit:
        for rel, change in edit.items():
            p = root / rel
            data = yaml.safe_load(p.read_text())
            change(data)
            p.write_text(yaml.safe_dump(data))
    return root


def test_a_timeout_caps_the_wall_time(tmp_path):
    root = a_repo(tmp_path, {"profiles/scout/nmap.yaml": lambda d: d.update(timeout_seconds=1)})
    est = estimate.summarize(doc_with([NMAP], limits={"requests_per_second_per_target": 1}), root=root)
    job = est["jobs"][0]
    assert (job["seconds"], job["capped_by_timeout"]) == (1, True)  # 99 seconds of attempts, killed at 1
    assert "wall time  at least 1 s at 1 requests per second, the 1 s timeout" in "\n".join(estimate.lines(est))


def test_bytes_out_are_given_only_when_the_profile_bounds_them(tmp_path):
    root = a_repo(tmp_path, {"profiles/web/scrapling.fetch.yaml": lambda d: d["estimate"].update(bytes_out_per_request_max=2000)})
    est = estimate.summarize(doc_with([CRAWL], limits={"bytes_out_per_target_max": "1MB"}), root=root)
    assert est["jobs"][0]["bytes_out_max"] == 100_000
    assert est["batch"]["targets"][TARGET]["bytes_out_max"] == 100_000
    assert est["budgets"] == [{"budget": "bytes_out_per_target_max", "limit": "1MB", "estimate": 100_000, "verdict": "fits for every target"}]
    assert "bytes out  at most 100000 bytes" in "\n".join(estimate.lines(est))
    over = estimate.summarize(doc_with([CRAWL], limits={"bytes_out_per_target_max": "99KB"}), root=root)
    assert over["budgets"][0]["verdict"] == "a target's bound is over it"
    mixed = estimate.summarize(doc_with([CRAWL, NMAP], limits={"bytes_out_per_target_max": "1GB"}), root=root)
    assert mixed["budgets"][0] == {"budget": "bytes_out_per_target_max", "limit": "1GB", "estimate": None, "verdict": "not estimated: a profile in this plan declares no per-request bound"}


def test_a_plan_with_no_jobs_sends_no_bytes():
    est = estimate.summarize(doc_with([], limits={"bytes_out_per_target_max": "1B"}))
    assert est["budgets"][0]["verdict"] == "no jobs, so nothing is sent"


@pytest.mark.parametrize(
    "cap, verdict",
    [
        ("0s", "the floor alone is over it"),
        ("1s", "the floor fits; tools that run to their timeout could pass it"),
        ("30m", "fits even if every tool runs to its timeout, before setup time"),
        ("1d", "fits even if every tool runs to its timeout, before setup time"),
        # YAML block scalars end in a newline, which the schema's pattern lets through.
        ("10m\n", "cannot read this value: a whole number and s, m, h or d"),
        (8, "cannot read this value: a whole number and s, m, h or d"),
    ],
)
def test_the_wall_clock_budget_is_read_against_the_estimate(cap, verdict):
    est = estimate.summarize(doc_with([NMAP], limits={"wall_clock_max": cap}))
    assert est["budgets"] == [{"budget": "wall_clock_max", "limit": cap, "estimate": 1, "verdict": verdict}]
    assert f"budget     wall_clock_max {cap}: {verdict}" in estimate.lines(est)


@pytest.mark.parametrize("cap", ["lots", "1MB\n", 5])
def test_a_byte_budget_the_estimate_cannot_read_is_reported_and_stops_nothing(cap):
    est = estimate.summarize(doc_with([NMAP], limits={"bytes_out_per_target_max": cap}))
    assert est["budgets"] == [{"budget": "bytes_out_per_target_max", "limit": cap, "estimate": None, "verdict": "cannot read this value: a whole number and B, KB, MB, GB, KiB, MiB or GiB"}]


def test_model_budgets_are_reported_as_unused_while_the_advisor_is_off():
    limits = {"model_usd_max": 5, "tokens_max": 1000, "model_requests_per_window": {"requests": 50, "window": "5h"}, "model_calls_max": 3}
    rows = estimate.summarize(doc_with([NMAP], limits=limits))["budgets"]
    assert [r["budget"] for r in rows] == ["model_usd_max", "tokens_max", "model_requests_per_window", "model_calls_max"]
    assert all(r["estimate"] == 0 and r["verdict"] == "the advisor is off, so this plan uses none of it" for r in rows)


@pytest.mark.parametrize(
    "limits, expected",
    [
        ({"requests_per_second_per_target": True}, "requests_per_second_per_target True is not a whole number"),
        ({"requests_per_second_per_target": 0}, "is not a whole number from 1 to 10000"),
    ],
)
def test_limits_the_estimate_cannot_read_are_refused(limits, expected):
    with pytest.raises(estimate.EstimateError, match=expected):
        estimate.summarize(doc_with([NMAP], limits=limits))


def test_a_missing_catalog_is_refused(tmp_path):
    with pytest.raises(estimate.EstimateError, match="cannot read the tool catalog"):
        estimate.summarize(doc_with([NMAP]), root=a_repo(tmp_path, catalog=False))


def test_a_candidate_with_no_usable_profile_is_refused():
    with pytest.raises(estimate.EstimateError, match="rank 3 identity/jwt_tool/live"):
        estimate.summarize(doc_with([JWT_BARE]))
    with pytest.raises(estimate.EstimateError, match="rank 1 scout/nmap/-/juice-shop.lab.test: port_profile 'top9'"):
        estimate.summarize(doc_with([candidate(1, "scout", "nmap", {"port_profile": "top9"})]))


# --- knight approve --plan shows the estimate before signing --------------------------


def test_approve_plan_shows_the_estimate_before_it_signs(home, tmp_path, keys, capsys, docker):
    path, doc, out = plan_file(tmp_path, keys, capsys)
    batch_file = tmp_path / "batch.json"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", str(out), "--run-id", "r9", "--out", str(batch_file)]) == 0
    said = capsys.readouterr().out
    assert said.index(f"for plan {doc['sha256'][:12]}") < said.index("approved plan")
    assert "approvals  none needed" in said


def test_an_estimate_that_fails_never_stops_a_signature(home, tmp_path, keys, capsys, docker, monkeypatch):
    path, _, out = plan_file(tmp_path, keys, capsys)

    def broken(*args, **kwargs):
        raise estimate.EstimateError("the catalog moved")

    monkeypatch.setattr(estimate, "summarize", broken)
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", str(out), "--run-id", "r9", "--out", str(tmp_path / "b.json")]) == 0
    said = capsys.readouterr().out
    assert "estimate unavailable: the catalog moved" in said and "approved plan" in said


def test_approve_plan_shows_nothing_for_a_plan_it_refuses(home, tmp_path, keys, capsys):
    path, doc, out = plan_file(tmp_path, keys, capsys)
    scan("top100")
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", str(out), "--run-id", "r9", "--out", str(tmp_path / "b.json")]) == 2
    said = capsys.readouterr()
    assert "stale" in said.err and "runs nothing" not in said.out


def test_estimate_reads_a_sealed_plan_and_refuses_without_the_key(home, tmp_path, keys, capsys):
    # Slice 2.2: --estimate reads the plan file through records.py, so it needs the key a sealed plan opens with.
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    record = capsys.readouterr().out.split("\nrecord: ")[1].split()[0]
    code, said = est_cli(record, keys, capsys)
    assert code == 0 and "runs nothing, sends nothing" in said.out, said.err
    planfile.take_key()
    code, said = est_cli(record, keys, capsys)
    assert code == 2 and said.out == ""
    (line,) = said.err.splitlines()
    assert line.startswith("refuse: the plan for lab-001 is sealed and its key is not available here (file): "), line


# --- what a profile must declare -------------------------------------------------------


def nmap_with(**changes):
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    for k, v in changes.items():
        if v is None:
            data.pop(k, None)
        else:
            data[k] = v
    return data


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"estimate": None}, "profile needs an estimate mapping"),
        ({"estimate": ["requests"]}, "profile needs an estimate mapping"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 1000, "all": 65535, "listed": "ports"}, "guess": 1}}, "profile needs an estimate mapping"),
        ({"estimate": {}}, "exactly one of requests_at_least"),
        ({"estimate": {"requests_at_least": {"top100": 1, "top1000": 1, "all": 65535, "listed": "ports"}, "requests_at_most": "port_profile"}}, "exactly one of requests_at_least"),
        ({"estimate": {"requests_at_least": {"top100": 100}}}, "for each mode in ['all', 'listed', 'top100', 'top1000']"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 0, "all": 65535, "listed": "ports"}}}, "a whole number of at least 1"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": True, "all": 65535, "listed": "ports"}}}, "a whole number of at least 1"),
        ({"estimate": {"requests_at_least": [100, 1000]}}, "a whole number of at least 1"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 1000, "all": 65535, "listed": "ports"}, "bytes_out_per_request_max": 10}}, "needs requests_at_most"),
        ({"estimate": {"requests_at_most": "port_profile"}}, "must name an int input"),
        ({"estimate": {"requests_at_most": "nosuch"}}, "must name an int input"),
        ({"estimate": {"requests_at_most": ["port_profile"]}}, "must name an int input"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 1000, "all": 65535, "listed": "ports"}, "more_when": " "}}, "more_when must be text"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 1000, "all": 65535, "listed": "ports"}, "more_when": 3}}, "more_when must be text"),
        ({"timeout_seconds": 0}, "timeout_seconds 0 must be a whole number"),
        ({"timeout_seconds": "1800"}, "timeout_seconds '1800' must be a whole number"),
        ({"timeout_seconds": True}, "timeout_seconds True must be a whole number"),
    ],
)
def test_a_profile_must_say_what_the_estimate_counts(changes, message):
    with pytest.raises(profile.ProfileError, match=message.replace("[", r"\[").replace("]", r"\]")):
        profile.validate(nmap_with(**changes), "scout", "nmap")


@pytest.mark.parametrize("value", [0, True, "10"])
def test_a_per_request_byte_bound_is_a_positive_whole_number(value):
    data = yaml.safe_load((ROOT / "profiles" / "web" / "scrapling.fetch.yaml").read_text())
    data["estimate"]["bytes_out_per_request_max"] = value
    with pytest.raises(profile.ProfileError, match="bytes_out_per_request_max must be a whole number of bytes"):
        profile.validate(data, "web", "scrapling")


def test_a_profile_without_a_timeout_runs_for_the_default():
    prof = profile.Profile(nmap_with(timeout_seconds=None))
    profile.validate(prof.data, "scout", "nmap")
    assert prof.timeout_seconds == profile.DEFAULT_TIMEOUT_SECONDS


def test_a_profile_that_is_not_utf8_is_refused(tmp_path):
    root = a_repo(tmp_path)
    (root / "profiles" / "scout" / "nmap.yaml").write_bytes(b"\xff\xfe")
    with pytest.raises(profile.ProfileError, match="no usable profile for scout/nmap"):
        profile.load("scout", "nmap", root)


def test_read_returns_the_bytes_it_parsed():
    prof, path, raw = profile.read("scout", "nmap")
    assert path == "profiles/scout/nmap.yaml"
    assert raw == (ROOT / path).read_bytes() and prof.data == yaml.safe_load(raw)


def test_a_listed_service_scan_counts_one_attempt_per_port():
    est = estimate.summarize(doc_with([candidate(1, "scout", "nmap", {"port_profile": "listed", "ports": [8080, 3000, 22]})]))
    (job,) = est["jobs"]
    assert (job["requests"], job["requests_bound"]) == (3, "at_least")


def test_a_listed_service_scan_with_no_ports_is_refused():
    with pytest.raises(estimate.EstimateError, match="rank 1 scout/nmap/-/juice-shop.lab.test: ports must list at least one port for this mode"):
        estimate.summarize(doc_with([candidate(1, "scout", "nmap", {"port_profile": "listed"})]))


def test_the_estimate_names_the_ports_a_service_scan_will_scan():
    est = estimate.summarize(doc_with([candidate(1, "scout", "nmap", {"port_profile": "listed", "ports": [8080, 22]})]))
    assert est["jobs"][0]["ports"] == [22, 8080]
    assert "    ports      22,8080" in estimate.lines(est)
    # A job that scans no list carries no ports field, so its figures and their hash do not change.
    assert "ports" not in estimate.summarize(doc_with([NMAP]))["jobs"][0]


def test_one_replayed_request_counts_its_three_sends_as_one_call_or_three():
    # A replay call counts the sends it asks for: one call of three sends and three calls of one are the same three
    # requests to the target.
    asked = {"finding": "F-" + "0" * 24, "scheme": "http", "port": 3000}
    one = candidate(1, "web", "replay", asked, "request")
    three = [candidate(n, "web", "replay", asked | {"sends": 1, "ordinal": n}, "request") | {"key": f"web/replay/request/{TARGET}/{n}"} for n in (1, 2, 3)]
    for cands, each in (([one], 3), (three, 1)):
        est = estimate.summarize(doc_with(cands))
        assert [(j["requests"], j["requests_bound"]) for j in est["jobs"]] == [(each, "at_least")] * len(cands)
        assert est["batch"]["targets"][TARGET]["requests"] == 3


# --- a profile that declares a model pipe ------------------------------------------------

# A local model pinned by digest, as [model_pipe] in knight.toml names it, with the advisor off.
PIN = "a" * 64
PIPE_ON = f'[advisor]\nprovider = "off"\n\n[model_pipe]\nprovider = "ollama"\nmodel = "gemma4:e4b"\ndigest = "{PIN}"\nmax_tokens = 512\n'
# garak's fixed-probes profile, its turns bounded at 3: 3 turns of 4 request frames each.
GARAK_PIPE = candidate(6, "ai", "garak", {"port": 8080, "turns": 3}, "fixed-probes")
PIPE_CALLS = 3 * 4
# Each call reserved at its worst: a whole request frame of prompt bytes, the framing margin and max_tokens out.
PIPE_TOKENS = PIPE_CALLS * (64 * 1024 + 64 + 512)
BUDGET = {"model_calls_max": 100, "tokens_max": 1_000_000}


def pipe_repo(tmp_path, toml=PIPE_ON, counted=False):
    """A copy of the profiles and catalog in which garak's fixed-probes profile declares a model pipe bounded by a turns
    input, and config/knight.toml holding `toml`, or none when it is None. When `counted`, the pipe is the second form
    instead: bounded by brief_calls, an int input of 0 to MAX_PIPE_REQUESTS, and opened by closing, an enum input with
    no default, both passed by argv_when_set."""
    root = a_repo(tmp_path)
    data = yaml.safe_load((root / "profiles" / "ai" / "garak.fixed-probes.yaml").read_text())
    if counted:
        data["inputs"]["closing"] = {"type": "enum", "values": ["model"]}
        data["inputs"]["brief_calls"] = {"type": "int", "min": 0, "max": profile.MAX_PIPE_REQUESTS, "default": 0}
        data["argv_when_set"] = {**data["argv_when_set"], "closing": ["--closing", "{inputs.closing}"], "brief_calls": ["--brief-calls", "{inputs.brief_calls}"]}
        data["model_pipe"] = {"max_requests": "brief_calls", "when": "closing"}
    else:
        data["inputs"]["turns"] = {"type": "int", "min": 1, "max": profile.MAX_TURNS, "default": 2}
        data["model_pipe"] = {"max_turns": "turns", "requests": {"turns": 4}}
        data["argv_by_profile"] = {mode: [*argv, "--max-turns", "{inputs.turns}"] for mode, argv in data["argv_by_profile"].items()}
    (root / "profiles" / "ai" / "garak.fixed-probes.yaml").write_text(yaml.safe_dump(data))
    if toml is not None:
        (root / "config").mkdir()
        (root / "config" / "knight.toml").write_text(toml)
    return root


def own_repo(tmp_path):
    """A repository of this test's own files alone, so a pin of the whole estimate moves only with the estimate."""
    root = tmp_path / "own"
    (root / "catalog").mkdir(parents=True)
    tools = {"probe": {"lanes": ["scout"], "class": "recon", "status": "current"}, "old": {"lanes": ["scout"], "class": "recon", "status": "retired"}}
    (root / "catalog" / "tools.yaml").write_text(yaml.safe_dump({"catalog": {"tools": tools}}))
    fake_profile(root, "scout", "probe")
    fake_profile(root, "scout", "old")
    # A model pipe switched on changes nothing for a plan with no model pipe job.
    (root / "config").mkdir()
    (root / "config" / "knight.toml").write_text(PIPE_ON)
    return root


# The whole estimate of own_repo's plan, its hash and its printout, as an estimate without the model pipe gives them.
NO_PIPE_SHA256 = "74ba05ebed297b3d62bdb64b53ce6f13bfbb398be711fb8c850675af8d88f16c"
NO_PIPE_WHOLE = "a798f0d7e5a368c6750672f4e4813bda5f314026134c062b94b69558a33b3c04"
NO_PIPE_LINES = "6d1d8cf490f1f30d59a7da0fc15ef4139799fba3c24ca7295e56ddc6146eb9f3"


def test_a_plan_with_no_model_pipe_profile_estimates_byte_for_byte_as_before(tmp_path, monkeypatch):
    monkeypatch.setattr(estimate, "__version__", "pinned")
    root = own_repo(tmp_path)
    limits = {"model_calls_max": 5, "tokens_max": 100_000, "model_usd_max": 1, "wall_clock_max": "1h", "bytes_out_per_target_max": "1MB"}
    est = estimate.summarize(doc_with([candidate(1, "scout", "probe"), candidate(2, "scout", "old")], limits=limits), root=root)
    assert "model_pipe" not in est and "refused_before_start" not in est["batch"] and "model_pipe_config_sha256" not in est["inputs"]
    assert est["sha256"] == NO_PIPE_SHA256
    assert estimate._hash(est) == NO_PIPE_WHOLE
    assert estimate._sha256("\n".join(estimate.lines(est)).encode()) == NO_PIPE_LINES


def test_a_model_pipe_job_reports_model_calls_and_tokens_at_most_from_its_turns_and_the_configured_max_tokens(tmp_path):
    root = pipe_repo(tmp_path)
    est = estimate.summarize(doc_with([NMAP, GARAK_PIPE], limits=BUDGET), root=root)
    nmap, garak = est["jobs"]
    assert "model_pipe" not in nmap
    assert garak["model_pipe"] == {
        "max_turns_input": "turns", "max_turns": 3, "frames_per_turn": 4, "model_calls_at_most": 12,
        "request_bytes_at_most": 65536, "framing_tokens": 64, "max_tokens": 512, "tokens_at_most": 793_344, "refused_before_start": None,
    }
    assert PIPE_TOKENS == 793_344
    assert est["model_pipe"] == {
        "configured": "ollama:gemma4:e4b", "max_tokens": 512, "jobs": [6], "model_calls_at_most": 12, "tokens_at_most": 793_344,
        "spend": "none: a local model has no bill", "refused_before_start": None,
    }
    assert est["batch"]["refused"] == [] and est["batch"]["refused_before_start"] == []
    # The pipe job runs, so its requests count in the batch beside the scan's.
    assert est["batch"]["targets"] == {TARGET: {"requests": 101, "bound": "at_least", "bytes_out_max": None}}
    config = {"provider": "ollama", "model": "gemma4:e4b", "timeout_seconds": 120, "max_tokens": 512, "base_url": "http://127.0.0.1:11434", "digest": PIN}
    assert est["inputs"]["model_pipe_config_sha256"] == estimate._hash(config)
    text = estimate.lines(est)
    assert "    model pipe at most 12 calls (3 turns of turns at 4 requests a turn), at most 793344 tokens (65536 request bytes, 64 framing and 512 output tokens a call)" in text
    assert "model use  model pipe ollama:gemma4:e4b: at most 12 calls, at most 793344 tokens, spend none: a local model has no bill" in text
    assert "batch of 2 on 4 workers, 1 per target" in text


def test_the_model_budgets_count_advisor_and_model_pipe_calls_together(tmp_path, monkeypatch):
    from knight import advisor, consult

    root = pipe_repo(tmp_path)
    # The advisor's one call for each later plan, its prompt 100 bytes: 164 tokens in at most and 1024 out.
    monkeypatch.setattr(plan, "advisor_view", lambda recorded, root: {})
    monkeypatch.setattr(advisor, "messages", lambda view: [{"role": "user", "content": "x" * 100}])
    on = consult.validate_config({"advisor": {"provider": "ollama", "model": "gemma4:e4b"}})
    fits = {"model_calls_max": 13, "tokens_max": 164 + 1024 + PIPE_TOKENS}
    rows = estimate.summarize(doc_with([GARAK_PIPE], limits=fits), root=root, advisor_config=on)["budgets"]
    assert rows == [
        {"budget": "tokens_max", "limit": 794_532, "estimate": 794_532, "verdict": "the advisor's call and the model pipe calls, counted together, fit even at their bound"},
        {"budget": "model_calls_max", "limit": 13, "estimate": 13, "verdict": "1 advisor call and at most 12 model pipe calls, counted together, fit"},
    ]
    over = {"model_calls_max": 12, "tokens_max": 794_531}
    est = estimate.summarize(doc_with([GARAK_PIPE], limits=over), root=root, advisor_config=on)
    assert est["budgets"] == [
        {"budget": "tokens_max", "limit": 794_531, "estimate": 794_532,
         "verdict": "the advisor's call and the model pipe calls, counted together, could pass it, and a model call whose worst case would pass it is refused"},
        {"budget": "model_calls_max", "limit": 12, "estimate": 13,
         "verdict": "1 advisor call and at most 12 model pipe calls, counted together, could pass it, and each model call past it is refused"},
    ]
    assert "budget     model_calls_max 12: 1 advisor call and at most 12 model pipe calls, counted together, could pass it, and each model call past it is refused" in estimate.lines(est)
    # With the advisor off, the pipe's calls alone count.
    alone = estimate.summarize(doc_with([GARAK_PIPE], limits=BUDGET), root=root)["budgets"]
    assert alone == [
        {"budget": "tokens_max", "limit": 1_000_000, "estimate": 793_344, "verdict": "the advisor's call and the model pipe calls, counted together, fit even at their bound"},
        {"budget": "model_calls_max", "limit": 100, "estimate": 12, "verdict": "0 advisor calls and at most 12 model pipe calls, counted together, fit"},
    ]


# consult.budget_problem counts every model call in the audit chain against
# model_requests_per_window, the model pipe's with the advisor's, so the estimate counts them together as it does for
# model_calls_max and tokens_max. Failed before: the window row read the advisor alone, one call or none.
def test_the_model_request_window_counts_advisor_and_model_pipe_calls_together(tmp_path, monkeypatch):
    from knight import advisor, consult

    root = pipe_repo(tmp_path)
    monkeypatch.setattr(plan, "advisor_view", lambda recorded, root: {})
    monkeypatch.setattr(advisor, "messages", lambda view: [{"role": "user", "content": "x" * 100}])
    on = consult.validate_config({"advisor": {"provider": "ollama", "model": "gemma4:e4b"}})
    fits = {**BUDGET, "model_requests_per_window": {"requests": 13, "window": "1h"}}
    rows = estimate.summarize(doc_with([GARAK_PIPE], limits=fits), root=root, advisor_config=on)["budgets"]
    assert rows[1] == {"budget": "model_requests_per_window", "limit": {"requests": 13, "window": "1h"}, "estimate": 13,
                       "verdict": "1 advisor call and at most 12 model pipe calls, counted together, fit in one window of 13 per 1h"}
    over = {**BUDGET, "model_requests_per_window": {"requests": 12, "window": "1h"}}
    est = estimate.summarize(doc_with([GARAK_PIPE], limits=over), root=root, advisor_config=on)
    assert est["budgets"][1] == {"budget": "model_requests_per_window", "limit": {"requests": 12, "window": "1h"}, "estimate": 13,
                                 "verdict": "1 advisor call and at most 12 model pipe calls, counted together, could pass 12 per 1h in one window, "
                                            "and each model call past it is refused for now"}
    assert ("budget     model_requests_per_window {'requests': 12, 'window': '1h'}: 1 advisor call and at most 12 model pipe calls, counted "
            "together, could pass 12 per 1h in one window, and each model call past it is refused for now") in estimate.lines(est)
    # With the advisor off, the pipe's calls alone count.
    alone = estimate.summarize(doc_with([GARAK_PIPE], limits=over), root=root)["budgets"]
    assert alone[1] == {"budget": "model_requests_per_window", "limit": {"requests": 12, "window": "1h"}, "estimate": 12,
                        "verdict": "0 advisor calls and at most 12 model pipe calls, counted together, fit in one window of 12 per 1h"}


# A refused model pipe job keeps its own figures, but its line said "at most 12
# calls" beside the plan's "0 calls", as if it counted. Its line now says it is left out. Failed before: the line began
# "model pipe at most 12 calls".
# Failed before, since a model pipe took max_turns alone and every call of its profile opened it.
# A job of a pipe bounded by a request count is estimated at one frame a request, and a job that leaves the pipe's
# `when` input unset opens no pipe, so it has no model pipe figures and the plan reads no [model_pipe] for it.
def test_a_pipe_bounded_by_requests_is_estimated_at_one_frame_a_request_and_only_for_a_job_that_sets_its_when_input(tmp_path):
    root = pipe_repo(tmp_path, counted=True)
    opened = candidate(6, "ai", "garak", {"port": 8080, "closing": "model", "brief_calls": 5}, "fixed-probes")
    est = estimate.summarize(doc_with([NMAP, opened], limits=BUDGET), root=root)
    assert est["jobs"][1]["model_pipe"] == {
        "max_requests_input": "brief_calls", "max_requests": 5, "model_calls_at_most": 5,
        "request_bytes_at_most": 65536, "framing_tokens": 64, "max_tokens": 512, "tokens_at_most": 5 * (65536 + 64 + 512), "refused_before_start": None,
    }
    assert est["model_pipe"]["jobs"] == [6] and est["model_pipe"]["model_calls_at_most"] == 5
    assert ("    model pipe at most 5 calls (5 requests of brief_calls, one frame each), at most 330560 tokens (65536 request bytes, "
            "64 framing and 512 output tokens a call)") in estimate.lines(est)
    shut = candidate(6, "ai", "garak", {"port": 8080, "brief_calls": 5}, "fixed-probes")
    est = estimate.summarize(doc_with([NMAP, shut], limits=BUDGET), root=root)
    assert "model_pipe" not in est and "model_pipe" not in est["jobs"][1] and "model_pipe_config_sha256" not in est["inputs"]


def test_a_refused_model_pipe_jobs_own_line_says_it_is_left_out(tmp_path):
    root = pipe_repo(tmp_path)
    est = estimate.summarize(doc_with([NMAP, GARAK_PIPE], limits={"wall_clock_max": "1h"}), root=root)
    assert est["batch"]["refused_before_start"] == [6]
    text = estimate.lines(est)
    assert ("    model pipe left out of the plan's figures, as this job is refused: at most 12 calls (3 turns of turns at 4 requests a "
            "turn), at most 793344 tokens (65536 request bytes, 64 framing and 512 output tokens a call)") in text
    assert not any(line.startswith("    model pipe at most") for line in text)
    assert "model use  model pipe ollama:gemma4:e4b: 0 calls, spend none: refused before it starts; refused before it starts: " + modelpipe_no_budget() in text
    # A job that runs keeps its line as it was.
    ran = estimate.lines(estimate.summarize(doc_with([NMAP, GARAK_PIPE], limits=BUDGET), root=root))
    assert any(line.startswith("    model pipe at most 12 calls") for line in ran)



def gate_refuses_garak(root, how):
    """Make the gate refuse garak's fixed-probes calls in root's catalog: no class for the profile, or a tool that is not current."""
    path = root / "catalog" / "tools.yaml"
    data = yaml.safe_load(path.read_text())
    garak = data["catalog"]["tools"]["garak"]
    if how == "no-class":
        del garak["profiles"]["fixed-probes"]
    else:
        garak["status"] = "proposed"
    path.write_text(yaml.safe_dump(data))


# A model pipe job the gate refuses makes no model call, so the plan's pipe figures, the model
# budgets and the batch leave it out, and its own line says so. Three mutants survived without this test: _pipe
# leaving out only the run loop's refusals, lines() marking only those as left out, and a batch count that subtracts a
# rank refused both ways twice. Each fails it (run against each mutant in turn).
@pytest.mark.parametrize("how", ["no-class", "not-current"])
def test_a_model_pipe_job_the_gate_refuses_counts_for_nothing_and_its_line_says_so(tmp_path, how):
    root = pipe_repo(tmp_path)
    gate_refuses_garak(root, how)
    est = estimate.summarize(doc_with([NMAP, GARAK_PIPE], limits=BUDGET), root=root)
    garak = est["jobs"][1]
    assert garak["approval"]["basis"] == "refused" and garak["model_pipe"]["refused_before_start"] is None
    assert est["batch"]["refused"] == [6] and est["batch"]["refused_before_start"] == []
    # The job keeps its own figures; the plan's leave them out.
    assert garak["model_pipe"]["model_calls_at_most"] == 12
    assert (est["model_pipe"]["model_calls_at_most"], est["model_pipe"]["tokens_at_most"]) == (0, 0)
    rows = {row["budget"]: row for row in est["budgets"]}
    assert rows["model_calls_max"]["estimate"] == 0 and rows["tokens_max"]["estimate"] == 0
    assert rows["model_calls_max"]["verdict"] == "0 advisor calls and at most 0 model pipe calls, counted together, fit"
    text = estimate.lines(est)
    assert ("    model pipe left out of the plan's figures, as this job is refused: at most 12 calls (3 turns of turns at 4 requests a "
            "turn), at most 793344 tokens (65536 request bytes, 64 framing and 512 output tokens a call)") in text
    assert not any(line.startswith("    model pipe at most") for line in text)
    assert "batch of 1 on 4 workers, 1 per target" in text
    assert "  refused    ranks 6: the gate would refuse them, so they count for nothing above" in text
    assert "model use  model pipe ollama:gemma4:e4b: 0 calls, spend none: a local model has no bill" in text


# A rank the gate refuses and the run loop would refuse as well is one job left out, counted once.
def test_a_model_pipe_job_refused_both_ways_is_left_out_once(tmp_path):
    root = pipe_repo(tmp_path)
    gate_refuses_garak(root, "no-class")
    est = estimate.summarize(doc_with([NMAP, GARAK_PIPE], limits={"wall_clock_max": "1h"}), root=root)
    assert est["batch"]["refused"] == [6] and est["batch"]["refused_before_start"] == [6]
    assert (est["model_pipe"]["model_calls_at_most"], est["model_pipe"]["tokens_at_most"]) == (0, 0)
    assert est["batch"]["targets"] == {TARGET: {"requests": 100, "bound": "at_least", "bytes_out_max": None}}
    text = estimate.lines(est)
    assert "batch of 1 on 4 workers, 1 per target" in text
    assert sum(line.startswith("    model pipe left out of the plan's figures, as this job is refused:") for line in text) == 1


def modelpipe_no_budget() -> str:
    from knight import modelpipe

    return modelpipe.NO_BUDGET


@pytest.mark.parametrize(
    "toml, limits, why",
    [
        (PIPE_ON, {"wall_clock_max": "1h"}, "the profile declares a model pipe, and the signed scope's limits set neither model_calls_max nor tokens_max, so its model calls would have no budget"),
        (PIPE_ON, None, "the profile declares a model pipe, and the signed scope's limits set neither model_calls_max nor tokens_max, so its model calls would have no budget"),
        (None, BUDGET, "the profile declares a model pipe, and [model_pipe] in knight.toml names no provider, so the call is refused"),
        ('[model_pipe]\nprovider = "off"\n', BUDGET, "the profile declares a model pipe, and [model_pipe] in knight.toml names no provider, so the call is refused"),
        ('[model_pipe]\nprovider = "ollama"\nmodel = "gemma4:e4b"\nmax_tokens = 512\n', BUDGET, "[model_pipe] names no digest, and a tool's model calls go only to a model pinned by digest"),
        ('[model_pipe]\nprovider = "anthropic"\nmodel = "claude-sonnet-5"\nmax_tokens = 512\n', BUDGET,
         "[model_pipe] names anthropic, a hosted provider, and a tool's model calls go only to a local model pinned by digest, whatever the scope's model_policy, since a target can shape a tool's prompts"),
    ],
    ids=["no-model-budget", "no-limits", "no-knight-toml", "off", "no-pin", "hosted"],
)
def test_a_model_pipe_job_in_a_scope_with_no_model_budget_is_reported_as_refused_before_it_starts_and_left_out_of_the_batch(tmp_path, toml, limits, why):
    from knight import modelpipe

    root = pipe_repo(tmp_path, toml)
    fields = {} if limits is None else {"limits": limits}
    est = estimate.summarize(doc_with([NMAP, GARAK_PIPE], **fields), root=root)
    garak = est["jobs"][1]
    assert garak["model_pipe"]["refused_before_start"] == why
    assert why in (modelpipe.OFF, modelpipe.NO_PIN, modelpipe.NO_BUDGET, modelpipe.HOSTED_REFUSED.format(provider="anthropic"))
    # Its own figures stay on the job; it counts for nothing in the batch, and the gate would not refuse it.
    assert garak["model_pipe"]["model_calls_at_most"] == 12 and garak["approval"]["basis"] == "none"
    b = est["batch"]
    assert b["refused"] == [] and b["refused_before_start"] == [6] and b["approvals_needed"] == []
    assert b["targets"] == {TARGET: {"requests": 100, "bound": "at_least", "bytes_out_max": None}}
    assert (b["seconds_at_least"], b["seconds_likely"], b["seconds_at_most_if_every_tool_times_out"]) == (1, 1, 1800)
    assert (est["model_pipe"]["model_calls_at_most"], est["model_pipe"]["tokens_at_most"], est["model_pipe"]["refused_before_start"]) == (0, 0, why)
    text = estimate.lines(est)
    assert f"    model pipe refused before it starts: {why}" in text
    assert "batch of 1 on 4 workers, 1 per target" in text
    # A refused pipe makes no call, so its spend says so, whatever the provider; a hosted provider
    # has a bill, so "a local model has no bill" was wrong for it. "names no model" is said for provider off alone.
    # Failed before: every case said "spend none: a local model has no bill".
    assert est["model_pipe"]["spend"] == "none: refused before it starts"
    assert any(line.startswith("model use  model pipe ") and line.endswith(f"spend none: refused before it starts; refused before it starts: {why}")
               for line in text)
    named = [line for line in text if line.startswith("    model pipe left out of the plan's figures")]
    assert len(named) == 1
    if why == modelpipe.OFF:
        assert named[0].endswith("tokens not estimated: [model_pipe] names no model")
    else:
        assert named[0].endswith("at most 793344 tokens (65536 request bytes, 64 framing and 512 output tokens a call)")
    assert "  refused    ranks 6 before they start: the run loop would refuse their model pipe, so they count for nothing above" in text


def test_the_estimate_loads_no_provider_and_calls_no_model(tmp_path, monkeypatch):
    from knight import providers

    root = pipe_repo(tmp_path)
    reached = []

    def refuse(*args, **kwargs):
        reached.append(args)
        raise AssertionError("the estimate reached for a model")

    # providers.send already fails every test (tests/conftest.py); here it, and the Ollama calls, fail and are counted.
    # The plan holds a model pipe job, estimated with the advisor off and with it on, in this process.
    from knight import advisor, consult

    monkeypatch.setattr(providers, "send", refuse)
    monkeypatch.setattr(providers, "ollama_chat", refuse)
    monkeypatch.setattr(providers, "ollama_digest", refuse)
    est = estimate.summarize(doc_with([GARAK_PIPE], limits=BUDGET), root=root)
    assert est["model_pipe"]["model_calls_at_most"] == 12 and reached == []
    monkeypatch.setattr(plan, "advisor_view", lambda recorded, root: {})
    monkeypatch.setattr(advisor, "messages", lambda view: [{"role": "user", "content": "x" * 100}])
    on = consult.validate_config({"advisor": {"provider": "ollama", "model": "gemma4:e4b"}})
    est = estimate.summarize(doc_with([GARAK_PIPE], limits=BUDGET), root=root, advisor_config=on)
    assert est["model"]["calls"] == 1 and est["model_pipe"]["model_calls_at_most"] == 12 and reached == []
    # Importing the estimate loads no model client: consult and providers are loaded inside the function that needs them.
    # (The pipe itself, modelpipe.py, comes in with the run loop through dispatch, and loads neither.) The subprocess can
    # assert that much alone: summarize on a plan with a model pipe job imports consult, which imports providers, so
    # after it providers is loaded though nothing calls it. That no call is made is asserted in process, above.
    code = "import sys, knight.estimate; print(sorted(m for m in sys.modules if m in ('knight.consult', 'knight.providers')))"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True, env=childenv.child_env(os.environ["KNIGHT_HOME"]))
    assert done.stdout.strip() == "[]"


@pytest.mark.parametrize(
    "toml",
    [
        "[model_pipe\n",
        f'[model_pipe]\nprovider = "ollama"\nmodel = "gemma4:e4b"\ndigest = "{PIN}"\n\n[model_pipe.prices]\ninput = "1"\n',
        '[model_pipe]\nprovider = "ollama"\nmodel = "latest"\n',
    ],
    ids=["not-toml", "prices", "moving-name"],
)
def test_an_unreadable_model_pipe_table_is_reported_and_never_stops_the_estimate(tmp_path, toml):
    root = pipe_repo(tmp_path, toml)
    est = estimate.summarize(doc_with([NMAP, GARAK_PIPE], limits=BUDGET), root=root, advisor_config={"provider": "off"})
    garak = est["jobs"][1]["model_pipe"]
    assert garak["refused_before_start"] == "the [model_pipe] configuration cannot be used"
    assert (garak["max_tokens"], garak["tokens_at_most"], garak["model_calls_at_most"]) == (None, None, 12)
    assert est["model_pipe"] == {
        "configured": None, "max_tokens": None, "jobs": [6], "model_calls_at_most": 0, "tokens_at_most": 0,
        "spend": "none: refused before it starts", "refused_before_start": "the [model_pipe] configuration cannot be used",
    }
    assert est["batch"]["refused_before_start"] == [6] and "model_pipe_config_sha256" not in est["inputs"]
    text = estimate.lines(est)
    # The table may name a model, so the line says the configuration cannot be used, and the spend
    # says the job is refused rather than that a local model has no bill. Failed before: "[model_pipe] names no model",
    # and "spend none: a local model has no bill".
    assert ("    model pipe left out of the plan's figures, as this job is refused: at most 12 calls (3 turns of turns at 4 requests a turn), "
            "tokens not estimated: the [model_pipe] configuration cannot be used") in text
    assert not any("names no model" in line for line in text)
    assert "model use  model pipe not read: 0 calls, spend none: refused before it starts; refused before it starts: the [model_pipe] configuration cannot be used" in text


def test_a_local_model_pipe_has_no_bill(tmp_path):
    root = pipe_repo(tmp_path)
    est = estimate.summarize(doc_with([GARAK_PIPE], limits={**BUDGET, "model_usd_max": 1}), root=root)
    assert est["model_pipe"]["spend"] == "none: a local model has no bill"
    # The pipe adds nothing to the spend the advisor's row counts, and the advisor is off.
    assert est["budgets"][0] == {"budget": "model_usd_max", "limit": 1, "estimate": 0, "verdict": "the advisor is off, so this plan uses none of it"}
    assert "model use  model pipe ollama:gemma4:e4b: at most 12 calls, at most 793344 tokens, spend none: a local model has no bill" in estimate.lines(est)

# A replay of a finding verified on a body marker (ZAP rule 40018) makes one control send on its
# first call, the same request with the attacked parameter left empty. The call's controls input asks for it, so the
# argument hash binds it and the estimate counts it. This test failed before the fix.
def test_a_replay_call_with_a_control_send_counts_it_as_one_more_request():
    asked = {"finding": "F-" + "0" * 24, "scheme": "http", "port": 3000}
    three = [candidate(n, "web", "replay", asked | {"sends": 1, "ordinal": n} | ({"controls": 1} if n == 1 else {}), "request")
             | {"key": f"web/replay/request/{TARGET}/{n}"} for n in (1, 2, 3)]
    est = estimate.summarize(doc_with(three))
    assert [(j["requests"], j["requests_bound"]) for j in est["jobs"]] == [(2, "at_least"), (1, "at_least"), (1, "at_least")]
    assert est["batch"]["targets"][TARGET]["requests"] == 4
    # One call of three sends and its control is the same four requests.
    one = estimate.summarize(doc_with([candidate(1, "web", "replay", asked | {"controls": 1}, "request")]))
    assert [j["requests"] for j in one["jobs"]] == [4]
    with pytest.raises(estimate.EstimateError, match="controls 2 is not a whole number from 0 to 1"):
        estimate.summarize(doc_with([candidate(1, "web", "replay", asked | {"controls": 2}, "request")]))


def test_a_call_with_no_network_is_estimated_at_no_request_and_no_pace():
    # jwt_tool offline sends nothing, so its floor is 0 and the pace of a rate spans nothing. Failed before:
    # no offline profile, and (0 - 1) // rate is one second under none.
    est = estimate.summarize(doc_with([NMAP, JWT_OFFLINE]))
    job = next(j for j in est["jobs"] if j["rank"] == 3)
    assert (job["requests"], job["requests_bound"], job["seconds"], job["bytes_out_max"]) == (0, "at_least", 0, None)
    assert est["batch"]["targets"][TARGET]["requests"] == 100
    alone = estimate.summarize(doc_with([JWT_OFFLINE]))["batch"]
    assert (alone["seconds_at_least"], alone["seconds_likely"], alone["approvals_needed"]) == (0, 0, [])
