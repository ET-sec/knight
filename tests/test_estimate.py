import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

import planfile
from knight import audit, binding, cli, daemons, decision, estimate, gate, opa, plan, profile, records, scope
from test_decision import EXAMPLE, docker, home, keys, planned, signed  # noqa: F401 - fixtures
from test_plan import crawled, scan

pytestmark = needs_opa

ROOT = Path(__file__).resolve().parents[1]
TARGET = "juice-shop.lab.test"
# A change to the estimate's shape or figures, or to the lab plan, changes this value; update it on purpose.
# The file hashes are left out, so editing the catalog for another tool does not move it.
PINNED_LAB_FIGURES = "21c276fb65359d8ec6a68f14c0e4f235b96653334dc2b588c27df65a5d80f3ac"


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
            # nmap's listed mode scans the ports it is given, one attempt each at the least.
            assert prof.data["estimate"]["requests_at_least"][mode] == "ports" and argv[argv.index("-p") + 1] == "{inputs.ports}"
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
JWT_LIVE = candidate(3, "identity", "jwt_tool", prof="live") | {"exec_sha256": EXEC}
JWT_OFFLINE = candidate(3, "identity", "jwt_tool", prof="offline")
ZAP_ACTIVE = candidate(4, "web", "zap", prof="active")
ZAP_BASELINE = candidate(4, "web", "zap", prof="baseline")
TSHARK = candidate(5, "capture", "tshark")
# A replay as the harness asks for it, with the work it repeats in replay_of; a candidate in a plan carries none.
FINDING = "F-0123456789abcdef01234567"
REPLAY_OF_ACTIVE = candidate(6, "web", "replay", {"finding": FINDING, "port": 3000}, "request") | {
    "exec_sha256": EXEC,
    "replay_of": {"finding": FINDING, "tool": "zap", "profile": "active", "request_sha256": "5" * 64},
}
REPLAY_OF_BASELINE = REPLAY_OF_ACTIVE | {"replay_of": REPLAY_OF_ACTIVE["replay_of"] | {"profile": "baseline"}}
ACTIVE_ENTRY = {"lane": "web", "tool": "zap", "profile": "active", "target": TARGET, "exec_sha256": EXEC, "expires": END}
REPLAY_ENTRY = {"lane": "web", "tool": "replay", "profile": "request", "target": TARGET, "exec_sha256": EXEC, "expires": END}


def approval_of(c, **scope_fields):
    sc = doc_with([], **scope_fields)["recorded"]["scope"]
    return estimate._approval(c, sc, estimate.yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"]["tools"])


@pytest.mark.parametrize(
    "c, fields, basis, why",
    [
        (NMAP, {}, "none", "recon class runs without asking"),
        (ZAP_BASELINE, {}, "none", "scan class runs without asking"),
        (JWT_OFFLINE, {}, "none", "analyze class runs without asking"),
        (JWT_LIVE, {}, "signature", "never-auto effects the scope does not lift: credential_use"),
        (JWT_LIVE, {"autonomy": {"level": "autonomous"}}, "signature", "credential_use"),
        (JWT_LIVE, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}}, "autonomous", "autonomy level is autonomous"),
        (JWT_LIVE, {"autonomy": {"level": "ask", "allow_never_auto": ["credential_use"]}}, "signature", "exploit class under autonomy level ask"),
        (JWT_LIVE, {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}}, "signature", "exploit class under autonomy level standing"),
        (
            JWT_LIVE,
            {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]},
            "standing",
            "a standing approval in the signed scope",
        ),
        (
            JWT_LIVE,
            {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "offline", "target": TARGET, "exec_sha256": EXEC, "expires": END}]},
            "signature",
            "exploit class under autonomy level standing",
        ),
        (
            JWT_LIVE,
            {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": "other.lab.test", "exec_sha256": EXEC, "expires": END}]},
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
        # The gate names a standing approval before the autonomous level.
        (
            JWT_LIVE,
            {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]},
            "standing",
            "a standing approval in the signed scope",
        ),
        # An address with a zone is an entry the gate cannot read, so it matches nothing.
        (TSHARK, {"capture": ["fe80::1%eth0"]}, "refused", "capture needs a segment"),
        (
            JWT_LIVE,
            {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": "fe80::1%eth0", "exec_sha256": EXEC, "expires": END}]},
            "signature",
            "exploit class under autonomy level standing",
        ),
        (TSHARK, {}, "refused", "capture needs a segment listed under capture"),
        (TSHARK, {"capture": [TARGET]}, "signature", "capture class under autonomy level ask"),
        # A range holds an address target; the gate never looks a name up in `resolved` for a segment.
        (candidate(5, "capture", "tshark", target="172.18.0.2"), {"capture": ["172.18.0.0/16"]}, "signature", "capture class under autonomy level ask"),
        (TSHARK, {"capture": ["172.18.0.0/16"], "resolved": {TARGET: ["172.18.0.2"]}}, "refused", "capture needs a segment"),
        (TSHARK, {"capture": [TARGET], "autonomy": {"level": "autonomous"}}, "autonomous", "autonomous"),
        (candidate(6, "scout", "nmap", prof="top100"), {}, "refused", "the catalog gives this candidate no class"),
        (candidate(6, "web", "zap", prof="nosuch"), {}, "refused", "the catalog gives this candidate no class"),
        (candidate(6, "web", "nosuch"), {}, "refused", "the catalog does not let lane web run nosuch"),
        (candidate(6, "scout", "dnsx"), {}, "refused", "the catalog does not let lane scout run dnsx (status proposed)"),
        (candidate(6, "web", "nmap", {"port_profile": "top100"}), {}, "refused", "the catalog does not let lane web run nmap"),
        (TSHARK, {"capture": ["bücher.example"]}, "refused", "capture needs a segment"),
        (
            JWT_LIVE,
            {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": "bücher.example", "exec_sha256": EXEC, "expires": END}]},
            "signature",
            "exploit class under autonomy level standing",
        ),
    ],
)
def test_each_candidate_gets_the_approval_basis_the_gate_would_give(c, fields, basis, why):
    got = approval_of(c, **fields)
    assert got["basis"] == basis and why in got["why"]


def test_standing_approvals_that_are_not_mappings_are_ignored():
    assert approval_of(JWT_LIVE, autonomy={"level": "standing", "allow_never_auto": ["credential_use"]}, standing_approvals=["identity/jwt_tool"])["basis"] == "signature"


# Slice 3.4/6: as in the gate, a standing entry covers a candidate only for the exec_sha256 it names and its subject kind.
def test_a_standing_entry_counts_only_for_its_exec_sha256_and_subject_kind():
    level = {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}}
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


# Slice 3.4/7: as in the gate, an entry covers nothing without an expires it can read that is no later than the window's end.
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
    level = {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}}
    entry = {"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}
    assert approval_of(JWT_LIVE, **level, standing_approvals=[entry])["basis"] == "standing"
    changed = entry | {k: v for k, v in fields.items() if k == "expires"}
    window = {k: v for k, v in fields.items() if k == "window"}
    assert approval_of(JWT_LIVE, **level, **window, standing_approvals=[changed])["basis"] == "signature"
    assert approval_of(JWT_LIVE, **level, standing_approvals=[{k: v for k, v in entry.items() if k != "expires"}])["basis"] == "signature"


def test_a_standing_entry_up_to_the_window_end_names_itself_and_the_estimate_reads_no_clock():
    level = {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}}
    entry = {"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC}
    # The window's end in another offset, and a time before it, both count.
    for expires in ("2028-01-01T00:59:59+01:00", "2027-06-30T00:00:00Z", "2027-12-31T23:59:58.999Z"):
        assert approval_of(JWT_LIVE, **level, standing_approvals=[entry | {"expires": expires}])["basis"] == "standing"
    # An entry whose own expires has passed still reads as standing: the estimate runs no clock, and the gate refuses it when it runs.
    assert approval_of(JWT_LIVE, **level, standing_approvals=[entry | {"expires": "2026-10-20T00:00:00Z"}])["basis"] == "standing"


@needs_opa
def test_the_estimate_reads_a_time_as_the_gate_does():
    # The gate's time.parse_rfc3339_ns is Go's time.Parse: an offset up to 24 hours and 60 minutes, nanoseconds in a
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
        [*opa.argv(), "eval", "--format", "json", "--stdin-input", "{s: time.parse_rfc3339_ns(s) | some s in input}"],
        input=json.dumps(stamps), capture_output=True, text=True, check=True, env={},
    )
    read = json.loads(ran.stdout)["result"][0]["expressions"][0]["value"]
    assert {s: estimate._instant(s) for s in stamps} == {s: read.get(s) for s in stamps}
    assert 6 <= len(read) < len(stamps)


@pytest.mark.parametrize(
    "c, fields",
    [
        (JWT_LIVE, {}),
        (JWT_LIVE, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}}),
        (JWT_LIVE, {"autonomy": {"level": "autonomous"}}),
        (JWT_LIVE, {"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]}),
        (JWT_LIVE, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": END}]}),
        (JWT_OFFLINE, {}),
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
        (TSHARK, {"capture": ["172.18.0.0/16"], "resolved": {TARGET: ["172.18.0.2"]}, "autonomy": {"level": "autonomous"}}),
        (candidate(6, "scout", "dnsx"), {}),
        (candidate(6, "web", "nmap", {"port_profile": "top100"}), {}),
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
    # The daemon the signed scope plans for the candidate's lane, as the planner's preflight names it.
    call["daemon"] = daemons.planned_role(c["lane"], verified)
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


def fake_profile(root, lane, tool, catalog_profile=None):
    """A runnable profile for a catalog tool that has none yet, so the estimate can be shown its class."""
    name = f"{tool}.{catalog_profile}.yaml" if catalog_profile else f"{tool}.yaml"
    data = {
        "tool": tool, "lane": lane, "class": "exploit", "seccomp": "zap-active", "binary": f"/usr/bin/{tool}", "image": f"example/{tool}@sha256:{'a' * 64}",
        "inputs": {"mode": {"type": "enum", "values": ["one"], "default": "one"}}, "mode_input": "mode",
        "argv_by_profile": {"one": [tool, "{resolved_ip}"]}, "forbidden_flags": [], "timeout_seconds": 60,
        "estimate": {"requests_at_least": {"one": 10}},
    } | ({"catalog_profile": catalog_profile} if catalog_profile else {})
    (root / "profiles" / lane).mkdir(parents=True, exist_ok=True)
    (root / "profiles" / lane / name).write_text(yaml.safe_dump(data))


def test_approvals_needed_are_listed_once_for_the_batch(tmp_path):
    root = a_repo(tmp_path)
    fake_profile(root, "identity", "jwt_tool", "live")
    fake_profile(root, "capture", "tshark")
    est = estimate.summarize(doc_with([NMAP, JWT_LIVE, TSHARK], capture=[TARGET]), workers=2, root=root)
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
        estimate.summarize(doc_with([JWT_LIVE]))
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
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 1000, "listed": "ports"}, "guess": 1}}, "profile needs an estimate mapping"),
        ({"estimate": {}}, "exactly one of requests_at_least"),
        ({"estimate": {"requests_at_least": {"top100": 1, "top1000": 1, "listed": "ports"}, "requests_at_most": "port_profile"}}, "exactly one of requests_at_least"),
        ({"estimate": {"requests_at_least": {"top100": 100}}}, "for each mode in ['listed', 'top100', 'top1000']"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 0, "listed": "ports"}}}, "a whole number of at least 1"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": True, "listed": "ports"}}}, "a whole number of at least 1"),
        ({"estimate": {"requests_at_least": [100, 1000]}}, "a whole number of at least 1"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 1000, "listed": "ports"}, "bytes_out_per_request_max": 10}}, "needs requests_at_most"),
        ({"estimate": {"requests_at_most": "port_profile"}}, "must name an int input"),
        ({"estimate": {"requests_at_most": "nosuch"}}, "must name an int input"),
        ({"estimate": {"requests_at_most": ["port_profile"]}}, "must name an int input"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 1000, "listed": "ports"}, "more_when": " "}}, "more_when must be text"),
        ({"estimate": {"requests_at_least": {"top100": 100, "top1000": 1000, "listed": "ports"}, "more_when": 3}}, "more_when must be text"),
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
