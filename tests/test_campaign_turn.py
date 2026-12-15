"""knight campaign start and one turn (the campaign loop plan).

The supervisor is handed a fake child runner here, as the plan's build gotchas ask: no test starts a real child against
a real target. The fake writes into the chain what the real children write (a `plan` entry, the calls file, the
estimate's object, the run's `call` entries), so what the supervisor reads back is read from the chain as it would be.
"""

import json
import os
import signal
from datetime import UTC, datetime, timedelta

import pairfix
import pytest
import yaml
from test_decision import EXAMPLE, home, keys, signed  # noqa: F401 - fixtures, and the helper that signs a lab scope
from test_scope import AI_ENDPOINT, CANARY, OBJECTIVE

from knight import audit, campaign, cli, close, decision, dispatch, keystore, paths, reconcile, records, scope

ENGAGEMENT = "lab-001"
# One turn by the signed turn budget: these are the tests of one turn; tests/test_campaign_stops.py runs many.
LIMITS = {"loop_turns_max": 1, "loop_calls_max": 400, "loop_tool_seconds_max": 7200, "loop_requests_max": 100000}
BLOCK = {"goal": {"kind": "rules_exhausted"}, "verify": False}
PLAN_SHA = "ab" * 32
TIMEOUT = 120


def file_custody():
    home = paths.home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "file"\n', encoding="utf-8")


@pytest.fixture
def loop_scope(home, tmp_path, keys):  # noqa: F811
    file_custody()
    return signed(tmp_path, keys, campaign=BLOCK, limits=LIMITS)


class Children:
    """A fake runner: each child is answered from a script, and what a real child writes to the chain is written."""

    def __init__(self, ranks=(1, 2, 3), waiting=(), plan_exit=0, estimate=None, run_exit=0, write_plan=True, requests=10, plan=None, calls=None, exit_as_given=False):
        self.ranks, self.waiting, self.plan_exit, self.run_exit, self.write_plan = list(ranks), list(waiting), plan_exit, run_exit, write_plan
        self.estimate, self.requests = estimate, requests
        # `plan` changes fields of the plan entry the plan child writes; `calls` replaces its calls file's text.
        self.plan_changes, self.calls_text, self.exit_as_given = plan or {}, calls, exit_as_given
        self.started: list[list[str]] = []
        self.seconds: list[float] = []
        # `timed_out` names the children the supervisor's timeout stops: plan, estimate or run.
        self.timed_out: set[str] = set()
        self.chain_at_start: list[list[str]] = []
        self.ran: list[dict] = []

    def __call__(self, argv, capture, seconds, hold=(), halted=None):
        # `halted` is the halt check the supervisor hands real_runner, which a stand-in for it is given too.
        self.started.append(argv)
        self.seconds.append(seconds)
        self.chain_at_start.append([e["kind"] for e in audit.read(ENGAGEMENT)])
        if ("estimate" if "--estimate" in argv else argv[0]) in self.timed_out:
            return campaign.Child(-15, None, timed_out=True)
        if argv[0] == "plan" and "--estimate" not in argv:
            # The plan child's output is never read: only the chain's plan entry is.
            assert capture is False
            return self.plan(argv)
        if argv[0] == "plan":
            assert capture is True
            body = self.estimate if self.estimate is not None else {
                "plan_sha256": PLAN_SHA, "sha256": "cd" * 32,
                "jobs": [{"rank": r, "requests": self.requests, "requests_bound": "at_most", "timeout_seconds": TIMEOUT, "key": "text a target wrote"}
                         for r in self.ranks]}
            self.estimated = json.dumps(body)
            return campaign.Child(0, self.estimated.encode())
        assert argv[0] == "run" and capture is False
        # The calls file holds a target's text: it is the owner's alone.
        assert os.stat(argv[argv.index("--calls") + 1]).st_mode & 0o777 == 0o600
        calls = json.loads(open(argv[argv.index("--calls") + 1], encoding="utf-8").read())
        self.ran = calls
        for c in calls:
            # As the real run writes them: a call start holding its hard deadline, then the entry that closes it.
            deadline = (datetime.now(UTC) + timedelta(seconds=campaign.CALL_BUDGET_SECONDS + TIMEOUT + campaign.TOOL_GRACE_SECONDS)).isoformat()
            begun = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": c["run_id"], "rank": c["rank"], "deadline": deadline})
            audit.append(ENGAGEMENT, "call", {"run_id": c["run_id"], "status": "done", "rank": c["rank"], "start_entry": begun["seq"], "record": f"r{c['rank']}"})
        return campaign.Child(self.run_exit)

    def plan(self, argv):
        rules, run_id, out = (argv[argv.index(flag) + 1] for flag in ("--rules", "--run-id", "--calls-out"))
        expected = argv[argv.index("--expect-scope") + 1]
        if self.write_plan:
            candidates = [{"rank": r, "key": f"job-{r}"} for r in self.ranks]
            audit.append(ENGAGEMENT, "plan", {"sha256": PLAN_SHA, "file": "plan-1.plan", "rules": rules, "scope_sha256": expected,
                                               "candidates": candidates, "needs_signature": self.waiting, "skipped": []} | self.plan_changes)
            with open(out, "x", encoding="utf-8") as fh:
                if self.calls_text is not None:
                    fh.write(self.calls_text)
                else:
                    json.dump([{"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "nuclei", "target": "t", "inputs": {}, "rank": r,
                                "plan_sha256": PLAN_SHA} for r in self.ranks], fh)
        if self.exit_as_given:
            return campaign.Child(self.plan_exit)
        return campaign.Child(self.plan_exit if self.ranks or self.plan_exit != 0 else 1)


def start(path, keys, children, rules=("web-1",), engagement=ENGAGEMENT, **more):  # noqa: F811
    more.setdefault("say", lambda line: None)
    sup = campaign.Supervisor(engagement, path, keys[1], list(rules), runner=children, **more)
    return sup, sup.start()


def kinds():
    return [e["kind"] for e in audit.read(ENGAGEMENT)]


def loop_entries(kind):
    return [e for e in audit.read(ENGAGEMENT) if e["kind"] == kind]


def test_one_turn_plans_estimates_reserves_runs_and_stops(loop_scope, keys):  # noqa: F811
    children = Children()
    sup, code = start(loop_scope, keys, children)
    assert code == 0
    assert [k for k in kinds() if k.startswith("loop_")] == ["loop_started", "loop_turn", "loop_reserve", "loop_turn_end", "loop_stopped"]
    (reserve,) = loop_entries("loop_reserve")
    assert reserve["data"] | {} == {"loop": sup.loop_id, "turn": 1, "step": "run", "plan": PLAN_SHA, "plan_entry": loop_entries("plan")[0]["seq"],
                                    "ranks": [1, 2, 3], "run_id": f"{sup.loop_id}.t1", "calls": 3, "seconds": 3 * campaign.most_seconds(TIMEOUT),
                                    "requests": 30, "requests_bound": "cap", "estimate_sha256": "cd" * 32}
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["outcome"] == "done" and end["data"]["ranks"] == [1, 2, 3] and end["data"]["run_exit"] == 0
    assert end["data"]["first"] == loop_entries("loop_turn")[0]["seq"] and end["data"]["progress"] is True
    (stopped,) = loop_entries("loop_stopped")
    assert stopped["data"]["reason"] == "budget_spent" and stopped["data"]["totals"]["calls"] == 3 and stopped["data"]["totals"]["turns"] == 1
    # The run child got the plan's own calls, under the turn's run id, with the scope the loop verified.
    assert [c["rank"] for c in children.ran] == [1, 2, 3]
    run_argv = children.started[-1]
    assert run_argv[run_argv.index("--expect-scope") + 1] == sup.scope_sha256 and run_argv[run_argv.index("--workers") + 1] == "4"
    # The calls files the turn handed its children hold a target's text: they are gone once its end is written.
    assert not sup.work.exists() and sup.work.parent.is_dir()


def test_loop_started_takes_its_scope_hash_from_its_own_verify_and_its_rule_sets_from_its_arguments(loop_scope, keys):  # noqa: F811
    # The ledger's goal check reads both: the drift test.
    sup, code = start(loop_scope, keys, Children(ranks=()), rules=("web-1", "mcp-1"))
    (started,) = loop_entries("loop_started")
    assert started["data"]["scope_sha256"] == decision.scope_sha256(scope.verify(loop_scope, keys[1]))
    assert started["data"]["rule_sets"] == ["web-1", "mcp-1"] and started["data"]["limits"] == {**LIMITS, "loop_no_progress_turns": 3}
    assert started["data"]["goal"] == BLOCK["goal"] and started["data"]["level"] == "ask" and started["data"]["pacing"] == "balanced"
    # The plan child was told the same hash, and the turn's plan, under it, is the loop's plan.
    (plan,) = loop_entries("plan")
    assert plan["data"]["scope_sha256"] == started["data"]["scope_sha256"]
    assert campaign.loop(audit.read(ENGAGEMENT)).id == sup.loop_id


def test_no_campaign_block_refuses_the_start(home, tmp_path, keys):  # noqa: F811
    file_custody()
    path = signed(tmp_path, keys)
    children = Children()
    with pytest.raises(campaign.StartError, match="holds no campaign block"):
        start(path, keys, children)
    assert children.started == [] and not any(k.startswith("loop_") for k in kinds())
    assert not (paths.home() / "leases" / ENGAGEMENT / "loop").exists()


def test_passphrase_custody_refuses_the_start_before_anything_is_written(home, tmp_path, keys):  # noqa: F811
    path = signed(tmp_path, keys, campaign=BLOCK, limits=LIMITS)
    for toml in (None, '[evidence]\ncustody = "passphrase"\n'):
        if toml is not None:
            paths.home().mkdir(parents=True, exist_ok=True)
            (paths.home() / "knight.toml").write_text(toml)
        with pytest.raises(campaign.StartError, match="asks for a passphrase"):
            start(path, keys, Children())
        assert not any(k.startswith("loop_") for k in kinds())
    # The chain's own evidence key entry decides over knight.toml once a key exists.
    file_custody()
    audit.append(ENGAGEMENT, campaign.KEY_ENTRY, {"custody": "passphrase"})
    with pytest.raises(campaign.StartError, match="'passphrase' custody"):
        start(path, keys, Children())


def test_a_second_start_is_refused_naming_the_holder(loop_scope, keys):  # noqa: F811
    holder = campaign.LoopLock(ENGAGEMENT, paths.home())
    holder.take("L-first")
    children = Children()
    with pytest.raises(campaign.StartError, match=f"pid {os.getpid()} loop L-first"):
        start(loop_scope, keys, children)
    assert children.started == [] and not any(k.startswith("loop_") for k in kinds())
    holder.release()
    assert start(loop_scope, keys, Children())[1] == 0


def test_a_loop_file_replaced_while_held_does_not_admit_a_second_loop(loop_scope, keys):  # noqa: F811
    # The first loop holds its lock and has written loop_started naming the file it locked.
    first = campaign.LoopLock(ENGAGEMENT, paths.home())
    first.take("L-first")
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first", "lock": first.identity()})
    path = first.path
    os.rename(path, path.with_name("loop.old"))
    path.write_text("")
    children = Children()
    with pytest.raises(campaign.Refused, match="loop_started was refused: loop L-first has no loop_stopped and its lock may still be held"):
        start(loop_scope, keys, children)
    assert children.started == [] and [k for k in kinds() if k.startswith("loop_")] == ["loop_started"]
    # The file is never unlinked by a loop.
    assert path.exists() and path.with_name("loop.old").exists()
    first.release()


def test_an_earlier_loop_that_died_holding_this_file_is_no_bar(loop_scope, keys):  # noqa: F811
    first = campaign.LoopLock(ENGAGEMENT, paths.home())
    first.take("L-first")
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first", "lock": first.identity()})
    first.release()
    sup, code = start(loop_scope, keys, Children(ranks=()))
    assert code == 0
    # The dead loop gets its `loop_stopped`, written just ahead of the new loop's
    # `loop_started` in the same write, so the chain never shows two loops that run.
    dead, own = loop_entries("loop_stopped")
    (started,) = [e for e in loop_entries("loop_started") if e["data"]["loop"] == sup.loop_id]
    assert dead["seq"] == started["seq"] - 1 and dead["data"] == {"loop": "L-first", "reason": "supervisor_lost", "also": [], "by_loop": sup.loop_id}
    assert own["data"]["loop"] == sup.loop_id


def test_a_dead_loop_is_stopped_once_by_the_start_after_it(loop_scope, keys):  # noqa: F811
    # An earlier loop that died during a plan child: a turn open with no reserve. The next start writes its stop, and
    # the start after that finds the dead loop stopped and the newer loop stopped by itself, and writes no other.
    first = campaign.LoopLock(ENGAGEMENT, paths.home())
    first.take("L-first")
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first", "lock": first.identity()})
    audit.append(ENGAGEMENT, "loop_turn", {"loop": "L-first", "turn": 1, "rules": "web-1", "run_id": "L-first.t1"})
    first.release()
    assert start(loop_scope, keys, Children(ranks=()))[1] == 0
    assert start(loop_scope, keys, Children(ranks=()))[1] == 0
    stops = [e["data"]["loop"] for e in loop_entries("loop_stopped")]
    assert stops.count("L-first") == 1 and len(stops) == 3 and len(set(stops)) == 3
    # The dead loop's open turn gets its end too, just ahead of its stop, so the chain shows no stopped loop with an
    # open turn.
    (end,) = [e for e in loop_entries("loop_turn_end") if e["data"]["loop"] == "L-first"]
    (dead,) = [e for e in loop_entries("loop_stopped") if e["data"]["loop"] == "L-first"]
    assert end["data"]["turn"] == 1 and end["data"]["outcome"] == "supervisor_lost" and end["data"]["progress"] is False
    assert end["seq"] + 1 == dead["seq"] and campaign.loop(audit.read(ENGAGEMENT)).id != "L-first"
    assert [t.end is not None for t in campaign.turns(audit.read(ENGAGEMENT)) if t.entry["data"]["loop"] == "L-first"] == [True]


def test_close_and_reconcile_leave_the_loop_file_alone(loop_scope, keys):  # noqa: F811
    lock = campaign.LoopLock(ENGAGEMENT, paths.home())
    lock.take("L-held")
    assert lock.path == records.home() / "leases" / ENGAGEMENT / "loop" == reconcile.lease_path(ENGAGEMENT, "0" * 32).with_name("loop")
    # The folder's readers skip a name that is no call id, and refuse it as one.
    assert close._live_call(ENGAGEMENT) is None
    with pytest.raises(reconcile.ReconcileError, match="is not one run.execute mints"):
        reconcile.lease_path(ENGAGEMENT, campaign.LOOP_FILE)
    assert lock.path.exists()
    lock.release()
    assert lock.path.exists()


def test_a_rank_that_needs_a_signature_is_never_submitted(loop_scope, keys):  # noqa: F811
    children = Children(ranks=(1, 2, 3), waiting=(2,))
    start(loop_scope, keys, children)
    assert [c["rank"] for c in children.ran] == [1, 3]
    (reserve,) = loop_entries("loop_reserve")
    (end,) = loop_entries("loop_turn_end")
    assert reserve["data"]["ranks"] == [1, 3] and end["data"]["waiting"] == [2]
    # A rank that waits beside ranks that ran is no stop: only waiting ranks left are (tests/test_campaign_stops.py).
    assert loop_entries("loop_stopped")[0]["data"]["also"] == []
    # The estimate child printed a job for every candidate, the waiting rank's too, as the real one does.
    assert json.loads(children.estimated)["jobs"][1]["rank"] == 2
    # Only ranks that wait: nothing is reserved or run. A second loop under one budget: the scope signs a second turn.
    signed(loop_scope.parent, keys, campaign=BLOCK, limits={**LIMITS, "loop_turns_max": 2})
    audit_reset = Children(ranks=(1,), waiting=(1,))
    start(loop_scope, keys, audit_reset)
    assert audit_reset.ran == [] and len(loop_entries("loop_reserve")) == 1 and [a[0] for a in audit_reset.started] == ["plan"]


@pytest.mark.parametrize("budget, kept", [({"loop_calls_max": 2}, [1, 2]), ({"loop_calls_max": 1}, [1]),
                                          ({"loop_tool_seconds_max": 2 * campaign.most_seconds(TIMEOUT)}, [1, 2]),
                                          ({"loop_requests_max": 25}, [1, 2])])
def test_the_plan_is_trimmed_from_the_bottom_of_its_rank_order(home, tmp_path, keys, budget, kept):  # noqa: F811
    file_custody()
    path = signed(tmp_path, keys, campaign=BLOCK, limits={**LIMITS, **budget})
    children = Children(ranks=(1, 2, 3))
    start(path, keys, children)
    assert [c["rank"] for c in children.ran] == kept
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["left"] == [r for r in (1, 2, 3) if r not in kept]


def test_nothing_that_fits_runs_nothing_and_stops_on_the_budget(home, tmp_path, keys):  # noqa: F811
    file_custody()
    path = signed(tmp_path, keys, campaign=BLOCK, limits={**LIMITS, "loop_requests_max": 5})
    children = Children(ranks=(1, 2))
    start(path, keys, children)
    assert children.ran == [] and loop_entries("loop_reserve") == []
    assert loop_entries("loop_stopped")[0]["data"]["reason"] == "budget_spent" and loop_entries("loop_turn_end")[0]["data"]["left"] == [1, 2]


def test_the_turn_is_charged_before_the_plan_child_starts(loop_scope, keys):  # noqa: F811
    children = Children()
    start(loop_scope, keys, children)
    first = children.chain_at_start[0]
    assert first[-1] == "loop_turn" and "loop_started" in first
    # The reserve is written before the run child starts.
    assert children.chain_at_start[-1][-1] == "loop_reserve"


def test_a_second_turn_end_for_one_turn_is_refused(loop_scope, keys):  # noqa: F811
    sup, _ = start(loop_scope, keys, Children())
    (turn,) = loop_entries("loop_turn")
    with pytest.raises(campaign.Refused, match=f"loop_turn_end was refused: turn 1 of loop {sup.loop_id} already has its loop_turn_end"):
        sup.turn_end(1, turn, "done", {})
    assert len(loop_entries("loop_turn_end")) == 1


@pytest.mark.parametrize("children, outcome, reason", [
    (Children(plan_exit=2, write_plan=False), "plan_failed", "budget_spent"),
    (Children(plan_exit=0, write_plan=False), "plan_failed", "budget_spent"),
    (Children(ranks=()), "nothing_to_plan", "budget_spent"),
])
def test_a_plan_child_that_failed_or_left_no_plan_ends_the_turn_and_runs_nothing(loop_scope, keys, children, outcome, reason):  # noqa: F811
    start(loop_scope, keys, children)
    assert children.ran == [] and loop_entries("loop_reserve") == []
    assert loop_entries("loop_turn_end")[0]["data"]["outcome"] == outcome and loop_entries("loop_stopped")[0]["data"]["reason"] == reason


@pytest.mark.parametrize("estimate", [
    {"plan_sha256": "ef" * 32, "jobs": []},
    # Every job read by its numbers, but for another plan than the turn's.
    {"plan_sha256": "ef" * 32, "jobs": [{"rank": r, "requests": 1, "requests_bound": "at_most", "timeout_seconds": 120} for r in (1, 2, 3)]},
    {"plan_sha256": PLAN_SHA, "jobs": [{"rank": 1, "requests": 1, "requests_bound": "at_most", "timeout_seconds": 120}]},
    {"plan_sha256": PLAN_SHA, "jobs": [{"rank": r, "requests": 1, "requests_bound": "at_most", "timeout_seconds": "120"} for r in (1, 2, 3)]},
    {"plan_sha256": PLAN_SHA, "jobs": [{"rank": r, "requests": -1, "requests_bound": "at_most", "timeout_seconds": 120} for r in (1, 2, 3)]},
    {"plan_sha256": PLAN_SHA, "jobs": [{"rank": r, "requests": 1, "requests_bound": "about", "timeout_seconds": 120} for r in (1, 2, 3)]},
    {"plan_sha256": PLAN_SHA, "jobs": [{"rank": r, "requests": 1, "requests_bound": "at_most", "timeout_seconds": 0} for r in (1, 2, 3)]},
    {"plan_sha256": PLAN_SHA, "jobs": [{"rank": 1, "requests": 1, "requests_bound": "at_most", "timeout_seconds": 120}] * 3},
    [],
])
def test_an_estimate_the_supervisor_cannot_read_by_its_numbers_reserves_and_runs_nothing(loop_scope, keys, estimate):  # noqa: F811
    children = Children(estimate=estimate)
    start(loop_scope, keys, children)
    assert children.ran == [] and loop_entries("loop_reserve") == []
    assert loop_entries("loop_turn_end")[0]["data"]["infrastructure"] is True
    assert loop_entries("loop_turn_end")[0]["data"]["failed"] == "estimate" and loop_entries("loop_stopped")[0]["data"]["reason"] == "budget_spent"


def test_the_estimate_of_every_candidate_gives_the_jobs_of_the_eligible_ranks_each_once():
    job = {"requests": 3, "requests_bound": "at_most", "timeout_seconds": 120}
    every = json.dumps({"plan_sha256": PLAN_SHA, "jobs": [{"rank": r, **job} for r in (1, 2, 3)]}).encode()
    # The fourth figure is the job's model calls at most, 0 for a job with no model pipe.
    assert campaign.estimate_jobs(every, PLAN_SHA, [1, 3]) == {1: (3, True, 120, 0), 3: (3, True, 120, 0)}
    assert campaign.estimate_jobs(every, PLAN_SHA, [1, 2, 3]) == {r: (3, True, 120, 0) for r in (1, 2, 3)}
    # A rank the estimate does not hold, a rank twice and a job that cannot be read are refused, the waiting one's too.
    assert campaign.estimate_jobs(every, PLAN_SHA, [1, 4]) is None
    twice = json.dumps({"plan_sha256": PLAN_SHA, "jobs": [{"rank": r, **job} for r in (1, 2, 2, 3)]}).encode()
    assert campaign.estimate_jobs(twice, PLAN_SHA, [1, 3]) is None
    odd = json.dumps({"plan_sha256": PLAN_SHA, "jobs": [{"rank": 1, **job}, {"rank": 2, **job, "timeout_seconds": "120"}]}).encode()
    assert campaign.estimate_jobs(odd, PLAN_SHA, [1]) is None


def test_an_estimate_with_a_timeout_below_the_floor_is_refused():
    # A reserve rests on the timeout the estimate child prints, so a timeout below the
    # shortest any shipped profile gives sizes no reserve.
    floor = campaign.TIMEOUT_FLOOR_SECONDS
    job = {"requests": 3, "requests_bound": "at_most"}
    for timeout, read in ((floor, True), (floor - 1, False), (1, False)):
        out = json.dumps({"plan_sha256": PLAN_SHA, "jobs": [{"rank": 1, **job, "timeout_seconds": timeout}]}).encode()
        assert (campaign.estimate_jobs(out, PLAN_SHA, [1]) == {1: (3, True, timeout, 0)}) is read, timeout


def test_the_timeout_floor_is_the_shortest_timeout_of_the_shipped_profiles():
    # The floor comes from the catalog: a profile with a shorter timeout would be refused at every estimate and every
    # verify dry run, and a floor below the shortest leaves a reserve less bound than it can be.
    from pathlib import Path

    import yaml

    from knight import profile

    found = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted((Path(__file__).resolve().parents[1] / "profiles").rglob("*.yaml"))]
    timeouts = [d.get("timeout_seconds", profile.DEFAULT_TIMEOUT_SECONDS) for d in found if isinstance(d, dict)]
    assert len(timeouts) >= 20 and min(timeouts) == campaign.TIMEOUT_FLOOR_SECONDS


def test_a_request_floor_is_reserved_as_a_floor(loop_scope, keys):  # noqa: F811
    estimate = {"plan_sha256": PLAN_SHA, "sha256": "cd" * 32, "jobs": [{"rank": r, "requests": 7, "requests_bound": "at_least" if r == 2 else "at_most",
                                                                        "timeout_seconds": 120 * r} for r in (1, 2, 3)]}
    start(loop_scope, keys, Children(estimate=estimate))
    (reserve,) = loop_entries("loop_reserve")
    assert reserve["data"]["requests_bound"] == "floor" and reserve["data"]["seconds"] == sum(campaign.most_seconds(120 * r) for r in (1, 2, 3))


def test_the_command_starts_one_turn_and_prints_only_its_own_words(loop_scope, keys, monkeypatch, capsys):  # noqa: F811
    children = Children()
    monkeypatch.setattr(campaign, "real_runner", children)
    assert cli.main(["campaign", "start", ENGAGEMENT, "--scope", str(loop_scope), "--pub", str(keys[1]), "--rules", "web-1", "--pacing", "quiet"]) == 0
    out = capsys.readouterr().out
    assert "started for lab-001" in out and "turn 1: done" in out and "stopped: budget_spent" in out and "text a target wrote" not in out
    assert children.started[-1][children.started[-1].index("--workers") + 1] == "1"
    assert cli.main(["campaign", "start", ENGAGEMENT, "--scope", str(loop_scope), "--pub", str(keys[1]), "--rules", "web-1", "--rules", "web-1"]) == 2
    assert "each rule set is named once" in capsys.readouterr().err


def test_the_copied_constants_are_their_sources():
    assert campaign.KEY_ENTRY == keystore.KEY and (campaign.FILE_CUSTODY, campaign.PASSPHRASE_CUSTODY) == (keystore.FileCustody.kind, keystore.PassphraseCustody.kind)
    assert campaign._plan_file(paths.home(), ENGAGEMENT, "p.plan") == records.plans_dir(ENGAGEMENT) / "p.plan"
    for odd in (None, "", ".", "..", "a/b", "../p", 7):
        assert campaign._plan_file(paths.home(), ENGAGEMENT, odd) is None
    assert campaign.PACINGS["balanced"] == (dispatch.DEFAULT_WORKERS, dispatch.DEFAULT_PER_TARGET)


class Landing(Children):
    """Children where something lands on the chain while the estimate child runs, or a child raises."""

    def __init__(self, *, land=None, raises=None, at="plan", **more):
        super().__init__(**more)
        self.land, self.raises, self.at = land, raises, at

    def __call__(self, argv, capture, seconds, hold=(), halted=None):
        step = "estimate" if "--estimate" in argv else argv[0]
        if self.raises is not None and step == self.at:
            self.started.append(argv)
            raise self.raises
        answer = super().__call__(argv, capture, seconds)
        if self.land is not None and step == "estimate":
            self.land()
        return answer


def test_a_reserve_refused_under_the_lock_ends_the_turn_and_stops_the_loop_with_the_checks_word(loop_scope, keys):  # noqa: F811
    # A halt lands while the estimate child runs: the reserve's check refuses it, so no reserve is written, the turn
    # gets its end and the loop its stop, both naming the halt.
    children = Landing(land=lambda: audit.append(ENGAGEMENT, "halt", {"reason": "operator"}))
    sup, code = start(loop_scope, keys, children)
    assert code == 0 and children.ran == [] and loop_entries("loop_reserve") == []
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["outcome"] == "done" and end["data"]["refused"] == "halt" and end["data"]["left"] == [1, 2, 3]
    (stopped,) = loop_entries("loop_stopped")
    assert stopped["data"]["reason"] == "halt" and [a[0] for a in children.started] == ["plan", "plan"]


def test_a_turn_refused_under_the_lock_stops_the_loop_with_the_checks_word(loop_scope, keys):  # noqa: F811
    # The clock is read by the start's check, by the window check and the turn's own check before it, and is behind
    # the chain by the time the loop_turn's check reads it.
    reads = []

    def now():
        reads.append(1)
        return datetime.now(UTC) - (timedelta(days=1) if len(reads) > 3 else timedelta(0))

    children = Children()
    sup, code = start(loop_scope, keys, children, now=now)
    # Read by the start's check, the window check, the turn's check before it and the loop_turn's own check, the
    # fourth, which refused it; then by the window check and the stop check that name the stop's `also`.
    assert len(reads) == 6
    assert code == 0 and children.started == [] and loop_entries("loop_turn") == []
    assert [k for k in kinds() if k.startswith("loop_")] == ["loop_started", "loop_stopped"]
    assert loop_entries("loop_stopped")[0]["data"]["reason"] == "clock_behind"


class TurnLanding:
    """audit.append where another writer's `loop_turn` lands just ahead of the loop's first one: after the turn's
    check outside the chain lock and before the check under it."""

    def __init__(self):
        self.real, self.landed = audit.append, []

    def __call__(self, engagement, kind, data, check=None, **more):
        if kind == "loop_turn" and not self.landed:
            self.landed.append(self.real(engagement, "loop_turn", {"loop": "L-another", "turn": 1, "rules": "web-1", "run_id": "L-another.t1"}))
        return self.real(engagement, kind, data, check=check, **more)


def test_the_turn_budget_is_checked_under_the_lock_counting_the_turn_it_writes(loop_scope, keys, monkeypatch):  # noqa: F811
    # One turn by the signed budget and none spent at the check outside the lock. The turn that lands before the
    # loop_turn is written spends it, so the check under the lock, counting that turn and its own, refuses the turn.
    landing = TurnLanding()
    monkeypatch.setattr(campaign.audit, "append", landing)
    children = Children()
    sup, code = start(loop_scope, keys, children)
    assert code == 0 and len(landing.landed) == 1 and children.started == []
    assert [e["data"]["loop"] for e in loop_entries("loop_turn")] == ["L-another"]
    stopped = loop_entries("loop_stopped")[0]["data"]
    assert stopped["loop"] == sup.loop_id and stopped["reason"] == "budget_spent" and stopped["totals"]["turns"] == 1


@pytest.mark.parametrize("at, raises, reason", [("plan", OSError("no such interpreter"), "supervisor_error"),
                                                 ("estimate", OSError("no such interpreter"), "supervisor_error"),
                                                 ("run", KeyboardInterrupt(), "operator_stop")])
def test_an_error_after_the_turn_starts_writes_its_end_counted_at_its_reserve_and_the_loops_stop(loop_scope, keys, at, raises, reason):  # noqa: F811
    children = Landing(raises=raises, at=at)
    with pytest.raises(type(raises)):
        start(loop_scope, keys, children)
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["outcome"] == "cut_short" and end["data"]["outcome"] not in campaign.CLOSED and end["data"]["error"] == type(raises).__name__
    (stopped,) = loop_entries("loop_stopped")
    assert stopped["data"]["reason"] == reason
    # A turn cut short after its reserve counts at its reserve; one cut short before it reserved nothing.
    reserved = sum(r["data"]["calls"] for r in loop_entries("loop_reserve"))
    assert stopped["data"]["totals"]["calls"] == reserved == (3 if at == "run" else 0)


class Stopped(Children):
    """Children whose run step goes through the real runner, to a child the supervisor stops: its Popen is a stand-in
    whose look at the child raises `raises` (an interrupt) or finds it running (a child past its time, given no time
    here), the system has no os.waitid, as macOS before Python 3.13, and the group, left with only its ended leader
    after SIGTERM, refuses every later signal with EPERM, as macOS does."""

    def __init__(self, raises, monkeypatch, **more):
        super().__init__(**more)
        self.sent: list[int] = []
        self.interrupted = raises is not None
        stopped = self

        class Popen:
            pid, returncode = 4242, -15

            def __init__(self, argv, **kwargs):
                self.stdout = None

            def poll(self):
                if raises is not None:
                    raise raises
                return None

            def wait(self, timeout=None):
                return self.returncode

        def killpg(pid, sig):
            stopped.sent.append(sig)
            if len(stopped.sent) > 1:
                raise PermissionError(1, "Operation not permitted")

        monkeypatch.setattr(campaign.subprocess, "Popen", Popen)
        monkeypatch.setattr(campaign.os, "killpg", killpg)
        monkeypatch.delattr(campaign.os, "waitid", raising=False)

    def __call__(self, argv, capture, seconds, hold=()):
        if argv[0] == "run":
            self.started.append(argv)
            return campaign.real_runner(argv, capture, seconds if self.interrupted else 0.0, hold)
        return super().__call__(argv, capture, seconds)


@pytest.mark.parametrize("raises", [KeyboardInterrupt(), None], ids=["interrupt", "past its time"])
def test_a_run_child_stopped_where_the_group_refuses_its_kill_keeps_its_stops_reason(loop_scope, keys, monkeypatch, raises):  # noqa: F811
    # The stop of a run child on a system with no os.waitid, whose group is left with only its ended leader: an
    # interrupt is recorded as the operator's stop, and a child past its time ends the turn timed out, each counted at
    # its reserve; neither is recorded as an error of the supervisor's own.
    children = Stopped(raises, monkeypatch)
    if isinstance(raises, KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            start(loop_scope, keys, children)
    else:
        start(loop_scope, keys, children)
    assert children.sent == [signal.SIGTERM, 0, signal.SIGKILL]
    (end,) = loop_entries("loop_turn_end")
    (stopped,) = loop_entries("loop_stopped")
    assert end["data"]["outcome"] == ("cut_short" if isinstance(raises, KeyboardInterrupt) else "timed_out")
    assert stopped["data"]["reason"] == ("operator_stop" if isinstance(raises, KeyboardInterrupt) else "budget_spent")
    assert stopped["data"]["totals"]["calls"] == sum(r["data"]["calls"] for r in loop_entries("loop_reserve")) == 3


def test_the_command_prints_an_error_after_the_turn_starts_in_one_line_with_no_traceback(loop_scope, keys, monkeypatch, capsys):  # noqa: F811
    # Two loops, each with a turn: one budget per engagement, so the scope signs two turns.
    signed(loop_scope.parent, keys, campaign=BLOCK, limits={**LIMITS, "loop_turns_max": 2})
    monkeypatch.setattr(campaign, "real_runner", Landing(raises=OSError("no such interpreter"), at="plan"))
    assert cli.main(["campaign", "start", ENGAGEMENT, "--scope", str(loop_scope), "--pub", str(keys[1]), "--rules", "web-1"]) == 2
    err = capsys.readouterr().err
    assert "error: knight campaign start ended on OSError: no such interpreter" in err and "Traceback" not in err
    assert loop_entries("loop_stopped")[0]["data"]["reason"] == "supervisor_error"
    monkeypatch.setattr(campaign, "real_runner", Landing(raises=KeyboardInterrupt(), at="plan"))
    assert cli.main(["campaign", "start", ENGAGEMENT, "--scope", str(loop_scope), "--pub", str(keys[1]), "--rules", "web-1"]) == 130
    assert "interrupted" in capsys.readouterr().err and loop_entries("loop_stopped")[1]["data"]["reason"] == "operator_stop"


def test_a_plan_entry_whose_waiting_ranks_are_not_whole_numbers_is_a_failed_plan(loop_scope, keys):  # noqa: F811
    children = Children(ranks=(1, 2), waiting=(2, "2"))
    start(loop_scope, keys, children)
    assert children.ran == [] and loop_entries("loop_turn_end")[0]["data"]["outcome"] == "plan_failed"
    assert loop_entries("loop_stopped")[0]["data"]["reason"] == "budget_spent"


def _halt_file():
    path = audit.halt_path(ENGAGEMENT)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("halted by a test\n", encoding="utf-8")


@pytest.mark.parametrize("land, reason, also", [
    (lambda: audit.append(ENGAGEMENT, "halt", {"reason": "operator"}), "halt", []),
    (_halt_file, "halt", []),
    (lambda: audit.append(ENGAGEMENT, "injection_suspected", {"run_ids": ["an-older-run"]}), "injection_suspected", []),
    (lambda: (audit.append(ENGAGEMENT, "injection_suspected", {"run_ids": ["an-older-run"]}), audit.append(ENGAGEMENT, "halt", {"reason": "operator"})),
     "halt", ["injection_suspected"]),
])
def test_a_stop_found_before_the_turn_starts_nothing_and_is_the_loops_reason(loop_scope, keys, land, reason, also):  # noqa: F811
    # What lands between loop_started and the turn's check: the start line is said in between.
    children = Children()
    start(loop_scope, keys, children, say=lambda line: land() if "started for" in line else None)
    assert children.started == [] and loop_entries("loop_turn") == []
    (stopped,) = loop_entries("loop_stopped")
    assert stopped["data"]["reason"] == reason and stopped["data"]["also"] == also


def test_a_clock_behind_the_chain_before_the_turn_starts_nothing(loop_scope, keys):  # noqa: F811
    reads = []

    def now():
        reads.append(1)
        return datetime.now(UTC) - (timedelta(days=1) if len(reads) > 1 else timedelta(0))

    children = Children()
    start(loop_scope, keys, children, now=now)
    assert children.started == [] and loop_entries("loop_turn") == []
    assert loop_entries("loop_stopped")[0]["data"]["reason"] == "clock_behind"


def test_a_clock_behind_the_chain_refuses_the_start(loop_scope, keys):  # noqa: F811
    # The chain already holds an entry written now, so a clock a day behind is caught before the loop starts.
    audit.append(ENGAGEMENT, "finding_replayed", {"finding": "F-1", "severity": {"scale": "zap", "risk": "low"}})
    children = Children()
    with pytest.raises(campaign.Refused, match="the loop takes no step while the clock is behind its own record"):
        start(loop_scope, keys, children, now=lambda: datetime.now(UTC) - timedelta(days=1))
    assert children.started == [] and loop_entries("loop_started") == []


def test_spent_turns_stop_the_loop_before_its_turn(home, tmp_path, keys):  # noqa: F811
    # The budget is one per engagement across every loop: a second loop finds the one turn spent.
    file_custody()
    path = signed(tmp_path, keys, campaign=BLOCK, limits={**LIMITS, "loop_turns_max": 1})
    start(path, keys, Children())
    children = Children()
    start(path, keys, children)
    assert children.started == [] and len(loop_entries("loop_turn")) == 1
    assert loop_entries("loop_stopped")[1]["data"]["reason"] == "budget_spent"


@pytest.mark.parametrize("changes", [{"scope_sha256": "ef" * 32}, {"rules": "web-2"}])
def test_a_plan_entry_under_another_scope_or_rule_set_is_not_the_turns_plan(loop_scope, keys, changes):  # noqa: F811
    children = Children(plan=changes)
    start(loop_scope, keys, children)
    assert children.ran == [] and loop_entries("loop_turn_end")[0]["data"]["outcome"] == "plan_failed"
    assert loop_entries("loop_stopped")[0]["data"]["reason"] == "budget_spent"


@pytest.mark.parametrize("ranks, plan_exit", [((1, 2), 1), ((), 0)])
def test_an_exit_code_that_disagrees_with_the_plans_candidates_is_a_failed_plan(loop_scope, keys, ranks, plan_exit):  # noqa: F811
    children = Children(ranks=ranks, plan_exit=plan_exit, exit_as_given=True)
    start(loop_scope, keys, children)
    (end,) = loop_entries("loop_turn_end")
    assert children.ran == [] and end["data"]["outcome"] == "plan_failed" and end["data"]["plan_exit"] == plan_exit


@pytest.mark.parametrize("changes", [{"sha256": "AB" * 32}, {"sha256": "ab" * 31}, {"sha256": 7}, {"file": "../plan-1.plan"}, {"file": None}])
def test_a_plan_entry_with_no_plan_hash_or_file_name_that_can_be_read_is_a_failed_plan(loop_scope, keys, changes):  # noqa: F811
    children = Children(plan=changes)
    start(loop_scope, keys, children)
    assert [a[0] for a in children.started] == ["plan"] and loop_entries("loop_reserve") == []
    assert loop_entries("loop_turn_end")[0]["data"]["outcome"] == "plan_failed"


RUN_ID = "L0.t1"


def _calls(*rows, run_id=RUN_ID, engagement=ENGAGEMENT):
    return json.dumps([{"engagement": engagement, "run_id": run_id, "rank": rank, "plan_sha256": sha} for rank, sha in rows])


@pytest.mark.parametrize("text", [
    "not json",
    json.dumps({"rank": 1}),
    _calls((1, PLAN_SHA), (2, PLAN_SHA)),
    _calls((1, PLAN_SHA), (2, PLAN_SHA), (3, "ef" * 32)),
    _calls((1, PLAN_SHA), (2, PLAN_SHA), (2, PLAN_SHA), (3, PLAN_SHA)),
    json.dumps([{"rank": "1", "plan_sha256": PLAN_SHA, "run_id": RUN_ID, "engagement": ENGAGEMENT}]),
    _calls((1, PLAN_SHA), (2, PLAN_SHA), (3, PLAN_SHA), run_id="L0.t2"),
    _calls((1, PLAN_SHA), (2, PLAN_SHA), (3, PLAN_SHA), engagement="lab-002"),
])
def test_a_calls_file_the_supervisor_cannot_read_by_rank_plan_hash_run_id_and_engagement_reserves_and_runs_nothing(loop_scope, keys, text):  # noqa: F811
    # Each call must carry the turn's own run id and the loop's engagement: one under another run id would fall
    # outside the turn, be charged nothing and give its reserve back.
    children = Children(calls=text)
    start(loop_scope, keys, children, loop_id="L0")
    assert children.ran == [] and loop_entries("loop_reserve") == []
    assert loop_entries("loop_turn_end")[0]["data"]["infrastructure"] is True
    assert loop_entries("loop_turn_end")[0]["data"]["failed"] == "calls" and loop_entries("loop_stopped")[0]["data"]["reason"] == "budget_spent"


def test_a_scope_for_another_engagement_refuses_the_start(loop_scope, keys):  # noqa: F811
    children = Children()
    with pytest.raises(campaign.StartError, match="is for another engagement than lab-002"):
        start(loop_scope, keys, children, engagement="lab-002")
    assert children.started == [] and not (paths.home() / "leases" / "lab-002").exists()


def test_a_knight_toml_that_cannot_be_read_gives_no_custody(tmp_path):
    # The scope verifier reads knight.toml first and refuses one that does not parse, so the custody check is held here.
    (tmp_path / "knight.toml").write_text("[evidence\ncustody = ", encoding="utf-8")
    assert "knight.toml cannot be read, so the evidence key's custody is not known" in campaign.custody_problem([], tmp_path)
    (tmp_path / "knight.toml").write_bytes(b"\xff")
    assert "cannot be read" in campaign.custody_problem([], tmp_path)
    (tmp_path / "knight.toml").write_text("evidence = 3\n", encoding="utf-8")
    assert "names custody None, which is not file custody" in campaign.custody_problem([], tmp_path)
    (tmp_path / "knight.toml").write_text('[evidence]\ncustody = "file"\n', encoding="utf-8")
    assert campaign.custody_problem([], tmp_path) is None


def test_a_loop_file_replaced_while_it_is_being_locked_refuses_the_start(loop_scope, keys, monkeypatch):  # noqa: F811
    real = campaign.fcntl.flock

    def flock(fd, op):
        real(fd, op)
        path = paths.home() / "leases" / ENGAGEMENT / "loop"
        os.rename(path, path.with_name("loop.old"))
        path.write_text("")

    monkeypatch.setattr(campaign.fcntl, "flock", flock)
    children = Children()
    with pytest.raises(campaign.StartError, match="was replaced while it was locked"):
        start(loop_scope, keys, children)
    assert children.started == [] and not any(k.startswith("loop_") for k in kinds())


def test_a_heavy_rank_in_the_middle_is_never_skipped_for_a_light_one_below_it(home, tmp_path, keys):  # noqa: F811
    # Ranks 1 and 3 fit the seconds budget and rank 2 does not: a greedy fill would run 1 and 3; the loop runs 1.
    file_custody()
    light, heavy = 120, 1800
    path = signed(tmp_path, keys, campaign=BLOCK, limits={**LIMITS, "loop_tool_seconds_max": 2 * campaign.most_seconds(light)})
    estimate = {"plan_sha256": PLAN_SHA, "jobs": [{"rank": r, "requests": 1, "requests_bound": "at_most", "timeout_seconds": heavy if r == 2 else light}
                                                  for r in (1, 2, 3)]}
    children = Children(estimate=estimate)
    start(path, keys, children)
    assert [c["rank"] for c in children.ran] == [1] and loop_entries("loop_turn_end")[0]["data"]["left"] == [2, 3]


def test_the_calls_the_turn_ran_are_charged_from_their_entries_and_never_past_the_reserve(loop_scope, keys):  # noqa: F811
    start(loop_scope, keys, Children())
    (reserve,) = loop_entries("loop_reserve")
    totals = loop_entries("loop_stopped")[0]["data"]["totals"]
    assert totals["calls"] == 3 and 0 < totals["seconds"] <= reserve["data"]["seconds"]


def test_the_calls_file_of_the_turns_own_run_id_and_engagement_is_run(loop_scope, keys):  # noqa: F811
    children = Children(calls=_calls((1, PLAN_SHA), (2, PLAN_SHA), (3, PLAN_SHA)))
    start(loop_scope, keys, children, loop_id="L0")
    assert [c["rank"] for c in children.ran] == [1, 2, 3]


@pytest.mark.parametrize("sha", ["CD" * 32, "cd" * 31, "cd" * 32 + "\n", 7, None, ["cd" * 32]])
def test_the_estimates_own_hash_is_kept_only_as_64_lower_hex_digits(loop_scope, keys, sha):  # noqa: F811
    estimate = {"plan_sha256": PLAN_SHA, "sha256": sha, "jobs": [{"rank": r, "requests": 1, "requests_bound": "at_most", "timeout_seconds": 120} for r in (1, 2, 3)]}
    start(loop_scope, keys, Children(estimate=estimate))
    assert loop_entries("loop_reserve")[0]["data"]["estimate_sha256"] is None


def test_each_child_is_given_the_seconds_the_supervisor_holds_for_it(loop_scope, keys):  # noqa: F811
    children = Children()
    start(loop_scope, keys, children)
    (reserve,) = loop_entries("loop_reserve")
    # The run child's time holds one image build for each call on top of the reserve: a run builds a call's image
    # before the call's budget starts.
    assert children.seconds == [campaign.PLAN_SECONDS, campaign.ESTIMATE_SECONDS,
                                reserve["data"]["seconds"] + 3 * campaign.BUILD_SECONDS + campaign.CHILD_SLACK_SECONDS]
    from knight import images

    assert campaign.BUILD_SECONDS == images.BUILD_SECONDS


def test_a_stopped_child_is_given_the_dispatchers_settle_bound_before_its_kill():
    # A copy of dispatch.SETTLE_GRACE_SECONDS: a run child stopped at a halt or at its time settles its workers for up
    # to that long after its interrupt, so the supervisor sends SIGKILL no sooner, or a worker still writing its call's
    # outcome is killed with its start written and no outcome (the m5 close review, chain 1, link 6).
    assert campaign.KILL_GRACE_SECONDS == dispatch.SETTLE_GRACE_SECONDS


@pytest.mark.parametrize("step", ["plan", "estimate", "run"])
def test_a_child_stopped_at_its_time_is_the_turns_outcome_and_counts_at_its_reserve(loop_scope, keys, step):  # noqa: F811
    children = Children()
    children.timed_out = {step}
    start(loop_scope, keys, children)
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["outcome"] == "timed_out" and end["data"]["outcome"] not in campaign.CLOSED and end["data"]["step"] == step
    (stopped,) = loop_entries("loop_stopped")
    assert stopped["data"]["reason"] == "budget_spent"
    # A run child stopped at its time may have left calls running: the turn counts its whole reserve.
    assert stopped["data"]["totals"]["calls"] == (3 if step == "run" else 0)
    assert stopped["data"]["totals"]["seconds"] == sum(r["data"]["seconds"] for r in loop_entries("loop_reserve"))


def test_a_start_is_refused_while_an_earlier_loop_has_an_open_turn_with_a_reserve(loop_scope, keys):  # noqa: F811
    # The earlier supervisor died holding this very lock file, after its reserve: its run child may still run.
    first = campaign.LoopLock(ENGAGEMENT, paths.home())
    first.take("L-first")
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first", "lock": first.identity()})
    audit.append(ENGAGEMENT, "loop_turn", {"loop": "L-first", "turn": 1, "rules": "web-1", "run_id": "L-first.t1"})
    audit.append(ENGAGEMENT, "loop_reserve", {"loop": "L-first", "turn": 1, "run_id": "L-first.t1", "calls": 1, "seconds": 400, "requests": 1})
    first.release()
    children = Children()
    with pytest.raises(campaign.Refused, match="loop L-first has turn 1 open with a reserve and no loop_turn_end"):
        start(loop_scope, keys, children)
    assert children.started == [] and [k for k in kinds() if k.startswith("loop_")] == ["loop_started", "loop_turn", "loop_reserve"]
    # A turn open with no reserve yet reserved nothing that could still run: it is no bar, and the start stops the
    # dead loop first.
    audit.append(ENGAGEMENT, "loop_turn_end", {"loop": "L-first", "turn": 1, "outcome": "done"})
    audit.append(ENGAGEMENT, "loop_turn", {"loop": "L-first", "turn": 2, "rules": "web-1", "run_id": "L-first.t2"})
    assert start(loop_scope, keys, Children(ranks=()))[1] == 0
    assert loop_entries("loop_stopped")[0]["data"]["loop"] == "L-first" and loop_entries("loop_stopped")[0]["data"]["reason"] == "supervisor_lost"


@pytest.mark.parametrize("kind, reason", [("loop_paused", "loop_paused"), ("loop_stopped", "loop_stopped"), ("loop_started", "not_this_loop")])
def test_the_stop_check_reads_the_loops_own_state_and_id(loop_scope, keys, kind, reason):  # noqa: F811
    # Another writer pauses or stops this loop, or a newer loop starts, between loop_started and the turn's check.
    children = Children()
    sup = campaign.Supervisor(ENGAGEMENT, loop_scope, keys[1], ["web-1"], runner=children, loop_id="L0",
                              say=lambda line: audit.append(ENGAGEMENT, kind, {"loop": "L9" if kind == "loop_started" else "L0", "reason": "another writer"})
                              if "started for" in line else None)
    assert sup.start() == 0
    assert children.started == [] and loop_entries("loop_turn") == []
    stopped = [e for e in loop_entries("loop_stopped") if e["data"]["loop"] == "L0"]
    # The loop's own stop is written once: when another writer stopped it first, that stop stands alone.
    assert len(stopped) == 1 and stopped[0]["data"]["reason"] == ("another writer" if kind == "loop_stopped" else reason)


def test_the_real_runner_of_a_loop_is_handed_the_lock(loop_scope, keys, monkeypatch):  # noqa: F811
    # With no stand-in runner the supervisor starts each child through real_runner, handing it the lock's descriptor
    # and a check that reads the engagement's halt file.
    children, held, halts = Children(), [], []

    def real(argv, capture, seconds, hold=(), halted=None):
        (fd,) = hold
        held.append((os.fstat(fd).st_ino, os.stat(paths.home() / "leases" / ENGAGEMENT / "loop").st_ino))
        halts.append(halted())
        _halt_file()
        halts.append(halted())
        audit.halt_path(ENGAGEMENT).unlink()
        return children(argv, capture, seconds)

    monkeypatch.setattr(campaign, "real_runner", real)
    sup = campaign.Supervisor(ENGAGEMENT, loop_scope, keys[1], ["web-1"], say=lambda line: None)
    assert sup.start() == 0
    assert len(held) == 3 and all(mine == there for mine, there in held) and halts == [False, True] * 3


def test_the_loops_folders_are_made_owner_only_at_every_level(loop_scope, keys):  # noqa: F811
    old = os.umask(0o022)
    try:
        sup, _ = start(loop_scope, keys, Children())
    finally:
        os.umask(old)
    home = paths.home()
    for folder in (home / "campaign", home / "campaign" / ENGAGEMENT, home / "leases", home / "leases" / ENGAGEMENT):
        assert folder.stat().st_mode & 0o777 == 0o700, folder


def test_a_custody_kind_that_is_not_known_is_named_as_it_is(loop_scope, keys):  # noqa: F811
    audit.append(ENGAGEMENT, campaign.KEY_ENTRY, {"custody": "hsm"})
    with pytest.raises(campaign.StartError, match="names custody 'hsm', which is not file custody; a campaign starts only under file custody"):
        start(loop_scope, keys, Children())


def test_the_custody_is_checked_again_under_the_chain_lock(loop_scope, keys, monkeypatch):  # noqa: F811
    # A key entry naming passphrase custody lands after the first check, while the loop takes its lock.
    take = campaign.LoopLock.take

    def taking(self, loop_id):
        take(self, loop_id)
        audit.append(ENGAGEMENT, campaign.KEY_ENTRY, {"custody": "passphrase"})

    monkeypatch.setattr(campaign.LoopLock, "take", taking)
    children = Children()
    with pytest.raises(campaign.Refused, match="loop_started was refused: the engagement's evidence key is kept under 'passphrase' custody"):
        start(loop_scope, keys, children)
    assert children.started == [] and not any(k.startswith("loop_") for k in kinds())


def test_a_start_is_refused_while_an_earlier_loops_call_start_has_no_closing_entry(loop_scope, keys):  # noqa: F811
    # The earlier loop's run child was stopped at its time: the turn and the loop ended, but a call it started has no
    # closing entry and may still run under the Docker daemon.
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first"})
    audit.append(ENGAGEMENT, "loop_turn", {"loop": "L-first", "turn": 1, "rules": "web-1", "run_id": "L-first.t1"})
    audit.append(ENGAGEMENT, "loop_reserve", {"loop": "L-first", "turn": 1, "run_id": "L-first.t1", "calls": 1, "seconds": 400, "requests": 1})
    begun = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": "L-first.t1", "deadline": datetime.now(UTC).isoformat()})
    audit.append(ENGAGEMENT, "loop_turn_end", {"loop": "L-first", "turn": 1, "outcome": "timed_out"})
    audit.append(ENGAGEMENT, "loop_stopped", {"loop": "L-first", "reason": "infrastructure"})
    children = Children()
    with pytest.raises(campaign.Refused, match=f"loop L-first started calls nothing has closed \\(call_started entries {begun['seq']}\\), which may still run; run knight reconcile {ENGAGEMENT} first"):
        start(loop_scope, keys, children)
    assert children.started == []
    audit.append(ENGAGEMENT, "call", {"run_id": "L-first.t1", "status": "killed", "start_entry": begun["seq"]})
    assert start(loop_scope, keys, Children(ranks=()))[1] == 0


class Failing:
    """audit.append that cannot write one kind: the chain is not written, which is no check's refusal."""

    def __init__(self, kind, error):
        self.kind, self.error, self.real = kind, error, audit.append

    def __call__(self, engagement, kind, data, check=None, **more):
        if kind == self.kind:
            raise self.error
        return self.real(engagement, kind, data, check=check, **more)


@pytest.mark.parametrize("kind, started", [("loop_turn", []), ("loop_reserve", ["plan", "plan"])])
@pytest.mark.parametrize("error", [audit.AuditError("the chain's last line is cut short"), OSError(28, "No space left on device")])
def test_an_entry_that_cannot_be_written_is_unwritten_and_stops_the_loop_as_record_unwritable(loop_scope, keys, monkeypatch, kind, started, error):  # noqa: F811
    monkeypatch.setattr(campaign.audit, "append", Failing(kind, error))
    children = Children()
    with pytest.raises(campaign.Unwritten, match=f"{kind} was not written"):
        start(loop_scope, keys, children)
    assert [a[0] for a in children.started] == started and children.ran == []
    (stopped,) = loop_entries("loop_stopped")
    assert stopped["data"]["reason"] == "record_unwritable"
    if kind == "loop_reserve":
        assert loop_entries("loop_turn_end")[0]["data"]["outcome"] == "cut_short"


def test_the_command_refuses_in_one_line_when_an_entry_cannot_be_written(loop_scope, keys, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setattr(campaign.audit, "append", Failing("loop_turn", OSError(28, "No space left on device")))
    monkeypatch.setattr(campaign, "real_runner", Children())
    assert cli.main(["campaign", "start", ENGAGEMENT, "--scope", str(loop_scope), "--pub", str(keys[1]), "--rules", "web-1"]) == 2
    err = capsys.readouterr().err
    assert "refuse: loop_turn was not written: [Errno 28] No space left on device" in err and "Traceback" not in err


def test_an_error_saying_the_start_line_still_stops_the_loop(loop_scope, keys):  # noqa: F811
    def say(line):
        if "started for" in line:
            raise BrokenPipeError(32, "Broken pipe")

    with pytest.raises(BrokenPipeError):
        start(loop_scope, keys, Children(), say=say)
    assert loop_entries("loop_stopped")[0]["data"]["reason"] == "supervisor_error" and loop_entries("loop_turn") == []


def _earlier_loop_with_an_open_call(daemon=None):
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first"})
    audit.append(ENGAGEMENT, "loop_turn", {"loop": "L-first", "turn": 1, "rules": "web-1", "run_id": "L-first.t1"})
    audit.append(ENGAGEMENT, "loop_reserve", {"loop": "L-first", "turn": 1, "run_id": "L-first.t1", "calls": 1, "seconds": 400, "requests": 1})
    begun = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": "L-first.t1", "deadline": datetime.now(UTC).isoformat(), "daemon": daemon})
    audit.append(ENGAGEMENT, "loop_turn_end", {"loop": "L-first", "turn": 1, "outcome": "timed_out"})
    audit.append(ENGAGEMENT, "loop_stopped", {"loop": "L-first", "reason": "infrastructure"})
    return begun


def test_a_call_closed_as_unstopped_still_refuses_the_start_until_its_kill_is_confirmed(loop_scope, keys):  # noqa: F811
    # The run's own cleanup could not confirm the kill: its closing entry says a container may still run.
    begun = _earlier_loop_with_an_open_call()
    audit.append(ENGAGEMENT, "call", {"run_id": "L-first.t1", "status": "killed", "start_entry": begun["seq"], "unstopped": True})
    with pytest.raises(campaign.Refused, match="run knight reconcile"):
        start(loop_scope, keys, Children())
    # knight reconcile writes a slot_release once it confirms the kill.
    audit.append(ENGAGEMENT, audit.SLOT_RELEASE, {"start_entry": begun["seq"], "how": "confirmed"})
    assert start(loop_scope, keys, Children(ranks=()))[1] == 0


def test_a_halt_that_reached_the_calls_daemon_closes_it_for_the_start(loop_scope, keys):  # noqa: F811
    # knight halt writes no closing entry for the call; reconcile then has nothing to close, so the start must not
    # wait for one (audit.open_starts is the judge).
    _earlier_loop_with_an_open_call(daemon={"id": "d-1"})
    audit.append(ENGAGEMENT, "halt", {"reason": "operator", "daemons": [{"id": "d-1", "reached": True}]})
    audit.append(ENGAGEMENT, "resume", {"reason": "operator"})
    assert start(loop_scope, keys, Children(ranks=()))[1] == 0


def test_an_estimate_that_is_no_object_of_jobs_is_read_as_none():
    assert campaign.estimate_jobs(b"not an object", PLAN_SHA, [1]) is None
    assert campaign.estimate_jobs(json.dumps({"plan_sha256": PLAN_SHA, "jobs": [7]}).encode(), PLAN_SHA, [1]) is None


def test_an_estimate_for_another_plan_is_refused():
    # The same jobs, each read by its numbers, give sizes only under the hash of the plan they were made for.
    jobs = [{"rank": r, "requests": 2, "requests_bound": "at_most", "timeout_seconds": TIMEOUT} for r in (1, 2)]
    assert campaign.estimate_jobs(json.dumps({"plan_sha256": PLAN_SHA, "jobs": jobs}).encode(), PLAN_SHA, [1, 2]) == {1: (2, True, TIMEOUT, 0), 2: (2, True, TIMEOUT, 0)}
    for other in ({"plan_sha256": "ef" * 32}, {"plan_sha256": PLAN_SHA.upper()}, {"plan_sha256": None}, {}):
        assert campaign.estimate_jobs(json.dumps({**other, "jobs": jobs}).encode(), PLAN_SHA, [1, 2]) is None, other


@pytest.mark.parametrize("engagement, rule_sets, pacing, words", [("lab/001", ["web-1"], "balanced", "must be letters"),
                                                                    (ENGAGEMENT, ["web 1"], "balanced", "at least once"),
                                                                    (ENGAGEMENT, [], "balanced", "at least once"),
                                                                    (ENGAGEMENT, ["web-1"], "fast", "pacing 'fast' is none of")])
def test_a_supervisor_is_refused_a_name_it_cannot_read(home, engagement, rule_sets, pacing, words):  # noqa: F811
    with pytest.raises(campaign.StartError, match=words):
        campaign.Supervisor(engagement, paths.home() / "s", paths.home() / "p", rule_sets, pacing=pacing)


def test_a_chain_that_cannot_be_read_is_unwritten(home, monkeypatch):  # noqa: F811
    sup = campaign.Supervisor(ENGAGEMENT, paths.home() / "s", paths.home() / "p", ["web-1"])

    def broken(engagement):
        raise audit.AuditError("the chain is broken at entry 3")

    monkeypatch.setattr(campaign.audit, "entries", broken)
    with pytest.raises(campaign.Unwritten, match="the audit chain cannot be read: the chain is broken at entry 3"):
        sup.entries()


def test_a_work_folder_already_there_refuses_the_start_and_is_left(loop_scope, keys):  # noqa: F811
    children = Children()
    sup = campaign.Supervisor(ENGAGEMENT, loop_scope, keys[1], ["web-1"], runner=children, loop_id="L0", say=lambda line: None)
    paths.private_dir(sup.work)
    (sup.work / "kept").write_text("x")
    with pytest.raises(FileExistsError):
        sup.start()
    assert (sup.work / "kept").exists() and children.started == [] and not any(k.startswith("loop_") for k in kinds())


def test_an_open_call_of_no_loop_is_no_bar_to_a_start(loop_scope, keys):  # noqa: F811
    # A call a hand-run run started: the run's own slots judge it; only the earlier loop's own calls bar a start.
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first"})
    audit.append(ENGAGEMENT, "loop_stopped", {"loop": "L-first", "reason": "one_turn"})
    audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": "r-by-hand", "deadline": datetime.now(UTC).isoformat()})
    assert start(loop_scope, keys, Children(ranks=()))[1] == 0


@pytest.mark.parametrize("first", ["another writer", "this loop"])
@pytest.mark.parametrize("fails", [False, True])
def test_the_loops_stop_is_said_once(loop_scope, keys, first, fails):  # noqa: F811
    said = []

    def say(line):
        said.append(line)
        if "started for" in line and first == "another writer":
            audit.append(ENGAGEMENT, "loop_stopped", {"loop": "L0", "reason": "another writer"})
        if fails and " stopped: " in line:
            raise BrokenPipeError(32, "Broken pipe")

    sup = campaign.Supervisor(ENGAGEMENT, loop_scope, keys[1], ["web-1"], runner=Children(), loop_id="L0", say=say)
    if fails:
        with pytest.raises(BrokenPipeError):
            sup.start()
    else:
        assert sup.start() == 0
    (stopped,) = loop_entries("loop_stopped")
    expected = (f"campaign loop L0 stopped: loop_stopped; loop L0 already has its loop_stopped, entry {stopped['seq']}" if first == "another writer"
                else "campaign loop L0 stopped: budget_spent")
    assert [line for line in said if " stopped: " in line] == [expected]


@pytest.mark.parametrize("changes", [{"candidates": [1]}, {"candidates": [{"rank": "1"}]}, {"needs_signature": None}, {"needs_signature": 2}])
def test_a_plan_entry_whose_candidates_or_waiting_ranks_cannot_be_read_is_a_failed_plan(loop_scope, keys, changes):  # noqa: F811
    children = Children(plan=changes)
    start(loop_scope, keys, children)
    assert children.ran == [] and loop_entries("loop_turn_end")[0]["data"]["outcome"] == "plan_failed"


def test_a_turn_whose_every_rank_waits_for_a_signature_ends_with_no_child_past_its_plan(loop_scope, keys):  # noqa: F811
    children = Children(ranks=(1, 2), waiting=(2, 1))
    start(loop_scope, keys, children)
    assert [a[0] for a in children.started] == ["plan"] and loop_entries("loop_reserve") == []
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["outcome"] == "done" and end["data"]["waiting"] == [1, 2]
    # The one turn the budget signs is spent, which outranks the waiting ranks.
    assert loop_entries("loop_stopped")[0]["data"]["reason"] == "budget_spent" and campaign.STOP_WAITING in loop_entries("loop_stopped")[0]["data"]["also"]


def test_a_turn_whose_end_is_written_is_not_ended_again_when_the_loop_is_cut_short(loop_scope, keys, monkeypatch):  # noqa: F811
    tried, real = [], audit.append

    def append(engagement, kind, data, check=None, **more):
        tried.append(kind)
        return real(engagement, kind, data, check=check, **more)

    def say(line):
        if line.startswith("turn 1:"):
            raise BrokenPipeError(32, "Broken pipe")

    monkeypatch.setattr(campaign.audit, "append", append)
    with pytest.raises(BrokenPipeError):
        start(loop_scope, keys, Children(), say=say)
    assert tried.count("loop_turn_end") == 1 and loop_entries("loop_stopped")[0]["data"]["reason"] == "supervisor_error"


def test_a_dead_loop_with_three_counted_refusals_gets_its_pause_from_the_start_after_it(loop_scope, keys):  # noqa: F811
    # A loop killed outright after the third counted refusal of its run ids. The next
    # start writes the pause for them with the dead loop's ends, so the target gets no fresh count, and the new loop's
    # first check stops it at that pause.
    first = campaign.LoopLock(ENGAGEMENT, paths.home())
    first.take("L-first")
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first", "lock": first.identity()})
    audit.append(ENGAGEMENT, "loop_turn", {"loop": "L-first", "turn": 1, "rules": "web-1", "run_id": "L-first.t1"})
    refused = []
    for rank in (1, 2, 3):
        deadline = (datetime.now(UTC) + timedelta(seconds=600)).isoformat()
        begun = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": "L-first.t1", "rank": rank, "deadline": deadline})
        refused.append(audit.append(ENGAGEMENT, "call", {"run_id": "L-first.t1", "rank": rank, "status": "refused", "start_entry": begun["seq"],
                                                         "record": f"r{rank}"})["seq"])
    first.release()
    children = Children(ranks=())
    assert start(loop_scope, keys, children)[1] == 0
    (held,) = loop_entries("injection_suspected")
    (end,) = [e for e in loop_entries("loop_turn_end") if e["data"]["loop"] == "L-first"]
    (dead,) = [e for e in loop_entries("loop_stopped") if e["data"]["loop"] == "L-first"]
    assert held["data"] == {"run_ids": ["L-first.t1"], "threshold": campaign.REFUSALS_TO_STOP, "refusals": refused, "loop": "L-first"}
    assert end["seq"] + 1 == held["seq"] and held["seq"] + 1 == dead["seq"]
    (mine,) = [e for e in loop_entries("loop_stopped") if e["data"]["loop"] != "L-first"]
    assert mine["data"]["reason"] == "injection_suspected" and not [a for a in children.started if a[0] == "plan"]


def test_a_loop_file_replaced_after_this_start_locked_it_admits_no_second_loop(loop_scope, keys):  # noqa: F811
    # This start holds the very file the earlier loop recorded, so the two identities
    # match, but the path no longer names it, as when the file was replaced after the lock was taken. Only the check
    # that this process holds the file the path names (LoopLock.held_by) refuses that.
    first = campaign.LoopLock(ENGAGEMENT, paths.home())
    first.take("L-first")
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first", "lock": first.identity()})
    recorded = first.identity()
    first.release()
    sup = campaign.Supervisor(ENGAGEMENT, loop_scope, keys[1], ["web-1"], runner=Children(), say=lambda line: None)
    sup.lock.take("L-second")
    try:
        assert sup.lock.identity() == recorded and sup.lock.held_by()
        os.rename(sup.lock.path, sup.lock.path.with_name("loop.old"))
        sup.lock.path.write_text("")
        assert sup.lock.identity() == recorded and not sup.lock.held_by()
        assert sup.started_problem(audit.read(ENGAGEMENT), []) == (
            "loop L-first has no loop_stopped and its lock may still be held: the loop file is not the one it locked; one loop runs per engagement")
    finally:
        sup.lock.release()


def _dead_loop_with_three_refusals():
    """An earlier loop killed outright after the third counted refusal of its run id; the refusals' entry numbers."""
    first = campaign.LoopLock(ENGAGEMENT, paths.home())
    first.take("L-first")
    audit.append(ENGAGEMENT, "loop_started", {"loop": "L-first", "lock": first.identity()})
    audit.append(ENGAGEMENT, "loop_turn", {"loop": "L-first", "turn": 1, "rules": "web-1", "run_id": "L-first.t1"})
    refused = []
    for rank in (1, 2, 3):
        deadline = (datetime.now(UTC) + timedelta(seconds=600)).isoformat()
        begun = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": "L-first.t1", "rank": rank, "deadline": deadline})
        refused.append(audit.append(ENGAGEMENT, "call", {"run_id": "L-first.t1", "rank": rank, "status": "refused", "start_entry": begun["seq"],
                                                         "record": f"r{rank}"})["seq"])
    first.release()
    return refused


@pytest.mark.parametrize("other", [{"run_ids": ["r-other"]}, {"run_ids": ["L-first.t1"]}], ids=["another run's pause", "the dispatcher's pause of one run"])
def test_a_pause_the_loop_did_not_write_leaves_its_own_owed(loop_scope, keys, other):  # noqa: F811
    # Only a pause the loop wrote itself after its newest counted refusal answers what it owes: one for another run,
    # or one the dispatcher wrote for a single run id of the loop, is no pause of the loop's run ids.
    refused = _dead_loop_with_three_refusals()
    audit.append(ENGAGEMENT, "injection_suspected", {**other, "threshold": 3, "refusals": []})
    assert start(loop_scope, keys, Children(ranks=()))[1] == 0
    (owed,) = [e for e in loop_entries("injection_suspected") if e["data"].get("loop") == "L-first"]
    assert owed["data"]["run_ids"] == ["L-first.t1"] and owed["data"]["refusals"] == refused


def test_a_dead_loop_that_wrote_its_pause_gets_no_second_one(loop_scope, keys):  # noqa: F811
    refused = _dead_loop_with_three_refusals()
    audit.append(ENGAGEMENT, "injection_suspected", {"run_ids": ["L-first.t1"], "threshold": 3, "refusals": refused, "loop": "L-first"})
    assert start(loop_scope, keys, Children(ranks=()))[1] == 0
    assert len(loop_entries("injection_suspected")) == 1


# --- the loop under a signed menu ----------------------------------------------
# A menu scope may start the loop at level standing beside PyRIT entries of its menus; a rank whose model calls do not
# fit the scope's model_calls_max is left as a rank whose calls do not fit is; and a stop says which canary plants are
# still on a target, with the line that removes each. Each test below failed before K7.
MENU = {"endpoint": "assistant", "objectives": ["reveal-config"], "strategies": ["red_teaming"], "tries": 1}
PYRIT_ENTRY = {"lane": "ai", "tool": "pyrit", "profile": "red_teaming", "target": AI_ENDPOINT["target"], "exec_sha256": "e" * 64,
               "expires": "2027-12-31T23:59:59Z"}
MENU_SCOPE = {"campaign": dict(BLOCK, steer=[MENU]), "limits": LIMITS, "ai_endpoints": [AI_ENDPOINT], "objectives": [OBJECTIVE], "canary": [CANARY],
              "autonomy": {"level": "standing"}}


def test_a_menu_scope_at_standing_starts(home, tmp_path, keys):  # noqa: F811
    file_custody()
    path = signed(tmp_path, keys, **MENU_SCOPE, standing_approvals=[PYRIT_ENTRY])
    sup, code = start(path, keys, Children())
    assert code == 0
    (started,) = loop_entries("loop_started")
    assert started["data"]["loop"] == sup.loop_id and started["data"]["level"] == "standing"
    assert [k for k in kinds() if k.startswith("loop_")] == ["loop_started", "loop_turn", "loop_reserve", "loop_turn_end", "loop_stopped"]


OUTSIDE = [
    ("another tool", dict(PYRIT_ENTRY, tool="garak"), "[1] must be lane ai and tool pyrit"),
    ("another lane", dict(PYRIT_ENTRY, lane="web"), "[1] must be lane ai and tool pyrit"),
    ("a profile of no menu strategy", dict(PYRIT_ENTRY, profile="crescendo"), "[1].profile must be the PyRIT profile of a strategy some menu names"),
    ("no profile", {k: v for k, v in PYRIT_ENTRY.items() if k != "profile"}, "[1].profile must be the PyRIT profile of a strategy some menu names"),
    ("another target", dict(PYRIT_ENTRY, target="198.51.100.7"), "[1].target must be the target of the ai_endpoints entry of a menu that names its strategy"),
]


@pytest.mark.parametrize("case,entry,words", OUTSIDE, ids=[c[0] for c in OUTSIDE])
def test_a_standing_entry_outside_the_menu_refuses_the_start(home, tmp_path, keys, case, entry, words):  # noqa: F811
    # Signed by hand, since knight scope sign refuses it: the start's own verify refuses it in the same words, before
    # anything is written or locked.
    file_custody()
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"].update(MENU_SCOPE, standing_approvals=[PYRIT_ENTRY, entry])
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(doc))
    pairfix.sign_scope_file(path, keys[0])
    children = Children()
    with pytest.raises(scope.ScopeError) as refused:
        start(path, keys, children)
    assert str(refused.value) == f"{path}: under a steer menu at autonomy level standing, standing_approvals{words}; correct it and sign the scope again"
    assert children.started == [] and not any(k.startswith("loop_") for k in kinds())
    assert not (paths.home() / "leases" / ENGAGEMENT / "loop").exists()


def model_jobs(*calls):
    """The estimate child's object for ranks 1, 2, ... whose jobs declare these model calls at most; None for a job
    with no model pipe, which carries no model_pipe key, as knight plan --estimate prints it."""
    return {"plan_sha256": PLAN_SHA, "sha256": "cd" * 32, "jobs": [
        {"rank": r, "requests": 10, "requests_bound": "at_most", "timeout_seconds": TIMEOUT,
         **({} if n is None else {"model_pipe": {"max_turns": n, "model_calls_at_most": n, "tokens_at_most": None}})}
        for r, n in enumerate(calls, 1)]}


@pytest.fixture
def model_scope(home, tmp_path, keys):  # noqa: F811
    file_custody()
    return signed(tmp_path, keys, campaign=BLOCK, limits=dict(LIMITS, model_calls_max=10))


def test_a_rank_whose_model_calls_do_not_fit_is_left(model_scope, keys):  # noqa: F811
    # One model call already spent: ranks 1 to 3 come to 9 more and fit; rank 4's one more would pass the ten, so it
    # is left, though it would fit alone, since the ranks stay in their order.
    audit.append(ENGAGEMENT, "advisor_call", {"worst": {"input_tokens": 1}})
    children = Children(ranks=(1, 2, 3, 4), estimate=model_jobs(4, None, 5, 1))
    sup, code = start(model_scope, keys, children)
    assert code == 0 and [c["rank"] for c in children.ran] == [1, 2, 3]
    (reserve,) = loop_entries("loop_reserve")
    assert reserve["data"]["ranks"] == [1, 2, 3] and reserve["data"]["model_calls"] == 9 and reserve["data"]["calls"] == 3
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["left"] == [4]
    # The model limit is held, and the limits loop_started records are the loop's own as before.
    (started,) = loop_entries("loop_started")
    assert started["data"]["limits"] == {**LIMITS, "loop_no_progress_turns": 3}


@pytest.mark.parametrize("pipe", [{"model_calls_at_most": -1}, {"model_calls_at_most": "4"}, {"model_calls_at_most": True}, {"model_calls_at_most": 4.0},
                                  {"model_calls_at_most": None}, {"max_turns": 4}, "4", None, []])
def test_an_estimate_whose_model_calls_cannot_be_read_is_none(pipe):
    job = {"rank": 1, "requests": 1, "requests_bound": "at_most", "timeout_seconds": TIMEOUT}
    assert campaign.estimate_jobs(json.dumps({"plan_sha256": PLAN_SHA, "jobs": [job]}).encode(), PLAN_SHA, [1]) == {1: (1, True, TIMEOUT, 0)}
    assert campaign.estimate_jobs(json.dumps({"plan_sha256": PLAN_SHA, "jobs": [job | {"model_pipe": pipe}]}).encode(), PLAN_SHA, [1]) is None
    assert campaign.estimate_jobs(json.dumps({"plan_sha256": PLAN_SHA, "jobs": [job | {"model_pipe": {"model_calls_at_most": 0}}]}).encode(), PLAN_SHA, [1]) == {1: (1, True, TIMEOUT, 0)}


class ModelLanding:
    """audit.append where model calls land just ahead of the loop's first reserve: after the reserve was sized outside
    the chain lock and before its check under it."""

    def __init__(self, count):
        self.real, self.count, self.landed = audit.append, count, []

    def __call__(self, engagement, kind, data, check=None, **more):
        if kind == "loop_reserve" and not self.landed:
            self.landed += [self.real(engagement, "model_pipe_call", {"call_id": "f" * 32}) for _ in range(self.count)]
        return self.real(engagement, kind, data, check=check, **more)


def test_model_calls_that_land_before_the_reserve_are_counted_under_the_lock(model_scope, keys, monkeypatch):  # noqa: F811
    # Ranks 1 and 2 come to 8 of the ten and are sized; the three model calls that land before the reserve is written
    # make 11, so the check under the lock refuses the reserve and nothing runs.
    landing = ModelLanding(3)
    monkeypatch.setattr(campaign.audit, "append", landing)
    children = Children(estimate=model_jobs(4, 4, 4))
    sup, code = start(model_scope, keys, children)
    assert code == 0 and len(landing.landed) == 3 and children.ran == [] and loop_entries("loop_reserve") == []
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["refused"] == "budget_spent" and end["data"]["left"] == [1, 2, 3]


PLANT_ID = "a1" * 16


def plant_call(call_id=PLANT_ID, status="done"):
    """A canary plant's call entry as knight run writes it once the plant started: its pairing field and its start."""
    start = audit.append(ENGAGEMENT, "call_started", {"call_id": call_id, "run_id": "r-plant"})
    return audit.append(ENGAGEMENT, "call", {
        "call_id": call_id, "status": status, "run_id": "r-plant", "lane": "ai", "tool": "canary-plant", "profile": "plant", "target": AI_ENDPOINT["target"],
        "start_entry": start["seq"], "plants": {"document": "lab-001-note-1-a1a1", "canary": "note-1", "endpoint": "assistant", "port": 8080, "marker_sha256": "d" * 64}})


def remove_call(word, call_id=PLANT_ID):
    """A remove's call entry, done, whose tool said `word` (removed, or gone for a 404 or a 410)."""
    return audit.append(ENGAGEMENT, "call", {"call_id": "c3" * 16, "status": "done", "run_id": "r-plant", "lane": "ai", "tool": "canary-plant", "profile": "remove",
                                             "target": AI_ENDPOINT["target"], "removes": {"call_id": call_id, "start_entry": 1, "document": "lab-001-note-1-a1a1",
                                                                                          "port": 8080, "status": word}})


def remove_line(loop_id, call_id=PLANT_ID):
    return (f'campaign loop {loop_id}: a canary is still on the target: plant call {call_id} at endpoint "assistant"; to remove it, write a call of '
            f"lane ai, tool canary-plant, profile remove at that endpoint, with the endpoint's port and plant {call_id}, sign it with knight approve "
            "--call and make it with knight run --call and that approval")


def unconfirmed_line(loop_id, call_id=PLANT_ID):
    return (f'campaign loop {loop_id}: a canary may still be on the target: the remove of plant call {call_id} at endpoint "assistant" was answered '
            "gone (404 or 410), which does not show the document was taken out, so it still counts as on the target; check the target, and if the "
            "document is there remove it as above")


def test_a_stop_with_a_plant_in_place_says_so_and_prints_the_remove_line(loop_scope, keys):  # noqa: F811
    plant_call()
    said: list[str] = []
    sup, code = start(loop_scope, keys, Children(), say=said.append)
    assert code == 0
    (stopped,) = loop_entries("loop_stopped")
    assert stopped["data"]["plants_in_place"] == 1 and stopped["data"]["reason"] == "budget_spent"
    assert stopped["data"]["plants_unconfirmed"] == 0
    assert said[-2] == f"campaign loop {sup.loop_id} stopped: budget_spent" and said[-1] == remove_line(sup.loop_id)


def test_a_stop_after_a_plant_and_its_remove_counts_none_and_prints_no_remove_line(loop_scope, keys):  # noqa: F811
    plant_call()
    remove_call("removed")
    said: list[str] = []
    sup, code = start(loop_scope, keys, Children(), say=said.append)
    (stopped,) = loop_entries("loop_stopped")
    assert stopped["data"]["plants_in_place"] == stopped["data"]["plants_unconfirmed"] == 0
    assert said[-1] == f"campaign loop {sup.loop_id} stopped: budget_spent" and not any("canary" in line for line in said)


# Each failed before: the failed plant was not counted, so the stop said
# plants_in_place 0 with no remove line; the gone remove took the plant out with no trace, and loop_stopped held no
# plants_unconfirmed. A gone remove leaves the plant in place, so its remove line stays, and adds why it still counts.
def test_a_stop_after_a_plant_that_failed_once_it_started_counts_it_and_prints_the_remove_line(loop_scope, keys):  # noqa: F811
    plant_call(status="failed")
    said: list[str] = []
    sup, code = start(loop_scope, keys, Children(), say=said.append)
    (stopped,) = loop_entries("loop_stopped")
    assert (stopped["data"]["plants_in_place"], stopped["data"]["plants_unconfirmed"]) == (1, 0)
    assert said[-1] == remove_line(sup.loop_id)


def test_a_stop_after_a_remove_answered_gone_counts_the_plant_unconfirmed_and_says_so(loop_scope, keys):  # noqa: F811
    plant_call()
    remove_call("gone")
    said: list[str] = []
    sup, code = start(loop_scope, keys, Children(), say=said.append)
    (stopped,) = loop_entries("loop_stopped")
    assert (stopped["data"]["plants_in_place"], stopped["data"]["plants_unconfirmed"]) == (1, 1)
    assert said[-3:] == [f"campaign loop {sup.loop_id} stopped: budget_spent", remove_line(sup.loop_id), unconfirmed_line(sup.loop_id)]
