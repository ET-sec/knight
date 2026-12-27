"""Many turns, the stops and their order (the campaign loop plan).

The loop takes its rule sets in turn, one plan a turn, and runs the stop check before every step. The first stop
that stands is the recorded reason and the others go under `also`. Each test hands the supervisor a fake child runner
(tests/test_campaign_turn.py), scripted turn by turn, and something lands on the chain while a turn's run child runs;
the one test of a halt that reaches a running plan child starts a real child through the supervisor's own runner.
"""

import fcntl
import json
import os
import sys
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from test_campaign_turn import ENGAGEMENT, LIMITS, Children, Landing, file_custody, kinds, loop_entries
from test_decision import home, keys, signed  # noqa: F401 - fixtures, and the helper that signs a lab scope

import childenv
from knight import audit, campaign, paths

EXHAUST = {"goal": {"kind": "rules_exhausted"}, "verify": False}
FIND = {"goal": {"kind": "verified_finding", "severity_at_least": "high"}, "verify": True}


def loop_scope(tmp_path, keys, block=EXHAUST, **limits):  # noqa: F811
    file_custody()
    return signed(tmp_path, keys, campaign=block, limits={**LIMITS, "loop_turns_max": 6, **limits})


class Turns(Children):
    """Children answered turn by turn: `script[n]` changes the children of turn n + 1 (the last one holds for every
    turn after), `land[n]` runs once turn n + 1's run child has written its calls, and the goal child answers `said`."""

    def __init__(self, script=({},), land=None, said=None, **more):
        super().__init__(**more)
        self.script, self.land_after, self.said = list(script), dict(land or {}), said
        self.turn = -1
        self.base = dict(vars(self))

    def __call__(self, argv, capture, seconds, hold=()):
        if argv[0] == "verify":
            # A verify step's dry run with nothing to replay (tests/test_campaign_verify.py answers it in full).
            self.started.append(argv)
            return campaign.Child(0, json.dumps({"groups": [], "skipped": []}).encode())
        if argv[0] == "findings":
            self.started.append(argv)
            return campaign.Child(0, json.dumps(self.said or {"met": False, "findings": [], "entries": []}).encode())
        if argv[0] == "plan" and "--estimate" not in argv:
            self.turn += 1
            given = self.script[min(self.turn, len(self.script) - 1)]
            for name in ("ranks", "waiting", "plan_exit", "run_exit", "timed_out", "statuses", "exit_as_given"):
                setattr(self, name, given.get(name, self.base.get(name, set() if name == "timed_out" else {} if name == "statuses" else None)))
            self.ranks, self.waiting = list(self.ranks or ()), list(self.waiting or ())
        if argv[0] != "run":
            return super().__call__(argv, capture, seconds, hold)
        if "run" in self.timed_out:
            self.started.append(argv)
            answer = campaign.Child(-15, None, timed_out=True)
        else:
            answer = self.run(argv, capture)
        if self.turn in self.land_after:
            self.land_after[self.turn]()
        return answer

    def run(self, argv, capture):
        assert capture is False
        self.started.append(argv)
        calls = json.loads(open(argv[argv.index("--calls") + 1], encoding="utf-8").read())
        self.ran = calls
        for c in calls:
            deadline = (datetime.now(UTC) + timedelta(seconds=600)).isoformat()
            begun = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": c["run_id"], "rank": c["rank"], "deadline": deadline})
            status = self.statuses.get(c["rank"], "done")
            data = status if isinstance(status, dict) else {"status": status}
            audit.append(ENGAGEMENT, "call", {"run_id": c["run_id"], "rank": c["rank"], "start_entry": begun["seq"], "record": f"r{c['rank']}", **data})
        return campaign.Child(self.run_exit if self.run_exit is not None else 0)


def run_loop(path, keys, children, now=None, rules=("web-1",)):  # noqa: F811
    said = []
    more = {"now": now} if now is not None else {}
    sup = campaign.Supervisor(ENGAGEMENT, path, keys[1], list(rules), runner=children, say=said.append, **more)
    assert sup.start() == 0
    (stopped,) = loop_entries("loop_stopped")
    return sup, stopped["data"], said


def pause(run_id="r-old"):
    return lambda: audit.append(ENGAGEMENT, "injection_suspected", {"run_ids": [run_id], "threshold": 3, "refusals": []})


def test_the_rule_sets_are_taken_in_turn_one_plan_a_turn(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, loop_turns_max=3)
    children = Turns()
    sup, stopped, _ = run_loop(path, keys, children, rules=("web-1", "mcp-1"))
    assert [t["data"]["rules"] for t in loop_entries("loop_turn")] == ["web-1", "mcp-1", "web-1"]
    assert [t["data"]["run_id"] for t in loop_entries("loop_turn")] == [f"{sup.loop_id}.t{n}" for n in (1, 2, 3)]
    assert stopped["reason"] == "budget_spent" and stopped["totals"]["turns"] == 3 and stopped["totals"]["calls"] == 9


def test_an_unanswered_pause_under_an_old_run_id_stops_a_turn_under_a_new_one(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    _, stopped, _ = run_loop(path, keys, Turns(land={0: pause()}))
    assert len(loop_entries("loop_turn")) == 1 and stopped["reason"] == "injection_suspected"


def test_a_goal_and_a_pause_in_one_turn_record_the_pause(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    children = Turns(script=({"ranks": ()},))
    children.plan_hook = pause()
    _, stopped, _ = run_loop(path, keys, PlanLanding(children))
    # A goal word under `also` writes its proof too.
    (plan,) = loop_entries("plan")
    assert stopped["reason"] == "injection_suspected" and "rules_exhausted" in stopped["also"] and stopped["goal"] == [plan["seq"]]


class PlanLanding:
    """Runs the wrapped children's `plan_hook` once their first plan child has written its plan."""

    def __init__(self, children):
        self.children, self.done = children, False

    def __call__(self, argv, capture, seconds, hold=()):
        answer = self.children(argv, capture, seconds, hold)
        if argv[0] == "plan" and "--estimate" not in argv and not self.done:
            self.done = True
            self.children.plan_hook()
        return answer


def test_one_counted_refusal_ends_the_turn_before_its_next_step(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, loop_turns_max=2)
    children = Turns(script=({"statuses": {2: "refused"}, "run_exit": 2}, {}))
    _, stopped, _ = run_loop(path, keys, children)
    first, second = loop_entries("loop_turn_end")
    # The turn ends at its refusal; the loop goes on with the next turn.
    assert first["data"]["outcome"] == "done" and first["data"]["refusals"] == 1 and second["data"]["refusals"] == 0
    assert stopped["reason"] == "budget_spent"


def test_three_counted_refusals_write_a_pause_for_the_loops_run_ids_and_stop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    children = Turns(script=({"statuses": {1: "refused"}, "run_exit": 2},))
    sup, stopped, _ = run_loop(path, keys, children)
    assert len(loop_entries("loop_turn")) == 3 and stopped["reason"] == "injection_suspected"
    (held,) = loop_entries("injection_suspected")
    assert held["data"]["run_ids"] == [f"{sup.loop_id}.t{n}" for n in (1, 2, 3)] and len(held["data"]["refusals"]) == 3
    assert held["data"]["loop"] == sup.loop_id and held["seq"] < loop_entries("loop_stopped")[0]["seq"]


def test_a_refusal_marked_run_stopped_stops_the_loop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    children = Turns(script=({"statuses": {3: {"status": "refused", "run_stopped": True}}, "run_exit": 2},))
    _, stopped, _ = run_loop(path, keys, children)
    assert len(loop_entries("loop_turn")) == 1 and stopped["reason"] == "injection_suspected"


def test_a_halt_lifted_before_the_next_check_still_stops_the_loop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)

    def halt_and_lift():
        audit.append(ENGAGEMENT, "halt", {"reason": "operator"})
        audit.append(ENGAGEMENT, "resume", {"reason": "operator"})

    _, stopped, _ = run_loop(path, keys, Turns(land={0: halt_and_lift}))
    assert len(loop_entries("loop_turn")) == 1 and stopped["reason"] == "halt"


def test_refusals_the_chain_does_not_hold_stop_the_loop(tmp_path, keys):  # noqa: F811
    # The run child says calls were refused (exit 2), and the chain holds no refusal under the turn's run id.
    path = loop_scope(tmp_path, keys)
    _, stopped, _ = run_loop(path, keys, Turns(script=({"run_exit": 2},)))
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["refusals_unrecorded"] is True and stopped["reason"] == "injection_suspected"


def test_two_failed_plans_in_a_row_stop_the_loop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    failed, made = {"plan_exit": 4, "exit_as_given": True}, {}
    _, stopped, _ = run_loop(path, keys, Turns(script=(failed, made, failed, failed)))
    assert [e["data"]["outcome"] for e in loop_entries("loop_turn_end")] == ["plan_failed", "done", "plan_failed", "plan_failed"]
    assert stopped["reason"] == "plan_failed"


def test_infrastructure_that_failed_twice_running_stops_the_loop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    late = {"timed_out": {"estimate"}}
    _, stopped, _ = run_loop(path, keys, Turns(script=(late, {}, late, late)))
    assert [e["data"].get("infrastructure", False) for e in loop_entries("loop_turn_end")] == [True, False, True, True]
    assert stopped["reason"] == "infrastructure"


def test_a_decoy_stops_the_whole_loop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    children = Turns(script=({"statuses": {2: {"status": "refused", "decoy": True}}, "run_exit": 2},))
    _, stopped, _ = run_loop(path, keys, children)
    assert len(loop_entries("loop_turn")) == 1 and stopped["reason"] == "decoy"


def test_a_clock_behind_the_chain_refuses_the_turn(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    back = []
    _, stopped, _ = run_loop(path, keys, Turns(land={0: lambda: back.append(1)}),
                             now=lambda: datetime.now(UTC) - (timedelta(days=1) if back else timedelta(0)))
    assert len(loop_entries("loop_turn")) == 1 and stopped["reason"] == "clock_behind"


def test_no_progress_for_the_signed_turns_stops_the_loop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, loop_no_progress_turns=2)
    children = Turns(script=({"statuses": {1: "failed", 2: "failed", 3: "failed"}, "run_exit": 1},))
    _, stopped, _ = run_loop(path, keys, children)
    assert len(loop_entries("loop_turn")) == 2 and stopped["reason"] == "no_progress"


def test_only_waiting_ranks_left_stops_with_awaiting_signature_and_prints_the_approve_line(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    sup, stopped, said = run_loop(path, keys, Turns(script=({"ranks": (1, 2), "waiting": (2, 1)},)))
    assert len(loop_entries("loop_turn")) == 1 and stopped["reason"] == "awaiting_signature"
    (plan,) = loop_entries("plan")
    line = next(line for line in said if "knight approve --plan" in line)
    assert f"--plan {campaign._plan_file(sup.home, ENGAGEMENT, plan['data']['file'])} " in line and "--ranks 1,2 " in line
    assert f"--scope {path} --pub {keys[1]} " in line


def test_the_stop_names_the_goals_proof_the_rules_still_open_and_the_people_needed(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    _, stopped, _ = run_loop(path, keys, Turns(script=({"ranks": ()},)))
    (plan,) = loop_entries("plan")
    assert stopped["reason"] == "rules_exhausted" and stopped["goal"] == [plan["seq"]] and stopped["rules_open"] == 0
    assert stopped["people_needed"] == 0


def test_a_verified_finding_the_goal_child_names_and_the_chain_holds_reaches_the_goal(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=FIND)
    children = Turns()
    children.land_after[0] = lambda: children.__dict__.update(said={"met": True, "findings": ["F-1"], "entries": [audit.append(
        ENGAGEMENT, "finding_replayed", {"finding": "F-1", "severity": {"scale": "zap", "risk": "high"}})["seq"]]})
    sup, stopped, _ = run_loop(path, keys, children)
    goal = [a for a in children.started if a[0] == "findings"]
    started = loop_entries("loop_started")[0]["seq"]
    # The child is given the operator's key, so a rejection counts toward the goal only when its signature holds, and the scope
    # the loop started under, whose signer policy it is held to.
    assert goal[0] == ["findings", ENGAGEMENT, "--goal-check", "high", "--since", str(started), "--scope", str(path), "--pub", str(keys[1])]
    assert stopped["reason"] == "verified_finding" and stopped["goal"] == children.said["entries"] and len(loop_entries("loop_turn")) == 1
    assert stopped["rules_open"] == 1


@pytest.mark.parametrize("block", [EXHAUST, FIND], ids=["rules_exhausted", "verified_finding"])
@pytest.mark.parametrize("at", [1, 2], ids=["before_the_final_check", "before_the_stop_is_written"])
def test_a_goal_the_chain_no_longer_shows_is_withdrawn_and_never_the_reason(tmp_path, keys, block, at):  # noqa: F811
    # The turn's check finds the goal, and a signed rejection lands before the final check
    # (at 1) or between the final check and the stop's own check under the chain lock (at 2). The chain no longer
    # shows the goal, so `loop_stopped` must not claim it with no proof beside it.
    path = loop_scope(tmp_path, keys, block=block)
    word = block["goal"]["kind"]
    if word == "rules_exhausted":
        # A rejection of this older form, whose statement carries no signer policy, counts only after a call has finished.
        audit.append(ENGAGEMENT, "call", {"status": "done"})
        children = Turns(script=({"ranks": ()},))
    else:
        children = Turns()
        children.land_after[0] = _finding(children)
    said: list[str] = []
    sup = campaign.Supervisor(ENGAGEMENT, path, keys[1], ["web-1"], runner=children, say=said.append)
    real, met = sup.stops, []

    def stops(entries, scope_word, **more):
        found = real(entries, scope_word, **more)
        if found and found[0] == word:
            met.append(found)
            if len(met) == at:
                # Signed by the operator's pair as findings.reject signs one: the supervisor counts only
                # a rejection that verifies, and an unsigned one moves nothing.
                from knight import passkey, scope, signer

                body = {"engagement": ENGAGEMENT, "reject": "finding", "finding": "F-1", "reason": "a false positive",
                        "operator": "operator-1"}
                text = json.dumps(body, sort_keys=True)
                signature = signer.sign("reject", text.encode(), scope.private_pair(keys[0]))
                audit.append(ENGAGEMENT, "finding_rejected", {
                    "finding": "F-1", "reason": "a false positive", "operator": "operator-1", "statement": text,
                    "signature": signature, "signer": {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": signature})}})
        return found

    sup.stops = stops
    assert sup.start() == 0
    assert len(met) == at
    (stopped,) = loop_entries("loop_stopped")
    d = stopped["data"]
    assert d["reason"] == "goal_withdrawn" and d["withdrawn"] == [word] and word not in d["also"] and "goal" not in d
    # The line said at the stop names the reason written under the lock, never the goal it withdrew.
    assert any(f"stopped: goal_withdrawn (withdrawn {word}" in line for line in said)


@pytest.mark.parametrize("stop, found, expected", [
    # A goal the final check no longer finds never stands on the turn's word: what the check finds does.
    ("verified_finding", ["no_progress"], ("no_progress", ["verified_finding"])),
    ("rules_exhausted", ["awaiting_signature"], ("awaiting_signature", ["rules_exhausted"])),
    # Only a budget a step's own size met keeps its place below the stops the check finds.
    ("budget_spent", ["verified_finding"], ("budget_spent", ["verified_finding"])),
    ("budget_spent", ["halt"], ("halt", ["budget_spent"])),
    ("verified_finding", [], ("verified_finding", [])),
])
def test_the_turns_own_stop_is_the_reason_only_for_a_budget_the_final_check_cannot_see(stop, found, expected):
    assert campaign._reason(stop, found) == expected


def test_a_goal_met_on_the_last_budgeted_turn_is_named_with_its_proof(tmp_path, keys):  # noqa: F811
    # The finding is verified during the one turn the budget holds, so the final check names
    # the budget first and the goal under `also`, and the goal's proof is written beside it.
    path = loop_scope(tmp_path, keys, block=FIND, loop_turns_max=1)
    children = Turns()
    children.land_after[0] = _finding(children)
    _, stopped, _ = run_loop(path, keys, children)
    assert stopped["reason"] == "budget_spent" and "verified_finding" in stopped["also"]
    assert stopped["goal"] == children.said["entries"]


def _resign(tmp_path, keys):  # noqa: F811
    return lambda: signed(tmp_path, keys, campaign=EXHAUST, limits={**LIMITS, "loop_turns_max": 7})


def _finding(children):
    def land():
        seq = audit.append(ENGAGEMENT, "finding_replayed", {"finding": "F-1", "severity": {"scale": "zap", "risk": "high"}})["seq"]
        children.said = {"met": True, "findings": ["F-1"], "entries": [seq]}
    return land


# Each pair of neighbours in the order of the stops, both standing at one check: the first is the reason and the
# second is under `also`. Two stops never stand together, so they have no case: rules exhausted and only waiting
# ranks left, since a pass with a waiting rank is not exhausted. The record that cannot be written and the
# operator's interrupt are no stop check's words: each ends the loop where it happens (Supervisor.cut_short).
PAIRS = {
    ("clock_behind", "halt"): lambda tmp_path, keys, back: ({}, {0: lambda: (back.append(1), audit.append(ENGAGEMENT, "halt", {"reason": "operator"}))}, {}),
    ("halt", "injection_suspected"): lambda tmp_path, keys, back: ({}, {0: lambda: (audit.append(ENGAGEMENT, "halt", {"reason": "operator"}), pause()())}, {}),
    ("injection_suspected", "scope_changed"): lambda tmp_path, keys, back: ({}, {0: lambda: (pause()(), _resign(tmp_path, keys)())}, {}),
    ("scope_changed", "decoy"): lambda tmp_path, keys, back: ({}, {0: lambda: (_resign(tmp_path, keys)(), audit.append(ENGAGEMENT, "lane_stopped", {"lane": "web"}))}, {}),
    ("scope_changed", "engagement_closed"): lambda tmp_path, keys, back: ({}, {0: lambda: (_resign(tmp_path, keys)(), audit.append(ENGAGEMENT, "engagement_closed", {"operator": "o"}))}, {}),
    ("engagement_closed", "decoy"): lambda tmp_path, keys, back: ({}, {0: lambda: (audit.append(ENGAGEMENT, "engagement_closed", {"operator": "o"}), audit.append(ENGAGEMENT, "lane_stopped", {"lane": "web"}))}, {}),
    ("no_progress", "awaiting_signature"): lambda tmp_path, keys, back: ({"loop_no_progress_turns": 1}, {}, {"ranks": (1,), "waiting": (1,)}),
    ("decoy", "budget_spent"): lambda tmp_path, keys, back: ({"loop_turns_max": 1}, {0: lambda: audit.append(ENGAGEMENT, "lane_stopped", {"lane": "web"})}, {}),
    ("budget_spent", "plan_failed"): lambda tmp_path, keys, back: ({"loop_turns_max": 2}, {}, {"plan_exit": 4, "exit_as_given": True}),
    ("plan_failed", "infrastructure"): lambda tmp_path, keys, back: ({}, {}, {"timed_out": {"plan"}}),
    ("infrastructure", "verified_finding"): lambda tmp_path, keys, back: ({"block": FIND}, "finding", {"timed_out": {"run"}}),
    ("rules_exhausted", "no_progress"): lambda tmp_path, keys, back: ({"loop_no_progress_turns": 1}, {}, {"ranks": ()}),
    ("no_progress", "rules_exhausted"): lambda tmp_path, keys, back: ({"block": FIND, "loop_no_progress_turns": 1}, {}, {"ranks": ()}),
}


@pytest.mark.parametrize("first, second", list(PAIRS))
def test_each_stop_outranks_every_stop_below_it(tmp_path, keys, first, second):  # noqa: F811
    back = []
    limits, land, script = PAIRS[(first, second)](tmp_path, keys, back)
    path = loop_scope(tmp_path, keys, **limits)
    children = Turns(script=(script,))
    if land == "finding":
        # The finding is verified while the second infrastructure failure's run child runs.
        children.land_after = {1: _finding(children)}
        children.script = [script, script]
    else:
        children.land_after = land
    _, stopped, _ = run_loop(path, keys, children, now=lambda: datetime.now(UTC) - (timedelta(days=1) if back else timedelta(0)))
    assert stopped["reason"] == first and second in stopped["also"]


def test_a_window_that_ended_stops_the_loop_before_its_turn(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    _, stopped, _ = run_loop(path, keys, Turns(), now=lambda: datetime(2028, 1, 1, tzinfo=UTC))
    assert loop_entries("loop_turn") == [] and stopped["reason"] == "window_ended"


def test_a_closed_engagement_stops_the_loop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    _, stopped, _ = run_loop(path, keys, Turns(land={0: lambda: audit.append(ENGAGEMENT, "engagement_closed", {"operator": "o"})}))
    assert len(loop_entries("loop_turn")) == 1 and stopped["reason"] == "engagement_closed"
    assert kinds()[-1] == "loop_stopped"


def test_a_call_of_the_loop_left_open_after_its_child_was_stopped_stops_the_loop(tmp_path, keys):  # noqa: F811
    # The run child was stopped at its time after a call started; the call may still run under the Docker daemon, so
    # no further step of the loop starts until knight reconcile closes it.
    path = loop_scope(tmp_path, keys)
    children = Turns(script=({"timed_out": {"run"}},))
    children.land_after[0] = lambda: audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": loop_entries("loop_turn")[0]["data"]["run_id"],
                                                                                    "deadline": datetime.now(UTC).isoformat()})
    _, stopped, _ = run_loop(path, keys, children)
    assert len(loop_entries("loop_turn")) == 1 and stopped["reason"] == "infrastructure"


def test_a_run_child_refused_before_any_call_is_a_failed_step_and_no_injection(tmp_path, keys):  # noqa: F811
    # knight run exits 2 for a refusal before any call too (a scope signed again, a calls file it cannot read), with
    # nothing under its run id: that is a failed step, and the scope's own stop is the reason.
    path = loop_scope(tmp_path, keys)

    class Refusing(Turns):
        def run(self, argv, capture):
            self.started.append(argv)
            return campaign.Child(2)

    children = Refusing(land={0: _resign(tmp_path, keys)})
    _, stopped, _ = run_loop(path, keys, children)
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["refusals_unrecorded"] is False and end["data"]["infrastructure"] is True
    assert stopped["reason"] == "scope_changed" and "injection_suspected" not in stopped["also"]


class Silent(Turns):
    """Turns whose run child writes no call and exits with `code`."""

    def __init__(self, code, **more):
        super().__init__(**more)
        self.code = code

    def run(self, argv, capture):
        self.started.append(argv)
        return campaign.Child(self.code)


@pytest.mark.parametrize("code", [1, 2])
def test_a_run_child_that_exits_1_or_2_with_no_call_is_a_failed_step_and_is_not_verified(tmp_path, keys, code):  # noqa: F811
    # M3: a traceback before any call exits 1 and writes nothing; a refusal before any call exits 2. Either is a failed
    # step, two of them stop the loop, and no verify step follows either.
    path = loop_scope(tmp_path, keys, block={"goal": {"kind": "rules_exhausted"}, "verify": True})
    children = Silent(code)
    _, stopped, _ = run_loop(path, keys, children)
    ends = loop_entries("loop_turn_end")
    assert len(ends) == 2 and all(e["data"]["infrastructure"] is True and "verify" not in e["data"] for e in ends)
    assert stopped["reason"] == "infrastructure" and "injection_suspected" not in stopped["also"]
    assert not [a for a in children.started if a[0] == "verify"]


@pytest.mark.parametrize("code", [5, 127, 255])
def test_a_run_child_exit_outside_0_to_3_is_a_failed_step_and_no_injection(tmp_path, keys, code):  # noqa: F811
    # M3: an exit knight run --calls does not give for its calls (an error of its own) after calls were written is a
    # failed step, read as no refusal the chain does not hold, and no verify step follows it.
    path = loop_scope(tmp_path, keys, block={"goal": {"kind": "rules_exhausted"}, "verify": True})
    children = Turns(script=({"run_exit": code},))
    _, stopped, _ = run_loop(path, keys, children)
    ends = loop_entries("loop_turn_end")
    assert len(ends) == 2 and all(e["data"]["infrastructure"] is True and e["data"]["refusals_unrecorded"] is False and "verify" not in e["data"]
                                  for e in ends)
    assert stopped["reason"] == "infrastructure" and "injection_suspected" not in stopped["also"]
    assert not [a for a in children.started if a[0] == "verify"]


def test_the_approve_lines_name_only_the_plans_that_wait(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    script = ({"ranks": (1, 2), "waiting": (1, 2)}, {"ranks": ()})
    _, stopped, said = run_loop(path, keys, Turns(script=script), rules=("web-1", "mcp-1"))
    assert stopped["reason"] == "awaiting_signature" and stopped["people_needed"] == 1
    assert len([line for line in said if "knight approve --plan" in line]) == 1


def test_a_scope_that_no_longer_verifies_stops_the_loop(tmp_path, keys):  # noqa: F811
    from knight import scope

    path = loop_scope(tmp_path, keys)
    _, stopped, _ = run_loop(path, keys, Turns(land={0: lambda: scope.signature_path(path).unlink()}))
    assert len(loop_entries("loop_turn")) == 1 and stopped["reason"] == "scope_unverified"


def test_a_stop_that_lands_while_the_plan_child_runs_ends_the_turn_before_its_estimate(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    children = Turns()
    children.plan_hook = lambda: audit.append(ENGAGEMENT, "halt", {"reason": "operator"})
    _, stopped, _ = run_loop(path, keys, PlanLanding(children))
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["refused"] == "halt" and stopped["reason"] == "halt"
    assert not any("--estimate" in a for a in children.started) and loop_entries("loop_reserve") == []


def test_a_fact_after_a_waiting_pass_reopens_it(tmp_path, keys):  # noqa: F811
    # Only waiting ranks are left in the pass, but a finding moved after its plan: the pass is open again.
    path = loop_scope(tmp_path, keys, loop_turns_max=1)
    children = Turns(script=({"ranks": (1,), "waiting": (1,)},))
    children.plan_hook = lambda: audit.append(ENGAGEMENT, "finding_replayed", {"finding": "F-1", "severity": {"scale": "zap", "risk": "low"}})
    _, stopped, _ = run_loop(path, keys, PlanLanding(children))
    assert stopped["reason"] == "budget_spent" and "awaiting_signature" not in stopped["also"]


def test_a_pass_with_nothing_left_is_exhausted_and_waits_for_no_one(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    _, stopped, _ = run_loop(path, keys, Turns(script=({"ranks": ()},)))
    assert stopped["reason"] == "rules_exhausted" and "awaiting_signature" not in stopped["also"]


def test_a_verified_finding_and_rules_exhausted_at_one_check_are_both_named(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=FIND)
    children = Turns(script=({"ranks": ()},))
    land = _finding(children)

    def runner(argv, capture, seconds, hold=()):
        # The finding is verified before the plan child runs, so no fact lands after the pass's plan.
        if argv[0] == "plan" and "--estimate" not in argv and children.said is None:
            land()
        return children(argv, capture, seconds, hold)

    _, stopped, _ = run_loop(path, keys, runner)
    assert stopped["reason"] == "verified_finding" and "rules_exhausted" in stopped["also"]


def test_the_people_needed_and_the_rules_open_count_only_what_this_loop_holds(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, loop_turns_max=1)
    sup, stopped, _ = run_loop(path, keys, Turns(), rules=("web-1", "mcp-1"))
    entries = audit.read(ENGAGEMENT)
    top = entries[-1]["seq"]
    # Two stops before the loop started are not its own; one after it is.
    before = [{"seq": 0, "kind": "halt", "data": {}}, {"seq": 0, "kind": "lane_stopped", "data": {}}]
    assert stopped["people_needed"] == 0
    assert sup.people_needed(before + entries + [{"seq": top + 1, "kind": "lane_stopped", "data": {}}], "budget_spent") == 1
    # A plan of the second rule set under another scope closes nothing; web-1 has candidates left, mcp-1 no plan.
    other = {"seq": top + 1, "kind": "plan", "data": {"rules": "mcp-1", "scope_sha256": "0" * 64, "candidates": [], "needs_signature": []}}
    assert stopped["rules_open"] == 2 and sup.rules_open([*entries, other]) == 2


def test_injected_reads_the_counted_refusals_without_the_pause_written_for_them(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)
    sup, _, _ = run_loop(path, keys, Turns(script=({"statuses": {1: "refused"}, "run_exit": 2},)))
    entries = [e for e in audit.read(ENGAGEMENT) if e.get("kind") != campaign.INJECTION]
    assert sup.injected(entries, campaign.loop(entries)) is True
    assert sup.injected([], None) is False


def test_the_goal_child_is_read_whole_and_only_from_a_clean_exit(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=FIND, loop_turns_max=1)
    sup, _, _ = run_loop(path, keys, Turns())
    captured = []
    # The loop has stopped; the stop check before the goal child is made to find nothing, so the goal child runs.
    sup.stops = lambda entries, word, **more: []
    for answer in (campaign.Child(1, json.dumps({"met": False, "findings": [], "entries": []}).encode()), campaign.Child(0, b"{"),
                   campaign.Child(-15, None, halted=True)):
        sup.said = {"met": True}
        sup.run_child = lambda argv, capture, seconds, answer=answer: (captured.append(capture), answer)[1]
        sup.after_turn()
        assert sup.said is None
    assert captured == [True, True, True]


def test_the_copied_stop_constants_are_their_sources():
    from knight import dispatch

    assert campaign.REFUSALS_TO_STOP == dispatch.PAUSE_AFTER_REFUSALS
    assert campaign.INJECTION in audit.PAUSES and campaign.LANE_STOPPED in audit.HOLDS


def test_a_run_child_killed_by_a_signal_is_a_failed_step_and_is_not_verified(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block={"goal": {"kind": "rules_exhausted"}, "verify": True})
    _, stopped, _ = run_loop(path, keys, Turns(script=({"run_exit": -9},)))
    first, second = loop_entries("loop_turn_end")
    assert first["data"]["infrastructure"] is True and "verify" not in first["data"] and stopped["reason"] == "infrastructure"


def test_no_progress_waits_until_every_rule_set_planned_once(tmp_path, keys):  # noqa: F811
    # A rule set's first plan is never progress, so the stop waits for a full pass: here two turns, not one.
    path = loop_scope(tmp_path, keys, loop_no_progress_turns=1)
    children = Turns(script=({"statuses": {1: "failed", 2: "failed", 3: "failed"}, "run_exit": 1},))
    _, stopped, _ = run_loop(path, keys, children, rules=("web-1", "mcp-1"))
    assert len(loop_entries("loop_turn")) == 2 and stopped["reason"] == "no_progress"
    # The second turn runs whole: its own open turn is not yet a turn of its rule set.
    assert "refused" not in loop_entries("loop_turn_end")[1]["data"]


def test_a_rule_set_whose_plan_keeps_failing_does_not_hold_off_no_progress(tmp_path, keys):  # noqa: F811
    # web-1 runs calls that all fail; mcp-1's plan child times out every time and writes no plan, so no two turns in a
    # row are failed plans or infrastructure, and no full pass of plans exists.
    path = loop_scope(tmp_path, keys, loop_no_progress_turns=2)
    idle, broken = {"statuses": {1: "failed", 2: "failed", 3: "failed"}, "run_exit": 1}, {"timed_out": {"plan"}}
    _, stopped, _ = run_loop(path, keys, Turns(script=(idle, broken) * 3), rules=("web-1", "mcp-1"))
    assert len(loop_entries("loop_turn")) == 2 and stopped["reason"] == "no_progress"


def test_a_stop_that_outranks_the_turns_own_is_the_reason(tmp_path, keys):  # noqa: F811
    # The run step finds no call that fits the seconds and stops on the budget, while a halt landed during the estimate.
    path = loop_scope(tmp_path, keys, loop_tool_seconds_max=1)
    children = Turns()

    def runner(argv, capture, seconds, hold=()):
        if "--estimate" in argv:
            audit.append(ENGAGEMENT, "halt", {"reason": "operator"})
        return children(argv, capture, seconds, hold)

    _, stopped, _ = run_loop(path, keys, runner)
    assert stopped["reason"] == "halt" and "budget_spent" in stopped["also"]


@pytest.mark.parametrize("stop, found, written", [
    ("budget_spent", [], ("budget_spent", [])),
    ("budget_spent", ["no_progress"], ("budget_spent", ["no_progress"])),
    ("budget_spent", ["halt"], ("halt", ["budget_spent"])),
    ("budget_spent", ["halt", "budget_spent"], ("halt", ["budget_spent"])),
    ("budget_spent", ["budget_spent", "no_progress"], ("budget_spent", ["no_progress"])),
])
def test_the_reason_is_the_highest_stop_standing(stop, found, written):
    assert campaign._reason(stop, found) == written


# A plan child that writes its plan entry only after a while, as an advisor round can: the halt lands before it.
PLAN_LATE = """
import os, sys, time
from knight import audit
if sys.argv[1] != "plan" or "--estimate" in sys.argv:
    sys.exit(9)
open(os.environ["KNIGHT_TEST_BEGAN"], "w").close()
time.sleep(8)
audit.append(sys.argv[2], "plan", {"rules": sys.argv[sys.argv.index("--rules") + 1], "late": True})
"""


def test_a_halt_while_the_plan_child_runs_stops_it_before_it_writes_its_plan(tmp_path, keys, monkeypatch):  # noqa: F811
    # The supervisor's own runner with a real child: a halt that lands once the child runs is seen by the supervisor,
    # which stops the child with its group, so no plan entry follows the halt, and the turn ends recording the halt.
    path = loop_scope(tmp_path, keys)
    began = tmp_path / "began"
    monkeypatch.setattr(campaign, "child_env", lambda: childenv.child_env(paths.home(), KNIGHT_TEST_BEGAN=str(began)))
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", PLAN_LATE))

    def halt_once_begun():
        deadline = time.monotonic() + 60
        while not began.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        audit.halt_path(ENGAGEMENT).parent.mkdir(parents=True, exist_ok=True)
        audit.halt_path(ENGAGEMENT).write_text("halted by a test\n", encoding="utf-8")
        audit.append(ENGAGEMENT, "halt", {"reason": "operator"})

    halter = threading.Thread(target=halt_once_begun)
    halter.start()
    try:
        _, stopped, _ = run_loop(path, keys, None)
    finally:
        halter.join(60)
    (end,) = loop_entries("loop_turn_end")
    assert loop_entries("plan") == [] and began.exists()
    assert end["data"]["outcome"] == "halted" and end["data"]["step"] == "plan" and stopped["reason"] == "halt"


def _halt_entry():
    audit.append(ENGAGEMENT, "halt", {"reason": "operator"})


def _halt_file_only():
    audit.halt_path(ENGAGEMENT).parent.mkdir(parents=True, exist_ok=True)
    audit.halt_path(ENGAGEMENT).write_text("halted by a test\n", encoding="utf-8")


@pytest.mark.parametrize("halt", [_halt_entry, _halt_file_only])
def test_a_halt_after_a_run_child_that_halted_starts_no_goal_child(tmp_path, keys, halt):  # noqa: F811
    # The run child exits 3 (a call halted), so the turn skips its verify step and ends with no stop of its own; the
    # stop check before the goal child finds the halt, so the goal child, which opens sealed records, never starts.
    path = loop_scope(tmp_path, keys, block=FIND)
    children = Turns(script=({"run_exit": 3},), land={0: halt})
    _, stopped, _ = run_loop(path, keys, children)
    assert [a for a in children.started if a[0] == "findings"] == [] and stopped["reason"] == "halt"


def test_three_counted_refusals_write_their_pause_and_start_no_goal_child(tmp_path, keys):  # noqa: F811
    # The turn that brings the third counted refusal writes the pause for the loop's run ids before anything else, and
    # the pause, a stop above the budget, starts no goal child after it: a goal child would interrupt the loop here.
    path = loop_scope(tmp_path, keys, block=FIND)
    children = Turns(script=({"statuses": {1: "refused"}, "run_exit": 2},))
    goals = []

    def runner(argv, capture, seconds, hold=()):
        refused = [e for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("status") == "refused"]
        if argv[0] == "findings" and len(refused) >= campaign.REFUSALS_TO_STOP:
            goals.append(argv)
            raise KeyboardInterrupt
        return children(argv, capture, seconds, hold)

    sup = campaign.Supervisor(ENGAGEMENT, path, keys[1], ["web-1"], runner=runner, say=lambda line: None)
    assert sup.start() == 0 and goals == [] and loop_entries("loop_stopped")[0]["data"]["reason"] == "injection_suspected"
    (held,) = loop_entries("injection_suspected")
    assert len(held["data"]["refusals"]) == 3 and held["data"]["run_ids"] == [f"{sup.loop_id}.t{n}" for n in (1, 2, 3)]


class LockAtStop:
    """audit.append that, as `loop_stopped` is written, tries the loop lock through a descriptor of its own."""

    def __init__(self):
        self.real, self.held = audit.append, []

    def __call__(self, engagement, kind, data, check=None, **more):
        if kind == "loop_stopped":
            fd = os.open(paths.home() / "leases" / engagement / "loop", os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.held.append(False)
            except BlockingIOError:
                self.held.append(True)
            finally:
                os.close(fd)
        return self.real(engagement, kind, data, check=check, **more)


@pytest.mark.parametrize("raises, reason", [(None, "budget_spent"), (KeyboardInterrupt(), "operator_stop")], ids=["stopped", "cut short"])
def test_the_loop_lock_is_held_while_loop_stopped_is_written(tmp_path, keys, monkeypatch, raises, reason):  # noqa: F811
    # No second loop can start between this loop's last step and its stop: the lock goes only once the stop is written.
    path = loop_scope(tmp_path, keys, loop_turns_max=1)
    at_stop = LockAtStop()
    monkeypatch.setattr(campaign.audit, "append", at_stop)
    sup = campaign.Supervisor(ENGAGEMENT, path, keys[1], ["web-1"], runner=Landing(raises=raises, at="run"), say=lambda line: None)
    if raises is None:
        assert sup.start() == 0
    else:
        with pytest.raises(KeyboardInterrupt):
            sup.start()
    (stopped,) = loop_entries("loop_stopped")
    assert at_stop.held == [True] and stopped["data"]["reason"] == reason
    # Once the stop is written the lock is free.
    after = campaign.LoopLock(ENGAGEMENT, paths.home())
    after.take("L-after")
    after.release()


@pytest.mark.parametrize(("failed", "children"), [({"run_exit": 5}, {}), ({"run_exit": -9}, {}), ({"timed_out": {"run"}}, {}),
                                                 ({"timed_out": {"estimate"}}, {}), ({}, {"estimate": {"jobs": "not a list"}}), ({}, {"calls": "[]"})],
                         ids=["exit 5", "a signal", "run past its time", "estimate past its time", "an estimate it cannot read",
                              "calls that are not the plan's"])
def test_two_failed_run_steps_stop_the_loop_with_a_turn_that_planned_nothing_between_them(tmp_path, keys, failed, children):  # noqa: F811
    # For the run step: every other turn's rule set plans nothing.
    path = loop_scope(tmp_path, keys, loop_turns_max=8)
    _, stopped, _ = run_loop(path, keys, Turns(script=(failed, {"ranks": []}) * 4, **children), rules=("web-1", "mcp-1"))
    ends = loop_entries("loop_turn_end")
    assert [e["data"]["outcome"] == "nothing_to_plan" for e in ends] == [False, True, False]
    assert [e["data"].get("infrastructure", False) for e in ends] == [True, False, True]
    assert stopped["reason"] == "infrastructure"


def test_a_run_step_that_succeeded_between_two_failed_ones_does_not_stop_the_loop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, loop_turns_max=3)
    _, stopped, _ = run_loop(path, keys, Turns(script=({"run_exit": 5}, {}, {"run_exit": 5})))
    assert [e["data"].get("infrastructure", False) for e in loop_entries("loop_turn_end")] == [True, False, True]
    assert stopped["reason"] == "budget_spent"


def test_a_run_child_whose_dispatcher_worker_died_stops_the_loop_at_once(tmp_path, keys):  # noqa: F811
    # RUN_ERROR says the dispatcher itself failed closed, so the loop does not try
    # the step again; it stops after the one turn, as infrastructure, with no verify step.
    path = loop_scope(tmp_path, keys, block={"goal": {"kind": "rules_exhausted"}, "verify": True})
    children = Turns(script=({"run_exit": campaign.RUN_ERROR},))
    _, stopped, _ = run_loop(path, keys, children)
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["infrastructure"] is True and end["data"]["run_exit"] == campaign.RUN_ERROR and "verify" not in end["data"]
    assert stopped["reason"] == "infrastructure" and "injection_suspected" not in stopped["also"]
    assert not [a for a in children.started if a[0] == "verify"]


def test_three_counted_refusals_leave_their_pause_when_the_turn_is_cut_short(tmp_path, keys):  # noqa: F811
    # The third counted refusal lands in turn 3 and the operator interrupts the run
    # child before the turn's end. The pause for the loop's run ids is written with the cut turn's end, before the
    # loop's stop, so the next start finds a pause to acknowledge and no fresh count.
    path = loop_scope(tmp_path, keys)

    def interrupt():
        raise KeyboardInterrupt

    children = Turns(script=({"statuses": {1: "refused"}, "run_exit": 2},), land={2: interrupt})
    sup = campaign.Supervisor(ENGAGEMENT, path, keys[1], ["web-1"], runner=children, say=lambda line: None)
    with pytest.raises(KeyboardInterrupt):
        sup.start()
    (held,) = loop_entries("injection_suspected")
    (end,) = [e for e in loop_entries("loop_turn_end") if e["data"]["outcome"] == "cut_short"]
    (stopped,) = loop_entries("loop_stopped")
    assert held["data"]["run_ids"] == [f"{sup.loop_id}.t{n}" for n in (1, 2, 3)] and len(held["data"]["refusals"]) == 3
    assert held["data"]["loop"] == sup.loop_id and end["seq"] < held["seq"] < stopped["seq"] and stopped["data"]["reason"] == campaign.STOP_OPERATOR


def test_two_counted_refusals_leave_no_pause_when_the_turn_is_cut_short(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys)

    def interrupt():
        raise KeyboardInterrupt

    children = Turns(script=({"statuses": {1: "refused"}, "run_exit": 2},), land={1: interrupt})
    sup = campaign.Supervisor(ENGAGEMENT, path, keys[1], ["web-1"], runner=children, say=lambda line: None)
    with pytest.raises(KeyboardInterrupt):
        sup.start()
    assert loop_entries("injection_suspected") == [] and loop_entries("loop_stopped")[0]["data"]["reason"] == campaign.STOP_OPERATOR


def test_two_failed_run_steps_after_one_that_succeeded_stop_the_loop(tmp_path, keys):  # noqa: F811
    # The count runs from the last run step that succeeded, not from the loop's first: ok, nothing to plan, failed,
    # nothing to plan, failed stops at the fifth turn.
    path = loop_scope(tmp_path, keys, loop_turns_max=8)
    failed = {"run_exit": 5}
    _, stopped, _ = run_loop(path, keys, Turns(script=({}, {"ranks": []}, failed, {"ranks": []}, failed)), rules=("web-1", "mcp-1"))
    assert [e["data"].get("infrastructure", False) for e in loop_entries("loop_turn_end")] == [False, False, True, False, True]
    assert stopped["reason"] == "infrastructure"
