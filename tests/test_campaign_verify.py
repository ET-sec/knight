"""The verify step, sized and bounded (the campaign loop plan).

When the scope's `campaign.verify` is true and the turn's run did not halt, met no counted refusal and no refusal the
chain does not hold, and did not fail as infrastructure, the loop checks its stops again, sizes the step from
`knight verify --dry-run --json`, reserves it under the chain lock and hands `knight verify` the exact finding ids its reserve covers, under the run id `<turn run id>.verify`.
"""

import json
import sys
from datetime import UTC, datetime, timedelta

import pytest
from test_campaign_stops import FIND, Turns, loop_scope, run_loop
from test_campaign_turn import ENGAGEMENT, loop_entries
from test_decision import home, keys  # noqa: F401 - fixtures

import childenv
from knight import audit, campaign, paths

CHECK = {"goal": {"kind": "rules_exhausted"}, "verify": True}
FA, FB = "F-" + "a" * 24, "F-" + "b" * 24


class Verifying(Turns):
    """Turns whose verify children answer too: the dry run prints `groups`, and the verify child writes a call for each
    replay call of each finding it was handed, under its run id."""

    def __init__(self, groups=None, dry_exit=0, on_dry=None, verify_exit=0, verify_calls=True, **more):
        super().__init__(**more)
        # `verify_calls` False: the verify child writes no call, as one refused before its first call.
        self.on_dry, self.verify_exit, self.verify_calls = on_dry, verify_exit, verify_calls
        self.groups = groups if groups is not None else [{"findings": [FA], "calls": 3, "timeout_seconds": [120, 120, 120]}]
        self.dry_exit = dry_exit

    def __call__(self, argv, capture, seconds, hold=()):
        if argv[0] != "verify":
            return super().__call__(argv, capture, seconds, hold)
        self.started.append(argv)
        self.seconds.append(seconds)
        if "--dry-run" in argv:
            assert capture is True and "--json" in argv
            if self.on_dry is not None:
                self.on_dry()
            return campaign.Child(self.dry_exit, json.dumps({"groups": self.groups, "skipped": []}).encode())
        assert capture is False
        if "verify" in self.timed_out:
            return campaign.Child(-15, None, timed_out=True)
        run_id = argv[argv.index("--run-id") + 1]
        handed = [argv[n + 1] for n, a in enumerate(argv) if a == "--finding"]
        for g in self.groups if self.verify_calls else []:
            if set(g["findings"]) & set(handed):
                for _ in range(g["calls"]):
                    deadline = (datetime.now(UTC) + timedelta(seconds=600)).isoformat()
                    begun = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": run_id, "deadline": deadline})
                    audit.append(ENGAGEMENT, "call", {"run_id": run_id, "status": "done", "start_entry": begun["seq"], "record": "v"})
        return campaign.Child(self.verify_exit)


def steps(children):
    return [a[0] + (" --dry-run" if "--dry-run" in a else "") for a in children.started if a[0] == "verify"]


def test_the_verify_step_runs_after_the_run_under_its_own_run_id(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    children = Verifying()
    sup, stopped, _ = run_loop(path, keys, children)
    assert steps(children) == ["verify --dry-run", "verify"]
    dry, real = (a for a in children.started if a[0] == "verify")
    run_id = f"{sup.loop_id}.t1.verify"
    assert dry[dry.index("--run-id") + 1] == run_id and dry[dry.index("--expect-scope") + 1] == sup.scope_sha256
    assert real[real.index("--run-id") + 1] == run_id and real[real.index("--expect-scope") + 1] == sup.scope_sha256
    assert "--approvals" not in real and "--emit-calls" not in real
    run, check = loop_entries("loop_reserve")
    assert run["data"]["step"] == "run" and check["data"] | {} == {
        "loop": sup.loop_id, "turn": 1, "step": "verify", "run_id": run_id, "findings": [FA], "calls": 3,
        "seconds": 3 * campaign.most_seconds(120), "requests": 4, "requests_bound": "floor"}
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["outcome"] == "done" and end["data"]["verify"] == {"findings": [FA], "left": [], "exit": 0}
    # The verify child is held to its reserve's seconds, one image build a call and the slack.
    assert children.seconds[-1] == 3 * campaign.most_seconds(120) + 3 * campaign.BUILD_SECONDS + campaign.CHILD_SLACK_SECONDS


def test_the_stop_check_runs_before_the_verify_step(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK)
    children = Verifying(land={0: lambda: audit.append(ENGAGEMENT, "halt", {"reason": "operator"})})
    _, stopped, _ = run_loop(path, keys, children)
    assert steps(children) == [] and stopped["reason"] == "halt"
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["verify"] == {"refused": "halt"}


@pytest.mark.parametrize("script", [{"run_exit": 3}, {"statuses": {1: "refused"}, "run_exit": 2}, {"timed_out": {"run"}}, {"run_exit": 2}],
                         ids=["halted", "a counted refusal", "timed out", "refusals the chain does not hold"])
def test_verify_is_skipped_after_a_halt_a_pause_or_an_infrastructure_failure(tmp_path, keys, script):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    children = Verifying(script=(script,))
    run_loop(path, keys, children)
    assert steps(children) == [] and [r["data"]["step"] for r in loop_entries("loop_reserve")] == ["run"]


def test_the_verify_step_is_handed_only_the_findings_its_reserve_covers(tmp_path, keys):  # noqa: F811
    # The run step's three calls and the first group fit the seconds; the second group's long timeout does not.
    run = 3 * campaign.most_seconds(120)
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1, loop_tool_seconds_max=run + 3 * campaign.most_seconds(120) + 10)
    children = Verifying(groups=[{"findings": [FA], "calls": 3, "timeout_seconds": [120, 120, 120]},
                                 {"findings": [FB], "calls": 1, "timeout_seconds": [600]}])
    _, stopped, _ = run_loop(path, keys, children)
    real = [a for a in children.started if a[0] == "verify" and "--dry-run" not in a][0]
    assert [real[n + 1] for n, a in enumerate(real) if a == "--finding"] == [FA]
    check = loop_entries("loop_reserve")[1]["data"]
    assert check["findings"] == [FA] and check["calls"] == 3
    assert loop_entries("loop_turn_end")[0]["data"]["verify"]["left"] == [FB]


def test_a_finding_inconclusive_twice_is_not_replayed_again(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    groups = [{"findings": [FA], "calls": 3, "timeout_seconds": [120, 120, 120]}, {"findings": [FB], "calls": 3, "timeout_seconds": [120, 120, 120]}]

    def twice():
        for _ in range(2):
            audit.append(ENGAGEMENT, campaign.INCONCLUSIVE, {"finding": FA})
            # Another kind of entry that names a finding is no inconclusive verdict.
            audit.append(ENGAGEMENT, "finding_replayed", {"finding": FB, "severity": {"scale": "zap", "risk": "low"}})

    children = Verifying(groups=groups, land={0: twice})
    run_loop(path, keys, children)
    real = [a for a in children.started if a[0] == "verify" and "--dry-run" not in a][0]
    assert [real[n + 1] for n, a in enumerate(real) if a == "--finding"] == [FB]
    assert loop_entries("loop_turn_end")[0]["data"]["verify"]["inconclusive"] == [FA]
    # The group left with no finding is reserved for nothing.
    assert loop_entries("loop_reserve")[1]["data"]["calls"] == 3


def test_the_verify_step_counts_against_the_same_budgets(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    run_loop(path, keys, Verifying())
    stopped = loop_entries("loop_stopped")[0]["data"]
    # Three run calls and three replay calls, each charged from its entries.
    assert stopped["totals"]["calls"] == 6
    # A verify step that would pass a budget is not reserved, and the loop stops on the budget.
    audit_calls = campaign.spent(audit.read(ENGAGEMENT)).calls
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=3, loop_calls_max=audit_calls + 3 + 2)
    children = Verifying()
    _, stopped, _ = run_loop_again(path, keys, children)
    assert steps(children) == ["verify --dry-run"] and stopped["reason"] == "budget_spent"
    assert loop_entries("loop_turn_end")[-1]["data"]["verify"] == {"findings": [], "left": [FA]}
    # The budget stop the verify step met ends the loop there: no next turn starts on the two calls left, though the
    # turn budget has a turn left.
    assert len(loop_entries("loop_turn")) == 2


def run_loop_again(path, keys, children):  # noqa: F811
    said = []
    sup = campaign.Supervisor(ENGAGEMENT, path, keys[1], ["web-1"], runner=children, say=said.append)
    assert sup.start() == 0
    return sup, loop_entries("loop_stopped")[-1]["data"], said


@pytest.mark.parametrize("groups", [[{"findings": [FA], "calls": 4, "timeout_seconds": [120] * 4}],
                                    [{"findings": [FA], "calls": 3, "timeout_seconds": [120, 120]}],
                                    [{"findings": ["F-not-minted"], "calls": 1, "timeout_seconds": [120]}],
                                    [{"findings": [FA], "calls": 1, "timeout_seconds": [0]}],
                                    [{"findings": [], "calls": 1, "timeout_seconds": [120]}]])
def test_a_dry_run_the_supervisor_cannot_bound_by_its_own_count_reserves_and_runs_nothing(tmp_path, keys, groups):  # noqa: F811
    # The supervisor holds the most calls a group makes (three replay calls, one send each); a dry run that says more,
    # or numbers that do not agree, is no size for a step.
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    children = Verifying(groups=groups)
    run_loop(path, keys, children)
    assert steps(children) == ["verify --dry-run"] and len(loop_entries("loop_reserve")) == 1
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["verify"] == {"failed": "size"} and end["data"]["infrastructure"] is True


def test_the_copied_verify_constants_are_their_sources():
    from knight import profile, sarif
    from knight.verify import infra, web

    assert campaign.INCONCLUSIVE == sarif.INCONCLUSIVE and campaign.REPLAY_CALLS == web.SENDS and campaign.ASKS_ON == infra.SMALL
    assert campaign.FINDING_ID.pattern == profile.FINDING_ID.pattern


def test_a_verify_child_past_its_time_ends_the_turn_timed_out_counted_at_its_reserve(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    run_loop(path, keys, Verifying(script=({"timed_out": {"verify"}},)))
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["outcome"] == "timed_out" and end["data"]["infrastructure"] is True and end["data"]["verify"]["step"] == "verify"
    stopped = loop_entries("loop_stopped")[0]["data"]
    assert stopped["totals"]["calls"] == sum(r["data"]["calls"] for r in loop_entries("loop_reserve")) == 6


def test_a_stop_that_lands_while_the_dry_run_runs_refuses_the_verify_reserve(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    children = Verifying(on_dry=lambda: audit.append(ENGAGEMENT, "injection_suspected", {"run_ids": ["r-old"], "threshold": 3, "refusals": []}))
    _, stopped, _ = run_loop(path, keys, children)
    assert steps(children) == ["verify --dry-run"] and [r["data"]["step"] for r in loop_entries("loop_reserve")] == ["run"]
    assert loop_entries("loop_turn_end")[0]["data"]["verify"] == {"refused": "injection_suspected", "left": [FA]}
    assert stopped["reason"] == "injection_suspected"


@pytest.mark.parametrize("out", [b"{", json.dumps({"groups": 1}).encode(), json.dumps([]).encode(), json.dumps({"groups": [1]}).encode(),
                                 json.dumps({"groups": [{"findings": [FA], "calls": 1, "timeout_seconds": [120]}] * 2}).encode()],
                         ids=["not json", "groups not a list", "not an object", "a group not an object", "a finding in two groups"])
def test_verify_groups_reads_nothing_it_cannot_bound(out):
    assert campaign.verify_groups(out) is None


def test_verify_groups_reads_the_groups_it_can_bound():
    out = json.dumps({"groups": [{"findings": [FA], "calls": 3, "timeout_seconds": [120, 120, 120]}, {"findings": [FB], "calls": 1, "timeout_seconds": [150]}]})
    assert campaign.verify_groups(out.encode()) == [([FA], 3, [120, 120, 120]), ([FB], 1, [150])]


@pytest.mark.parametrize("short", [1, 0], ids=["just below the floor", "one second"])
def test_verify_groups_refuses_a_timeout_below_the_floor(short):
    # As estimate_jobs refuses it for the run step.
    timeouts = [campaign.TIMEOUT_FLOOR_SECONDS - 1] if short else [1]
    assert campaign.verify_groups(json.dumps({"groups": [{"findings": [FA], "calls": 1, "timeout_seconds": timeouts}]}).encode()) is None
    floor = [campaign.TIMEOUT_FLOOR_SECONDS]
    assert campaign.verify_groups(json.dumps({"groups": [{"findings": [FA], "calls": 1, "timeout_seconds": floor}]}).encode()) == [([FA], 1, floor)]


class OverRun(Verifying):
    """Verifying, whose run child writes one call more than the ranks it was handed, under the turn's run id."""

    def run(self, argv, capture):
        answer = super().run(argv, capture)
        c = self.ran[0]
        begun = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": c["run_id"], "rank": c["rank"], "deadline": datetime.now(UTC).isoformat()})
        audit.append(ENGAGEMENT, "call", {"run_id": c["run_id"], "rank": c["rank"], "start_entry": begun["seq"], "record": "extra", "status": "done"})
        return answer


class OverVerify(Verifying):
    """Verifying, whose verify child writes one replay call more than its reserve covers, under the step's run id."""

    def __call__(self, argv, capture, seconds, hold=()):
        answer = super().__call__(argv, capture, seconds, hold)
        if argv[0] == "verify" and "--dry-run" not in argv:
            run_id = argv[argv.index("--run-id") + 1]
            begun = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": run_id, "deadline": datetime.now(UTC).isoformat()})
            audit.append(ENGAGEMENT, "call", {"run_id": run_id, "status": "done", "start_entry": begun["seq"], "record": "extra"})
        return answer


def test_a_run_step_that_made_more_calls_than_its_reserve_is_a_failed_step_and_is_not_verified(tmp_path, keys):  # noqa: F811
    # The chain counts more calls under the step's run id than the reserve holds, so the
    # reserve did not bound the step; the turn is marked `infrastructure` with both numbers, and no verify step follows.
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    children = OverRun()
    run_loop(path, keys, children)
    (reserve,) = loop_entries("loop_reserve")
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["infrastructure"] is True and end["data"]["over_reserve"] == {"counted": reserve["data"]["calls"] + 1, "reserved": reserve["data"]["calls"]}
    assert steps(children) == [] and "verify" not in end["data"]


def test_a_verify_step_that_made_more_calls_than_its_reserve_is_a_failed_step(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    children = OverVerify()
    run_loop(path, keys, children)
    run, check = loop_entries("loop_reserve")
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["infrastructure"] is True and "over_reserve" not in end["data"]
    assert end["data"]["verify"]["over_reserve"] == {"counted": check["data"]["calls"] + 1, "reserved": check["data"]["calls"]}


def test_a_step_that_made_the_calls_it_reserved_is_no_failed_step(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    run_loop(path, keys, Verifying())
    (end,) = loop_entries("loop_turn_end")
    assert "infrastructure" not in end["data"] and "over_reserve" not in end["data"] and "over_reserve" not in end["data"]["verify"]


def test_one_inconclusive_verdict_or_two_before_the_loop_started_leave_a_finding_in(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    for _ in range(2):
        audit.append(ENGAGEMENT, campaign.INCONCLUSIVE, {"finding": FA})
    children = Verifying(land={0: lambda: audit.append(ENGAGEMENT, campaign.INCONCLUSIVE, {"finding": FA})})
    run_loop(path, keys, children)
    real = [a for a in children.started if a[0] == "verify" and "--dry-run" not in a][0]
    assert [real[n + 1] for n, a in enumerate(real) if a == "--finding"] == [FA]
    assert "inconclusive" not in loop_entries("loop_turn_end")[0]["data"]["verify"]


@pytest.mark.parametrize(("reasons", "asked"), [(["other", "small"], True), (["small", "other"], True), (["small", "small"], True), (["other", "other"], False)])
def test_a_miss_of_short_nuclei_calls_is_no_verdict_that_leaves_a_finding_to_a_person(tmp_path, keys, reasons, asked):  # noqa: F811
    """Failed before: one verdict of any kind and then the short calls' miss left the finding out, and the long calls it asked for never came."""
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=2)
    words = {"small": campaign.ASKS_ON, "other": "some but not all"}
    children = Verifying(land={0: lambda: [audit.append(ENGAGEMENT, campaign.INCONCLUSIVE, {"finding": FA, "reason": words[r]}) for r in reasons]})
    run_loop(path, keys, children)
    real = [a for a in children.started if a[0] == "verify" and "--dry-run" not in a][:1]
    assert (FA in [child[n + 1] for child in real for n, a in enumerate(child) if a == "--finding"]) is asked


def test_a_verify_child_killed_by_a_signal_is_a_failed_step(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK)
    _, stopped, _ = run_loop(path, keys, Verifying(verify_exit=-9))
    first, second = loop_entries("loop_turn_end")
    assert first["data"]["infrastructure"] is True and first["data"]["verify"]["exit"] == -9 and stopped["reason"] == "infrastructure"


def test_a_verify_child_that_refuses_every_turn_stops_the_loop_as_infrastructure(tmp_path, keys):  # noqa: F811
    # M3: knight verify exits 2 for every refusal main() catches, before any call. Such a step is failed, so two in a
    # row stop the loop, where the loop once spent its whole budget of turns on run steps.
    path = loop_scope(tmp_path, keys, block=CHECK)
    _, stopped, _ = run_loop(path, keys, Verifying(verify_exit=2, verify_calls=False))
    ends = loop_entries("loop_turn_end")
    assert len(ends) == 2 and all(e["data"]["infrastructure"] is True and e["data"]["verify"]["exit"] == 2 for e in ends)
    assert stopped["reason"] == "infrastructure"


@pytest.mark.parametrize(("code", "calls", "failed"), [(1, False, True), (2, True, True), (4, True, True), (127, False, True),
                                                       (0, True, False), (0, False, False), (1, True, False), (3, True, False)],
                         ids=["1 with no call", "2 after calls", "4 after calls", "127", "0", "0 with nothing to replay",
                              "1 after calls", "3 after calls"])
def test_a_verify_exit_outside_0_1_and_3_or_1_with_no_call_is_a_failed_step(tmp_path, keys, code, calls, failed):  # noqa: F811
    # Two failed steps stop the loop before the third turn the budget allows.
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=3)
    _, stopped, _ = run_loop(path, keys, Verifying(verify_exit=code, verify_calls=calls))
    ends = loop_entries("loop_turn_end")
    assert [e["data"].get("infrastructure", False) for e in ends] == [failed] * (2 if failed else 3)
    assert stopped["reason"] == ("infrastructure" if failed else "budget_spent")


def test_a_dry_run_that_exits_other_than_0_sizes_nothing(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=1)
    children = Verifying(dry_exit=1)
    run_loop(path, keys, children)
    assert steps(children) == ["verify --dry-run"] and loop_entries("loop_turn_end")[0]["data"]["verify"] == {"failed": "size"}


@pytest.mark.parametrize("step", ["plan", "estimate", "run", "size", "verify"])
def test_a_child_stopped_at_a_halt_ends_its_turn_halted_and_the_loop_on_the_halt(tmp_path, keys, step):  # noqa: F811
    # The supervisor's runner saw a halt while the child ran and stopped it: the turn ends `halted`, an outcome that
    # counts at the reserve and is no failed step, and the next check names the halt.
    path = loop_scope(tmp_path, keys, block=CHECK)
    children = Verifying()

    def runner(argv, capture, seconds, hold=()):
        at = {"--estimate": "estimate", "--dry-run": "size"}
        named = next((at[a] for a in argv if a in at), argv[0])
        if named == step:
            children.started.append(argv)
            audit.append(ENGAGEMENT, "halt", {"reason": "operator"})
            return campaign.Child(-15, None, halted=True)
        return children(argv, capture, seconds, hold)

    _, stopped, _ = run_loop(path, keys, runner)
    (end,) = loop_entries("loop_turn_end")
    assert end["data"]["outcome"] == "halted" and "infrastructure" not in end["data"] and stopped["reason"] == "halt"
    assert (end["data"]["verify"]["step"] if step in ("size", "verify") else end["data"]["step"]) == step
    assert "halted" not in campaign.CLOSED


# Run in a real child: knight's own parser reads each argument list it is handed, and the child prints what it read.
PARSE = """
import json, sys
from knight import cli
read = []
for argv in json.loads(sys.argv[1]):
    args = cli.build_parser().parse_args(argv)
    read.append({**{k: v for k, v in vars(args).items() if k != "func"}, "func": args.func.__name__})
print(json.dumps(read, default=str))
"""


def test_each_argument_list_the_supervisor_builds_is_read_by_the_real_parser(tmp_path, keys, monkeypatch):  # noqa: F811
    # One turn with its verify step and the goal child: the six argument lists the supervisor hands its runner, read
    # by build_parser in a real child that real_runner starts, with no shell. An option the parser does not know
    # makes the child exit 2.
    path = loop_scope(tmp_path, keys, block=FIND, loop_turns_max=1)
    children = Verifying()
    sup, _, _ = run_loop(path, keys, children)
    handed = children.started
    assert [a[0] + (" --estimate" if "--estimate" in a else " --dry-run" if "--dry-run" in a else "") for a in handed] == [
        "plan", "plan --estimate", "run", "verify --dry-run", "verify", "findings"]
    monkeypatch.setattr(campaign, "child_env", lambda: childenv.child_env(paths.home()))
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-P", "-c", PARSE))
    child = campaign.real_runner([json.dumps(handed)], True, 120.0)
    assert child.code == 0 and child.out is not None, child
    plan, estimate, run, dry, verify, goal = json.loads(child.out)
    assert [r["func"] for r in (plan, estimate, run, dry, verify, goal)] == ["_plan", "_plan", "_run", "_verify_findings", "_verify_findings", "_findings"]
    turn_id = f"{sup.loop_id}.t1"
    assert (plan["engagement"], plan["rules"], plan["run_id"], plan["estimate"], plan["expect_scope"]) == (ENGAGEMENT, "web-1", turn_id, None, sup.scope_sha256)
    assert plan["calls_out"].endswith("t1.plan.json")
    assert estimate["engagement"] is None and estimate["estimate"].endswith(".plan") and estimate["json"] is True
    assert (estimate["workers"], estimate["per_target"]) == (run["workers"], run["per_target"]) == campaign.PACINGS[campaign.PACING]
    assert run["calls"].endswith("t1.run.json") and run["call"] is None and run["expect_scope"] == sup.scope_sha256
    assert run["approval"] is None and run["batch"] is None and run["dry_run"] is False and run["detach"] is False
    for step in (dry, verify):
        assert (step["engagement"], step["run_id"], step["expect_scope"]) == (ENGAGEMENT, f"{turn_id}.verify", sup.scope_sha256)
        assert step["approvals"] is None and step["emit_calls"] is None
    assert (dry["dry_run"], dry["json"], dry["finding"]) == (True, True, None)
    assert (verify["dry_run"], verify["finding"]) == (False, [FA])
    assert (goal["engagement"], goal["goal_check"], goal["since"]) == (ENGAGEMENT, "high", loop_entries("loop_started")[0]["seq"])


class VerifyByTurn(Verifying):
    """Verifying, whose verify child answers turn by turn: `by_turn[n]` is (exit, writes calls) for turn n + 1, the
    last one holding for every turn after."""

    def __init__(self, by_turn, **more):
        super().__init__(**more)
        self.by_turn = list(by_turn)

    def __call__(self, argv, capture, seconds, hold=()):
        if argv[0] == "verify" and "--dry-run" not in argv:
            self.verify_exit, self.verify_calls = self.by_turn[min(self.turn, len(self.by_turn) - 1)]
        return super().__call__(argv, capture, seconds, hold)


def test_two_failed_verify_steps_stop_the_loop_with_a_turn_that_planned_nothing_between_them(tmp_path, keys):  # noqa: F811
    # web-1 plans three calls every turn and they finish done, mcp-1 plans nothing,
    # and the verify child exits 2 before any call every time. The second failed verify step stops the loop, where
    # it once ran on to the end of the signed budget.
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=8)
    _, stopped, _ = run_loop(path, keys, Verifying(script=({}, {"ranks": []}) * 4, verify_exit=2, verify_calls=False), rules=("web-1", "mcp-1"))
    ends = loop_entries("loop_turn_end")
    assert [e["data"]["outcome"] for e in ends] == ["done", "nothing_to_plan", "done"]
    assert [e["data"].get("infrastructure", False) for e in ends] == [True, False, True]
    assert stopped["reason"] == "infrastructure"


def test_two_failed_verify_steps_stop_the_loop_with_a_turn_that_skipped_verify_between_them(tmp_path, keys):  # noqa: F811
    # One rule set: the second turn's counted refusal ends it before its verify step, which is no step of that kind.
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=8)
    children = Verifying(script=({}, {"statuses": {1: "refused"}, "run_exit": 2}, {}), verify_exit=2, verify_calls=False)
    _, stopped, _ = run_loop(path, keys, children)
    ends = loop_entries("loop_turn_end")
    assert [e["data"]["refusals"] for e in ends] == [0, 1, 0] and "verify" not in ends[1]["data"]
    assert [e["data"].get("infrastructure", False) for e in ends] == [True, False, True]
    assert stopped["reason"] == "infrastructure"


def test_a_verify_step_that_succeeded_between_two_failed_ones_does_not_stop_the_loop(tmp_path, keys):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=3)
    _, stopped, _ = run_loop(path, keys, VerifyByTurn([(2, False), (0, True), (2, False)]))
    ends = loop_entries("loop_turn_end")
    assert [e["data"].get("infrastructure", False) for e in ends] == [True, False, True]
    assert stopped["reason"] == "budget_spent"


@pytest.mark.parametrize(("failed", "children"), [({}, {"dry_exit": 1}), ({"timed_out": {"verify"}}, {})],
                         ids=["a dry run that sizes nothing", "a verify child past its time"])
def test_two_failed_verify_steps_of_each_kind_stop_the_loop_with_a_turn_that_planned_nothing_between_them(tmp_path, keys, failed, children):  # noqa: F811
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=8)
    _, stopped, _ = run_loop(path, keys, Verifying(script=(failed, {"ranks": []}) * 4, **children), rules=("web-1", "mcp-1"))
    ends = loop_entries("loop_turn_end")
    assert [e["data"].get("infrastructure", False) for e in ends] == [True, False, True] and "verify" in ends[2]["data"]
    assert stopped["reason"] == "infrastructure"


def test_two_failed_verify_steps_after_one_that_succeeded_stop_the_loop(tmp_path, keys):  # noqa: F811
    # The count runs from the last verify step that succeeded: ok, nothing to plan, failed, nothing to plan, failed.
    path = loop_scope(tmp_path, keys, block=CHECK, loop_turns_max=8)
    children = VerifyByTurn([(0, True), (0, True), (2, False)], script=({}, {"ranks": []}) * 4)
    _, stopped, _ = run_loop(path, keys, children, rules=("web-1", "mcp-1"))
    assert [e["data"].get("infrastructure", False) for e in loop_entries("loop_turn_end")] == [False, False, True, False, True]
    assert stopped["reason"] == "infrastructure"


@pytest.mark.parametrize(("end", "steps"), [
    ({"outcome": "halted", "step": "estimate"}, {}),
    ({"outcome": "halted", "step": "run", "ranks": [1]}, {}),
    ({"outcome": "halted", "run_exit": 0, "verify": {"step": "size"}}, {"run": False}),
    ({"outcome": "halted", "run_exit": 0, "verify": {"findings": ["f-1"], "left": [], "step": "verify"}}, {"run": False}),
    ({"outcome": "timed_out", "step": "run", "infrastructure": True}, {"run": True}),
    ({"outcome": "timed_out", "run_exit": 0, "verify": {"findings": ["f-1"], "left": [], "step": "verify"}, "infrastructure": True},
     {"run": False, "verify": True}),
], ids=["estimate halted", "run halted", "dry run halted", "verify halted", "run past its time", "verify past its time"])
def test_a_step_stopped_at_a_halt_is_no_step_the_count_of_failed_ones_reads(end, steps):
    # A halt ends the loop; the count of failed steps leaves a halted step out, so it is never named as infrastructure
    # beside the halt. A step past its time is a failed one.
    turn = campaign.Turn(entry={"seq": 1, "kind": "loop_turn", "data": {}}, end={"seq": 2, "kind": "loop_turn_end", "data": end})
    assert campaign._steps(turn) == steps
