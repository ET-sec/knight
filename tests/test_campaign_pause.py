"""knight pause holds a campaign loop too: src/knight/campaign.py `Supervisor.hold`.

The children are test_campaign_turn's stand-ins and the flag is the real one, written by control.write_pause. campaign's
sleep is taken by a list of steps, one for each look of a held loop, so no test waits; a loop that never looks fails by
what it started."""

import os

import pytest
import test_campaign_stops as stops
from test_campaign_ledger import Chain
from test_campaign_turn import ENGAGEMENT, Children, kinds, loop_entries, loop_scope, start  # noqa: F401 - fixture and helpers
from test_decision import home, keys  # noqa: F401 - fixtures

from knight import audit, campaign, commitsvc, control


def pause():
    control.write_pause(ENGAGEMENT, control.DEFAULT_REASON, "operator", os.getpid())


def let_go():
    """What knightd does for knight continue: its entry first, then the flag goes."""
    entry = audit.append(ENGAGEMENT, "sched", {"op": "continue", "client": "operator", "presence": "terminal"})
    control.clear_pause(ENGAGEMENT)
    return entry


def looks(monkeypatch, *steps, ctrl_c=False):
    """Each look of a held loop takes the next step. A look past the last one fails the test, or with `ctrl_c` ends the
    loop as Ctrl+C does: that alone would end pytest too, and with it every test after this one."""
    left, seen = list(steps), []

    def sleep(seconds):
        seen.append(seconds)
        if not left:
            if ctrl_c:
                raise KeyboardInterrupt
            pytest.fail(f"the loop was still held at look {len(seen)}")
        left.pop(0)()

    monkeypatch.setattr(campaign.time, "sleep", sleep)
    return seen


def every_look_checks(monkeypatch):
    """Every look runs the whole stop check, as the one look in thirty does."""
    monkeypatch.setattr(campaign, "HOLD_CHECK_SECONDS", 0.0, raising=False)


def loop_kinds():
    return [k for k in kinds() if k.startswith("loop_") or k == "sched"]


def test_a_loop_paused_before_its_turn_starts_nothing_until_knight_continue(loop_scope, keys, monkeypatch):  # noqa: F811
    children, said = Children(), []
    pause()
    seen = looks(monkeypatch, lambda: children.started and pytest.fail("a held loop started a child"), lambda: None, let_go)
    sup, code = start(loop_scope, keys, children, say=said.append)
    assert code == 0 and len(seen) == 3 and len(children.ran) == 3
    assert loop_kinds() == ["loop_started", "loop_paused", "sched", "loop_resumed", "loop_turn", "loop_reserve", "loop_turn_end", "loop_stopped"]
    (held,), (gone,) = loop_entries("loop_paused"), loop_entries("loop_resumed")
    assert held["data"] == {"loop": sup.loop_id, "reason": "operator_pause", "turn": None}
    assert gone["data"] == {"loop": sup.loop_id, "reason": "operator_pause", "paused_entry": held["seq"], "continue_entry": loop_entries("sched")[0]["seq"]}
    assert [line for line in said if "held by knight pause: it starts no call until knight continue lab-001" in line]


def test_a_pause_that_lands_while_the_loop_sizes_its_step_holds_the_step_and_loses_no_turn(loop_scope, keys, monkeypatch):  # noqa: F811
    class Late(Children):
        def __call__(self, argv, capture, seconds, **more):
            if "--estimate" in argv:
                pause()
            return super().__call__(argv, capture, seconds, **more)

    children = Late()
    looks(monkeypatch, lambda: children.ran and pytest.fail("a held loop ran its calls"), let_go)
    _, code = start(loop_scope, keys, children)
    assert code == 0 and [c["rank"] for c in children.ran] == [1, 2, 3]
    assert loop_kinds() == ["loop_started", "loop_turn", "loop_paused", "sched", "loop_resumed", "loop_reserve", "loop_turn_end", "loop_stopped"]
    assert loop_entries("loop_paused")[0]["data"]["turn"] == 1 and loop_entries("loop_stopped")[0]["data"]["people_needed"] == 1


def test_a_pause_that_lands_between_the_look_and_the_reserve_holds_the_step(loop_scope, keys, monkeypatch):  # noqa: F811
    children, real = Children(), campaign.Supervisor.append

    def append(self, kind, data, check=None, lead=None):
        if kind == "loop_reserve" and "loop_paused" not in kinds():
            pause()
        return real(self, kind, data, check=check, lead=lead)

    monkeypatch.setattr(campaign.Supervisor, "append", append)
    looks(monkeypatch, let_go)
    _, code = start(loop_scope, keys, children)
    assert code == 0 and loop_kinds() == ["loop_started", "loop_turn", "loop_paused", "sched", "loop_resumed", "loop_reserve", "loop_turn_end", "loop_stopped"]


def test_a_flag_taken_away_by_hand_lets_nothing_go(loop_scope, keys, monkeypatch):  # noqa: F811
    children, said = Children(), []
    audit.append(ENGAGEMENT, "sched", {"op": "continue", "client": "operator", "presence": "terminal"})  # an older continue answers nothing
    pause()
    looks(monkeypatch, lambda: control.clear_pause(ENGAGEMENT), lambda: None, lambda: None, pause, let_go)
    _, code = start(loop_scope, keys, children, say=said.append)
    assert code == 0 and len(children.ran) == 3 and loop_kinds().count("loop_paused") == loop_kinds().count("loop_resumed") == 1
    assert len([line for line in said if "stays held: the pause flag is gone and there is no knight continue after it" in line]) == 1


def in_its_place(what):
    path = control.pause_path(ENGAGEMENT)
    path.parent.mkdir(parents=True, exist_ok=True)
    if what == "a folder":
        path.mkdir()
    elif what == "a link to nowhere":
        path.symlink_to(path.parent / "nowhere")
    else:
        path.write_text("not json", encoding="utf-8")
    return path


@pytest.mark.parametrize("what", ["a folder", "a link to nowhere", "a broken file"])
def test_a_flag_that_cannot_be_read_holds_the_loop(loop_scope, keys, monkeypatch, what):  # noqa: F811
    path, children = in_its_place(what), Children()

    def cleared():
        audit.append(ENGAGEMENT, "sched", {"op": "continue", "client": "operator", "presence": "terminal"})
        path.rmdir() if what == "a folder" else path.unlink()

    looks(monkeypatch, lambda: children.started and pytest.fail("a held loop started a child"), cleared)
    _, code = start(loop_scope, keys, children)
    assert code == 0 and loop_kinds()[1:4] == ["loop_paused", "sched", "loop_resumed"]


def test_a_pause_folder_that_cannot_be_looked_into_holds(home, monkeypatch):  # noqa: F811
    real = os.lstat

    def lstat(path, *args, **kwargs):
        if str(path).endswith(f"{ENGAGEMENT}.json"):
            raise PermissionError(13, "Permission denied")
        return real(path, *args, **kwargs)

    assert campaign.flagged(ENGAGEMENT) is False
    monkeypatch.setattr(audit.os, "lstat", lstat)
    assert campaign.flagged(ENGAGEMENT) is True


def test_a_halt_stands_above_the_pause(loop_scope, keys, monkeypatch):  # noqa: F811
    children = Children()
    pause()

    def halt():
        audit.append(ENGAGEMENT, "halt", {"reason": "stop", "by": "tester"})
        monkeypatch.setattr(audit, "halted", lambda engagement: True)

    looks(monkeypatch, halt)
    _, code = start(loop_scope, keys, children)
    (stopped,) = loop_entries("loop_stopped")
    assert code == 0 and children.started == [] and stopped["data"]["reason"] == "halt" and "loop_paused" not in stopped["data"]["also"]
    assert loop_kinds() == ["loop_started", "loop_paused", "loop_stopped"]


def test_a_halt_that_came_and_was_lifted_while_the_loop_was_held_still_stops_it(loop_scope, keys, monkeypatch):  # noqa: F811
    children = Children()
    pause()

    def came_and_went():
        audit.append(ENGAGEMENT, "halt", {"reason": "stop", "by": "tester"})
        audit.append(ENGAGEMENT, "resume", {"halt_entry": None})
        let_go()

    looks(monkeypatch, came_and_went)
    start(loop_scope, keys, children)
    assert children.started == [] and loop_entries("loop_stopped")[0]["data"]["reason"] == "halt" and loop_entries("loop_resumed") == []


def test_a_window_that_ends_while_the_loop_is_held_stops_it(loop_scope, keys, monkeypatch):  # noqa: F811
    children = Children()
    pause()
    every_look_checks(monkeypatch)
    looks(monkeypatch, lambda: monkeypatch.setattr(campaign.Supervisor, "scope_problem", lambda self: "window_ended"))
    start(loop_scope, keys, children)
    assert children.started == [] and loop_entries("loop_stopped")[0]["data"]["reason"] == "window_ended"


def test_ctrl_c_ends_a_held_loop(loop_scope, keys, monkeypatch):  # noqa: F811
    children = Children()
    pause()
    looks(monkeypatch, ctrl_c=True)
    with pytest.raises(KeyboardInterrupt):
        start(loop_scope, keys, children)
    assert children.started == [] and loop_kinds() == ["loop_started", "loop_paused", "loop_stopped"]
    assert loop_entries("loop_stopped")[0]["data"]["reason"] == "operator_stop"


def test_a_second_pause_before_the_resume_is_written_keeps_the_loop_held(loop_scope, keys, monkeypatch):  # noqa: F811
    children, real, again = Children(), campaign.Supervisor.append, []

    def append(self, kind, data, check=None, lead=None):
        if kind == "loop_resumed" and not again:
            again.append(1)
            pause()
        return real(self, kind, data, check=check, lead=lead)

    monkeypatch.setattr(campaign.Supervisor, "append", append)
    pause()
    looks(monkeypatch, let_go, lambda: children.started and pytest.fail("a held loop started a child"), let_go)
    _, code = start(loop_scope, keys, children)
    assert code == 0 and again == [1] and loop_kinds()[:5] == ["loop_started", "loop_paused", "sched", "sched", "loop_resumed"]


def test_another_writers_loop_paused_is_still_a_stop(loop_scope, keys):  # noqa: F811
    class Other(Children):
        def __call__(self, argv, capture, seconds, **more):
            if argv[0] == "plan" and "--estimate" not in argv:
                loop = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "loop_started"][-1]["data"]["loop"]
                audit.append(ENGAGEMENT, "loop_paused", {"loop": loop, "reason": "x"})
            return super().__call__(argv, capture, seconds, **more)

    children = Other()
    start(loop_scope, keys, children)
    assert children.ran == [] and loop_entries("loop_stopped")[0]["data"]["reason"] == "loop_paused"


# --- a pause takes no stop away ---------------------------------------------------------------------
# The loop counts trouble since its mark (Loop.since), and the resume of a pause moved that mark past the turn the pause
# came in: a run whose dispatcher died, refusals the chain does not hold and two failed steps no longer stopped it, and it
# ran all six signed turns. Each row runs with no pause and with one, and both must stop at the same turn for the same reason.


class Paused(stops.Turns):
    """Turns with one knight pause, written while the `child` (plan or estimate) of turn `at` + 1 runs; none when `at` is None."""

    def __init__(self, script, at, child="estimate"):
        super().__init__(script=script)
        self.at, self.child = at, child

    def __call__(self, argv, capture, seconds, hold=()):
        plans = argv[0] == "plan" and "--estimate" not in argv
        if self.at is not None and self.turn + plans == self.at and (plans if self.child == "plan" else "--estimate" in argv):
            pause()
        return super().__call__(argv, capture, seconds, hold)


def stop_of(tmp_path, keys, monkeypatch, children, rules=("web-1",), **limits):  # noqa: F811
    """How many turns the loop ran and why it stopped, each pause answered by knight continue at the loop's next look."""
    looks(monkeypatch, *[let_go] * 3)
    _, stopped, _ = stops.run_loop(stops.loop_scope(tmp_path, keys, **limits), keys, children, rules=rules)
    held = len(loop_entries("loop_paused"))
    assert held == len(loop_entries("loop_resumed")) == (children.at is not None), "the pause did not hold the loop once"
    return len(loop_entries("loop_turn")), stopped["reason"]


@pytest.mark.parametrize("at", [None, 0], ids=["no pause", "a pause in the turn"])
def test_a_dead_dispatcher_stops_the_loop_though_a_pause_came_in_its_turn(home, tmp_path, keys, monkeypatch, at):  # noqa: F811
    children = Paused(({"run_exit": campaign.RUN_ERROR}, {}), at)
    assert stop_of(tmp_path, keys, monkeypatch, children) == (1, "infrastructure")


@pytest.mark.parametrize("at", [None, 0], ids=["no pause", "a pause in the turn"])
def test_refusals_the_chain_does_not_hold_stop_the_loop_though_a_pause_came_in_their_turn(home, tmp_path, keys, monkeypatch, at):  # noqa: F811
    children = Paused(({"run_exit": campaign.RUN_REFUSED}, {}), at)
    assert stop_of(tmp_path, keys, monkeypatch, children) == (1, "injection_suspected")


@pytest.mark.parametrize("at", [None, 0, 1], ids=["no pause", "a pause in the first turn", "a pause in the second turn"])
def test_two_failed_steps_stop_the_loop_though_a_pause_came_in_their_turns(home, tmp_path, keys, monkeypatch, at):  # noqa: F811
    children = Paused(({"run_exit": 5}, {"run_exit": 5}, {}), at)
    assert stop_of(tmp_path, keys, monkeypatch, children) == (2, "infrastructure")


@pytest.mark.parametrize("at", [None, 0], ids=["no pause", "a pause in the first turn"])
@pytest.mark.parametrize(("script", "rules", "limits", "expected"), [
    (({"plan_exit": 4, "exit_as_given": True}, {"plan_exit": 4, "exit_as_given": True}, {}), ("web-1",), {}, (2, "plan_failed")),
    (({"statuses": {1: "failed", 2: "failed", 3: "failed"}, "run_exit": 1},), ("web-1", "mcp-1"), {"loop_no_progress_turns": 2}, (2, "no_progress")),
    (({"ranks": ()},), ("web-1", "mcp-1"), {}, (2, "rules_exhausted")),
], ids=["two failed plans", "no progress", "nothing left to plan"])
def test_the_other_stops_that_count_turns_count_them_over_a_pause(home, tmp_path, keys, monkeypatch, script, rules, limits, expected, at):  # noqa: F811
    assert stop_of(tmp_path, keys, monkeypatch, Paused(script, at, child="plan"), rules=rules, **limits) == expected


def test_only_a_resume_of_the_loops_own_hold_leaves_its_mark():
    chain = Chain()
    started = chain.start()
    held = chain.add("loop_paused", loop="L1", reason="operator_pause")
    assert (campaign.loop(chain).state, campaign.loop(chain).held_by) == ("paused", held["seq"])
    chain.add("loop_resumed", loop="L1", reason="operator_pause")
    assert (campaign.loop(chain).state, campaign.loop(chain).since, campaign.loop(chain).held_by) == ("running", started["seq"], None)
    for data in ({}, {"reason": "operator"}, {"reason": ["operator_pause"]}):
        chain.add("loop_paused", loop="L1", reason="x")
        fresh = chain.add("loop_resumed", loop="L1", **data)
        assert campaign.loop(chain).since == fresh["seq"], data


# --- the four Lows of that read ------------------------------------------------------------------------------------------


def test_a_continue_that_slips_in_before_the_loops_own_entry_lets_it_go(loop_scope, keys, monkeypatch):  # noqa: F811
    real, once = campaign.Supervisor.append, []

    def append(self, kind, data, check=None, lead=None):
        if kind == "loop_paused" and not once:
            once.append(1)
            let_go()
        return real(self, kind, data, check=check, lead=lead)

    monkeypatch.setattr(campaign.Supervisor, "append", append)
    pause()
    looks(monkeypatch, lambda: None)
    _, code = start(loop_scope, keys, Children())
    assert code == 0 and loop_kinds()[:4] == ["loop_started", "sched", "loop_paused", "loop_resumed"]


def test_a_second_pause_taken_away_by_hand_lets_nothing_go_though_the_first_was_answered(loop_scope, keys, monkeypatch):  # noqa: F811
    children, said = Children(), []
    pause()
    looks(monkeypatch, lambda: (let_go(), pause()), lambda: control.clear_pause(ENGAGEMENT), lambda: children.started and pytest.fail("a held loop started a child"), pause, let_go)
    _, code = start(loop_scope, keys, children, say=said.append)
    (gone,) = loop_entries("loop_resumed")
    assert code == 0 and gone["data"]["continue_entry"] == loop_entries("sched")[-1]["seq"] and len(loop_entries("sched")) == 2
    assert len([line for line in said if "stays held: the pause flag is gone and there is no knight continue after it" in line]) == 1


def test_a_loop_that_stays_held_reads_its_chain_no_more_often_than_a_paused_one(loop_scope, keys, monkeypatch):  # noqa: F811
    children, real, read = Children(), campaign.Supervisor.entries, []
    pause()
    monkeypatch.setattr(campaign.Supervisor, "entries", lambda self: (read.append(1), real(self))[1])
    before = []
    seen = looks(monkeypatch, lambda: (before.append(len(read)), control.clear_pause(ENGAGEMENT)), *[lambda: None] * 20, ctrl_c=True)
    with pytest.raises(KeyboardInterrupt):
        start(loop_scope, keys, children)
    # One read as the flag goes, and none in the twenty looks after it; the stop itself reads a few.
    assert len(seen) == 22 and len(read) - before[0] < 8 and children.started == []


def test_another_writers_loop_paused_under_the_loops_own_hold_is_a_stop_too(loop_scope, keys, monkeypatch):  # noqa: F811
    children = Children()
    pause()
    looks(monkeypatch, lambda: audit.append(ENGAGEMENT, "loop_paused", {"loop": loop_entries("loop_started")[-1]["data"]["loop"], "reason": "x"}), let_go)
    start(loop_scope, keys, children)
    assert children.started == [] and loop_entries("loop_resumed") == [] and loop_entries("loop_stopped")[0]["data"]["reason"] == "loop_paused"


def test_the_loops_copies_are_the_words_of_the_modules_that_write_them():
    assert (campaign.PAUSE_FOLDER, campaign.PAUSE_SUFFIX, campaign.SCHED) == (control.PAUSE_FOLDER, control.SUFFIX, commitsvc.SCHED)
    assert "continue" in commitsvc.RECORD_OPS and campaign.HOLD_LOOK_SECONDS <= 1 < campaign.HOLD_CHECK_SECONDS <= 60
