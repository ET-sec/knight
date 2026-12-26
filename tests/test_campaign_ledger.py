"""The campaign loop's ledger (src/knight/campaign.py): what a loop is, what it spent and what stops it, counted from
the audit chain alone. Most tests build a chain by hand, since every function is a function of a list of entries; the
drift tests at the end hold the ledger's copied constants and its reading of real entries to the modules that write
them."""

import dataclasses
import json
import subprocess
import sys
import threading
import typing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import childenv
import pytest
from opabin import needs_opa
from test_decision import docker, home, keys, planned, signed  # noqa: F401 - fixtures, and the helpers that sign and plan a lab scope

from knight import audit, campaign, commit, credential, decision, failure, findings, profile, reconcile, run, scope, signer

ROOT = Path(__file__).resolve().parents[1]
BASE = datetime(2026, 11, 29, tzinfo=UTC)
STAMP = "%Y-%m-%dT%H:%M:%S.%fZ"
LIMITS = {"loop_turns_max": 3, "loop_calls_max": 400, "loop_tool_seconds_max": 7200, "loop_requests_max": 100000, "loop_no_progress_turns": 3}


def whole(seconds):
    """A hard deadline `seconds` after BASE, as a call start records one (commit.DEADLINE_FORMAT)."""
    return (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Chain(list):
    """A chain built by hand: each entry takes the next number and a time one second after the one before it."""

    def add(self, kind, at=None, **data):
        seq = len(self)
        when = (BASE + timedelta(seconds=seq if at is None else at)).strftime(STAMP)
        entry = {"seq": seq, "time": when, "engagement": "lab-001", "kind": kind, "prev": f"{seq - 1:064x}", "data": data, "sync": "full", "hash": f"{seq:064x}"}
        self.append(entry)
        return entry

    def start(self, loop="L1"):
        return self.add("loop_started", loop=loop)

    def turn(self, number, loop="L1", rules="web-1"):
        return self.add("loop_turn", loop=loop, turn=number, rules=rules, run_id=f"{loop}.t{number}")

    def reserve(self, number, calls, seconds, requests, step="run", bound="cap", loop="L1"):
        run_id = f"{loop}.t{number}" + (".verify" if step == "verify" else "")
        return self.add("loop_reserve", loop=loop, turn=number, step=step, run_id=run_id, calls=calls, seconds=seconds, requests=requests, requests_bound=bound)

    def call(self, run_id, status="done", kind="call", **more):
        return self.add(kind, run_id=run_id, status=status, **more)

    def ran(self, run_id, took, status="done", kind="call", most=1000, **more):
        """A call that reached its commit: its `call_started`, with a hard deadline `most` seconds on, and the entry
        that closes it, written `took` seconds after the start. Returns the closing entry."""
        at = len(self)
        start = self.add("call_started", run_id=run_id, deadline=whole(at + most))
        return self.add(kind, at=at + took, run_id=run_id, status=status, start_entry=start["seq"], **more)

    def end(self, number, outcome="done", loop="L1", **own):
        return self.add("loop_turn_end", loop=loop, turn=number, outcome=outcome, **own)


def refused(chain, run_id, **more):
    return chain.call(run_id, "refused", **({"failure_class": failure.TARGET_CAUSED} | more))


def ack_for(chain, pause, run_id, private, **said):
    """An acknowledgement of `pause` for `run_id`, signed with `private` as audit.acknowledge signs one: by the pair, as
    its format 2 document. These chains hold no signer_pair entry, so nothing in them is Ed25519 history."""
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    body = {"engagement": "lab-001", "run_id": run_id, "acknowledge": "pause", "pause_entry": named, "operator": "operator-1", "time": "2026-11-29T00:00:00Z"} | said
    text = json.dumps(body, sort_keys=True)
    return chain.add(audit.ACKNOWLEDGED, run_id=run_id, operator="operator-1", pause_entry=named, statement=text,
                     signature=signer.sign("acknowledge", text.encode(), scope.private_pair(private)), signer={"kind": "pair"})


# --- turns and the loop's identity and state -------------------------------------


def test_no_loop_entries_mean_no_loop_and_nothing_spent():
    chain = Chain()
    chain.add("note")
    chain.call("r1", seconds=5.0)
    assert campaign.loop(chain) is None and campaign.turns(chain) == []
    assert campaign.spent(chain) == campaign.Spent() == campaign.Spent(0, 0, 0.0, 0, False)
    assert campaign.refusals(chain, None) == 0 and campaign.idle_turns(chain) == 0
    assert campaign.loop([]) is None and campaign.spent([]) == campaign.Spent()


def test_the_loop_is_the_newest_started_one_with_its_own_turns_and_state():
    chain = Chain()
    chain.add("loop_started", loop=7)  # an id that is no text names no loop
    assert campaign.loop(chain) is None
    first = chain.start("L1")
    assert campaign.loop(chain) == campaign.Loop("L1", first, "running", first["seq"], ())
    chain.turn(1, "L1")
    chain.end(1, loop="L1")
    chain.add("loop_stopped", loop="L1", reason="one_turn")
    assert campaign.loop(chain).state == "stopped"
    second = chain.start("L2")
    chain.add("loop_paused", loop="L1")  # another loop's entries change nothing
    chain.add("loop_stopped", loop="L1")
    current = campaign.loop(chain)
    assert (current.id, current.started, current.state, current.since, current.turns) == ("L2", second, "running", second["seq"], ())
    chain.turn(1, "L2")
    chain.reserve(1, 2, 60, 100, loop="L2")
    chain.reserve(1, 1, 30, 10, step="verify", loop="L2")
    current = campaign.loop(chain)
    assert [t.name for t in current.turns] == [("L2", 1)] and current.open_turn is current.turns[0]
    assert current.run_ids == {"L2.t1", "L2.t1.verify"} == current.turns[0].run_ids
    chain.end(1, loop="L2")
    chain.turn(2, "L2")
    current = campaign.loop(chain)
    assert [t.name for t in current.turns] == [("L2", 1), ("L2", 2)] and current.open_turn is current.turns[1]
    assert current.run_ids == {"L2.t1", "L2.t1.verify", "L2.t2"}
    chain.end(2, loop="L2")
    assert campaign.loop(chain).open_turn is None


def test_a_loop_is_paused_until_resumed_and_stopped_for_good():
    chain = Chain()
    started = chain.start()
    assert (campaign.loop(chain).state, campaign.loop(chain).since) == ("running", started["seq"])
    chain.add("loop_paused", loop="L1", reason="awaiting_signature")
    assert (campaign.loop(chain).state, campaign.loop(chain).since) == ("paused", started["seq"])
    resumed = chain.add("loop_resumed", loop="L1")
    assert (campaign.loop(chain).state, campaign.loop(chain).since) == ("running", resumed["seq"])
    chain.add("loop_paused", loop="L1", reason="operator")
    again = chain.add("loop_resumed", loop="L1")
    assert (campaign.loop(chain).state, campaign.loop(chain).since) == ("running", again["seq"])
    chain.add("loop_stopped", loop="L1", reason="budget")
    assert (campaign.loop(chain).state, campaign.loop(chain).since) == ("stopped", again["seq"])
    # Nothing after its loop_stopped changes a loop: no later entry that carries its id pauses or resumes it.
    chain.add("loop_resumed", loop="L1")
    chain.add("loop_paused", loop="L1")
    assert (campaign.loop(chain).state, campaign.loop(chain).since) == ("stopped", again["seq"])


def test_an_entry_before_loop_started_that_carries_its_id_changes_nothing():
    chain = Chain()
    chain.add("loop_stopped", loop="L1")
    chain.add("loop_paused", loop="L1")
    chain.turn(1)
    chain.end(1)
    started = chain.start()
    current = campaign.loop(chain)
    assert (current.state, current.since, current.turns) == ("running", started["seq"], ())
    assert campaign.spent(chain).turns == 1  # the turn is still charged to the engagement


def test_a_reserve_and_a_turn_end_belong_to_the_newest_open_turn_of_their_name():
    chain = Chain()
    chain.start()
    one = chain.turn(1)
    r1 = chain.reserve(1, 1, 10, 10)
    e1 = chain.end(1)
    two = chain.turn(2)
    r2 = chain.reserve(2, 2, 20, 20)
    r3 = chain.reserve(2, 3, 30, 30, step="verify")
    found = campaign.turns(chain)
    assert [(t.entry, t.reserves, t.end) for t in found] == [(one, [r1], e1), (two, [r2, r3], None)]
    assert found[0].counted_again and not found[1].counted_again


def test_two_open_turns_of_one_name_give_the_reserve_and_the_end_to_the_newer():
    # The test above never held two open turns of one name, so the oldest would have passed for the newest.
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.turn(1)
    chain.reserve(1, 1, 1, 1)
    chain.end(1)
    assert [(len(t.reserves), t.end is None) for t in campaign.turns(chain)] == [(0, True), (1, False)]


def test_a_turn_of_another_loop_written_after_the_newest_start_is_not_the_newest_loops():
    # Every other test writes another loop's turns before the newest loop_started.
    chain = Chain()
    chain.start("L1")
    chain.start("L2")
    chain.turn(1, "L1")
    refused(chain, "L1.t1")
    current = campaign.loop(chain)
    assert current.id == "L2" and current.turns == () and current.run_ids == set() and current.open_turn is None
    assert campaign.refusals(chain, None) == 0 and campaign.spent(chain).turns == 1


def test_a_run_id_that_is_no_text_names_no_run():
    chain = Chain()
    chain.start()
    chain.turn(1)["data"]["run_id"] = ["L1.t1"]
    chain.reserve(1, 1, 1, 1)["data"]["run_id"] = {"id": "L1.t1"}
    chain.reserve(1, 1, 1, 1, step="verify")
    turn = campaign.turns(chain)[0]
    assert turn.run_id is None and turn.run_ids == {"L1.t1.verify"}
    chain.call("L1.t1")
    assert campaign.progress(chain, turn) is False
    chain[1]["data"]["run_id"] = "L1.t1"
    assert campaign.turns(chain)[0].run_id == "L1.t1" and campaign.progress(chain, campaign.turns(chain)[0]) is True


@pytest.mark.parametrize("build,kind", [
    (lambda c: c.reserve(1, 1, 1, 1), "loop_reserve"),
    (lambda c: c.end(1), "loop_turn_end"),
    (lambda c: (c.turn(1), c.end(1), c.end(1)), "loop_turn_end"),
    (lambda c: (c.turn(1), c.end(1), c.reserve(1, 1, 1, 1)), "loop_reserve"),
    (lambda c: (c.turn(1), c.reserve(2, 1, 1, 1)), "loop_reserve"),
    (lambda c: (c.turn(1), c.reserve(1, 1, 1, 1, loop="L2")), "loop_reserve"),
])
def test_a_reserve_or_an_end_that_names_no_open_turn_stops_the_count(build, kind):
    chain = Chain()
    chain.start()
    build(chain)
    words = f"audit entry {len(chain) - 1} ({kind}) names a turn the chain holds no open loop_turn for, so the loop's spend cannot be counted"
    for read in (campaign.turns, campaign.spent, campaign.loop, lambda c: campaign.budget_problem(c, LIMITS)):
        with pytest.raises(campaign.CampaignError) as refused_:
            read(chain)
        assert str(refused_.value) == words


# --- what is spent -----------------------------------------------------------------
# A call is charged the time from its `call_started` entry to the entry that closes
# it, never more than the span to the hard deadline its start records; when either time cannot be read, or the end is
# before the start, it is charged that whole span. No entry holds a tool's measured seconds, and none is read.


def two_loops():
    """A stopped loop of two closed turns, then a second loop with one open turn."""
    chain = Chain()
    chain.start("L1")
    chain.turn(1, "L1")
    chain.reserve(1, 5, 300, 1000, loop="L1")
    chain.ran("L1.t1", 10.5)
    chain.ran("L1.t1", 2, "failed")
    chain.end(1, loop="L1")
    chain.turn(2, "L1")
    chain.reserve(2, 4, 240, 800, bound="floor", loop="L1")
    chain.ran("L1.t2", 1.25)
    chain.end(2, loop="L1")
    chain.add("loop_stopped", loop="L1", reason="operator")
    chain.start("L2")
    chain.turn(1, "L2")
    chain.reserve(1, 7, 420, 50, loop="L2")
    chain.ran("L2.t1", 3.0)
    return chain


def test_a_restart_counts_the_same():
    chain = two_loops()
    # One budget per engagement, across every loop: 3 turns; the closed turns at their calls (2 + 1) and the open one
    # at its reserve (7); requests at every reserve; a floor since one reserve declared a floor.
    expected = campaign.Spent(turns=3, calls=10, seconds=10.5 + 2 + 1.25 + 420, requests=1850, floor=True)
    assert campaign.spent(chain) == expected
    # A process that starts again holds nothing but the chain it reads, and counts the same from it.
    assert campaign.spent(json.loads(json.dumps(chain))) == expected
    assert campaign.spent(list(chain)) == expected
    # The second loop's start reset nothing: the first loop's spend is in every later count.
    before_second = next(e["seq"] for e in chain if e["data"].get("loop") == "L2")
    assert campaign.spent(chain[:before_second]) == campaign.Spent(2, 3, 13.75, 1800, True)


def test_an_open_turn_counts_at_its_reserve():
    chain = Chain()
    chain.start()
    chain.turn(1)
    assert campaign.spent(chain) == campaign.Spent(turns=1)
    chain.reserve(1, 10, 600, 5000)
    assert campaign.spent(chain) == campaign.Spent(1, 10, 600.0, 5000, False)
    # Three of its calls have finished. The turn is open, so it still counts all ten and the whole 600 seconds.
    for _ in range(3):
        chain.ran("L1.t1", 4.0)
    assert campaign.spent(chain) == campaign.Spent(1, 10, 600.0, 5000, False)
    chain.reserve(1, 2, 90, 6, step="verify")
    chain.ran("L1.t1.verify", 1.0)
    assert campaign.spent(chain) == campaign.Spent(1, 12, 690.0, 5006, False)
    # Closed, it counts the four calls made and their seconds; requests are never measured and stay at the reserve.
    chain.end(1)
    assert campaign.spent(chain) == campaign.Spent(1, 4, 13.0, 5006, False)


def test_a_turn_settled_after_a_crash_stays_at_its_reserve():
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 10, 600, 5000)
    chain.ran("L1.t1", 4.0)
    chain.end(1, outcome=campaign.SETTLED)
    assert campaign.SETTLED == "settled: after_crash"
    assert campaign.spent(chain) == campaign.Spent(1, 10, 600.0, 5000, False)
    assert not campaign.turns(chain)[0].counted_again


def test_a_turn_whose_plan_failed_is_still_charged():
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.end(1, outcome="plan_failed")
    chain.turn(2)
    chain.end(2, outcome="nothing_to_plan")
    assert campaign.spent(chain) == campaign.Spent(turns=2)
    assert campaign.budget_problem(chain, LIMITS, turns=1) is None
    chain.turn(3)
    chain.end(3, outcome="plan_failed")
    assert campaign.budget_problem(chain, LIMITS, turns=1) == "limits.loop_turns_max is 3: 3 spent and 1 more would pass it"


def test_spent_is_recounted_from_call_entries_and_not_from_the_loops_own_figures():
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 10, 600, 5000)
    for _ in range(4):
        chain.ran("L1.t1", 12.5)
    chain.ran("someone-elses-run", 99.0)
    # The turn end and the loop's stop claim nothing was spent. The count reads the four calls all the same.
    chain.end(1, calls=0, seconds=0, requests=0, spent={"calls": 0, "seconds": 0}, progress=False)
    chain.add("loop_stopped", loop="L1", reason="goal", totals={"turns": 0, "calls": 0, "seconds": 0, "requests": 0})
    assert campaign.spent(chain) == campaign.Spent(1, 4, 50.0, 5000, False)
    # A turn end that claims more than was done adds nothing either.
    chain.start("L2")
    chain.turn(1, "L2")
    chain.reserve(1, 3, 30, 7, loop="L2")
    chain.call("L2.t1", "refused")
    chain.end(1, loop="L2", calls=3, seconds=30)
    assert campaign.spent(chain) == campaign.Spent(2, 5, 50.0, 5007, False)


def test_a_call_counts_only_under_the_turns_own_run_ids_and_after_its_loop_turn():
    chain = Chain()
    chain.start()
    chain.ran("L1.t1", 50.0)  # before the turn was charged: another run's use of the id
    chain.turn(1)
    chain.reserve(1, 9, 900, 1)
    chain.ran("L1.t1", 1.0)
    chain.call("L1.t1", kind="osint_query")  # refused before its commit: a call, charged nothing
    chain.ran("L1.t10", 7.0)
    chain.ran(["L1.t1"], 7.0)  # a run id that is no text names no turn
    chain.add("note", run_id="L1.t1", start_entry=5)
    chain.end(1)
    late = chain.ran("L1.t1", 2.0)  # a late call under the turn's id is the turn's spend too
    assert campaign.spent(chain) == campaign.Spent(1, 3, 3.0, 1, False)
    assert [e["seq"] for e in campaign.calls_of(chain, campaign.turns(chain)[0])] == [6, 7, late["seq"]]


@pytest.mark.parametrize("bounds,floor", [(["cap"], False), (["cap", "cap"], False), (["floor"], True), (["cap", "floor"], True),
                                          (["floor", "cap"], True), ([None], True), (["CAP"], True), ([], False)])
def test_the_request_figure_is_a_floor_unless_every_reserve_declares_a_cap(bounds, floor):
    chain = Chain()
    chain.start()
    for number, bound in enumerate(bounds, 1):
        chain.turn(number)
        chain.reserve(number, 1, 1, 10, bound=bound)
        chain.end(number)
    assert campaign.spent(chain) == campaign.Spent(len(bounds), 0, 0.0, 10 * len(bounds), floor)


@pytest.mark.parametrize("key", ["calls", "seconds", "requests"])
@pytest.mark.parametrize("value", [None, -1, True, 1.0, "3", [3]])
@pytest.mark.parametrize("closed", [False, True])
def test_a_reserve_whose_figure_cannot_be_read_stops_the_count(key, value, closed):
    chain = Chain()
    chain.start()
    chain.turn(1)
    entry = chain.reserve(1, 1, 1, 1)
    entry["data"][key] = value
    if value is None:
        del entry["data"][key]
    if closed:
        chain.end(1)
    with pytest.raises(campaign.CampaignError) as refused_:
        campaign.spent(chain)
    assert str(refused_.value) == f"audit entry 2 (loop_reserve) holds no whole number of 0 or more under '{key}', so the loop's spend cannot be counted"
    entry["data"][key] = 0
    assert campaign.spent(chain).turns == 1


def one_call_turn(took=5.0, most=90, reserved_seconds=600, **call):
    """A closed turn of one call: its start at entry 3, with a hard deadline `most` seconds on, and its closing entry at
    entry 4, `took` seconds after the start. Returns the chain, the start and the closing entry."""
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 4, reserved_seconds, 1)
    closing = chain.ran("L1.t1", took, most=most, **call)
    chain.end(1)
    return chain, chain[3], closing


@pytest.mark.parametrize("took,charged", [(0, 0.0), (7, 7.0), (12.5, 12.5), (89.999999, 89.999999), (90, 90.0)])
@pytest.mark.parametrize("kind,status", [("call", "done"), ("call", "failed"), ("call", "halted"), ("osint_query", "done")])
def test_a_call_is_charged_the_time_from_its_start_entry_to_its_closing_entry(took, charged, kind, status):
    chain, start, closing = one_call_turn(took, kind=kind, status=status)
    assert (start["kind"], closing["data"]["start_entry"]) == ("call_started", 3)
    assert campaign.spent(chain) == campaign.Spent(1, 1, charged, 1, False)
    assert type(campaign.spent(chain).seconds) is float


@pytest.mark.parametrize("took, charged", [(90.000001, 90.000001), (91, 91.0), (210, 210.0), (210.000001, 210.0), (5000, 210.0), (86400 * 30, 210.0)])
def test_a_call_is_never_charged_more_than_the_span_to_its_hard_deadline_and_the_guards_grace(took, charged):
    # The closing entry's time includes the parsing after the tool, and a runner stalled past the hard deadline may
    # close its call late while the guard passed traffic up to its grace, so the charge runs that far and no further.
    chain, start, closing = one_call_turn(took, status="failed")
    assert campaign.spent(chain) == campaign.Spent(1, 1, charged, 1, False)


@pytest.mark.parametrize("when", [None, 1764374405, "", "soon", "2026-11-29T00:00:08", "2026-11-29 00:00:08.000000"])
def test_a_closing_entry_whose_time_cannot_be_read_charges_the_whole_span_to_the_deadline_and_the_guards_grace(when):
    chain, start, closing = one_call_turn(5.0)
    assert campaign.spent(chain).seconds == 5.0
    closing["time"] = when
    assert campaign.spent(chain) == campaign.Spent(1, 1, 210.0, 1, False)
    del closing["time"]
    assert campaign.spent(chain) == campaign.Spent(1, 1, 210.0, 1, False)


def test_a_closing_entry_written_before_its_start_charges_the_whole_span_to_the_deadline_and_the_guards_grace():
    # Only a clock that went backwards writes it so. The worst case is charged, never a negative span or nothing.
    chain, start, closing = one_call_turn(-0.000001)
    assert campaign.spent(chain) == campaign.Spent(1, 1, 210.0, 1, False)
    chain, start, closing = one_call_turn(-3600)
    assert campaign.spent(chain) == campaign.Spent(1, 1, 210.0, 1, False)


def test_a_call_whose_kill_was_not_confirmed_is_charged_the_whole_span_and_the_guards_grace():
    # Its closing entry says a container of the call may still run (audit.open_starts keeps its start open), and its
    # guard passes traffic for 120 seconds past the deadline.
    chain, start, closing = one_call_turn(5.0, status="failed", unstopped=True)
    assert campaign.spent(chain) == campaign.Spent(1, 1, 90.0 + 120.0, 1, False)
    # Only a plain false, or no word at all, says the kill was confirmed. Any other value is read
    # as not stopped, so a flag written another way fails toward spending.
    for other in (None, "true", "false", 1, 0, "", [], {}):
        closing["data"]["unstopped"] = other
        assert campaign.spent(chain).seconds == 210.0, other
    closing["data"]["unstopped"] = False
    assert campaign.spent(chain).seconds == 5.0
    del closing["data"]["unstopped"]
    assert campaign.spent(chain).seconds == 5.0


def test_no_figure_an_entry_holds_about_its_own_seconds_is_read():
    # Way B is not built, so no entry holds measured seconds, and a field that claims some changes nothing.
    chain, start, closing = one_call_turn(12.0, seconds=1.0)
    assert campaign.spent(chain) == campaign.Spent(1, 1, 12.0, 1, False)
    closing["data"]["seconds"] = 5000
    assert campaign.spent(chain) == campaign.Spent(1, 1, 12.0, 1, False)


def test_a_closing_entry_that_names_no_start_is_a_call_charged_nothing():
    # Its tool never started: refused before its commit.
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 4, 600, 1)
    refused_ = chain.call("L1.t1", "refused")
    chain.end(1)
    assert campaign.spent(chain) == campaign.Spent(1, 1, 0.0, 1, False)
    for odd in (None, "3", 3.0, True, [3]):
        refused_["data"]["start_entry"] = odd
        assert campaign.spent(chain) == campaign.Spent(1, 1, 0.0, 1, False), odd


@pytest.mark.parametrize("change", [
    lambda chain, start, closing: start["data"].pop("deadline"),
    lambda chain, start, closing: start["data"].update(deadline="soon"),
    lambda chain, start, closing: start["data"].update(deadline=1764374490),
    lambda chain, start, closing: start["data"].update(deadline="2026-11-29T00:01:33"),  # no zone
    lambda chain, start, closing: start["data"].update(deadline="2026-11-28T23:59:59Z"),  # before its own start
    lambda chain, start, closing: start.update(time="2026-11-29T00:00:03.000000"),  # no zone
    lambda chain, start, closing: start.update(time=None),
    lambda chain, start, closing: (closing["data"].update(start_entry=99), start["data"].update(run_id="another-run")),  # no such entry
    lambda chain, start, closing: (closing["data"].update(start_entry=1), start["data"].update(run_id="another-run")),  # the loop_turn
    lambda chain, start, closing: (start.update(kind="note")),  # the entry named is no call start
])
def test_a_call_whose_start_or_deadline_cannot_be_read_leaves_the_turns_seconds_at_its_reserve(change):
    # With no worst case to hold the charge to, nothing is charged on a guess: the turn counts its reserve.
    chain, start, closing = one_call_turn(5.0)
    change(chain, start, closing)
    assert campaign.spent(chain) == campaign.Spent(1, 1, 600.0, 1, False)


def test_a_deadline_at_the_start_itself_charges_the_grace_at_most_and_one_call_the_ledger_cannot_read_does_not_hide_the_rest():
    chain, start, closing = one_call_turn(5.0)
    start["data"]["deadline"] = "2026-11-29T00:00:03Z"
    assert campaign.spent(chain) == campaign.Spent(1, 1, 5.0, 1, False)
    closing["time"] = "soon"
    assert campaign.spent(chain) == campaign.Spent(1, 1, 120.0, 1, False)
    # Two readable calls and one that is not: the turn's seconds are its reserve, never the two alone.
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 4, 600, 1)
    chain.ran("L1.t1", 5.0)
    chain.ran("L1.t1", 6.0)
    lost = chain.ran("L1.t1", 1.0)
    chain.end(1)
    assert campaign.spent(chain) == campaign.Spent(1, 3, 12.0, 1, False)
    del chain[lost["data"]["start_entry"]]["data"]["deadline"]
    assert campaign.spent(chain) == campaign.Spent(1, 3, 600.0, 1, False)


def test_a_call_that_started_and_has_no_closing_entry_is_still_a_call():
    # Failed before its fix: a run child killed after its commit leaves a call_started and no outcome.
    # The turn then closed as done, the count read only closing entries, and the turn gave its whole reserve back while
    # the tool could still run to its hard deadline.
    chain = Chain()
    chain.start()
    chain.add("call_started", run_id="L1.t1", deadline=whole(500))  # before the turn
    chain.turn(1)
    chain.reserve(1, 1, campaign.most_seconds(60), 1)
    start = chain.add("call_started", run_id="L1.t1", deadline=whole(104))
    chain.add("call_started", run_id="another-run", deadline=whole(900))
    limits = dict(LIMITS, loop_calls_max=1, loop_tool_seconds_max=270)
    # Open, the turn counts its reserve, which covers the one call, the guard's grace included (way B).
    assert campaign.spent(chain) == campaign.Spent(1, 1, 390.0, 1, False)
    chain.end(1)
    assert start["seq"] == 4
    # Nothing closed it, so it is charged the whole span to its deadline and the guard's grace: its tool may still run.
    assert campaign.spent(chain) == campaign.Spent(1, 1, 100.0 + 120.0, 1, False)
    assert [e["seq"] for e in campaign.calls_of(chain, campaign.turns(chain)[0])] == [4]
    assert campaign.budget_problem(chain, limits, calls=1) == "limits.loop_calls_max is 1: 1 spent and 1 more would pass it"
    assert campaign.budget_problem(chain, limits, seconds=50) is None
    assert campaign.budget_problem(chain, limits, seconds=51) == "limits.loop_tool_seconds_max is 270: 220.0 spent and 51 more would pass it"
    # Once knight reconcile closes it as abandoned, long after, it is the same one call, never two, at the same
    # charge: nothing stopped its tool at its timeout, and its guard passed traffic
    # until the grace ran out, so the charge does not drop when the entry lands.
    closing = chain.add("call", at=9000, run_id="L1.t1", status="abandoned", start_entry=start["seq"])
    assert campaign.spent(chain) == campaign.Spent(1, 1, 100.0 + 120.0, 1, False)
    assert campaign.calls_of(chain, campaign.turns(chain)[0]) == [closing]


def test_an_open_start_beside_closed_calls_adds_one_call_and_one_it_cannot_read_keeps_the_seconds_reserve():
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 9, 600, 1, step="verify")
    chain.ran("L1.t1", 10.0)
    chain.call("L1.t1", "refused")
    lost = chain.add("call_started", run_id="L1.t1.verify", deadline=whole(27))
    chain.end(1)
    assert lost["seq"] == 6
    assert campaign.turns(chain)[0].run_ids == {"L1.t1", "L1.t1.verify"}
    assert campaign.spent(chain) == campaign.Spent(1, 3, 10.0 + 21.0 + 120.0, 1, False)
    assert [e["seq"] for e in campaign.calls_of(chain, campaign.turns(chain)[0])] == [4, 5, 6]
    # A start with no deadline it can read cannot be charged, so the turn's seconds stay at the reserve.
    del lost["data"]["deadline"]
    assert campaign.spent(chain) == campaign.Spent(1, 3, 600.0, 1, False)
    # Under a run id that is not the turn's, the lost start is another run's.
    lost["data"]["run_id"] = "another-run"
    assert campaign.spent(chain) == campaign.Spent(1, 2, 10.0, 1, False)


def test_a_lookup_of_many_questions_is_one_call_charged_to_its_last_answer():
    # Failed before its fix: a lookup writes one osint_query entry per question, each naming the one
    # call start it committed, and each was counted as a call. The lookup ends at the last of them.
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 4, 600, 1)
    first = chain.add("call_started", at=10, run_id="L1.t1", deadline=whole(110))
    for question, at in (("a", 12), ("b", 19.5), ("c", 15)):
        chain.add("osint_query", at=at, run_id="L1.t1", status="done", start_entry=first["seq"], question=question)
    second = chain.add("call_started", at=30, run_id="L1.t1", deadline=whole(130))
    chain.add("osint_query", at=31, run_id="L1.t1", status="done", start_entry=second["seq"])
    last = chain.add("osint_query", at=34, run_id="L1.t1", status="failed", start_entry=second["seq"])
    # Two lookups refused before any commit name no start: each is a call of its own, charged nothing.
    chain.call("L1.t1", "refused", kind="osint_query")
    chain.call("L1.t1", "refused", kind="osint_query")
    chain.end(1)
    assert (first["seq"], second["seq"]) == (3, 7)
    # 9.5 seconds to the latest answer of the first lookup, wherever it sits in the chain, and 4 for the second.
    assert campaign.spent(chain) == campaign.Spent(1, 4, 9.5 + 4.0, 1, False)
    assert [e["seq"] for e in campaign.calls_of(chain, campaign.turns(chain)[0])] == [5, last["seq"], 10, 11]
    # One answer of a lookup whose kill was not confirmed charges the whole span and the guard's grace, and so does
    # one whose time cannot be read.
    chain[4]["data"]["unstopped"] = True
    assert campaign.spent(chain) == campaign.Spent(1, 4, 100.0 + 120.0 + 4.0, 1, False)
    del chain[4]["data"]["unstopped"]
    chain[8]["time"] = "?"
    assert campaign.spent(chain) == campaign.Spent(1, 4, 9.5 + 100.0 + 120.0, 1, False)
    # The same start named under another turn's run id is that turn's call too: the starts are told apart per turn.
    chain.turn(2)
    chain.reserve(2, 1, 1, 1)
    chain.call("L1.t2", kind="osint_query", start_entry=first["seq"])
    chain.end(2)
    assert campaign.spent(chain).calls == 5


@pytest.mark.parametrize("outcome", [None, "settled: after_crash"])  # the text, so a missing constant fails a test and not the file
def test_an_open_or_settled_turn_whose_calls_come_to_more_than_its_reserve_counts_the_calls(outcome):
    # Failed before its fix: both stayed at the reserve when the chain already held more spend.
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 1, 10, 1)
    chain.add("call_started", run_id="L1.t1", deadline=whole(103))
    chain.ran("L1.t1", 5.0)
    chain.call("L1.t1", "refused")
    if outcome is not None:
        chain.end(1, outcome=outcome)
    # The open start is charged its span of 100 seconds and the guard's grace of 120; the call that ran, 5.
    assert campaign.spent(chain) == campaign.Spent(1, 3, 225.0, 1, False)
    # With a larger reserve, the reserve is what counts: neither figure is ever given back by such a turn.
    chain[2]["data"].update(calls=7, seconds=1000)
    assert campaign.spent(chain) == campaign.Spent(1, 7, 1000.0, 1, False)
    chain[2]["data"].update(calls=7, seconds=10)
    assert campaign.spent(chain) == campaign.Spent(1, 7, 225.0, 1, False)
    chain[2]["data"].update(calls=1, seconds=1000)
    assert campaign.spent(chain) == campaign.Spent(1, 3, 1000.0, 1, False)


def test_a_closed_turn_with_a_call_nobody_can_read_counts_what_was_read_when_that_is_more_than_its_reserve():
    # Failed before its fix: one unreadable call put the whole turn at its reserve, below the seconds
    # the other calls already came to.
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 9, 100, 1)
    for _ in range(3):
        chain.ran("L1.t1", 80.0)
    lost = chain.ran("L1.t1", 1.0)
    chain.end(1)
    start = chain[lost["data"]["start_entry"]]
    deadline = start["data"].pop("deadline")
    assert campaign.spent(chain) == campaign.Spent(1, 4, 240.0, 1, False)
    # Readable throughout, the same turn gives its reserve back and counts its calls alone.
    start["data"]["deadline"] = deadline
    assert campaign.spent(chain) == campaign.Spent(1, 4, 241.0, 1, False)
    chain[2]["data"]["seconds"] = 5000
    assert campaign.spent(chain) == campaign.Spent(1, 4, 241.0, 1, False)


def test_a_reserve_counts_each_call_at_the_most_its_charge_can_come_to():
    assert (campaign.CALL_BUDGET_SECONDS, campaign.TOOL_GRACE_SECONDS) == (commit.CALL_BUDGET_SECONDS, commit.TOOL_GRACE_SECONDS) == (180, 30)
    assert campaign.most_seconds(60) == 390 and campaign.most_seconds(0) == 330 and campaign.most_seconds(900) == 1230
    # The longest span the harness gives a call from its start to its hard deadline: a start written as the budget
    # begins, with the deadline counted from the budget's end.
    budget = commit.Deadline()
    hard = commit.hard_deadline(budget, 60, None)
    assert (hard - budget.ends_at).total_seconds() <= 60 + commit.TOOL_GRACE_SECONDS
    # Way B: the guard's grace joins it, so the charge of a call whose tool may still run, the span and
    # that grace, is never above what a reserve holds for the call.
    assert campaign.most_seconds(60) == commit.CALL_BUDGET_SECONDS + 60 + commit.TOOL_GRACE_SECONDS + commit.GUARD_GRACE_SECONDS
    longest = (commit.guard_until(hard, None) - budget.ends_at).total_seconds() + commit.CALL_BUDGET_SECONDS
    assert longest <= campaign.most_seconds(60)


# --- the budget check ----------------------------------------------------------------


def test_a_reserve_that_reaches_a_limit_passes_and_one_more_does_not():
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 100, 1000, 40000, bound="floor")
    chain.ran("L1.t1", 0.5)
    chain.end(1)
    chain.turn(2)
    chain.reserve(2, 100, 1000, 40000)
    assert campaign.spent(chain) == campaign.Spent(2, 101, 1000.5, 80000, True)
    assert campaign.budget_problem(chain, LIMITS) is None
    assert campaign.budget_problem(chain, LIMITS, turns=1, calls=299, seconds=6199.5, requests=20000) is None
    assert campaign.budget_problem(chain, LIMITS, turns=2) == "limits.loop_turns_max is 3: 2 spent and 2 more would pass it"
    assert campaign.budget_problem(chain, LIMITS, calls=300) == "limits.loop_calls_max is 400: 101 spent and 300 more would pass it"
    assert campaign.budget_problem(chain, LIMITS, seconds=6200) == "limits.loop_tool_seconds_max is 7200: 1000.5 spent and 6200 more would pass it"
    assert campaign.budget_problem(chain, LIMITS, requests=20001) == "limits.loop_requests_max is 100000: 80000 spent and 20001 more would pass it"
    # The first limit passed is the one named, in the order turns, calls, seconds, requests.
    assert campaign.budget_problem(chain, LIMITS, turns=9, calls=999, seconds=9999, requests=10 ** 9).startswith("limits.loop_turns_max ")
    assert campaign.budget_problem(chain, LIMITS, calls=999, seconds=9999, requests=10 ** 9).startswith("limits.loop_calls_max ")
    assert campaign.budget_problem(chain, LIMITS, seconds=9999, requests=10 ** 9).startswith("limits.loop_tool_seconds_max ")
    # Large figures are written in full.
    wide = dict(LIMITS, loop_requests_max=1000000000)
    assert campaign.budget_problem(chain, wide, requests=999920001) == "limits.loop_requests_max is 1000000000: 80000 spent and 999920001 more would pass it"
    assert campaign.budget_problem(chain, wide, requests=999920000) is None


def test_the_budget_check_reads_the_four_limits_scope_py_names():
    assert tuple(campaign.LIMITS.values()) == scope.LOOP_BUDGETS
    assert list(campaign.LIMITS) == ["turns", "calls", "seconds", "requests"]
    chain = Chain()
    chain.start()
    # A mapping that lacks one is the ledger's own refusal, never a KeyError.
    with pytest.raises(campaign.CampaignError):
        campaign.budget_problem(chain, {})


@pytest.fixture
def lab_home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def test_two_reserves_cannot_both_pass_a_limit(lab_home):
    audit.append("lab-001", "loop_started", {"loop": "L1"})
    audit.append("lab-001", "loop_turn", {"loop": "L1", "turn": 1, "rules": "web-1", "run_id": "L1.t1"})
    reserve = {"loop": "L1", "turn": 1, "step": "run", "run_id": "L1.t1", "calls": 300, "seconds": 60, "requests": 10, "requests_bound": "cap"}

    def fits(chain):
        return campaign.budget_problem(chain, LIMITS, calls=300, seconds=60, requests=10)

    # Each alone fits the limit of 400 calls. Asked before either is written, both would pass.
    assert fits(audit.read("lab-001")) is None
    barrier, outcomes = threading.Barrier(2), []

    def write():
        barrier.wait()
        try:
            outcomes.append(audit.append("lab-001", "loop_reserve", dict(reserve), check=fits)["seq"])
        except audit.AuditError as exc:
            outcomes.append(str(exc))

    writers = [threading.Thread(target=write) for _ in range(2)]
    for w in writers:
        w.start()
    for w in writers:
        w.join()
    # The check runs under the chain's write lock, so the second writer counted the first one's reserve.
    assert sorted(outcomes, key=str) == [2, "limits.loop_calls_max is 400: 300 spent and 300 more would pass it"]
    assert [e["kind"] for e in audit.read("lab-001")] == ["loop_started", "loop_turn", "loop_reserve"]
    assert campaign.spent(audit.read("lab-001")) == campaign.Spent(1, 300, 60.0, 10, False)


# --- refusals, pauses and acknowledgements -----------------------------------------------


def test_refusals_in_two_run_ids_add_up():
    chain = Chain()
    refused(chain, "L1.t1")  # before the loop started
    started = chain.start()
    chain.turn(1)
    refused(chain, "L1.t1")
    chain.end(1)
    chain.turn(2)
    chain.reserve(2, 1, 1, 1)
    chain.reserve(2, 1, 1, 1, step="verify")
    refused(chain, "L1.t2", failure_class=failure.POLICY)
    refused(chain, "L1.t2.verify", kind="osint_query")
    assert campaign.refusals(chain, None) == 3
    # Each run id alone holds one or two, under the dispatcher's pause of three: the gap the loop's own count closes.
    counts = [credential.refused_since(chain, {run_id}, started["seq"]) for run_id in ("L1.t1", "L1.t2", "L1.t2.verify")]
    assert counts == [1, 1, 1]
    assert campaign.refusals(chain, None) == credential.refused_since(chain, {"L1.t1", "L1.t2", "L1.t2.verify"}, started["seq"])
    # What the run credential does not count, the loop does not count: a done call, another run id, a refusal under an
    # uncounted mark or of a class the target did not cause, and an entry that is no call.
    chain.call("L1.t2")
    refused(chain, "someone-elses-run")
    refused(chain, ["L1.t2"])
    refused(chain, "L1.t2", claim_refused=True, failure_class=failure.POLICY)
    refused(chain, "L1.t2", run_stopped=True, failure_class=failure.POLICY)
    refused(chain, "L1.t2", failure_class=failure.INFRA_TRANSIENT)
    chain.add("note", run_id="L1.t2", status="refused", failure_class=failure.TARGET_CAUSED)
    assert campaign.refusals(chain, None) == 3
    refused(chain, "L1.t2")
    assert campaign.refusals(chain, None) == 4


def test_refusals_count_for_the_newest_loop_alone():
    chain = Chain()
    chain.start("L1")
    chain.turn(1, "L1")
    refused(chain, "L1.t1")
    refused(chain, "L1.t1")
    chain.end(1, loop="L1")
    chain.add("loop_stopped", loop="L1")
    chain.start("L2")
    assert campaign.refusals(chain, None) == 0
    chain.turn(1, "L2")
    refused(chain, "L2.t1")
    refused(chain, "L1.t1")
    assert campaign.refusals(chain, None) == 1


def test_refusals_before_a_signed_acknowledgement_do_not_count(keys):  # noqa: F811
    chain = Chain()
    chain.start()
    chain.turn(1)
    refused(chain, "L1.t1")
    refused(chain, "L1.t1")
    pause = chain.add("injection_suspected", run_ids=["L1.t1"], threshold=3)
    assert campaign.refusals(chain, keys[1]) == 2
    assert campaign.unanswered(chain, keys[1]) == [pause]
    ack = ack_for(chain, pause, "L1.t1", keys[0])
    assert campaign.answered(chain, keys[1]) == {pause["seq"]: [ack]}
    assert campaign.unanswered(chain, keys[1]) == []
    assert campaign.refusals(chain, keys[1]) == 0
    refused(chain, "L1.t1")
    assert campaign.refusals(chain, keys[1]) == 1
    # Without the operator's key no acknowledgement counts, so nothing is forgiven.
    assert campaign.refusals(chain, None) == 3 and campaign.unanswered(chain, None) == [pause] and campaign.answered(chain, None) == {}
    # A resume is no acknowledgement: the count reads from loop_started, never from the newest loop_resumed.
    chain.add("loop_paused", loop="L1")
    chain.add("loop_resumed", loop="L1")
    assert campaign.refusals(chain, keys[1]) == 1 and campaign.refusals(chain, None) == 3


def old_ack_for(chain, pause, run_id, private):
    """An acknowledgement as Knight stored one before the pair: the Ed25519 half's signature over the statement, as hex."""
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    body = {"engagement": "lab-001", "run_id": run_id, "acknowledge": "pause", "pause_entry": named, "operator": "operator-1", "time": "2026-11-29T00:00:00Z"}
    text = json.dumps(body, sort_keys=True)
    return chain.add(audit.ACKNOWLEDGED, run_id=run_id, operator="operator-1", pause_entry=named, statement=text,
                     signature=scope.private_pair(private).ed25519.sign(text.encode()).hex(), signer={"kind": "ed25519"})


def marker_on(chain, private, public, history=True):
    """A signer_pair entry signed by the pair in `private`, naming the pair in `public`, after the chain's last entry, as
    knight scope keygen --upgrade writes one (history true) or append_signed's lead (history false)."""
    from knight import anchor

    pair = scope.read_public_pair(public)
    last = chain[-1]
    body = {"engagement": "lab-001", "signer_pair": anchor.fingerprint(pair), "before": anchor.fingerprint(pair.ed25519), "operator": "operator-1",
            "time": "2026-11-29T00:00:00Z", "history": history, "follows": {"seq": last["seq"], "hash": last["hash"]}}
    text = json.dumps(body, sort_keys=True)
    return chain.add(audit.SIGNER_PAIR, operator="operator-1", statement=text, pair=anchor.fingerprint(pair),
                     signature=signer.sign("signer_pair", text.encode(), scope.private_pair(private)))


def test_answered_judges_each_acknowledgement_by_the_place_of_the_whole_chain(keys, tmp_path):  # noqa: F811
    # Failing before the fix: answered judged each acknowledgement in a list of two entries, its pause and itself,
    # which holds no signer_pair entry. An acknowledgement signed before the pair, ahead of the upgrade's history true
    # entry, lifted the pause for audit.paused and counted for nothing here; and one the pair signed counted here on a
    # chain under another pair, where audit.paused counts nothing. answered now agrees with audit.paused on both.
    chain = Chain()
    chain.start()
    chain.turn(1)
    pause = chain.add("injection_suspected", run_ids=["L1.t1"], threshold=3)
    ack = old_ack_for(chain, pause, "L1.t1", keys[0])
    marker_on(chain, *keys)
    assert audit.paused(chain, "L1.t1", keys[1]) is None
    assert campaign.answered(chain, keys[1]) == {pause["seq"]: [ack]}
    other = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(*other)
    chain = Chain()
    chain.start()
    chain.turn(1)
    marker_on(chain, *other)
    pause = chain.add("injection_suspected", run_ids=["L1.t1"], threshold=3)
    ack_for(chain, pause, "L1.t1", keys[0])
    assert audit.paused(chain, "L1.t1", keys[1]) == pause
    assert campaign.answered(chain, keys[1]) == {}


def test_the_refusal_count_restarts_at_an_acknowledgement_by_the_place_of_the_whole_chain(keys):  # noqa: F811
    # Failing before the fix: counted_refusals asked audit.paused of the chain up to each acknowledgement, a
    # slice that ends before the upgrade's history true signer_pair entry, so an acknowledgement signed before the pair
    # restarted no count while audit.paused on the whole chain said the run was not paused.
    chain = Chain()
    chain.start()
    chain.turn(1)
    refused(chain, "L1.t1")
    refused(chain, "L1.t1")
    pause = chain.add("injection_suspected", run_ids=["L1.t1"], threshold=3)
    old_ack_for(chain, pause, "L1.t1", keys[0])
    marker_on(chain, *keys)
    refused(chain, "L1.t1")
    assert audit.paused(chain, "L1.t1", keys[1]) is None
    assert campaign.refusals(chain, keys[1]) == 1


def test_a_pause_is_answered_only_when_every_run_id_it_names_is_answered(keys):  # noqa: F811
    # Failed before it: one signed acknowledgement, under any one of the run ids a pause
    # names, answered the pause for the loop and restarted its refusal count, while audit.paused still held the others.
    chain = Chain()
    chain.start()
    chain.turn(1)
    refused(chain, "L1.t1")
    refused(chain, "L1.t1")
    chain.end(1)
    chain.turn(2)
    refused(chain, "L1.t2")
    pause = chain.add("injection_suspected", run_ids=["L1.t1", "L1.t2"], threshold=3)
    assert campaign.unanswered(chain, keys[1]) == [pause] and campaign.refusals(chain, keys[1]) == 3
    first = ack_for(chain, pause, "L1.t2", keys[0])
    # One of its two run ids is answered. audit.paused still holds the other, so the stop stands and nothing restarts.
    assert audit.paused(chain, "L1.t2", keys[1]) is None and audit.paused(chain, "L1.t1", keys[1]) is pause
    assert campaign.answered(chain, keys[1]) == {pause["seq"]: [first]}
    assert campaign.unanswered(chain, keys[1]) == [pause]
    assert campaign.refusals(chain, keys[1]) == 3
    refused(chain, "L1.t2")
    assert campaign.refusals(chain, keys[1]) == 4
    second = ack_for(chain, pause, "L1.t1", keys[0])
    assert audit.paused(chain, "L1.t1", keys[1]) is None
    assert campaign.answered(chain, keys[1]) == {pause["seq"]: [first, second]}
    assert campaign.unanswered(chain, keys[1]) == []
    # The count restarts at the acknowledgement that answered the last of its run ids, so the refusal between the two
    # acknowledgements is forgiven with the rest.
    assert campaign.refusals(chain, keys[1]) == 0
    refused(chain, "L1.t1")
    assert campaign.refusals(chain, keys[1]) == 1


def test_a_pause_that_also_names_a_run_id_outside_the_loop_needs_that_one_answered_too(keys):  # noqa: F811
    chain = Chain()
    old = chain.add("credential_revoke", run_id="old-run,older-run", reason="scope no longer verifies")
    chain.start()
    chain.turn(1)
    refused(chain, "L1.t1")
    refused(chain, "L1.t1")
    assert campaign.unanswered(chain, keys[1]) == [old]
    ack_for(chain, old, "older-run", keys[0])
    assert campaign.unanswered(chain, keys[1]) == [old]
    ack_for(chain, old, "old-run", keys[0])
    # The old pause is answered now, and it named no run id of the loop, so the loop's refusals still count.
    assert campaign.unanswered(chain, keys[1]) == [] and len(campaign.answered(chain, keys[1])[old["seq"]]) == 2
    assert campaign.refusals(chain, keys[1]) == 2
    mixed = chain.add("injection_suspected", run_ids=["L1.t1", "x"])
    own = ack_for(chain, mixed, "L1.t1", keys[0])
    assert campaign.unanswered(chain, keys[1]) == [mixed] and campaign.refusals(chain, keys[1]) == 2
    other = ack_for(chain, mixed, "x", keys[0])
    assert campaign.unanswered(chain, keys[1]) == []
    # Answered whole, the count restarts where its last run id was answered, here by the other run's acknowledgement.
    assert campaign.refusals(chain, keys[1]) == 0
    assert own["seq"] < other["seq"]
    refused(chain, "L1.t1")
    assert campaign.refusals(chain, keys[1]) == 1
    # A refusal between the two acknowledgements came before the pause was answered whole, so it is forgiven with it.
    chain.insert(other["seq"], dict(refused(Chain(), "L1.t1"), seq=other["seq"] - 0.5))
    assert campaign.refusals(chain, keys[1]) == 1


def test_the_ledger_is_never_looser_and_never_stricter_than_audit_paused(keys):  # noqa: F811
    # audit.paused holds a run id by the newest pause that names it. An older pause of that run id which a newer,
    # answered one replaced holds nothing any more, and no acknowledgement could ever be written for it.
    chain = Chain()
    chain.start()
    chain.turn(1)
    older = chain.add("credential_revoke", run_id="L1.t1")
    newer = chain.add("injection_suspected", run_ids=["L1.t1"])
    assert campaign.unanswered(chain, keys[1]) == [older, newer]
    ack_for(chain, newer, "L1.t1", keys[0])
    assert audit.paused(chain, "L1.t1", keys[1]) is None
    assert campaign.unanswered(chain, keys[1]) == []
    # A pause written after the acknowledgement needs one of its own.
    again = chain.add("credential_revoke", run_id="L1.t1")
    assert audit.paused(chain, "L1.t1", keys[1]) is again
    assert campaign.unanswered(chain, keys[1]) == [older, newer, again]
    # For every run id any pause names, the two agree: a pause is unanswered exactly while one of its run ids is held.
    held = {run_id for run_id in ("L1.t1",) if audit.paused(chain, run_id, keys[1]) is not None}
    assert held == {"L1.t1"}
    ack_for(chain, again, "L1.t1", keys[0])
    assert campaign.unanswered(chain, keys[1]) == [] and audit.paused(chain, "L1.t1", keys[1]) is None


def test_an_unanswered_pause_anywhere_in_the_engagement_is_found_whatever_run_id_it_names(keys):  # noqa: F811
    chain = Chain()
    before = chain.add("injection_suspected", run_ids=["old-run"])
    chain.start()
    chain.turn(1)
    revoked = chain.add("credential_revoke", run_id="L1.t1")
    nameless = chain.add("injection_suspected", run_ids=[])
    odd = chain.add("credential_revoke", run_id=None)
    chain.add("lane_stopped", run_id="L1.t1")  # no pause kind
    assert campaign.unanswered(chain, keys[1]) == [before, revoked, nameless, odd]
    ack_for(chain, before, "old-run", keys[0])
    ack_for(chain, revoked, "L1.t1", keys[0])
    # A pause that names no run id can be acknowledged by nobody, so it stays.
    assert campaign.unanswered(chain, keys[1]) == [nameless, odd]
    assert set(campaign.answered(chain, keys[1])) == {before["seq"], revoked["seq"]}
    assert audit.PAUSES == ("injection_suspected", "credential_revoke")
    # The ledger reads a pause's run ids as audit.py does.
    assert [audit._paused_ids(e) for e in (before, revoked, nameless, odd)] == [["old-run"], ["L1.t1"], [], []]


def test_the_count_restarts_at_the_newest_acknowledgement_under_one_of_the_loops_run_ids(keys):  # noqa: F811
    chain = Chain()
    chain.start()
    chain.turn(1)
    refused(chain, "L1.t1")
    one = chain.add("credential_revoke", run_id="L1.t1")
    ack_for(chain, one, "L1.t1", keys[0])
    refused(chain, "L1.t1")
    refused(chain, "L1.t1")
    assert campaign.refusals(chain, keys[1]) == 2
    two = chain.add("injection_suspected", run_ids=["L1.t1"])
    # The newer pause is not answered yet, and the older one's acknowledgement still stands as the count's start.
    assert campaign.refusals(chain, keys[1]) == 2
    ack_for(chain, two, "L1.t1", keys[0])
    refused(chain, "L1.t1")
    assert campaign.refusals(chain, keys[1]) == 1
    assert sorted(campaign.answered(chain, keys[1])) == [one["seq"], two["seq"]]


def test_the_count_restarts_exactly_where_audit_paused_lets_go_of_every_run_id_of_a_loop_pause(keys):  # noqa: F811
    """Each case failed before its fix: the restart judged a pause by its own
    acknowledgements while `unanswered` asked audit.paused, and the two disagreed both ways."""
    # Looser: P1 names two run ids; one is acknowledged, then paused again by P2; then P1's other is acknowledged.
    # P1 has both its acknowledgements, and audit.paused still holds L1.t2, so nothing restarts.
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.turn(2)
    refused(chain, "L1.t1")
    refused(chain, "L1.t1")
    p1 = chain.add("injection_suspected", run_ids=["L1.t1", "L1.t2"])
    ack_for(chain, p1, "L1.t2", keys[0])
    p2 = chain.add("credential_revoke", run_id="L1.t2")
    ack_for(chain, p1, "L1.t1", keys[0])
    assert audit.paused(chain, "L1.t2", keys[1]) is p2 and campaign.unanswered(chain, keys[1]) == [p1, p2]
    assert campaign.refusals(chain, keys[1]) == 2
    ack_for(chain, p2, "L1.t2", keys[0])
    assert campaign.unanswered(chain, keys[1]) == [] and campaign.refusals(chain, keys[1]) == 0
    # Stricter: P1 names a loop run id and x; a newer pause of x is answered, so nobody can ever acknowledge P1 for x
    # (audit.acknowledge answers "run x is not paused"). audit.paused holds neither, so the count restarts.
    chain = Chain()
    chain.start()
    chain.turn(1)
    refused(chain, "L1.t1")
    p1 = chain.add("injection_suspected", run_ids=["L1.t1", "x"])
    p2 = chain.add("credential_revoke", run_id="x")
    ack_for(chain, p2, "x", keys[0])
    assert campaign.refusals(chain, keys[1]) == 1 and campaign.unanswered(chain, keys[1]) == [p1]
    ack_for(chain, p1, "L1.t1", keys[0])
    assert audit.paused(chain, "x", keys[1]) is None and audit.paused(chain, "L1.t1", keys[1]) is None
    assert campaign.unanswered(chain, keys[1]) == [] and campaign.refusals(chain, keys[1]) == 0
    # A pause that names no run id of the loop restarts nothing, however whole its answer.
    chain = Chain()
    chain.start()
    chain.turn(1)
    refused(chain, "L1.t1")
    other = chain.add("credential_revoke", run_id="x")
    ack_for(chain, other, "x", keys[0])
    assert campaign.unanswered(chain, keys[1]) == [] and campaign.refusals(chain, keys[1]) == 1


def test_the_count_restarts_at_the_latest_such_acknowledgement_and_never_before_the_loop_started(keys):  # noqa: F811
    # Two pauses of the loop, answered in an order that ends on the older one: the count restarts at the last
    # acknowledgement, whichever pause it answers.
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 1, 1, 1, step="verify")
    chain.turn(9)
    p1 = chain.add("injection_suspected", run_ids=["L1.t1", "L1.t1.verify"])
    ack_for(chain, p1, "L1.t1", keys[0])
    p2 = chain.add("credential_revoke", run_id="L1.t9")
    ack_for(chain, p2, "L1.t9", keys[0])
    refused(chain, "L1.t1")
    assert campaign.refusals(chain, keys[1]) == 1
    ack_for(chain, p1, "L1.t1.verify", keys[0])
    assert campaign.unanswered(chain, keys[1]) == [] and campaign.refusals(chain, keys[1]) == 0
    # A pause of a run id the loop later took for its own, answered before the loop began, moves nothing back: a
    # refusal between that acknowledgement and loop_started is before the loop and stays uncounted.
    chain = Chain()
    old = chain.add("credential_revoke", run_id="L1.t1")
    ack_for(chain, old, "L1.t1", keys[0])
    refused(chain, "L1.t1")
    chain.start()
    chain.turn(1)
    assert campaign.refusals(chain, keys[1]) == 0
    refused(chain, "L1.t1")
    assert campaign.refusals(chain, keys[1]) == 1


def wrong_acknowledgements(chain, pause, call, keys, tmp_path):  # noqa: F811
    other_private, other_public = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(other_private, other_public)
    yield "signed by another key", ack_for(chain, pause, "L1.t1", other_private)
    yield "another engagement", ack_for(chain, pause, "L1.t1", keys[0], engagement="lab-002")
    yield "a run id the pause does not name", ack_for(chain, pause, "L1.t2", keys[0])
    edited = ack_for(chain, pause, "L1.t1", keys[0])
    edited["data"]["statement"] = edited["data"]["statement"].replace('"L1.t1"', '"L1.t1" ')
    yield "edited after signing", edited
    # Signed and well formed, and the entry it names is a call, a note or nothing: no pause, so nothing is answered.
    yield "names a call entry", ack_for(chain, call, "L1.t1", keys[0])
    yield "names no entry", ack_for(chain, {"seq": 999, "hash": "f" * 64}, "L1.t1", keys[0])
    for field_, value in (("pause_entry", None), ("pause_entry", [pause["seq"]]), ("pause_entry", {"seq": "2", "hash": pause["hash"]}),
                          ("pause_entry", {"seq": True, "hash": pause["hash"]}), ("pause_entry", {"hash": pause["hash"]}), ("run_id", None), ("run_id", ["L1.t1"])):
        broken = ack_for(chain, pause, "L1.t1", keys[0])
        broken["data"][field_] = value
        yield f"{field_} set to {value!r}", broken
    renamed = ack_for(chain, pause, "L1.t1", keys[0])
    renamed["kind"] = "note"
    yield "not an acknowledgement entry", renamed


def test_an_acknowledgement_that_would_lift_no_pause_answers_none(keys, tmp_path):  # noqa: F811
    chain = Chain()
    chain.start()
    chain.turn(1)
    call = refused(chain, "L1.t1")
    assert call["seq"] == 2
    pause = chain.add("injection_suspected", run_ids=["L1.t1"])
    for name, _ack in wrong_acknowledgements(chain, pause, call, keys, tmp_path):
        assert campaign.answered(chain, keys[1]) == {}, name
        assert campaign.unanswered(chain, keys[1]) == [pause], name
        assert campaign.refusals(chain, keys[1]) == 1, name
    (tmp_path / "garbage.pub").write_text("not a key\n")
    good = ack_for(chain, pause, "L1.t1", keys[0])
    assert campaign.answered(chain, tmp_path / "garbage.pub") == {} and campaign.answered(chain, tmp_path / "missing.pub") == {}
    assert campaign.answered(chain, keys[1]) == {pause["seq"]: [good]}


# --- halts and the clock ----------------------------------------------------------------


def test_every_halt_after_the_entry_the_loop_reads_from_is_found_lifted_or_not():
    chain = Chain()
    early = chain.add("halt", reason="drill")
    started = chain.start()
    assert campaign.halts(chain, started["seq"]) == [] and campaign.halts(chain, -1) == [early]
    halt = chain.add("halt", reason="stop")
    lift = chain.add("resume", operator="operator-1")
    chain.add("halt_incomplete")
    chain.add("halted")
    # The lift is reported beside its halt: a resume means a halt stood.
    assert campaign.halts(chain, started["seq"]) == [halt, lift]
    assert campaign.halts(chain, halt["seq"]) == [lift] and campaign.halts(chain, halt["seq"] - 1) == [halt, lift]
    assert campaign.halts(chain, lift["seq"]) == []
    resumed = chain.add("loop_resumed", loop="L1")
    assert campaign.halts(chain, campaign.loop(chain).since) == [] and campaign.loop(chain).since == resumed["seq"]
    again = chain.add("halt", reason="again")
    assert campaign.halts(chain, campaign.loop(chain).since) == [again]


def test_a_clock_behind_the_newest_entry_is_a_problem():
    chain = Chain()
    assert campaign.clock_problem(chain, BASE) is None
    chain.start()
    chain.turn(1)
    newest = chain.add("note", at=100.25)
    at = BASE + timedelta(seconds=100.25)
    assert campaign.clock_problem(chain, at) is None
    assert campaign.clock_problem(chain, at + timedelta(microseconds=1)) is None
    behind = at - timedelta(microseconds=1)
    assert campaign.clock_problem(chain, behind) == (
        f"the clock reads {behind.isoformat()}, earlier than audit entry {newest['seq']}, written at {newest['time']}; "
        "the loop takes no step while the clock is behind its own record")
    # The latest time counts wherever it sits: an entry written after it under an earlier clock does not hide it.
    chain.add("note", at=50)
    assert campaign.clock_problem(chain, BASE + timedelta(seconds=60)).startswith(f"the clock reads 2026-11-29T00:01:00+00:00, earlier than audit entry {newest['seq']}, ")
    assert campaign.clock_problem(chain, at) is None


@pytest.mark.parametrize("when", [None, 1764374400, "", "yesterday", "2026-11-29T00:00:00", "2026-11-29 00:00:00.000000"])
def test_an_entry_with_no_time_that_can_be_read_is_a_clock_problem(when):
    chain = Chain()
    chain.start()
    chain.add("note")["time"] = when
    chain.add("note")
    words = "audit entry 1 holds no time that can be read, so the clock cannot be checked against the chain"
    assert campaign.clock_problem(chain, BASE + timedelta(days=365)) == words
    del chain[1]["time"]
    assert campaign.clock_problem(chain, BASE + timedelta(days=365)) == words


def test_a_time_with_an_offset_or_no_fraction_is_read():
    chain = Chain()
    chain.add("note")["time"] = "2026-11-29T01:00:00+01:00"
    chain.add("note")["time"] = "2026-11-29T00:00:05Z"
    assert campaign.clock_problem(chain, BASE + timedelta(seconds=5)) is None
    assert campaign.clock_problem(chain, BASE + timedelta(seconds=4)).startswith("the clock reads 2026-11-29T00:00:04+00:00, earlier than audit entry 1, written at 2026-11-29T00:00:05Z; ")


# --- progress --------------------------------------------------------------------------


def verify_turn():
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 1, 1, 1)
    chain.reserve(1, 3, 3, 3, step="verify")
    chain.call("L1.t1", "failed", seconds=1.0)
    return chain


def test_only_verdicts_that_move_a_finding_count_as_progress():
    chain = verify_turn()
    turn = campaign.turns(chain)[0]
    assert campaign.progress(chain, turn) is False
    # An inconclusive verdict moves nothing, however many there are, and neither does the tester's own rejection,
    # a verdict under another run id or a replay call that only failed.
    for _ in range(3):
        chain.add("finding_replay_inconclusive", finding="F-1", run_id="L1.t1.verify")
    chain.add("finding_rejected", finding="F-1", run_id="L1.t1.verify")
    chain.add("finding_replayed", finding="F-2", run_id="another-run.verify")
    chain.add("finding_replayed", finding="F-2")
    chain.call("L1.t1.verify", "failed", seconds=1.0)
    assert campaign.progress(chain, campaign.turns(chain)[0]) is False
    for kind in ("finding_replayed", "finding_dropped"):
        # Under the verify step's run id, and under the turn's own (no test wrote one there).
        for run_id in ("L1.t1.verify", "L1.t1"):
            moved = verify_turn()
            moved.add(kind, finding="F-1", run_id=run_id)
            assert campaign.progress(moved, campaign.turns(moved)[0]) is True
            moved.end(1, progress=False)
            assert campaign.progress(moved, campaign.turns(moved)[0]) is True


def test_a_done_replay_call_with_an_inconclusive_verdict_is_no_progress():
    # Failed before its fix: a replay call ends as done whatever its verdict, and any done call under
    # any of the turn's run ids counted. So a turn whose run step did nothing and whose verify step settled nothing
    # read as progress, and a target that keeps offering a finding that never confirms held the no-progress stop off.
    chain = verify_turn()
    chain.call("L1.t1.verify", seconds=1.0)
    chain.call("L1.t1.verify", kind="osint_query")
    chain.add("finding_replay_inconclusive", finding="F-1", run_id="L1.t1.verify")
    chain.end(1)
    turn = campaign.turns(chain)[0]
    assert campaign.progress(chain, turn) is False and campaign.idle_turns(chain) == 1
    # The run step's own done call is progress, and so is a verdict that moves the finding.
    chain.call("L1.t1")
    assert campaign.progress(chain, turn) is True
    del chain[-1]
    chain.add("finding_dropped", finding="F-1", run_id="L1.t1.verify")
    assert campaign.progress(chain, turn) is True


def test_a_done_call_of_the_turn_is_progress_and_nothing_before_it_or_beside_it_is():
    chain = Chain()
    chain.start()
    chain.call("L1.t1")  # done, and before the turn
    chain.add("finding_replayed", finding="F-1", run_id="L1.t1")
    chain.turn(1)
    chain.reserve(1, 1, 1, 1)
    chain.call("another-run")
    chain.call("L1.t1", "refused")
    chain.call("L1.t1", "failed")
    chain.call("L1.t1", "halted")
    chain.add("call_started", run_id="L1.t1", status="done")
    # The turn end's own word is not read.
    chain.end(1, progress=True)
    turn = campaign.turns(chain)[0]
    assert campaign.progress(chain, turn) is False
    chain.call("L1.t1", kind="osint_query")
    assert campaign.progress(chain, turn) is True
    del chain[-1]
    chain.call("L1.t1")
    assert campaign.progress(chain, turn) is True


def plan(chain, keys_, rules="web-1"):
    return chain.add("plan", rules=rules, candidates=[{"rank": n, "key": key} for n, key in enumerate(keys_, 1)])


def test_a_plan_that_proposes_other_jobs_than_the_one_before_it_is_progress():
    def made(before, mine, **more):
        chain = Chain()
        chain.start()
        if before is not None:
            plan(chain, before)
        chain.turn(1)
        if mine is not None:
            plan(chain, mine)
        chain.end(1)
        return chain

    def moved(chain):
        return campaign.progress(chain, campaign.turns(chain)[0])

    assert moved(made(["a", "b"], ["a", "b", "c"])) is True
    assert moved(made(["a", "b"], ["a"])) is True
    assert moved(made(["a"], [])) is True
    # The same jobs are the same plan for this purpose, whatever their ranks.
    assert moved(made(["a", "b"], ["b", "a"])) is False
    assert moved(made([], [])) is False
    # A rule set's first plan has nothing to differ from, and a turn that made no plan changed none.
    assert moved(made(None, ["a"])) is False
    assert moved(made(["a"], None)) is False
    # Only this rule set's plans are compared.
    chain = made(["a"], ["a"])
    plan(chain, ["z"], rules="ai-1")
    chain.insert(0, {"seq": -1, "time": chain[0]["time"], "kind": "plan", "data": {"rules": "ai-1", "candidates": [{"key": "q"}]}})
    assert moved(chain) is False
    # A plan made after the turn closed is the next turn's.
    chain = made(["a"], ["a"])
    plan(chain, ["a", "new"])
    assert moved(chain) is False
    # Another rule set's plan between this rule set's two, before the turn or inside it, is not the one
    # compared. A loop that takes its rule sets in turn would otherwise read every turn as progress.
    chain = Chain()
    chain.start()
    plan(chain, ["a"])
    plan(chain, ["z"], rules="ai-1")
    chain.turn(1)
    plan(chain, ["a"])
    chain.end(1)
    assert moved(chain) is False
    chain = Chain()
    chain.start()
    plan(chain, ["a"])
    chain.turn(1)
    plan(chain, ["a"])
    plan(chain, ["z"], rules="ai-1")
    chain.end(1)
    assert moved(chain) is False
    # While the turn is open, its newest plan is the one compared, and the newest plan before it.
    chain = Chain()
    chain.start()
    plan(chain, ["old"])
    plan(chain, ["a"])
    chain.turn(1)
    plan(chain, ["a"])
    assert moved(chain) is False
    plan(chain, ["a", "b"])
    assert moved(chain) is True
    plan(chain, ["a"])
    assert moved(chain) is False


@pytest.mark.parametrize("candidates", [None, "a", {"key": "a"}, [None], ["a"], [{"rank": 1}]])
def test_a_plan_entry_whose_candidates_cannot_be_read_never_raises(candidates):
    chain = Chain()
    chain.start()
    chain.add("plan", rules="web-1", candidates=[{"key": "a"}])
    chain.turn(1)
    chain.add("plan", rules="web-1", candidates=candidates)
    assert campaign.progress(chain, campaign.turns(chain)[0]) is True
    chain[1]["data"]["candidates"] = candidates
    assert campaign.progress(chain, campaign.turns(chain)[0]) is False


def test_idle_turns_count_back_from_the_newest_loops_last_closed_turn():
    chain = Chain()
    chain.start("L0")
    chain.turn(1, "L0")
    chain.end(1, loop="L0")
    chain.add("loop_stopped", loop="L0")
    chain.start()
    assert campaign.idle_turns(chain) == 0
    chain.turn(1)
    chain.end(1)
    assert campaign.idle_turns(chain) == 1
    chain.turn(2)
    chain.call("L1.t2")
    chain.end(2, progress=False)
    assert campaign.idle_turns(chain) == 0
    for number in (3, 4):
        chain.turn(number)
        chain.call(f"L1.t{number}", "failed")
        chain.end(number, progress=True)
    assert campaign.idle_turns(chain) == 2
    # An open turn is not judged yet, and does not hide the closed ones before it.
    chain.turn(5)
    assert campaign.idle_turns(chain) == 2
    chain.call("L1.t5")
    assert campaign.idle_turns(chain) == 2
    chain.end(5)
    assert campaign.idle_turns(chain) == 0


# --- the copies and the real entries -------------------------------------------------------


def test_a_job_key_that_is_a_mapping_is_the_same_job_whatever_order_its_keys_come_in():
    # Mutation survivor: the job keys were compared as JSON with no test that told sorted keys from unsorted ones.
    chain = Chain()
    chain.start()
    chain.add("plan", rules="web-1", candidates=[{"key": {"tool": "nmap", "target": "a"}}])
    chain.turn(1)
    chain.add("plan", rules="web-1", candidates=[{"key": {"target": "a", "tool": "nmap"}}])
    chain.end(1)
    assert campaign.progress(chain, campaign.turns(chain)[0]) is False
    chain[-2]["data"]["candidates"] = [{"key": {"target": "b", "tool": "nmap"}}]
    assert campaign.progress(chain, campaign.turns(chain)[0]) is True


def test_a_loop_and_what_it_spent_cannot_be_changed_once_read():
    # Mutation survivor: nothing held the two records frozen. A caller that could set a figure on one would be a
    # second place a count comes from.
    chain = Chain()
    chain.start()
    for record, name in ((campaign.loop(chain), "state"), (campaign.spent(chain), "calls")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(record, name, 0)


def test_every_annotation_of_the_ledger_names_something_the_module_holds():
    # Mutation survivors: the module's annotations are text (its __future__ import), so an import that only an
    # annotation uses can go missing and nothing fails until a type checker or a reader resolves it. This resolves
    # every one, and holds that they are text, as the oldest Python the project runs needs for the names used before
    # their classes are complete.
    assert campaign.loop.__annotations__ == {"entries": "list[dict[str, Any]]", "return": "Loop | None"}
    assert campaign.answered.__annotations__["public_key"] == "Path | None"
    public = [value for name, value in vars(campaign).items() if getattr(value, "__module__", None) == campaign.__name__ and callable(value)]
    assert len(public) > 15
    for thing in public:
        hints = typing.get_type_hints(thing)
        for member in vars(thing).values() if isinstance(thing, type) else ():
            if isinstance(member, property):
                hints |= typing.get_type_hints(member.fget)
        assert hints or thing in (campaign.CampaignError, campaign.StartError, campaign.Unwritten, campaign.Refused), thing
    assert typing.get_type_hints(campaign.answered)["public_key"] == Path | None
    assert typing.get_type_hints(campaign.clock_problem)["now"] is datetime


def test_the_progress_kinds_equal_the_moves_in_findings_transitions():
    # The ledger may not import findings (it reads a target's text); this test may.
    verifier_moves = tuple(kind for _from, kind, _to, who in findings.TRANSITIONS if who == "verifier")
    assert campaign.PROGRESS_VERDICTS == verifier_moves == ("finding_replayed", "finding_dropped", "finding_retest_fixed",
                                                           "finding_retest_reproduced")
    assert set(findings.VERDICTS) - set(campaign.PROGRESS_VERDICTS) == {"finding_replay_inconclusive"}


def test_the_loops_kinds_are_the_seven_decision_py_lists_and_the_copies_equal_their_sources():
    assert campaign.KINDS == ("loop_started", "loop_turn", "loop_reserve", "loop_turn_end", "loop_paused", "loop_resumed", "loop_stopped")
    assert tuple(kind for kind in decision.NO_FACT if kind.startswith("loop")) == campaign.KINDS
    assert campaign.PLAN == decision.PLAN
    assert campaign.CALL_KINDS == ("call", reconcile.OSINT_QUERY)
    assert (campaign.RUNNING, campaign.HELD, campaign.ENDED, campaign.CAP) == ("running", "paused", "stopped", "cap")
    assert not set(campaign.KINDS) & {*audit.PAUSES, audit.ACKNOWLEDGED, campaign.HALT, campaign.PLAN, *campaign.CALL_KINDS}


def test_importing_the_ledger_loads_the_chain_the_failure_classes_and_the_scope_verifier_only(tmp_path):
    # The supervisor that will import this module reads no text a target wrote, so the ledger loads no parser, plan,
    # findings, verifier, dispatch, run, evidence or model module: only the chain and what the chain itself imports.
    # The child's startup shim (tests/noanchor) has loaded knight.anchor, knight.passkey and knight.mode before the
    # first line runs, so the test names what the import adds to those, and holds the shim's own list too.
    code = ("import sys; before = sorted(m for m in sys.modules if m.startswith('knight')); import knight.campaign; "
            "print(before); print(sorted(m for m in sys.modules if m.startswith('knight') and m not in before))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True, cwd=ROOT, env=childenv.child_env(tmp_path / "home"))
    shim, added = out.stdout.splitlines()
    assert shim == str(["knight", "knight.anchor", "knight.mode", "knight.passkey", "knight.paths"])
    # The supervisor adds the scope verifier and what it imports, which load no parser either.
    assert added == str(["knight.addresses", "knight.audit", "knight.campaign", "knight.failure", "knight.naming", "knight.scope"])


# --- the model reserve and the plants in place ----------------------------
# The loop holds a scope's model_calls_max as it holds its own budgets, and counts the canary plants a stop leaves on
# a target, both from the chain by kinds and fields copied here. Each test below failed before K7: none of the names
# existed.


def test_the_model_call_kinds_and_the_plant_words_equal_their_sources():
    # The ledger may not import consult, the steering rule or the parser; this test may.
    from knight import consult, parse
    from knight.rules import steer

    assert campaign.MODEL_CALLS == consult.CALLS == ("advisor_call", "model_pipe_call", "reader_call")
    assert (campaign.CANARY_LANE, campaign.CANARY_TOOL) == (steer.CANARY_LANE, steer.CANARY_TOOL)
    assert (campaign.PLANT_PROFILE, campaign.REMOVE_PROFILE) == (steer.PLANT_PROFILE, steer.REMOVE_PROFILE)
    assert campaign.REMOVED_WORDS == parse.CANARY_PLANT_DONE["remove"] == ("removed", "gone")
    assert campaign.PLANT_CALL_ID.pattern == steer.CALL_ID.pattern


def model_call(chain, kind="model_pipe_call", **data):
    return chain.add(kind, worst={"input_tokens": 1}, **data)


def test_model_calls_count_every_model_call_and_what_an_open_reserve_has_not_made_yet():
    chain = Chain()
    chain.start()
    model_call(chain, "advisor_call")
    assert campaign.model_calls_spent(chain) == 1
    chain.turn(1)
    reserve = chain.reserve(1, 2, 100, 2)
    # A reserve with no model_calls reserved none.
    assert campaign.model_calls_spent(chain) == 1
    reserve["data"]["model_calls"] = 10
    assert campaign.model_calls_spent(chain) == 11
    # Three calls of the turn's own call, read by the call id of a start under its run id, and one of another
    # process's call: all four count, and the turn's reserve stands at what its calls have not made yet.
    chain.add("call_started", run_id="L1.t1", call_id="a" * 32)
    for _ in range(3):
        model_call(chain, call_id="a" * 32)
    model_call(chain, call_id="b" * 32)
    model_call(chain, "advisor_call")
    assert campaign.model_calls_spent(chain) == 1 + 5 + 7
    # Closed with an outcome in CLOSED, the turn gives back what it did not use.
    end = chain.end(1)
    assert campaign.model_calls_spent(chain) == 6
    # Ended any other way, it counts at its reserve still.
    end["data"]["outcome"] = campaign.SETTLED
    assert campaign.model_calls_spent(chain) == 13
    # A turn that made more than it reserved is counted at what it made, never below.
    reserve["data"]["model_calls"] = 2
    assert campaign.model_calls_spent(chain) == 6


# A reserve holds the model calls of a turn's model pipe, while knight read
# writes a reader_call entry under the same call id for each reply it reads. Those count once in the total and never
# against the reserve. Failed before: the reader calls counted as made, so the reserve dropped below what was left.
def test_reader_calls_under_a_turns_call_id_count_once_and_leave_its_reserve_standing():
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 2, 100, 2)["data"]["model_calls"] = 5
    chain.add("call_started", run_id="L1.t1", call_id="a" * 32)
    for _ in range(2):
        model_call(chain, call_id="a" * 32)
    for _ in range(3):
        model_call(chain, "reader_call", call_id="a" * 32)
    model_call(chain, "advisor_call", call_id="a" * 32)
    # Six model calls in the chain, and the reserve's 5 less the 2 pipe calls its turn made.
    assert campaign.PIPE_CALL == "model_pipe_call"
    assert campaign.model_calls_spent(chain) == 6 + 3


@pytest.mark.parametrize("value", [-1, "3", True, 2.0, None])
def test_a_reserve_whose_model_calls_cannot_be_read_is_the_ledgers_own_refusal(value):
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 2, 100, 2)["data"]["model_calls"] = value
    with pytest.raises(campaign.CampaignError, match="holds no whole number of 0 or more under 'model_calls'"):
        campaign.model_calls_spent(chain)


def test_the_model_call_limit_holds_only_when_the_scope_sets_it():
    chain = Chain()
    chain.start()
    for _ in range(4):
        model_call(chain)
    limits = dict(LIMITS, model_calls_max=6)
    assert campaign.budget_problem(chain, limits, model_calls=2) is None
    assert campaign.budget_problem(chain, limits, model_calls=3) == "limits.model_calls_max is 6: 4 spent and 3 more would pass it"
    # Named after the four loop budgets.
    assert campaign.budget_problem(chain, limits, requests=10 ** 9, model_calls=3).startswith("limits.loop_requests_max ")
    # With no model_calls_max the model calls hold nothing, as consult reads the same limits.
    assert campaign.budget_problem(chain, LIMITS, model_calls=10 ** 6) is None
    for odd in ("6", 6.0, True, None):
        with pytest.raises(campaign.CampaignError, match="no whole number under model_calls_max"):
            campaign.budget_problem(chain, dict(LIMITS, model_calls_max=odd))


PLANT_A, PLANT_B, REMOVE_ID = "a1" * 16, "b2" * 16, "c3" * 16


def plant(chain, call_id, endpoint="assistant", status="done", **more):
    """A plant's call entry as knight run writes it once the plant started: its pairing field and its start entry."""
    data = {"call_id": call_id, "run_id": "r1", "status": status, "lane": "ai", "tool": "canary-plant", "profile": "plant", "target": "t",
            "start_entry": 1, "plants": {"document": f"doc-{call_id[:4]}", "canary": "note-1", "endpoint": endpoint, "port": 8080, "marker_sha256": "d" * 64}}
    return chain.add("call", **(data | more))


def remove(chain, plant_id, word="removed", status="done", **more):
    data = {"call_id": REMOVE_ID, "run_id": "r1", "status": status, "lane": "ai", "tool": "canary-plant", "profile": "remove", "target": "t",
            "removes": {"call_id": plant_id, "start_entry": 1, "document": f"doc-{plant_id[:4]}", "port": 8080, "status": word}}
    return chain.add("call", **(data | more))


def test_plants_in_place_are_the_started_plants_no_later_done_remove_took_out():
    chain = Chain()
    assert campaign.plants_in_place(chain) == campaign.plants_unconfirmed(chain) == []
    plant(chain, PLANT_A)
    plant(chain, PLANT_B, endpoint="helper")
    assert campaign.plants_in_place(chain) == [(PLANT_A, "assistant"), (PLANT_B, "helper")]
    # A remove that did not finish, or whose word says it failed, takes nothing out.
    remove(chain, PLANT_A, status="failed")
    remove(chain, PLANT_A, word="failed")
    remove(chain, PLANT_A, word=None)
    remove(chain, PLANT_A, tool="pyrit")
    assert campaign.plants_in_place(chain) == [(PLANT_A, "assistant"), (PLANT_B, "helper")]
    remove(chain, PLANT_A)
    assert campaign.plants_in_place(chain) == [(PLANT_B, "helper")]
    assert campaign.plants_unconfirmed(chain) == []
    # A remove the target answered 404 or 410 (gone) removes no plant (report.Plant): the plant stays in place and is
    # counted in plants_unconfirmed too, so the stop never says no canary is left for it.
    remove(chain, PLANT_B, word="gone")
    assert campaign.plants_in_place(chain) == [(PLANT_B, "helper")]
    assert campaign.plants_unconfirmed(chain) == [(PLANT_B, "helper")]
    remove(chain, PLANT_B, word="gone")
    assert campaign.plants_unconfirmed(chain) == [(PLANT_B, "helper")]
    # A later remove that said removed takes it out of both.
    remove(chain, PLANT_B)
    assert campaign.plants_in_place(chain) == campaign.plants_unconfirmed(chain) == []


# A plant that wrote its document and then failed (the parser refused the
# target's reply, or the deadline cut it) was not counted, since only a done plant was. Failed before: [].
@pytest.mark.parametrize("status", ["failed", "done", "unknown"])
def test_a_started_plant_counts_whatever_its_status(status):
    chain = Chain()
    plant(chain, PLANT_A, status=status)
    assert campaign.plants_in_place(chain) == [(PLANT_A, "assistant")]
    assert campaign.plants_unconfirmed(chain) == []


def test_only_a_started_plant_call_of_the_canary_tool_is_a_plant_and_only_a_later_remove_removes_it():
    chain = Chain()
    remove(chain, PLANT_A)
    plant(chain, PLANT_A)
    plant(chain, PLANT_B, profile="remove")
    plant(chain, PLANT_B, lane="web")
    plant(chain, PLANT_B, plants=None)
    plant(chain, "B2" * 16)
    # A plant entry with no whole start entry never started, so it wrote nothing.
    for start in (None, "1", 1.0, True):
        plant(chain, PLANT_B, start_entry=start)
    plant(chain, "e5" * 16, status="failed", start_entry=None)
    # A plant's start alone names its document; the plant is counted from the call entry that closes it.
    chain.add("call_started", call_id=PLANT_B, plant_doc={"document": "d", "endpoint": "assistant"})
    assert campaign.plants_in_place(chain) == [(PLANT_A, "assistant")]


def test_a_real_halt_is_the_kind_the_ledger_reads(home):  # noqa: F811
    audit.append("lab-001", "loop_started", {"loop": "L1"})
    audit.halt("lab-001", "drill", "tester")
    assert [e["kind"] for e in audit.read("lab-001")] == ["loop_started", campaign.HALT]
    assert campaign.halts(audit.read("lab-001"), 0) == audit.read("lab-001")[1:]
    assert campaign.clock_problem(audit.read("lab-001"), datetime.now(UTC)) is None
    assert campaign.clock_problem(audit.read("lab-001"), datetime.now(UTC) - timedelta(hours=1)) is not None


@needs_opa
def test_a_real_run_writes_what_the_ledger_counts(home, tmp_path, keys, capsys, docker):  # noqa: F811
    """A planned call run for real, against the fake container backend: its `call` entry holds the run id, the status
    and the start the ledger reads, the start holds a time and a hard deadline it can read, and the plan entry holds
    the rule set and the job keys progress compares.

    The `call` entry holds no seconds: run.execute keeps the measured seconds in the sealed run record, which the
    ledger never opens. So a finished call is charged the time between its two chain entries."""
    path, _plan, calls = planned(tmp_path, keys, capsys, run_id="L1.t1")
    audit.append("lab-001", "loop_started", {"loop": "L1"})
    audit.append("lab-001", "loop_turn", {"loop": "L1", "turn": 1, "rules": "web-1", "run_id": "L1.t1"})
    timeout = profile.load(calls[0]["lane"], calls[0]["tool"], catalog_profile=calls[0].get("profile")).timeout_seconds
    reserved = campaign.most_seconds(timeout)
    audit.append("lab-001", "loop_reserve", {"loop": "L1", "turn": 1, "step": "run", "run_id": "L1.t1", "calls": 1, "seconds": reserved, "requests": 100, "requests_bound": "floor"})
    assert run.execute(calls[0], scope.verify(path, keys[1]), keys[1]).status == "done"
    chain = audit.read("lab-001")
    [done] = [e for e in chain if e["kind"] == "call"]
    data = done["data"]
    assert data["run_id"] == "L1.t1" and data["status"] == "done"
    assert "seconds" not in data
    start = chain[data["start_entry"]]
    assert start["kind"] == audit.CALL_STARTED and start["seq"] == data["start_entry"]
    began, deadline = campaign._moment(start["time"]), campaign._moment(start["data"]["deadline"])
    assert began is not None and deadline is not None and deadline > began
    assert campaign.spent(chain) == campaign.Spent(1, 1, float(reserved), 100, True)
    audit.append("lab-001", "loop_turn_end", {"loop": "L1", "turn": 1, "outcome": "done"})
    chain = audit.read("lab-001")
    most = (deadline - began).total_seconds()
    # The reserve counts a call in the unit of its worst case, the span to its hard deadline, which
    # runs past the timeout alone.
    assert timeout + commit.TOOL_GRACE_SECONDS - 1 < most <= reserved
    # The call is charged the time from its start entry to its closing entry, both read from the chain.
    took = (campaign._moment(done["time"]) - began).total_seconds()
    assert campaign.spent(chain) == campaign.Spent(1, 1, took, 100, True) and 0 <= took < most
    turn = campaign.turns(chain)[0]
    assert campaign.progress(chain, turn) is True and campaign.idle_turns(chain) == 0
    assert campaign.clock_problem(chain, datetime.now(UTC)) is None
    # With its closing time gone, the same call is charged its worst case, the span and the guard's grace.
    del next(e for e in chain if e["kind"] == "call")["time"]
    assert campaign.spent(chain).seconds == most + campaign.GUARD_GRACE_SECONDS
    [made] = [e for e in chain if e["kind"] == campaign.PLAN]
    assert made["data"]["rules"] == "web-1" and all(isinstance(c["key"], str) for c in made["data"]["candidates"]) and made["data"]["candidates"]


# --- the loop's first faults ------------------------------
# Each test below failed before its fix. A turn end gave its reserve back for every outcome but one exact
# settle text. A refusal was dropped when another entry named its number as a start. A halt the
# chain never recorded, lifted before the loop's next check, was not reported. A call whose tool may still
# run was charged to its hard deadline, while its guard passes traffic for a grace after that. A clock with
# no zone and limits that cannot be read raised plain Python errors.
MISSING = object()


def closed_turn(outcome):
    """A turn of one call that took 4 seconds of a reserve of 10 calls and 600 seconds, closed with `outcome`."""
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 10, 600, 5000)
    chain.ran("L1.t1", 4.0)
    end = chain.end(1)
    if outcome is MISSING:
        del end["data"]["outcome"]
    else:
        end["data"]["outcome"] = outcome
    return chain


@pytest.mark.parametrize("outcome", ["done", "plan_failed", "nothing_to_plan"])
def test_a_turn_closed_with_one_of_the_three_plain_outcomes_gives_its_unspent_reserve_back(outcome):
    chain = closed_turn(outcome)
    assert campaign.CLOSED == ("done", "plan_failed", "nothing_to_plan") and campaign.SETTLED not in campaign.CLOSED
    assert campaign.turns(chain)[0].counted_again
    assert campaign.spent(chain) == campaign.Spent(1, 1, 4.0, 5000, False)


@pytest.mark.parametrize("outcome", [MISSING, None, "", 5, True, ["done"], {"done": 1}, "Done", "done ", " done", "settled", "settled: after_halt",
                                     "settled:after_crash", "settled: after_crash"])
def test_a_turn_end_with_any_other_outcome_or_none_counts_at_its_reserve(outcome):
    chain = closed_turn(outcome)
    assert not campaign.turns(chain)[0].counted_again
    assert campaign.spent(chain) == campaign.Spent(1, 10, 600.0, 5000, False)
    # Its calls still count when they come to more than the reserve, as for a turn a crash closed.
    for _ in range(10):
        chain.call("L1.t1", "refused")
    assert campaign.spent(chain).calls == 11


@pytest.mark.parametrize("kind", ["call", "osint_query"])
def test_a_refusal_whose_number_another_entry_names_as_its_start_is_still_a_call(kind):
    chain = Chain()
    chain.start()
    chain.turn(1)
    chain.reserve(1, 4, 600, 1)
    refusal = chain.call("L1.t1", "refused", kind=kind)
    other = chain.call("L1.t1", "done", start_entry=refusal["seq"])
    chain.end(1)
    assert campaign.calls_of(chain, campaign.turns(chain)[0]) == [refusal, other]
    # Two calls. The second names no call start, so its seconds cannot be read and the turn's stay at the reserve.
    assert campaign.spent(chain) == campaign.Spent(1, 2, 600.0, 1, False)
    # A call start that an entry closes is still one call, as before.
    start = chain[3]
    start.update(kind="call_started")
    start["data"]["deadline"] = whole(500)
    assert campaign.calls_of(chain, campaign.turns(chain)[0]) == [other]
    assert campaign.spent(chain) == campaign.Spent(1, 1, 1.0, 1, False)


def test_a_resume_after_the_entry_the_loop_reads_from_is_reported_since_a_halt_stood():
    chain = Chain()
    early = chain.add("resume", operator="operator-1", halt_entry=None)
    started = chain.start()
    assert campaign.LIFT == "resume"
    assert campaign.halts(chain, started["seq"]) == [] and campaign.halts(chain, -1) == [early]
    # A halt whose chain entry could not be written leaves only its file; its lift names no halt entry.
    lift = chain.add("resume", operator="operator-1", halt_entry=None)
    assert campaign.halts(chain, started["seq"]) == [lift]
    assert campaign.halts(chain, lift["seq"]) == [] and campaign.halts(chain, lift["seq"] - 1) == [lift]
    # A halt the chain holds and its lift are both reported, in the chain's order.
    halt = chain.add("halt", reason="stop")
    named = chain.add("resume", operator="operator-1", halt_entry={"seq": halt["seq"], "hash": halt["hash"]})
    assert campaign.halts(chain, started["seq"]) == [lift, halt, named]
    # The loop's own resume moves the point it reads from past them all.
    chain.add("loop_resumed", loop="L1")
    assert campaign.halts(chain, campaign.loop(chain).since) == []
    for other in ("resumed", "loop_resumed", "halted", "halt_incomplete", "Resume"):
        chain.add(other, loop="L2")
    assert campaign.halts(chain, campaign.loop(chain).since) == []


def test_a_halt_the_chain_never_recorded_is_lifted_only_once_a_halt_is_and_the_ledger_reports_both(home, tmp_path, keys, monkeypatch):  # noqa: F811
    path = signed(tmp_path, keys)
    verified = scope.verify(path, keys[1])
    audit.append("lab-001", "loop_started", {"loop": "L1"})
    since = audit.read("lab-001")[-1]["seq"]
    real = audit.append

    def no_halt_entry(engagement, kind, *args, **kwargs):
        if kind == "halt":
            raise audit.AuditError("the chain cannot be written")
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", no_halt_entry)
    said = audit.halt("lab-001", "drill", "tester")
    monkeypatch.setattr(audit, "append", real)
    assert said["halt_file"] is True and any("could not be recorded in the audit chain" in why for why in said["incomplete"])
    assert audit.halted("lab-001") and campaign.halts(audit.read("lab-001"), since) == []
    # That halt may still be at work, so no resume lifts it, and nothing of it reaches the ledger.
    with pytest.raises(audit.AuditError, match="does not record the halt its halt file is of"):
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert audit.halted("lab-001") and campaign.halts(audit.read("lab-001"), since) == []
    assert audit.halt("lab-001", "drill, again", "tester")["halt_file"] is True
    lift = audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert not audit.halted("lab-001")
    told = campaign.halts(audit.read("lab-001"), since)
    assert [e["kind"] for e in told] == [campaign.HALT, campaign.LIFT] and told[1] == lift
    assert lift["data"]["halt_entry"]["seq"] == told[0]["seq"] and told[0]["data"]["reason"] == "drill, again"


def test_a_call_whose_tool_may_still_run_is_charged_its_span_and_the_guards_grace():
    assert campaign.GUARD_GRACE_SECONDS == commit.GUARD_GRACE_SECONDS == 120
    # Closed as not stopped: a container of the call may still run, and its guard passes traffic until guard_until.
    chain, start, closing = one_call_turn(5.0, status="failed", unstopped=True)
    began, deadline = campaign._moment(start["time"]), campaign._moment(start["data"]["deadline"])
    assert (deadline - began).total_seconds() == 90.0
    until = commit.guard_until(deadline, None)
    assert campaign.spent(chain).seconds == (until - began).total_seconds() == 210.0
    # Nothing closed it: the same.
    del chain[closing["seq"]]
    chain[-1]["seq"] = closing["seq"]
    assert campaign.calls_of(chain, campaign.turns(chain)[0]) == [start]
    assert campaign.spent(chain) == campaign.Spent(1, 1, 210.0, 1, False)
    # A call that closed, its kill confirmed, is charged the grace only as far as its closing entry came after the
    # deadline, and all of it when its closing time cannot be read or lies before its start.
    for took, charged in ((90, 90.0), (150, 150.0), (5000, 210.0), (-1, 210.0)):
        assert campaign.spent(one_call_turn(took)[0]).seconds == charged, took
    chain, start, closing = one_call_turn(5.0)
    closing["time"] = "soon"
    assert campaign.spent(chain).seconds == 210.0


def test_a_call_charged_the_guards_grace_never_counts_more_than_the_reserve_held_for_it():
    # Finding 2 (way B; failed before its fix): a reserve counts a call at the
    # longest span to its deadline and the guard's grace, so the charge of a call whose tool may still run stays
    # inside it and a signed limit a reserve fitted exactly is never passed.
    chain = Chain()
    chain.start()
    chain.turn(1)
    assert campaign.most_seconds(60) == 390
    chain.reserve(1, 1, campaign.most_seconds(60), 1)
    limits = dict(LIMITS, loop_tool_seconds_max=390)
    assert campaign.budget_problem(chain, limits) is None
    # The longest span a call with this timeout can have: all of its budget, its timeout and its grace.
    chain.add("call_started", run_id="L1.t1", deadline=whole(3 + 180 + 60 + 30))
    assert campaign.spent(chain).seconds == 390.0
    chain.end(1)
    assert campaign.spent(chain).seconds == 270.0 + 120.0 == 390.0
    assert campaign.budget_problem(chain, limits) is None
    assert campaign.budget_problem(chain, limits, seconds=1) == "limits.loop_tool_seconds_max is 390: 390.0 spent and 1 more would pass it"


@pytest.mark.parametrize("status", ["done", "failed", "halted", "refused", "abandoned", "Abandoned", None])
@pytest.mark.parametrize("took, charged", [(5, 5.0), (90, 90.0), (150.5, 150.5), (210, 210.0), (210.000001, 210.0), (9000, 210.0)])
def test_every_closing_entry_is_charged_up_to_its_span_and_the_guards_grace_whatever_its_status(status, took, charged):
    # Failed before its fix: the span here is 90 seconds,
    # and a call its own runner closed late, as after a stall past the hard deadline, was held to it although its
    # guard passed traffic for 120 seconds more. Only a call knight reconcile closed as abandoned ran that far.
    chain, start, closing = one_call_turn(took, status=status)
    assert campaign.spent(chain).seconds == charged
    # A lookup is held the same way.
    chain, start, closing = one_call_turn(took, status=status, kind="osint_query")
    assert campaign.spent(chain).seconds == charged


@pytest.mark.parametrize("status", ["done", "failed", "abandoned"])
@pytest.mark.parametrize("when", ["soon", None, -1])
def test_a_closing_entry_whose_time_cannot_be_read_is_charged_the_span_and_the_grace_whatever_its_status(status, when):
    chain, start, closing = one_call_turn(5.0, status=status)
    if when == -1:
        closing["time"] = "2026-11-28T23:59:59.000000Z"  # before its own start
    else:
        closing["time"] = when
    assert campaign.spent(chain).seconds == 210.0


def test_a_clock_read_with_no_zone_is_a_problem_the_ledger_names_and_never_a_python_error():
    chain = Chain()
    naive = datetime(2027, 1, 1)
    words = "the clock was read as 2027-01-01T00:00:00, a time with no zone, so it cannot be checked against the chain"
    # Said even for a chain that holds nothing: a check that could not run is never read as a check that passed.
    assert campaign.clock_problem(chain, naive) == words
    chain.start()
    assert campaign.clock_problem(chain, naive) == words
    assert campaign.clock_problem(chain, naive.replace(tzinfo=UTC)) is None
    for odd in (None, "2027-01-01T00:00:00Z", 1798761600):
        assert campaign.clock_problem(chain, odd) == f"the clock was read as {odd!r}, which is no time, so it cannot be checked against the chain"


@pytest.mark.parametrize("change, words", [
    (lambda limits: None, "the budget check was handed no mapping of the loop limits, so nothing more may be spent on its word"),
    (lambda limits: list(limits.items()), "the budget check was handed no mapping of the loop limits, so nothing more may be spent on its word"),
    (lambda limits: {}, "the budget check was handed no whole number under loop_turns_max, so nothing more may be spent on its word"),
    (lambda limits: {k: v for k, v in limits.items() if k != "loop_requests_max"}, "the budget check was handed no whole number under loop_requests_max, so nothing more may be spent on its word"),
    (lambda limits: dict(limits, loop_calls_max="400"), "the budget check was handed no whole number under loop_calls_max, so nothing more may be spent on its word"),
    (lambda limits: dict(limits, loop_tool_seconds_max=7200.0), "the budget check was handed no whole number under loop_tool_seconds_max, so nothing more may be spent on its word"),
    (lambda limits: dict(limits, loop_turns_max=True), "the budget check was handed no whole number under loop_turns_max, so nothing more may be spent on its word"),
    (lambda limits: dict(limits, loop_calls_max=None), "the budget check was handed no whole number under loop_calls_max, so nothing more may be spent on its word"),
])
def test_limits_the_budget_check_cannot_read_are_the_ledgers_own_refusal(change, words):
    chain = Chain()
    chain.start()
    with pytest.raises(campaign.CampaignError) as refused_:
        campaign.budget_problem(chain, change(LIMITS))
    assert str(refused_.value) == words
    # Refused whatever is asked for, and before the chain is counted: a limit that cannot be read holds nothing.
    with pytest.raises(campaign.CampaignError):
        campaign.budget_problem([], change(LIMITS), turns=0)
    # With these words even for a chain the count itself would refuse, so the limits are read first.
    unplaced = Chain()
    unplaced.reserve(1, 1, 1, 1)
    with pytest.raises(campaign.CampaignError, match="names a turn the chain holds no open loop_turn for"):
        campaign.spent(unplaced)
    with pytest.raises(campaign.CampaignError) as refused_:
        campaign.budget_problem(unplaced, change(LIMITS))
    assert str(refused_.value) == words
    # scope.loop_limits gives None for a scope with no campaign block, and that is the first case above.
    assert scope.loop_limits({"engagement": "lab-001"}) is None
    # The no-progress count is not a budget, and the check does not ask for it.
    assert campaign.budget_problem(chain, {k: v for k, v in LIMITS.items() if k != "loop_no_progress_turns"}, turns=1) is None



def test_limits_in_any_mapping_are_read_and_only_what_is_no_mapping_is_refused_as_none():
    # The refusal says "no mapping", so a mapping that is no dict is read as one.
    import types

    chain = Chain()
    chain.start()
    chain.turn(1)
    frozen = types.MappingProxyType(dict(LIMITS, loop_turns_max=1))
    assert campaign.budget_problem(chain, frozen) is None
    assert campaign.budget_problem(chain, frozen, turns=1) == "limits.loop_turns_max is 1: 1 spent and 1 more would pass it"
