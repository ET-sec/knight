"""Scenarios S4, S5 and S6 of system-design.md section 16.4, run over decide() on a simulated clock.

Each scenario drives `decide.decide`, the function knightd's scheduler asks, through tests/sched_sim.py: an event heap
and an in-memory queue that build snapshots by the scheduler's rules and carry its credits. No call runs, nothing
sleeps and nothing reads a clock. The pass thresholds are the design's, taken as written: S4 keeps at least 90% of
eligible slots busy, S5 gives P4 10% of slot-seconds within 3 points over an hour and starts the head of P4 within its
bound, and S6 starts a P2 call within the shortest remaining time of the calls running when it arrives. The head of
P4's bound is the one in the dated note of 2026-11-03 in section 9.5: its expected slot-seconds over P4's share, plus
the time until every busy slot has freed once. The bound in S6 is the design's (section 9.5); the service level
objective in section 16.1 adds 2 seconds to it, which this simulation does not need. These are thresholds met by the rule on a simulated clock and nothing more: they say
nothing of how many calls a host can run or how fast, which only a run on real containers can measure.

The slot count is 4, the design's worked example (section 9.5), and the costs are drawn from a seeded generator around
its median of 300 seconds, so every run sees the same calls.
"""

from __future__ import annotations

import dataclasses
import random

import sched_sim
from sched_sim import Call, Sim, slot_seconds, spans

from knight import decide, sched
from knight.queuestore import Row, Submission

SLOTS = 4
HOUR = 3600.0
# The design's thresholds (section 16.4, core scenarios table).
S4_BUSY = 0.90
P4_SHARE = 0.10
P4_TOLERANCE = 0.03


def test_s4_head_of_line_keeps_ninety_percent_of_eligible_slots_busy():
    # One batch whose top 40 calls are all on one target, then 60 calls on 20 other targets. The target's slot holds
    # one call at a time, so the other slots must go to the other targets while any of their calls waits.
    draw = random.Random(4)
    hot = [Call("hot.example.test", rank=1, cost=draw.randint(60, 540)) for _ in range(40)]
    rest = [Call(f"host-{n % 20}.example.test", rank=2 + n, cost=draw.randint(60, 540)) for n in range(60)]
    sim = Sim(SLOTS)
    ids = sim.submit(0.0, hot + rest)
    sim.run(100_000.0)
    assert all(ran.ended is not None for ran in sim.ran.values()), "a call never ran"
    hot_key = sim.ran[ids[0]].item.key
    # Eligible slot-seconds: those during which some call on another target waits.
    eligible = [(lo, hi, m) for lo, hi, m in spans(sim, 0.0, sim.now) if any(w.key != hot_key for w in m.waiting)]
    offered = sum((hi - lo) * SLOTS for lo, hi, _ in eligible)
    busy = sum((hi - lo) * len(m.running) for lo, hi, m in eligible)
    assert offered > 0
    assert busy / offered >= S4_BUSY, f"{busy / offered:.3f} of {offered:.0f} eligible slot-seconds busy"


def s5() -> Sim:
    """A constant P3 stream and a backlog of P4 calls, over an hour and the time its last arrivals need."""
    draw = random.Random(5)
    sim = Sim(SLOTS)
    # Planned work: a backlog at the start, then one call every 75 seconds, which alone would fill the 4 slots.
    sim.submit(0.0, [Call(f"plan-0-{n}.example.test", cost=draw.randint(60, 540)) for n in range(8)])
    for n in range(1, 49):
        sim.submit(75.0 * n, [Call(f"plan-{n}.example.test", cost=draw.randint(60, 540))])
    # Background work: 120 calls of 30 seconds, more than P4's share can run in the hour.
    sim.submit(0.0, [Call(f"bg-{n}.example.test", "P4", cost=30) for n in range(120)])
    sim.run(2 * HOUR)
    return sim


def test_s5_p4_gets_ten_percent_of_slot_seconds_within_three_points_over_an_hour():
    sim = s5()
    used = {name: sum(slot_seconds(ran, 0.0, HOUR) for ran in sim.ran.values() if ran.item.priority_class == name)
            for name in ("P3", "P4")}
    share = used["P4"] / (used["P3"] + used["P4"])
    assert abs(share - P4_SHARE) <= P4_TOLERANCE, f"P4 had {share:.4f} of {used['P3'] + used['P4']:.0f} slot-seconds"
    # Both classes had work waiting all hour, so the share is of slots that were busy.
    assert used["P3"] + used["P4"] >= 0.99 * SLOTS * HOUR


def test_s5_the_head_of_p4_starts_within_its_bound():
    # Bound A (the owner's dated note of 2026-11-03 to section 9.5 of the system design): the head of P4 starts within
    # its expected slot-seconds over P4's share of the slots, plus the time until every slot busy then has freed once. Under deficit round robin
    # P4 may have no credit ready when the first slot frees, so one full turn of the busy slots is the worst case. A
    # call's wait counts from the tick it became the head of P4.
    sim = s5()
    became: dict[str, sched_sim.Moment] = {}
    for moment in sim.moments:
        waiting = [w for w in moment.waiting if w.priority_class == "P4"]
        if waiting:
            head = min(waiting, key=lambda w: (w.rank, w.enq))
            became.setdefault(head.call_id, moment)
    heads = {call_id: m for call_id, m in became.items() if m.at < HOUR}
    worst = 0.0
    for call_id, moment in heads.items():
        ran = sim.ran[call_id]
        assert ran.began is not None, f"the head of P4 at {moment.at} never started"
        assert len(moment.running) == SLOTS, "the head of P4 waited beside a free slot"
        turn = max(r.ends_at for r in moment.running) - moment.at
        bound = max(ran.item.cost, 1) / (P4_SHARE * SLOTS) + turn
        waited = ran.began - moment.at
        worst = max(worst, waited / bound)
        assert waited <= bound, f"the head of P4 at {moment.at} waited {waited:.0f} seconds against {bound:.0f}"
    # Checked after the waits, so a rule that starves P4 fails on its first late head.
    assert len(heads) > 40
    assert worst > 0


def test_s6_a_p2_call_starts_within_the_shortest_remaining_time_of_running_calls():
    # A long batch of planned calls with some background calls beside it, and three P2 calls typed during it.
    draw = random.Random(6)
    sim = Sim(SLOTS)
    sim.submit(0.0, [Call(f"host-{n}.example.test", rank=n + 1, cost=draw.randint(60, 900)) for n in range(400)])
    sim.submit(0.0, [Call(f"bg-{n}.example.test", "P4", cost=30) for n in range(40)])
    typed = {at: sim.submit(at, [Call(target, "P2", cost=120)], workers=1)[0]
             for at, target in ((600.5, "198.51.100.10"), (1800.5, "198.51.100.11"), (3000.5, "198.51.100.12"))}
    sim.run(4_000.0)
    for at, call_id in typed.items():
        # The calls running when it arrives: those after the last tick before it.
        before = [m for m in sim.moments if m.at < at][-1]
        assert len(before.running) == SLOTS, f"a slot was free when the P2 call at {at} arrived"
        shortest = min(r.ends_at for r in before.running) - at
        ran = sim.ran[call_id]
        assert ran.began is not None, f"the P2 call typed at {at} never started"
        assert ran.began - at <= shortest, f"the P2 call typed at {at} waited {ran.began - at:.1f} against {shortest:.1f}"


def test_the_simulation_and_the_daemon_call_the_same_decide(monkeypatch):
    assert sched_sim.decide is sched.decide
    assert sched_sim.decide.decide is sched.decide.decide is decide.decide
    asked: list[tuple[str, decide.Snapshot, float]] = []
    real = decide.decide

    def spy(who: str):
        def ask(snapshot: decide.Snapshot, now: float) -> decide.Decision:
            asked.append((who, snapshot, now))
            return real(snapshot, now)
        return ask

    # The same two submissions, in two engagements, handed to the scheduler and to the simulation at time 0.
    docs = [[Call("Host-A.test.", rank=3, cost=90), Call("host-a.test", cost=30), Call("host-b.test", "P4", cost=30)],
            [Call("host-b.test", "P2", rank=1, cost=60), Call("", "P3", lane="osint", tool="crtsh", cost=30)]]
    subs = [Submission(sub_id=f"sub-{n}", engagement=f"eng-{n}", run_ids=("r1",), scope_path="/scope.yaml",
                       pub_path="/scope.pub", batch_path=None, workers=2, per_target=1, client_kind="operator",
                       payload_sha256="0" * 64, admitted_at="2026-11-03T00:00:00+00:00") for n in range(2)]
    monkeypatch.setattr(decide, "decide", spy("scheduler"))
    scheduler = sched.Scheduler(SLOTS, clock=lambda: 0.0)
    row_ids: list[str] = []
    for sub, calls in zip(subs, docs, strict=True):
        rows = [Row(call_id=f"{sub.sub_id}-{i}", sub_id=sub.sub_id, idx=i, engagement=sub.engagement, run_id="r1",
                    lane=c.lane, tool=c.tool, rank=None, payload=c.payload(), priority_class=c.priority_class,
                    cost=c.cost) for i, c in enumerate(calls)]
        row_ids += [row.call_id for row in rows]
        scheduler.add(sub, rows)
    monkeypatch.setattr(decide, "decide", spy("simulation"))
    sim = Sim(SLOTS)
    sim_ids: list[str] = []
    for sub, calls in zip(subs, docs, strict=True):
        sim_ids += sim.submit(0.0, calls, engagement=sub.engagement, workers=2, per_target=1)
    sim.run(0.0)

    # Each asked decide() once per submission added, and with the same snapshots once call ids are matched.
    assert [who for who, _, _ in asked] == ["scheduler", "scheduler", "simulation", "simulation"]
    same = dict(zip(row_ids, sim_ids, strict=True))

    def renamed(snapshot: decide.Snapshot) -> decide.Snapshot:
        return dataclasses.replace(
            snapshot, items=tuple(dataclasses.replace(i, call_id=same[i.call_id]) for i in snapshot.items),
            running=tuple(dataclasses.replace(r, call_id=same[r.call_id]) for r in snapshot.running))

    assert [renamed(s) for who, s, _ in asked if who == "scheduler"] == [s for who, s, _ in asked if who == "simulation"]
    assert {n for _, _, n in asked} == {0.0}
