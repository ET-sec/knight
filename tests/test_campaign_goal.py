"""The campaign loop's two goal checks (src/knight/campaign.py): pure functions of the verified audit chain, and for a
`verified_finding` goal of what the goal child printed. `rules_exhausted` reads the plan entries of one full pass over
the loop's rule sets. `verified_finding` takes the child's word only as a list of entry numbers to look up: the chain
the supervisor read must itself hold each one as the verdict that verified that finding after the loop started. Most
tests build a chain by hand; the last ones hold the checks to a real plan entry, a real verdict and the real child."""

import itertools
import json

import pytest
from opabin import needs_opa
from test_campaign_ledger import Chain
from test_decision import keys  # noqa: F401 - fixture
from test_run import docker, home, verified  # noqa: F401 - fixtures

from knight import audit, campaign, cli, findings

SETS = ["web-1", "web-2"]
FIRST = "F-" + "a" * 24
SECOND = "F-" + "b" * 24
# The hash of the scope the loop started under, as its `loop_started` and each of its plans record it.
SIGNED = "5c" * 32
OTHER = "0d" * 32


def loop_of(rule_sets=SETS, loop="L1", scope_sha256=SIGNED):
    chain = Chain()
    chain.add("loop_started", loop=loop, rule_sets=rule_sets, scope_sha256=scope_sha256)
    return chain


def plan_entry(chain, rules, candidates=(), needs_signature=(), skipped=(), scope_sha256=SIGNED):
    return chain.add("plan", rules=rules, candidates=list(candidates), needs_signature=list(needs_signature), skipped=list(skipped), scope_sha256=scope_sha256)


def planned_turn(chain, number, rules, candidates=(), needs_signature=(), skipped=(), outcome="nothing_to_plan", loop="L1", close=True):
    """One turn that planned with `rules`: its `loop_turn`, the plan's entry and, with `close`, its `loop_turn_end`.
    Returns the plan entry."""
    chain.turn(number, loop=loop, rules=rules)
    plan = plan_entry(chain, rules, candidates, needs_signature, skipped)
    if close:
        chain.end(number, outcome=outcome, loop=loop)
    return plan


def job(rank=1):
    return {"rank": rank, "key": f"web/zap/baseline/app-{rank}", "lane": "web", "tool": "zap", "target": "app.lab.test"}


CAPPED = {"entry": "web/zap/baseline/app-9", "why": "over the cap of jobs for one plan"}


# --- rules_exhausted ---------------------------------------------------------------------------


def test_a_full_pass_that_plans_nothing_is_exhausted_and_names_its_plan_entries():
    chain = loop_of()
    assert campaign.rules_exhausted(chain) is None
    one = planned_turn(chain, 1, "web-1")
    # Half a pass proves nothing: the other rule set has not planned yet.
    assert campaign.rules_exhausted(chain) is None
    two = planned_turn(chain, 2, "web-2")
    assert campaign.EXHAUSTED == "rules_exhausted"
    assert campaign.rules_exhausted(chain) == campaign.Goal("rules_exhausted", (one["seq"], two["seq"]), 0)
    # A loop of one rule set is exhausted by one such turn.
    alone = loop_of(["web-1"])
    only = planned_turn(alone, 1, "web-1")
    assert campaign.rules_exhausted(alone) == campaign.Goal("rules_exhausted", (only["seq"],), 0)


def test_a_capped_job_gives_exhausted_with_gaps():
    chain = loop_of()
    one = planned_turn(chain, 1, "web-1", skipped=[CAPPED, dict(CAPPED, entry="web/zap/baseline/app-10")])
    two = planned_turn(chain, 2, "web-2", skipped=[CAPPED])
    assert campaign.GAPS == "exhausted_with_gaps"
    # Never plain reached: the reason says gaps, and the count is every job the pass's plans skipped.
    assert campaign.rules_exhausted(chain) == campaign.Goal("exhausted_with_gaps", (one["seq"], two["seq"]), 3)
    # One capped job in one plan of the pass is enough.
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    planned_turn(chain, 2, "web-2", skipped=[CAPPED])
    reached = campaign.rules_exhausted(chain)
    assert (reached.reason, reached.gaps) == ("exhausted_with_gaps", 1)


def test_a_target_that_never_answered_gives_exhausted_with_gaps_and_counts_once():
    # Failed before (absence-audit row 6): no rule plans more for a target whose sweeps heard nothing, and the pass read
    # as plain exhausted, so a target that was down closed as one that was tested.
    chain = loop_of()
    one, two = planned_turn(chain, 1, "web-1"), planned_turn(chain, 2, "web-2")
    one["data"]["silent"] = ["down.lab.test"]
    assert campaign.rules_exhausted(chain) == campaign.Goal("exhausted_with_gaps", (one["seq"], two["seq"]), 1)
    # Both rule sets' plans name it, and it is one target; another beside it, and a skipped row, each count too.
    two["data"]["silent"] = ["down.lab.test", "filtered.lab.test"]
    two["data"]["skipped"] = [CAPPED]
    assert campaign.rules_exhausted(chain).gaps == 3
    # A plan that names none, by an empty list or by no key at all, as every plan before this, is no gap.
    one["data"]["silent"], two["data"]["silent"], two["data"]["skipped"] = [], [], []
    del one["data"]["silent"]
    assert campaign.rules_exhausted(chain) == campaign.Goal("rules_exhausted", (one["seq"], two["seq"]), 0)


@pytest.mark.parametrize("value", [None, "down.lab.test", 0, {}, [7], [None], ["down.lab.test", {}]])
def test_a_plan_entry_whose_silent_targets_cannot_be_read_proves_nothing(value):
    chain = loop_of(["web-1"])
    planned_turn(chain, 1, "web-1")["data"]["silent"] = value
    assert campaign.rules_exhausted(chain) is None


def test_a_target_swept_in_part_gives_exhausted_with_gaps_and_counts_once():
    # Failed before: the pass read as plain exhausted, with most of the target's ports never tried.
    chain = loop_of()
    one, two = planned_turn(chain, 1, "web-1"), planned_turn(chain, 2, "web-2")
    one["data"]["part_swept"] = ["a.lab.test"]
    assert campaign.rules_exhausted(chain) == campaign.Goal("exhausted_with_gaps", (one["seq"], two["seq"]), 1)
    # One target named by both plans, or silent to one of them, is one gap.
    two["data"]["part_swept"], two["data"]["silent"] = ["a.lab.test", "b.lab.test"], ["b.lab.test"]
    assert campaign.rules_exhausted(chain).gaps == 2
    one["data"]["part_swept"], two["data"]["part_swept"], two["data"]["silent"] = [], [], []
    assert campaign.rules_exhausted(chain) == campaign.Goal("rules_exhausted", (one["seq"], two["seq"]), 0)


@pytest.mark.parametrize("value", [None, "a.lab.test", 0, {}, [7], [None], ["a.lab.test", {}]])
def test_a_plan_entry_whose_targets_swept_in_part_cannot_be_read_proves_nothing(value):
    chain = loop_of(["web-1"])
    planned_turn(chain, 1, "web-1")["data"]["part_swept"] = value
    assert campaign.rules_exhausted(chain) is None


def test_a_port_no_rule_took_gives_exhausted_with_gaps_and_counts_once():
    # Failed before: no rule plans more for the port, and the pass read as plain exhausted.
    chain = loop_of()
    one, two = planned_turn(chain, 1, "web-1"), planned_turn(chain, 2, "web-2")
    one["data"]["passed_over"] = [{"target": "a.lab.test", "ports": [3000]}]
    assert campaign.rules_exhausted(chain) == campaign.Goal("exhausted_with_gaps", (one["seq"], two["seq"]), 1)
    # The same port in both plans is one gap; another port, another target and a silent target each count too.
    two["data"]["passed_over"] = [{"target": "a.lab.test", "ports": [3000, 8080]}, {"target": "b.lab.test", "ports": [3000]}]
    two["data"]["silent"] = ["down.lab.test"]
    assert campaign.rules_exhausted(chain).gaps == 4
    one["data"]["passed_over"], two["data"]["passed_over"], two["data"]["silent"] = [], [], []
    assert campaign.rules_exhausted(chain) == campaign.Goal("rules_exhausted", (one["seq"], two["seq"]), 0)


@pytest.mark.parametrize("value", [None, "a.lab.test", 0, {}, [7], ["a.lab.test"], [{"target": "a.lab.test"}], [{"target": 7, "ports": [1]}],
                                   [{"target": "a.lab.test", "ports": 3000}], [{"target": "a.lab.test", "ports": [True]}],
                                   [{"target": "a.lab.test", "ports": ["3000"]}], [{"target": "a.lab.test", "ports": [1], "why": "x"}]])
def test_a_plan_entry_whose_passed_over_ports_cannot_be_read_proves_nothing(value):
    chain = loop_of(["web-1"])
    planned_turn(chain, 1, "web-1")["data"]["passed_over"] = value
    assert campaign.rules_exhausted(chain) is None


def test_a_rank_waiting_for_a_signature_is_not_exhausted():
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    waiting = planned_turn(chain, 2, "web-2", candidates=[job()], needs_signature=[1], outcome="done")
    assert campaign.rules_exhausted(chain) is None
    # Held apart from the candidates: a waiting rank alone keeps the pass open, and so does a candidate alone.
    waiting["data"]["candidates"] = []
    assert campaign.rules_exhausted(chain) is None
    waiting["data"].update(candidates=[job()], needs_signature=[])
    assert campaign.rules_exhausted(chain) is None
    waiting["data"].update(candidates=[], needs_signature=[])
    assert campaign.rules_exhausted(chain) is not None


def test_the_pass_is_the_loops_newest_turns_one_for_each_rule_set():
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    planned_turn(chain, 2, "web-2", candidates=[job()], outcome="done")
    assert campaign.rules_exhausted(chain) is None
    # The next turn plans nothing, but the pass still holds the turn that planned a job.
    planned_turn(chain, 3, "web-1")
    assert campaign.rules_exhausted(chain) is None
    four = planned_turn(chain, 4, "web-2")
    assert campaign.rules_exhausted(chain).entries == (chain[-5]["seq"], four["seq"])
    # Two turns of one rule set are no pass over two.
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    planned_turn(chain, 2, "web-1")
    assert campaign.rules_exhausted(chain) is None
    # A turn that planned with a rule set the loop was not started with is no part of a pass.
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    planned_turn(chain, 2, "web-9")
    assert campaign.rules_exhausted(chain) is None


def test_an_open_turn_or_a_turn_with_no_plan_entry_leaves_the_pass_unproven():
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    planned_turn(chain, 2, "web-2", close=False)
    assert campaign.rules_exhausted(chain) is None
    chain.end(2, outcome="nothing_to_plan")
    assert campaign.rules_exhausted(chain) is not None
    # A turn whose plan child failed left no plan entry: nothing shows its rule set planned nothing.
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    chain.turn(2, rules="web-2")
    chain.end(2, outcome="plan_failed")
    assert campaign.rules_exhausted(chain) is None
    # A plan for another rule set inside the turn, and one written before the turn, are not the turn's plan.
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    plan_entry(chain, "web-2")
    chain.turn(2, rules="web-2")
    plan_entry(chain, "web-1")
    chain.end(2, outcome="nothing_to_plan")
    assert campaign.rules_exhausted(chain) is None


def test_a_plan_written_after_its_turn_closed_is_not_the_turns_plan():
    # The turn's own plan proposes a job. A plan for the same rule set that a person made
    # by hand after the turn closed plans nothing, and it must not stand in for the turn's.
    chain = loop_of()
    planned_turn(chain, 1, "web-1", candidates=[job()], outcome="done")
    plan_entry(chain, "web-1")
    planned_turn(chain, 2, "web-2")
    assert campaign.rules_exhausted(chain) is None
    # The same chain with the job taken out of the turn's own plan is exhausted, so the hand plan changed nothing.
    chain[2]["data"]["candidates"] = []
    assert chain[2]["kind"] == "plan" and campaign.rules_exhausted(chain) is not None


def test_a_plan_made_under_another_scope_is_not_the_loops_plan():
    # A plan a person made inside the turn under another scope, one that leaves every
    # target out, say, plans nothing. The loop's own plan for that rule set still holds a job.
    chain = loop_of(["web-1"])
    chain.turn(1, rules="web-1")
    own = plan_entry(chain, "web-1", candidates=[job()])
    hand = plan_entry(chain, "web-1", scope_sha256=OTHER)
    chain.end(1)
    assert campaign.rules_exhausted(chain) is None
    # With the loop's own plan empty too the pass is exhausted, and its proof is the loop's plan, never the other.
    own["data"]["candidates"] = []
    assert campaign.rules_exhausted(chain) == campaign.Goal("rules_exhausted", (own["seq"],), 0)
    # A turn whose only plan was made under another scope, or records no scope hash it can read, left no plan.
    for odd in (OTHER, None, 7, [SIGNED]):
        own["data"]["scope_sha256"] = odd
        assert campaign.rules_exhausted(chain) is None, odd
    del own["data"]["scope_sha256"]
    assert campaign.rules_exhausted(chain) is None
    assert hand["data"]["scope_sha256"] == OTHER


@pytest.mark.parametrize("scope_sha256", [None, 7, ["5c"], {}])
def test_a_loop_that_records_no_scope_hash_it_can_read_is_never_exhausted(scope_sha256):
    chain = loop_of(["web-1"], scope_sha256=scope_sha256)
    chain.turn(1, rules="web-1")
    plan_entry(chain, "web-1", scope_sha256=scope_sha256)
    chain.end(1)
    assert campaign.rules_exhausted(chain) is None


@pytest.mark.parametrize("rules", [None, 7, ["web-1"], {"web-1": 1}])
def test_a_turn_whose_rule_set_is_no_text_is_no_part_of_a_pass_and_raises_nothing(rules):
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    planned_turn(chain, 2, "web-2")
    assert campaign.rules_exhausted(chain) is not None
    chain[4]["data"]["rules"] = rules
    assert chain[4]["kind"] == "loop_turn" and campaign.rules_exhausted(chain) is None


def test_the_turns_newest_plan_is_the_one_that_counts():
    chain = loop_of(["web-1"])
    chain.turn(1, rules="web-1")
    plan_entry(chain, "web-1")
    newest = plan_entry(chain, "web-1", candidates=[job()])
    chain.end(1)
    assert campaign.rules_exhausted(chain) is None
    newest["data"]["candidates"] = []
    assert campaign.rules_exhausted(chain).entries == (newest["seq"],)


FACTS = {
    "a done call": lambda chain: chain.ran("L1.t1.verify", 5, "done", record="r.json"),
    "a done lookup": lambda chain: chain.ran("by-hand", 5, "done", kind="osint_query", record="r.json"),
    "a finding verified": lambda chain: chain.add("finding_replayed", finding=FIRST, run_id="L1.t1.verify", severity=dict(MEDIUM)),
    "a finding dropped": lambda chain: chain.add("finding_dropped", finding=FIRST, run_id="L1.t1.verify"),
    # A finding rejection reopens the pass only when the operator's pair signed it (the tests after verified_finding's).
    # Each failed before its fix: a call or a lookup whose
    # closing entry names a record may have left facts the graph reads, whatever its status, once its call started
    # (each is written with its call start, as a call that reached its commit is).
    "a failed call that left a record": lambda chain: chain.ran("L1.t1.verify", 5, "failed", record="20261129T000000Z-zap-failed.json"),
    "a refused call that left a record": lambda chain: chain.ran("by-hand", 5, "refused", record="20261129T000000Z-nmap-refused.json"),
    "a halted call that left a record": lambda chain: chain.ran("L1.t1", 5, "halted", record="r.json"),
    "a failed lookup that left a record": lambda chain: chain.ran("by-hand", 5, "failed", kind="osint_query", record="r.json"),
    "a call of no status that left a record": lambda chain: chain.ran("by-hand", 5, None, record="r.json"),
    # A lookup's closing osint_query entries name no record; the osint_facts entry it writes once it asked does.
    "a lookup's facts": lambda chain: chain.add("osint_facts", run_id="by-hand", source="rdap", record="20261129T000000Z-rdap.json"),
}


# A call the gate refused before it started left no fact, whatever record it names, so
# it reopens nothing; only a closing entry whose call start is on the chain can.
UNSTARTED = {
    "a call the gate refused before it started": lambda chain: chain.add("call", run_id="L1.t2", status="refused", record="20261129T000000Z-nmap-refused.json"),
    "a lookup the gate refused before it started": lambda chain: chain.add("osint_query", run_id="L1.t2", status="refused", record="r.json"),
    "a closing entry naming a start that is no call start": lambda chain: chain.add("call", run_id="L1.t2", status="done", record="r.json",
                                                                                    start_entry=chain[0]["seq"]),
    "a closing entry naming a start the chain does not hold": lambda chain: chain.add("call", run_id="L1.t2", status="done", record="r.json", start_entry=10_000),
}


@pytest.mark.parametrize("refused", list(UNSTARTED))
def test_a_call_refused_before_it_started_reopens_nothing(refused):
    # Every turn's run is refused by the gate: each refusal names a record, and the pass still ends as exhausted.
    chain = loop_of()
    one = planned_turn(chain, 1, "web-1", close=False)
    UNSTARTED[refused](chain)
    chain.end(1, outcome="nothing_to_plan")
    chain.turn(2, rules="web-2")
    two = plan_entry(chain, "web-2")
    UNSTARTED[refused](chain)
    chain.end(2, outcome="nothing_to_plan")
    assert campaign.rules_exhausted(chain) == campaign.Goal("rules_exhausted", (one["seq"], two["seq"]), 0)


@pytest.mark.parametrize("status", ["failed", "halted", "refused", "killed", None])
def test_a_call_that_started_and_names_a_record_reopens_the_pass_whatever_its_status(status):
    chain = loop_of()
    planned_turn(chain, 1, "web-1", close=False)
    chain.ran("L1.t1", 5, status, record="r.json")
    chain.end(1, outcome="nothing_to_plan")
    planned_turn(chain, 2, "web-2")
    assert campaign.rules_exhausted(chain) is None


@pytest.mark.parametrize("fact", list(FACTS))
def test_a_finished_call_or_a_move_of_a_finding_after_the_first_plan_of_the_pass_reopens_it(fact):
    # failed before its fix: web-1 plans nothing, then the same turn's verify step
    # writes a fact, then web-2 plans nothing. web-1 has not planned since that fact landed, so nothing is proven.
    chain = loop_of()
    planned_turn(chain, 1, "web-1", close=False)
    FACTS[fact](chain)
    chain.end(1, outcome="nothing_to_plan")
    two = planned_turn(chain, 2, "web-2")
    assert campaign.rules_exhausted(chain) is None
    # Once web-1 has planned again and found nothing, each rule set has planned since the fact landed.
    three = planned_turn(chain, 3, "web-1")
    assert campaign.rules_exhausted(chain) == campaign.Goal("rules_exhausted", (two["seq"], three["seq"]), 0)
    # A fact after the last plan of the pass reopens it too: no rule set has planned since.
    FACTS[fact](chain)
    assert campaign.rules_exhausted(chain) is None


def test_what_moves_nothing_inside_a_pass_and_a_fact_before_its_first_plan_leave_it_exhausted():
    chain = loop_of()
    chain.turn(1, rules="web-1")
    # Before the pass's first plan: web-1 planned with these already in the chain.
    chain.call("L1.t1", "done")
    chain.add("finding_replayed", finding=FIRST, severity=dict(MEDIUM))
    one = plan_entry(chain, "web-1")
    # After it, entries that finish no call and move no finding.
    chain.add("call_started", run_id="L1.t1.verify", deadline="2026-11-29T01:00:00Z")
    chain.call("L1.t1.verify", "failed")
    chain.call("L1.t1.verify", "refused")
    chain.call("L1.t1.verify", "halted", kind="osint_query")
    chain.add("finding_replay_inconclusive", finding=SECOND)
    chain.add("note")
    chain.end(1, outcome="nothing_to_plan")
    two = planned_turn(chain, 2, "web-2")
    assert campaign.rules_exhausted(chain) == campaign.Goal("rules_exhausted", (one["seq"], two["seq"]), 0)


def test_turns_before_a_resume_are_no_part_of_a_pass():
    chain = loop_of()
    planned_turn(chain, 1, "web-1")
    chain.add("loop_paused", loop="L1", reason="awaiting_signature")
    chain.add("loop_resumed", loop="L1")
    # What a person did before the resume may have changed what web-1 would plan, so it plans again.
    planned_turn(chain, 2, "web-2")
    assert campaign.rules_exhausted(chain) is None
    planned_turn(chain, 3, "web-1")
    assert campaign.rules_exhausted(chain) is not None


def test_only_the_newest_loops_turns_and_rule_sets_count():
    chain = loop_of(["web-1"], loop="L1")
    planned_turn(chain, 1, "web-1", loop="L1")
    chain.add("loop_stopped", loop="L1", reason="rules_exhausted")
    chain.add("loop_started", loop="L2", rule_sets=SETS, scope_sha256=SIGNED)
    assert campaign.rules_exhausted(chain) is None
    planned_turn(chain, 1, "web-2", loop="L2")
    assert campaign.rules_exhausted(chain) is None
    planned_turn(chain, 2, "web-1", loop="L2")
    assert campaign.rules_exhausted(chain) is not None
    assert campaign.rules_exhausted([]) is None and campaign.rules_exhausted(Chain()) is None


@pytest.mark.parametrize("rule_sets", [None, [], "web-1", ["web-1", "web-1"], ["web-1", 2], [["web-1"]], {"web-1": 1}])
def test_a_loop_whose_rule_sets_cannot_be_read_is_never_exhausted(rule_sets):
    chain = loop_of(rule_sets)
    # With no turn at all, too: a loop that names no rule set has no pass that could plan nothing.
    assert campaign.rules_exhausted(chain) is None
    planned_turn(chain, 1, "web-1")
    planned_turn(chain, 2, "web-1")
    assert campaign.rules_exhausted(chain) is None


@pytest.mark.parametrize("field", ["candidates", "needs_signature", "skipped"])
@pytest.mark.parametrize("value", [None, "", 0, {}, "none", ()])
def test_a_plan_entry_whose_lists_cannot_be_read_proves_nothing(field, value):
    chain = loop_of(["web-1"])
    plan = planned_turn(chain, 1, "web-1")
    assert campaign.rules_exhausted(chain) is not None
    plan["data"][field] = value
    assert campaign.rules_exhausted(chain) is None
    del plan["data"][field]
    assert campaign.rules_exhausted(chain) is None


# --- verified_finding ----------------------------------------------------------------------------


MEDIUM = {"scale": "zap", "risk": "medium"}
RISKS = ["informational", "low", "medium", "high"]
MISSING = object()


def reached(chain, word, severity="medium"):
    """campaign.verified_finding under a signed severity, `medium` unless a test names another."""
    return campaign.verified_finding(chain, word, severity)


def verified_loop():
    """A loop with one finding verified after it started. Returns the chain and the verdict entry."""
    chain = loop_of()
    chain.turn(1, rules="web-1")
    verdict = chain.add("finding_replayed", finding=FIRST, run_id="L1.t1.verify", severity=dict(MEDIUM))
    return chain, verdict


def said(ids, seqs, met=True):
    """What the goal child prints (findings.goal_check), read back from its JSON."""
    return json.loads(json.dumps({"met": met, "findings": ids, "entries": seqs, "not_judged": 0}))


def test_a_goal_the_child_reports_is_reached_when_the_chain_holds_each_entry_it_names():
    chain, verdict = verified_loop()
    assert campaign.FOUND == "verified_finding"
    assert reached(chain, said([FIRST], [verdict["seq"]])) == campaign.Goal("verified_finding", (verdict["seq"],), 0)
    second = chain.add("finding_replayed", finding=SECOND, run_id="L1.t1.verify", severity=dict(MEDIUM))
    both = reached(chain, said([FIRST, SECOND], [verdict["seq"], second["seq"]]))
    assert both == campaign.Goal("verified_finding", (verdict["seq"], second["seq"]), 0)


def test_a_finding_or_an_entry_named_twice_reaches_nothing():
    # The child names each finding once, beside its one verdict. A word that repeats a
    # pair, however many times, is no fixed shape, so a long list of one true pair cannot hold the supervisor.
    chain, verdict = verified_loop()
    second = chain.add("finding_replayed", finding=SECOND, severity=dict(MEDIUM))
    assert reached(chain, said([FIRST, FIRST], [verdict["seq"], verdict["seq"]])) is None
    assert reached(chain, said([FIRST, SECOND, FIRST], [verdict["seq"], second["seq"], verdict["seq"]])) is None
    assert reached(chain, said([FIRST, SECOND], [verdict["seq"], second["seq"]])) is not None
    # One finding beside two entries, and two findings beside one entry: each is refused, the first as a finding named
    # twice and the second because one entry names one finding.
    assert reached(chain, said([FIRST, FIRST], [verdict["seq"], second["seq"]])) is None
    assert reached(chain, said([FIRST, SECOND], [verdict["seq"], verdict["seq"]])) is None
    assert reached(chain, said([FIRST, SECOND], [second["seq"], second["seq"]])) is None


@pytest.mark.parametrize("risk", ["informational", "low", "medium", "high"])
@pytest.mark.parametrize("signed", ["informational", "low", "medium", "high"])
def test_a_child_that_names_a_finding_below_the_signed_severity_reaches_nothing(risk, signed):
    # Failed before its fix: the child's word for the severity was all there was.
    # The verdict entry now holds the finding's own risk word, and the supervisor compares it with the signed one.
    chain = loop_of()
    chain.turn(1, rules="web-1")
    verdict = chain.add("finding_replayed", finding=FIRST, severity={"scale": "zap", "risk": risk})
    got = campaign.verified_finding(chain, said([FIRST], [verdict["seq"]]), signed)
    assert campaign.GOAL_SEVERITIES == ("informational", "low", "medium", "high")
    if RISKS.index(risk) >= RISKS.index(signed):
        assert got == campaign.Goal("verified_finding", (verdict["seq"],), 0)
    else:
        assert got is None


def test_one_finding_below_the_signed_severity_among_several_reaches_nothing():
    chain = loop_of()
    chain.turn(1, rules="web-1")
    high = chain.add("finding_replayed", finding=FIRST, severity={"scale": "zap", "risk": "high"})
    low = chain.add("finding_replayed", finding=SECOND, severity={"scale": "zap", "risk": "low"})
    both = said([FIRST, SECOND], [high["seq"], low["seq"]])
    assert campaign.verified_finding(chain, both, "medium") is None
    assert campaign.verified_finding(chain, both, "low") is not None
    assert campaign.verified_finding(chain, said([FIRST], [high["seq"]]), "high") is not None


@pytest.mark.parametrize("severity", [MISSING, None, "medium", ["zap", "high"], {"scale": "zap"}, {"risk": "high"}, {"scale": "cvss", "risk": "high"},
                                      {"scale": "ZAP", "risk": "high"}, {"scale": "zap", "risk": "High"}, {"scale": "zap", "risk": "critical"},
                                      {"scale": "zap", "risk": 3}, {"scale": "zap", "risk": ["high"]}, {"scale": ["zap"], "risk": "high"}])
def test_a_verdict_entry_that_holds_no_severity_the_scale_knows_meets_no_severity_goal(severity):
    # An entry written before the verifier recorded the severity, and one for a finding on another scale, proves
    # nothing about it, so it meets no severity goal, the lowest included.
    chain, verdict = verified_loop()
    assert reached(chain, said([FIRST], [verdict["seq"]]), "informational") is not None
    if severity is MISSING:
        del verdict["data"]["severity"]
    else:
        verdict["data"]["severity"] = severity
    assert reached(chain, said([FIRST], [verdict["seq"]]), "informational") is None


@pytest.mark.parametrize("signed", [None, "", "High", "critical", "zap", 2, ["high"], {"risk": "high"}])
def test_a_signed_severity_that_is_no_risk_word_reaches_nothing(signed):
    chain = loop_of()
    chain.turn(1, rules="web-1")
    verdict = chain.add("finding_replayed", finding=FIRST, severity={"scale": "zap", "risk": "high"})
    assert campaign.verified_finding(chain, said([FIRST], [verdict["seq"]]), signed) is None
    assert campaign.verified_finding(chain, said([FIRST], [verdict["seq"]]), "high") is not None


def test_a_goal_the_child_reports_with_an_entry_the_chain_does_not_hold_is_not_reached():
    chain, verdict = verified_loop()
    assert reached(chain, said([FIRST], [verdict["seq"] + 1])) is None
    assert reached(chain, said([FIRST], [999])) is None
    assert reached(chain, said([FIRST], [-1])) is None
    # One entry of several that the chain does not hold reaches nothing: every number named must check out.
    assert reached(chain, said([FIRST, SECOND], [verdict["seq"], 999])) is None
    second = chain.add("finding_replayed", finding=SECOND, severity=dict(MEDIUM))
    assert reached(chain, said([FIRST, SECOND], [verdict["seq"], second["seq"]])) is not None


def test_a_verdict_before_loop_started_reaches_nothing():
    chain = Chain()
    early = chain.add("finding_replayed", finding=FIRST, run_id="by-hand", severity=dict(MEDIUM))
    started = chain.add("loop_started", loop="L1", rule_sets=SETS, scope_sha256=SIGNED)
    assert reached(chain, said([FIRST], [early["seq"]])) is None
    # The loop's own start is no verdict, and a verdict must lie after it.
    assert reached(chain, said([FIRST], [started["seq"]])) is None
    late = chain.add("finding_replayed", finding=SECOND, severity=dict(MEDIUM))
    assert reached(chain, said([SECOND], [late["seq"]])) is not None
    # After the newest loop's start: a verdict from an earlier loop's time reaches nothing for this one.
    chain.add("loop_started", loop="L2", rule_sets=SETS, scope_sha256=SIGNED)
    assert reached(chain, said([SECOND], [late["seq"]])) is None
    # A resume moves the point the stop checks read from, never the start the goal counts from.
    chain.add("loop_started", loop="L3", rule_sets=SETS, scope_sha256=SIGNED)
    kept = chain.add("finding_replayed", finding=FIRST, severity=dict(MEDIUM))
    chain.add("loop_paused", loop="L3")
    chain.add("loop_resumed", loop="L3")
    assert reached(chain, said([FIRST], [kept["seq"]])) is not None


@pytest.mark.parametrize("kind", ["finding_dropped", "finding_replay_inconclusive", "finding_rejected", "call", "loop_turn", "plan", "Finding_replayed",
                                  "finding_retest_reproduced", "finding_retest_fixed", "finding_retest_cannot_confirm"])
def test_an_entry_that_is_no_verdict_that_verifies_reaches_nothing(kind):
    chain, verdict = verified_loop()
    other = chain.add(kind, finding=SECOND, run_id="L1.t1.verify", severity=dict(MEDIUM))
    assert reached(chain, said([SECOND], [other["seq"]])) is None
    assert reached(chain, said([FIRST, SECOND], [verdict["seq"], other["seq"]])) is None


def test_the_entry_must_name_the_finding_the_child_pairs_it_with():
    chain, verdict = verified_loop()
    assert reached(chain, said([SECOND], [verdict["seq"]])) is None
    second = chain.add("finding_replayed", finding=SECOND, severity=dict(MEDIUM))
    # Each id is held to its own entry: the two swapped reach nothing.
    assert reached(chain, said([FIRST, SECOND], [second["seq"], verdict["seq"]])) is None
    for odd in (None, 7, [FIRST], {"id": FIRST}):
        verdict["data"]["finding"] = odd
        assert reached(chain, said([FIRST], [verdict["seq"]])) is None, odd


# A retest that shows the finding fixed, or one that reproduces it, moves it too (campaign.FINDING_MOVES).
# Failed before the part: neither retest kind was a move, so a finding a later retest showed fixed still met the goal.
@pytest.mark.parametrize("later", ["finding_dropped", "finding_replayed", "finding_retest_fixed"])
def test_a_finding_the_chain_moved_again_after_the_entry_named_reaches_nothing(later):
    # The child read the finding as verified by this entry. If the chain the supervisor reads holds a later move of
    # the same finding, the two do not agree, and the chain is the one that counts.
    chain, verdict = verified_loop()
    moved = chain.add(later, finding=FIRST)
    assert reached(chain, said([FIRST], [verdict["seq"]])) is None
    # A later move of another finding, and a later inconclusive replay of this one, move nothing here.
    chain, verdict = verified_loop()
    chain.add(later, finding=SECOND)
    chain.add("finding_replay_inconclusive", finding=FIRST)
    chain.add("finding_retest_cannot_confirm", finding=FIRST)
    assert reached(chain, said([FIRST], [verdict["seq"]])) is not None
    assert moved["seq"] > verdict["seq"]


def test_a_retest_that_reproduces_a_verified_finding_moves_nothing_and_one_of_a_fixed_finding_does():
    # Failed before the fix: a person's retest during the loop, which left the finding verified as it was, was
    # read as a move, so the goal was refused for the whole answer.
    chain, verdict = verified_loop()
    chain.add("finding_retest_reproduced", finding=FIRST)
    assert reached(chain, said([FIRST], [verdict["seq"]])) is not None
    # Shown fixed and then found back, it is verified by the retest, and no finding the loop found, by either entry.
    chain.add("finding_retest_fixed", finding=FIRST)
    assert reached(chain, said([FIRST], [verdict["seq"]])) is None
    back = chain.add("finding_retest_reproduced", finding=FIRST)
    for entry in (verdict, back):
        assert reached(chain, said([FIRST], [entry["seq"]])) is None
    # A retest of another finding shown fixed says nothing of this one.
    chain, verdict = verified_loop()
    chain.add("finding_retest_fixed", finding=SECOND)
    chain.add("finding_retest_reproduced", finding=FIRST)
    assert reached(chain, said([FIRST], [verdict["seq"]])) is not None


# --- a finding rejection is a move only when the operator's pair signed it ------------------


def rejected(chain, finding, private=None, kind="finding_rejected", said="reject"):
    """A `finding_rejected` entry, or one of the other `kind` a person signs as `said`, for `finding`, its statement signed as a reject document by the pair in `private`, as
    findings.reject signs one, or carrying no signature with None. These chains hold no signer_pair entry, so the
    pair's format 2 document is the one that verifies."""
    from knight import passkey, scope, signer

    body = {"engagement": "lab-001", said: "finding", "finding": finding, "reason": "a false positive", "operator": "operator-1",
            "scope_sha256": "0" * 64, "signer_policy": {"approval_signers": ["pair"], "approvers": []}}
    body["head"] = {"seq": chain[-1]["seq"], "hash": chain[-1].get("hash")}
    text = json.dumps(body, sort_keys=True)
    signature = signer.sign(said, text.encode(), scope.private_pair(private)) if private is not None else None
    return chain.add(kind, finding=finding, reason="a false positive", operator="operator-1", statement=text,
                     signature=signature, signer={"kind": "pair", "signature_sha256": passkey.digest_json({"pair": signature})})


def stranger(tmp_path):
    """A pair that is not the operator's: its private and public key files."""
    from knight import scope

    other = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(*other)
    return other


def test_a_rejection_that_does_not_verify_moves_no_finding_the_goal_rests_on(keys, tmp_path):  # noqa: F811
    # Failing before its fix: the supervisor read a `finding_rejected` entry as a move by its
    # kind alone, so one no operator signed held off a goal the goal child, which checks the signature, said was met.
    other = stranger(tmp_path)
    chain, verdict = verified_loop()
    word = said([FIRST], [verdict["seq"]])
    goal = campaign.Goal("verified_finding", (verdict["seq"],), 0)
    rejected(chain, FIRST)
    # With no key no rejection moves anything, as findings.collect reads one.
    assert reached(chain, word) == goal
    rejected(chain, FIRST, other[0])
    assert campaign.verified_finding(chain, word, "medium", public_key=keys[1]) == goal
    # The operator's own rejection moves the finding, so the goal is not reached, as before.
    rejected(chain, FIRST, keys[0])
    assert campaign.verified_finding(chain, word, "medium", public_key=keys[1]) is None


def test_only_a_rejection_the_operators_pair_signed_reopens_a_pass(keys, tmp_path):  # noqa: F811
    # Failing before its fix: any entry of the kind reopened a pass that had run out of rules.
    other = stranger(tmp_path)
    chain = loop_of()
    one = planned_turn(chain, 1, "web-1", close=False)
    rejected(chain, FIRST)
    rejected(chain, FIRST, other[0])
    chain.end(1, outcome="nothing_to_plan")
    two = planned_turn(chain, 2, "web-2")
    exhausted = campaign.Goal("rules_exhausted", (one["seq"], two["seq"]), 0)
    assert campaign.rules_exhausted(chain) == exhausted
    assert campaign.rules_exhausted(chain, public_key=keys[1]) == exhausted
    # The operator's own rejection reopens it, as before; once every rule set planned again the pass is proven, and a
    # signed rejection after its last plan reopens it again.
    chain = loop_of()
    planned_turn(chain, 1, "web-1", close=False)
    rejected(chain, FIRST, keys[0])
    chain.end(1, outcome="nothing_to_plan")
    two = planned_turn(chain, 2, "web-2")
    assert campaign.rules_exhausted(chain, public_key=keys[1]) is None
    three = planned_turn(chain, 3, "web-1")
    assert campaign.rules_exhausted(chain, public_key=keys[1]) == campaign.Goal("rules_exhausted", (two["seq"], three["seq"]), 0)
    rejected(chain, FIRST, keys[0])
    assert campaign.rules_exhausted(chain, public_key=keys[1]) is None
    # A pass that only waits for signatures reads the same test.
    chain = loop_of()
    planned_turn(chain, 1, "web-1", candidates=[job(1)], needs_signature=[1], close=False)
    rejected(chain, FIRST, other[0])
    chain.end(1, outcome="nothing_to_plan")
    planned_turn(chain, 2, "web-2")
    assert campaign.waiting_only(chain, public_key=keys[1]) is not None
    rejected(chain, FIRST, keys[0])
    assert campaign.waiting_only(chain, public_key=keys[1]) is None


def test_the_supervisors_test_of_a_rejection_is_the_goal_childs(keys, tmp_path):  # noqa: F811
    # campaign may not import findings, so it holds its own copy of findings._operator_signed; the two agree.
    other = stranger(tmp_path)
    chain = loop_of()
    yes = {"kind": "finding_confirmed", "said": "confirm"}
    made = [rejected(chain, FIRST, keys[0]), rejected(chain, FIRST, other[0]), rejected(chain, FIRST), rejected(chain, FIRST, keys[0], **yes),
            rejected(chain, FIRST, other[0], **yes), rejected(chain, FIRST, keys[0], kind="finding_confirmed"), rejected(chain, FIRST, keys[0], said="confirm")]
    pinned = {"approvers": [{"name": "laptop", "credential_id": "c", "public_key": "x"}]}
    for key, held_to in itertools.product((keys[1], other[1], None, tmp_path / "missing.pub"), (None, {}, pinned)):
        ours, theirs = campaign._rejection_signed(chain, key, held_to), findings._operator_signed(chain, key, held_to)
        assert [ours(e) for e in made] == [theirs(e) for e in made], (key, held_to)
    # Each is a move only when its own kind of document was signed: a rejection's signature confirms nothing. The supervisor
    # holds the scope, whose signer policy it is held to; with none a yes counts for nothing.
    # A scope that takes passkeys alone leaves no yes and no no of the key file's.
    one = [True] + [False] * 6
    for held_to, want in (({}, [True, False, False, True, False, False, False]), (None, one), (pinned, [False] * 7)):
        signed = campaign._rejection_signed(chain, keys[1], held_to)
        assert [signed(e) for e in made] == [campaign._moves(e, signed) for e in made] == want, held_to


def test_a_signer_pair_entry_that_does_not_hold_leaves_every_rejection_unsigned_for_the_supervisor(keys, tmp_path):  # noqa: F811
    # The blocking mutation's survivor at campaign.py, _rejection_signed's return when audit.place_for gives no place:
    # no test reached it. A marker that does not verify for the operator's pair refuses every signed entry, so even the
    # operator's own rejection after it moves nothing, for the supervisor as for the goal child.
    chain = loop_of()
    chain.add("signer_pair", signer_pair="planted")
    made = [rejected(chain, FIRST, keys[0]), rejected(chain, FIRST)]
    assert audit.place_for(chain, keys[1]) is None
    ours, theirs = campaign._rejection_signed(chain, keys[1]), findings._operator_signed(chain, keys[1])
    assert [ours(e) for e in made] == [theirs(e) for e in made] == [False, False]


@pytest.mark.parametrize("word", [
    None, [], "met", 1,
    {"met": False, "findings": ["FIRST"], "entries": ["SEQ"]},
    {"met": "true", "findings": ["FIRST"], "entries": ["SEQ"]},
    {"met": 1, "findings": ["FIRST"], "entries": ["SEQ"]},
    {"findings": ["FIRST"], "entries": ["SEQ"]},
    {"met": True, "findings": [], "entries": []},
    {"met": True, "findings": ["FIRST"], "entries": []},
    {"met": True, "findings": [], "entries": ["SEQ"]},
    {"met": True, "findings": ["FIRST", "FIRST"], "entries": ["SEQ"]},
    {"met": True, "findings": "FIRST", "entries": ["SEQ"]},
    {"met": True, "findings": ["FIRST"], "entries": "SEQ"},
    {"met": True, "findings": ["FIRST"]},
    {"met": True, "entries": ["SEQ"]},
    {"met": True, "findings": ["FIRST"], "entries": ["SEQ text"]},
    {"met": True, "findings": ["FIRST"], "entries": ["SEQ float"]},
    {"met": True, "findings": ["FIRST"], "entries": [True]},
    {"met": True, "findings": [["FIRST"]], "entries": ["SEQ"]},
    {"met": True, "findings": [None], "entries": ["SEQ"]},
    {"met": True, "findings": {"FIRST": 1}, "entries": ["SEQ"]},
    {"met": True, "findings": ["FIRST"], "entries": {"SEQ": 1}},
])
def test_a_word_from_the_child_that_is_not_the_fixed_shape_reaches_nothing(word):
    chain, verdict = verified_loop()
    # Entry 1 is the loop_turn, so a True read as the number 1 names no verdict either way.
    swap = {"FIRST": FIRST, "SEQ": verdict["seq"], "SEQ text": str(verdict["seq"]), "SEQ float": float(verdict["seq"])}

    def filled(value):
        if isinstance(value, dict):
            return {k: filled(v) for k, v in value.items()}
        if isinstance(value, list):
            return [filled(v) for v in value]
        return swap.get(value, value) if isinstance(value, str) else value

    assert reached(chain, filled(word)) is None
    # The same chain is reached by the fixed shape, so each case above fails on the word alone.
    assert reached(chain, said([FIRST], [verdict["seq"]])) is not None


def test_a_true_where_an_entry_number_belongs_names_no_entry():
    # Python reads True as the number 1, and here entry 1 is the verdict itself.
    chain = Chain()
    chain.add("loop_started", loop="L1", rule_sets=SETS, scope_sha256=SIGNED)
    verdict = chain.add("finding_replayed", finding=FIRST, severity=dict(MEDIUM))
    assert verdict["seq"] == 1
    assert reached(chain, {"met": True, "findings": [FIRST], "entries": [True]}) is None
    assert reached(chain, {"met": True, "findings": [FIRST], "entries": [1]}) is not None


def test_a_verdict_that_names_no_finding_is_matched_by_no_word():
    chain, verdict = verified_loop()
    verdict["data"]["finding"] = None
    assert reached(chain, {"met": True, "findings": [None], "entries": [verdict["seq"]]}) is None
    del verdict["data"]["finding"]
    assert reached(chain, {"met": True, "findings": [None], "entries": [verdict["seq"]]}) is None


def test_a_child_that_says_met_reaches_nothing_with_no_loop_in_the_chain():
    chain = Chain()
    verdict = chain.add("finding_replayed", finding=FIRST, severity=dict(MEDIUM))
    assert reached(chain, said([FIRST], [verdict["seq"]])) is None
    assert reached([], said([FIRST], [0])) is None


# --- the copies and the real entries --------------------------------------------------------------


def test_the_goal_checks_copies_equal_their_sources():
    # The ledger may not import findings (it reads a target's text); this test may.
    assert campaign.FINDING_MOVES == tuple(dict.fromkeys(kind for _from, kind, _to, _who in findings.TRANSITIONS))
    assert campaign.FINDING_MOVES == ("finding_replayed", "finding_dropped", "finding_rejected", "finding_confirmed", "finding_retest_fixed",
                                      "finding_retest_reproduced")
    assert campaign.SIGNED_AS == findings.SIGNED_AS
    # The verifier's move that verifies a candidate; a retest that reproduces a fixed finding verifies it again, and is not
    # one. A person's yes verifies a business logic finding, which carries no risk a goal is held to.
    verifies = [(kind, who) for from_, kind, to, who in findings.TRANSITIONS if (from_, to) == ("candidate", "verified")]
    assert verifies == [("finding_replayed", "verifier"), ("finding_confirmed", "tester")] and campaign.VERIFIED == "finding_replayed"
    # The two goal kinds a scope may sign are the two the checks answer for; the third reason is the pass with gaps.
    from knight import scope

    assert (campaign.EXHAUSTED, campaign.FOUND) == scope.GOAL_KINDS
    # The risk words, lowest first: the scope's own copy, and the list the goal child and the verifier read.
    assert campaign.GOAL_SEVERITIES == scope.GOAL_SEVERITIES == findings.GOAL_SEVERITIES
    assert campaign.GAPS not in scope.GOAL_KINDS


def test_a_goal_cannot_be_changed_once_read():
    reached = campaign.Goal("rules_exhausted", (3,), 0)
    with pytest.raises(AttributeError):
        reached.reason = "verified_finding"
    assert reached == campaign.Goal("rules_exhausted", (3,)) and reached.gaps == 0


@needs_opa
def test_a_real_plan_entry_holds_the_three_lists_and_the_scope_hash_the_pass_reads(home, tmp_path, capsys):  # noqa: F811
    from test_decision import planned

    from knight import scope

    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    planned(tmp_path, (private, public), capsys, run_id="L1.t1")
    [plan] = [e for e in audit.read("lab-001") if e["kind"] == campaign.PLAN]
    data = plan["data"]
    assert isinstance(data["rules"], str)
    assert all(isinstance(data[field], list) for field in ("candidates", "needs_signature", "skipped"))
    # The plan records the hash of the scope it was made under, the one decision.scope_sha256 gives the loop to record.
    from knight import decision

    signed = decision.scope_sha256(scope.verify(tmp_path / "scope.yaml", public))
    assert data["scope_sha256"] == signed and len(signed) == 64
    # This plan proposes jobs, so a loop whose one turn made it is not exhausted; emptied by hand, it is.
    chain = [{"seq": 0, "kind": "loop_started", "data": {"loop": "L1", "rule_sets": [data["rules"]], "scope_sha256": signed}},
             {"seq": 1, "kind": "loop_turn", "data": {"loop": "L1", "turn": 1, "rules": data["rules"], "run_id": "L1.t1"}},
             dict(plan, seq=2),
             {"seq": 3, "kind": "loop_turn_end", "data": {"loop": "L1", "turn": 1, "outcome": "done"}}]
    assert data["candidates"] and campaign.rules_exhausted(chain) is None
    chain[2] = dict(plan, seq=2, data=dict(data, candidates=[], needs_signature=[], skipped=[]))
    assert campaign.rules_exhausted(chain) == campaign.Goal("rules_exhausted", (2,), 0)


@needs_opa
@pytest.mark.parametrize("ports, silent", [((), ["juice-shop.lab.test"]), ((3000,), [])], ids=["nothing answered", "one port answered"])
def test_two_real_sweeps_that_heard_nothing_leave_a_gap_and_a_person_is_told(home, tmp_path, capsys, ports, silent):  # noqa: F811
    from test_plan import TARGET, crawled, listed, signed, sweep

    from knight import decision, scope

    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    path = signed(tmp_path, (private, public))
    sweep("top100", ports=ports)
    sweep("top1000", ports=ports, run_id="r2")
    if ports:
        listed(ports, output=b'<nmaprun><host><status state="up"/><address addr="172.18.0.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="3000">'
                             b'<state state="open"/><service name="http" method="probed"/></port></ports></host></nmaprun>', run_id="r3")
        crawled()
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(public)]) == campaign.PLAN_EMPTY  # nothing left to plan
    line = f"  nothing open on {TARGET}: {decision.SILENT_WORDS}"
    assert (line in capsys.readouterr().out.splitlines()) is bool(silent)
    plan = [e for e in audit.read("lab-001") if e["kind"] == campaign.PLAN][-1]
    data = plan["data"]
    # web-1 plans nothing more for the target either way, and says nothing of it.
    assert (data["candidates"], data["skipped"], data.get("silent", [])) == ([], [], silent)
    assert "silent" not in data or silent
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    assert (line in capsys.readouterr().out.splitlines()) is bool(silent)
    chain = [{"seq": 0, "kind": "loop_started", "data": {"loop": "L1", "rule_sets": [data["rules"]], "scope_sha256": data["scope_sha256"]}},
             {"seq": 1, "kind": "loop_turn", "data": {"loop": "L1", "turn": 1, "rules": data["rules"], "run_id": "L1.t1"}},
             dict(plan, seq=2), {"seq": 3, "kind": "loop_turn_end", "data": {"loop": "L1", "turn": 1, "outcome": "nothing_to_plan"}}]
    assert campaign.rules_exhausted(chain) == campaign.Goal(campaign.GAPS if silent else campaign.EXHAUSTED, (2,), len(silent))


def _loop_over(plan: dict) -> campaign.Goal | None:
    """What a loop whose one turn made the plan entry `plan` says of its rules."""
    data = plan["data"]
    return campaign.rules_exhausted([
        {"seq": 0, "kind": "loop_started", "data": {"loop": "L1", "rule_sets": [data["rules"]], "scope_sha256": data["scope_sha256"]}},
        {"seq": 1, "kind": "loop_turn", "data": {"loop": "L1", "turn": 1, "rules": data["rules"], "run_id": "L1.t1"}},
        dict(plan, seq=2), {"seq": 3, "kind": "loop_turn_end", "data": {"loop": "L1", "turn": 1, "outcome": "nothing_to_plan"}}])


@needs_opa
@pytest.mark.parametrize("said", [None, {"name": "unknown", "method": "table"}, {"name": "tcpwrapped"}, {"state": "filtered"}, {"state": "closed"},
                                  {"name": "ssh"}, {"name": "jetdirect", "method": "table"}],
                         ids=["says nothing of the port", "cannot name the service", "was cut off at once", "is shut out", "is turned away",
                              "is greeted as SSH", "is guessed from the port"])
def test_an_open_port_no_rule_took_is_never_closed_as_all_rules_done(home, tmp_path, capsys, said):  # noqa: F811
    # Failed before. Port 80 answers the scan and is crawled; 3000 was open to the sweep and is no web
    # service to the scan. The target chose that, so a loop that plans no more work there must not end as if both had been looked at.
    from test_plan import TARGET, crawled, listed, signed, sweep
    from test_plan_web import nmap, service

    from knight import decision, scope

    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    path = signed(tmp_path, (private, public))
    sweep("top1000", ports=(80, 3000))
    listed([80, 3000], output=nmap(service(80), *([] if said is None else [service(3000, **said)])))
    crawled(port=80)

    def planned() -> tuple[dict, list[str]]:
        assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(public)]) == campaign.PLAN_EMPTY
        return [e for e in audit.read("lab-001") if e["kind"] == campaign.PLAN][-1], capsys.readouterr().out.splitlines()

    entry, shown = planned()
    assert (entry["data"]["candidates"], entry["data"]["skipped"]) == ([], [])
    assert _loop_over(entry) == campaign.Goal(campaign.GAPS, (2,), 1)
    assert entry["data"]["passed_over"] == [{"target": TARGET, "ports": [3000]}]
    line = f"  no rule took {TARGET} port 3000: {decision.PASSED_OVER_WORDS}"
    assert line in shown
    assert cli.main(["audit", "decisions", "lab-001"]) == 0 and line in capsys.readouterr().out.splitlines()
    # A person crawls it by hand: it was looked at, and the gap is gone.
    crawled(run_id="byhand")
    entry, shown = planned()
    assert "passed_over" not in entry["data"] and line not in shown
    assert _loop_over(entry) == campaign.Goal(campaign.EXHAUSTED, (2,), 0)


@needs_opa
@pytest.mark.parametrize("part", [{"slice": "1/4"}, {"exclude_ports": [443, 8080]}], ids=["one slice", "ports left out"])
def test_a_host_that_answered_and_was_swept_in_part_is_never_closed_as_all_rules_done(home, tmp_path, capsys, part):  # noqa: F811
    # Failed before. Port 80 answers and is crawled, and the rest of the thousand ports were never all tried.
    from test_plan import TARGET, crawled, listed, signed, sweep
    from test_plan_web import nmap, service

    from knight import decision, scope

    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    path = signed(tmp_path, (private, public))
    sweep("top1000", ports=(80,), **part)
    listed([80], output=nmap(service(80)))
    crawled(port=80)

    def planned() -> tuple[dict, list[str]]:
        assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(public)]) == campaign.PLAN_EMPTY
        return [e for e in audit.read("lab-001") if e["kind"] == campaign.PLAN][-1], capsys.readouterr().out.splitlines()

    entry, shown = planned()
    assert (entry["data"]["candidates"], entry["data"]["skipped"]) == ([], [])
    assert _loop_over(entry) == campaign.Goal(campaign.GAPS, (2,), 1)
    assert entry["data"]["part_swept"] == [TARGET] and "silent" not in entry["data"]
    line = f"  swept in part: {TARGET}: {decision.PART_SWEPT_WORDS}"
    assert line in shown
    assert cli.main(["audit", "decisions", "lab-001"]) == 0 and line in capsys.readouterr().out.splitlines()
    # A person sweeps the whole width by hand, and the gap is gone.
    sweep("top1000", ports=(80,), run_id="byhand")
    entry, shown = planned()
    assert "part_swept" not in entry["data"] and line not in shown
    assert _loop_over(entry) == campaign.Goal(campaign.EXHAUSTED, (2,), 0)


@needs_opa
def test_the_real_goal_childs_answer_is_reached_only_through_the_chain_it_names(verified, home, docker, monkeypatch, capsys):  # noqa: F811
    """A real scan, the real verifier and the real goal child (`knight findings --goal-check`): every entry number the
    child prints is a `finding_replayed` entry of the chain that names the finding printed beside it, so the goal is
    reached; the same answer against a chain cut before those verdicts reaches nothing."""
    import test_verifier as lab

    found = {f["id"]: f for f in lab.scanned(verified, docker, monkeypatch)}
    started = audit.append(lab.ENGAGEMENT, "loop_started", {"loop": "L1", "rule_sets": ["web-1"], "scope_sha256": "5c" * 32})
    lab.answer(docker, monkeypatch, lab.OPEN)
    assert lab.verify(verified, "--workers", "1") == 0
    capsys.readouterr()
    assert cli.main(["findings", lab.ENGAGEMENT, "--goal-check", "informational", "--since", str(started["seq"])]) == 0
    word = json.loads(capsys.readouterr().out)
    chain = audit.read(lab.ENGAGEMENT)
    replayed = [e for e in chain if e["kind"] == campaign.VERIFIED]
    assert word["met"] is True and word["entries"] and sorted(word["entries"]) == [e["seq"] for e in replayed]
    assert {e["seq"]: e["data"]["finding"] for e in replayed} == dict(zip(word["entries"], word["findings"], strict=True))
    # The verifier wrote each finding's own scale and risk word into its verdict entry, from the finding's record.
    risks = {}
    for e in replayed:
        severity = found[e["data"]["finding"]]["severity"]
        assert severity["scale"] == "zap" and e["data"]["severity"] == {"scale": "zap", "risk": severity["risk"]}
        risks[e["data"]["finding"]] = RISKS.index(severity["risk"])
    lowest = min(risks.values())
    assert campaign.verified_finding(chain, word, RISKS[lowest]) == campaign.Goal("verified_finding", tuple(word["entries"]), 0)
    # The child was asked at the lowest severity, so its word names findings below a higher signed one. The
    # supervisor, holding the scope's signed severity, reads the chain and is not moved by that word.
    assert lowest < 3 and campaign.verified_finding(chain, word, RISKS[lowest + 1]) is None
    assert campaign.verified_finding(chain, word, "high") is None
    # The child's word alone reaches nothing: read against the chain as it stood before the verdicts, no entry holds.
    before = [e for e in chain if e["seq"] < min(word["entries"])]
    assert campaign.loop(before) is not None and campaign.verified_finding(before, word, RISKS[lowest]) is None
    # No other reader of those entries changed: the listing shows each of them verified by its own entry.
    capsys.readouterr()
    assert cli.main(["findings", lab.ENGAGEMENT, "--json"]) == 0
    listed = {f["id"]: f for f in json.loads(capsys.readouterr().out)}
    for e in replayed:
        f = listed[e["data"]["finding"]]
        assert (f["status"], f["verification"]["chain_seq"]) == ("verified", e["seq"]) and "severity" not in f["verification"]


def test_the_osint_facts_kind_is_the_records_one():
    from knight import records

    assert campaign.OSINT_FACTS == records.OSINT_FACTS
