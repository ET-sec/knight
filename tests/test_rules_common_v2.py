"""knight.rules.common_v2: common._rank's ranking, with each job's test accounts carried onto its candidate row.

The ranking that builds rows, common._rank, is frozen under web-1 and keeps only the
fields it names, so a job's account and owner_account never reach a candidate there. common_v2._rank runs common's
ranking with the set's own job rule and score, and puts each rule job's accounts back on the row its key names. A set
names it as its rank (RuleSet.rank); a set that names none ranks as before.
"""

import dataclasses
import json
from pathlib import Path

import pytest
from test_rules_hashing import own_entry

from knight import plan, rules
from knight.rules import common, common_v2, hashing, web_1
from knight.rules.common import PlanError

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "plan" / "web-1-lab-v1.json"
ACCOUNTS = {"account": "other", "owner_account": "owner"}


def first_job_with_accounts(target, done, nodes, failed):
    """web-1's job rule, the first job for each target naming two test accounts."""
    planned, notes = web_1._rule_jobs(target, done, nodes, failed)
    return [dict(job, **ACCOUNTS) if n == 0 else job for n, job in enumerate(planned)], notes


def first_job_with_an_actor(target, done, nodes, failed):
    planned, notes = web_1._rule_jobs(target, done, nodes, failed)
    return [dict(job, account="other") if n == 0 else job for n, job in enumerate(planned)], notes


def stand_in(monkeypatch, jobs, rank=common_v2._rank) -> str:
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    web = rules.get("web-1")
    rules.register(own_entry(monkeypatch, dataclasses.replace(web, id="stand-in-1", modules=(__name__, "knight.rules.common_v2", *web.modules), jobs=jobs, rank=rank)))
    return "stand-in-1"


def recorded() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["recorded"]


def first_keys(rec: dict) -> set[str]:
    """The job key of each target's first rule job, as common._rank spells a key."""
    keys = set()
    for target in common._targets(rec["scope"])[0]:
        planned, _ = web_1._rule_jobs(target, rec["done"], [*rec["graph"]["nodes"], plan._scope_lists(rec["scope"])], rec.get("failed") or [])
        if planned:
            job = planned[0]
            keys.add(f"{job['lane']}/{job['tool']}/{job['mode']}/{target}{job['suffix']}")
    return keys


def without(row: dict) -> dict:
    return {k: v for k, v in row.items() if k not in ACCOUNTS}


def test_a_rule_jobs_accounts_reach_its_row_and_nothing_else_moves(monkeypatch):
    rec = recorded()
    base = plan.compute(rec, rules="web-1")
    ranked = plan.compute(rec, rules=stand_in(monkeypatch, first_job_with_accounts))
    held = [c for c in ranked["candidates"] if set(ACCOUNTS) & set(c)]
    assert held and {c["key"] for c in held} == first_keys(rec)
    assert all({k: c[k] for k in ACCOUNTS} == ACCOUNTS for c in held)
    assert [without(c) for c in ranked["candidates"]] == base["candidates"]
    assert ranked["skipped"] == base["skipped"] and ranked["selected"] == base["selected"]


def test_one_account_alone_is_carried_alone(monkeypatch):
    ranked = plan.compute(recorded(), rules=stand_in(monkeypatch, first_job_with_an_actor))
    held = [c for c in ranked["candidates"] if set(ACCOUNTS) & set(c)]
    assert held and all("account" in c and "owner_account" not in c for c in held)


def test_with_no_accounts_it_ranks_as_common_does(monkeypatch):
    rec = recorded()
    assert plan.compute(rec, rules=stand_in(monkeypatch, web_1._rule_jobs)) == plan.compute(rec, rules="web-1")


def test_commons_own_ranking_drops_the_accounts(monkeypatch):
    # Why the hook exists: the frozen ranking keeps only the fields it names.
    rec = recorded()
    ranked = plan.compute(rec, rules=stand_in(monkeypatch, first_job_with_accounts, rank=None))
    assert not any(set(ACCOUNTS) & set(c) for c in ranked["candidates"])


def test_common_v2_reads_only_commons_closure():
    assert hashing.closure(("knight.rules.common_v2",)) == {"knight.rules.common_v2", *hashing.closure(("knight.rules.common",))}
    assert common_v2.ACCOUNT_FIELDS == ("account", "owner_account")
    assert common_v2._rank is not common._rank


def twice(first: dict, second: dict):
    """A job rule that makes each target's first web-1 job twice, with these account fields on each copy."""
    def jobs(target, done, nodes, failed):
        planned, notes = web_1._rule_jobs(target, done, nodes, failed)
        return ([dict(planned[0], **first), dict(planned[0], **second), *planned[1:]] if planned else planned), notes
    return jobs


def twice_other_accounts(target, done, nodes, failed):
    return twice(ACCOUNTS, {"account": "owner", "owner_account": "other"})(target, done, nodes, failed)


def twice_one_without(target, done, nodes, failed):
    return twice(ACCOUNTS, {})(target, done, nodes, failed)


def twice_one_actor_only(target, done, nodes, failed):
    return twice(ACCOUNTS, {"account": "other"})(target, done, nodes, failed)


def twice_same_accounts(target, done, nodes, failed):
    return twice(ACCOUNTS, ACCOUNTS)(target, done, nodes, failed)


@pytest.mark.parametrize("jobs", [twice_other_accounts, twice_one_without, twice_one_actor_only], ids=["swapped", "one-without", "one-actor-only"])
def test_two_jobs_that_make_one_key_with_different_accounts_are_refused(monkeypatch, jobs):
    # The row could hold only one pair, so the plan would not say which accounts its call signs in as.
    with pytest.raises(PlanError, match=r"^two jobs make the job key \S+ with different test accounts, so its candidate could not name the accounts its call signs in as$"):
        plan.compute(recorded(), rules=stand_in(monkeypatch, jobs))


def test_two_jobs_that_make_one_key_with_the_same_accounts_meet_commons_own_refusal(monkeypatch):
    # common_v2 raises nothing of its own here; common still refuses two rows with one key, as it always has.
    with pytest.raises(PlanError, match=r"^two candidates share a job key, so the order would not be total$"):
        plan.compute(recorded(), rules=stand_in(monkeypatch, twice_same_accounts))
