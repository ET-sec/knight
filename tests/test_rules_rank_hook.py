"""A rule set may name its own ranking (`RuleSet.rank`), and a field a set's entry leaves out must hold its default.

web-2 needs candidate rows that carry a call's accounts, and the ranking that builds
rows, knight.rules.common._rank, is frozen under web-1. So a set may name a ranking of its own, from a module it
declares, and plan.compute calls it in place of common._rank. The five frozen sets' entries (each module's SET) were
written before the field existed and do not name it: register holds a field an entry leaves out to its default, so
those entries stay valid, and a set that sets such a field to anything else is refused, since no plan's hash would
cover it.
"""

import dataclasses
import json
import re
import sys
from pathlib import Path

import pytest
from test_rules_hashing import own_entry

from knight import plan, rules
from knight.rules import common

FROZEN = ("ai-1", "ai-2", "mcp-1", "verify-ai-1", "web-1")
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "plan" / "web-1-lab-v1.json"
RANKED: list[str] = []


def stand_in_rank(*args, **kwargs):
    """A set's own ranking for these tests: common's, with each call noted, so a test can see compute used it."""
    RANKED.append("stand-in")
    return common._rank(*args, **kwargs)


def stand_in(monkeypatch, **change) -> rules.RuleSet:
    """web-1's fields under the id stand-in-1, with this file as the set's own module, the registry copied for the test."""
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    web = rules.get("web-1")
    return dataclasses.replace(web, id="stand-in-1", modules=(__name__, *web.modules), **change)


def entry_without(monkeypatch, rule_set: rules.RuleSet, *names: str) -> None:
    """Write the set's entry as SET in this module, leaving out `names`."""
    entry = {f.name: getattr(rule_set, f.name) for f in dataclasses.fields(rule_set) if f.name not in ("frozen", *names)}
    monkeypatch.setattr(sys.modules[__name__], "SET", entry, raising=False)


def differs(own: str) -> str:
    return rf"^rule set 'stand-in-1' differs from the entry SET in its own module {re.escape(own)}, so the plan's rules_sha256 would not cover it$"


def test_the_frozen_sets_entries_name_no_ranking_and_they_rank_with_common():
    for id in FROZEN:
        rule_set = rules.get(id)
        assert "rank" not in sys.modules[rule_set.modules[0]].SET
        assert rule_set.rank is None


def test_a_set_whose_entry_leaves_out_its_ranking_at_the_default_registers(monkeypatch):
    rule_set = stand_in(monkeypatch)
    entry_without(monkeypatch, rule_set, "rank")
    rules.register(rule_set)
    assert rules.get("stand-in-1") is rule_set


def test_a_set_whose_entry_leaves_out_a_ranking_it_names_is_refused(monkeypatch):
    rule_set = stand_in(monkeypatch, rank=stand_in_rank)
    entry_without(monkeypatch, rule_set, "rank")
    with pytest.raises(rules.RuleSetError, match=differs(__name__)):
        rules.register(rule_set)
    assert "stand-in-1" not in rules.RULE_SETS


def test_a_set_whose_entry_leaves_out_a_cap_it_sets_is_refused(monkeypatch):
    # failure_cap and cap_key default to None too, so the same holds for them: left out means None, nothing else.
    from test_plan_caps import STAND_IN, register_stand_in

    capped = register_stand_in(monkeypatch)
    monkeypatch.setattr(rules, "RULE_SETS", {k: v for k, v in rules.RULE_SETS.items() if k != STAND_IN})
    own = capped.modules[0]
    entry = {k: v for k, v in sys.modules[own].SET.items() if k != "failure_cap"}
    monkeypatch.setattr(sys.modules[own], "SET", entry)
    with pytest.raises(rules.RuleSetError, match=rf"^rule set {re.escape(repr(STAND_IN))} differs from the entry SET in its own module {re.escape(own)}, so the plan's rules_sha256 would not cover it$"):
        rules.register(capped)


def test_an_entry_that_leaves_out_a_field_with_no_default_is_refused(monkeypatch):
    rule_set = stand_in(monkeypatch)
    entry_without(monkeypatch, rule_set, "score")
    with pytest.raises(rules.RuleSetError, match=differs(__name__)):
        rules.register(rule_set)


def test_an_entry_that_names_a_key_no_rule_set_holds_is_refused(monkeypatch):
    rule_set = own_entry(monkeypatch, stand_in(monkeypatch))
    here = sys.modules[__name__]
    monkeypatch.setattr(here, "SET", {**here.SET, "rank_hook": None})
    with pytest.raises(rules.RuleSetError, match=differs(__name__)):
        rules.register(rule_set)


def test_a_ranking_from_a_module_the_set_does_not_declare_is_refused(monkeypatch):
    rule_set = own_entry(monkeypatch, stand_in(monkeypatch, rank=json.dumps))
    with pytest.raises(rules.RuleSetError, match=r"^rule set 'stand-in-1' runs json\.dumps as its rank, from a module it does not declare, so no plan could hash it$"):
        rules.register(rule_set)


def renamed_rank(*args, **kwargs):
    """A ranking that names stand_in_rank as itself."""
    return common._rank(*args, **kwargs)


renamed_rank.__qualname__ = "stand_in_rank"


def test_a_ranking_that_is_not_its_modules_object_is_refused(monkeypatch):
    rule_set = own_entry(monkeypatch, stand_in(monkeypatch, rank=renamed_rank))
    with pytest.raises(rules.RuleSetError, match=rf"^rule set 'stand-in-1' runs {re.escape(__name__)}\.stand_in_rank as its rank, which is not the object its module holds under that name, so no plan could hash it$"):
        rules.register(rule_set)


def test_compute_ranks_with_the_sets_own_ranking_when_it_names_one(monkeypatch):
    recorded = json.loads(FIXTURE.read_text(encoding="utf-8"))["recorded"]
    rules.register(own_entry(monkeypatch, stand_in(monkeypatch, rank=stand_in_rank)))
    RANKED.clear()
    assert plan.compute(recorded, rules="stand-in-1") == plan.compute(recorded, rules="web-1")
    assert RANKED == ["stand-in"]


def test_compute_ranks_with_common_when_the_set_names_none(monkeypatch):
    recorded = json.loads(FIXTURE.read_text(encoding="utf-8"))["recorded"]
    seen: list[str] = []
    real = common._rank
    monkeypatch.setattr(common, "_rank", lambda *a, **k: seen.append("common") or real(*a, **k))
    plan.compute(recorded, rules="web-1")
    assert seen == ["common"]
