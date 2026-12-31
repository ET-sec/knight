"""Planner weights are validated by the schema of the rule set a plan names, so a key one set adds cannot fail another.

web-1 reads the `[planner]` table of config/knight.toml and its two sub-tables, and holds them to exactly the six
names it has always read. Any other set reads `[rules."<id>".planner]` with its own `.tiers` and `.cost`. `check`
validates a plan's recorded weights with the set the plan names (web-1 for a knight-plan/1 plan), so a set registered
later with a seventh key leaves every web-1 plan checkable. The stand-in set here is registered inside each test and
never shipped: it runs web-1's rules and adds one key, `fuzz_depth`.
"""

import copy
import dataclasses
import tomllib
from pathlib import Path

import pytest
from opabin import needs_opa
from test_plan import ROOT, home, keys, scan, signed  # noqa: F401 - fixtures
from test_plan_frozen import PUB, frozen
from test_rules_hashing import own_entry

from knight import plan, rules
from knight.rules import hashing

# The weights_sha256 of config/knight.toml as shipped, read from the frozen knight-plan/1 plan, which recorded it
# before per-set weights existed. A comment in the file changes nothing a plan records.
SHIPPED_WEIGHTS_SHA256 = "c0c76f7de668e2d1a763bcfcecc21c2dd042fd9e8f0266030c428cf2307b6308"
SHIPPED = (ROOT / "config" / "knight.toml").read_text(encoding="utf-8")
STAND_IN = "stand-in-1"
SEVENTH = "fuzz_depth"
STAND_IN_TABLE = """
[rules."stand-in-1".planner]
exploration_weight = "0.25"
unreached_hops = 3
recon_likelihood = "1.0"
recon_confidence = "1.0"
fuzz_depth = 4

[rules."stand-in-1".planner.tiers]
crown_jewel = "3"
standard = "2"
low = "1"

[rules."stand-in-1".planner.cost]
"scout/naabu/top100" = 1
"scout/naabu/top1000" = 3
"scout/nmap/listed" = 2
"web/scrapling/http" = 4
"web/scrapling/https" = 4
"""


def stand_in_weights(planner):
    """The stand-in set's schema: web-1's six keys, each bounded as web-1 bounds it, and `fuzz_depth`, a whole number up to 10."""
    if not isinstance(planner, dict) or SEVENTH not in planner:
        raise plan.PlanError(f"the stand-in's planner table must hold {SEVENTH}")
    six = rules.get("web-1").weights({k: v for k, v in planner.items() if k != SEVENTH})
    return {**six, SEVENTH: plan._whole(planner[SEVENTH], SEVENTH, 10)}


def register_stand_in(monkeypatch) -> rules.RuleSet:
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    web = rules.get("web-1")
    # The stand-in's schema lives in this file, its own module, which sits outside the knight package the module
    # reader holds to; the reader is pointed at this file so a plan made with the stand-in hashes it.
    real = hashing.origin
    monkeypatch.setattr(hashing, "origin", lambda module: Path(__file__) if module == __name__ else real(module))
    stand_in = own_entry(monkeypatch, dataclasses.replace(web, id=STAND_IN, modules=(__name__, *web.modules), weight_keys=web.weight_keys | {SEVENTH}, weights=stand_in_weights))
    rules.register(stand_in)
    return stand_in


def weights_file(tmp_path, text: str, name: str = "w.toml"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


@needs_opa
def test_a_weight_key_for_another_rule_set_leaves_old_plans_checkable(home, tmp_path, keys, monkeypatch):
    scan("top100")
    scope_path = signed(tmp_path, keys)
    made = plan.make("lab-001", scope_path, keys[1])
    register_stand_in(monkeypatch)
    path = weights_file(tmp_path, SHIPPED + STAND_IN_TABLE)
    # The file with the stand-in's table loads for the stand-in, with its seventh key, and for web-1 as before.
    assert plan.load_weights(path, STAND_IN)[SEVENTH] == 4
    assert plan.load_weights(path) == plan.load_weights()
    # The frozen knight-plan/1 plan and a knight-plan/2 web-1 plan made before the set was registered still check.
    assert plan.check(frozen(), PUB, history=True) == []
    assert plan.check(made, keys[1]) == []
    # A web-1 plan made from the file that holds the stand-in's table records the weights it always did.
    again = plan.make("lab-001", scope_path, keys[1], path)
    assert again["inputs"]["weights_sha256"] == made["inputs"]["weights_sha256"]
    assert plan.check(again, keys[1]) == []


def test_check_validates_the_recorded_weights_with_the_set_the_plan_names(monkeypatch, tmp_path):
    register_stand_in(monkeypatch)
    doc = frozen()
    recorded = copy.deepcopy(doc["recorded"])
    recorded["weights"] = plan.load_weights(weights_file(tmp_path, SHIPPED + STAND_IN_TABLE), STAND_IN)
    theirs = plan._assemble(doc["engagement"], recorded, STAND_IN)
    assert theirs["rules"] == STAND_IN
    assert plan.check(theirs, PUB, history=True) == []
    # The same seven keys recorded under web-1 are refused by web-1's schema, which holds six.
    ours = plan._assemble(doc["engagement"], recorded, STAND_IN)
    ours["rules"] = "web-1"
    problems = plan.check(ours, PUB, history=True)
    assert len(problems) == 2 and problems[0] == "the plan's sha256 does not match its contents"
    assert problems[1].startswith("recorded inputs do not check out: PlanError: [planner] must hold exactly")


def test_a_knight_plan_1_plan_naming_a_registered_set_is_recomputed_with_web_1(monkeypatch):
    # knight-plan/1 plans were all made with web-1, so the id such a plan names never picks another set, even one
    # this version holds.
    register_stand_in(monkeypatch)
    problems = plan.check(dict(frozen(), rules=STAND_IN), PUB, history=True)
    assert problems == ["the plan's sha256 does not match its contents", "rules differs when recomputed", "the plan was made with rule set 'stand-in-1' and this version runs 'web-1'; make a new plan"]


def test_a_knight_plan_1_plans_weights_are_held_to_web_1s_schema(monkeypatch):
    # The stand-in's schema knows fuzz_depth; a knight-plan/1 plan naming the stand-in is still held to web-1's six keys.
    register_stand_in(monkeypatch)
    doc = copy.deepcopy(frozen())
    doc["rules"] = STAND_IN
    doc["recorded"]["weights"][SEVENTH] = 4
    problems = plan.check(doc, PUB, history=True)
    assert len(problems) == 2 and problems[0] == "the plan's sha256 does not match its contents"
    assert problems[1].startswith("recorded inputs do not check out: PlanError: [planner] must hold exactly"), problems


def test_web_1_still_refuses_a_key_it_does_not_know(monkeypatch, tmp_path):
    register_stand_in(monkeypatch)
    six = copy.deepcopy(plan.load_weights())
    with pytest.raises(plan.PlanError, match=r"^\[planner\] must hold exactly"):
        plan.validate_weights({"planner": {**six, SEVENTH: 4}})
    with pytest.raises(plan.PlanError, match=r"^\[planner\] must hold exactly"):
        plan.validate_weights({"planner": {**six, SEVENTH: 4}}, "web-1")
    path = weights_file(tmp_path, SHIPPED.replace("[planner]\n", f"[planner]\n{SEVENTH} = 4\n", 1))
    with pytest.raises(plan.PlanError, match=r"^\[planner\] must hold exactly"):
        plan.load_weights(path)


def test_load_weights_reads_the_table_of_the_named_rule_set(monkeypatch, tmp_path):
    register_stand_in(monkeypatch)
    path = weights_file(tmp_path, SHIPPED + STAND_IN_TABLE)
    theirs = plan.load_weights(path, STAND_IN)
    assert (theirs["exploration_weight"], theirs["unreached_hops"], theirs[SEVENTH]) == ("0.25", 3, 4)
    assert "scout/nmap/top100" not in theirs["cost"]
    assert plan.load_weights(path, "web-1") == plan.load_weights()
    # One set's table never stands in for another's.
    only = weights_file(tmp_path, STAND_IN_TABLE, "only.toml")
    assert plan.load_weights(only, STAND_IN) == theirs
    with pytest.raises(plan.PlanError, match=r"^weights have no \[planner\] table$"):
        plan.load_weights(only)
    with pytest.raises(plan.PlanError, match=r'^weights have no \[rules\."stand-in-1"\.planner\] table$'):
        plan.load_weights(ROOT / "config" / "knight.toml", STAND_IN)
    with pytest.raises(plan.PlanError, match=r"^no rule set 'scout-9' is registered; this version holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, stand-in-1, verify-ai-1, web-1, web-2, web-3$"):
        plan.load_weights(path, "scout-9")


@pytest.mark.parametrize(
    ("table", "expected"),
    [
        ('[rules."scout-9".planner]\nunreached_hops = 2\n', "[rules.\"scout-9\"] names a rule set this version does not hold; it holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, verify-ai-1, web-1, web-2, web-3"),
        ('[rules."Web-1".planner]\nunreached_hops = 2\n', "[rules.\"Web-1\"] names a rule set this version does not hold; it holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, verify-ai-1, web-1, web-2, web-3"),
        ('[rules."web-1".planner]\nunreached_hops = 2\n', "web-1 reads its weights from [planner], so a [rules.\"web-1\"] table is refused"),
        ('rules = "web-1"\n', "[rules] must be a table of rule set tables"),
        ('[rules]\nweb-9 = 1\n', "[rules.\"web-9\"] names a rule set this version does not hold; it holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, verify-ai-1, web-1, web-2, web-3"),
    ],
)
def test_a_table_for_an_unknown_rule_set_is_refused(tmp_path, table, expected):
    # A top-level `rules` key goes before the file's tables, so it is put on the file cut before its rule set tables,
    # which would otherwise be a second definition of `rules` and fail to parse.
    text = table + SHIPPED[: SHIPPED.index('[rules."')] if table.startswith("rules =") else SHIPPED + "\n" + table
    with pytest.raises(plan.PlanError) as err:
        plan.load_weights(weights_file(tmp_path, text))
    assert str(err.value) == expected


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ("fuzz_depth = 4\n", "fuzz_depth = 4\nsurprise = 1\n", "[planner] must hold exactly"),
        ("fuzz_depth = 4\n", "", "the stand-in's planner table must hold fuzz_depth"),
        ("fuzz_depth = 4\n", "fuzz_depth = 11\n", "fuzz_depth must be a whole number from 0 to 10"),
        ('[rules."stand-in-1".planner]\n', '[rules."stand-in-1"]\nsurprise = 1\n\n[rules."stand-in-1".planner]\n', "[rules.\"stand-in-1\"] may hold only a planner table, found ['planner', 'surprise']"),
    ],
)
def test_an_unknown_key_inside_a_sets_table_is_refused(monkeypatch, tmp_path, old, new, expected):
    register_stand_in(monkeypatch)
    text = SHIPPED + STAND_IN_TABLE.replace(old, new, 1)
    with pytest.raises(plan.PlanError) as err:
        plan.load_weights(weights_file(tmp_path, text), STAND_IN)
    assert expected in str(err.value)


def test_the_shipped_weights_file_hashes_as_before():
    assert plan._hash(plan.load_weights()) == SHIPPED_WEIGHTS_SHA256
    assert frozen()["inputs"]["weights_sha256"] == SHIPPED_WEIGHTS_SHA256
    # The shipped file holds a table for each of ai-1, ai-2, all-1, mcp-1, re-1, re-2, web-2 and web-3 and infra-1 and an empty one for
    # verify-ai-1, emulate-1
    # and actor-1, and web-1's weights are [planner] as before.
    assert set(tomllib.loads(SHIPPED)["rules"]) == {"ai-1", "ai-2", "all-1", "mcp-1", "re-1", "re-2", "infra-1", "infra-2", "verify-ai-1", "emulate-1", "actor-1", "web-2", "web-3"}


def test_web_1_carries_its_weight_keys_and_its_validator():
    web = rules.get("web-1")
    assert web.weight_keys == {"exploration_weight", "unreached_hops", "recon_likelihood", "recon_confidence", "tiers", "cost"}
    shipped = plan.load_weights()
    assert web.weights(copy.deepcopy(shipped)) == shipped == plan.validate_weights({"planner": shipped}, "web-1")
    with pytest.raises(plan.PlanError, match=r"^no rule set 'scout-9' is registered; this version holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, verify-ai-1, web-1, web-2, web-3$"):
        plan.validate_weights({"planner": shipped}, "scout-9")
