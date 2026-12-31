"""The rule-set registry: it holds every set and plans with web-1 by default, an id names one set, and the rules import no fast moving module.

The planner's rules live under src/knight/rules/ and the pure helpers they share with the graph live in
src/knight/naming.py. Neither may import plan.py, graph.py, records.py or run.py, so a later slice can hash exactly the
modules a rule set reads. records.canonical_target delegates to naming.canonical_target, so the evidence store and the
planner spell a target one way and refuse it with one sentence.
"""

import ast
import dataclasses
import sys
from pathlib import Path

import pytest
from test_rules_hashing import own_entry

from knight import graph, records

SRC = Path(__file__).resolve().parents[1] / "src" / "knight"
FORBIDDEN = {"knight.plan", "knight.graph", "knight.records", "knight.run"}


def test_the_registered_rule_sets_are_the_fourteen_this_version_names():
    from knight import rules

    assert set(rules.RULE_SETS) == {"actor-1", "ai-1", "ai-2", "emulate-1", "all-1", "infra-1", "infra-2", "mcp-1", "re-1", "re-2", "verify-ai-1", "web-1", "web-2", "web-3"}
    assert rules.DEFAULT == "web-1"
    web_1 = rules.get("web-1")
    assert web_1.id == "web-1"
    assert web_1.modules == ("knight.rules.web_1_set", "knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses")
    assert rules.get("verify-ai-1").modules == ("knight.rules.verify_ai_1_set", "knight.rules.verify_ai_1", "knight.rules.common", "knight.naming", "knight.addresses")


def test_an_unknown_rule_set_id_is_a_plain_error():
    from knight import rules

    with pytest.raises(rules.RuleSetError, match=r"^no rule set 'scout-1' is registered; this version holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, verify-ai-1, web-1, web-2, web-3$"):
        rules.get("scout-1")


def test_registering_a_second_rule_set_under_one_id_is_refused(monkeypatch):
    from knight import rules

    with monkeypatch.context() as m:
        m.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
        web = rules.get("web-1")
        # web-1's rules under another id, with this file as the set's own module, where its entry is written.
        stand_in = own_entry(m, dataclasses.replace(web, id="stand-in-1", modules=(__name__, *web.modules)))
        rules.register(stand_in)
        assert rules.get("stand-in-1") is stand_in
        with pytest.raises(rules.RuleSetError, match="rule set 'stand-in-1' is already registered"):
            rules.register(dataclasses.replace(stand_in))
        with pytest.raises(rules.RuleSetError, match="rule set 'web-1' is already registered"):
            rules.register(dataclasses.replace(stand_in, id="web-1"))
        assert rules.get("stand-in-1") is stand_in
    assert set(rules.RULE_SETS) == {"actor-1", "ai-1", "ai-2", "emulate-1", "all-1", "infra-1", "infra-2", "mcp-1", "re-1", "re-2", "verify-ai-1", "web-1", "web-2", "web-3"}


def _imports(path: Path) -> set[str]:
    """Every module an import in this file names, at any depth, with `from knight import x` read as knight.x."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    package = "knight.rules" if path.parent.name == "rules" else "knight"
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = ".".join(package.split(".")[: len(package.split(".")) - node.level + 1])
                module = f"{base}.{node.module}" if node.module else base
            else:
                module = node.module or ""
            found.add(module)
            found.update(f"{module}.{alias.name}" for alias in node.names)
    return found


def test_rules_modules_import_nothing_from_plan_graph_records_or_run():
    files = sorted((SRC / "rules").glob("*.py")) + [SRC / "naming.py"]
    assert {f.name for f in files} >= {"__init__.py", "common.py", "web_1.py", "naming.py"}
    seen = {f.relative_to(SRC).as_posix(): _imports(f) for f in files}
    assert "knight.naming" in seen["rules/common.py"], "the walk reads no knight import, so it would pass on anything"
    bad = {name: sorted(i & FORBIDDEN) for name, i in seen.items() if i & FORBIDDEN}
    assert bad == {}


@pytest.mark.parametrize("target", ["Juice-Shop.Lab.Test.", "example.com", "192.0.2.1", "::ffff:192.0.2.1", "2001:DB8:0:0::1", "x."])
def test_records_graph_and_naming_spell_a_target_the_same_way(target):
    from knight import naming

    assert records.canonical_target(target) == graph.canonical_target(target) == naming.canonical_target(target)


@pytest.mark.parametrize(("target", "text"), [("café.test", "target 'café.test' is not ASCII; refused"), ("fe80::1%eth0", "address 'fe80::1%eth0' carries an IPv6 zone, which is free text; refused")])
def test_records_graph_and_naming_refuse_a_target_with_one_sentence(target, text):
    from knight import naming

    assert graph.GraphError is naming.GraphError
    with pytest.raises(records.RecordError) as by_records:
        records.canonical_target(target)
    with pytest.raises(naming.GraphError) as by_naming:
        naming.canonical_target(target)
    with pytest.raises(graph.GraphError) as by_graph:
        graph.canonical_target(target)
    assert str(by_records.value) == str(by_naming.value) == str(by_graph.value) == text


def test_a_plan_from_a_rule_set_this_version_does_not_hold_is_a_plan_error():
    from knight import plan

    with pytest.raises(plan.PlanError, match=r"^no rule set 'scout-1' is registered; this version holds actor-1, ai-1, ai-2, all-1, emulate-1, infra-1, infra-2, mcp-1, re-1, re-2, verify-ai-1, web-1, web-2, web-3$"):
        plan.compute({}, rules="scout-1")


def test_a_plan_names_the_rule_set_it_was_assembled_with(monkeypatch):
    import json

    from knight import plan, rules

    frozen = json.loads((Path(__file__).resolve().parent / "fixtures" / "plan" / "web-1-lab-v1.json").read_text(encoding="utf-8"))
    again = plan._assemble(frozen["engagement"], frozen["recorded"], "web-1", plan.FORMAT_1)
    assert again["rules"] == "web-1" and again["sha256"] == frozen["sha256"]
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    web = rules.get("web-1")
    rules.register(own_entry(monkeypatch, dataclasses.replace(web, id="stand-in-1", modules=(__name__, *web.modules))))
    other = plan._assemble(frozen["engagement"], frozen["recorded"], "stand-in-1", plan.FORMAT_1)
    assert other["rules"] == "stand-in-1"
    assert other["candidates"] == frozen["candidates"] and other["sha256"] != frozen["sha256"]


def capped_rule_sets() -> list[str]:
    """The ids of the registered rule sets that declare a failure cap or the code that applies one."""
    from knight import rules

    return sorted(id for id, rule_set in rules.RULE_SETS.items() if rule_set.failure_cap is not None or "knight.rules.caps" in rule_set.modules)


def test_the_capped_rule_sets_are_ai_1_ai_2_all_1_infra_1_infra_2_and_mcp_1_and_the_advisor_is_refused_under_each():
    # The advisor's view and intake read web-1 whatever set a plan names, so its own checks ignore a set's cap
    # (known-gaps.md, "The advisor does not read a rule set's failure cap"). ai-1, ai-2, all-1, infra-1, infra-2 and mcp-1 ship a cap, so no
    # advisor round runs under any of them: plan.make refuses one before anything is read, and plan.check refuses a
    # plan that records one.
    from knight import plan

    assert capped_rule_sets() == ["ai-1", "ai-2", "all-1", "infra-1", "infra-2", "mcp-1"]
    for id in capped_rule_sets():
        with pytest.raises(plan.PlanError, match=f"^the advisor is refused under rule set {id}: "):
            plan.make("lab-001", Path("unread.yaml"), Path("unread.pub"), advise=lambda recorded: ({}, []), rules=id)


def test_the_failure_cap_guard_names_a_capped_set(monkeypatch):
    from test_plan_caps import STAND_IN, register_stand_in

    register_stand_in(monkeypatch)
    assert capped_rule_sets() == ["ai-1", "ai-2", "all-1", "infra-1", "infra-2", "mcp-1", STAND_IN]


def test_the_failure_cap_guard_names_a_set_that_declares_caps(monkeypatch):
    # register refuses such a set, so it is put in the registry directly: the guard reads the modules too, so a cap
    # applied inside a set's own code, with no failure cap in its entry, is caught here as well.
    from knight import rules

    web = rules.get("web-1")
    monkeypatch.setitem(rules.RULE_SETS, "stand-in-2", dataclasses.replace(web, id="stand-in-2", modules=(*web.modules, "knight.rules.caps")))
    assert capped_rule_sets() == ["ai-1", "ai-2", "all-1", "infra-1", "infra-2", "mcp-1", "stand-in-2"]


# A set may declare an account rule, held to a declared module
# like its other functions and written in its own SET, so the plan's rules_sha256 covers it; a set with none keeps its
# entry as it was, so the five frozen sets still register. Failed before: RuleSet had no account field.

def test_emulate_1_declares_its_account_rule_in_its_own_entry_and_the_other_sets_keep_theirs():
    from knight import rules
    from knight.rules import emulate_1, emulate_1_set

    emulate = rules.get("emulate-1")
    assert emulate.account is emulate_1.account and emulate_1_set.SET["account"] is emulate_1.account
    assert emulate.modules[:2] == ("knight.rules.emulate_1_set", "knight.rules.emulate_1")
    for name in ("web-1", "ai-1", "ai-2", "mcp-1", "verify-ai-1"):
        held = rules.get(name)
        assert held.account is None and "account" not in sys.modules[held.modules[0]].SET, name


def test_an_account_rule_the_sets_entry_does_not_hold_or_no_declared_module_holds_is_refused(monkeypatch):
    from knight import rules
    from knight.rules import emulate_1

    with monkeypatch.context() as m:
        m.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
        web = rules.get("web-1")
        # An account rule the set's own SET leaves out: the entry register compares differs, so it is refused.
        stand_in = own_entry(m, dataclasses.replace(web, id="stand-in-2", modules=(__name__, *web.modules)))
        declared = own_entry(m, dataclasses.replace(stand_in, modules=(*stand_in.modules, "knight.rules.emulate_1")))
        with pytest.raises(rules.RuleSetError, match="differs from the entry SET"):
            rules.register(dataclasses.replace(declared, account=emulate_1.account))
        # An account rule from a module the set does not declare.
        with pytest.raises(rules.RuleSetError, match="as its account, from a module it does not declare"):
            rules.register(own_entry(m, dataclasses.replace(stand_in, id="stand-in-3", account=emulate_1.account)))
        # A lambda is not the object its module holds under its name.
        with pytest.raises(rules.RuleSetError, match="as its account"):
            rules.register(own_entry(m, dataclasses.replace(stand_in, id="stand-in-4", modules=(*stand_in.modules, "knight.rules.emulate_1"),
                                                            account=lambda c, n: None)))


# No registered rule set names a tool whose profile the catalog marks disguised, so no
# plan proposes a disguised call; the gate refuses one that names a plan anyway (policy/gate_stealth_test.rego). The walk
# reads every text constant of every module each set hashes, whatever set registers later. It passed when written, as a
# pin: the first commit gave the stealth row its mark and no set names it.
def _text_constants(module: str) -> set[str]:
    path = SRC.parent / Path(*module.split(".")).with_suffix(".py")
    return {n.value for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def test_no_registered_rule_set_names_a_tool_the_catalog_marks_disguised():
    from knight import rules, tools

    disguised = {name for name, t in tools.catalog().items() if t.get("disguised_profiles")}
    assert disguised == {"stealth"}
    for rule_set in rules.RULE_SETS.values():
        for module in rule_set.modules:
            assert not disguised & _text_constants(module), (rule_set.id, module)
    # The control: the walk reads the tools a set does name, Scrapling's crawl in web-1.
    assert "scrapling" in _text_constants("knight.rules.web_1")
