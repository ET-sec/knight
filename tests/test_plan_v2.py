"""knight-plan/2: a plan records its rule set's module hashes, check names a module edited since, and knight-plan/1 plans
still check through the path they were made under.

`make` writes knight-plan/2, whose inputs add `rule_modules` (each module the rule set declares, by name, to the
SHA-256 of its source), `rules_sha256`, a `knowledge_base` object of four null fields and a null `verification`, so a
later version fills them with no new format. `check` reads the format first: a knight-plan/1 document recomputes with
web-1 and the inputs it was made with, and records no module hash, so only a changed rank can show a changed rule. Most
tests here build a knight-plan/2 plan from the frozen knight-plan/1 fixture's recorded inputs, which `check` verifies as history
with the fixture's public key alone, so they need no OPA. An edited module is a copy under tmp_path that the module
reader is pointed at; no source file is edited.
"""

import copy
import dataclasses

import pytest
from opabin import needs_opa
from test_plan import PINNED_LAB_PLAN, PINNED_LAB_PLAN_2, home, keys, scan, signed  # noqa: F401 - fixtures
from test_plan_frozen import FROZEN_KEYS, FROZEN_SELECTED, FROZEN_SKIPPED, PUB, frozen
from test_rules_hashing import SRC, copy_of, own_entry, point_at

from knight import audit, plan, rules
from knight.rules import hashing, web_1

NULL_KNOWLEDGE_BASE = {"kb_tree_sha256": None, "kb_rows_read": None, "intel_snapshot_sha256": None, "intel_rows_read": None}


def plan_2() -> dict:
    """The frozen lab plan's recorded inputs, assembled again as `make` assembles a plan today."""
    doc = frozen()
    return plan._assemble(doc["engagement"], doc["recorded"])


def edited_web_1(tmp_path, monkeypatch, old: str, new: str) -> None:
    text = (SRC / "rules" / "web_1.py").read_text(encoding="utf-8")
    assert text.count(old) == 1
    point_at(monkeypatch, "knight.rules.web_1", copy_of(tmp_path, "rules/web_1.py", text.replace(old, new)))


def test_the_frozen_web_1_plan_still_checks_through_the_dual_reader():
    doc = frozen()
    assert (doc["format"], doc["rules"], doc["sha256"]) == ("knight-plan/1", "web-1", PINNED_LAB_PLAN)
    assert "rule_modules" not in doc["inputs"]
    assert plan.check(doc, PUB, history=True) == []


@needs_opa
def test_make_emits_knight_plan_2_with_the_rule_set_and_its_module_hashes(home, tmp_path, keys):
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    web = rules.get("web-1")
    assert (doc["format"], doc["rules"]) == (plan.FORMAT, "web-1") == ("knight-plan/2", "web-1")
    assert plan.FORMATS == ("knight-plan/1", "knight-plan/2")
    assert doc["inputs"]["rule_modules"] == hashing.module_hashes(web) == web.frozen
    assert doc["inputs"]["rules_sha256"] == hashing.rules_sha256(web)
    assert plan.check(doc, keys[1]) == []


def test_the_lab_plan_2_hash_is_pinned():
    # The frozen inputs, assembled today, give the plan `make` gives for the lab (test_the_lab_plan_hash_is_pinned):
    # the same candidates, selected and skipped as the knight-plan/1 plan, under a new hash.
    old, doc = frozen(), plan_2()
    assert doc["format"] == "knight-plan/2"
    assert doc["sha256"] == PINNED_LAB_PLAN_2 != PINNED_LAB_PLAN
    assert doc["candidates"] == old["candidates"]
    assert ([c["key"] for c in doc["candidates"]], doc["selected"], doc["skipped"]) == (FROZEN_KEYS, FROZEN_SELECTED, FROZEN_SKIPPED)
    # Only the format and the new inputs differ.
    assert {k for k in doc if doc[k] != old[k]} == {"format", "inputs", "sha256"}
    assert {k for k in {*doc["inputs"], *old["inputs"]} if doc["inputs"].get(k) != old["inputs"].get(k)} == {"rule_modules", "rules_sha256", "knowledge_base"}
    # verification is new and null, so it differs from the knight-plan/1 inputs only by being present.
    assert doc["inputs"]["verification"] is None and "verification" not in old["inputs"]
    assert plan.check(doc, PUB, history=True) == []


def test_check_names_the_module_that_was_edited(tmp_path, monkeypatch):
    doc = plan_2()
    held = doc["inputs"]["rule_modules"]["knight.rules.web_1"]
    edited_web_1(tmp_path, monkeypatch, "MAX_CRAWLS = 16", "MAX_CRAWLS = 17")
    now = hashing.module_hash("knight.rules.web_1")
    problems = plan.check(doc, PUB, history=True)
    named = [p for p in problems if p.startswith("rule module ")]
    assert named == [f"rule module knight.rules.web_1 changed since this plan was made (the plan holds {held[:12]}, this version holds {now[:12]}); web-1 is frozen, so a change belongs in a new rule set"]
    assert "inputs differs when recomputed" in problems


def test_a_comment_only_edit_to_web_1_fails_check(tmp_path, monkeypatch):
    doc = plan_2()
    edited_web_1(tmp_path, monkeypatch, "MAX_CRAWLS = 16\n", "MAX_CRAWLS = 16  # a comment, and no rule changes\n")
    problems = plan.check(doc, PUB, history=True)
    (named,) = [p for p in problems if p.startswith("rule module ")]
    assert named.startswith("rule module knight.rules.web_1 changed since this plan was made")
    # The ranking is the same, so the module line is what tells the operator why the plan does not check.
    assert not any(p.startswith("rank ") for p in problems)


def test_a_knight_plan_1_plan_names_no_module_when_a_rule_changes(tmp_path, monkeypatch):
    doc = frozen()
    later = plan_2()
    edited_web_1(tmp_path, monkeypatch, "CRAWL_MAX_PAGES = 50", "CRAWL_MAX_PAGES = 49")
    monkeypatch.setattr(web_1, "CRAWL_MAX_PAGES", 49)
    problems = plan.check(doc, PUB, history=True)
    # A knight-plan/1 plan records no module hash, so only the changed rank shows the change, and no module is named.
    assert any(p.startswith("rank 2 differs when recomputed in inputs") for p in problems), problems
    assert not any("rule module" in p for p in problems)
    # The same edit, read by a knight-plan/2 plan, names the module.
    monkeypatch.setattr(web_1, "CRAWL_MAX_PAGES", 50)
    assert any(p.startswith("rule module knight.rules.web_1 changed") for p in plan.check(later, PUB, history=True))


@pytest.mark.parametrize("which", ["knight-plan/1", "knight-plan/2"])
def test_an_unknown_rule_set_keeps_the_old_sentence_in_both_formats(which):
    doc = dict(frozen() if which == "knight-plan/1" else plan_2(), rules="scout-1")
    problems = plan.check(doc, PUB, history=True)
    assert "rules differs when recomputed" in problems
    assert "the plan was made with rule set 'scout-1' and this version runs 'web-1'; make a new plan" in problems
    # The rule set is chosen by its exact id, and an id no set holds names no module.
    assert not any(p.startswith("rule module ") for p in problems)


@pytest.mark.parametrize("rules_id", [["web-1"], {"id": "web-1"}, "WEB-1", "web-1 ", None, "Stand-In-1", "stand-in-1 ", ["stand-in-1"]])
def test_a_rule_set_is_picked_by_its_exact_id_only(rules_id, monkeypatch):
    # A second set is registered, so an id that only nearly names it would pick it and the sentence would name it.
    monkeypatch.setattr(rules, "RULE_SETS", dict(rules.RULE_SETS))
    web = rules.get("web-1")
    rules.register(own_entry(monkeypatch, dataclasses.replace(web, id="stand-in-1", modules=(__name__, *web.modules))))
    problems = plan.check(dict(plan_2(), rules=rules_id), PUB, history=True)
    assert "rules differs when recomputed" in problems
    assert f"the plan was made with rule set {rules_id!r} and this version runs 'web-1'; make a new plan" in problems


def test_the_knowledge_base_and_verification_inputs_are_null_for_web_1():
    doc = plan_2()
    assert doc["inputs"]["knowledge_base"] == NULL_KNOWLEDGE_BASE
    assert doc["inputs"]["verification"] is None
    # A knight-plan/1 plan keeps the single null it was made with.
    assert frozen()["inputs"]["knowledge_base"] is None and "verification" not in frozen()["inputs"]


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda d: d["inputs"]["rule_modules"].update({"knight.rules.web_1": "0" * 64}), "rule module knight.rules.web_1 changed since this plan was made (the plan holds 000000000000, this version holds "),
        (lambda d: d["inputs"]["rule_modules"].pop("knight.naming"), "rule module knight.naming is declared by rule set web-1 and the plan records no hash for it"),
        (lambda d: d["inputs"]["rule_modules"].update({"knight.graph": "0" * 64}), "the plan records rule module 'knight.graph', which rule set web-1 does not declare"),
        (lambda d: d["inputs"].pop("rule_modules"), "the plan records no rule module hashes"),
        (lambda d: d["inputs"].update(rules_sha256="0" * 64), "inputs differs when recomputed"),
        (lambda d: d["inputs"]["knowledge_base"].update(kb_rows_read=1), "inputs differs when recomputed"),
        (lambda d: d["inputs"].update(verification={}), "inputs differs when recomputed"),
    ],
)
def test_a_changed_module_record_fails_the_check(change, expected):
    doc = copy.deepcopy(plan_2())
    change(doc)
    problems = plan.check(doc, PUB, history=True)
    assert any(p.startswith(expected) for p in problems), problems
    assert "the plan's sha256 does not match its contents" in problems


def test_a_knight_plan_1_document_relabeled_as_knight_plan_2_fails_the_check():
    doc = dict(frozen(), format="knight-plan/2")
    problems = plan.check(doc, PUB, history=True)
    assert "inputs differs when recomputed" in problems
    assert "the plan records no rule module hashes" in problems


def test_a_knight_plan_2_document_relabeled_as_knight_plan_1_fails_the_check():
    problems = plan.check(dict(plan_2(), format="knight-plan/1"), PUB, history=True)
    assert "inputs differs when recomputed" in problems
    assert not any(p.startswith("rule module ") for p in problems)


def test_check_refuses_a_knight_plan_2_document_with_no_recorded_inputs(keys):
    assert plan.check({"format": "knight-plan/2"}, keys[1]) == ["the plan's sha256 does not match its contents", "the plan holds no recorded inputs"]


@needs_opa
def test_make_refuses_when_a_frozen_module_differs(home, tmp_path, keys, monkeypatch):
    scan("top100")
    scope_path = signed(tmp_path, keys)
    chain = audit.chain_path("lab-001")
    before = chain.read_bytes()
    with monkeypatch.context() as m:
        edited_web_1(tmp_path, m, "MAX_CRAWLS = 16", "MAX_CRAWLS = 17")
        with pytest.raises(plan.PlanError, match=r"^rule set web-1 is frozen and this checkout differs from it: knight\.rules\.web_1 is frozen at [0-9a-f]{12} and this checkout holds [0-9a-f]{12}; web-1 is frozen, so a change belongs in a new rule set$"):
            plan.make("lab-001", scope_path, keys[1])
    # Refused before the chain is read or written.
    assert chain.read_bytes() == before
    assert plan.make("lab-001", scope_path, keys[1])["rules"] == "web-1"


def test_a_plan_from_an_unknown_set_with_its_own_weights_says_make_a_new_plan():
    # A set this version does not hold may read a weight web-1 does not know; the plan is told to plan again, never
    # refused by web-1's weights schema.
    doc = plan_2()
    doc["recorded"] = copy.deepcopy(doc["recorded"])
    doc["recorded"]["weights"]["novelty"] = "0.5"
    doc["rules"] = "web-2"
    problems = plan.check(doc, PUB, history=True)
    assert problems == ["the plan's sha256 does not match its contents", "rules differs when recomputed", "the plan was made with rule set 'web-2' and this version runs 'web-1'; make a new plan"]
