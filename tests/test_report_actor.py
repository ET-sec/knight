"""Section 5 of the findings report from the renderer after `report.NO_LATER_LANES` on: the score of each adversary profile a
plan recorded, and section 7's line for the techniques of it that have no verdict.

The numbers are `knight joust score --actor`'s own (defender.recorded_actor and defender.score), read from the chain at
the report's head. Every technique the profile names stands in exactly one group, and the counts are out of all of them.
The steps are written by the real run path on the fake Docker, as in tests/test_report_joust.py; `of_plan` puts on each
call entry the plan a planned call names, as run.execute writes it (tests/test_decision.py holds a real one to that shape).
"""

from __future__ import annotations

import importlib
import re
from pathlib import Path

import pytest
from opabin import needs_opa

from knight import audit, defender, joust, sarif
from test_defender_layer import PLAN_SHA, actor_node, actor_step, planned
from test_joust_cli import NAABU, scoped  # noqa: F401 - a fixture
from test_joust_match import alerts, clock, committed, inside, line  # noqa: F401 - clock is a fixture
from test_report import NOTES, html_of, keys, rows_with, section, signed, steady  # noqa: F401 - fixtures
from test_report_joust import wrote
from test_run import docker, home  # noqa: F401 - fixtures

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT = "lab-001"
OTHER_SHA = "d" * 64
NEVER = [{"technique": "T1486", "reason": "impact", "prediction": "invisible"}, {"technique": "T1562.001", "reason": "defense_impairment", "prediction": "invisible"}]


def report():
    return importlib.import_module("knight.report")


@pytest.fixture
def of_plan(monkeypatch):
    """Each call written from here on names the plan `of_plan.sha`, or none when it is None."""
    real = audit.append

    class Plan:
        sha = PLAN_SHA

    def append(engagement, kind, data, *args, **kw):
        if kind == "call" and Plan.sha is not None:
            data = {**data, "plan": {"sha256": Plan.sha, "rank": 1, "entry": 1}}
        return real(engagement, kind, data, *args, **kw)

    monkeypatch.setattr(audit, "append", append)
    return Plan


def tiers(scoped, renderer=None):  # noqa: F811 - the fixture's value
    r = report()
    model = r.build(ENGAGEMENT, scoped[0], None, r.load_notes(NOTES), **({"renderer": renderer} if renderer else {}))
    return r.render(model, "full"), r.render(r.sanitize(model, ENGAGEMENT), "sanitized")


def said(raw: bytes, n: int = 5) -> list[str]:
    return [text for text, _claim in rows_with(raw, n, "Adversary profile ")]


def scored() -> dict:
    entries = audit.entries(ENGAGEMENT)
    actor = defender.recorded_actor(entries, defender.head(entries), "lab-discovery")
    return defender.score_document(defender.score(entries, defender.head(entries), list(actor.techniques), actor.plans), actor)


def one_verdict(scoped, of_plan):  # noqa: F811 - the fixture's value
    """The profile's plan, its nmap step with a verdict, its naabu step with none, and a step of another plan with one."""
    planned({**actor_node(actor_step("T1046"), actor_step("T1595.001"), actor_step("T1082", "emulate", "invoke-atomic")), "id": "lab-discovery", "not_run": NEVER})
    committed(scoped)
    committed(scoped, NAABU)
    of_plan.sha = OTHER_SHA
    committed(scoped, dict(NAABU, run_id="r9"))
    first, _second, third = joust.steps(audit.entries(ENGAGEMENT))[0]
    wrote([joust.judge(step, alerts(line(inside(step), priority="Warning", dest=step["address"], source=step["source_address"])), "Warning") for step in (first, third)])


@needs_opa
def test_the_profile_score_section_reads_the_chain_alone_and_matches_knight_joust_score(scoped, home, docker, clock, of_plan):  # noqa: F811
    one_verdict(scoped, of_plan)
    doc, (full, clean) = scored(), tiers(scoped)
    named = doc["actor"]["named"]
    for raw in (full, clean):
        lines = said(raw)
        assert lines[0] == (f"Adversary profile lab-discovery: the plan names {named} techniques. {doc['with_verdict']} with a verdict, "
                            f"{doc['listed'] - doc['with_verdict']} with none, and {len(NEVER)} that Knight never runs.")
        for row in doc["techniques"]:
            shown = [x for x in lines if f", technique {row['technique']}, " in x]
            assert len(shown) == (row["status"] != "no_verdict"), row
            assert not shown or f"{row['steps']} step" in shown[0] and all((f"{s} {n}" in shown[0]) is bool(n) for s, n in row["counts"].items())
        assert lines[-1].endswith(f"not counted: {doc['elsewhere']}.") and doc["elsewhere"] == 1
        assert report().SCORE_LIMITS in re.sub(r"\\(.)", r"\1", section(raw, 5))
        assert said(raw, 7) == [f"Adversary profile lab-discovery: {named - doc['with_verdict']} of the {named} techniques it names have no verdict in this "
                                f"engagement, and Knight never runs {len(NEVER)} of those. Section 5 lists each."]


@needs_opa
def test_every_technique_of_the_profile_stands_in_exactly_one_group(scoped, home, docker, clock, of_plan):  # noqa: F811
    one_verdict(scoped, of_plan)
    lines = said(tiers(scoped)[0])[1:-1]
    for technique in ("T1046", "T1595.001", "T1082", "T1486", "T1562.001"):
        assert sum(technique in x for x in lines) == 1, (technique, lines)
    assert [x for x in lines if "no call's outcome names it" in x and "T1082" in x]
    assert [x for x in lines if "it would harm the host, its data, its service or its owner: T1486." in x]


@needs_opa
def test_the_score_section_prints_no_hash_in_either_tier(scoped, home, docker, clock, of_plan):  # noqa: F811
    one_verdict(scoped, of_plan)
    for raw in tiers(scoped):
        assert not [x for x in said(raw) + said(raw, 7) if re.search(r"[0-9a-f]{64}", x)]


@needs_opa
def test_a_test_not_shown_to_have_run_is_named_and_never_scored(scoped, home, docker, clock, of_plan, monkeypatch):  # noqa: F811
    planned({**actor_node(actor_step("T1046")), "id": "lab-discovery"})
    committed(scoped)
    # The Joust judges no step of a call that is not shown to have run (joust.steps).
    monkeypatch.setattr(joust, "steps", lambda entries: ([], []))
    lines = report()._profile_scores(report()._Chain(audit.entries(ENGAGEMENT)), report().RENDERER)
    text = ["".join(p if isinstance(p, str) else p.text for p in x.parts) for x in lines]
    assert "Adversary profile lab-discovery, called, and not shown to have run: T1046." in text
    assert "Adversary profile lab-discovery, ran, and no verdict names it: none." in text and "0 with a verdict, 1 with none" in text[0]


def test_a_profile_recorded_in_two_forms_gets_a_line_and_no_score(signed, home):  # noqa: F811
    planned({**actor_node(actor_step("T1046")), "id": "lab-discovery"})
    planned({**actor_node(actor_step("T1082")), "id": "lab-discovery"}, OTHER_SHA)
    chain = report()._Chain(audit.entries(ENGAGEMENT))
    (one, limits) = report()._profile_scores(chain, report().RENDERER)
    assert [p if isinstance(p, str) else p.text for p in one.parts] == ["Adversary profile ", "lab-discovery", report().TWO_FORMS]
    assert len(one.claim.entries) == 2 and limits.parts == (report().SCORE_LIMITS,)


def test_a_profile_no_plan_of_knights_writes_stops_the_build(signed, home):  # noqa: F811
    planned({"id": "lab-discovery", "sha256": "a" * 64, "steps": []})
    with pytest.raises(report().ReportError, match="an adversary profile a plan recorded cannot be read"):
        report()._profile_scores(report()._Chain(audit.entries(ENGAGEMENT)), report().RENDERER)


@needs_opa
def test_the_clients_copy_names_a_shipped_profile_and_no_other(scoped, home, docker, clock, of_plan):  # noqa: F811
    r = report()
    assert set(r.SHIPPED_ACTORS) == {p.stem for p in (ROOT / "actors").glob("*.yaml")}
    planned({**actor_node(actor_step("T1046")), "id": "zz-client-bank"})
    committed(scoped)
    full, clean = tiers(scoped)
    assert b"zz-client-bank" in full and b"client-bank" not in clean
    assert said(clean)[0].startswith(f"Adversary profile {r.ACTOR_WITHHELD}: the plan names 1 technique.")


@needs_opa
def test_a_report_before_the_new_renderer_prints_no_score(scoped, home, docker, clock, of_plan):  # noqa: F811
    one_verdict(scoped, of_plan)
    for renderer in report().NO_LATER_LANES:
        if renderer not in report().NO_JOUST:
            assert not said(tiers(scoped, renderer)[0]) + said(tiers(scoped, renderer)[0], 7), renderer


@needs_opa
def test_both_tiers_with_a_score_lint_and_the_gap_reaches_the_sarif_file(scoped, home, docker, clock, of_plan, tmp_path):  # noqa: F811
    one_verdict(scoped, of_plan)
    r = report()
    model = r.build(ENGAGEMENT, scoped[0], None, r.load_notes(NOTES))
    for tier, made in (("full", model), ("sanitized", r.sanitize(model, ENGAGEMENT))):
        kept, _entry = r.write(made, tier, r.render(made, tier))
        assert r.lint(kept, ENGAGEMENT, notes=NOTES, scope=scoped[3], pub=scoped[2]) == [], tier
    assert [rule for opening, rule, _kind, _open in sarif.COVERAGE if said(r.render(model, "full"), 7)[0].startswith(opening)] == ["profile_no_verdict"]
