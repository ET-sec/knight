"""The judge of smugglex's and the cache scanner's findings (verify/web_checks.py), and its part of the criteria table.

A web_checks record that says vulnerable becomes a finding, and knight verify runs the same scan
again. The records here come from the two recorded lab reports through the parsers, so the judge reads what a run would
hand it. Each test below failed before: there was no such judge and no such part of the table.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import yaml

from knight import parse
from knight.verify import VerifyError, web, web_checks

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"
SMUGGLEX = parse.smugglex_json_v1((FIXTURES / "smugglex" / "lab.json").read_bytes())
WCVS = parse.wcvs_json_v1((FIXTURES / "wcvs" / "lab.json").read_bytes())


def smuggling(check: str = "te-cl") -> dict:
    return {"standards": {"type": web_checks.SMUGGLING, "check": check}}


def poisoning(technique: str = "headers") -> dict:
    return {"standards": {"type": web_checks.POISONING, "technique": technique}}


def changed(records: list[dict], key: str, word: str, **over) -> list[dict]:
    """The records with the one whose `key` is `word` changed."""
    assert [r[key] for r in records].count(word) == 1
    return [{**r, **over} if r[key] == word else r for r in records]


def test_the_recorded_lab_reports_show_what_the_answer_key_plants():
    # A check of the test's own ground: the holes the judge is asked about are in the recorded reports.
    assert {r["check"] for r in SMUGGLEX if r["vulnerable"]} == {"te-cl", "cl-edge"}
    assert {r["technique"] for r in WCVS if r["vulnerable"]} == {"forwarding", "headers"}


def test_every_fresh_scan_that_shows_the_hole_again_reproduces_it():
    for check in ("te-cl", "cl-edge"):
        v = web_checks.judge(smuggling(check), [SMUGGLEX] * 3)
        assert (v.result, v.shown, v.scans, v.reason) == ("reproduced", 3, 3, "3 of 3 fresh scans show it"), check
    for technique in ("forwarding", "headers"):
        v = web_checks.judge(poisoning(technique), [WCVS])
        assert (v.result, v.shown, v.scans, v.reason) == ("reproduced", 1, 1, "1 of 1 fresh scans show it"), technique


def test_a_scan_that_does_not_show_it_never_says_the_hole_is_gone():
    # Neither record can prove that the target answered, so there is no not_reproduced, for none of three
    # as for one of them.
    clean = changed(SMUGGLEX, "check", "te-cl", vulnerable=False, confidence=None)
    for scans, shown, n in (([clean] * 3, 0, 1), ([clean, SMUGGLEX, SMUGGLEX], 2, 1), ([SMUGGLEX, clean, clean], 1, 2), ([SMUGGLEX, SMUGGLEX, clean], 2, 3)):
        v = web_checks.judge(smuggling(), scans)
        assert (v.result, v.shown) == ("inconclusive", shown)
        assert v.reason == (f"{shown} of 3 fresh scans show it: fresh scan {n} of 3 did not show it, and Knight cannot tell a mended site from one "
                            "that turned the check away")
    v = web_checks.judge(poisoning(), [changed(WCVS, "technique", "headers", vulnerable=False)])
    assert (v.result, v.shown) == ("inconclusive", 0) and "turned the technique away" in v.reason
    # Another check's hole is not this one's.
    assert web_checks.judge(smuggling("cl-te"), [SMUGGLEX] * 3).result == "inconclusive"


NOT_THE_TARGETS = (408, 429, 500, 502, 503, 504, 520, 523, 530, 599)


@pytest.mark.parametrize("over", [{key: s} for key in ("attack_status", "normal_status") for s in NOT_THE_TARGETS] + [{"followup": True}, {"followup": None}, {"control": True}, {"control": None}],
                         ids=lambda o: "-".join(f"{k}-{v}" for k, v in o.items()))
def test_no_status_a_gateway_or_a_limit_gives_verifies_a_smuggling_however_often_it_comes(over):
    """No 408, 429 or 5xx before, in or after
    the attack counts. smugglex 0.4.0 calls any late answer a hole and a 408 or a 504 at once, and lets the ordinary requests after
    an attack outweigh its own control. Failed before: reproduced, three of three, but for 429, 502, 503 and 504 in the attack."""
    answered = changed(SMUGGLEX, "check", "te-cl", **({"attack_status": 200, "silent": False, "control": False} | over))
    v = web_checks.judge(smuggling(), [answered] * 3)
    assert (v.result, v.shown) == ("inconclusive", 0) and v.reason.startswith("0 of 3 fresh scans show it: fresh scan 1 of 3 ")
    said = {"followup": "ordinary requests after the attack", "control": "control request"}
    assert next((words for key, words in said.items() if key in over), "408, 429 or 500 and above") in v.reason
    # One scan of the three is enough to leave it open.
    assert web_checks.judge(smuggling(), [SMUGGLEX, answered, SMUGGLEX]).result == "inconclusive"


@pytest.mark.parametrize("status", [None, 200, 301, 400, 404, 431, 499])
def test_an_attack_the_target_answered_late_itself_or_not_at_all_still_counts(status):
    own = changed(SMUGGLEX, "check", "te-cl", attack_status=status, silent=status is None, control=status is None)
    assert web_checks.judge(smuggling(), [own] * 3).result == "reproduced"


def test_the_labs_two_true_holes_whose_attacks_met_silence_still_verify_beside_a_control_that_was_answered():
    # An attack no answer came to differs from every page, so its control says nothing against it.
    held = {r["check"]: (r["silent"], r["control"], r["followup"]) for r in SMUGGLEX if r["vulnerable"]}
    assert held == {"te-cl": (True, True, False), "cl-edge": (True, True, False)}
    for check in held:
        assert web_checks.judge(smuggling(check), [SMUGGLEX] * 3).result == "reproduced"


@pytest.mark.parametrize("over", [{"attack_status": None, "silent": False}, {"attack_status": None, "silent": None}, {"normal_status": None}])
def test_an_answer_whose_status_nobody_could_read_verifies_nothing(over):
    # The record holds None for no answer and for one with a status line out of form, which read alike. Failed before: reproduced.
    v = web_checks.judge(smuggling(), [changed(SMUGGLEX, "check", "te-cl", **over)] * 3)
    assert v.result == "inconclusive" and "its record does not hold" in v.reason


def test_a_cache_technique_counts_by_the_checks_no_gateway_answered():
    # The scanner's report holds the statuses, so a cached 400 or 404, a known kind of poisoning, can be
    # verified, and a 503 seen twice cannot. Failed before: every changed status was doubted.
    of = lambda **over: changed(WCVS, "technique", "headers", **({"reflected": 0, "status_changed": 0, "checks": 2, "void": 0} | over))  # noqa: E731
    assert web_checks.judge(poisoning(), [of(status_changed=2)]).result == "reproduced"
    void = web_checks.judge(poisoning(), [of(void=2)])
    assert void.result == "inconclusive" and "408, 429 or 500 and above" in void.reason
    assert web_checks.judge(poisoning(), [of(void=1, status_changed=1)]).result == "reproduced"
    # A record from before the parser read them says nothing of its changed statuses.
    old = [{k: v for k, v in r.items() if k != "void"} for r in of(status_changed=2)]
    assert web_checks.judge(poisoning(), [old]).result == "inconclusive"


def test_a_scan_of_another_address_says_nothing_by_what_it_did_not_see_and_may_still_show_the_hole():
    # One name can lead to two machines. Failed before: the reason spoke of a mended site.
    clean = changed(SMUGGLEX, "check", "te-cl", vulnerable=False, confidence=None)
    v = web_checks.judge(smuggling(), [clean] * 3, [True] * 3)
    assert (v.result, v.shown) == ("inconclusive", 0)
    assert v.reason == ("0 of 3 fresh scans show it: fresh scan 1 of 3 did not show it, and it asked another address of the target than the newest "
                        "scan that reported it, so that says nothing of this one")
    v = web_checks.judge(smuggling(), [SMUGGLEX] * 3, [False, True, True])
    assert (v.result, v.reason) == ("reproduced", "3 of 3 fresh scans show it; 2 of them asked another address of the target than the newest scan that reported it")
    # A scan of the same address that misses keeps its own words, beside one of another address that shows it.
    assert "a mended site" in web_checks.judge(smuggling(), [SMUGGLEX, clean, SMUGGLEX], [True, False, True]).reason
    assert web_checks.judge(smuggling(), [SMUGGLEX] * 3, [True]).result == "inconclusive"


@pytest.mark.parametrize(("records", "why"), [
    (None, "did not finish or its output was refused"),
    ("lab-canary", "gave no list of records"), ({"check": "te-cl"}, "gave no list of records"), ([["te-cl"]], "gave no list of records"),
    ([], "names the check 0 times"), ([*SMUGGLEX, *SMUGGLEX], "names the check 2 times"), (WCVS, "names the check 0 times"),
    (changed(SMUGGLEX, "check", "te-cl", vulnerable=1), "does not say whether"),
    (changed(SMUGGLEX, "check", "te-cl", vulnerable=None), "does not say whether"),
    # A word that is not `ran` says the check did not end, so what it said of the origin is no answer.
    *[(changed(SMUGGLEX, "check", "te-cl", run=word), "did not run the check to its end") for word in ("failed", "abandoned", "partial", "not_shown", None)],
], ids=lambda v: v[:24] if isinstance(v, str) else type(v).__name__)
def test_one_scan_that_gives_no_whole_answer_leaves_the_finding_open(records, why):
    for at in range(3):
        scans = [SMUGGLEX] * 3
        scans[at] = records
        v = web_checks.judge(smuggling(), scans)
        assert (v.result, v.shown, v.scans) == ("inconclusive", 2, 3)
        assert v.reason.startswith(f"2 of 3 fresh scans show it: fresh scan {at + 1} of 3 {why}") and "lab-canary" not in v.reason


def test_a_verdict_rests_on_as_many_scans_as_the_row_asks_for_and_no_other_number():
    for scans in ([], [SMUGGLEX], [SMUGGLEX] * 2, [SMUGGLEX] * 4, None, "abc"):
        v = web_checks.judge(smuggling(), scans)
        assert (v.result, v.shown, v.reason) == ("inconclusive", 0, "a verdict needs 3 fresh scans of the finding's origin, and no other number")
    v = web_checks.judge(poisoning(), [WCVS] * 3)
    assert (v.result, v.reason) == ("inconclusive", "a verdict needs 1 fresh scan of the finding's origin, and no other number")


@pytest.mark.parametrize("finding", [
    {}, {"standards": None}, {"standards": {"type": "web.access_control"}}, {"standards": {"type": ["web.request_smuggling"]}},
    {"standards": {"type": web_checks.SMUGGLING}}, smuggling("lab-canary"), poisoning("lab-canary"), {"standards": {"type": web_checks.SMUGGLING, "check": 1}},
    # A technique's word is no check, and the other way round.
    smuggling("headers"), poisoning("te-cl"), {"standards": {"type": web_checks.SMUGGLING, "technique": "headers"}}])
def test_a_finding_that_names_no_check_or_technique_of_the_table_is_judged_by_nothing(finding):
    v = web_checks.judge(finding, [SMUGGLEX] * 3)
    assert (v.result, v.shown, v.scans) == ("inconclusive", 0, 0)
    assert v.reason == "the finding names no check or technique of the table, so no scan can judge it"


def test_the_words_a_finding_may_name_are_the_parsers_own():
    assert web_checks.KINDS[web_checks.SMUGGLING].words == parse.SMUGGLEX_CHECKS == tuple(r["check"] for r in SMUGGLEX)
    assert {r["technique"] for r in WCVS} <= set(web_checks.KINDS[web_checks.POISONING].words)


def test_the_verdict_carries_the_hash_of_every_number_it_was_judged_by_and_moves_no_other_parts():
    doc = yaml.safe_load((ROOT / web_checks.TABLE_PATH).read_text(encoding="utf-8"))
    body = doc["verification"]
    held = web_checks.table()
    assert held.sha256 == web.table_sha256({"verification": {"version": body["version"], "web_checks": body["web_checks"]}})
    assert web_checks.judge(smuggling(), []).criteria_sha256 == web_checks.judge({}, []).criteria_sha256 == held.sha256
    # The other parts' own pins hold them still (tests/test_verify_scout.py, test_verify_mcp.py and test_verify_ai.py).
    assert held.sha256 != web.table().sha256
    assert (web_checks.scans(web_checks.SMUGGLING), web_checks.scans(web_checks.POISONING)) == (3, 1)
    # Another number of scans is another hash, so no verdict stands under a number it was not judged by.
    other = copy.deepcopy(body["web_checks"])
    other[web_checks.POISONING]["scans"] = 2
    assert web.table_sha256({"verification": {"version": body["version"], "web_checks": other}}) != held.sha256


def _table(change) -> dict:
    doc = yaml.safe_load((ROOT / web_checks.TABLE_PATH).read_text(encoding="utf-8"))
    change(doc["verification"])
    return doc


def _row(key: str, value):
    return lambda body: body["web_checks"][web_checks.SMUGGLING].__setitem__(key, value)


@pytest.mark.parametrize("change", [
    lambda body: body.pop("web_checks"), lambda body: body.__setitem__("web_checks", []),
    lambda body: body["web_checks"].pop(web_checks.POISONING), lambda body: body["web_checks"].__setitem__("web.other", {"scans": 1, "not_reproduced": "never"}),
    _row("scans", 0), _row("scans", 4), _row("scans", True), _row("scans", "3"), _row("scans", 3.0),
    # A word that lets a miss say the hole is gone is refused until a record can prove an answer.
    _row("not_reproduced", "all_answered"), _row("not_reproduced", None), _row("lab-canary", 1),
    lambda body: body["web_checks"][web_checks.SMUGGLING].pop("not_reproduced"),
    lambda body: body["web_checks"].__setitem__(web_checks.SMUGGLING, 3)])
def test_a_table_whose_part_is_wrong_is_refused_when_loaded(tmp_path, change):
    doc = _table(change)
    assert len(web_checks.table_problems(doc)) == 1 and "lab-canary" not in json.dumps(web_checks.table_problems(doc))
    (tmp_path / "catalog").mkdir()
    (tmp_path / web_checks.TABLE_PATH).write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    with pytest.raises(VerifyError, match="web_checks"):
        web_checks.load(tmp_path)


def test_the_checked_in_table_is_sound_for_the_web_check_too():
    doc = _table(lambda body: None)
    assert web_checks.table_problems(doc) == [] and web.table_problems(doc, web.table().kinds) == []
    assert web_checks.load(ROOT) == doc
    assert web_checks.table_problems(None) and web_checks.table_problems({"verification": 1})
