"""The infra judge (verify/infra.py): whether three fresh nuclei calls reproduce an infra finding, and the infra part of
the criteria table it is judged by.

A nuclei call's parse.nuclei_jsonl_v1 records name a template of the image's sets; findings.py makes an
infra finding of one, and knight verify makes three more nuclei calls of its target, port and set. The judge reads
the template and severity of
each call's records alone, never a reply. Each test below failed before: there was no infra judge and no infra
part of the table.
"""

from __future__ import annotations

import copy
import hashlib
import importlib
import inspect
import pkgutil
import re
from pathlib import Path

import pytest
import yaml

from knight import nuclei_list, nuclei_rows, parse, tools, verify
from knight.verify import VerifyError, infra, web

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "nuclei"
TEMPLATE = "CVE-2021-43798"


def finding(template: str = TEMPLATE, severity: str | None = None) -> dict:
    """An infra finding of one template, in the standards shape findings.py writes, found by the first set that holds it."""
    held = parse.NUCLEI_CLAIMS[template][0] if severity is None else severity
    profile = next(name for name, templates in parse.NUCLEI_TEMPLATES.items() if template in templates)
    return {"lane": "infra", "found_by": {"profile": profile}, "standards": {"type": infra.TYPE, "template": template, "severity": held}}


def match(template: str = TEMPLATE, severity: str | None = None) -> dict:
    """One record as parse.nuclei_jsonl_v1 writes it for a match of the template."""
    said, cves, cwes = parse.NUCLEI_CLAIMS[template]
    return {"template": template, "severity": said if severity is None else severity, "cve": list(cves), "cwe": list(cwes),
            "matched_sha256": "a" * 64, "command_sha256": "b" * 64, "basis": {"record": "derived"}, "answers": None}


def recorded(name: str) -> list[dict]:
    """The records parse.nuclei_jsonl_v1 makes of one recorded nuclei output (tests/fixtures/nuclei/README.md)."""
    return parse.nuclei_jsonl_v1((FIXTURES / name).read_bytes())


@pytest.mark.parametrize("fixture,template,lines", [("detect-ollama.jsonl", "knight-agent-ollama", 2),
                                                     ("detect-flowise.jsonl", "knight-agent-flowise", 4)])
def test_a_real_unchanged_service_whose_template_matches_on_several_requests_reproduces(fixture, template, lines):
    # nuclei prints one line for each request of a template that matches, so a real, unchanged Ollama
    # names its template twice in every run and Flowise four times; a run is counted once, never refused for it.
    records = recorded(fixture)
    assert [r["template"] for r in records].count(template) == lines
    v = infra.judge(finding(template), [recorded(fixture), recorded(fixture), recorded(fixture)], same_address=True)
    assert (v.result, v.named, v.reason) == ("reproduced", 3, infra.REPRODUCED)


def test_three_matching_calls_reproduce_the_finding():
    v = infra.judge(finding(), [[match()], [match()], [match()]], same_address=True)
    assert (v.result, v.named, v.reason) == ("reproduced", 3, infra.REPRODUCED)
    # Three from another machine verify too, and the verdict says that it was another.
    v = infra.judge(finding(), [[match()], [match()], [match()]])
    assert (v.result, v.named, v.reason) == ("reproduced", 3, infra.MOVED)


def test_three_parsed_calls_with_no_match_are_inconclusive_and_never_drop_it():
    # An empty output cannot tell a fixed service from one that was down, so none of three is
    # never a drop until the record can say the target answered.
    other = match("grafana-detect")
    for calls in ([[], [other], []], [[], [], []], [recorded("detect-none.jsonl")] * 3):
        v = infra.judge(finding(), calls)
        assert (v.result, v.named, v.reason) == ("inconclusive", 0, infra.UNANSWERED), calls
    assert all(infra.judge(finding(), c).result != "not_reproduced" for c in ([[]] * 3, [[match()]] * 3, [[match()], [], []]))


@pytest.mark.parametrize("calls", [[[match()], [], []], [[match()], [match()], []], [[], [], [match()]]])
def test_one_or_two_of_three_is_inconclusive_never_dropped(calls):
    # A match that needs a condition a fresh call cannot meet again reads one of three, never a drop.
    v = infra.judge(finding(), calls)
    assert v.result == "inconclusive" and v.reason == infra.SOME and v.named == sum(len(c) for c in calls)


@pytest.mark.parametrize("calls", [[None, [match()], [match()]], [[match()], None, None], [None, None, None]])
def test_a_failed_or_refused_call_is_inconclusive(calls):
    v = infra.judge(finding(), calls)
    assert (v.result, v.reason) == ("inconclusive", infra.FAILED)


@pytest.mark.parametrize("calls", [[], [[match()]], [[match()], [match()]], [[match()]] * 4])
def test_a_verdict_rests_on_exactly_three_calls(calls):
    assert (infra.judge(finding(), calls).result, infra.judge(finding(), calls).reason) == ("inconclusive", infra.COUNT)


def test_a_changed_severity_is_inconclusive():
    # A second wall: the parser refuses a record whose severity is not its template's own, so only a
    # record no parser made reaches this; it is kept so the judge does not rest on the parser alone.
    v = infra.judge(finding(), [[match()], [match(severity="critical")], [match()]])
    assert (v.result, v.reason) == ("inconclusive", infra.SEVERITY)


def test_a_template_named_several_times_in_one_call_counts_that_call_once():
    # Turned round: several records of the template in one run are one run that names it.
    v = infra.judge(finding(), [[match()], [match(), match(), match()], [match()]])
    assert (v.result, v.named) == ("reproduced", 3)
    v = infra.judge(finding(), [[match(), match()], [], []])
    assert (v.result, v.named, v.reason) == ("inconclusive", 1, infra.SOME)


@pytest.mark.parametrize("bad", ["text", {"template": TEMPLATE}, [1], [[match()]]])
def test_records_out_of_shape_are_inconclusive(bad):
    v = infra.judge(finding(), [[match()], bad, [match()]])
    assert (v.result, v.reason) == ("inconclusive", infra.SHAPE)


@pytest.mark.parametrize("f", [
    {"lane": "infra"},
    {"standards": {"type": "scout.exposed_agent_platform", "template": TEMPLATE, "severity": "high"}},
    {"standards": {"type": infra.TYPE, "template": "knight-not-a-template", "severity": "high"}},
    {"standards": {"type": infra.TYPE, "template": TEMPLATE, "severity": "critical"}},
])
def test_a_finding_of_no_template_of_the_table_or_another_severity_is_not_judged(f):
    v = infra.judge(f, [[match()], [match()], [match()]])
    assert (v.result, v.reason) == ("inconclusive", infra.UNJUDGED)


def test_the_verdict_names_the_tools_word_never_observed():
    # The basis is read from the parser on a recorded output, not from a word this test wrote (the read's note).
    (said,) = {r["basis"]["record"] for r in recorded("kev-verify-grafana.jsonl")}
    assert said == infra.BASIS == "derived"
    for calls in ([recorded("kev-verify-grafana.jsonl")] * 3, [[]] * 3, [[match()], [], []], [None] * 3):
        assert infra.judge(finding(), calls).basis == said


def test_every_other_judge_still_loads_its_table_beside_the_infra_part():
    # verify/web.py keeps a closed list of the table's parts; without infra on it, web.table() raised,
    # so no web finding could be verified, and check_repo failed the same check. Every judge that keeps a table is found
    # in the package, so one added later is asked too (two of five were loaded before).
    assert web.table_problems(yaml.safe_load((ROOT / web.TABLE_PATH).read_text()), web.table().kinds) == []
    judges = {m.name: importlib.import_module(f"knight.verify.{m.name}") for m in pkgutil.iter_modules(verify.__path__)}
    tables = {name: judge.table() for name, judge in judges.items() if callable(getattr(judge, "table", None))}
    assert {"ai", "infra", "mcp", "mcp_fuzz", "scout", "web"} <= set(tables)
    # mcp_fuzz hashes each of its rows; every other judge hashes its part whole.
    hashes = {name: held.sha256 if hasattr(held, "sha256") else tuple(held.sha256s.values()) for name, held in tables.items()}
    assert all(hashes.values())
    # The infra part's hash is its own: it is no other judge's.
    assert [name for name, digest in hashes.items() if digest == hashes["infra"]] == ["infra"]


def test_the_table_holds_one_row_for_each_set_a_call_can_run():
    rows = infra.table().rows
    assert set(rows) == set(infra.SETS) and infra.SETS == ("detect", "default-logins", "file-read", "kev-verify", "services") and set(rows) == set(nuclei_list.sets())
    assert all(row == infra.RULE for row in rows.values())
    # A set of an older list alone would be known and have no row, since nothing judges it. There is none yet.
    assert set(parse.NUCLEI_TEMPLATES) - set(rows) == set(parse.NUCLEI_GONE) == set()


def test_the_verdict_hashes_the_criteria():
    want = web.table_sha256({"verification": {"version": yaml.safe_load((ROOT / web.TABLE_PATH).read_text())["verification"]["version"],
                                              "infra": infra.table().rows, "answers": sorted(infra.ANSWERS), "drops": list(infra.DROPS),
                                              "droppable": sorted(parse.NUCLEI_TEMPLATES["detect"]), "severities": {t: said[0] for t, said in sorted(parse.NUCLEI_CLAIMS.items())},
                                              "reasons": list(infra.REASONS), "judge": infra.JUDGE,
                                              "list": hashlib.sha256(nuclei_rows.ROWS.encode()).hexdigest()}})
    assert infra.judge(finding(), [[match()]] * 3).criteria_sha256 == infra.table().sha256 == want


def test_a_table_with_a_row_missing_or_a_rule_changed_is_refused(tmp_path):
    doc = yaml.safe_load((ROOT / web.TABLE_PATH).read_text())
    (tmp_path / "catalog").mkdir()
    # The control: the same table written out the same way, with nothing changed, loads.
    (tmp_path / web.TABLE_PATH).write_text(yaml.safe_dump(doc))
    assert infra.load(tmp_path) == doc
    for edit in ("missing", "changed", "extra"):
        bad = copy.deepcopy(doc)
        part = bad["verification"]["infra"]
        if edit == "missing":
            part.pop("file-read")
        elif edit == "changed":
            part["file-read"] = {"same": ["template"], "calls": 1}
        else:
            part["knight-extra"] = dict(infra.RULE)
        (tmp_path / web.TABLE_PATH).write_text(yaml.safe_dump(bad))
        with pytest.raises(VerifyError, match="infra"):
            infra.load(tmp_path)


# A drop needs every request of all three runs answered plainly: the wrapper counts the statuses of a run together, so nobody can say
# which template a refusal met.
def answered(counts) -> dict:
    """The one summary record of a run whose answers bore `counts`, status by status."""
    return {"template": None, "matcher": None, "severity": None, "cve": [], "cwe": [], "matched_sha256": None, "command_sha256": None,
            "basis": {"record": "derived"}, "answers": counts}


WHOLE = {"same_address": True, "whole": True}
GRAFANA = "grafana-detect"


def test_none_of_three_drops_a_scan_finding_when_every_request_was_answered_in_each_run():
    run = [answered({"200": 1, "404": 15})]
    for name in infra.SETS:
        for template in list(nuclei_list.sets()[name])[:3]:
            v = infra.judge(finding(template), [run, run, run], **WHOLE)
            # A match of an exploit class set is the proof itself, and no status undoes it.
            want = ("not_reproduced", infra.GONE) if name == "detect" else ("inconclusive", infra.PROOF)
            assert (v.result, v.reason, v.named, v.basis) == (*want, 0, "derived"), template


def test_the_set_that_found_it_says_whether_a_finding_may_be_dropped():
    """A template can stand in two sets. What matters is whose match it was, so a finding of a signed set stays when the scan holds its template too."""
    run = [answered({"404": 16})]
    f = finding(GRAFANA)
    assert infra.judge(f, [run] * 3, **WHOLE).result == "not_reproduced"
    for other in ({"profile": "file-read"}, {"profile": None}, {}, None):
        assert infra.judge({**f, "found_by": other}, [run] * 3, **WHOLE).reason == infra.PROOF, other


def test_no_run_is_taken_for_whole_unless_the_caller_says_so():
    """The records show what was answered and not what was never asked: a run that ended early, or lost a request, holds plain answers too."""
    run = [answered({"404": 16})]
    for given in ({"same_address": True}, {"same_address": True, "whole": False}):
        v = infra.judge(finding(GRAFANA), [run] * 3, **given)
        assert (v.result, v.named, v.reason) == ("inconclusive", 0, infra.UNANSWERED)
    # A match is a match, whole run or not.
    assert infra.judge(finding(GRAFANA), [[match(GRAFANA)]] * 3, same_address=True).result == "reproduced"


@pytest.mark.parametrize(("severity", "pick"), [("critical", "critical"), ("high", "high"), ("medium", "medium"), ("low", "low"), ("info", "all"), ("unknown", "all")])
def test_a_whole_call_runs_the_template_and_nothing_the_first_call_did_not(severity, pick):
    """The call that found a template ran a pick that holds it, so one of its own severity and up is a part of that pick."""
    template = next(id_ for id_, held in nuclei_list.sets()["detect"].items() if held.severity == severity)
    assert infra.pick(finding(template)) == pick and template in nuclei_list.picked("detect", pick)
    for checks in nuclei_list.CHECKS:
        found = nuclei_list.picked("detect", checks)
        assert template not in found or set(nuclei_list.picked("detect", pick)) <= set(found), checks


def test_a_fresh_call_for_a_service_asks_the_one_pick_its_profile_takes():
    """The checks of a port have no severer pick, and the profile refuses any other word."""
    for template, held in list(nuclei_list.sets()["services"].items())[:40]:
        assert infra.pick({**finding(template), "found_by": {"profile": "services"}}) == "all", held.severity


def test_the_first_fresh_calls_ask_for_the_matched_templates_and_no_other():
    found = [finding(TEMPLATE), finding(GRAFANA), finding(TEMPLATE)]
    assert infra.matched(found) == ",".join(sorted({TEMPLATE, GRAFANA})) and infra.matched([finding(GRAFANA)]) == GRAFANA
    for name in (name for name in infra.SETS if name != "services"):
        held = [{**finding(template), "found_by": {"profile": name}} for template in nuclei_list.sets()[name]]
        assert set(nuclei_list.picked(name, infra.matched(held))) == set(nuclei_list.sets()[name]), name
    # More matches than one argument carries are asked by the widest pick of theirs, which holds them all, and never by half a list.
    many = [{**finding(template), "found_by": {"profile": "detect"}} for template in nuclei_list.sets()["detect"]]
    assert infra.matched(many) == "all" and nuclei_list.by_id(infra.matched(many[:3000]))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(nuclei_list, "MAX_IDS", 10)
        severe = [f for f in many if f["standards"]["severity"] in ("medium", "critical")]
        assert infra.matched(severe) == "medium" and {f["standards"]["template"] for f in severe} <= set(nuclei_list.picked("detect", "medium"))
    talk = {**finding(next(iter(nuclei_list.sets()["services"]))), "found_by": {"profile": "services"}}
    assert infra.matched([talk]) == "all"


def test_small_calls_may_confirm_a_finding_and_never_drop_one():
    """Failed before: three calls that had asked one template, each answered with one plain 200, read as the platform gone. A site that gives every
    stranger one friendly page answers so."""
    for counts in ({"200": 1}, {"404": 1}, {"302": 1}, {"403": 1}, None):
        v = infra.judge(finding(GRAFANA), [[answered(counts)]] * 3, **WHOLE, small=True)
        assert (v.result, v.named, v.reason) == ("inconclusive", 0, infra.SMALL), counts
    for given in ({}, {"same_address": True}, {"whole": True}):
        assert infra.judge(finding(GRAFANA), [[answered({"404": 1})]] * 3, **given, small=True).result == "inconclusive"
    assert infra.judge(finding(GRAFANA), [[match(GRAFANA)]] * 3, **WHOLE, small=True).result == "reproduced"
    assert infra.judge(finding(GRAFANA), [[match(GRAFANA)], [match(GRAFANA)], [answered({"404": 1})]], **WHOLE, small=True).reason == infra.SOME
    # Only a set whole calls could drop: elsewhere they would ask much and settle nothing more.
    for name in set(infra.SETS) - set(infra.DROPS):
        assert infra.judge({**finding(GRAFANA), "found_by": {"profile": name}}, [[answered({"404": 1})]] * 3, **WHOLE, small=True).reason == infra.PROOF, name
    assert len(infra.SMALL) <= 512


def test_only_the_sets_that_need_no_signature_may_be_dropped_by_three_plain_answers():
    """A password file read once lies in evidence, and three later 404s would have dropped the finding beside it."""
    row = tools.catalog()["nuclei"]["profiles"]
    # A service answers with no status, so nobody can say that it answered plainly, and nothing of that set is dropped either.
    assert {name for name, said in row.items() if said != "exploit"} == {"detect", "services"} and set(infra.DROPS) == {"detect"}


def test_three_plain_answers_from_another_address_never_drop_it():
    """One name leads to two machines, or to one with a filter on one side. Unless the caller says that each fresh call
    reached the address the finding was last seen at, none of three says nothing of it."""
    run = [answered({"404": 2})]
    for given in ({}, {"same_address": False}):
        v = infra.judge(finding(GRAFANA), [run] * 3, whole=True, **given)
        assert (v.result, v.named, v.reason) == ("inconclusive", 0, infra.ELSEWHERE)
    # Three matches show the hole wherever the name leads now.
    assert infra.judge(finding(GRAFANA), [[match(GRAFANA)]] * 3).result == "reproduced"


@pytest.mark.parametrize("counts", [
    None, {}, {"404": 0}, {"404": "2"}, {"40": 2}, "404",                                    # not known, or off the parser's shape
    *({"404": 1, status: 1} for status in ("401", "403", "407", "429", "500", "502", "503", "599")),   # a block
    *({"404": 1, status: 1} for status in ("301", "302", "307", "400", "406", "418", "451", "101")),   # no answer to the question
    {"403": 2}, {"302": 2},
])
def test_one_block_or_one_redirect_among_all_the_answers_of_a_run_is_never_a_drop(counts):
    good, bad = [answered({"404": 2})], [answered(counts)]
    assert infra.judge(finding(GRAFANA), [good, good, good], **WHOLE).result == "not_reproduced"
    for calls in ([bad, good, good], [good, bad, good], [good, good, bad], [bad, bad, bad]):
        v = infra.judge(finding(GRAFANA), calls, **WHOLE)
        assert (v.result, v.named, v.reason) == ("inconclusive", 0, infra.UNANSWERED), calls


def test_a_run_with_no_summary_never_drops_it():
    good = [answered({"404": 16})]
    assert infra.judge(finding(GRAFANA), [good, good, []], **WHOLE).reason == infra.UNANSWERED


def test_a_summary_is_no_match_and_two_in_one_run_judge_nothing():
    good = answered({"404": 1300})
    assert infra.judge(finding(), [[match(), good], [good, match()], [match(), answered(None)]]).result == "reproduced"
    assert infra.judge(finding(), [[match(), good], [good], [good]]).reason == infra.SOME
    v = infra.judge(finding(), [[good], [good, good], [good]])
    assert (v.result, v.reason) == ("inconclusive", infra.SUMMARIES)


def test_a_reason_that_leaves_a_finding_to_a_person_says_that_a_rejection_is_for_good():
    # A verdict's drop came back with the next match; what a person rejects does not.
    assert "a person closes it" not in infra.PROOF and "no later call brings back a finding a person rejected" in infra.PROOF
    assert len(infra.PROOF) <= 512


def test_limitations_says_what_the_infra_judge_cannot_close():
    lines = (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
    (row,) = [line for line in lines if line.startswith("| An infra finding is dropped only when the target answered nuclei's own requests |")]
    for phrase in ("`knight verify` makes three fresh nuclei calls for an infra finding", "in all three fresh nuclei calls", "a first request after a restart", "stays a candidate",
                   "no later call brings back a finding a person rejected", "401, 403, 407, 429", "a front page with 200", "is never dropped by itself", "the address the finding was last seen at",
                   "no run there has yet dropped a finding", "Those small calls never drop a finding", "three whole calls follow", "confirmed by a refusal, whoever gave it"):
        assert phrase in row, phrase
    assert row.count(" | ") == 2


# The report prints the statuses of a call's record (report._refusals), the one thing in it a target chooses. The parser holds each to
# three digits; the reader holds them again, so a record no parser made gives no text to a report. Failed before: "5<b>" was printed.
@pytest.mark.parametrize("answers", [{"5<b>": 2}, {"503 | [x](http://192.0.2.1)": 2}, {"50": 2}, {"5033": 2}, {"\u0665\u0660\u0663": 2}, {"403": "2"}, {"403": True}, {"403": -1}, "403", ["403"]],
                         ids=["markup", "a-link", "two-digits", "four-digits", "other-digits", "text-count", "bool-count", "negative", "text", "list"])
def test_a_count_no_parser_made_gives_the_report_nothing_to_print(answers):
    assert infra.not_plain({"answers": answers}, "detect") is None
    assert infra.not_plain({"answers": {"404": 4, "503": 2}}, "detect").refused == {"503": 2}


@pytest.mark.parametrize(("count", "name", "want"), [
    ({"answers": {"200": 1, "404": 9}}, "detect", ({}, 0, 10, False)), ({"answers": {"302": 1, "404": 9}}, "detect", ({}, 0, 10, True)),
    ({"answers": {"404": 9}, "unnamed": 2}, "detect", ({}, 0, 11, True)), ({"answers": {"401": 3, "503": 1}}, "file-read", ({"401": 3, "503": 1}, 0, 4, False)),
    ({"answers": {"401": 48, "403": 1}}, "default-logins", ({"403": 1}, 48, 49, False)),
    ({"answers": {"404": 9}}, "dast", None), ({"asked": 14, "unanswered": 0}, "detect", None), (None, "detect", None), ({"answers": {"404": 9}, "unnamed": True}, "detect", None),
], ids=["plain", "redirect", "no-status", "refused", "a-sign-in-turned-away", "no-such-set", "an-older-count", "no-count", "an-odd-count"])
def test_what_a_runs_count_says_of_its_answers(count, name, want):
    got = infra.not_plain(count, name)
    assert got == (None if want is None else infra.NotPlain(*want))


def test_an_older_record_says_its_answers_by_template_and_reads_the_same():
    """A record of the first wrapper: its count names no status, and its summary holds each template's."""
    count = {"asked": 14, "unanswered": 0}
    said = {"grafana-detect": {"200": 1, "404": 1}, "knight-agent-flowise": {"403": 3}, "knight-agent-n8n": {"302": 2}}
    assert infra.not_plain(count, "detect", [answered(said)]) == infra.NotPlain({"403": 3}, 0, 7, True)
    assert infra.not_plain(count, "detect", [answered({"grafana-detect": {"404": 2}})]) == infra.NotPlain({}, 0, 2, False)
    for records in (None, [], [answered({**said, "knight-agent-ollama": None})], [answered({"grafana-detect": {"5<b>": 2}})], [answered(said), answered(said)], [match()]):
        assert infra.not_plain(count, "detect", records) is None
    # A record that names its statuses is read by them alone.
    assert infra.not_plain({**count, "answers": {"404": 9}}, "detect", [answered(said)]) == infra.NotPlain({}, 0, 9, False)


def test_the_table_hash_covers_how_many_requests_a_template_sends_and_its_ports(monkeypatch):
    """Failed before: a list update that changed one template's count of requests, no id and no severity, left the hash as it was. An honest older drop
    was then judged again by the new list, read as forged, and stopped every reader of the engagement's findings."""
    before, rows = infra.table().sha256, nuclei_rows.ROWS.splitlines()
    web_row = next(n for n, line in enumerate(rows) if line.startswith("detect\t") and line.split("\t")[7].isdigit())
    service_row = next(n for n, line in enumerate(rows) if line.startswith("services\t") and line.split("\t")[-1].isdigit())
    for row, cell in ((web_row, 7), (service_row, -1)):
        cells = rows[row].split("\t")
        cells[cell] = str(int(cells[cell]) + 1)
        with monkeypatch.context() as patch:
            patch.setattr(nuclei_rows, "ROWS", "\n".join([*rows[:row], "\t".join(cells), *rows[row + 1:]]) + "\n")
            infra.table.cache_clear()
            assert infra.table().sha256 != before, cells
        infra.table.cache_clear()
    assert infra.table().sha256 == before


def test_the_table_hash_covers_every_reason_the_judge_gives_and_its_own_number(monkeypatch):
    # Piece 4. Failed before: a word of a reason could change under an unmoved hash, and each older verdict read as forged.
    asked = [getattr(infra, name, None) for name in re.findall(r"\b[A-Z][A-Z0-9_]+\b", inspect.getsource(infra.judge)) if name != "RULE"]
    words = {text for held in asked for text in (held.values() if isinstance(held, dict) else [held]) if isinstance(text, str) and " " in text}
    assert words and words <= set(infra.REASONS)
    before = infra.table().sha256
    for name, value in (("REASONS", (*infra.REASONS[:-1], infra.REASONS[-1] + ".")), ("JUDGE", infra.JUDGE + 1)):
        with monkeypatch.context() as patch:
            patch.setattr(infra, name, value)
            infra.table.cache_clear()
            assert infra.table().sha256 != before, name
        infra.table.cache_clear()
    assert infra.table().sha256 == before


# Piece 4: the judge's answers over fixed cases, by its number. Whoever changes an answer adds a row under the next number
# and raises JUDGE; a row that stands is never edited, since verdicts under its hash are in chains already.
def judged_cases():
    plain = answered({"404": 16})
    return {"three matches": (finding(), [[match()]] * 3, WHOLE), "three elsewhere": (finding(), [[match()]] * 3, {"whole": True}),
            "gone": (finding(GRAFANA), [[plain]] * 3, WHOLE), "gone elsewhere": (finding(GRAFANA), [[plain]] * 3, {"whole": True}), "the proof": (finding(), [[plain]] * 3, WHOLE),
            "not whole": (finding(GRAFANA), [[plain]] * 3, {"same_address": True}),
            "no answer": (finding(GRAFANA), [[]] * 3, WHOLE), "one of three": (finding(), [[match()], [plain], [plain]], WHOLE), "a failed call": (finding(), [[match()], [match()], None], WHOLE),
            "two calls": (finding(), [[match()]] * 2, WHOLE), "no records": (finding(), [["x"]] * 3, WHOLE), "two summaries": (finding(), [[plain, plain]] * 3, WHOLE),
            "another severity": (finding(), [[match(severity="low")]] * 3, WHOLE), "no template": (finding(severity="low"), [[match()]] * 3, WHOLE),
            "small and gone": (finding(GRAFANA), [[plain]] * 3, {**WHOLE, "small": True}), "small and there": (finding(GRAFANA), [[match(GRAFANA)]] * 3, {**WHOLE, "small": True})}


# Number 1 judged by a count for each template and never left Knight's own tests; its answers went with that count.
ANSWERED = {2: {"three matches": ("reproduced", 3, infra.REPRODUCED), "three elsewhere": ("reproduced", 3, infra.MOVED), "gone": ("not_reproduced", 0, infra.GONE),
                "gone elsewhere": ("inconclusive", 0, infra.ELSEWHERE), "the proof": ("inconclusive", 0, infra.PROOF), "no answer": ("inconclusive", 0, infra.UNANSWERED), "not whole": ("inconclusive", 0, infra.UNANSWERED),
                "one of three": ("inconclusive", 1, infra.SOME), "a failed call": ("inconclusive", None, infra.FAILED), "two calls": ("inconclusive", None, infra.COUNT),
                "no records": ("inconclusive", None, infra.SHAPE), "two summaries": ("inconclusive", None, infra.SUMMARIES),
                "another severity": ("inconclusive", None, infra.SEVERITY), "no template": ("inconclusive", None, infra.UNJUDGED)}}
# Number 3 knows calls for the matched templates alone, and answers all else as 2 did.
ANSWERED[3] = ANSWERED[2] | {"small and gone": ("inconclusive", 0, infra.SMALL), "small and there": ("reproduced", 3, infra.REPRODUCED)}


def test_the_judges_answers_are_the_ones_its_number_stands_for():
    got = {name: infra.judge(f, calls, **given) for name, (f, calls, given) in judged_cases().items()}
    assert {name: (v.result, v.named, v.reason) for name, v in got.items()} == ANSWERED[infra.JUDGE]


# The template ids the versions of Knight shipped that held each template in a file of its own, by its set. None is ever taken out
# or moved: an older run record may name it, and a reader that does not know it stops the whole engagement.
SHIPPED = {"detect": ("grafana-detect", "knight-agent-flowise", "knight-agent-langflow", "knight-agent-mcp-endpoint", "knight-agent-mcp-inspector", "knight-agent-n8n",
                      "knight-agent-ollama"),
           "default-logins": ("grafana-default-login",), "kev-verify": ("CVE-2021-43798",)}


def test_every_template_ever_shipped_is_still_known_in_its_set():
    assert all(set(held) <= set(parse.NUCLEI_TEMPLATES[name]) for name, held in SHIPPED.items())
    # kev-verify's one template stands in file-read too, and says the same of itself in both. Nothing is retired yet.
    assert parse.NUCLEI_RETIRED == frozenset() and nuclei_list.sets()["kev-verify"]["CVE-2021-43798"] == nuclei_list.sets()["file-read"]["CVE-2021-43798"]
    assert parse.NUCLEI_TEMPLATES["kev-verify"]["CVE-2021-43798"] == parse.NUCLEI_TEMPLATES["file-read"]["CVE-2021-43798"] == parse.NUCLEI_CLAIMS["CVE-2021-43798"]
