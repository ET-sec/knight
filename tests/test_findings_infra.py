"""The infrastructure lane's findings: what a nuclei call's record becomes, and what knight verify does with it.

In the shape all four of M6's finding lanes share. A template of the
image's sets that matched at one origin is one finding. It holds the words the template says of itself and nothing the
target wrote. Every record here is the parser's own reading of a recorded nuclei output (tests/fixtures/nuclei), so a finding
is never built from a shape this file made up.

Acronyms: Common Vulnerabilities and Exposures (CVE), Common Weakness Enumeration (CWE).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import fakebackend
import sealed
from knight import audit, cli, findings, nuclei_list, parse, records, run, schema, verifier
from knight.verify import infra
from opabin import needs_opa
from test_run import verified  # noqa: F401 - a fixture

ENGAGEMENT, TARGET, ADDRESS = "lab-001", "juice-shop.lab.test", "172.18.0.2"
FIXTURES = Path(__file__).parent / "fixtures" / "nuclei"
# Each recorded match, the set that finds it and its template.
RECORDED = {"detect-ollama": ("detect", "knight-agent-ollama"), "detect-flowise": ("detect", "knight-agent-flowise"), "detect-grafana": ("detect", "grafana-detect"),
            "default-logins-grafana": ("default-logins", "grafana-default-login"), "kev-verify-grafana": ("kev-verify", "CVE-2021-43798")}


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def recorded(name: str) -> list[dict[str, Any]]:
    return parse.nuclei_jsonl_v1((FIXTURES / f"{name}.jsonl").read_bytes())


def summary(status: str | None = "404", **more: int) -> dict[str, Any]:
    """The run's one summary record: 16 answers with `status`, or none known for None, and `more` by their status, such as s403=1."""
    answers = None if status is None else {status: 16} | {code.removeprefix("s"): n for code, n in more.items()}
    return {"template": None, "matcher": None, "severity": None, "cve": [], "cwe": [], "matched_sha256": None, "command_sha256": None, "basis": {"record": "derived"},
            "answers": answers}


def count(profile: str, checks: str = "all", **change: Any) -> dict[str, Any]:
    """The count of a run that came to every template of its pick and lost no request, but for `change`."""
    picks = nuclei_list.picked(profile, checks)
    return {"asked": nuclei_list.requests(picks), "unanswered": 0, "picked": len(picks), "reached": len(picks), "lost": 0, "short": 0, "over": False,
            "stopped": None, "firewall": False} | change


def nuclei(run_id: str, matches: list[dict[str, Any]] | None, profile: str = "detect", port: int = 3000, status: str = "done", target: str = TARGET,
           address: str | None = ADDRESS, checks: str | None = None, **change: Any) -> dict[str, Any]:
    """One nuclei call's record and call entry, as the run loop writes them; the entry. `change` is of its count of requests."""
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "infra", "tool": "nuclei", "profile": profile, "target": target,
            "inputs": {"scheme": "http", "port": port, **({"checks": checks} if checks else {})}, "resolved_address": address}
    if address is not None and ":" in address and ":" not in target:
        call["address_family"] = 6
    evidence = run.store_evidence(ENGAGEMENT, f"nuclei {run_id}".encode())
    run.write_record(run.Result(status, call, evidence_sha256=evidence, nuclei_matches=matches),
                     {"origin": {"scheme": "http", "port": port}, "nuclei_requests": count(profile, checks or "all", **change)})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def only() -> dict[str, Any]:
    (f,) = findings.collect(ENGAGEMENT)
    return f


# --- A match becomes a candidate. Each test failed before: no lane read nuclei_matches ---------------------------


def test_the_schema_holds_a_match_of_a_web_address_and_one_of_a_service_each_to_its_own_way() -> None:
    """Failed before: the schema asked for http or https of every lane but capture, so one match of a mail, file or database server stopped every
    reader of the engagement's findings."""
    nuclei("n1", recorded("detect-grafana"))
    web = only()
    talk = findings.candidate_infra(ENGAGEMENT, {"lane": "infra", "tool": "nuclei", "profile": "services", "target": TARGET}, "ftp-detect", web["sources"][0],
                                    {"scheme": "tcp", "port": 21})
    assert (talk["location"]["url"], talk["location"]["method"], web["location"]["method"]) == (f"tcp://{TARGET}:21", "OTHER", "GET")

    def wrong(f: dict[str, Any], **change: Any) -> list[str]:
        rules, out = findings.finding_schema(), []
        schema.validate({**f, "location": {**f["location"], **change}}, rules, rules, "finding", out)
        return out

    assert wrong(web) == wrong(talk) == []
    for change in ({"url": f"tcp://{TARGET}:3000"}, {"scheme": "tcp"}, {"method": "OTHER"}, {"port": None}):
        assert wrong(web, **change), change
    for change in ({"url": f"http://{TARGET}:21/"}, {"scheme": "http"}, {"method": "GET"}, {"port": None}):
        assert wrong(talk, **change), change


def test_every_check_of_a_service_makes_a_finding_that_validates() -> None:
    """The whole set, not one of it: each is a kind of match a person can meet."""
    nuclei("n1", recorded("detect-grafana"))
    source, call = only()["sources"][0], {"engagement": ENGAGEMENT, "lane": "infra", "tool": "nuclei", "profile": "services", "target": TARGET}
    names = parse.NUCLEI_TEMPLATES["services"]
    wrong = {name: said for name in names if (said := findings.problems(findings.candidate_infra(ENGAGEMENT, call, name, source, {"scheme": "tcp", "port": 21})))}
    assert wrong == {} and len(names) > 200


@pytest.mark.parametrize("name", RECORDED)
def test_a_recorded_match_becomes_one_candidate_that_validates_and_that_the_judge_can_name(name: str) -> None:
    profile, template = RECORDED[name]
    entry = nuclei("n1", recorded(name), profile)
    f = only()
    severity, cve, cwe = parse.NUCLEI_CLAIMS[template]
    assert (f["lane"], f["status"], f["basis"]) == ("infra", "candidate", "derived")
    assert f["standards"] == {"type": "infra.nuclei_match", "template": template, "severity": severity, "cve": list(cve), "cwe": list(cwe)}
    assert f["severity"] == {"scale": "nuclei", "level": severity}
    assert f["title"] == f"nuclei's template {template} matched at this origin"
    assert f["location"] == {"url": f"http://{TARGET}:3000/", "scheme": "http", "host": TARGET, "port": 3000, "path": "/", "path_truncated": False, "method": "GET", "param": None}
    assert f["found_by"] == {"lane": "infra", "tool": "nuclei", "profile": profile, "parser": "nuclei_jsonl_v1"}
    assert [s["chain_seq"] for s in f["sources"]] == [entry["seq"]] and (f["reproduce"], f["verification"]) == ({}, None)
    assert findings.problems(f) == []
    # A finding the judge cannot name would read inconclusive for ever, and nobody would be told.
    assert infra.judge(f, [recorded(name)] * 3).result == "reproduced"


def test_a_match_becomes_the_same_finding_however_often_it_is_seen_and_another_port_is_another() -> None:
    first, second = nuclei("n1", recorded("detect-ollama")), nuclei("n2", recorded("detect-ollama"))
    f = only()
    assert [s["chain_seq"] for s in f["sources"]] == [first["seq"], second["seq"]]
    nuclei("n3", recorded("detect-ollama"), port=8080)
    other = next(g for g in findings.collect(ENGAGEMENT) if g["id"] != f["id"])
    assert other["location"]["port"] == 8080 and other["standards"] == f["standards"]


def test_an_infra_id_hashes_its_lane_and_every_part_of_its_place() -> None:
    parts = (ENGAGEMENT, TARGET, "http", 3000, "grafana-detect")
    others = [("lab-002", *parts[1:]), (parts[0], "x.lab.test", *parts[2:]), (*parts[:2], "https", *parts[3:]), (*parts[:3], 3001, parts[4]), (*parts[:4], "knight-agent-ollama")]
    ids = {findings.infra_finding_id(*p) for p in (parts, *others)}
    assert len(ids) == 6 and findings.infra_finding_id(*parts) == findings.infra_finding_id(*parts)
    assert findings.infra_finding_id(*parts) != findings.scout_finding_id(*parts)


def test_a_call_that_failed_or_matched_nothing_makes_no_candidate() -> None:
    nuclei("n1", [summary()])
    nuclei("n2", [])
    nuclei("n3", None)
    # nuclei_filed keeps a match of a call it files as failed; the call's own reason says to run it again.
    nuclei("n4", recorded("detect-ollama"), status="failed")
    assert findings.collect(ENGAGEMENT) == []


def test_no_field_of_an_infra_finding_holds_a_hash_of_its_record_or_a_word_of_the_target() -> None:
    match = recorded("default-logins-grafana")
    nuclei("n1", match, "default-logins")
    text = json.dumps(only())
    hashes = [m[k] for m in match for k in ("matched_sha256", "command_sha256") if m[k] is not None]
    assert hashes and not [h for h in hashes if h in text]
    assert "matched" not in json.dumps(sorted(only()["standards"])) and "/login" not in text


@pytest.mark.parametrize(("change", "words"), [
    (lambda r: r.update(template="CVE-2021-43798"), "outside the set its call ran"),
    (lambda r: r.update(template="knight-agent-none"), "outside the set its call ran"),
    (lambda r: r.update(template=["knight-agent-ollama"]), None),
], ids=["another set", "no template", "a list"])
def test_a_record_that_names_a_template_its_call_never_ran_stops_the_listing(change: Any, words: str | None) -> None:
    held = recorded("detect-ollama")
    change(held[0])
    nuclei("n1", held)
    with pytest.raises((findings.FindingError, TypeError), match=words):
        findings.collect(ENGAGEMENT)


def verified_by_hand(f: dict[str, Any], named: int = 3, result: str = "reproduced", status: str = "verified") -> dict[str, Any]:
    """`f` as a verdict on three fresh calls would leave it, for the document's own rules."""
    calls = [{"chain_seq": 100 + n, "run_id": "v1", "evidence_sha256": str(n) * 64, "resolved_address": ADDRESS} for n in range(3)]
    return {**copy.deepcopy(f), "status": status,
            "reproduce": {"lane": "infra", "tool": "nuclei", "profile": f["found_by"]["profile"], **{k: calls[-1][k] for k in ("chain_seq", "run_id", "evidence_sha256")}, "replays": calls, "named": named, "criteria_sha256": "a" * 64},
            "verification": {"result": result, "by": dict(findings.VERIFIER), "time": "2026-12-25T00:00:00Z", "chain_seq": 110, "evidence_sha256": "2" * 64, "reason": infra.REPRODUCED}}


BROKEN = {
    "another template's severity": lambda f: (f["standards"].update(severity="critical"), f["severity"].update(level="critical")),
    "a CVE id the template does not name": lambda f: f["standards"].update(cve=["CVE-2020-0001"]),
    "a template of no list": lambda f: f["standards"].update(template="CVE-1999-0001"),
    "a template that is no id": lambda f: f["standards"].update(template="CVE-2021-43798 <b>"),
    "a template of another set": lambda f: f["standards"].update(template="grafana-default-login", severity="high", cwe=["CWE-522"]),
    "a tool that finds no infra finding": lambda f: f["found_by"].update(tool="nmap"),
    "another parser": lambda f: f["found_by"].update(parser="nmap_xml_v1"),
    "a url of another port": lambda f: f["location"].update(url=f"http://{TARGET}:8080/"),
    "a path nobody recorded": lambda f: f["location"].update(path="/api/tags", url=f"http://{TARGET}:3000/api/tags"),
    "observed": lambda f: f.update(basis="observed"),
    "a hash of the record": lambda f: f["standards"].update(matched_sha256="a" * 64),
    "verified on two of three": lambda f: f["reproduce"].update(named=2),
    "dropped though one named it": lambda f: (f.update(status="dropped"), f["verification"].update(result="not_reproduced"), f["reproduce"].update(named=1)),
    "two fresh calls": lambda f: f["reproduce"].update(replays=f["reproduce"]["replays"][1:]),
    "fresh calls out of order": lambda f: f["reproduce"].update(replays=[f["reproduce"]["replays"][n] for n in (1, 0, 2)]),
    "a last call that is not the block's": lambda f: f["reproduce"].update(chain_seq=101),
    "another set's fresh calls": lambda f: f["reproduce"].update(profile="file-read"),
    "a verdict before its last call": lambda f: f["verification"].update(chain_seq=102),
    "another call's evidence": lambda f: f["verification"].update(evidence_sha256="1" * 64),
    "a source after the first fresh call": lambda f: f["sources"].append({**f["sources"][0], "chain_seq": 105}),
    "no fresh calls": lambda f: f.update(reproduce={}),
    "a fresh call that names no address": lambda f: f["reproduce"]["replays"][1].pop("resolved_address"),
}


@pytest.mark.parametrize("broken", BROKEN)
def test_a_document_that_breaks_a_rule_of_the_lane_is_named(broken: str) -> None:
    nuclei("n1", recorded("detect-ollama"))
    sound = verified_by_hand(only())
    assert findings.problems(sound) == [] == findings.problems(verified_by_hand(only(), 0, "not_reproduced", "dropped"))
    BROKEN[broken](sound)
    assert findings.problems(sound), broken


def test_the_listing_names_the_template_and_its_own_severity_and_no_verdict_yet() -> None:
    nuclei("n1", recorded("kev-verify-grafana"), "kev-verify")
    f = only()
    first, second = findings.LANES["infra"].listing(f)
    assert first == f"{f['id']}  candidate {'infra':<28} nuclei's template CVE-2021-43798 matched at this origin"
    assert second.strip() == f"http://{TARGET}:3000/  severity high, the template's own word  CVE-2021-43798, CWE-22  seen in 1 record"
    third = findings.LANES["infra"].listing(verified_by_hand(f))[2]
    assert third.strip() == "reproduced by knight verify in entry 110, 3 of 3 fresh calls named it, entries 100, 101, 102, answered by 172.18.0.2"


def test_version_18_is_the_first_to_read_an_infra_finding_and_the_listing_does() -> None:
    from knight import report

    nuclei("n1", recorded("detect-ollama"))
    assert len(findings.collect(ENGAGEMENT)) == 1
    for renderer in report.RENDERERS:
        assert len(findings.collect(ENGAGEMENT, without=report.left_out(renderer))) == (renderer in ("knight.report/19", "knight.report/20")), renderer


def test_the_criteria_hash_covers_every_number_the_judge_decides_by(monkeypatch: pytest.MonkeyPatch) -> None:
    """Before, the list of answers was in no hash, so a verdict could name a table that had not
    changed while what decided it had."""
    before = infra.table().sha256
    for name, value in (("DROPS", ("detect", "file-read")), ("ANSWERS", infra.ANSWERS | {"401"})):
        with monkeypatch.context() as patch:
            patch.setattr(infra, name, value)
            infra.table.cache_clear()
            assert infra.table().sha256 != before, name
        infra.table.cache_clear()
    assert infra.table().sha256 == before


@pytest.mark.parametrize(("inputs", "scheme"), [({"scheme": "https", "port": 11434}, "https"), ({"port": 11434}, "http")], ids=["both", "the scheme's default"])
def test_a_match_recorded_before_the_record_said_its_origin_is_a_finding_and_locks_nothing(inputs: dict[str, Any], scheme: str) -> None:
    """Such a record holds a match and no origin, and one of them stopped every command that reads the
    engagement's findings. The call's own inputs say what it asked."""
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": "n0", "lane": "infra", "tool": "nuclei", "profile": "detect", "target": TARGET, "inputs": inputs, "resolved_address": ADDRESS}
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"n0"), nuclei_matches=recorded("detect-ollama")), {})
    f = only()
    assert (f["location"]["scheme"], f["location"]["port"], findings.problems(f)) == (scheme, 11434, [])
    assert findings.LANES["infra"].reported_after(f, -1, audit.entries(ENGAGEMENT), records.open(ENGAGEMENT).read_record) == f["sources"][0]["chain_seq"]


@pytest.mark.parametrize("inputs", [{}, {"port": "3000"}, {"port": True}, {"port": 0}, {"scheme": "ftp", "port": 3000}, None])
def test_a_match_whose_record_says_no_origin_anywhere_is_refused_by_name(inputs: Any) -> None:
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": "n0", "lane": "infra", "tool": "nuclei", "profile": "detect", "target": TARGET, "inputs": inputs, "resolved_address": ADDRESS}
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"n0"), nuclei_matches=recorded("detect-ollama")), {})
    with pytest.raises(findings.FindingError, match="does not say which scheme and port its call used"):
        findings.collect(ENGAGEMENT)


# --- Three fresh calls and the verdict --------------------------------------------------------------------------
# The verdicts here are the entries verifier._append writes, judged again when the chain is read (findings._infra_judged_again).
# Each test failed before: the row refused to judge a verdict at all.


def verdict(f: dict[str, Any], fresh: list[dict[str, Any]], kind: str | None = None, **change: Any) -> dict[str, Any]:
    """The verdict entry knight verify writes for `f` on the call entries `fresh`, but for what `change` states."""
    bodies = [records.open(ENGAGEMENT).read_record(e["data"]) for e in fresh]
    got = findings._infra_judge(f, bodies)
    last = fresh[-1]["data"]
    data = {"finding": f["id"], "replay_entry": fresh[-1]["seq"], "run_id": last["run_id"], "record": last["record"], "record_sha256": last["record_sha256"],
            "evidence_sha256": last["evidence_sha256"], "source_entries": [s["chain_seq"] for s in f["sources"]], "named": got.named, "result": got.result,
            "reason": got.reason, "table_sha256": infra.table().sha256, "by": dict(findings.VERIFIER), "replay_entries": [e["seq"] for e in fresh], **change}
    kinds = {result: name for name, result in findings.VERDICTS.items()}
    return audit.append(ENGAGEMENT, kind or kinds[data["result"]], data)


def by_id(fid: str) -> dict[str, Any]:
    return next(f for f in findings.collect(ENGAGEMENT) if f["id"] == fid)


GONE = [summary()]


def test_three_fresh_calls_that_name_the_template_verify_it_and_the_calls_are_its_sources_too() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    fresh = [nuclei("v1", recorded("detect-ollama")) for _ in range(3)]
    entry = verdict(f, fresh)
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []
    assert [r["chain_seq"] for r in got["reproduce"]["replays"]] == [e["seq"] for e in fresh] and got["reproduce"]["named"] == 3
    assert (got["verification"]["result"], got["verification"]["chain_seq"], got["verification"]["reason"]) == ("reproduced", entry["seq"], infra.REPRODUCED)
    assert findings.LANES["infra"].replay_seqs(got, "any") == [e["seq"] for e in fresh]


def test_three_fresh_calls_the_target_answered_whole_drop_it_and_a_later_match_brings_it_back() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    verdict(f, [nuclei("v1", GONE) for _ in range(3)])
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["result"], got["reproduce"]["named"]) == ("dropped", "not_reproduced", 0) and findings.problems(got) == []
    nuclei("n2", recorded("detect-ollama"))
    assert by_id(f["id"])["status"] == "candidate"


@pytest.mark.parametrize("third", [[summary("403")], [summary(None)], [summary(s302=1)], [summary(s429=1)], [], None],
                         ids=["a block", "silence", "one redirect", "one refusal", "no summary", "no list"])
def test_absence_is_never_read_from_a_block_or_from_silence(third: Any) -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    entry = verdict(f, [nuclei("v1", GONE), nuclei("v1", GONE), nuclei("v1", third)])
    assert (entry["kind"], entry["data"]["reason"]) == ("finding_replay_inconclusive", infra.UNANSWERED)
    assert (by_id(f["id"])["status"], by_id(f["id"])["reproduce"]) == ("candidate", {})


@pytest.mark.parametrize("change", [{"stopped": "time", "reached": 40}, {"stopped": "silent", "reached": 40}, {"short": 1}, {"unanswered": 1, "lost": 1}, {"firewall": True},
                                    {"one_page": True}, {"picked": 3, "reached": 3}, {"over": True}],
                         ids=["out of time", "went silent", "one in part", "one lost", "a firewall", "one page", "another list", "more than the list"])
def test_a_run_that_is_not_whole_drops_nothing_though_each_answer_it_got_was_plain(change: dict[str, Any]) -> None:
    """Its summary alone reads as a target that answered all: the count of its requests says what was never asked."""
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    entry = verdict(f, [nuclei("v1", GONE), nuclei("v1", GONE), nuclei("v1", GONE, **change)])
    assert (entry["kind"], entry["data"]["reason"]) == ("finding_replay_inconclusive", infra.UNANSWERED) and by_id(f["id"])["status"] == "candidate"


@pytest.mark.parametrize("checks", ["low", "medium", "high", "critical"])
def test_whole_runs_of_a_pick_that_leaves_the_template_out_drop_nothing(checks: str) -> None:
    """Failed before: three whole runs of the critical templates dropped an info finding none of them had asked about, and the reader of
    the chain took the verdict for sound."""
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    fresh = [nuclei("v1", GONE, checks=checks) for _ in range(3)]
    entry = verdict(f, fresh)
    assert (entry["kind"], entry["data"]["reason"]) == ("finding_replay_inconclusive", infra.UNANSWERED) and by_id(f["id"])["status"] == "candidate"
    # One such run among three is enough, and a verdict that says otherwise does not hold.
    assert verdict(f, [nuclei("v2", GONE), nuclei("v2", GONE), nuclei("v2", GONE, checks=checks)])["kind"] == "finding_replay_inconclusive"
    verdict(f, [nuclei("v3", GONE, checks=checks) for _ in range(3)], "finding_dropped", result="not_reproduced", reason=infra.GONE, named=0)
    with pytest.raises(findings.FindingError, match="does not hold when its fresh calls are judged again"):
        findings.collect(ENGAGEMENT)


def test_a_record_with_no_such_count_was_not_whole() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    body = {"call": {"profile": "detect", "inputs": {"port": 3000}}, "nuclei_matches": GONE, "nuclei_requests": count("detect")}
    assert findings._infra_whole(f, body)
    for broken in ({"nuclei_requests": None}, {"nuclei_requests": {"asked": 14, "unanswered": 0}}, {"nuclei_matches": None}, {"call": {"profile": "dast", "inputs": {}}},
                   {"call": {"profile": "detect", "inputs": {"checks": "severe"}}}, {"nuclei_requests": {**count("detect"), "asked": None}}, {"call": None}):
        assert not findings._infra_whole(f, {**body, **broken}), broken


def test_one_of_three_is_inconclusive_and_moves_nothing() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    entry = verdict(f, [nuclei("v1", GONE), nuclei("v1", recorded("detect-ollama")), nuclei("v1", GONE)])
    assert (entry["kind"], entry["data"]["named"]) == ("finding_replay_inconclusive", 1) and by_id(f["id"])["status"] == "candidate"


def test_an_inconclusive_verdict_on_a_call_that_failed_or_never_ran_moves_nothing_and_stops_no_listing() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    done, failed = nuclei("v1", GONE), nuclei("v1", None, status="failed")
    held = {"kind": "finding_replay_inconclusive", "result": "inconclusive", "named": None, "reason": "fresh nuclei call 2 of 3 was failed"}
    kind = held.pop("kind")
    verdict(f, [done, failed], kind, **held)
    verdict(f, [failed], kind, **held)
    verdict(f, [failed], kind, **held, replay_entry=None, replay_entries=[])
    assert by_id(f["id"])["status"] == "candidate"


FORGED = {
    "a reproduced verdict nobody bears out": lambda f, e: {"result": "reproduced", "reason": infra.REPRODUCED, "named": 3},
    "another count": lambda f, e: {"named": 2},
    "another reason": lambda f, e: {"reason": "looked at by hand"},
    "a table that is no hash": lambda f, e: {"table_sha256": "0" * 63},
    "another table and a call twice": lambda f, e: {"table_sha256": "0" * 64, "replay_entries": [e[1], e[1], e[2]]},
    "another table and another last call": lambda f, e: {"table_sha256": "0" * 64, "replay_entry": e[1]},
    "another table and another record": lambda f, e: {"table_sha256": "0" * 64, "record_sha256": "0" * 64},
    "another table and somebody else's word": lambda f, e: {"table_sha256": "0" * 64, "by": {"kind": "tester", "name": "somebody"}},
    "two calls": lambda f, e: {"replay_entries": e[1:]},
    "a call twice": lambda f, e: {"replay_entries": [e[1], e[1], e[2]]},
    "calls out of order": lambda f, e: {"replay_entries": [e[1], e[0], e[2]]},
    "the finding's own source as a fresh call": lambda f, e: {"replay_entries": [e[1], e[2], e[2] + 1]},
    "another last call": lambda f, e: {"replay_entry": e[1]},
    "another record": lambda f, e: {"record_sha256": "0" * 64},
    "somebody else's word": lambda f, e: {"by": {"kind": "tester", "name": "somebody"}},
    "no source": lambda f, e: {"source_entries": []},
    "no list of calls": lambda f, e: {"replay_entries": None},
}


@pytest.mark.parametrize("forged", FORGED)
def test_a_verdict_that_does_not_hold_when_judged_again_stops_the_listing(forged: str) -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    fresh = [nuclei("v1", GONE) for _ in range(3)]
    change = FORGED[forged](f, [e["seq"] for e in fresh])
    entry = verdict(f, fresh, **change)
    with pytest.raises(findings.FindingError) as raised:
        findings.collect(ENGAGEMENT)
    assert str(raised.value).startswith(f"audit entry {entry['seq']}, a {entry['kind']} verdict for finding {f['id']},"), raised.value


@pytest.mark.parametrize("where", [{"port": 8080}, {"profile": "file-read"}, {"target": "other.lab.test"}], ids=["port", "set", "target"])
def test_a_verdict_may_not_rest_on_a_call_that_asked_somewhere_or_something_else(where: dict[str, Any]) -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    fresh = [nuclei("v1", GONE), nuclei("v1", GONE), nuclei("v1", [summary()], **where)]
    verdict(f, fresh, "finding_dropped", result="not_reproduced", reason=infra.GONE, named=0)
    with pytest.raises(findings.FindingError, match="another origin than the finding's|not a call of the set that found the finding, on its target"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_older_than_a_match_it_did_not_judge_is_stale_and_not_forged() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    nuclei("n2", recorded("detect-ollama"))
    fresh = [nuclei("v1", GONE) for _ in range(3)]
    verdict(f, fresh)
    assert by_id(f["id"])["status"] == "candidate"
    g = only()
    fresh = [nuclei("v2", GONE) for _ in range(3)]
    nuclei("n3", recorded("detect-ollama"))
    verdict(g, fresh)
    assert by_id(f["id"])["status"] == "candidate"


# Whose answer is it. A hole seen at one address was looked for at another and dropped, and a password file read
# once was dropped on three statuses. Each failed before.


@pytest.mark.parametrize(("seen", "asked"), [("fd00::5", ADDRESS), (ADDRESS, "172.18.0.9"), ("fd00::5", "fd00::6"), (ADDRESS, None), (None, ADDRESS), (None, None)])
def test_three_plain_answers_from_another_address_or_an_unknown_one_drop_nothing(seen: str | None, asked: str | None) -> None:
    nuclei("n1", recorded("detect-ollama"), address=seen)
    f = only()
    entry = verdict(f, [nuclei("v1", GONE, address=asked) for _ in range(3)])
    assert (entry["kind"], entry["data"]["reason"]) == ("finding_replay_inconclusive", infra.ELSEWHERE)
    assert by_id(f["id"])["status"] == "candidate"


def test_one_fresh_call_of_three_at_another_address_is_enough_to_drop_nothing_and_three_matches_there_verify() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    verdict(f, [nuclei("v1", GONE), nuclei("v1", GONE, address="172.18.0.9"), nuclei("v1", GONE)])
    assert by_id(f["id"])["status"] == "candidate"
    entry = verdict(only(), [nuclei("v2", recorded("detect-ollama"), address="172.18.0.9") for _ in range(3)])
    # It verifies, and the finding, its listing and its section say which machine answered.
    got = by_id(f["id"])
    assert (got["status"], entry["data"]["reason"], got["verification"]["reason"]) == ("verified", infra.MOVED, infra.MOVED)
    assert [r["resolved_address"] for r in got["reproduce"]["replays"]] == ["172.18.0.9"] * 3 and findings.problems(got) == []
    said = findings.LANES["infra"].listing(got)[2]
    assert said.endswith("answered by 172.18.0.9, and not by 172.18.0.2, where it was last seen")
    from knight import report

    text = " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in report.infra_section4(report._Chain(audit.entries(ENGAGEMENT)), got, {}, "any"))
    assert text.count("answered by 172.18.0.9") == 3 and "The finding was last seen at 172.18.0.2, which gave none of these answers: what is verified is the machine that did." in text


def test_the_address_that_counts_is_the_newest_sources_and_one_spelled_another_way_is_the_same() -> None:
    nuclei("n1", recorded("detect-ollama"), address="172.18.0.9")
    nuclei("n2", recorded("detect-ollama"), address="fd00::5")
    f = only()
    verdict(f, [nuclei("v1", GONE, address="fd00:0:0::5") for _ in range(3)])
    assert by_id(f["id"])["status"] == "dropped"
    # A match after the drop, elsewhere, moves the address that counts and leaves the drop's own reading as it was.
    nuclei("n3", recorded("detect-ollama"))
    assert by_id(f["id"])["status"] == "candidate"


def test_an_address_no_record_states_is_not_called_another_machine() -> None:
    """With one address unknown, nobody knows that the first machine gave none of the answers."""
    calls = [{"chain_seq": 100 + n, "resolved_address": a} for n, a in enumerate(("172.18.0.9", None, "172.18.0.9"))]
    f = {"sources": [{"chain_seq": 1, "resolved_address": ADDRESS}], "reproduce": {"replays": calls}}
    assert findings.infra_answered(f) == (["172.18.0.9", "an address its record does not state"], None)
    calls[1]["resolved_address"] = "172.18.0.8"
    assert findings.infra_answered(f) == (["172.18.0.9", "172.18.0.8"], ADDRESS)


@pytest.mark.parametrize("name", ["default-logins-grafana", "kev-verify-grafana"])
@pytest.mark.parametrize("status", ["404", "200"], ids=["a filter's 404", "a front page"])
def test_a_match_that_is_its_own_proof_is_never_dropped_by_statuses(name: str, status: str) -> None:
    profile, _ = RECORDED[name]
    nuclei("n1", recorded(name), profile)
    f = only()
    entry = verdict(f, [nuclei("v1", [summary(status)], profile) for _ in range(3)])
    assert (entry["kind"], entry["data"]["reason"], by_id(f["id"])["status"]) == ("finding_replay_inconclusive", infra.PROOF, "candidate")
    # Nor does a document that says so pass, whoever wrote it.
    said = verified_by_hand(f, 0, "not_reproduced", "dropped")
    assert [p for p in findings.problems(said) if "never dropped by fresh calls" in p]


@pytest.mark.parametrize(("address", "family"), [("fd00::5", 6), (ADDRESS, None), (None, None), ("::ffff:172.18.0.2", None)])
def test_the_fresh_calls_connect_over_the_family_the_newest_source_did(address: str | None, family: int | None) -> None:
    nuclei("n1", recorded("detect-ollama"), address="fd00::9" if family is None else ADDRESS)
    nuclei("n2", recorded("detect-ollama"), address=address)
    ((group,), _) = verifier.plan(ENGAGEMENT)
    calls = group.calls(ENGAGEMENT, "v1")
    assert [c.get("address_family") for c in calls] == [family] * 3
    assert all(run.call_family(c) == (family or 4, None) for c in calls)


def test_two_findings_of_one_origin_last_seen_over_two_families_are_asked_apart_and_meet_at_the_next_verify() -> None:
    """A product that answers on both sides is then reported by the other group's calls too: its
    verdict is refused by name, never written over a newer match, and both findings were last seen over one family."""
    both = recorded("detect-ollama") + recorded("detect-flowise")
    nuclei("n1", both)
    first, second = findings.collect(ENGAGEMENT)
    name = {"knight-agent-ollama": "detect-ollama", "knight-agent-flowise": "detect-flowise"}[second["standards"]["template"]]
    nuclei("n2", recorded(name), address="fd00::5")
    planned = findings.collect(ENGAGEMENT)
    groups, _ = verifier.plan(ENGAGEMENT)
    assert {f["id"]: g.calls(ENGAGEMENT, "v1")[0].get("address_family") for g in groups for f in g.findings} == {first["id"]: None, second["id"]: 6}
    # Each group's first call, then the rest, as knight verify runs them, and every one of them matches both.
    calls = [nuclei("v1", both, address=a) for a in (ADDRESS, "fd00::5", ADDRESS, ADDRESS, "fd00::5", "fd00::5")]
    own = {first["id"]: (calls[0], calls[2], calls[3]), second["id"]: (calls[1], calls[4], calls[5])}
    for f in planned:
        mine = {e["seq"] for e in own[f["id"]]}
        listed = by_id(f["id"])
        others = {**listed, "sources": [s for s in listed["sources"] if s["chain_seq"] not in mine]}
        said = findings.LANES["infra"].verify.fresh(f, others, max(mine))
        assert said is not None and "was reported again by audit entry" in said and "stays a candidate for the next knight verify" in said
    (group,), _ = verifier.plan(ENGAGEMENT)
    assert {f["id"] for f in group.findings} == {first["id"], second["id"]} and {c.get("address_family") for c in group.calls(ENGAGEMENT, "v2")} == {6}


def test_a_match_of_the_other_familys_later_calls_stops_the_verdict_before_it_is_written() -> None:
    """The other side's first call matches nothing and its later ones match, after this group's last.
    The verdict was written, moved nothing when the chain was read, and no second one could ever be written."""
    both = recorded("detect-ollama") + recorded("detect-flowise")
    nuclei("n1", both)
    first, second = findings.collect(ENGAGEMENT)
    name = {"knight-agent-ollama": "detect-ollama", "knight-agent-flowise": "detect-flowise"}[second["standards"]["template"]]
    nuclei("n2", recorded(name), address="fd00::5")
    one, _other = nuclei("v1", both), nuclei("v1", GONE, address="fd00::5")
    mine = [one, nuclei("v1", both), nuclei("v1", both)]
    late = [nuclei("v1", both, address="fd00::5") for _ in range(2)]
    got = findings._infra_judge(first, [records.open(ENGAGEMENT).read_record(e["data"]) for e in mine])
    assert got.result == "reproduced"
    out = verifier._append(ENGAGEMENT, first, mine[-1], got, {}, mine)
    assert out.result == "unrecorded" and f"was reported again by audit entry {late[0]['seq']}, after knight verify planned its calls" in out.reason
    assert by_id(first["id"])["status"] == "candidate" and not [e for e in audit.entries(ENGAGEMENT) if e["kind"] in findings.VERDICTS]
    # Nothing blocks it: the next run asks where it was last seen, and is written.
    f = by_id(first["id"])
    again = [nuclei("v2", both, address="fd00::5") for _ in range(3)]
    got = findings._infra_judge(f, [records.open(ENGAGEMENT).read_record(e["data"]) for e in again])
    assert verifier._append(ENGAGEMENT, f, again[-1], got, {}, again).result == "reproduced" and by_id(f["id"])["status"] == "verified"


@needs_opa
def test_the_dry_run_says_which_group_goes_over_ipv6(verified: Any, capsys: Any) -> None:
    """Two groups of one origin printed two lines that looked alike."""
    nuclei("n1", recorded("detect-ollama") + recorded("detect-flowise"))
    nuclei("n2", recorded("detect-ollama"), address="fd00::5")
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--dry-run"]) == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if "  covers 1: " in line]
    assert len(lines) == 2 and [" over IPv6  covers" in line for line in lines].count(True) == 1


def test_a_target_that_is_an_address_names_no_family_of_its_own() -> None:
    nuclei("n1", recorded("detect-ollama"), target="fd00::5", address="fd00::5")
    ((group,), _) = verifier.plan(ENGAGEMENT)
    assert all("address_family" not in c and run.call_family(c) == (6, None) for c in group.calls(ENGAGEMENT, "v1"))


def test_only_a_later_call_of_the_same_set_and_origin_holds_a_verdict_back() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    last = nuclei("v1", GONE)
    row, read = findings.LANES["infra"], records.open(ENGAGEMENT).read_record
    nuclei("n2", recorded("detect-ollama"), port=8080)
    nuclei("n3", recorded("kev-verify-grafana"), "kev-verify")
    nuclei("n4", None, status="failed")
    assert row.reported_after(f, last["seq"], audit.entries(ENGAGEMENT), read) is None
    # With no reader the port cannot be told, so every call of the set on the target counts.
    assert row.reported_after(f, last["seq"], audit.entries(ENGAGEMENT), None) == last["seq"] + 1
    same = nuclei("n5", GONE)
    assert row.reported_after(f, last["seq"], audit.entries(ENGAGEMENT), read) == same["seq"]


def test_the_infra_printers_name_the_three_calls_the_drop_and_why_a_candidate_is_one() -> None:
    from knight import report

    def text(lines: list[Any]) -> str:
        return " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines)

    nuclei("n1", recorded("kev-verify-grafana"), "kev-verify")
    f = only()
    chain = report._Chain(audit.entries(ENGAGEMENT))
    assert "CVE-2021-43798, severity high by the template's own word, CVE-2021-43798, CWE-22" in text(report.infra_section10(chain, f, "any"))
    assert "has made no fresh nuclei call for it" in text(report.infra_section6(chain, [f], {}, "any")[0])
    fresh = [nuclei("v1", recorded("kev-verify-grafana"), "kev-verify") for _ in range(3)]
    verdict(f, fresh)
    got, chain = by_id(f["id"]), report._Chain(audit.entries(ENGAGEMENT))
    said = text(report.infra_section4(chain, got, {}, "any"))
    assert "3 of the 3 fresh calls named the template" in said and all(f"Fresh call {n} of 3" in said for n in (1, 2, 3))
    assert "nuclei's word and not a reply Knight read" in said and said.count("answered by 172.18.0.2") == 3 and "last seen at" not in said


# --- knight verify itself, through the gate and the run loop ------------------------------------------------------------------


def printed(name: str | None, profile: str = "detect", status: str = "404", checks: str = "all") -> bytes:
    """What the nuclei image prints: a recorded output's matches, or none, then the wrapper's summary and its count of requests."""
    lines = [] if name is None else [line for line in (FIXTURES / f"{name}.jsonl").read_text().splitlines() if line.strip()]
    held = count(profile, checks)
    run_ = {key: held[key] for key in ("picked", "reached", "lost", "short", "over", "stopped", "firewall")} | {"codes": {status: held["asked"]}}
    lines += [json.dumps({"knight-summary": run_}, separators=(",", ":")), f'{{"knight-requests":{{"asked":{held["asked"]},"unanswered":0}}}}']
    return ("\n".join(lines) + "\n").encode()


def checks_of(r: Any) -> str:
    """Which templates a run asked for, from its command line."""
    return r.argv[r.argv.index("--checks") + 1]


@needs_opa
@pytest.mark.parametrize(("answer", "said", "status", "code", "asked"), [
    ("detect-ollama", "1 reproduced, 0 not reproduced, 0 inconclusive", "verified", 0, ["knight-agent-ollama"] * 3),
    (None, "0 reproduced, 1 not reproduced, 0 inconclusive", "dropped", 0, ["knight-agent-ollama"] * 3 + ["all"] * 3),
    ("403", "0 reproduced, 0 not reproduced, 1 inconclusive", "candidate", 1, ["knight-agent-ollama"])], ids=["there", "gone", "blocked"])
def test_knight_verify_asks_for_the_matched_template_and_for_the_whole_list_only_before_a_drop(
        verified: Any, monkeypatch: pytest.MonkeyPatch, capsys: Any, answer: str | None, said: str, status: str, code: int, asked: list[str]) -> None:
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: ADDRESS}))
    ran: list[Any] = []
    fake.answers["nuclei.detect"] = lambda r: ran.append(r) or (printed("detect-ollama") if len(ran) == 1 else printed(None, status="403", checks=checks_of(r))
                                                                if answer == "403" else printed(answer, checks=checks_of(r)))
    call = {"engagement": ENGAGEMENT, "run_id": "n1", "lane": "infra", "tool": "nuclei", "profile": "detect", "target": TARGET, "inputs": {"scheme": "http", "port": 3000}}
    result = run.execute(call, verified[0], verified[2])
    assert result.status == "done", result.reasons
    f = only()
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--workers", "1"]) == code
    # A fresh call whose every request was refused fails, and the first that fails ends the three.
    assert said in capsys.readouterr().out and [checks_of(r) for r in ran] == ["all", *asked]
    entries = audit.entries(ENGAGEMENT)
    fresh = [e for e in entries if e["kind"] == "call" and e["data"]["run_id"] == "v1"]
    *first, entry = [e for e in entries if e["kind"] in findings.VERDICTS]
    # Both verdicts stand in the chain when the whole calls followed, the small calls' first.
    assert [(e["data"]["reason"], e["data"]["replay_entries"]) for e in first] == ([(infra.SMALL, [e["seq"] for e in fresh[:3]])] if answer is None else [])
    assert entry["data"]["replay_entries"] == [e["seq"] for e in fresh][-3:] and {(e["data"]["tool"], e["data"]["profile"]) for e in fresh} == {("nuclei", "detect")}
    after = by_id(f["id"])
    assert after["status"] == status and findings.problems(after) == []


@needs_opa
def test_three_calls_of_one_set_judge_every_finding_of_the_set_at_the_origin(verified: Any, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: ADDRESS}))
    ran: list[Any] = []
    both = b"\n".join((FIXTURES / f"{n}.jsonl").read_bytes().strip() for n in ("detect-ollama", "detect-flowise")) + b"\n"
    fake.answers["nuclei.detect"] = lambda r: ran.append(r) or both + printed(None, checks=checks_of(r))
    call = {"engagement": ENGAGEMENT, "run_id": "n1", "lane": "infra", "tool": "nuclei", "profile": "detect", "target": TARGET, "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    assert len(findings.collect(ENGAGEMENT)) == 2
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--workers", "1"]) == 0
    assert "2 reproduced, 0 not reproduced, 0 inconclusive" in capsys.readouterr().out
    assert [checks_of(r) for r in ran] == ["all", *["knight-agent-flowise,knight-agent-ollama"] * 3]
    assert {f["status"] for f in findings.collect(ENGAGEMENT)} == {"verified"}


@needs_opa
def test_a_caller_that_holds_the_run_gets_the_whole_calls_at_its_next_verify(verified: Any, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    """The campaign loop sets the time and the calls of its verify step by the dry run, and reads more calls than that as a fault."""
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: ADDRESS}))
    ran: list[Any] = []
    fake.answers["nuclei.detect"] = lambda r: ran.append(r) or printed("detect-ollama" if len(ran) == 1 else None, checks=checks_of(r))
    call = {"engagement": ENGAGEMENT, "run_id": "n1", "lane": "infra", "tool": "nuclei", "profile": "detect", "target": TARGET, "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    f, argv = only(), ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--workers", "1"]
    for run_id, code, checks, status in (("v1", 1, "knight-agent-ollama", "candidate"), ("v2", 0, "all", "dropped")):
        ran[1:] = []
        capsys.readouterr()
        # A person who asks first is told that the longer calls may follow, and not when these are the ones.
        assert cli.main([*argv, "--run-id", f"{run_id}.dry", "--dry-run"]) == 0
        assert ("three longer calls may follow before a finding is dropped" in capsys.readouterr().out) is (checks != "all")
        assert cli.main([*argv, "--run-id", f"{run_id}.size", "--dry-run", "--json"]) == 0
        (group,) = json.loads(capsys.readouterr().out)["groups"]
        assert cli.main([*argv, "--run-id", run_id, "--heed-pause"]) == code
        assert [checks_of(r) for r in ran[1:]] == [checks] * 3 and len(ran[1:]) == group["calls"] and by_id(f["id"])["status"] == status


@needs_opa
def test_a_halt_between_the_small_calls_and_the_whole_ones_sends_nothing_more(verified: Any, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: ADDRESS}))
    ran: list[Any] = []
    fake.answers["nuclei.detect"] = lambda r: ran.append(r) or printed("detect-ollama" if len(ran) == 1 else None, checks=checks_of(r))
    call = {"engagement": ENGAGEMENT, "run_id": "n1", "lane": "infra", "tool": "nuclei", "profile": "detect", "target": TARGET, "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    f, judged = only(), verifier._judge_group

    def then_halted(*args: Any, **kwargs: Any) -> Any:
        out = judged(*args, **kwargs)
        monkeypatch.setattr(audit, "halted", lambda engagement: True)
        return out

    monkeypatch.setattr(verifier, "_judge_group", then_halted)
    cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--workers", "1"])
    assert "1 inconclusive" in capsys.readouterr().out and len(ran) == 4 and by_id(f["id"])["status"] == "candidate"


@needs_opa
def test_a_finding_of_an_exploit_class_set_is_verified_only_on_a_signature_for_each_call(verified: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: Any) -> None:
    nuclei("n1", recorded("default-logins-grafana"), "default-logins")
    f = only()
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: ADDRESS}, rootless=True))
    fake.answers["nuclei.default-logins"] = lambda r: pytest.fail("a call ran with no signature")
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--workers", "1"]
    cli.main(argv)
    assert "needs a signed approval for each" in capsys.readouterr().out and by_id(f["id"])["status"] == "candidate"
    assert cli.main([*argv, "--emit-calls", str(tmp_path / "calls")]) == 0
    files = sorted((tmp_path / "calls").iterdir())
    assert [p.name for p in files] == [f"{f['id']}-{n}.json" for n in (1, 2, 3)]
    for path in files:
        held = json.loads(path.read_text())
        assert (held["lane"], held["tool"], held["profile"], held["target"], held["inputs"]) == ("infra", "nuclei", "default-logins", TARGET, {"scheme": "http", "port": 3000, "checks": "grafana-default-login"})
        assert len(held["args_sha256"]) == 64 and "approval" not in held
    # Each of the three equal calls carries a signature of its own, and is run once on it.
    ran: list[Any] = []
    fake.answers["nuclei.default-logins"] = lambda r: ran.append(r) or printed("default-logins-grafana", "default-logins", checks=checks_of(r))
    signed = tmp_path / "approvals"
    signed.mkdir()
    for path in files:
        assert cli.main(["approve", "--scope", str(verified[3]), "--key", str(verified[1]), "--pub", str(verified[2]), "--call", str(path), "--out", str(signed / path.name)]) == 0
    # The signer reads which checks the call runs before the signature.
    assert capsys.readouterr().out.count("  checks grafana-default-login") == 3
    code = cli.main([*argv, "--approvals", str(signed)])
    out = capsys.readouterr().out
    assert (code, len(ran)) == (0, 3) and "1 reproduced, 0 not reproduced, 0 inconclusive" in out, out
    assert by_id(f["id"])["status"] == "verified"


def test_an_infra_finding_is_never_retested() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    verdict(f, [nuclei("v1", recorded("detect-ollama")) for _ in range(3)])
    assert by_id(f["id"])["status"] == "verified"
    with pytest.raises(verifier.VerifierError, match="only web findings are retested"):
        verifier.plan_retest(ENGAGEMENT, [f["id"]], {"engagement": ENGAGEMENT})


def test_a_rejections_reason_stands_in_a_line_the_shareable_copy_never_holds(monkeypatch: pytest.MonkeyPatch) -> None:
    """A reason is what a person typed, and a lane's printer that puts it beside the finding leaks it."""
    from knight import report

    nuclei("n1", recorded("detect-ollama"))
    f = only()
    chain = report._Chain(audit.entries(ENGAGEMENT))
    typed = {"seq": f["sources"][0]["chain_seq"], "data": {"reason": "asked jane@corp.example"}}
    monkeypatch.setattr(findings, "standing_no", lambda f, entries, aside: typed)
    lines, _ = report.infra_section6(chain, [{**f, "status": "dropped"}], {}, "any")
    held = [line for line in lines if "jane@corp.example" in "".join(p if isinstance(p, str) else p.text for p in line.parts)]
    assert len(lines) == 2 and len(held) == 1 and held[0].full_only


def test_one_check_of_the_sign_in_set_sends_no_more_than_the_page_says() -> None:
    assert max(one.requests for one in nuclei_list.sets()["default-logins"].values()) == 16


def test_limitations_says_what_an_infra_finding_does_not_say_and_which_report_is_the_first_to_print_one() -> None:
    lines = (Path(__file__).resolve().parents[1] / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
    rows = {line.split(" | ")[0].removeprefix("| "): line for line in lines if line.startswith("| ")}
    for gap, phrases in {
            "A report an older Knight wrote leaves five lanes out": ("`knight ci`", "`report.unprinted`", "rather than leave it out in silence", "reads as it was written"),
            "An infra finding says that a template matched, and little more": ("nuclei's word", "the origin and not the path", "up to 16 sign-ins a call for one check", "the public passwords of the checks that matched there", "lock an account",
                                                                               "ended as failed makes no finding", "is never retested", "a decoy", "a store in front")}.items():
        assert rows[gap].count(" | ") == 2 and not [p for p in phrases if p not in rows[gap]], gap


def test_todays_report_prints_an_infra_finding_and_one_that_left_it_out_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from knight import report

    nuclei("n1", GONE)
    assert report.unprinted(ENGAGEMENT, report.RENDERER) is None
    nuclei("n2", recorded("detect-ollama"))
    assert report.unprinted(ENGAGEMENT, report.RENDERER) is None
    # A renderer that left the lane out would be refused, and the refusal names the lane.
    with monkeypatch.context() as patch:
        patch.setattr(report, "NO_LATER_LANES", report.RENDERERS)
        said = report.unprinted(ENGAGEMENT, report.RENDERER)
    assert said is not None and "of lane infra, which this version of Knight does not print" in said
    assert report.unprinted(ENGAGEMENT, "knight.report/7") is None

# --- A verdict another table made moves nothing, and locks nothing --------------------------------------------------------


@pytest.fixture
def new_table(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Called, it changes the judge's own number, as an update of Knight would."""
    with monkeypatch.context() as patch:
        def change() -> None:
            patch.setattr(infra, "JUDGE", infra.JUDGE + 1)
            infra.table.cache_clear()
        yield change
    infra.table.cache_clear()


def said(lines: list[Any]) -> str:
    return " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines)


def written(f: dict[str, Any], calls: list[dict[str, Any]], listing: tuple[dict[str, Any], dict[str, int]] | None = None) -> verifier.Outcome:
    """The verdict on `calls` through knight verify's own writer (verifier._append), its check before it writes included; `listing`
    is what it read of the chain, read now when not given."""
    resumed: dict[str, int] = {}
    listed = verifier._listed(ENGAGEMENT, None, resumed=resumed) if listing is None else listing[0]
    assert isinstance(listed, dict), listed
    bodies = [records.open(ENGAGEMENT).read_record(e["data"]) for e in calls]
    return verifier._append(ENGAGEMENT, f, calls[-1], findings._infra_judge(f, bodies), {}, calls, listed=listed, resumed=resumed if listing is None else listing[1])


def test_a_rejection_written_since_the_listing_still_bars_the_new_verdict(new_table: Any) -> None:
    """knight verify writes over the old table's verdict and over that very entry alone."""
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    verdict(f, [nuclei("v1", recorded("detect-ollama")) for _ in range(3)])
    new_table()
    got, resumed = by_id(f["id"]), {}
    listed = verifier._listed(ENGAGEMENT, None, resumed=resumed)
    assert isinstance(listed, dict) and resumed == {f["id"]: [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_replayed"][-1]["seq"]}
    calls = [nuclei("v1", recorded("detect-ollama")) for _ in range(3)]
    entry = audit.append(ENGAGEMENT, findings.REJECTED, {"finding": f["id"], "reason": "closed in another shell"})
    outcome = written(got, calls, (listed, resumed))
    assert outcome.result == "unrecorded" and f"was already moved by audit entry {entry['seq']}" in outcome.reason


def test_a_verdict_written_since_the_listing_still_bars_the_new_verdict(new_table: Any) -> None:
    """knight verify writes over the old table's verdict and over that very entry alone."""
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    verdict(f, [nuclei("v1", recorded("detect-ollama")) for _ in range(3)])
    new_table()
    got, resumed = by_id(f["id"]), {}
    listed = verifier._listed(ENGAGEMENT, None, resumed=resumed)
    assert isinstance(listed, dict) and resumed == {f["id"]: [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_replayed"][-1]["seq"]}
    calls = [nuclei("v1", recorded("detect-ollama")) for _ in range(3)]
    entry = verdict(got, calls)
    outcome = written(got, calls, (listed, resumed))
    assert outcome.result == "unrecorded" and f"was already moved by audit entry {entry['seq']}" in outcome.reason


@pytest.mark.parametrize(("fresh", "moved"), [(recorded("detect-ollama"), "verified"), (GONE, "dropped")], ids=["verified", "dropped"])
def test_a_verdict_another_table_made_moves_nothing_says_so_and_the_finding_is_judged_anew(new_table: Any, capsys: Any, fresh: Any, moved: str) -> None:
    """Failed before: one changed row, and the listing stopped, with every other command of the engagement; and then knight verify's
    own writer refused the new verdict, since the old one had moved the finding."""
    from knight import report

    nuclei("n1", recorded("detect-ollama"))
    f = only()
    entry = verdict(f, [nuclei("v1", fresh) for _ in range(3)])
    assert by_id(f["id"])["status"] == moved
    new_table()
    got, life = by_id(f["id"]), findings.lifecycle(ENGAGEMENT)
    assert (got["status"], got["reproduce"], got["verification"], findings.problems(got)) == ("candidate", {}, None, [])
    words = f"{findings.OLD_TABLE.format(seq=entry['seq'])}; {findings.VERIFY_AGAIN}"
    assert findings.old_table(got, life[f["id"]]) == entry["seq"] and findings.old_verified(got, life[f["id"]]) is (moved == "verified")
    six = said(report.infra_section6(report._Chain(audit.entries(ENGAGEMENT)), [got], life, "any")[0])
    assert words in six and "a later match reported the finding" not in six
    # Whatever --status asks for: the finding was verified until the change, and is a candidate now.
    for asked, code in (([], 0), (["--status", "verified"], 1)):
        assert cli.main(["findings", ENGAGEMENT, *asked]) == code
        assert f"finding {f['id']}: {words}" in capsys.readouterr().err, asked
    outcome = written(got, [nuclei("v2", fresh) for _ in range(3)])
    assert outcome.entry is not None, outcome.reason
    again = outcome.entry
    got, life = by_id(f["id"]), findings.lifecycle(ENGAGEMENT)
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"]["criteria_sha256"]) == (moved, again["seq"], infra.table().sha256)
    assert findings.old_table(got, life[f["id"]]) is None and not findings.old_verified(got, life[f["id"]])


def test_knight_ci_ends_red_when_another_table_had_verified_a_finding_and_says_how_many(new_table: Any) -> None:
    """Failed before: the scan stopped as forged; with the verdict passed over alone, it would have ended green."""
    from knight import ci, sarif

    nuclei("n1", recorded("detect-ollama"))
    nuclei("n2", recorded("detect-flowise"))
    ollama, flowise = (next(f for f in findings.collect(ENGAGEMENT) if f["standards"]["template"] == t) for t in ("knight-agent-ollama", "knight-agent-flowise"))
    verdict(ollama, [nuclei("v1", recorded("detect-ollama")) for _ in range(3)])
    verdict(flowise, [nuclei("v2", GONE) for _ in range(3)])

    def highest() -> Any:
        model = SimpleNamespace(engagement=ENGAGEMENT, head={"seq": audit.entries(ENGAGEMENT)[-1]["seq"]}, renderer="any", public_key=None)
        return ci.highest(model)  # type: ignore[arg-type]

    new_table()
    with pytest.raises(ci.CiError, match="refuses a scan in which 1 finding verified by another table of rules than today's is a candidate again"):
        highest()
    # A look by today's table that decides nothing gives the verified finding back to nobody.
    verdict(by_id(ollama["id"]), [nuclei("v3", GONE), nuclei("v3", recorded("detect-ollama")), nuclei("v3", GONE)])
    with pytest.raises(ci.CiError, match="1 finding verified by another table"):
        highest()
    # Verified again, it is what any verified finding of this lane is to knight ci: one it reads no risk from.
    verdict(by_id(ollama["id"]), [nuclei("v4", recorded("detect-ollama")) for _ in range(3)])
    with pytest.raises(ci.CiError, match=f"only from findings of lane {sarif.WEB_LANE!r}"):
        highest()


def test_only_a_hash_of_a_lane_that_asks_is_another_table() -> None:
    today = infra.table().sha256
    assert findings.other_table("infra", {"table_sha256": "0" * 64}) and not findings.other_table("infra", {"table_sha256": today})
    for stated in (None, "", "0" * 63, "0" * 65, "g" * 64, "A" * 64, 0, ["0" * 64]):
        assert not findings.other_table("infra", {"table_sha256": stated}), stated
    for lane in ("web", "mcp", "scout", "ai", "nowhere", None, ["infra"]):
        assert not findings.other_table(lane, {"table_sha256": "0" * 64}), lane
    assert not findings.other_table("infra", {})


def test_limitations_says_what_a_change_of_the_rules_does_to_older_verdicts() -> None:
    lines = (Path(__file__).resolve().parents[1] / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
    (row,) = [line for line in lines if line.startswith("| A change of Knight's own rules makes a lane's older verdicts count for nothing |")]
    for phrase in ("infra, identity or capture lane", "moves nothing", "are both candidates again", "a fresh signature", "`knight ci` refuses a scan"):
        assert phrase in row, phrase
    assert row.count(" | ") == 2


# --- Piece 3: an id that was once in a set stays there ------------------------------------------------------------------


def test_a_retired_templates_older_record_is_read_and_a_new_output_that_names_it_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """Failed before: there was no retired template. One taken out of its set instead would stop every command of an engagement
    that holds a record of it."""
    from knight import report

    nuclei("n1", recorded("detect-ollama"))
    monkeypatch.setattr(parse, "NUCLEI_RETIRED", frozenset({("detect", "knight-agent-ollama")}))
    f = only()
    assert (f["status"], f["standards"]["template"], findings.problems(f)) == ("candidate", "knight-agent-ollama", [])
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert groups == [] and findings.RETIRED["infra"] in str(skipped) and "no later call brings back a finding a person rejected" in str(skipped)
    # Section 6 and the listing say it too, though nobody ever judged the finding.
    six = said(report.infra_section6(report._Chain(audit.entries(ENGAGEMENT)), [f], {}, "any")[0])
    assert findings.RETIRED["infra"] in six and "has made no fresh nuclei call" not in six and findings.outdated(f, []) == findings.retired(f)


def test_a_retired_template_is_retired_in_its_own_set_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    """One template stands in kev-verify and in file-read. Taken out of one, it is still judged for the other."""
    nuclei("n1", recorded("kev-verify-grafana"), "file-read")
    f = only()
    monkeypatch.setattr(parse, "NUCLEI_RETIRED", frozenset({("kev-verify", "CVE-2021-43798")}))
    old = {**f, "found_by": {**f["found_by"], "profile": "kev-verify"}}
    assert findings.retired(f) is None and findings.problems(f) == [] == findings.problems(old)
    assert findings.RETIRED["infra"] in str(findings.retired(old)) and findings.RETIRED["infra"] in str(findings.LANES["infra"].replayable(old))


def test_the_same_hole_found_by_two_sets_is_one_finding_and_the_first_set_judges_it() -> None:
    nuclei("n1", recorded("kev-verify-grafana"), "kev-verify")
    nuclei("n2", recorded("kev-verify-grafana"), "file-read")
    f = only()
    assert (f["found_by"]["profile"], len(f["sources"])) == ("kev-verify", 2) and findings.problems(f) == []
    ((group,), skipped) = verifier.plan(ENGAGEMENT)
    assert skipped == [] and {c["profile"] for c in group.calls(ENGAGEMENT, "v1")} == {"kev-verify"}


def test_findings_of_two_severities_are_asked_by_their_ids_in_one_group_and_by_two_picks_when_that_named_neither() -> None:
    """Failed before: the light one alone had the whole list asked three times more. In the whole calls one group for both would ask a target every
    light template of the set for one severe finding, so there they stay apart."""
    held = nuclei_list.sets()["detect"]
    severe = next(id_ for id_, one in held.items() if one.severity == "critical")
    said = held[severe]
    match = {**recorded("detect-ollama")[0], "template": severe, "severity": said.severity, "cve": list(said.cve), "cwe": list(said.cwe)}
    nuclei("n1", [*recorded("detect-ollama"), match])
    ((group,), skipped) = verifier.plan(ENGAGEMENT)
    both = ",".join(sorted(("knight-agent-ollama", severe)))
    assert skipped == [] and not group.wide and [c["inputs"] for c in group.calls(ENGAGEMENT, "v1")] == [{"scheme": "http", "port": 3000, "checks": both}] * 3
    small = [nuclei("v1", GONE, checks=both) for _ in range(3)]
    for f in findings.collect(ENGAGEMENT):
        assert verdict(f, small)["data"]["reason"] == infra.SMALL
    groups, skipped = verifier.plan(ENGAGEMENT)
    calls = {g.findings[0]["standards"]["template"]: g.calls(ENGAGEMENT, "v2") for g in groups}
    assert all(g.wide for g in groups) and skipped == [] and {name: [c["inputs"] for c in three] for name, three in calls.items()} == {
        "knight-agent-ollama": [{"scheme": "http", "port": 3000, "checks": "all"}] * 3, severe: [{"scheme": "http", "port": 3000, "checks": "critical"}] * 3}


def test_small_calls_that_miss_a_finding_leave_it_open_and_the_next_plan_asks_the_whole_list() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f, name = only(), "knight-agent-ollama"

    def asked() -> tuple[str, bool]:
        ((group,), _skipped) = verifier.plan(ENGAGEMENT)
        (checks,) = {c["inputs"]["checks"] for c in group.calls(ENGAGEMENT, "v0")}
        return checks, group.wide

    assert asked() == (name, False)
    entry = verdict(f, [nuclei("v1", GONE, checks=name) for _ in range(3)])
    assert (entry["kind"], entry["data"]["reason"], by_id(f["id"])["status"]) == ("finding_replay_inconclusive", infra.SMALL, "candidate")
    assert asked() == ("all", True)
    # One small call among the three is enough.
    assert verdict(f, [nuclei("v2", GONE), nuclei("v2", GONE), nuclei("v2", GONE, checks=name)])["data"]["reason"] == infra.SMALL
    # A later match begins it anew.
    nuclei("n2", recorded("detect-ollama"))
    assert asked() == (name, False)
    f = only()
    verdict(f, [nuclei("v3", GONE, checks=name) for _ in range(3)])
    # The whole calls may drop it. When they settle nothing, the small ones come first again.
    verdict(f, [nuclei("v4", GONE), nuclei("v4", GONE), nuclei("v4", [summary("403")])])
    assert asked() == (name, False)
    verdict(f, [nuclei("v5", GONE) for _ in range(3)])
    assert by_id(f["id"])["status"] == "dropped"


def test_a_drop_written_on_small_calls_is_refused_when_the_chain_is_read() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    verdict(f, [nuclei("v1", GONE, checks="knight-agent-ollama") for _ in range(3)], "finding_dropped", result="not_reproduced", reason=infra.GONE, named=0)
    with pytest.raises(findings.FindingError, match="does not hold when its fresh calls are judged again"):
        findings.collect(ENGAGEMENT)


def test_three_small_calls_that_name_it_verify_it() -> None:
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    verdict(f, [nuclei("v1", recorded("detect-ollama"), checks="knight-agent-ollama") for _ in range(3)])
    assert by_id(f["id"])["status"] == "verified" and findings.problems(by_id(f["id"])) == []


def test_a_services_finding_is_asked_by_its_ports_own_pick() -> None:
    """A plan counts any finished call of that set as its port's, so no call of a part of it is made."""
    found = {"found_by": {"profile": "services"}, "standards": {"template": "ftp-detect"}}
    assert findings._infra_together([found], False) == {"checks": "all"}


def test_a_run_a_filter_answered_with_one_page_never_drops_a_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    # Failed before: another template still matched at the front page, so the run kept its list, and one page for every other address read as the
    # platform gone.
    nuclei("n1", recorded("detect-ollama"))
    f = only()
    fresh = [nuclei("v1", GONE) for _ in range(3)]
    bodies = [dict(records.open(ENGAGEMENT).read_record(e["data"])) for e in fresh]
    assert findings._infra_judge(f, bodies).result == "not_reproduced"
    for body in bodies:
        body["nuclei_requests"] = body["nuclei_requests"] | {"one_page": True}
    got = findings._infra_judge(f, bodies)
    assert (got.result, got.reason) == ("inconclusive", infra.UNANSWERED)
    # One such run of the three is enough, and a match it did find still counts.
    for body in bodies[:2]:
        body["nuclei_requests"] = {word: said for word, said in body["nuclei_requests"].items() if word != "one_page"}
    assert findings._infra_judge(f, bodies).result == "inconclusive"
    again = [dict(records.open(ENGAGEMENT).read_record(nuclei("v2", recorded("detect-ollama"))["data"])) | {"nuclei_requests": {"asked": 14, "unanswered": 0, "one_page": True}}
             for _ in range(3)]
    assert findings._infra_judge(f, again).result == "reproduced"
