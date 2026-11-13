"""The finding lifecycle read from the audit chain: verdict entries move a finding, `collect` fills `reproduce` and
`verification` from the first verdict that moved it and judges every verdict again as it reads, an inconclusive entry
moves nothing, the attempt log lists the verdicts, and the tester of record drops a finding with a signed
`finding_rejected` entry.

The setup writes records and chain entries the way the run loop and `knight verify` do, with run.write_record and
plain audit.append, so what each test exercises is the reader.

The four documents in tests/fixtures/findings are real `knight.finding/1` output: `collect` wrote them from the chain
`four_kinds` builds, before the schema took a second id, dumped with sorted keys. They are never regenerated, so they
stay what a finding/1 reader saw. The tests compare their key sets, ids and validity, never their bytes, since a
verdict's time comes from the chain's clock."""

import dataclasses
import importlib.util
import json
from pathlib import Path

import pytest
import sealed

from knight import audit, authenticator, cli, decision, findings, parse, records, run, sarif, scope, verifier
from knight.verify import web
from softauth import SoftAuthenticator
from test_decision import keys, signed  # noqa: F401 - fixture
from test_passkey_signing import enrolled, no_authenticator
from test_run import home  # noqa: F401 - fixture

ROOT = Path(__file__).resolve().parents[1]
ZAP_JUICE_SHOP = ROOT / "tests" / "fixtures" / "zap" / "juice-shop-baseline.json"
REPLIES = ROOT / "tests" / "fixtures" / "replay"
ENGAGEMENT = "lab-001"
APPROVED = "172.18.0.2"
SCAN = {
    "engagement": ENGAGEMENT,
    "run_id": "z1",
    "lane": "web",
    "tool": "zap",
    "profile": "baseline",
    "target": "juice-shop.lab.test",
    "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3},
}
VERIFIER = {"kind": "verifier", "name": "knight verify"}
VERDICT_KINDS = ("finding_replayed", "finding_dropped", "finding_replay_inconclusive")


def scan(run_id="z1"):
    """A finished ZAP baseline of Juice Shop: its record written and its call entry appended, as the run loop does."""
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    res = run.Result("done", {**SCAN, "run_id": run_id, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts)
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})
    return last_call()


def last_call():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def csp_at_root():
    """The candidate for ZAP rule 10038 (no Content-Security-Policy header) at /."""
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == "/" and f["standards"]["zap_plugin_id"] == 10038]
    return f


def request_of(finding):
    loc = finding["location"]
    header = findings.host_header(loc["host"], loc["scheme"], loc["port"])
    _, sha256 = findings.request_bytes(loc["method"], loc["path"], header)
    return {"method": loc["method"], "url": f"{loc['scheme']}://{header}{loc['path']}", "param": loc["param"], "request_sha256": sha256}


def replay(finding, fixture, run_id="v1", status="done", inputs=None, reply_sha256=None, **replay_of):
    """A replay call of the finding's request whose three replies are a fixture's, as the run loop records it; its chain entry.

    `inputs` changes the call's typed inputs and `reply_sha256` the request hash the replies carry, for the cases a
    reader must refuse.
    """
    loc, sha256 = finding["location"], request_of(finding)["request_sha256"]
    said = reply_sha256 or sha256
    out = b"".join(json.dumps({**json.loads(line), "request_sha256": said}).encode() + b"\n" for line in (REPLIES / fixture).read_text().splitlines())
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, out)
    named = {"finding": finding["id"], "tool": "zap", "profile": "baseline", "request_sha256": sha256, **replay_of}
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "replay", "profile": "request", "target": SCAN["target"],
            "inputs": {"finding": finding["id"], "scheme": loc["scheme"], "port": loc["port"], **(inputs or {})}, "resolved_address": APPROVED, "replay_of": named}
    responses = [{"target": SCAN["target"], **r} for r in parse.replay_v1(out)] if status == "done" else None
    run.write_record(run.Result(status, call, evidence_sha256=ev, responses=responses), {})
    return last_call()


def verdict(kind, finding, rep, **change):
    """The verdict entry `knight verify` appends for a finding judged on a replay call's record."""
    data = rep["data"]
    body = records.open(ENGAGEMENT).read_record(data)
    got = web.judge(finding, body.get("responses") or [])
    entry = {
        "finding": finding["id"],
        "replay_entry": rep["seq"],
        "run_id": data["run_id"],
        "record": data["record"],
        "record_sha256": data["record_sha256"],
        "evidence_sha256": data["evidence_sha256"],
        "request": request_of(finding),
        "criteria": got.criteria,
        "met": got.met,
        "result": got.result,
        "reason": got.reason,
        "table_sha256": web.table().sha256,
        "by": dict(VERIFIER),
    }
    return audit.append(ENGAGEMENT, kind, {**entry, **change})


def by_id(fid):
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["id"] == fid]
    return f


def test_a_replay_verdict_moves_a_candidate_to_verified_and_fills_reproduce(home, capsys):
    # Exit criterion, unit half: a ZAP baseline finding confirmed by an independent replay, its reproduce block from chain entries.
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    v = verdict("finding_replayed", f, rep)
    got = by_id(f["id"])
    assert got["status"] == "verified"
    assert findings.problems(got) == []
    r = got["reproduce"]
    assert r["chain_seq"] == rep["seq"] and r["run_id"] == "v1" and r["evidence_sha256"] == rep["data"]["evidence_sha256"]
    assert (r["lane"], r["tool"], r["profile"]) == ("web", "replay", "request")
    assert r["request"] == request_of(f) and r["request"]["url"] == "http://juice-shop.lab.test:3000/"
    assert r["criteria"] == web.judge(f, records.open(ENGAGEMENT).read_record(rep["data"])["responses"]).criteria
    assert got["verification"] == {"result": "reproduced", "by": VERIFIER, "time": v["time"], "chain_seq": v["seq"],
                                   "evidence_sha256": r["evidence_sha256"], "reason": v["data"]["reason"]}
    # Every other finding stays a candidate.
    assert {g["status"] for g in findings.collect(ENGAGEMENT) if g["id"] != f["id"]} == {"candidate"}
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert f"replay entry {rep['seq']}" in capsys.readouterr().out


def unvouched(case, f):
    """A verdict whose replay entry the chain does not vouch for, one way per case; returns what the message names."""
    if case == "no such entry":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"), replay_entry=999)
        return "entry 999"
    if case == "the scan itself":
        rep = replay(f, "10038-positive.jsonl")
        verdict("finding_replayed", f, rep, replay_entry=0)
        return "not a done replay call"
    if case == "a failed call":
        rep = replay(f, "10038-positive.jsonl", status="failed")
        audit.append(ENGAGEMENT, "finding_replayed", {**verdict_data(f, rep), "result": "reproduced"})
        return "not a done replay call"
    if case == "another request":
        rep = replay(f, "10038-positive.jsonl", request_sha256="e" * 64)
        verdict("finding_replayed", f, rep)
        return "another request"
    if case == "another record":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"), record="planted.json")
        return "does not match its replay entry"
    if case == "written by a tester":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"), by={"kind": "tester", "name": "operator-1"})
        return "was not written by knight verify"
    if case == "an unknown finding":
        rep = replay(f, "10038-positive.jsonl")
        audit.append(ENGAGEMENT, "finding_replayed", {**verdict_data(f, rep), "finding": "F-" + "0" * 16, "result": "reproduced"})
        return "which no record the audit chain vouches for reported"
    if case == "another scheme":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl", inputs={"scheme": "https"}))
        return "a replay of another request"
    if case == "another source":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl", profile="active"))
        return "a replay of another request"
    if case == "a record that names another replay":
        # The record's call names another finding than its chain entry does; the run loop writes both from one call.
        real = run._record_call
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(run, "_record_call", lambda result, extra, path, sha: real(
                dataclasses.replace(result, call={**result.call, "replay_of": {**result.call["replay_of"], "finding": "F-" + "1" * 16}}), extra, path, sha))
            rep = replay(f, "10038-positive.jsonl")
        assert rep["data"]["replay_of"]["finding"] != f["id"]
        verdict("finding_replayed", f, rep)
        return "a replay of another request"
    if case == "a verdict naming another request":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"), request={**request_of(f), "param": "q"})
        return "names a request other than the one its finding was seen with"
    if case == "an inconclusive verdict on a failed replay of another request":
        rep = replay(f, "10038-positive.jsonl", status="failed", request_sha256="e" * 64)
        audit.append(ENGAGEMENT, "finding_replay_inconclusive", {**verdict_data(f, rep), "result": "inconclusive"})
        return "a replay of another request"
    if case == "replies to another request":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl", reply_sha256="d" * 64), criteria=[], met=[], reason="x")
        return "holds no replies to this finding's request"
    if case == "another port":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl", inputs={"port": 3001}))
        return "a replay of another request"
    if case in ("other evidence", "another record hash", "another run"):
        key, value = {"other evidence": ("evidence_sha256", "f" * 64), "another record hash": ("record_sha256", "f" * 64), "another run": ("run_id", "other")}[case]
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"), **{key: value})
        return f"names a {key} that does not match its replay entry"
    if case == "a replay written after the verdict":
        rep = replay(f, "10038-positive.jsonl")
        v = verdict("finding_replayed", f, rep, replay_entry=rep["seq"] + 2)
        later = replay(f, "10038-positive.jsonl", run_id="v2")
        assert later["seq"] == v["seq"] + 1 == rep["seq"] + 2
        return f"names replay entry {later['seq']}, which is not an entry before it"
    # The judge's own result with one other field changed: the reader compares each, so each is caught.
    if case == "a reason the judge did not give":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"), reason="all 3 replies met every criterion, trust me")
        return "judged again"
    if case == "a met list the judge did not give":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"), met=[True, True, None])
        return "judged again"
    if case == "criteria the judge did not give":
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"), criteria=[])
        return "judged again"
    if case == "a drop that states reproduced":
        verdict("finding_dropped", f, replay(f, "10038-positive.jsonl"))
        return "states result 'reproduced', and that kind states not_reproduced"
    raise AssertionError(case)


def verdict_data(f, rep):
    d = rep["data"]
    return {"finding": f["id"], "replay_entry": rep["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
            "evidence_sha256": d["evidence_sha256"], "request": request_of(f), "criteria": [], "met": [], "reason": "x",
            "table_sha256": web.table().sha256, "by": dict(VERIFIER)}


@pytest.mark.parametrize("case", ["no such entry", "the scan itself", "a failed call", "another request", "another record", "written by a tester",
                                  "an unknown finding", "another scheme", "another source", "a record that names another replay",
                                  "a verdict naming another request", "an inconclusive verdict on a failed replay of another request",
                                  "replies to another request", "a reason the judge did not give", "a met list the judge did not give",
                                  "criteria the judge did not give", "a drop that states reproduced", "another port", "other evidence",
                                  "another record hash", "another run", "a replay written after the verdict"])
def test_a_verdict_whose_replay_the_chain_does_not_vouch_for_stops_the_listing(home, case):
    scan()
    f = csp_at_root()
    message = unvouched(case, f)
    with pytest.raises(findings.FindingError, match=message):
        findings.collect(ENGAGEMENT)


def test_a_replay_older_than_the_finding_cannot_speak_for_it(home):
    raw = ZAP_JUICE_SHOP.read_bytes()
    (alert,) = [a for a in parse.zap_json_v1(raw) if a["path"] == "/" and a["plugin_id"] == 10038]
    source = {"run_id": "z1", "chain_seq": 1, "record": "x.json", "record_sha256": "a" * 64, "evidence_sha256": "b" * 64, "resolved_address": APPROVED}
    f = findings.candidate(ENGAGEMENT, {**SCAN, "resolved_address": APPROVED}, {"target": SCAN["target"], **alert}, source)
    rep = replay(f, "10038-positive.jsonl")
    scan()
    assert csp_at_root()["id"] == f["id"]
    v = verdict("finding_replayed", f, rep)
    # The verdict is listed and moves nothing: the finding stays a candidate the next knight verify replays.
    got = by_id(f["id"])
    assert got["status"] == "candidate" and got["reproduce"] == {} and got["verification"] is None
    assert v["seq"] in [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]]


@pytest.mark.parametrize("kind", ["finding_dropped", "finding_replay_inconclusive"])
def test_a_verdict_on_a_replay_a_later_scan_overtook_moves_nothing(home, kind):
    # Another shell's baseline reports the finding again between the replay call and its verdict.
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-negative.jsonl" if kind == "finding_dropped" else "mixed.jsonl")
    scan("z2")
    v = verdict(kind, f, rep)
    got = by_id(f["id"])
    assert got["status"] == "candidate" and len(got["sources"]) == 2 and got["verification"] is None
    assert [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]] == [rep["seq"], v["seq"]]


def test_a_verdict_the_judge_does_not_repeat_stops_the_listing(home):
    scan()
    f = csp_at_root()
    # Every reply carried the header, so the judge says not_reproduced; a verdict that says reproduced is forged or stale.
    rep = replay(f, "10038-negative.jsonl")
    verdict("finding_replayed", f, rep, result="reproduced", met=[True, True, True], reason="all 3 replies met every criterion")
    with pytest.raises(findings.FindingError, match="judged again"):
        findings.collect(ENGAGEMENT)


def test_a_drop_the_judge_does_not_repeat_stops_the_listing(home):
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    verdict("finding_dropped", f, rep, result="not_reproduced")
    with pytest.raises(findings.FindingError, match="judged again"):
        findings.collect(ENGAGEMENT)


def test_the_first_verdict_that_moves_a_finding_is_the_one_it_keeps(home):
    scan()
    f = csp_at_root()
    first = verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"))
    # A later replay that misses gives a drop the judge repeats, and it still moves nothing: verified has no row for it.
    second = verdict("finding_dropped", f, replay(f, "10038-negative.jsonl", run_id="v2"))
    got = by_id(f["id"])
    assert got["status"] == "verified"
    assert got["verification"]["chain_seq"] == first["seq"] and got["verification"]["result"] == "reproduced"
    assert got["reproduce"]["chain_seq"] == first["data"]["replay_entry"]
    assert second["seq"] in [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]]
    assert findings.problems(got) == []


def test_a_verdict_after_the_head_moves_nothing_at_the_head(home, capsys):
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    v = verdict("finding_replayed", f, rep)
    assert by_id(f["id"])["status"] == "verified"
    # At the replay call, before the verdict, the finding is still a candidate and its lifecycle ends there.
    (at,) = [g for g in findings.collect(ENGAGEMENT, upto=rep["seq"]) if g["id"] == f["id"]]
    assert at["status"] == "candidate" and at["reproduce"] == {} and at["verification"] is None
    assert [e["seq"] for e in findings.lifecycle(ENGAGEMENT, upto=rep["seq"])[f["id"]]] == [rep["seq"]]
    assert [e["seq"] for e in findings.lifecycle(ENGAGEMENT, upto=v["seq"])[f["id"]]] == [rep["seq"], v["seq"]]
    assert cli.main(["findings", ENGAGEMENT, "--status", "verified", "--at", str(rep["seq"])]) == 1
    assert cli.main(["findings", ENGAGEMENT, "--status", "verified", "--at", str(v["seq"])]) == 0
    assert f["id"] in capsys.readouterr().out


def test_a_dropped_finding_a_source_newer_than_its_verdict_reopens_as_a_candidate(home):
    # A source newer than the verdict reopens the drop, as _judged_again reopens a replay a
    # source made stale, so the next knight verify replays it again and a target cannot make a drop permanent.
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-negative.jsonl")
    v = verdict("finding_dropped", f, rep)
    assert by_id(f["id"])["status"] == "dropped"
    scan("z2")
    got = by_id(f["id"])
    assert got["status"] == "candidate" and len(got["sources"]) == 2
    assert got["reproduce"] == {} and got["verification"] is None
    assert findings.problems(got) == []
    # The drop verdict still named the finding; a source after it reopened the finding to a candidate.
    assert v["seq"] in [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]]
    assert any(s["chain_seq"] > v["seq"] for s in got["sources"])
    # knight verify now lists it among the candidates to replay again.
    groups, _skipped = verifier.plan(ENGAGEMENT)
    assert f["id"] in [g["id"] for group in groups for g in group.findings]


def test_collect_with_reopen_off_keeps_a_drop_a_later_scan_reported_again_final(home):
    # A report rendered as knight.report/1 or knight.report/2 reads the chain as it was read when a drop was
    # final. With reopen off the drop keeps its verdict and gains the later source, and a verdict on later replays moves
    # nothing; the default read reopens it and that verdict moves it. The entries each finding names are the same.
    scan()
    f = csp_at_root()
    drop = verdict("finding_dropped", f, replay(f, "10038-negative.jsonl"))
    scan("z2")

    def read(**how):
        (got,) = [g for g in findings.collect(ENGAGEMENT, **how) if g["id"] == f["id"]]
        return got

    final = read(reopen=False)
    assert final["status"] == "dropped" and len(final["sources"]) == 2
    assert final["verification"]["chain_seq"] == drop["seq"] and final["reproduce"]["chain_seq"] == drop["data"]["replay_entry"]
    assert read()["status"] == read(reopen=True)["status"] == "candidate"
    later = verdict("finding_replayed", f, replay(f, "10038-positive.jsonl", run_id="v2"))
    assert read(reopen=False)["status"] == "dropped" and read(reopen=False)["verification"]["chain_seq"] == drop["seq"]
    assert read()["status"] == "verified" and read()["verification"]["chain_seq"] == later["seq"]
    assert [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]][-1] == later["seq"]


def test_a_verified_finding_a_later_scan_reports_again_stays_verified(home):
    # The reopen is the drop's alone: a verified finding a scan newer than its verdict reports again keeps its verdict
    # and only gains the source. This holds the reopen to finding_dropped, not every move.
    scan()
    f = csp_at_root()
    v = verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"))
    assert by_id(f["id"])["status"] == "verified"
    scan("z2")
    got = by_id(f["id"])
    assert got["status"] == "verified" and len(got["sources"]) == 2
    assert got["verification"] is not None and got["verification"]["chain_seq"] == v["seq"]
    assert any(s["chain_seq"] > v["seq"] for s in got["sources"])
    assert findings.problems(got) == []


def test_a_verdict_between_a_drop_and_the_scan_that_reopens_it_moves_nothing(home):
    # The drop reopens when the walk reaches the scan that reports the finding again, not at the drop, so a
    # verdict written between the two is read against the drop and moves nothing, as knight verify's append check read
    # it. Before, the drop reopened at its own entry and that verdict verified the finding on a replay older than the scan.
    scan()
    f = csp_at_root()
    drop = verdict("finding_dropped", f, replay(f, "10038-negative.jsonl"))
    verdict("finding_replayed", f, replay(f, "10038-positive.jsonl", run_id="v2"))
    assert by_id(f["id"])["status"] == "dropped"
    again = scan("z2")
    got = by_id(f["id"])
    assert got["status"] == "candidate" and got["verification"] is None and got["reproduce"] == {}
    assert [s["chain_seq"] for s in got["sources"]][-1] == again["seq"] > drop["seq"]
    assert findings.problems(got) == []


def test_a_reopened_drop_a_later_replay_verified_stays_verified_at_the_next_scan(home):
    # A scan reopens a drop once: after the reopen a fresh verdict verified the finding, and a third scan that reports it
    # again leaves it verified, since only a verifier drop reopens and this drop was already reopened.
    scan()
    f = csp_at_root()
    verdict("finding_dropped", f, replay(f, "10038-negative.jsonl"))
    scan("z2")
    assert by_id(f["id"])["status"] == "candidate"
    v = verdict("finding_replayed", f, replay(f, "10038-positive.jsonl", run_id="v2"))
    assert by_id(f["id"])["status"] == "verified"
    third = scan("z3")
    got = by_id(f["id"])
    assert got["status"] == "verified" and got["verification"]["chain_seq"] == v["seq"]
    assert [s["chain_seq"] for s in got["sources"]][-1] == third["seq"] > v["seq"]
    assert findings.problems(got) == []


def test_a_dropped_finding_with_no_source_after_its_verdict_stays_dropped(home):
    # Only a source strictly newer than the verdict reopens the drop; with none after it, the finding stays dropped.
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-negative.jsonl")
    v = verdict("finding_dropped", f, rep)
    got = by_id(f["id"])
    assert got["status"] == "dropped" and len(got["sources"]) == 1
    assert got["verification"]["result"] == "not_reproduced" and got["verification"]["chain_seq"] == v["seq"]
    assert "content-security-policy" in got["verification"]["reason"]
    assert all(s["chain_seq"] < v["seq"] for s in got["sources"])
    assert findings.problems(got) == []


def test_an_inconclusive_entry_moves_nothing(home):
    scan()
    f = csp_at_root()
    rep = replay(f, "mixed.jsonl")
    # The entry also carries a failure class; without it the field is left out.
    extra = {"failure_class": "target"} if importlib.util.find_spec("knight.failure") else {}
    v = verdict("finding_replay_inconclusive", f, rep, **extra)
    assert v["data"]["result"] == "inconclusive"
    got = by_id(f["id"])
    assert got["status"] == "candidate" and got["reproduce"] == {} and got["verification"] is None
    life = findings.lifecycle(ENGAGEMENT)
    assert [e["seq"] for e in life[f["id"]]] == [rep["seq"], v["seq"]]
    assert ("failure_class" in life[f["id"]][-1]["data"]) is bool(extra)
    # A finding nothing named has an empty list.
    assert all(life[g["id"]] == [] for g in findings.collect(ENGAGEMENT) if g["id"] != f["id"])


def test_an_inconclusive_entry_for_a_failed_replay_moves_nothing(home):
    scan()
    f = csp_at_root()
    rep = replay(f, "error.jsonl", status="failed")
    audit.append(ENGAGEMENT, "finding_replay_inconclusive", {**verdict_data(f, rep), "result": "inconclusive", "failure": "tool"})
    assert by_id(f["id"])["status"] == "candidate"


def test_the_attempt_log_lists_verdicts(home, capsys):
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    v = verdict("finding_replayed", f, rep)
    (other,) = [g for g in findings.collect(ENGAGEMENT) if g["location"]["path"] == "/ftp" and g["standards"]["zap_plugin_id"] == 10038]
    rep2 = replay(other, "mixed.jsonl", run_id="v2")
    i = verdict("finding_replay_inconclusive", other, rep2)
    assert cli.main(["audit", "attempts", ENGAGEMENT, "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [e["kind"] for e in listed] == ["call", "call", "finding_replayed", "call", "finding_replay_inconclusive"]
    assert [e["seq"] for e in listed] == sorted(e["seq"] for e in listed)
    assert cli.main(["audit", "attempts", ENGAGEMENT]) == 0
    out = capsys.readouterr().out
    assert f"verdict reproduced {f['id']} replay entry {rep['seq']}" in out
    assert f"verdict inconclusive {other['id']} replay entry {rep2['seq']}" in out
    assert v["data"]["reason"] in out and i["data"]["reason"] in out


def test_verifier_entries_are_facts(home):
    # Pinned: a verdict changes what a plan was made from, so a plan made before it is stale (decision 0019, 06 section on findings).
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    head = {"seq": rep["seq"], "hash": rep["hash"]}
    for kind in VERDICT_KINDS:
        assert kind not in decision.NO_FACT
    v = verdict("finding_replayed", f, rep)
    assert [e["seq"] for e in decision.moved(audit.entries(ENGAGEMENT), head)] == [v["seq"]]


def test_request_resends_only_zap_baseline_work_and_takes_the_host_from_the_call(home):
    # Work above scan class is not resent in M3: a finding whose first source is another ZAP profile is refused by name.
    raw = ZAP_JUICE_SHOP.read_bytes()
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    other = {**SCAN, "profile": "active", "resolved_address": APPROVED}
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("done", other, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    f = csp_at_root()
    assert f["found_by"]["profile"] == "active"
    with pytest.raises(findings.FindingError) as got:
        findings.request(ENGAGEMENT, f["id"], SCAN["target"], APPROVED, "http", 3000)
    assert str(got.value) == f"finding {f['id']} was found by zap/active; only a finding from ZAP's baseline is replayed"


def test_request_for_a_finding_on_the_approved_address_sends_that_address_as_host(home):
    raw = ZAP_JUICE_SHOP.read_bytes().replace(b"http://juice-shop.lab.test:3000", f"http://{APPROVED}:3000".encode())
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("done", {**SCAN, "resolved_address": APPROVED}, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts),
                     {"origin": {"scheme": "http", "port": 3000}})
    f = csp_at_root()
    assert f["location"]["host"] == APPROVED
    got = findings.request(ENGAGEMENT, f["id"], SCAN["target"], APPROVED, "http", 3000)
    assert (got["host_header"], got["url"]) == (f"{APPROVED}:3000", f"http://{APPROVED}:3000/")
    with pytest.raises(findings.FindingError, match="neither this call's target juice-shop.lab.test nor the address the gate approved"):
        findings.request(ENGAGEMENT, f["id"], SCAN["target"], None, "http", 3000)


def test_an_inconclusive_verdict_with_no_replay_entry_is_accepted_and_moves_nothing(home):
    # knight verify writes this for a group whose call never reached the chain, a halt before it started for one.
    scan()
    f = csp_at_root()
    loose = audit.append(ENGAGEMENT, "finding_replay_inconclusive", {
        "finding": f["id"], "replay_entry": None, "run_id": None, "record": None, "record_sha256": None, "evidence_sha256": None,
        "request": request_of(f), "criteria": web.judge(f, []).criteria, "met": [], "result": "inconclusive",
        "reason": "the replay call was halted, so it gave no replies to judge: halted", "table_sha256": web.table().sha256, "by": dict(VERIFIER)})
    got = by_id(f["id"])
    assert got["status"] == "candidate" and got["verification"] is None and got["reproduce"] == {}
    assert [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]] == [loose["seq"]]
    # It holds the finding nowhere: a later replay's verdict still moves it.
    rep = replay(f, "10038-positive.jsonl")
    verdict("finding_replayed", f, rep)
    assert by_id(f["id"])["status"] == "verified"


# --- the tester of record (decision 0019, point 4) -----------------------------------

REASON = "the header is set by the proxy in front of the lab, which the client does not run"


def reject_args(path, keys, fid, *extra, reason=REASON):
    return ["findings", "reject", ENGAGEMENT, fid, "--reason", reason, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), *extra]


def rejections():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_rejected"]


def test_a_signed_rejection_drops_the_finding_with_its_reason(tmp_path, home, keys, capsys):
    # Decision 0019, point 4: only the tester of record rejects, and the move is a signed chain entry the reader follows.
    assert ("candidate", "finding_rejected", "dropped", "tester") in findings.TRANSITIONS
    assert ("verified", "finding_rejected", "dropped", "tester") in findings.TRANSITIONS
    path = signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    other = next(g for g in findings.collect(ENGAGEMENT) if g["id"] != f["id"])
    # A candidate is rejected.
    assert cli.main(reject_args(path, keys, other["id"])) == 0
    (entry,) = rejections()
    assert f"rejected finding {other['id']}" in capsys.readouterr().out
    data = entry["data"]
    assert set(data) == {"finding", "reason", "statement", "signature", "signer"}
    assert data["finding"] == other["id"] and data["reason"] == REASON and data["signer"]["kind"] == "ed25519"
    said = json.loads(data["statement"])
    assert (said["engagement"], said["finding"], said["reason"], said["operator"]) == (ENGAGEMENT, other["id"], REASON, "operator-1")
    scope._public_key(keys[1]).verify(bytes.fromhex(data["signature"]), data["statement"].encode())
    got = by_id(other["id"])
    assert got["status"] == "dropped" and got["reproduce"] == {} and findings.problems(got) == []
    assert got["verification"] == {"result": "rejected", "by": {"kind": "tester", "name": "operator-1"}, "time": entry["time"],
                                   "chain_seq": entry["seq"], "evidence_sha256": None, "reason": REASON}
    assert findings.lifecycle(ENGAGEMENT)[other["id"]] == [entry]
    # At the head before the entry it is still a candidate.
    (before,) = [g for g in findings.collect(ENGAGEMENT, upto=entry["seq"] - 1) if g["id"] == other["id"]]
    assert before["status"] == "candidate"
    # A verified finding is rejected too, and keeps the replay that verified it.
    rep = replay(f, "10038-positive.jsonl")
    v = verdict("finding_replayed", f, rep)
    assert cli.main(reject_args(path, keys, f["id"])) == 0
    second = rejections()[-1]
    got = by_id(f["id"])
    assert got["status"] == "dropped" and got["verification"]["result"] == "rejected" and got["verification"]["by"]["kind"] == "tester"
    assert got["reproduce"]["chain_seq"] == rep["seq"] and findings.problems(got) == []
    assert [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]] == [rep["seq"], v["seq"], second["seq"]]
    # A dropped finding, and one the chain never reported, are refused, and nothing is written.
    capsys.readouterr()
    assert cli.main(reject_args(path, keys, f["id"])) == 2
    assert "already dropped" in capsys.readouterr().err
    assert cli.main(reject_args(path, keys, "F-" + "0" * 16)) == 2
    assert "no finding" in capsys.readouterr().err
    assert cli.main(reject_args(path, keys, other["id"], reason=" ")) == 2
    assert len(rejections()) == 2
    # A rejection entry whose statement names another finding than the entry does stops the listing.
    third = next(g for g in findings.collect(ENGAGEMENT) if g["status"] == "candidate")
    audit.append(ENGAGEMENT, "finding_rejected", {**data, "finding": third["id"]})
    with pytest.raises(findings.FindingError, match="statement"):
        findings.collect(ENGAGEMENT)


def test_a_rejection_with_the_key_file_alone_is_refused_when_approvers_are_pinned(tmp_path, home, keys, monkeypatch, capsys):
    owner = SoftAuthenticator()
    path = enrolled(tmp_path, keys, owner)
    scan()
    f = csp_at_root()
    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    assert cli.main(reject_args(path, keys, f["id"])) == 2
    assert "no authenticator answered" in capsys.readouterr().err
    assert cli.main(reject_args(path, keys, f["id"], "--no-passkey")) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err
    with pytest.raises(findings.FindingError, match="needs a passkey signature from a listed approver to reject a finding"):
        findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    assert rejections() == [] and by_id(f["id"])["status"] == "candidate"
    # The listed passkey signs it: the chain names the signer and keeps only the assertion's digest.
    monkeypatch.setattr(authenticator, "signer", lambda method: owner.signer())
    assert cli.main(reject_args(path, keys, f["id"])) == 0
    assert "signed with passkey laptop" in capsys.readouterr().out
    (entry,) = rejections()
    signer = entry["data"]["signer"]
    assert signer["kind"] == "webauthn" and signer["name"] == "laptop" and len(signer["signature_sha256"]) == 64
    assert "passkey" not in entry["data"] and "authenticator_data" not in json.dumps(entry["data"])
    assert by_id(f["id"])["status"] == "dropped"


def test_a_rejection_stales_plans_made_before_it(tmp_path, home, keys):
    # Pinned: a rejection changes which findings stand, so a plan made before it is stale (06, the section on findings).
    path = signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    verified = scope.verify(path, keys[1])
    tail = audit.entries(ENGAGEMENT)[-1]
    head = {"seq": tail["seq"], "hash": tail["hash"]}
    assert "finding_rejected" not in decision.NO_FACT
    entry = findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=verified)
    assert [e["seq"] for e in decision.moved(audit.entries(ENGAGEMENT), head)] == [entry["seq"]]


def test_a_verdict_that_lands_while_a_rejection_is_signed_refuses_it(tmp_path, home, keys, monkeypatch):
    # The race the write lock closes: the verifier moves the finding between the read of the head and the append.
    # The rejection was signed over the finding as a candidate, so it must not land over the verdict.
    from knight import passkey

    path = signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    verified = scope.verify(path, keys[1])
    check = passkey.check_document
    landed = []

    def verdict_first(*args, **kwargs):
        landed.append(verdict("finding_replayed", f, rep))
        return check(*args, **kwargs)

    monkeypatch.setattr(passkey, "check_document", verdict_first)
    with pytest.raises(findings.FindingError, match="while this rejection was signed") as caught:
        findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=verified)
    assert f"by a finding_replayed entry at audit chain entry {landed[0]['seq']}" in str(caught.value)
    assert rejections() == [] and audit.entries(ENGAGEMENT)[-1] == landed[0]
    assert by_id(f["id"])["status"] == "verified"


# --- finding/1 documents kept as fixtures ----------------------------------------------

FINDING_1 = ROOT / "tests" / "fixtures" / "findings"
# Each fixture's kind and the status it lists with: a tester's rejection drops a finding as a verifier's drop does.
FOUR_KINDS = {"candidate": "candidate", "verified": "verified", "dropped": "dropped", "rejected": "dropped"}
# The keys a finding/2 web document adds to a finding/1 one: the lane, and in a block the verifier wrote, its replays.
FINDING_2_KEYS = {"lane", "reproduce.replays", "reproduce.replays[].chain_seq", "reproduce.replays[].run_id",
                  "reproduce.replays[].evidence_sha256", "reproduce.replays[].sends"}


def four_kinds(tmp_path, keys):
    """One engagement holding a finding of each kind, written through the chain helpers; the id of each, by kind.

    The verified finding is ZAP rule 10038 at /, reproduced; the dropped one is the same rule at /ftp, which the
    replay did not reproduce; the rejected one is a candidate the tester of record dropped; the candidate is
    rule 10098 at /robots.txt, which nothing named.
    """
    path = signed(tmp_path, keys)
    scan()
    listed = findings.collect(ENGAGEMENT)

    def at(rule, place):
        (f,) = [f for f in listed if f["standards"]["zap_plugin_id"] == rule and f["location"]["path"] == place]
        return f

    verified, dropped, rejected, left = at(10038, "/"), at(10038, "/ftp"), at(10109, "/"), at(10098, "/robots.txt")
    verdict("finding_replayed", verified, replay(verified, "10038-positive.jsonl"))
    verdict("finding_dropped", dropped, replay(dropped, "10038-negative.jsonl", run_id="v2"))
    findings.reject(ENGAGEMENT, rejected["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    return {"candidate": left["id"], "verified": verified["id"], "dropped": dropped["id"], "rejected": rejected["id"]}


def finding_1(kind):
    return json.loads((FINDING_1 / f"finding-1-{kind}.json").read_text(encoding="utf-8"))


def key_paths(doc, at=""):
    """Every key path in a document, with [] for a list's items, so two documents compare by shape and never by value."""
    if isinstance(doc, dict):
        return set().union(*({f"{at}.{k}" if at else k} | key_paths(v, f"{at}.{k}" if at else k) for k, v in doc.items()))
    if isinstance(doc, list):
        return set().union(*(key_paths(v, f"{at}[]") for v in doc))
    return set()


def test_the_four_finding_1_fixtures_validate():
    for kind, status in FOUR_KINDS.items():
        doc = finding_1(kind)
        assert (doc["schema"], doc["status"]) == ("knight.finding/1", status), kind
        assert findings.problems(doc) == [], kind
    assert finding_1("candidate")["reproduce"] == {} and finding_1("candidate")["verification"] is None
    assert finding_1("verified")["verification"]["result"] == "reproduced"
    assert finding_1("dropped")["verification"]["result"] == "not_reproduced" and finding_1("dropped")["reproduce"] != {}
    assert finding_1("rejected")["verification"]["result"] == "rejected" and finding_1("rejected")["reproduce"] == {}


def test_a_chain_of_the_four_kinds_lists_with_the_fixtures_key_sets_and_ids(tmp_path, home, keys):
    ids = four_kinds(tmp_path, keys)
    for kind, fid in ids.items():
        doc, got = finding_1(kind), by_id(fid)
        assert got["id"] == doc["id"] and got["status"] == FOUR_KINDS[kind], kind
        # Every finding/1 key is still there; the only keys added are the ones finding/2 brought.
        assert key_paths(doc) <= key_paths(got), kind
        assert key_paths(got) - key_paths(doc) <= FINDING_2_KEYS, kind


# --- knight.finding/2, the web branch ----------------------------------------------------

def finding_2(kind="verified", replays=None):
    """A finding/1 fixture turned into finding/2 by hand: the second id, the lane from `found_by`, and, in a block the
    verifier wrote, `replays` (by default one entry of three sends at the replay's chain entry)."""
    doc = finding_1(kind)
    doc["schema"], doc["lane"] = "knight.finding/2", doc["found_by"]["lane"]
    rep = doc["reproduce"]
    if rep:
        rep["replays"] = replays if replays is not None else [
            {"chain_seq": rep["chain_seq"], "run_id": rep["run_id"], "evidence_sha256": rep["evidence_sha256"], "sends": web.SENDS}
        ]
    return doc


def test_the_schema_takes_both_ids_and_a_hand_made_web_finding_2_validates():
    doc = finding_2()
    assert doc["lane"] == "web" and [e["sends"] for e in doc["reproduce"]["replays"]] == [3]
    assert findings.problems(doc) == []
    for kind in FOUR_KINDS:
        assert findings.problems(finding_2(kind)) == [], kind
    assert findings.SCHEMA_IDS == ("knight.finding/1", "knight.finding/2")
    assert findings.finding_schema()["properties"]["schema"] == {"enum": list(findings.SCHEMA_IDS)}
    # A verified finding/2 names the replay entries its verdict rests on.
    del doc["reproduce"]["replays"]
    assert "finding.reproduce: missing required field 'replays'" in findings.problems(doc)


def test_a_finding_2_without_a_lane_or_with_another_lane_fails():
    for kind in FOUR_KINDS:
        doc = finding_2(kind)
        del doc["lane"]
        assert "finding: missing required field 'lane'" in findings.problems(doc), kind
    # web is the only lane until the reverse engineering branch adds its own.
    doc = finding_2()
    doc["lane"] = "re"
    assert "finding.lane: 're' is not one of ['web']" in findings.problems(doc)


def test_a_finding_1_document_that_carries_lane_or_replays_fails():
    for kind in FOUR_KINDS:
        doc = finding_1(kind)
        doc["lane"] = "web"
        assert findings.problems(doc) == ["finding.lane: a knight.finding/1 document has no lane; the lane came with knight.finding/2"], kind
    doc = finding_1("verified")
    doc["reproduce"]["replays"] = finding_2()["reproduce"]["replays"]
    assert findings.problems(doc) == ["finding.reproduce: unknown field 'replays'"]


def test_replays_holds_one_to_three_entries_and_nothing_extra():
    (entry,) = finding_2()["reproduce"]["replays"]
    ones = [{**entry, "chain_seq": seq, "sends": 1} for seq in (2, 3, 4)]
    for good in ([entry], ones):
        assert findings.problems(last_of(finding_2(replays=good))) == [], good
    assert "finding.reproduce.replays: needs at least 1 item(s)" in findings.problems(finding_2(replays=[]))
    assert "finding.reproduce.replays: holds 4 items, at most 3 allowed" in findings.problems(finding_2(replays=[*ones, ones[-1]]))
    assert "finding.reproduce.replays[0]: unknown field 'host'" in findings.problems(finding_2(replays=[{**entry, "host": "203.0.113.7"}]))
    for key in ("chain_seq", "run_id", "evidence_sha256", "sends"):
        lacking = {k: v for k, v in entry.items() if k != key}
        assert f"finding.reproduce.replays[0]: missing required field '{key}'" in findings.problems(finding_2(replays=[lacking])), key
    assert "finding.reproduce.replays[0].sends: below 1" in findings.problems(finding_2(replays=[{**entry, "sends": 0}]))
    assert "finding.reproduce.replays[0].sends: above 3" in findings.problems(finding_2(replays=[{**entry, "sends": 4}]))
    doc = finding_2()
    doc["reproduce"]["replay_entries"] = [entry["chain_seq"]]
    assert "finding.reproduce: unknown field 'replay_entries'" in findings.problems(doc)


# --- knight.finding/2: the rules the schema cannot state -----------------------------------

def entries_at(*seqs, sends=1):
    """Replay entries at these chain entries, each with its own run and evidence, carrying `sends` sends apiece."""
    return [{"chain_seq": seq, "run_id": f"v{seq}", "evidence_sha256": f"{seq:064x}", "sends": sends} for seq in seqs]


def last_of(doc):
    """Point the block's run, chain_seq and evidence at its last replay entry, and put the verdict right after the latest
    entry, as a verdict on those entries would. The fixture's one source is at chain entry 1, so entries come after it."""
    rep = doc["reproduce"]
    rep["run_id"], rep["chain_seq"], rep["evidence_sha256"] = (rep["replays"][-1][k] for k in ("run_id", "chain_seq", "evidence_sha256"))
    doc["verification"]["evidence_sha256"] = rep["evidence_sha256"]
    doc["verification"]["chain_seq"] = max(e["chain_seq"] for e in rep["replays"]) + 1
    return doc


def test_replays_must_total_three_sends():
    rep = finding_1("verified")["reproduce"]
    ones = [{"chain_seq": seq, "run_id": rep["run_id"], "evidence_sha256": rep["evidence_sha256"], "sends": 1} for seq in (2, 3, 4)]
    for good in ([{**ones[-1], "sends": 3}], ones):
        assert findings.problems(last_of(finding_2(replays=good))) == [], good
    for short in (ones[1:], [{**ones[-1], "sends": 2}]):
        total = sum(e["sends"] for e in short)
        assert findings.problems(last_of(finding_2(replays=short))) == [f"finding.reproduce.replays: the sends add up to {total}, and a verdict needs {web.SENDS}"], short
    # A drop by the verifier rests on the same three replies.
    assert findings.problems(finding_2("dropped", replays=[{**finding_2("dropped")["reproduce"]["replays"][0], "sends": 2}])) == [
        f"finding.reproduce.replays: the sends add up to 2, and a verdict needs {web.SENDS}"]


def test_the_replay_entries_precede_the_verdict_and_the_last_is_the_blocks_chain_seq():
    order = "finding.reproduce.replays: the entries' chain_seq values {} do not each come after the one before"
    for seqs in ((4, 3, 2), (2, 2, 4)):
        doc = last_of(finding_2(replays=entries_at(*seqs)))
        assert findings.problems(doc) == [order.format(list(seqs))], seqs
    # The verdict comes after every entry: at the last entry, or before it, it fails even when the block names an earlier one.
    for at in (4, 3):
        doc = last_of(finding_2(replays=entries_at(2, 3, 4)))
        doc["verification"]["chain_seq"] = at
        assert f"finding.verification.chain_seq: {at} is not after every replay entry; the last is 4" in findings.problems(doc), at
    doc = finding_2(replays=entries_at(2, 3, 4))
    doc["reproduce"]["chain_seq"] = 3
    doc["verification"]["chain_seq"] = 4
    wrong = findings.problems(doc)
    assert "finding.reproduce.chain_seq: 3 is not the last replay entry's 4" in wrong
    assert "finding.verification.chain_seq: 4 is not after every replay entry; the last is 4" in wrong
    doc = last_of(finding_2(replays=entries_at(2, 3, 4)))
    doc["reproduce"]["evidence_sha256"] = doc["verification"]["evidence_sha256"] = doc["reproduce"]["replays"][0]["evidence_sha256"]
    assert findings.problems(doc) == [f"finding.reproduce.evidence_sha256: {2:064x} is not the last replay entry's {4:064x}"]


def test_a_web_verdict_with_a_foreign_request_fails():
    own = finding_2()["reproduce"]["request"]
    for field, value, line in (
        ("url", "http://203.0.113.7:3000/", f"finding.reproduce.request.url: 'http://203.0.113.7:3000/' is not the finding's own, {own['url']!r}"),
        ("method", "POST", "finding.reproduce.request.method: 'POST' is not a method a replay sends (GET, HEAD)"),
        ("request_sha256", "0" * 64, f"finding.reproduce.request.request_sha256: {'0' * 64} is not the hash of the finding's own request, {own['request_sha256']}"),
    ):
        doc = finding_2()
        doc["reproduce"]["request"][field] = value
        assert line in findings.problems(doc), field
    # A POST the schema takes as a request method is no replay's, and that line is the only one: the method is not also
    # set against the location's, since no replay sends a POST.
    doc = finding_2()
    doc["reproduce"]["request"]["method"] = "POST"
    assert findings.problems(doc) == ["finding.reproduce.request.method: 'POST' is not a method a replay sends (GET, HEAD)"]
    # The hash is of the request the finding was seen with: a HEAD hashed as a HEAD is still another request.
    doc = finding_2()
    loc = doc["location"]
    doc["reproduce"]["request"]["request_sha256"] = findings.request_bytes("HEAD", loc["path"], findings.host_header(loc["host"], loc["scheme"], loc["port"]))[1]
    assert findings.problems(doc) == [f"finding.reproduce.request.request_sha256: {doc['reproduce']['request']['request_sha256']} is not the hash of the finding's own request, {own['request_sha256']}"]
    # The replay call is the replay tool's, of work a replay may come from.
    for field, value in (("lane", "network"), ("tool", "curl"), ("profile", "full")):
        doc = finding_2()
        doc["reproduce"][field] = value
        assert f"finding.reproduce.{field}: {value!r} is not the replay call's {findings.REPLAY_CALL[('lane', 'tool', 'profile').index(field)]!r}" in findings.problems(doc), field
    doc = finding_2()
    doc["found_by"]["profile"] = "full"
    assert findings.problems(doc) == ["finding.found_by: zap/full is not work a replay may come from"]


def test_a_web_block_names_the_request_its_finding_was_seen_with_field_by_field():
    # The block's request is the one knight verify and collect build from the location: method, url, param and hash.
    own, loc = finding_2()["reproduce"]["request"], finding_2()["location"]
    head = findings.request_bytes("HEAD", loc["path"], findings.host_header(loc["host"], loc["scheme"], loc["port"]))[1]
    # A HEAD replay hashed as a HEAD is another request than the GET the finding was seen with.
    doc = finding_2()
    doc["reproduce"]["request"].update(method="HEAD", request_sha256=head)
    assert findings.problems(doc) == ["finding.reproduce.request.method: 'HEAD' is not the method the finding was seen with, 'GET'",
                                      f"finding.reproduce.request.request_sha256: {head} is not the hash of the finding's own request, {own['request_sha256']}"]
    for kind in ("verified", "dropped"):
        doc = finding_2(kind)
        doc["reproduce"]["request"]["param"] = "q"
        assert findings.problems(doc) == ["finding.reproduce.request.param: 'q' is not the finding's own, None"], kind
        del doc["reproduce"]["request"]["param"]
        assert findings.problems(doc) == ["finding.reproduce.request: names no param, and the finding's own is None"], kind
    doc = rejected(finding_2())
    doc["reproduce"]["request"]["method"] = "HEAD"
    assert findings.problems(doc) == ["finding.reproduce.request.method: 'HEAD' is not the method the finding was seen with, 'GET'"]


def moved_to(doc, path):
    """The finding at another path, with its location's url and its block's request moved there too, so only the path differs."""
    loc, req = doc["location"], doc["reproduce"].get("request")
    loc["path"] = path
    loc["url"] = findings._url(loc)
    if req:
        header = findings.host_header(loc["host"], loc["scheme"], loc["port"])
        req["url"] = f"{loc['scheme']}://{header}{path}"
        req["request_sha256"] = findings.request_bytes(loc["method"], path, header)[1]
    return doc


def test_a_filled_web_block_for_a_cut_path_or_a_secret_in_the_path_or_param_fails():
    # findings.request refuses both, so knight verify never replays them and no verifier's block rests on one.
    for make in (lambda: finding_2(), lambda: finding_2("dropped"), lambda: rejected(finding_2())):
        assert findings.problems(moved_to(make(), "/a/b")) == []
        doc = make()
        doc["location"]["path_truncated"] = True
        assert findings.problems(doc) == ["finding.location.path_truncated: the parser cut the path short, and the verifier never replays a cut path"]
        for path in ("/{loot:token}", "/L-0123456789ab"):
            assert findings.problems(moved_to(make(), path)) == [
                f"finding.location.path: {path!r} holds a secret's place, and the verifier never resends a secret"], path
        doc = make()
        doc["location"]["param"] = doc["reproduce"]["request"]["param"] = "{loot:password}"
        assert findings.problems(doc) == ["finding.location.param: '{loot:password}' holds a secret's place, and the verifier never resends a secret"]
    # A candidate was never replayed, so its location is the scanner's as reported.
    doc = finding_2("candidate")
    doc["location"]["path_truncated"] = True
    doc["location"]["param"] = "{loot:password}"
    assert findings.problems(doc) == []


def test_a_filled_web_blocks_location_url_is_the_one_its_own_fields_give():
    for make in (lambda: finding_2(), lambda: finding_2("dropped"), lambda: rejected(finding_2())):
        doc = make()
        own = doc["location"]["url"]
        assert own == findings._url(doc["location"])
        doc["location"]["url"] = "http://juice-shop.lab.test/"
        assert findings.problems(doc) == [f"finding.location.url: 'http://juice-shop.lab.test/' is not the url its own fields give, {own!r}"]
        doc = make()
        doc["location"]["url"] = own + "admin"
        assert findings.problems(doc) == [f"finding.location.url: {own + 'admin'!r} is not the url its own fields give, {own!r}"]


def test_the_blocks_run_id_is_the_last_replay_entrys():
    # As its chain_seq and evidence are: the block names the run of the replay its verdict was judged on.
    for kind in ("verified", "dropped"):
        doc = finding_2(kind)
        last = doc["reproduce"]["replays"][-1]["run_id"]
        doc["reproduce"]["run_id"] = "v9"
        assert findings.problems(doc) == [f"finding.reproduce.run_id: v9 is not the last replay entry's {last}"], kind
    doc = last_of(finding_2(replays=entries_at(2, 3, 4)))
    assert doc["reproduce"]["run_id"] == "v4"
    doc["reproduce"]["replays"][-1]["run_id"] = "v3"
    assert findings.problems(doc) == ["finding.reproduce.run_id: v4 is not the last replay entry's v3"]
    doc = rejected(finding_2())
    doc["reproduce"]["replays"][0]["run_id"] = "v9"
    assert findings.problems(doc) == ["finding.reproduce.run_id: v1 is not the last replay entry's v9"]


def test_no_replay_entry_comes_at_or_before_a_source_the_finding_had_at_its_verdict():
    # As _judged_again reads the chain: a replay no later than a scan that reported the finding before the verdict
    # speaks for an older state of the target, so a verdict on it moves nothing. The fixture's replay is at 2, its verdict at 3.
    line = "finding.reproduce.replays: the entries at chain_seq {} are not after {}, the last source the finding had at its verdict"
    for kind in ("verified", "dropped"):
        doc = finding_2(kind)
        at = doc["reproduce"]["chain_seq"]
        doc["sources"].append({**doc["sources"][0], "run_id": "z2", "chain_seq": at})
        assert findings.problems(doc) == [line.format([at], at)], kind
        # A source reported after the verdict is a later scan seeing the finding again, and unsettles nothing.
        doc["sources"][-1]["chain_seq"] = doc["verification"]["chain_seq"] + 1
        assert findings.problems(doc) == [], kind
    doc = last_of(finding_2(replays=entries_at(1, 2, 3)))
    assert findings.problems(doc) == [line.format([1], 1)]
    doc["sources"].append({**doc["sources"][0], "run_id": "z2", "chain_seq": 2})
    assert findings.problems(doc) == [line.format([1, 2], 2)]
    # A rejection is no verdict on the replay: a scan between the verdict and the rejection leaves the kept block whole.
    doc = rejected(finding_2())
    doc["sources"].append({**doc["sources"][0], "run_id": "z2", "chain_seq": 4})
    assert findings.problems(doc) == []


def through_blocks(kind, replays):
    """A finding/2 whose blocks come from findings.blocks, the seam a verdict on more than one replay call fills a finding
    through: judged on the last of `replays`, with the verdict at the entry after it."""
    doc = finding_2(kind)
    rep, ver, last = doc["reproduce"], doc["verification"], replays[-1]
    doc["reproduce"], doc["verification"] = findings.blocks(rep["request"], rep["criteria"], last["run_id"], last["chain_seq"], last["evidence_sha256"],
                                                            ver["result"], ver["reason"], ver["time"], last["chain_seq"] + 1, replays=replays)
    return doc


def test_blocks_returns_the_replay_entries_it_is_given():
    replays = entries_at(10, 12, 14)
    reproduce, verification = findings.blocks({}, [], "v14", 14, f"{14:064x}", "reproduced", "met", "2026-11-03T00:00:00Z", 15, replays=replays)
    assert reproduce["replays"] == entries_at(10, 12, 14)
    assert (reproduce["run_id"], reproduce["chain_seq"], reproduce["evidence_sha256"]) == ("v14", 14, f"{14:064x}") and verification["chain_seq"] == 15
    # With none given, the block holds the one replay call knight verify makes today, carrying every send.
    reproduce, _ = findings.blocks({}, [], "v14", 14, f"{14:064x}", "reproduced", "met", "2026-11-03T00:00:00Z", 15)
    assert reproduce["replays"] == [{"chain_seq": 14, "run_id": "v14", "evidence_sha256": f"{14:064x}", "sends": web.SENDS}]


def test_a_three_entry_verdict_validates():
    for kind, seqs in (("verified", (10, 12, 14)), ("dropped", (3, 4, 5))):
        doc = through_blocks(kind, entries_at(*seqs))
        assert findings.problems(doc) == [], kind
        rep = doc["reproduce"]
        assert [e["chain_seq"] for e in rep["replays"]] == list(seqs) and [e["sends"] for e in rep["replays"]] == [1, 1, 1], kind
        assert rep["chain_seq"] == seqs[-1] and doc["verification"]["chain_seq"] == seqs[-1] + 1, kind


def test_a_web_drop_with_an_empty_reproduce_block_fails_and_a_tester_rejection_of_a_candidate_does_not():
    doc = finding_2("dropped")
    doc["reproduce"] = {}
    assert "finding.reproduce: empty, and only a candidate or a finding the tester rejected has no replay" in findings.problems(doc)
    assert findings.problems(finding_2("rejected")) == [] and findings.problems(finding_2("candidate")) == []
    # A tester rejection of a verified finding keeps the replay's block, which keeps its replays.
    doc = finding_2()
    doc["status"], doc["verification"] = "dropped", finding_1("rejected")["verification"]
    assert findings.problems(doc) == []
    del doc["reproduce"]["replays"]
    assert findings.problems(doc) == ["finding.reproduce: a web reproduce block needs replays and every replay field; missing replays"]
    doc = finding_2("dropped")
    del doc["reproduce"]["replays"]
    assert "finding.reproduce: a web reproduce block needs replays and every replay field; missing replays" in findings.problems(doc)


def test_the_schema_asks_every_verifier_verdict_for_its_replays():
    # The schema and problems() agree on a dropped finding: a not_reproduced verdict names its replays as a reproduced one does.
    missing = "finding.reproduce: a web reproduce block needs replays and every replay field; missing replays"
    for kind in ("verified", "dropped"):
        doc = finding_2(kind)
        del doc["reproduce"]["replays"]
        assert findings.problems(doc) == ["finding.reproduce: missing required field 'replays'", missing], kind
    # A rejection is the tester's, so the schema leaves the kept block to problems(), and an empty block needs nothing.
    doc = rejected(finding_2())
    del doc["reproduce"]["replays"]
    assert findings.problems(doc) == [missing]
    assert findings.problems(finding_2("candidate")) == [] and findings.problems(finding_2("rejected")) == []


def test_a_web_verdict_citing_other_evidence_and_a_rejected_block_replayed_by_the_scanner_fail():
    # The finding/2 twins of the finding/1 tests in tests/test_zap.py that _verdict_problems and the second-tool rule pass.
    doc = finding_2()
    doc["verification"]["evidence_sha256"] = "e" * 64
    assert findings.problems(doc) == [f"finding.verification.evidence_sha256: {'e' * 64} is not the replay's evidence {doc['reproduce']['evidence_sha256']}"]
    doc = rejected(finding_2())
    doc["reproduce"]["tool"] = "zap"
    assert findings.problems(doc) == ["finding.reproduce.tool: 'zap' is the tool that reported the finding; the replay needs a second tool",
                                      "finding.reproduce.tool: 'zap' is not the replay call's 'replay'"]


@pytest.mark.parametrize("field, value, line", [
    ("lane", "Web", "finding.reproduce.lane: 'Web' does not match ^[a-z0-9_-]{1,64}$"),
    ("tool", "re play", "finding.reproduce.tool: 're play' does not match ^[a-z0-9_-]{1,64}$"),
    ("profile", 7, "finding.reproduce.profile: expected string or null, found int"),
    ("request", "x", "finding.reproduce.request: expected object, found str"),
    ("criteria", [], "finding.reproduce.criteria: needs at least 1 item(s)"),
    ("run_id", "../x", "finding.reproduce.run_id: '../x' does not match ^[A-Za-z0-9_.-]{1,128}$"),
    ("chain_seq", -1, "finding.reproduce.chain_seq: below 0"),
    ("evidence_sha256", "zz", "finding.reproduce.evidence_sha256: 'zz' does not match ^[0-9a-f]{64}$"),
])
def test_each_field_of_a_rejected_web_block_keeps_its_schema_rule(field, value, line):
    # A tester's rejection of a verified finding keeps the verifier's block, and every field of it keeps the rule reproduce gives it.
    doc = rejected(finding_2())
    doc["reproduce"][field] = value
    assert line in findings.problems(doc)


@pytest.mark.parametrize("at, value, line", [
    (None, "x", "finding.reproduce.replays: expected array, found str"),
    ("chain_seq", "2", "finding.reproduce.replays[0].chain_seq: expected integer, found str"),
    ("chain_seq", -1, "finding.reproduce.replays[0].chain_seq: below 0"),
    ("run_id", "../x", "finding.reproduce.replays[0].run_id: '../x' does not match ^[A-Za-z0-9_.-]{1,128}$"),
    ("evidence_sha256", "zz", "finding.reproduce.replays[0].evidence_sha256: 'zz' does not match ^[0-9a-f]{64}$"),
    ("sends", "3", "finding.reproduce.replays[0].sends: expected integer, found str"),
])
def test_a_replays_list_or_entry_of_the_wrong_shape_fails(at, value, line):
    doc = finding_2()
    if at is None:
        doc["reproduce"]["replays"] = value
    else:
        doc["reproduce"]["replays"][0][at] = value
    assert line in findings.problems(doc)


def test_a_rejected_block_without_criteria_gives_the_missing_field_line_alone():
    # reproduce_web lists no required fields, so problems() names a field the block lacks, for a block no verdict rests on too.
    doc = rejected(finding_2())
    del doc["reproduce"]["criteria"]
    assert findings.problems(doc) == ["finding.reproduce: a web reproduce block needs replays and every replay field; missing criteria"]


def test_problems_never_raises_on_a_hand_made_web_finding():
    # A request the replay tool could not write, a request or a location of another type: lines, never an exception.
    doc = finding_2()
    doc["location"]["path"] = "/\u00e9"
    wrong = findings.problems(doc)
    assert f"finding.reproduce.request.request_sha256: {doc['reproduce']['request']['request_sha256']} is not the hash of the finding's own request, None" in wrong
    doc = finding_2()
    doc["reproduce"]["request"] = "x"
    assert "finding.reproduce.request: expected object, found str" in findings.problems(doc)
    doc = finding_2()
    doc["location"] = "x"
    assert "finding.location: expected object, found str" in findings.problems(doc)
    # A location with no method, or a method of another type, gives the schema's line alone.
    doc = finding_2()
    del doc["location"]["method"]
    assert findings.problems(doc) == ["finding.location: missing required field 'method'"]
    doc["location"]["method"] = 7
    assert findings.problems(doc) == [f"finding.location.method: 7 is not one of {findings.finding_schema()['properties']['location']['properties']['method']['enum']}"]


def test_a_finding_2_lane_that_differs_from_found_by_fails():
    for kind in FOUR_KINDS:
        doc = finding_2(kind)
        doc["found_by"]["lane"] = "network"
        assert "finding.lane: 'web' is not the lane of found_by, 'network'" in findings.problems(doc), kind


def rejected(doc):
    """A verified finding/2 after the tester of record rejected it: the verifier's block stays, under the tester's verification."""
    doc["status"], doc["verification"] = "dropped", finding_1("rejected")["verification"]
    return doc


def test_a_tester_rejection_keeps_the_block_it_kept_to_the_replay_rules():
    # The block is the verifier's whoever moved the finding last, so its replays, call and request hold as they did.
    assert findings.problems(rejected(finding_2())) == []
    (entry,) = finding_2()["reproduce"]["replays"]
    own = finding_2()["reproduce"]["request"]
    doc = rejected(finding_2())
    doc["reproduce"]["chain_seq"] = 1
    tool = rejected(finding_2())
    tool["reproduce"]["tool"] = "curl"
    source = rejected(finding_2())
    source["found_by"]["profile"] = "full"
    url = rejected(finding_2())
    url["reproduce"]["request"]["url"] = "http://203.0.113.7:3000/"
    for got, line in (
        (rejected(finding_2(replays=[{**entry, "sends": 2}])), f"finding.reproduce.replays: the sends add up to 2, and a verdict needs {web.SENDS}"),
        (rejected(finding_2(replays=[{**entry, "chain_seq": 5, "sends": 2}, {**entry, "sends": 1}])),
         "finding.reproduce.replays: the entries' chain_seq values [5, 2] do not each come after the one before"),
        (doc, f"finding.reproduce.chain_seq: 1 is not the last replay entry's {entry['chain_seq']}"),
        (tool, "finding.reproduce.tool: 'curl' is not the replay call's 'replay'"),
        (source, "finding.found_by: zap/full is not work a replay may come from"),
        (url, f"finding.reproduce.request.url: 'http://203.0.113.7:3000/' is not the finding's own, {own['url']!r}"),
    ):
        assert findings.problems(got) == [line], line
    # The tester rejects a finding after the verdict the block came from, so the rejection's chain entry comes after every replay entry too.
    for at in (entry["chain_seq"], entry["chain_seq"] - 1):
        doc = rejected(finding_2())
        doc["verification"]["chain_seq"] = at
        assert findings.problems(doc) == [f"finding.verification.chain_seq: {at} is not after every replay entry; the last is {entry['chain_seq']}"], at
    doc = rejected(finding_2(replays=entries_at(2, 3, 4)))
    doc["reproduce"]["run_id"], doc["reproduce"]["chain_seq"], doc["reproduce"]["evidence_sha256"] = "v4", 4, f"{4:064x}"
    doc["verification"]["chain_seq"] = 4
    assert findings.problems(doc) == ["finding.verification.chain_seq: 4 is not after every replay entry; the last is 4"]
    doc["verification"]["chain_seq"] = 5
    assert findings.problems(doc) == []


# --- collect lists knight.finding/2 ---------------------------------------------------------

def one_replay(rep):
    """The replays a block holds for the one replay call `knight verify` judges today: its entry, carrying all three sends."""
    return [{"chain_seq": rep["seq"], "run_id": rep["data"]["run_id"], "evidence_sha256": rep["data"]["evidence_sha256"], "sends": web.SENDS}]


def test_collect_lists_a_verified_web_finding_as_finding_2(home):
    # Exit criterion 6.1, first clause: web findings validate under knight.finding/2.
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    v = verdict("finding_replayed", f, rep)
    got = by_id(f["id"])
    assert (got["schema"], got["lane"], got["status"]) == ("knight.finding/2", "web", "verified")
    r = got["reproduce"]
    assert r["replays"] == one_replay(rep) and [e["sends"] for e in r["replays"]] == [3]
    assert (r["chain_seq"], r["evidence_sha256"]) == (rep["seq"], rep["data"]["evidence_sha256"]) and got["verification"]["chain_seq"] == v["seq"]
    assert findings.problems(got) == []
    # Every finding the scan gave is a finding/2 web document, the candidates with an empty block.
    for g in findings.collect(ENGAGEMENT):
        assert (g["schema"], g["lane"]) == ("knight.finding/2", g["found_by"]["lane"]) and findings.problems(g) == [], g["id"]


def test_a_chain_written_before_the_branch_still_lists(tmp_path, home, keys):
    # Exit criterion 6.1, second clause: findings from knight.finding/1 records still list. The chain holds the same
    # entries the finding/1 fixtures were written from, and the fixtures still validate under their own branch.
    ids = four_kinds(tmp_path, keys)
    for kind, fid in ids.items():
        doc, got = finding_1(kind), by_id(fid)
        assert findings.problems(doc) == [] and doc["schema"] == "knight.finding/1", kind
        assert (got["id"], got["status"]) == (doc["id"], FOUR_KINDS[kind]), kind
        assert (got["schema"], got["lane"]) == ("knight.finding/2", "web") and findings.problems(got) == [], kind
        assert key_paths(got) - FINDING_2_KEYS == key_paths(doc), kind
        # Only a block the verifier wrote holds replays; a candidate's and a tester rejection's stay empty.
        assert key_paths(got) - key_paths(doc) == ({"lane"} if doc["reproduce"] == {} else FINDING_2_KEYS), kind
        for key in ("chain_seq", "run_id", "evidence_sha256"):
            assert [e[key] for e in got["reproduce"].get("replays", [])] == ([doc["reproduce"][key]] if doc["reproduce"] else []), (kind, key)


def test_an_inconclusive_verdict_still_leaves_a_candidate_with_an_empty_reproduce_block(home):
    scan()
    f = csp_at_root()
    verdict("finding_replay_inconclusive", f, replay(f, "mixed.jsonl"))
    got = by_id(f["id"])
    assert (got["schema"], got["lane"], got["status"]) == ("knight.finding/2", "web", "candidate")
    assert got["reproduce"] == {} and got["verification"] is None and findings.problems(got) == []


def test_a_tester_rejection_of_a_verified_finding_keeps_its_replays(tmp_path, home, keys):
    path = signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    verdict("finding_replayed", f, rep)
    entry = findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    got = by_id(f["id"])
    assert (got["schema"], got["status"], got["verification"]["result"]) == ("knight.finding/2", "dropped", "rejected")
    assert got["verification"]["chain_seq"] == entry["seq"] and got["reproduce"]["replays"] == one_replay(rep)
    assert findings.problems(got) == []


def test_a_chain_with_a_one_entry_verdict_still_lists(home):
    # Pinned: a verdict written before replay_entries, naming one replay call of three sends, lists as it did.
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    v = verdict("finding_replayed", f, rep)
    assert "replay_entries" not in v["data"]
    got = by_id(f["id"])
    assert got["status"] == "verified" and got["reproduce"]["replays"] == one_replay(rep) and findings.problems(got) == []


# --- a verdict on three one-send replay calls -------------------------------------------------

def replay_one(finding, fixture, line, run_id, ordinal, status="done", sends=1, **replay_of):
    """A one-send replay call of the finding's request whose record holds line `line` of a fixture as its one reply; its chain entry.

    The call's inputs carry `sends` and `ordinal`, as knight verify gives each of the three calls of one request."""
    loc, sha256 = finding["location"], request_of(finding)["request_sha256"]
    reply = {**json.loads((REPLIES / fixture).read_text().splitlines()[line]), "send": 1, "request_sha256": sha256}
    out = json.dumps(reply).encode() + b"\n"
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, out)
    named = {"finding": finding["id"], "tool": "zap", "profile": "baseline", "request_sha256": sha256, **replay_of}
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "replay", "profile": "request", "target": SCAN["target"],
            "inputs": {"finding": finding["id"], "scheme": loc["scheme"], "port": loc["port"], "sends": sends, "ordinal": ordinal},
            "resolved_address": APPROVED, "replay_of": named}
    responses = [{"target": SCAN["target"], **r} for r in parse.replay_v1(out)] if status == "done" else None
    run.write_record(run.Result(status, call, evidence_sha256=ev, responses=responses), {})
    return last_call()


def three(finding, fixture, run="v"):
    """Three one-send replay calls of the finding's request, one reply of the fixture each, ordinals 1 to 3."""
    return [replay_one(finding, fixture, n, f"{run}{n + 1}", n + 1) for n in range(3)]


def three_verdict(kind, finding, reps, **change):
    """The verdict entry knight verify appends for a finding judged on replay calls: replay_entries in chain order, replay_entry the last."""
    reader = records.open(ENGAGEMENT)
    got = web.judge_replays(finding, [reader.read_record(r["data"]).get("responses") or [] for r in reps])
    last = reps[-1]["data"]
    entry = {
        "finding": finding["id"],
        "replay_entry": reps[-1]["seq"],
        "replay_entries": [r["seq"] for r in reps],
        "run_id": last["run_id"],
        "record": last["record"],
        "record_sha256": last["record_sha256"],
        "evidence_sha256": last["evidence_sha256"],
        "request": request_of(finding),
        "criteria": got.criteria,
        "met": got.met,
        "result": got.result,
        "reason": got.reason,
        "table_sha256": web.table().sha256,
        "by": dict(VERIFIER),
    }
    return audit.append(ENGAGEMENT, kind, {**entry, **change})


def replays_of(reps):
    return [{"chain_seq": r["seq"], "run_id": r["data"]["run_id"], "evidence_sha256": r["data"]["evidence_sha256"], "sends": 1} for r in reps]


def test_a_three_entry_verdict_lists_as_verified_with_its_three_replays(home):
    # Exit criterion 6.2, first clause, reader half: verified 3 of 3 by replay with three chain entries.
    scan()
    f = csp_at_root()
    reps = three(f, "10038-positive.jsonl")
    v = three_verdict("finding_replayed", f, reps)
    assert v["data"]["result"] == "reproduced"
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []
    r = got["reproduce"]
    assert r["replays"] == replays_of(reps) and [e["sends"] for e in r["replays"]] == [1, 1, 1]
    assert (r["chain_seq"], r["run_id"], r["evidence_sha256"]) == (reps[-1]["seq"], "v3", reps[-1]["data"]["evidence_sha256"])
    assert got["verification"]["chain_seq"] == v["seq"] and got["verification"]["evidence_sha256"] == r["evidence_sha256"]
    assert [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]] == [*(x["seq"] for x in reps), v["seq"]]


def test_the_three_entry_drop_cites_all_three_entries_and_the_last_ones_evidence(home):
    scan()
    f = csp_at_root()
    reps = three(f, "10038-negative.jsonl")
    v = three_verdict("finding_dropped", f, reps)
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["result"]) == ("dropped", "not_reproduced") and findings.problems(got) == []
    assert got["reproduce"]["replays"] == replays_of(reps) and got["reproduce"]["chain_seq"] == reps[-1]["seq"]
    assert got["verification"]["evidence_sha256"] == reps[-1]["data"]["evidence_sha256"] == v["data"]["evidence_sha256"]
    assert "content-security-policy" in got["verification"]["reason"]


def test_staleness_is_held_to_the_first_of_the_three_entries(home):
    # A scan that reports the finding again between the first and second replay: the verdict speaks for an earlier target.
    scan()
    f = csp_at_root()
    first = replay_one(f, "10038-positive.jsonl", 0, "v1", 1)
    scan("z2")
    reps = [first, replay_one(f, "10038-positive.jsonl", 1, "v2", 2), replay_one(f, "10038-positive.jsonl", 2, "v3", 3)]
    v = three_verdict("finding_replayed", f, reps)
    got = by_id(f["id"])
    assert got["status"] == "candidate" and got["reproduce"] == {} and got["verification"] is None and len(got["sources"]) == 2
    assert v["seq"] in [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]]


@pytest.mark.parametrize("case", ["repeated", "descending", "four entries", "none", "not a list", "a boolean", "replay_entry not the last",
                                  "an entry after the verdict", "another request"])
def test_a_verdict_citing_a_repeated_descending_extra_or_foreign_entry_is_refused(home, case):
    scan()
    f = csp_at_root()
    (other,) = [g for g in findings.collect(ENGAGEMENT) if g["location"]["path"] == "/ftp" and g["standards"]["zap_plugin_id"] == 10038]
    foreign = replay_one(other, "10038-positive.jsonl", 0, "w1", 1)
    reps = three(f, "10038-positive.jsonl")
    a, b, c = (r["seq"] for r in reps)
    shape = "which are not one to three entries before it in ascending chain order"
    if case == "repeated":
        three_verdict("finding_replayed", f, reps, replay_entries=[a, a, c])
        line = f"names replay entries [{a}, {a}, {c}], {shape}"
    elif case == "descending":
        three_verdict("finding_replayed", f, reps, replay_entries=[b, a, c])
        line = f"names replay entries [{b}, {a}, {c}], {shape}"
    elif case == "four entries":
        fourth = replay_one(f, "10038-positive.jsonl", 0, "v4", 1)
        three_verdict("finding_replayed", f, [*reps, fourth], result="reproduced")
        line = f"names replay entries [{a}, {b}, {c}, {fourth['seq']}], {shape}"
    elif case == "none":
        three_verdict("finding_replayed", f, reps, replay_entries=[])
        line = f"names replay entries [], {shape}"
    elif case == "not a list":
        three_verdict("finding_replayed", f, reps, replay_entries=c)
        line = f"names replay entries {c}, {shape}"
    elif case == "a boolean":
        # True equals 1, an entry before the others, so only its type tells it from a sequence number.
        three_verdict("finding_replayed", f, reps, replay_entries=[True, b, c])
        line = f"names replay entries [True, {b}, {c}], {shape}"
    elif case == "replay_entry not the last":
        three_verdict("finding_replayed", f, reps, replay_entry=b)
        line = f"names replay entry {b}, which is not the last of its replay entries [{a}, {b}, {c}]"
    elif case == "an entry after the verdict":
        v = three_verdict("finding_replayed", f, reps, replay_entries=[b, c, c + 2], replay_entry=c + 2)
        replay_one(f, "10038-positive.jsonl", 0, "v4", 1)
        assert v["seq"] == c + 1
        line = f"names replay entries [{b}, {c}, {c + 2}], {shape}"
    else:
        # The first entry is a replay of another finding's request; the last, which replay_entry names, is this finding's.
        three_verdict("finding_replayed", f, [foreign, *reps[1:]])
        line = f"cites replay entry {foreign['seq']}, a replay of another request"
    with pytest.raises(findings.FindingError) as got:
        findings.collect(ENGAGEMENT)
    assert f"a finding_replayed verdict for finding {f['id']}," in str(got.value) and line in str(got.value), str(got.value)


def test_a_call_whose_sends_do_not_match_its_replies_is_refused(home):
    scan()
    f = csp_at_root()
    # One reply under a call that asked for two sends: the record does not hold what the call sent.
    reps = [replay_one(f, "10038-positive.jsonl", 0, "v1", 1, sends=2), *(replay_one(f, "10038-positive.jsonl", n, f"v{n + 1}", n + 1) for n in (1, 2))]
    three_verdict("finding_replayed", f, reps)
    with pytest.raises(findings.FindingError, match=f"cites replay entry {reps[0]['seq']}, whose call asked for 2 sends and whose record holds 1 reply"):
        findings.collect(ENGAGEMENT)


def test_a_call_with_no_sends_input_counts_three(home):
    scan()
    f = csp_at_root()
    # A three-send call cited through replay_entries is judged as one call of three, its sends read as the default.
    rep = replay(f, "10038-positive.jsonl")
    assert "sends" not in records.open(ENGAGEMENT).read_record(rep["data"])["call"]["inputs"]
    v = three_verdict("finding_replayed", f, [rep])
    got = by_id(f["id"])
    assert got["status"] == "verified" and got["reproduce"]["replays"] == one_replay(rep) and v["data"]["replay_entries"] == [rep["seq"]]


def test_an_inconclusive_verdict_on_one_failed_call_of_three_moves_nothing(home):
    scan()
    f = csp_at_root()
    one, failed, three_ = (replay_one(f, "10038-positive.jsonl", 0, "v1", 1), replay_one(f, "error.jsonl", 1, "v2", 2, status="failed"),
                           replay_one(f, "10038-positive.jsonl", 2, "v3", 3))
    v = three_verdict("finding_replay_inconclusive", f, [one, failed, three_], replay_entry=failed["seq"], result="inconclusive",
                      reason="replay call 2 of 3 failed, so it gave no replies to judge: tool", failure="tool")
    got = by_id(f["id"])
    assert got["status"] == "candidate" and got["reproduce"] == {} and got["verification"] is None
    assert v["seq"] in [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]]
    # The same entries under a verdict that moves the finding are refused: a call that did not finish gives no credit.
    three_verdict("finding_replayed", f, [one, failed, three_], result="reproduced")
    with pytest.raises(findings.FindingError, match=f"cites entry {failed['seq']}, which is not a done replay call"):
        findings.collect(ENGAGEMENT)


def test_an_inconclusive_verdict_naming_a_done_call_as_the_one_that_did_not_finish_is_refused(home):
    scan()
    f = csp_at_root()
    one, failed, last = (replay_one(f, "10038-positive.jsonl", 0, "v1", 1), replay_one(f, "error.jsonl", 1, "v2", 2, status="failed"),
                         replay_one(f, "10038-positive.jsonl", 2, "v3", 3))
    three_verdict("finding_replay_inconclusive", f, [one, failed, last], replay_entry=one["seq"], result="inconclusive", reason="x")
    with pytest.raises(findings.FindingError, match=f"names replay entry {one['seq']}, which is not a call among its replay entries that did not finish"):
        findings.collect(ENGAGEMENT)


def test_an_inconclusive_verdict_whose_first_call_never_reached_the_chain_moves_nothing(home):
    # A halt before the first call started: replay_entry is None and replay_entries holds only the calls that reached the chain.
    scan()
    f = csp_at_root()
    later = [replay_one(f, "error.jsonl", n, f"v{n + 1}", n + 1, status="halted") for n in (1, 2)]
    unfinished = {"replay_entry": None, "result": "inconclusive", "reason": "x", "run_id": None, "record": None, "record_sha256": None, "evidence_sha256": None}
    v = three_verdict("finding_replay_inconclusive", f, later, **unfinished)
    assert v["data"]["replay_entries"] == [e["seq"] for e in later]
    assert by_id(f["id"])["status"] == "candidate"
    assert v["seq"] in [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]]
    # With no replay entry named, the entries it cites are still held to their shape: here out of chain order.
    a, b = (e["seq"] for e in later)
    three_verdict("finding_replay_inconclusive", f, later, **unfinished, replay_entries=[b, a])
    with pytest.raises(findings.FindingError, match=rf"names replay entries \[{b}, {a}\], which are not one to three entries before it in ascending chain order"):
        findings.collect(ENGAGEMENT)


def test_an_inconclusive_verdict_with_no_replay_entries_lists_cleanly(home, capsys):
    # A group whose calls none reached the chain, all refused before the run loop: knight verify writes replay_entries
    # empty beside a replay_entry of None, and the finding lists as a candidate with no problem.
    scan()
    f = csp_at_root()
    v = audit.append(ENGAGEMENT, "finding_replay_inconclusive", {
        "finding": f["id"], "replay_entry": None, "replay_entries": [], "run_id": None, "record": None, "record_sha256": None, "evidence_sha256": None,
        "request": request_of(f), "criteria": web.judge(f, []).criteria, "met": [], "result": "inconclusive",
        "reason": "replay call 1 of 3 was refused, so it gave no replies to judge: run credential revoked: engagement halted",
        "table_sha256": web.table().sha256, "by": dict(VERIFIER)})
    got = by_id(f["id"])
    assert got["status"] == "candidate" and got["verification"] is None and got["reproduce"] == {} and findings.problems(got) == []
    assert [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]] == [v["seq"]]
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert f["id"] in capsys.readouterr().out


def test_a_tester_rejection_of_a_verified_finding_keeps_its_three_replays(tmp_path, home, keys):
    path = signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    reps = three(f, "10038-positive.jsonl")
    three_verdict("finding_replayed", f, reps)
    entry = findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["result"], got["verification"]["chain_seq"]) == ("dropped", "rejected", entry["seq"])
    assert got["reproduce"]["replays"] == replays_of(reps) and findings.problems(got) == []


def test_sarif_fingerprints_of_a_finding_2_equal_those_of_its_finding_1_fixture(tmp_path, home, keys):
    # Pinned: the fingerprints hash the rule and the place, never the schema id, so a finding keeps them across the change.
    ids = four_kinds(tmp_path, keys)
    for kind in ("candidate", "verified"):
        assert sarif.fingerprints(by_id(ids[kind])) == sarif.fingerprints(finding_1(kind)), kind


# --- the lane table: one row per lane a finding can have ---------------------------------------

LANE_PARTS = ("name", "field", "parsers", "build", "problems", "replay_call", "judged_again", "blocks", "reported_after", "replayable", "listing", "section4_intro", "section4", "section6",
              "section10", "replay_seqs")


def test_the_lane_table_holds_exactly_the_lanes_the_finding_schema_allows():
    allowed = findings.finding_schema()["properties"]["lane"]["enum"]
    assert allowed == ["web"]
    assert list(findings.LANES) == allowed
    for lane, row in findings.LANES.items():
        assert row.name == lane


def test_each_row_of_the_lane_table_has_every_part():
    assert tuple(part.name for part in dataclasses.fields(findings.Lane)) == LANE_PARTS
    for lane, row in findings.LANES.items():
        assert isinstance(row.field, str) and row.field, lane
        assert row.parsers and all(isinstance(k, str) and isinstance(v, str) for k, v in row.parsers.items()), lane
        assert len(row.replay_call) == 3 and all(isinstance(n, str) for n in row.replay_call), lane
        for part in ("build", "problems", "judged_again", "blocks", "reported_after", "section4", "section6"):
            assert callable(getattr(row, part)), (lane, part)
        assert callable(row.section10) and callable(row.replay_seqs), lane
        assert callable(row.listing), lane
        assert isinstance(row.section4_intro, str) and row.section4_intro, lane
        # A lane knight verify does not replay has no hook.
        assert row.replayable is None or callable(row.replayable), lane
    with pytest.raises(dataclasses.FrozenInstanceError):
        findings.LANES["web"].field = "pages"


def test_the_web_row_holds_the_pieces_web_findings_were_listed_with():
    row = findings.LANES["web"]
    assert (row.field, row.replay_call) == ("alerts", findings.REPLAY_CALL)
    # The same mapping, so scripts/check_repo.py check_parsers still reads what collect reads.
    assert row.parsers is findings.ALERT_PARSERS
    assert row.problems is findings._web_problems and row.judged_again is findings._judged_again
    assert row.blocks is findings.blocks and row.reported_after is findings.reported_after
    assert row.replayable is web.replayable


def test_collect_problems_and_the_verdict_reader_each_go_through_the_findings_lane_row(home, monkeypatch):
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    verdict("finding_replayed", f, rep)
    before = findings.collect(ENGAGEMENT)
    row = findings.LANES["web"]
    seen = {"build": 0, "problems": 0, "judged_again": 0}

    def counted(part):
        def call(*args, **kw):
            seen[part] += 1
            return getattr(row, part)(*args, **kw)
        return call

    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(row, **{part: counted(part) for part in seen}))
    assert findings.collect(ENGAGEMENT) == before
    assert seen == {"build": 1, "problems": len(before), "judged_again": 1}
    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(row, problems=lambda doc: ["the web row's own rule"]))
    assert findings.problems(finding_2()) == ["the web row's own rule"]
    assert findings.problems(finding_1("verified")) == []


def test_collect_refuses_a_record_of_a_lane_the_lane_table_does_not_hold(home):
    # A ZAP record whose call names a lane no row is for: the web row would build it, so collect stops on the lane first.
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    res = run.Result("done", {**SCAN, "lane": "ai", "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts)
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})
    name = last_call()["data"]["record"]
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == f"record {name} is of lane 'ai', which the lane table does not hold, so Knight lists no finding of it"


def test_collect_refuses_a_record_whose_lane_is_another_rows_than_the_rows_whose_field_it_holds(home, monkeypatch):
    # A second row, here a copy of the web row reading another field, still leaves ZAP's alerts to the web lane alone.
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    res = run.Result("done", {**SCAN, "lane": "ai", "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts)
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})
    name = last_call()["data"]["record"]
    monkeypatch.setitem(findings.LANES, "ai", dataclasses.replace(findings.LANES["web"], name="ai", field="answers"))
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == f"record {name} is of lane 'ai' and holds alerts, which only lane 'web' reports"


# --- A finding reaches its own lane's row and no other ---------------------

def stand_in(monkeypatch, **parts):
    """Install a second row, lane "zz", a copy of the web row with `parts` changed, and let the schema's lane enum name
    it, so a finding of lane zz can be listed. Its record field is zz_alerts unless `parts` names one, since two rows
    never read one field. No real lane is ever named zz."""
    row = dataclasses.replace(findings.LANES["web"], name="zz", **{"field": "zz_alerts", **parts})
    monkeypatch.setitem(findings.LANES, "zz", row)
    widened = findings.finding_schema()
    widened["properties"]["lane"]["enum"] = [*widened["properties"]["lane"]["enum"], "zz"]
    monkeypatch.setattr(findings, "finding_schema", lambda root=None: widened)
    return row


def relaned(doc, lane="zz"):
    doc["lane"] = doc["found_by"]["lane"] = lane
    return doc


def test_problems_runs_the_rules_of_the_findings_own_row_and_not_the_web_rows(monkeypatch):
    seen = []

    def zz_rules(doc):
        seen.append(doc["lane"])
        return ["the zz row's own rule"]

    stand_in(monkeypatch, problems=zz_rules)
    # A replay by the tool that reported the finding, and a verdict citing other evidence than its replay's: each breaks
    # one of web's rules, the second-tool rule and the rule that a verdict rests on its replay.
    doc = finding_2()
    doc["reproduce"]["tool"] = doc["found_by"]["tool"]
    doc["verification"]["evidence_sha256"] = "e" * 64
    assert findings.problems(relaned(json.loads(json.dumps(doc)))) == ["the zz row's own rule"]
    assert seen == ["zz"]
    web_lines = findings.problems(doc)
    assert seen == ["zz"]
    assert web_lines[:2] == ["finding.reproduce.tool: 'zap' is the tool that reported the finding; the replay needs a second tool",
                             f"finding.verification.evidence_sha256: {'e' * 64} is not the replay's evidence {doc['reproduce']['evidence_sha256']}"]
    # A finding/1 document has no lane, and both rules still hold it.
    old = finding_1("verified")
    old["reproduce"]["tool"] = old["found_by"]["tool"]
    old["verification"]["evidence_sha256"] = "e" * 64
    assert findings.problems(old) == web_lines[:2]
    assert seen == ["zz"]


def zz_scan():
    """The ZAP baseline record `scan` writes, as a call of lane zz whose alerts sit in the zz row's field."""
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    run.write_record(run.Result("done", {**SCAN, "lane": "zz", "resolved_address": APPROVED}, evidence_sha256=ev),
                     {"origin": {"scheme": "http", "port": 3000}, "zz_alerts": alerts})
    return last_call()


def replay_of_lane(lane, finding, fixture, run_id="v1"):
    """A finished replay call of the finding's request, as `replay` writes one, made in lane `lane`; its chain entry."""
    loc, sha256 = finding["location"], request_of(finding)["request_sha256"]
    out = b"".join(json.dumps({**json.loads(line), "request_sha256": sha256}).encode() + b"\n" for line in (REPLIES / fixture).read_text().splitlines())
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, out)
    named = {"finding": finding["id"], "tool": "zap", "profile": "baseline", "request_sha256": sha256}
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": lane, "tool": "replay", "profile": "request", "target": SCAN["target"],
            "inputs": {"finding": finding["id"], "scheme": loc["scheme"], "port": loc["port"]}, "resolved_address": APPROVED, "replay_of": named}
    responses = [{"target": SCAN["target"], **r} for r in parse.replay_v1(out)]
    run.write_record(run.Result("done", call, evidence_sha256=ev, responses=responses), {})
    return last_call()


def test_a_web_verdict_citing_another_rows_replay_entry_is_refused(home, monkeypatch):
    # The zz row's replay call is web's in every field but the lane, so only the row it belongs to tells the two apart.
    stand_in(monkeypatch, replay_call=("zz", "replay", "request"))
    scan()
    f = csp_at_root()
    rep = replay_of_lane("zz", f, "10038-positive.jsonl")
    v = verdict("finding_replayed", f, rep)
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == (f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']}, cites entry {rep['seq']}, "
                              "which is not a done replay call the audit chain vouches for")


def test_each_rows_verdict_reader_sees_the_replay_entries_of_its_own_row_alone(home, monkeypatch):
    seen = []

    def zz_judged(reader, f, entry, replays, by_seq):
        seen.append((f["lane"], sorted(replays)))
        return findings._judged_again(reader, f, entry, replays, by_seq)

    stand_in(monkeypatch, replay_call=("zz", "replay", "request"), judged_again=zz_judged)
    zz_scan()
    f = csp_at_root()
    assert f["lane"] == "zz"
    replay(f, "10038-positive.jsonl")
    rep = replay_of_lane("zz", f, "10038-positive.jsonl", run_id="v2")
    verdict("finding_replayed", f, rep)
    got = by_id(f["id"])
    assert (got["lane"], got["status"]) == ("zz", "verified")
    assert seen == [("zz", [rep["seq"]])]


def test_the_verifier_and_the_verdict_reader_call_the_blocks_and_reported_after_of_the_findings_own_row(home, monkeypatch):
    seen = []

    def recording(lane, part, real):
        def call(*args):
            seen.append((lane, part))
            return real(*args)
        return call

    web_row = findings.LANES["web"]
    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(web_row, blocks=recording("web", "blocks", web_row.blocks),
                                                                   reported_after=recording("web", "reported_after", web_row.reported_after)))
    stand_in(monkeypatch, replay_call=("zz", "replay", "request"), blocks=recording("zz", "blocks", web_row.blocks),
             reported_after=recording("zz", "reported_after", web_row.reported_after))
    zz_scan()
    f = csp_at_root()
    rep = replay_of_lane("zz", f, "10038-positive.jsonl")
    body = records.open(ENGAGEMENT).read_record(rep["data"])
    got = verifier._append(ENGAGEMENT, f, rep, web.judge(f, body["responses"]), {})
    assert got.result == "reproduced"
    # The check before the entry is written asks the row for a later report, then fills the blocks to test the schema.
    assert seen == [("zz", "reported_after"), ("zz", "blocks")]
    assert by_id(f["id"])["status"] == "verified"
    # The reader fills the same blocks through the same row.
    assert seen == [("zz", "reported_after"), ("zz", "blocks"), ("zz", "blocks")]


def test_knight_verify_replays_a_lane_only_through_its_rows_hook(home, monkeypatch):
    # A row with no verify hook: every candidate of its lane is skipped with the fixed reason, and none is grouped.
    stand_in(monkeypatch, replay_call=("zz", "replay", "request"), replayable=None)
    zz_scan()
    found = findings.collect(ENGAGEMENT)
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert groups == []
    assert [(f["id"], why) for f, why in skipped] == [(f["id"], "knight verify replays no finding of lane 'zz'") for f in found]


def test_a_rows_verify_hook_decides_its_lane_and_its_groups_make_the_rows_replay_call(home, monkeypatch):
    asked = []

    def hook(f):
        asked.append(f["lane"])
        return None if f["location"]["path"] == "/" else "not this one"

    stand_in(monkeypatch, replay_call=("zz", "replay", "request"), replayable=hook)
    zz_scan()
    found = findings.collect(ENGAGEMENT)
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert asked == ["zz"] * len(found)
    assert {why for _f, why in skipped} == {"not this one"}
    assert groups and all(f["location"]["path"] == "/" for g in groups for f in g.findings)
    for call in groups[0].calls(ENGAGEMENT, "v1"):
        assert (call["lane"], call["tool"], call["profile"]) == ("zz", "replay", "request")


def test_knight_findings_prints_each_finding_through_its_lanes_row(home, monkeypatch, capsys):
    listed = []

    def listing(f):
        listed.append(f["id"])
        return [f"zz {f['id']}"]

    stand_in(monkeypatch, listing=listing)
    zz_scan()
    found = findings.collect(ENGAGEMENT)
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert listed == [f["id"] for f in found] and found
    assert capsys.readouterr().out == "".join(f"zz {f['id']}\n" for f in found)


def test_knight_findings_refuses_a_finding_no_row_holds_and_prints_none(home, monkeypatch, capsys):
    scan()
    collect = findings.collect

    def relaned(*args, **kwargs):
        found = collect(*args, **kwargs)
        found[-1]["lane"] = "no-such-lane"
        return found

    monkeypatch.setattr(findings, "collect", relaned)
    last = relaned(ENGAGEMENT)[-1]
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 2
    got = capsys.readouterr()
    assert got.out == ""
    assert got.err == f"refuse: finding {last['id']} is of lane 'no-such-lane', which the lane table does not hold, so Knight lists no finding of it\n"


def test_collect_builds_a_records_results_with_the_row_of_its_own_lane_alone(home, monkeypatch):
    built = []
    web_row = findings.LANES["web"]

    def recording(lane):
        def build(engagement, reader, entry, data, body, results):
            built.append((lane, data["record"]))
            return web_row.build(engagement, reader, entry, data, body, results)
        return build

    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(web_row, build=recording("web")))
    stand_in(monkeypatch, build=recording("zz"))
    rec = zz_scan()
    found = findings.collect(ENGAGEMENT)
    assert found and {f["lane"] for f in found} == {"zz"}
    assert built == [("zz", rec["data"]["record"])]


# --- Each lane's ids, replay requests and listing go through its own row ---------------------

def web_replay_call(fid):
    """A web replay call naming finding `fid`, and the replay profile it runs, as the run loop hands them to run.replay_request."""
    call = {"engagement": ENGAGEMENT, "run_id": "v1", "lane": "web", "tool": "replay", "profile": "request", "target": SCAN["target"],
            "inputs": {"finding": fid, "scheme": "http", "port": 3000}}
    return call, run.profile.load("web", "replay", catalog_profile="request")


def test_a_web_replay_call_naming_a_finding_of_another_lane_gets_no_request(home, monkeypatch):
    # The zz row is web's in every part but its lane, field and replay call, so only the finding's lane tells the two
    # apart: the request is refused by name before its location or found_by is read, and no slot or replay_of is built.
    stand_in(monkeypatch, replay_call=("zz", "replay", "request"))
    zz_scan()
    f = csp_at_root()
    assert f["lane"] == "zz"
    call, prof = web_replay_call(f["id"])
    want = f"finding {f['id']} is of lane 'zz', and this replay call is of lane 'web', so it is not replayed"
    with pytest.raises(findings.FindingError) as err:
        run.replay_request(call, prof, {"finding": f["id"], "scheme": "http"}, 3000)
    assert str(err.value) == want
    with pytest.raises(findings.FindingError) as err:
        findings.request(ENGAGEMENT, f["id"], SCAN["target"], None, "http", 3000, lane="web")
    assert str(err.value) == want


def test_a_web_replay_call_naming_a_web_finding_gets_webs_request_as_before(home):
    scan()
    f = csp_at_root()
    call, prof = web_replay_call(f["id"])
    slots, replay_of = run.replay_request(call, prof, {"finding": f["id"], "scheme": "http"}, 3000)
    assert slots == {"replay.host_header": "juice-shop.lab.test:3000", "replay.method": "GET", "replay.path": "/"}
    assert replay_of == {"finding": f["id"], "tool": "zap", "profile": "baseline", "request_sha256": request_of(f)["request_sha256"]}


@pytest.mark.parametrize("web_first", [True, False], ids=["web-then-zz", "zz-then-web"])
def test_collect_refuses_an_id_held_under_another_lane_in_either_order(web_first, home, monkeypatch):
    # The web id hashes no lane, so the zz row, a copy of web's, gives the same alerts the same ids. A second lane's
    # finding never merges into the first's as one more source: the first id the second record repeats is refused by
    # name, with both lanes, whichever lane came first.
    stand_in(monkeypatch)
    first, second = ("web", "zz") if web_first else ("zz", "web")
    (scan if web_first else zz_scan)()
    held = findings.collect(ENGAGEMENT)
    assert held and {f["lane"] for f in held} == {first}
    (zz_scan if web_first else scan)()
    name = last_call()["data"]["record"]
    alert = parse.zap_json_v1(ZAP_JUICE_SHOP.read_bytes())[0]
    fid = findings.finding_id(ENGAGEMENT, SCAN["target"], alert)
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == (f"finding {fid} is held under lane {first!r}, and record {name} reports it under lane {second!r}; "
                              "an id names one finding of one lane")


@pytest.mark.parametrize("mode", [[], ["--json"]], ids=["text", "json"])
@pytest.mark.parametrize("lane", ["no-such-lane", None], ids=["unknown-lane", "no-lane-key"])
def test_knight_findings_asks_every_findings_row_before_either_mode_prints(mode, lane, home, monkeypatch, capsys):
    # A zz row and a zz scan, and the last finding's lane changed to one no row holds or taken away: both output modes
    # refuse it by name and print nothing, the JSON one too.
    stand_in(monkeypatch)
    zz_scan()
    collect = findings.collect

    def changed(*args, **kwargs):
        found = collect(*args, **kwargs)
        if lane is None:
            del found[-1]["lane"]
        else:
            found[-1]["lane"] = lane
        return found

    monkeypatch.setattr(findings, "collect", changed)
    last = changed(ENGAGEMENT)[-1]
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, *mode]) == 2
    got = capsys.readouterr()
    assert got.out == ""
    assert got.err == f"refuse: finding {last['id']} is of lane {lane!r}, which the lane table does not hold, so Knight lists no finding of it\n"


def test_the_verdict_reader_refuses_by_name_a_finding_with_no_lane_key(home, monkeypatch):
    # A zz row whose builder leaves the lane out, and a verdict entry naming one of its findings: the verdict reader asks
    # the row with the missing lane and refuses by name, before the schema check would name it.
    web_row = findings.LANES["web"]

    def laneless(*args):
        out = web_row.build(*args)
        for f in out:
            del f["lane"]
        return out

    stand_in(monkeypatch, build=laneless)
    zz_scan()
    fid = findings.finding_id(ENGAGEMENT, SCAN["target"], parse.zap_json_v1(ZAP_JUICE_SHOP.read_bytes())[0])
    audit.append(ENGAGEMENT, "finding_replay_inconclusive", {"finding": fid})
    want = f"finding {fid} is of lane None, which the lane table does not hold, so Knight lists no finding of it"
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == want
    entry = {"seq": 9, "kind": "finding_replayed", "data": {"finding": fid}}
    with pytest.raises(findings.FindingError) as err:
        findings._judged_again(None, {"id": fid, "status": "candidate"}, entry, {}, {})
    assert str(err.value) == want
