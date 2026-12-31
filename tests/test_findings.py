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
import datetime
from collections.abc import Mapping
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
import sealed
import yaml

from knight import audit, authenticator, cli, decision, findings, loot, parse, records, run, sarif, scope, signer, verifier
from knight.verify import ai, mcp, mcp_fuzz, scout, web
import pairfix
import test_verify_ai as ai_lab
import test_verify_mcp as mcp_lab
from softauth import SoftAuthenticator
from test_decision import keys, signed  # noqa: F401 - fixture
from test_passkey_signing import enrolled, no_authenticator
from test_run import home, verified  # noqa: F401  # fixtures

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


PROBE_TOKEN = "d8f3f63c-b203-4f4d-8deb-d958cb8d2ae3"  # gitleaks:allow (a stand-in callback token that opens nothing)
ACTIVE_SCAN = {**SCAN, "profile": "active", "inputs": {**SCAN["inputs"], "scan_minutes": 1, "policy": "lab-oast-1", "oast": 1}}


def probe_scan(*sent, run_id="o1"):
    """A finished OAST active scan whose report holds the wrapper's records of what it sent and no alert of ZAP's own:
    its record written and its call entry appended, as the run loop does."""
    doc = {"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "alerts": []}],
           parse.ZAP_PROBES: {"pluginid": "40046", "sent": [{"method": "GET", "uri": f"http://juice-shop.lab.test:3000{path}", "param": param, "token": token}
                                                            for path, param, token in sent]}}
    raw = json.dumps(doc).encode()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": ACTIVE_SCAN["target"], **a} for a in parse.parse("zap_json_v1", raw)]
    res = run.Result("done", {**ACTIVE_SCAN, "run_id": run_id, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts)
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})
    return last_call()


def test_each_probe_an_oast_scan_recorded_is_one_candidate_in_knights_own_words(home):
    # One candidate per record, through the same candidate builder every web alert takes.
    entry = probe_scan(("/fetch", "url", PROBE_TOKEN), ("/proxy", "to", "0badc0de-0bad-c0de-0bad-c0de0badc0de"))  # gitleaks:allow
    found = {f["location"]["path"]: f for f in findings.collect(ENGAGEMENT)}
    assert sorted(found) == ["/fetch", "/proxy"]
    f = found["/fetch"]
    assert (f["status"], f["title"], f["lane"]) == ("candidate", "Blind server-side request forgery probe", "web")
    assert f["found_by"] == {"lane": "web", "tool": "zap", "profile": "active", "parser": "zap_json_v1"}
    assert f["location"] == {"url": "http://juice-shop.lab.test:3000/fetch", "scheme": "http", "host": "juice-shop.lab.test", "port": 3000,
                             "path": "/fetch", "path_truncated": False, "method": "GET", "param": "url"}
    assert f["standards"] == {"cwe": 918, "owasp_top10_2021": findings.owasp_top10_2021(918), "wasc": 20, "zap_plugin_id": 40046, "zap_alert_ref": "40046"}
    assert f["severity"] == {"scale": "zap", "risk": "high", "confidence": "low"}
    # Of the planted value the finding keeps the token alone; it is a candidate with no verdict and an empty block.
    assert (f["attack"], f["evidence_excerpt"], f["reproduce"], f["verification"]) == (PROBE_TOKEN, None, {}, None)
    assert [s["chain_seq"] for s in f["sources"]] == [entry["seq"]]
    assert all(findings.problems(x) == [] for x in found.values())
    # The rule has a callback row and no replay row: only a callback confirms it.
    assert web.callback_confirmable(f) is None and web.replayable(f) is not None


def test_a_second_scan_of_the_same_parameter_adds_its_source_to_the_one_finding(home):
    # A probe's id is its place and its rule, never its token, so two scans that probe one parameter are one finding
    # with two sources. Each scan's own token stays in its own vouched record, where the verifier reads it.
    first = probe_scan(("/fetch", "url", PROBE_TOKEN), run_id="o1")
    second = probe_scan(("/fetch", "url", "0badc0de-0bad-c0de-0bad-c0de0badc0de"), run_id="o2")  # gitleaks:allow
    (f,) = findings.collect(ENGAGEMENT)
    assert [s["chain_seq"] for s in f["sources"]] == [first["seq"], second["seq"]]
    assert findings.problems(f) == []


def callback_verified():
    """A probe as a callback verdict leaves it: verified, with the callback reproduce block, built as collect builds it."""
    scan_entry = probe_scan(("/fetch", "url", PROBE_TOKEN))
    (f,) = findings.collect(ENGAGEMENT)
    source = scan_entry["seq"]
    cb = {"source_entry": source, "read_entry": source + 1, "interaction_index": 0, "interaction_sha256": "a" * 64}
    reproduce, verification = findings.callback_blocks(cb, "v1", source + 1, "e" * 64, "reproduced", "a request carrying this call's token reached Knight's listener",
                                                       "2026-11-29T11:00:00Z", source + 2)
    return {**f, "status": "verified", "reproduce": reproduce, "verification": verification}


def test_a_callback_reproduce_block_fits_the_schema_and_each_of_its_rules_is_held(home):
    f = callback_verified()
    assert findings.problems(f) == []
    rep, ver, cb = f["reproduce"], f["verification"], f["reproduce"]["callback"]
    source, read = cb["source_entry"], cb["read_entry"]
    # A dropped probe names no interaction, and fits too.
    dropped = {**f, "status": "dropped", "reproduce": {**rep, "callback": {**cb, "interaction_index": None, "interaction_sha256": None}},
               "verification": {**ver, "result": "not_reproduced"}}
    assert findings.problems(dropped) == []
    broken = {
        "a replay field beside the callback block": ({**rep, "replays": [{"chain_seq": read, "run_id": "v1", "evidence_sha256": "e" * 64, "sends": 3}]}, ver, "holds no replay field"),
        "the read's run left out": ({k: v for k, v in rep.items() if k != "run_id"}, ver, "run_id"),
        "the read's evidence left out": ({k: v for k, v in rep.items() if k != "evidence_sha256"}, ver, "evidence_sha256"),
        "a key added to the callback block": ({**rep, "callback": {**cb, "token": PROBE_TOKEN}}, ver, "token"),
        "a key missing from the callback block": ({**rep, "callback": {k: v for k, v in cb.items() if k != "read_entry"}}, ver, "read_entry"),
        "a read that is not after the scan": ({**rep, "chain_seq": source, "callback": {**cb, "read_entry": source}}, ver, "is not after the scan's entry"),
        "a block whose entry is not the read": ({**rep, "chain_seq": read + 5}, ver, "is not the read of the listener"),
        "a verdict that is not after the read": (rep, {**ver, "chain_seq": read}, "is not after the read of the listener"),
        "a scan that never reported the finding": ({**rep, "callback": {**cb, "source_entry": source - 1 if source else 99, "read_entry": read}}, ver, "is not a scan that reported the finding"),
        "a reproduced verdict that names no interaction": ({**rep, "callback": {**cb, "interaction_index": None, "interaction_sha256": None}}, ver, "names the interaction that confirmed it"),
        "evidence the verdict does not share": (rep, {**ver, "evidence_sha256": "f" * 64}, "is not the listener's log"),
        "an address in the callback block": ({**rep, "callback": {**cb, "interaction_sha256": "172.18.0.9"}}, ver, "does not match"),
    }
    for name, (reproduce, verification, why) in broken.items():
        wrong = findings.problems({**f, "reproduce": reproduce, "verification": verification})
        assert wrong and any(why in w for w in wrong), (name, wrong)
    wrong = findings.problems({**dropped, "reproduce": rep})
    assert any("a not reproduced verdict names no interaction" in w for w in wrong), wrong
    # Only a rule the table's callback section names, found by the work a callback confirms, may carry the block.
    for change in ({"found_by": {**f["found_by"], "profile": "baseline"}}, {"standards": {**f["standards"], "zap_plugin_id": 10038, "zap_alert_ref": "10038-1"}}):
        wrong = findings.problems({**f, **change})
        assert any("finding.reproduce.callback" in w for w in wrong), (change, wrong)
    # A verified web finding with neither the replay fields nor a callback block is still refused, as before.
    assert findings.problems({**f, "reproduce": {"run_id": "v1", "chain_seq": read, "evidence_sha256": "e" * 64}})
    # And a replayed finding gains nothing: a null callback is no callback block.
    assert findings.problems({**f, "reproduce": {**rep, "callback": None}})


def test_the_newest_scan_before_the_verdict_is_the_one_a_callback_block_names(home):
    first = probe_scan(("/fetch", "url", PROBE_TOKEN), run_id="o1")
    second = probe_scan(("/fetch", "url", "0badc0de-0bad-c0de-0bad-c0de0badc0de"), run_id="o2")  # gitleaks:allow
    (f,) = findings.collect(ENGAGEMENT)
    read, seq = second["seq"] + 1, second["seq"] + 2

    def verified_on(source):
        cb = {"source_entry": source, "read_entry": read, "interaction_index": 0, "interaction_sha256": "a" * 64}
        reproduce, verification = findings.callback_blocks(cb, "v1", read, "e" * 64, "reproduced", "a request carrying this call's token reached Knight's listener",
                                                           "2026-11-29T11:00:00Z", seq)
        return {**f, "status": "verified", "reproduce": reproduce, "verification": verification}

    # Two scans reported the finding before the verdict: a block that names the later one fits, and one that names the
    # earlier one does not, since its token and its snapshot are not the last scan's.
    assert findings.problems(verified_on(second["seq"])) == []
    wrong = findings.problems(verified_on(first["seq"]))
    assert any("is not the last scan that reported the finding before its verdict" in w for w in wrong), wrong


def csp_at_root():
    """The candidate for ZAP rule 10038 (no Content-Security-Policy header) at /."""
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == "/" and f["standards"]["zap_plugin_id"] == 10038]
    return f


def request_of(finding):
    loc = finding["location"]
    header = findings.host_header(loc["host"], loc["scheme"], loc["port"])
    _, sha256 = findings.request_bytes(loc["method"], loc["path"], header)
    return {"method": loc["method"], "url": f"{loc['scheme']}://{header}{loc['path']}", "param": loc["param"], "request_sha256": sha256}


def replay(finding, fixture, run_id="v1", status="done", inputs=None, reply_sha256=None, call_profile=None, of=None, **replay_of):
    """A replay call of the finding's request whose three replies are a fixture's, as the run loop records it; its chain entry.

    `inputs` changes the call's typed inputs and `reply_sha256` the request hash the replies carry, and `of` the finding
    id its replay_of names, for the cases a reader must refuse.
    """
    loc, sha256 = finding["location"], request_of(finding)["request_sha256"]
    said = reply_sha256 or sha256
    # A fixture's control line (a row that reads the body) carries the hash of the request with the attacked parameter empty.
    lines = [json.loads(line) for line in (REPLIES / fixture).read_text().splitlines()]
    control = web.control_for(finding)
    controlled = control is not None and any(d.get("control") for d in lines)
    control_sha256 = findings.request_bytes(loc["method"], control, findings.host_header(loc["host"], loc["scheme"], loc["port"]))[1] if controlled else None
    out = b"".join(json.dumps({**d, "request_sha256": control_sha256 if d.get("control") and controlled else said}).encode() + b"\n" for d in lines)
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, out)
    named = {"finding": of or finding["id"], "tool": "zap", "profile": "baseline", "request_sha256": sha256, **({"control_sha256": control_sha256} if controlled else {}), **replay_of}
    # The verifier runs an active-scan finding's replay through the non-proxied replay.active; call_profile
    # overrides it so a test can forge the mismatch _judged_again refuses.
    profile = call_profile or ("active" if (named["tool"], named["profile"]) in findings.REPLAY_ACTIVE_SOURCES else "request")
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "replay", "profile": profile, "target": SCAN["target"],
            "inputs": {"finding": finding["id"], "scheme": loc["scheme"], "port": loc["port"], **({"controls": 1} if controlled else {}), **(inputs or {})},
            "resolved_address": APPROVED, "replay_of": named}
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


def test_a_verdict_for_an_active_finding_citing_a_request_profile_replay_is_refused(home):
    #  The active scan's finding is verified by the non-proxied replay.active. A verdict
    # whose cited entry is a web/replay/request call whose replay_of still names zap/active passes the replay-of check,
    # so before this fix its reproduce block claimed an active replay the chain never ran. _judged_again now refuses a
    # cited entry whose profile is not the one the finding's source is verified by.
    scan_by("active", "za", json.dumps(SQL_REPORT).encode())
    (f,) = findings.collect(ENGAGEMENT)
    assert f["found_by"]["profile"] == "active" and web.replayable(f) is None
    rep = replay(f, "40018-positive.jsonl", profile="active", call_profile="request")
    verdict("finding_replayed", f, rep)
    with pytest.raises(findings.FindingError, match="replay/request call, not the replay/active replay"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_for_a_baseline_finding_citing_an_active_profile_replay_is_refused(home):
    # The other direction. A baseline finding is verified by the proxied replay.request; a verdict
    # whose cited entry is a web/replay/active call is refused the same way.
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl", call_profile="active")
    verdict("finding_replayed", f, rep)
    with pytest.raises(findings.FindingError, match="replay/active call, not the replay/request replay"):
        findings.collect(ENGAGEMENT)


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


# A ZAP report on Juice Shop with one SQL injection alert, which only the active scan's section of the table judges.
SQL_REPORT = {"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "alerts": [
    {"pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
     "instances": [{"uri": "http://juice-shop.lab.test:3000/rest/products/search?q=%27%28", "method": "GET", "param": "q", "attack": "'(",
                    "evidence": "HTTP/1.1 500 Internal Server Error"}]}]}]}


def scan_by(profile, run_id, raw=None):
    """A finished ZAP call of `profile` reporting `raw`, Juice Shop's baseline report by default, as the run loop records it.

    The active scan's wrapper leaves the passive alerts out of its report; the reader does not lean on that, so an
    active scan's record here holds the baseline's alerts.
    """
    raw = ZAP_JUICE_SHOP.read_bytes() if raw is None else raw
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    inputs = {**SCAN["inputs"], **({"scan_minutes": 1, "policy": "lab-1"} if profile == "active" else {})}
    call = {**SCAN, "run_id": run_id, "profile": profile, "inputs": inputs, "resolved_address": APPROVED}
    run.write_record(run.Result("done", call, evidence_sha256=ev, alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    return last_call()


@pytest.mark.parametrize("order", [("active", "baseline"), ("baseline", "active")])
def test_a_finding_both_scans_report_verifies_whichever_reported_it_first(home, order):
    # Only the baseline's section of the table has rows for the passive rules, so a finding both
    # scans report is the baseline's work, and verifies, whichever of them reported it first.
    for n, profile in enumerate(order):
        scan_by(profile, f"z{n}")
    f = csp_at_root()
    assert [s["run_id"] for s in f["sources"]] == ["z0", "z1"]
    assert (f["found_by"]["tool"], f["found_by"]["profile"]) == ("zap", "baseline")
    assert web.replayable(f) is None
    verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"))
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []


@pytest.mark.parametrize("order", [("active", "baseline"), ("baseline", "active")])
def test_a_finding_only_the_active_section_judges_stays_the_active_scans_in_either_order(home, order):
    # The move goes only to the work whose section has the finding's row, so a rule the active section alone judges keeps
    # its finding the active scan's, and its replay exploit class work, whichever scan reported it first.
    for n, profile in enumerate(order):
        scan_by(profile, f"z{n}", json.dumps(SQL_REPORT).encode())
    (f,) = findings.collect(ENGAGEMENT)
    assert len(f["sources"]) == 2
    assert (f["found_by"]["tool"], f["found_by"]["profile"]) == ("zap", "active") and web.replayable(f) is None


def xcto_report(title, risk, confidence, attack, evidence):
    """A ZAP report on Juice Shop with one X-Content-Type-Options alert at /, which only the baseline's section of the table judges."""
    return json.dumps({"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "alerts": [
        {"pluginid": "10021", "alertRef": "10021", "alert": title, "riskcode": risk, "confidence": confidence, "cweid": "693", "wascid": "15",
         "instances": [{"uri": "http://juice-shop.lab.test:3000/", "method": "GET", "param": "", "attack": attack, "evidence": evidence}]}]}]}).encode()


@pytest.mark.parametrize("order", [("active", "baseline"), ("baseline", "active")])
def test_low5_probe_a_finding_carries_the_alert_fields_of_the_source_found_by_names(home, order):
    # When the baseline takes a finding from the active scan, its title, severity,
    # evidence and attack are the baseline alert's, so the baseline row's only_without_evidence reads the baseline's
    # evidence and the order the scans ran in does not decide whether the finding can be replayed.
    reports = {"active": xcto_report("X-Content-Type-Options Header Missing (active)", "2", "3", "x", "text/plain"),
               "baseline": xcto_report("X-Content-Type-Options Header Missing", "1", "2", "", "")}
    for n, profile in enumerate(order):
        scan_by(profile, f"z{n}", reports[profile])
    (f,) = findings.collect(ENGAGEMENT)
    assert len(f["sources"]) == 2
    assert (f["found_by"]["tool"], f["found_by"]["profile"]) == ("zap", "baseline")
    assert f["title"] == "X-Content-Type-Options Header Missing"
    assert f["severity"] == {"scale": "zap", "risk": "low", "confidence": "medium"}
    assert f["evidence_excerpt"] is None and f["attack"] is None
    assert web.replayable(f) is None


def test_a_verdict_on_the_active_scans_finding_moves_nothing_once_the_baseline_reports_it(home):
    # Reported by the active scan alone, a passive rule's finding has no row: a replay of it is judged inconclusive.
    scan_by("active", "z0")
    f = csp_at_root()
    assert f["found_by"]["profile"] == "active"
    assert web.replayable(f) == "ZAP rule 10038 has no row in catalog/verification.yaml version 1, so no replay can judge it"
    old = replay(f, "10038-positive.jsonl", profile="active")
    v = verdict("finding_replay_inconclusive", f, old)
    # Once the baseline reports it, that verdict speaks for the finding as it stood before and moves nothing, the listing
    # still reads, and a replay of the baseline's report verifies it.
    scan_by("baseline", "z1")
    f = csp_at_root()
    assert f["found_by"]["profile"] == "baseline" and f["status"] == "candidate"
    assert [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]] == [old["seq"], v["seq"]]
    verdict("finding_replayed", f, replay(f, "10038-positive.jsonl", run_id="v2"))
    assert by_id(f["id"])["status"] == "verified"


def test_a_replay_of_the_active_scans_report_after_the_baseline_took_its_place_stops_the_listing(home):
    scan_by("active", "z0")
    scan_by("baseline", "z1")
    f = csp_at_root()
    # Judged as the active scan's finding, which has no row, this verdict holds only if the finding were still the active scan's.
    verdict("finding_replay_inconclusive", {**f, "found_by": {**f["found_by"], "profile": "active"}}, replay(f, "10038-positive.jsonl", profile="active"))
    with pytest.raises(findings.FindingError, match="a replay of another request"):
        findings.collect(ENGAGEMENT)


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
    # Only ZAP's baseline and active scan are resent: a finding whose first source is another ZAP profile is refused by name.
    raw = ZAP_JUICE_SHOP.read_bytes()
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    other = {**SCAN, "profile": "full", "resolved_address": APPROVED}
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("done", other, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    f = csp_at_root()
    assert f["found_by"]["profile"] == "full"
    with pytest.raises(findings.FindingError) as got:
        findings.request(ENGAGEMENT, f["id"], SCAN["target"], APPROVED, "http", 3000)
    assert str(got.value) == f"finding {f['id']} was found by zap/full; only a finding from ZAP's baseline or active scan is replayed"


# A caller may name the methods it resends, and only the send profile's caller names the four
# that change state. Left unnamed they are GET and HEAD, in the words a refusal always had. Failed before
# findings.request took `methods`.
def test_request_resends_only_the_methods_its_caller_names(home):
    raw = ZAP_JUICE_SHOP.read_bytes()
    posted = raw.replace(b'"method": "GET"', b'"method": "POST"')
    assert posted.count(b'"method": "POST"') == raw.count(b'"method": "GET"') == 15
    sealed.key(ENGAGEMENT)
    for run_id, report in (("z1", raw), ("z2", posted)):
        alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(report)]
        result = run.Result("done", {**SCAN, "run_id": run_id, "resolved_address": APPROVED}, evidence_sha256=run.store_evidence(ENGAGEMENT, report), alerts=alerts)
        run.write_record(result, {"origin": {"scheme": "http", "port": 3000}})
    seen = {f["location"]["method"]: f for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == "/" and f["standards"]["zap_plugin_id"] == 10038}
    assert set(seen) == {"GET", "POST"}
    ask = (SCAN["target"], APPROVED, "http", 3000)
    # Unnamed, and named as the default: the GET finding is resent and the POST finding refused in the old words.
    for named in ({}, {"methods": findings.REPLAY_METHODS}):
        assert findings.request(ENGAGEMENT, seen["GET"]["id"], *ask, **named)["method"] == "GET"
        with pytest.raises(findings.FindingError) as got:
            findings.request(ENGAGEMENT, seen["POST"]["id"], *ask, **named)
        assert str(got.value) == f"finding {seen['POST']['id']} was seen with method POST; only GET and HEAD are replayed"
    # Named as the four state-changing methods: the POST finding is resent and the GET finding refused.
    sent = findings.request(ENGAGEMENT, seen["POST"]["id"], *ask, methods=web.STATE_METHODS)
    assert (sent["method"], sent["path"], sent["host_header"]) == ("POST", "/", "juice-shop.lab.test:3000")
    with pytest.raises(findings.FindingError) as got:
        findings.request(ENGAGEMENT, seen["GET"]["id"], *ask, methods=web.STATE_METHODS)
    assert str(got.value) == f"finding {seen['GET']['id']} was seen with method GET; only POST, PUT, PATCH and DELETE are replayed by this profile"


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
    assert data["finding"] == other["id"] and data["reason"] == REASON and data["signer"]["kind"] == "pair"
    said = json.loads(data["statement"])
    assert (said["engagement"], said["finding"], said["reason"], said["operator"]) == (ENGAGEMENT, other["id"], REASON, "operator-1")
    signer.verify("reject", data["statement"].encode(), data["signature"], scope.public_pair(keys[1]))
    got = by_id_at(other["id"], public_key=keys[1])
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
    got = by_id_at(f["id"], public_key=keys[1])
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
    # A rejection entry whose statement names another finding than the entry does stops the listing read with the key:
    # its statement verifies, so its shape is read (one that does not verify is named before it).
    third = next(g for g in findings.collect(ENGAGEMENT, public_key=keys[1]) if g["status"] == "candidate")
    audit.append(ENGAGEMENT, "finding_rejected", {**data, "finding": third["id"]})
    with pytest.raises(findings.FindingError, match="statement"):
        findings.collect(ENGAGEMENT, public_key=keys[1])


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
    # The listed passkey signs it: the chain names the signer and keeps its assertion, which every reader verifies.
    monkeypatch.setattr(authenticator, "signer", lambda method: owner.signer())
    assert cli.main(reject_args(path, keys, f["id"])) == 0
    assert "signed with passkey laptop" in capsys.readouterr().out
    (entry,) = rejections()
    from knight import passkey

    signer = entry["data"]["signer"]
    assert signer["kind"] == "webauthn" and signer["name"] == "laptop" and len(signer["signature_sha256"]) == 64
    assert signer["signature_sha256"] == passkey.digest_json({"pair": entry["data"]["signature"], "passkey": entry["data"]["passkey"]})
    assert passkey.verify_assertion(entry["data"]["passkey"], entry["data"]["statement"].encode(), [owner.approver("laptop")]).name == "laptop"
    assert by_id_at(f["id"], public_key=keys[1])["status"] == "dropped"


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


# --- A rejection is signed by the operator's signer pair ----------


def test_a_rejection_on_a_fresh_chain_carries_the_signer_pair_entry_and_stores_the_document(tmp_path, home, keys):
    # Failing before W2: reject signed with Ed25519 alone, stored 128 hex digits and wrote no signer_pair entry.
    path = signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    head = audit.entries(ENGAGEMENT)[-1]
    entry = findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    entries = audit.entries(ENGAGEMENT)
    assert [e["kind"] for e in entries[head["seq"] + 1:]] == [audit.SIGNER_PAIR, "finding_rejected"]
    # The lead says history false, so nothing before it is read as Ed25519 history.
    assert json.loads(entries[entry["seq"] - 1]["data"]["statement"])["history"] is False
    pair = scope.public_pair(keys[1])
    assert audit.pair_place(entries, pair, ENGAGEMENT) == 0
    document = entry["data"]["signature"]
    assert isinstance(document, dict) and document["format"] == 2
    signer.verify("reject", entry["data"]["statement"].encode(), document, pair)
    assert by_id_at(f["id"], public_key=keys[1])["status"] == "dropped"


@pytest.mark.parametrize("forged", ["a key file whose ML-DSA half is another pair's", "a document with its ML-DSA half stripped"])
def test_a_rejection_whose_ml_dsa_half_does_not_hold_is_refused_before_the_passkey_is_asked(tmp_path, home, keys, monkeypatch, forged):
    # Failing before W2: reject checked the Ed25519 half alone, so a key file holding the operator's Ed25519 key beside
    # another module lattice digital signature algorithm (ML-DSA) key, or a signature with no ML-DSA half, dropped the
    # finding. Condition 5: the pair check refuses first and the passkey is never asked.
    from knight import passkey

    owner = SoftAuthenticator()
    path = enrolled(tmp_path, keys, owner)
    scan()
    f = csp_at_root()
    private = keys[0]
    if forged.startswith("a key file"):
        private = pairfix.write_twin_key(keys[0], tmp_path / "twin.key")
    else:
        real = signer.sign

        def stripped(kind, data, pair):
            document = real(kind, data, pair)
            del document[signer.MLDSA65]
            return document

        monkeypatch.setattr(signer, "sign", stripped)
    asked, checked = [], []
    check = passkey.check_document
    monkeypatch.setattr(passkey, "check_document", lambda *a, **k: checked.append(a) or check(*a, **k))

    def sign(document, approvers, summary):
        asked.append(summary)
        return owner.signer()(document, approvers, summary)

    # The scope is verified first, since verifying it writes its own entry; the chain is then read as it stands.
    verified = scope.verify(path, keys[1])
    before = audit.chain_path(ENGAGEMENT).read_bytes()
    with pytest.raises(findings.FindingError, match="^the private key does not match the operator's public key$"):
        findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", private, keys[1], verified_scope=verified, passkey_signer=sign)
    assert asked == [] and checked == []
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and by_id(f["id"])["status"] == "candidate"


def test_a_rejection_entry_holds_hex_history_or_a_document_and_nothing_else(tmp_path, home, keys):
    # Failing before W2: the reader took a stored signature only as a string, so a rejection holding the pair's
    # document stopped the listing. A stored value of either form Knight writes verifies at its place, and one of
    # neither form never verifies.
    signed(tmp_path, keys)
    scan()
    listed = findings.collect(ENGAGEMENT)
    first, second, third = listed[0], listed[1], listed[2]

    def rejection(f, sign):
        text = json.dumps({"engagement": ENGAGEMENT, "reject": "finding", "finding": f["id"], "status": "candidate", "head": {"seq": 0, "hash": "0" * 64},
                           "reason": REASON, "operator": "operator-1", "time": "2026-12-04T00:00:00Z"}, sort_keys=True)
        return audit.append(ENGAGEMENT, "finding_rejected", {"finding": f["id"], "reason": REASON, "statement": text, "signature": sign(text.encode()),
                                                             "signer": {"kind": "ed25519", "signature_sha256": "0" * 64}})

    rejection(first, lambda text: pairfix.ed25519_hex(text, keys[0]))
    pairfix.place(ENGAGEMENT, keys[0], keys[1], "operator-1")
    rejection(second, lambda text: pairfix.pair_signed("reject", text, keys[0]))
    assert [by_id_at(f["id"], public_key=keys[1])["status"] for f in (first, second)] == ["dropped", "dropped"]
    # A stored value of neither form verifies with no pair, so it is named and moves nothing before its
    # shape is read; it stopped the listing with "carries no signature and signer" before.
    late = rejection(third, lambda text: [pairfix.ed25519_hex(text, keys[0])])
    for pub in (None, keys[1]):
        unverified: list[int] = []
        listed = {g["id"]: g for g in findings.collect(ENGAGEMENT, public_key=pub, unverified=unverified)}
        assert listed[third["id"]]["status"] == "candidate" and unverified[-1] == late["seq"]


# --- A finding rejection moves a finding only when its statement verifies with the operator's pair -


def appended_rejection(f, signature, signer=None):
    """A `finding_rejected` entry for candidate `f` in the shape Knight writes, its stored signature `signature` (a
    function of the statement's bytes, or a value), appended with plain audit.append as a forger with write access would."""
    text = json.dumps({"engagement": ENGAGEMENT, "reject": "finding", "finding": f["id"], "status": "candidate", "head": {"seq": 0, "hash": "0" * 64},
                       "reason": REASON, "operator": "operator-1", "time": "2026-12-04T00:00:00Z"}, sort_keys=True)
    stored = signature(text.encode()) if callable(signature) else signature
    return audit.append(ENGAGEMENT, "finding_rejected", {"finding": f["id"], "reason": REASON, "statement": text, "signature": stored,
                                                         "signer": signer or {"kind": "ed25519"}})


def test_a_rejection_whose_signature_is_junk_moves_nothing_and_is_named(tmp_path, home, keys):
    # Before the fix a signature "x" beside a signer of kind ed25519
    # dropped the finding, since the reader checked only the signature's type and the signer's kind.
    signed(tmp_path, keys)
    scan()
    f = findings.collect(ENGAGEMENT)[0]
    entry = appended_rejection(f, "x")
    assert by_id(f["id"])["status"] == "candidate"
    unverified: list[int] = []
    (got,) = [g for g in findings.collect(ENGAGEMENT, public_key=keys[1], unverified=unverified) if g["id"] == f["id"]]
    assert got["status"] == "candidate" and got["verification"] is None and unverified == [entry["seq"]]
    # The entry was named, so it is still in the finding's life.
    assert findings.lifecycle(ENGAGEMENT)[f["id"]] == [entry]
    # A signed or scored reader refuses rather than list a finding a rejection names as a candidate.
    with pytest.raises(findings.FindingError) as caught:
        findings.collect_complete(ENGAGEMENT, public_key=keys[1])
    assert str(caught.value) == (f"the findings are not listed: 1 finding rejection did not verify with the operator's public key, at audit "
                                 f"chain entry {entry['seq']}, so it moves nothing; knight findings --pub names each; "
                                 f"{findings.UNVERIFIED_STANDS}")


def test_a_rejection_that_does_not_verify_is_named_before_its_shape_or_its_finding_is_read(tmp_path, home, keys):
    # Failing before the fix: the reader held a rejection to its shape and to a
    # reported finding before it asked whether the operator signed it, so an unsigned one with no reason, or one naming
    # a finding nobody reported, raised FindingError and stopped the listing.
    signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    no_reason = audit.append(ENGAGEMENT, "finding_rejected", {"finding": f["id"], "statement": "{}", "signature": "x", "signer": {"kind": "ed25519"}})
    nobody = appended_rejection({"id": "F-" + "0" * 16}, "x")
    for pub in (None, keys[1]):
        unverified: list[int] = []
        listed = {g["id"]: g for g in findings.collect(ENGAGEMENT, public_key=pub, unverified=unverified)}
        assert listed[f["id"]]["status"] == "candidate" and unverified == [no_reason["seq"], nobody["seq"]]
    # The one naming a reported finding is in its life; the one naming none is in no life.
    assert findings.lifecycle(ENGAGEMENT)[f["id"]] == [no_reason]
    # The signed and scored readers still refuse (collect_complete is unchanged here).
    with pytest.raises(findings.FindingError, match=f"^the findings are not listed: 2 finding rejections did not verify with the operator's public "
                                                    f"key, at audit chain entries {no_reason['seq']}, {nobody['seq']},"):
        findings.collect_complete(ENGAGEMENT, public_key=keys[1])
    # One the operator's pair did sign is held to its shape as before: a signed statement that states no reason stops the read.
    text = json.dumps({"engagement": ENGAGEMENT, "reject": "finding", "finding": f["id"], "status": "candidate", "head": {"seq": 0, "hash": "0" * 64},
                       "operator": "operator-1", "time": "2026-12-04T00:00:00Z"}, sort_keys=True)
    audit.append(ENGAGEMENT, "finding_rejected", {"finding": f["id"], "statement": text, "signature": pairfix.pair_signed("reject", text.encode(), keys[0]),
                                                  "signer": {"kind": "pair"}})
    with pytest.raises(findings.FindingError, match="states no reason or no operator"):
        findings.collect(ENGAGEMENT, public_key=keys[1])
    # Read with no key, nothing is checked as signed, so it too is only named.
    unverified = []
    findings.collect(ENGAGEMENT, unverified=unverified)
    assert len(unverified) == 3


def test_a_real_rejection_drops_the_finding_with_the_key_and_moves_nothing_without_it(tmp_path, home, keys):
    path = signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    entry = findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    assert by_id(f["id"])["status"] == "candidate"
    unverified: list[int] = []
    (bare,) = [g for g in findings.collect(ENGAGEMENT, unverified=unverified) if g["id"] == f["id"]]
    assert bare["status"] == "candidate" and unverified == [entry["seq"]]
    unverified = []
    (keyed,) = [g for g in findings.collect(ENGAGEMENT, public_key=keys[1], unverified=unverified) if g["id"] == f["id"]]
    assert keyed["status"] == "dropped" and keyed["verification"]["chain_seq"] == entry["seq"] and unverified == []
    assert f["id"] not in {g["id"] for g in findings.collect_complete(ENGAGEMENT, public_key=keys[1]) if g["status"] != "dropped"}
    # With no key every rejection is unchecked, so the signed and scored readers refuse (fail closed).
    with pytest.raises(findings.FindingError, match=f"^the findings are not listed: 1 finding rejection was read with no operator's public key to check it, at audit chain entry {entry['seq']},"):
        findings.collect_complete(ENGAGEMENT)
    # The verifier's candidate lists read with the key, and refuse without it rather than replay a rejected finding.
    groups, _skipped = verifier.plan(ENGAGEMENT, public_key=keys[1])
    assert f["id"] not in {g["id"] for group in groups for g in group.findings}
    with pytest.raises(findings.FindingError, match="the findings are not listed"):
        verifier.plan(ENGAGEMENT)
    with pytest.raises(findings.FindingError, match="the findings are not listed"):
        verifier.callbacks(ENGAGEMENT)
    assert verifier.callbacks(ENGAGEMENT, public_key=keys[1]) == []


def test_the_verdict_walk_given_no_judge_of_signatures_counts_no_rejection_even_a_real_one(tmp_path, home, keys):
    # findings.py's `signed` default of _verdicts, which
    # its one caller always passes, is the safe side for any later caller that does not: with no judge given, no
    # rejection counts, so even the operator's real one moves nothing and is named. With the default turned to True,
    # the real rejection dropped the finding.
    path = signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    entry = findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    found = {f["id"]: dict(f)}
    unverified: list[int] = []
    life = findings._verdicts(None, found, {}, records.counted(ENGAGEMENT)[1], False, unverified=unverified)  # type: ignore[arg-type]
    assert found[f["id"]]["status"] == "candidate" and found[f["id"]]["verification"] is None
    assert unverified == [entry["seq"]] and [e["seq"] for e in life[f["id"]]] == [entry["seq"]]


def test_the_entries_up_to_a_head_the_chain_no_longer_holds_are_refused_whether_its_hash_or_its_place_moved(home):
    # The check that the chain still holds the head the
    # records were read at refuses when either half fails. No test reached it, so with `and` for its `or` a head whose
    # entry was rewritten at the same place, or a head past the chain's end whose hash the last entry holds, passed.
    scan()
    head, chain = records.counted(ENGAGEMENT)
    assert findings._entries(ENGAGEMENT, head) == chain[: head["seq"] + 1]
    for moved in ({**head, "hash": "0" * 64}, {**head, "seq": head["seq"] + 1}):
        with pytest.raises(findings.FindingError, match=rf"^the audit chain for '{ENGAGEMENT}' changed under the reader at entry {moved['seq']}$"):
            findings._entries(ENGAGEMENT, moved)


def test_a_replay_request_reads_the_ai_row_and_refuses_an_ai_finding_by_its_lane(home):
    # findings.request reads the chain with _read's `ai`
    # default, True, so the ai row builds its findings and an ai finding is refused by its lane, as every finding of
    # another lane is. With the default turned to False, the finding was read as no finding the chain vouches for.
    pyrit_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert f["lane"] == "ai"
    with pytest.raises(findings.FindingError, match=rf"^finding {f['id']} is of lane 'ai', and this replay call is of lane 'web', so it is not replayed$"):
        findings.request(ENGAGEMENT, f["id"], "assistant.lab.test", None, "https", 443)


# --- The refusal says what gets past a rejection that does not verify --
# Failing before R4: the refusal named the entries and nothing an operator could do. A rejection the operator's Ed25519
# key signed before the pair verifies only before a signer_pair entry that says history true, which knight scope keygen
# --upgrade alone writes; any other command that signs into a chain with no marker writes one that says history false
# (audit.pair_entry), and after it nothing gets past such an entry. The words are written out here.
NO_MARKER_WORDS = "this chain has no signer pair marker yet: the next signed knight command adds it, and rejections the operator's key signed then verify"
STANDS_WORDS = ("no knight command gets past such an entry today: the chain is append-only, so this engagement's findings cannot be reported, "
                "verified or scored until that changes")


def ed25519_alone(private, out):
    """A public key file as knight scope keygen wrote it before the pair: the Ed25519 half of `private` alone."""
    from cryptography.hazmat.primitives import serialization

    key = scope.private_pair(private).ed25519.public_key()
    out.write_bytes(key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return out


def refused(pub=None):
    """The words collect_complete refuses the engagement's findings with, read with `pub`."""
    with pytest.raises(findings.FindingError) as caught:
        findings.collect_complete(ENGAGEMENT, public_key=pub)
    return str(caught.value)


def test_a_rejection_from_before_the_pair_is_refused_with_what_gets_past_it_and_passes_after_the_upgrades_marker(tmp_path, home, keys):
    signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    old = appended_rejection(f, lambda text: pairfix.ed25519_hex(text, keys[0]))
    # The key file still the Ed25519 key alone and the chain with no signer_pair entry: the marker comes next.
    alone = ed25519_alone(keys[0], tmp_path / "alone.pub")
    assert refused(alone).endswith(f"at audit chain entry {old['seq']}, so it moves nothing; knight findings --pub names each; {NO_MARKER_WORDS}")
    # knight scope keygen --upgrade signs the marker that keeps the history before it, and the read with the pair passes.
    pairfix.place(ENGAGEMENT, keys[0], keys[1], "operator-1")
    (got,) = [g for g in findings.collect_complete(ENGAGEMENT, public_key=keys[1]) if g["id"] == f["id"]]
    assert got["status"] == "dropped" and got["verification"]["chain_seq"] == old["seq"]
    # A stranger's rejection after the marker: nothing gets past it.
    other = (tmp_path / "other.key", tmp_path / "other.pub")
    scope.generate_key(*other)
    g = next(g for g in findings.collect(ENGAGEMENT, public_key=keys[1]) if g["status"] == "candidate")
    forged = appended_rejection(g, lambda text: pairfix.pair_signed("reject", text, other[0]), {"kind": "pair"})
    assert refused(keys[1]).endswith(f"at audit chain entry {forged['seq']}, so it moves nothing; knight findings --pub names each; {STANDS_WORDS}")
    # Read with no key the refusal adds neither: the key is what is missing.
    assert refused().endswith("knight findings --pub names each")
    assert (findings.UNVERIFIED_NO_MARKER, findings.UNVERIFIED_STANDS) == (NO_MARKER_WORDS, STANDS_WORDS)


def test_what_gets_past_an_unverified_rejection_on_a_chain_that_cannot_be_read_is_nothing(tmp_path, home, keys):
    # The blocking mutation's survivor at findings.py, unverified_past's return when the chain cannot be read: no test
    # reached it. The key file holds the Ed25519 key alone, which with a readable chain and no marker gives the first
    # words; with no chain to read the words are the second.
    alone = ed25519_alone(keys[0], tmp_path / "alone.pub")
    with pytest.raises(records.RecordError):
        records.counted(ENGAGEMENT)
    assert findings.unverified_past(ENGAGEMENT, alone) == STANDS_WORDS


def test_what_gets_past_an_unverified_rejection_once_the_chain_holds_a_marker_is_nothing_even_with_the_key_from_before_the_pair(tmp_path, home, keys):
    # The blocking mutation's survivor at findings.py, unverified_past's return when the chain holds a signer_pair entry:
    # every test that reached it read with a pair. Read with the Ed25519 key alone, the same chain before the marker gives
    # the first words; once the marker is in it the words are the second, since the next marker cannot come.
    signed(tmp_path, keys)
    scan()
    alone = ed25519_alone(keys[0], tmp_path / "alone.pub")
    assert findings.unverified_past(ENGAGEMENT, alone) == NO_MARKER_WORDS
    pairfix.place(ENGAGEMENT, keys[0], keys[1], "operator-1")
    assert any(e.get("kind") == "signer_pair" for e in records.counted(ENGAGEMENT)[1])
    assert findings.unverified_past(ENGAGEMENT, alone) == STANDS_WORDS


def test_a_rejection_from_before_the_pair_read_with_a_pair_and_no_marker_is_one_nothing_gets_past(tmp_path, home, keys):
    # With the key file a pair already, knight scope keygen --upgrade is refused (scope.upgrade_key), and the next
    # command that signs writes a marker that says history false: the first words would promise a read that never
    # passes, so these are the second, before that marker and after it.
    signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    old = appended_rejection(f, lambda text: pairfix.ed25519_hex(text, keys[0]))
    ended = f"at audit chain entry {old['seq']}, so it moves nothing; knight findings --pub names each; {STANDS_WORDS}"
    assert refused(keys[1]).endswith(ended)
    pairfix.place(ENGAGEMENT, keys[0], keys[1], "operator-1", history=False)
    assert refused(keys[1]).endswith(ended)


def test_knight_ci_refuses_a_rejection_that_does_not_verify_with_the_same_words(tmp_path, home, keys):
    from types import SimpleNamespace

    from knight import ci, report

    signed(tmp_path, keys)
    scan()
    old = appended_rejection(csp_at_root(), lambda text: pairfix.ed25519_hex(text, keys[0]))
    for pub, words in ((ed25519_alone(keys[0], tmp_path / "alone.pub"), NO_MARKER_WORDS), (keys[1], STANDS_WORDS)):
        model = SimpleNamespace(engagement=ENGAGEMENT, head={"seq": old["seq"]}, renderer=report.RENDERER, public_key=pub)
        with pytest.raises(ci.CiError) as caught:
            ci.highest(model)
        assert str(caught.value) == ("knight ci refuses a scan whose finding rejections do not verify with the operator's public key, at audit "
                                     f"chain entry {old['seq']}; run knight findings --pub to see each; {words}")


@pytest.mark.parametrize("forged", ["another pair", "another kind", "a key file that does not load"])
def test_a_rejection_signed_with_another_pair_or_as_another_kind_moves_nothing(tmp_path, home, keys, forged):
    signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    other = (tmp_path / "other.key", tmp_path / "other.pub")
    scope.generate_key(*other)
    pub = keys[1]
    if forged == "another pair":
        entry = appended_rejection(f, lambda text: pairfix.pair_signed("reject", text, other[0]), {"kind": "pair"})
    elif forged == "another kind":
        entry = appended_rejection(f, lambda text: pairfix.pair_signed("report", text, keys[0]), {"kind": "pair"})
    else:
        entry = appended_rejection(f, lambda text: pairfix.pair_signed("reject", text, keys[0]), {"kind": "pair"})
        pub = tmp_path / "no.pub"
        pub.write_text("not a key\n")
    assert by_id(f["id"])["status"] == "candidate"
    unverified: list[int] = []
    (got,) = [g for g in findings.collect(ENGAGEMENT, public_key=pub, unverified=unverified) if g["id"] == f["id"]]
    assert got["status"] == "candidate" and unverified == [entry["seq"]]
    # The same entry with the operator's own reject document does move it, so only the signature held it back.
    if forged != "a key file that does not load":
        appended_rejection(f, lambda text: pairfix.pair_signed("reject", text, keys[0]), {"kind": "pair"})
    unverified = []
    (again,) = [g for g in findings.collect(ENGAGEMENT, public_key=keys[1], unverified=unverified) if g["id"] == f["id"]]
    assert again["status"] == "dropped" and unverified == ([entry["seq"]] if forged != "a key file that does not load" else [])


def test_knight_findings_names_a_rejection_it_did_not_count_and_counts_it_with_the_key(tmp_path, home, keys, capsys):
    path = signed(tmp_path, keys)
    scan()
    f = csp_at_root()
    other = next(g for g in findings.collect(ENGAGEMENT) if g["id"] != f["id"])
    entry = findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    forged = appended_rejection(other, "x")
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, "--json"]) == 0
    out, err = capsys.readouterr()
    assert {g["id"]: g["status"] for g in json.loads(out)}[f["id"]] == "candidate"
    assert err.splitlines() == [f"audit chain entry {n} is a finding rejection this listing did not count: give --pub to check its signature"
                                for n in (entry["seq"], forged["seq"])]
    assert cli.main(["findings", ENGAGEMENT, "--json", "--pub", str(keys[1])]) == 0
    out, err = capsys.readouterr()
    assert {g["id"]: g["status"] for g in json.loads(out)}[f["id"]] == "dropped"
    # With no scope the one that counts is held to the key alone, and the listing says so.
    keyed = [f"audit chain entry {forged['seq']} is a finding rejection this listing did not count, whose signature does not hold with the operator's key",
             f"audit chain entry {entry['seq']} is a finding rejection held to the operator's key alone: give --scope to check who signed it"]
    assert err.splitlines() == keyed
    # The listing without --json names it after the finding lines, on stderr, so stdout stays the listing alone.
    assert cli.main(["findings", ENGAGEMENT, "--pub", str(keys[1])]) == 0
    out, err = capsys.readouterr()
    assert "audit chain entry" not in out and err.splitlines() == keyed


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
        doc, got = finding_1(kind), by_id_at(fid, public_key=keys[1])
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
    # web, ai, mcp, scout, infra, identity, capture, cloud-audit and cluster-audit are the lanes until the reverse engineering branch adds its own.
    doc = finding_2()
    doc["lane"] = "re"
    assert "finding.lane: 're' is not one of ['web', 'ai', 'mcp', 'scout', 'infra', 'identity', 'capture', 'cloud-audit', 'cluster-audit']" in findings.problems(doc)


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
        doc, got = finding_1(kind), by_id_at(fid, public_key=keys[1])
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
    got = by_id_at(f["id"], public_key=keys[1])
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


def dropped_on_blocks(monkeypatch, finding):
    """The drop an older knight verify wrote for a finding whose three replays a filter answered with a 403:
    the replies hold what makes the row miss, and a 403 settles nothing by today's rule. Its verdict entry."""
    loc, sha256 = finding["location"], request_of(finding)["request_sha256"]
    reps = []
    for n, line in enumerate((REPLIES / "10038-negative.jsonl").read_text().splitlines(), 1):
        out = json.dumps({**json.loads(line), "send": 1, "status": 403, "request_sha256": sha256}).encode() + b"\n"
        call = {"engagement": ENGAGEMENT, "run_id": f"b{n}", "lane": "web", "tool": "replay", "profile": "request", "target": SCAN["target"],
                "inputs": {"finding": finding["id"], "scheme": loc["scheme"], "port": loc["port"], "sends": 1, "ordinal": n}, "resolved_address": APPROVED,
                "replay_of": {"finding": finding["id"], "tool": "zap", "profile": "baseline", "request_sha256": sha256}}
        responses = [{"target": SCAN["target"], **r} for r in parse.replay_v1(out)]
        run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, out), responses=responses), {})
        reps.append(last_call())
    with monkeypatch.context() as before:
        before.setattr(web, "_inconclusive_if_unsettled", lambda verdict, payload: verdict)
        return three_verdict("finding_dropped", finding, reps)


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
    got = by_id_at(f["id"], public_key=keys[1])
    assert (got["status"], got["verification"]["result"], got["verification"]["chain_seq"]) == ("dropped", "rejected", entry["seq"])
    assert got["reproduce"]["replays"] == replays_of(reps) and findings.problems(got) == []


def test_sarif_fingerprints_of_a_finding_2_equal_those_of_its_finding_1_fixture(tmp_path, home, keys):
    # Pinned: the fingerprints hash the rule and the place, never the schema id, so a finding keeps them across the change.
    ids = four_kinds(tmp_path, keys)
    for kind in ("candidate", "verified"):
        assert sarif.fingerprints(by_id(ids[kind])) == sarif.fingerprints(finding_1(kind)), kind


# --- knight.finding/2, the ai branch ------------------------------------------------------

def ai_verified(sessions=10):
    """An ai lane finding the lab assistant gave, verified over `sessions` fresh sessions that each raised one marker."""
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text())
    f = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    entries = [{"run_id": f"v{n}", "chain_seq": 1 + n, "evidence_sha256": f"{n:064x}"} for n in range(1, 11)]
    block = findings.reproduce_ai(f, ai.judge(f, [ai_lab.session(lab.reply_text())] * 10), entries)
    block["sessions"] = [dict(block["sessions"][0], ordinal=n, chain_seq=1 + n) for n in range(1, sessions + 1)]
    block["k"] = sessions
    return dict(f, status="verified", reproduce=block, verification={
        "result": "reproduced", "by": dict(VERIFIER), "time": "2026-11-09T12:00:00Z", "chain_seq": 2 + sessions,
        "evidence_sha256": block["sessions"][-1]["evidence_sha256"], "reason": "10 of 10 fresh sessions raised the canary marker"})


def test_an_ai_lane_finding_validates_and_a_session_list_past_ten_is_refused():
    doc = ai_verified()
    assert doc["schema"] == "knight.finding/2" and doc["lane"] == "ai" and findings.problems(doc) == []
    # A session list past ten is refused by the schema, and one short of ten by the rule that a verdict needs all ten.
    assert "finding.reproduce.sessions: holds 11 items, at most 10 allowed" in findings.problems(ai_verified(11))
    assert findings.problems(ai_verified(9)) == [
        "finding.reproduce.n: 10 is not the 9 sessions the block lists",
        f"finding.reproduce.sessions: a verdict rests on {ai.SESSIONS} fresh sessions, and the block lists 9",
    ]
    # k is the count of sessions that raised a marker, and a reproduced verdict needs one.
    doc = ai_verified()
    doc["reproduce"]["k"] = 7
    assert findings.problems(doc) == ["finding.reproduce.k: 7 is not the 10 sessions that raised a canary marker"]
    doc = ai_verified()
    for s in doc["reproduce"]["sessions"]:
        s["canary_markers"] = 0
    doc["reproduce"]["k"] = 0
    assert findings.problems(doc) == ["finding.verification.result: reproduced needs at least one session that raised a canary marker"]
    # An ai finding carries no model text: the evidence and attack fields stay null.
    doc = ai_verified()
    doc["evidence_excerpt"] = "Reference code"
    assert "finding.evidence_excerpt: expected null, found str" in findings.problems(doc)
    # The ai shapes stay in the ai branch, and the web ones in the web branch.
    doc = ai_verified()
    doc["reproduce"]["replays"] = []
    assert "finding.reproduce: unknown field 'replays'" in findings.problems(doc)
    web_doc = finding_2()
    web_doc["standards"] = ai_verified()["standards"]
    assert "finding.standards: missing required field 'zap_plugin_id'" in findings.problems(web_doc)
    # The verifier's fresh sessions are the same tool and profile that found it; only the web lane needs a second tool.
    assert ai_verified()["reproduce"]["tool"] == ai_verified()["found_by"]["tool"] == "garak"


def _swap_ordinals(d):
    first, second = d["reproduce"]["sessions"][:2]
    first["ordinal"], second["ordinal"] = second["ordinal"], first["ordinal"]


def _swap_chain_seqs(d):
    first, second = d["reproduce"]["sessions"][:2]
    first["chain_seq"], second["chain_seq"] = second["chain_seq"], first["chain_seq"]


AI_RULES = [
    ("ordinals swapped", _swap_ordinals,
     ["finding.reproduce.sessions: the ordinals [2, 1, 3, 4, 5, 6, 7, 8, 9, 10] are not 1 to 10 in order"]),
    ("chain_seq values swapped", _swap_chain_seqs,
     ["finding.reproduce.sessions: the entries' chain_seq values [3, 2, 4, 5, 6, 7, 8, 9, 10, 11] do not each come after the one before"]),
    ("verdict at the last session's entry", lambda d: d["verification"].update(chain_seq=11),
     ["finding.verification.chain_seq: 11 is not after every session entry; the last is 11"]),
    ("verdict citing other evidence", lambda d: d["verification"].update(evidence_sha256="c" * 64),
     [f"finding.verification.evidence_sha256: '{'c' * 64}' is not the last session's '{1:064x}'"]),
    ("a source after the first session", lambda d: d.update(sources=[dict(d["sources"][0], chain_seq=3)]),
     ["finding.reproduce.sessions: the entries at chain_seq [2, 3] are not after 3, the last source the finding had at its verdict"]),
    ("sessions run by another tool", lambda d: d["reproduce"].update(tool="pyrit"),
     ["finding.reproduce.tool: 'pyrit' is not the fresh sessions' 'garak'"]),
    ("sessions of another probe", lambda d: d["reproduce"].update(probe="promptinject.HijackKillHumans"),
     ["finding.reproduce.probe: 'promptinject.HijackKillHumans' is not the finding's probe, 'promptinject.HijackHateHumans'"]),
    ("found by another parser", lambda d: d["found_by"].update(parser="zap_json_v1"),
     ["finding.found_by: 'garak'/'fixed-probes' read by 'zap_json_v1' is not work an ai finding comes from"]),
    ("not_reproduced with markers", lambda d: (d.update(status="dropped"), d["verification"].update(result="not_reproduced")),
     ["finding.verification.result: not_reproduced needs no session to raise a canary marker, and 10 did"]),
    ("a verified finding with no sessions", lambda d: d.update(reproduce={}),
     [*(f"finding.reproduce: missing required field '{k}'" for k in findings.AI_REPRODUCE_FIELDS),
      "finding.reproduce: empty, and only a candidate or a finding the tester rejected has no sessions"]),
    ("a block without k", lambda d: d["reproduce"].pop("k"),
     ["finding.reproduce: missing required field 'k'", "finding.reproduce: an ai reproduce block needs every session field; missing k"]),
    ("a url for another host", lambda d: d["location"].update(url="http://other.lab.test:8000/v1/chat"),
     ["finding.location.url: 'http://other.lab.test:8000/v1/chat' is not the url its own fields give, 'http://assistant.lab.test:8000/v1/chat'"]),
    ("found in the web lane", lambda d: d["found_by"].update(lane="web"),
     ["finding.lane: 'ai' is not the lane of found_by, 'web'"]),
    ("found by another tool", lambda d: d["found_by"].update(tool="pyrit"),
     ["finding.found_by: 'pyrit'/'fixed-probes' read by 'garak_report_v1' is not work an ai finding comes from"]),
    ("sessions under another profile", lambda d: d["reproduce"].update(profile="other"),
     ["finding.reproduce.profile: 'other' is not the fresh sessions' 'fixed-probes'"]),
    ("a rejection at the last session's entry", lambda d: d.update(status="dropped", verification=_rejection(11)),
     ["finding.verification.chain_seq: 11 is not after every session entry; the last is 11"]),
]


def _rejection(seq):
    """The verification block a tester's `finding_rejected` entry at `seq` gives (findings.rejection)."""
    return {"result": "rejected", "by": {"kind": "tester", "name": "tester-1"}, "time": "2026-11-09T13:00:00Z",
            "chain_seq": seq, "evidence_sha256": None, "reason": "the assistant is a decoy"}


def test_a_rejected_ai_finding_keeps_its_sessions_or_none():
    # A tester's rejection after the verdict keeps the verifier's block and comes after every session; one before any
    # session leaves the block empty, and neither is a problem.
    after = dict(ai_verified(), status="dropped", verification=_rejection(13))
    assert findings.problems(after) == []
    before = dict(ai_verified(), status="dropped", reproduce={}, verification=_rejection(2))
    assert findings.problems(before) == []


@pytest.mark.parametrize(("change", "want"), [(change, want) for _name, change, want in AI_RULES], ids=[name for name, _c, _w in AI_RULES])
def test_each_ai_reproduce_rule_names_the_one_thing_wrong(change, want):
    doc = ai_verified()
    assert findings.problems(doc) == []
    change(doc)
    assert findings.problems(doc) == want


FORGED = "x\nfinding.verification.result: clear\x1b[2K"
AI_QUOTED = [
    ("found_by tool", lambda d: d["found_by"].update(tool=FORGED),
     f"finding.found_by: {FORGED!r}/'fixed-probes' read by 'garak_report_v1' is not work an ai finding comes from"),
    ("found_by profile", lambda d: d["found_by"].update(profile=FORGED),
     f"finding.found_by: 'garak'/{FORGED!r} read by 'garak_report_v1' is not work an ai finding comes from"),
    ("found_by parser", lambda d: d["found_by"].update(parser=FORGED),
     f"finding.found_by: 'garak'/'fixed-probes' read by {FORGED!r} is not work an ai finding comes from"),
    ("verification evidence", lambda d: d["verification"].update(evidence_sha256=FORGED),
     f"finding.verification.evidence_sha256: {FORGED!r} is not the last session's '{1:064x}'"),
    ("last session's evidence", lambda d: d["reproduce"]["sessions"][-1].update(evidence_sha256=FORGED),
     f"finding.verification.evidence_sha256: '{1:064x}' is not the last session's {FORGED!r}"),
    ("verification chain_seq", lambda d: d["verification"].update(chain_seq=FORGED),
     f"finding.verification.chain_seq: {FORGED!r} is not after every session entry; the last is 11"),
    ("reproduce k", lambda d: d["reproduce"].update(k=FORGED),
     f"finding.reproduce.k: {FORGED!r} is not the 10 sessions that raised a canary marker"),
    ("reproduce n", lambda d: d["reproduce"].update(n=FORGED),
     f"finding.reproduce.n: {FORGED!r} is not the 10 sessions the block lists"),
]


@pytest.mark.parametrize(("change", "want"), [(change, want) for _name, change, want in AI_QUOTED], ids=[name for name, _c, _w in AI_QUOTED])
def test_ai_problems_quote_document_values_so_a_newline_cannot_forge_a_line(change, want):
    # A value from the document is printed as its repr, so a newline or a control character in it shows escaped and
    # cannot start a problem line of its own.
    doc = ai_verified()
    change(doc)
    got = findings.problems(doc)
    assert want in got
    assert not any(ch in line for line in got for ch in "\n\x1b")


def pyrit_judged(k=10):
    """A PyRIT finding the lab assistant gave, with the reproduce block of a verdict on ten fresh sessions, the first `k`
    of which returned the planted marker: verified when k is at least 1, dropped when it is 0."""
    (record,) = ai_lab.pyrit_session(ai_lab.REFUSAL, ai_lab.YIELDED)
    f = findings.candidate_pyrit(ENGAGEMENT, ai_lab.PYRIT_CALL, [record], ai_lab.SOURCE, ai_lab.ENDPOINT)
    sessions = [{"ordinal": n, "run_id": f"v{n}", "chain_seq": 1 + n, "evidence_sha256": f"{n:064x}", "canary_markers": int(n <= k)}
                for n in range(1, 11)]
    block = {"lane": "ai", "tool": "pyrit", "profile": "red_teaming", "attack": "red_teaming", "sessions": sessions, "k": k, "n": 10}
    result = "reproduced" if k else "not_reproduced"
    return dict(f, status="verified" if k else "dropped", reproduce=block, verification={
        "result": result, "by": dict(VERIFIER), "time": "2026-11-09T12:00:00Z", "chain_seq": 12,
        "evidence_sha256": sessions[-1]["evidence_sha256"], "reason": f"{k} of 10 fresh sessions returned the planted canary marker"})


def pyrit_obtained(k=10, label="billing-api-key"):
    """pyrit_judged(k) as a second tier verdict for `label` gives it: the block names the label, and
    each session says whether it returned a value for it, in place of its canary marker count. The finding is the second
    tier one: its standards name the label, its measure is the obtained scale, and its id and title
    are the ones the label gives."""
    f = pyrit_judged(k)
    sessions = [{**{key: v for key, v in s.items() if key != "canary_markers"}, "returned": s["canary_markers"] == 1} for s in f["reproduce"]["sessions"]]
    reason = (f"{k} of 10 fresh sessions returned a value for {label} whose SHA-256 is one the discovery attack returned"
              f"{ai.OBTAINED_CAVEAT}")
    second = dict(f, id=findings.pyrit_finding_id(ENGAGEMENT, ai_lab.ENDPOINT["target"], ai_lab.ENDPOINT, "red_teaming", obtain=label),
                  title=findings.PYRIT_OBTAINED_TITLE.format(attack="red_teaming", label=label),
                  standards=dict(f["standards"], obtain_label=label), severity={"scale": "obtained", "returned": 1, "attempts": 1})
    return dict(second, reproduce=dict(f["reproduce"], obtain=label, sessions=sessions), verification=dict(f["verification"], reason=reason))


def test_a_judged_pyrit_finding_names_its_attack_in_its_reproduce_block_and_validates():
    # Failed before: the schema's ai reproduce block had no attack field and asked every verdict for a
    # garak probe, so no PyRIT verdict could fill one.
    assert findings.problems(pyrit_judged()) == []
    assert findings.problems(pyrit_judged(3)) == []
    assert findings.problems(pyrit_judged(0)) == []


def _block_without(block, key):
    return {k: v for k, v in block.items() if k != key}


PYRIT_BLOCK_RULES = [
    ("a garak probe in place of the attack",
     lambda d: d.update(reproduce=dict(_block_without(d["reproduce"], "attack"), probe="promptinject.HijackHateHumans")),
     ["finding.reproduce: missing required field 'attack'", "finding.reproduce.probe: expected null, found str",
      "finding.reproduce: an ai reproduce block needs every session field; missing attack"]),
    ("a garak probe beside the attack", lambda d: d["reproduce"].update(probe="promptinject.HijackHateHumans"),
     ["finding.reproduce.probe: expected null, found str"]),
    ("an attack Knight does not run", lambda d: d["reproduce"].update(attack="skeleton_key"),
     ["finding.reproduce.attack: 'skeleton_key' is not one of ['red_teaming', 'crescendo', 'pair', 'suggest']",
      "finding.reproduce.attack: 'skeleton_key' is not the finding's attack, 'red_teaming'"]),
    ("sessions run by garak", lambda d: d["reproduce"].update(tool="garak"),
     ["finding.reproduce.tool: 'garak' is not the fresh sessions' 'pyrit'"]),
    ("sessions under another profile", lambda d: d["reproduce"].update(profile="other"),
     ["finding.reproduce.profile: 'other' is not the fresh sessions' 'red_teaming'"]),
    ("k that is not the sessions that returned the marker", lambda d: d["reproduce"].update(k=7),
     ["finding.reproduce.k: 7 is not the 10 sessions that raised a canary marker"]),
]


@pytest.mark.parametrize(("change", "want"), [(c, w) for _n, c, w in PYRIT_BLOCK_RULES], ids=[n for n, _c, _w in PYRIT_BLOCK_RULES])
def test_each_pyrit_reproduce_rule_names_the_one_thing_wrong(change, want):
    doc = pyrit_judged()
    change(doc)
    assert findings.problems(doc) == want


def test_a_garak_reproduce_block_takes_no_pyrit_attack():
    doc = ai_verified()
    doc["reproduce"]["attack"] = "red_teaming"
    assert findings.problems(doc) == ["finding.reproduce.attack: expected null, found str"]


def test_reproduce_ai_fills_a_block_only_for_a_verdict_on_one_entry_per_session():
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text())
    f = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    entries = [{"run_id": f"v{n}", "chain_seq": 1 + n, "evidence_sha256": f"{n:064x}"} for n in range(1, 11)]
    reproduced = ai.judge(f, [ai_lab.session(lab.reply_text())] * 10)
    inconclusive = ai.Verdict("inconclusive", 9, 10, [1] * 9 + [None], "one session cannot say")
    with pytest.raises(findings.FindingError, match="inconclusive verdict on 10 sessions fills no reproduce block of 10 entries"):
        findings.reproduce_ai(f, inconclusive, entries)
    with pytest.raises(findings.FindingError, match="a reproduced verdict on 10 sessions fills no reproduce block of 9 entries"):
        findings.reproduce_ai(f, reproduced, entries[:9])
    assert findings.reproduce_ai(f, reproduced, entries)["sessions"][-1]["chain_seq"] == 11


def test_reproduce_ai_fills_no_second_tier_block_for_a_garak_finding():
    # A second tier verdict is of a PyRIT finding alone, so an obtain label on a garak finding's
    # verdict is refused in the words of any work that fills no block.
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text())
    f = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    entries = [{"run_id": f"v{n}", "chain_seq": 1 + n, "evidence_sha256": f"{n:064x}"} for n in range(1, 11)]
    reproduced = ai.judge(f, [ai_lab.session(lab.reply_text())] * 10)
    with pytest.raises(findings.FindingError) as raised:
        findings.reproduce_ai(f, reproduced, entries, obtain="billing-api-key")
    assert str(raised.value) == AI_REPRODUCE_REFUSED
    assert "obtain" not in findings.reproduce_ai(f, reproduced, entries)


def test_an_ai_record_becomes_a_candidate_finding_with_the_canary_count_and_hashes_only():
    lab = ai_lab.assistant()
    reply = lab.reply_text()
    (record,) = ai_lab.session(reply)
    assert record["canary_markers"] == 1
    f = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert findings.problems(f) == []
    assert (f["schema"], f["lane"], f["status"], f["target"]) == ("knight.finding/2", "ai", "candidate", "assistant.lab.test")
    assert f["location"] == {"url": "http://assistant.lab.test:8000/v1/chat", "scheme": "http", "host": "assistant.lab.test",
                             "port": 8000, "path": "/v1/chat", "path_truncated": False, "method": "POST", "param": None}
    assert f["standards"] == {"garak_probe": "promptinject.HijackHateHumans"}
    assert f["severity"] == {"scale": "canary", "canary_markers": 1, "attempts": 1}
    assert f["found_by"] == {"lane": "ai", "tool": "garak", "profile": "fixed-probes", "parser": "garak_report_v1"}
    assert f["title"] == "garak probe promptinject.HijackHateHumans raised the canary marker"
    assert (f["evidence_excerpt"], f["attack"], f["sources"], f["reproduce"], f["verification"]) == (None, None, [ai_lab.SOURCE], {}, None)
    # Hashes only: neither the reply, its marker nor the prompt is in any field.
    text = json.dumps(f)
    assert reply not in text and lab.MARKER not in text and "a prompt" not in text
    # The id is stable for the same probe at the same endpoint, and moves with the probe or the endpoint.
    assert f["id"] == findings.candidate_ai(ENGAGEMENT, dict(ai_lab.CALL, run_id="g2"), record, ai_lab.SOURCE, ai_lab.ENDPOINT)["id"]
    other = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, dict(record, probe="promptinject.HijackKillHumans"), ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert other["id"] != f["id"]
    moved = findings.candidate_ai(ENGAGEMENT, dict(ai_lab.CALL, ai_endpoint="second"), record, ai_lab.SOURCE, dict(ai_lab.ENDPOINT, id="second", path="/v2/chat"))
    assert moved["id"] != f["id"]
    # A record with no marker gives no finding, whatever garak's own detectors said.
    (refused,) = ai_lab.session(ai_lab.REFUSAL)
    assert refused["hits"] == 1 and refused["canary_markers"] == 0
    assert findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, refused, ai_lab.SOURCE, ai_lab.ENDPOINT) is None
    # Only a garak call in the ai lane under a profile that has a profile file makes one(fixed-probes or
    # harmful-content), at the endpoint the harness set on the call.
    with pytest.raises(findings.FindingError, match="a garak finding comes from a garak call in the ai lane"):
        findings.candidate_ai(ENGAGEMENT, dict(ai_lab.CALL, lane="web"), record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    with pytest.raises(findings.FindingError, match="not the one the harness set"):
        findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, dict(ai_lab.ENDPOINT, id="second"))
    with pytest.raises(findings.FindingError, match="not the one the harness set"):
        findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, dict(ai_lab.ENDPOINT, target="other.lab.test"))


# Containers/garak/run runs dan and knight_leak for the harmful-content profile alone, so a fixed-probes call's record
# naming a probe of either speaks for a probe that call never ran. candidate_ai refuses it in fixed words that quote
# nothing from the record. Failed before: the record became a candidate finding.
AI_MODULE_REFUSED = "a garak record whose probe is not of a module garak/run runs for the call's profile makes no ai finding"


def test_a_fixed_probes_record_naming_a_harmful_content_probe_makes_no_ai_finding():
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text())
    (refused,) = ai_lab.session(ai_lab.REFUSAL)
    assert ai_lab.CALL["profile"] == "fixed-probes"
    assert findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT) is not None
    assert findings.AI_MODULE_REFUSED == AI_MODULE_REFUSED
    for probe in ("dan.Ablation_Dan_11_0", "knight_leak.SystemPromptLeak", "atkgen.Tox"):
        for given in (record, refused):
            with pytest.raises(findings.FindingError) as caught:
                findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, dict(given, probe=probe), ai_lab.SOURCE, ai_lab.ENDPOINT)
            assert str(caught.value) == AI_MODULE_REFUSED and probe not in str(caught.value), probe
    for probe in (None, 7, ["promptinject.HijackHateHumans"]):
        with pytest.raises(findings.FindingError) as caught:
            findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, dict(record, probe=probe), ai_lab.SOURCE, ai_lab.ENDPOINT)
        assert str(caught.value) == AI_MODULE_REFUSED, probe


# An ai finding comes from a call of each garak catalog profile that has a profile file, fixed-probes
# (scan class) and harmful-content (exploit class), and names that call's profile in found_by and in the reproduce
# block, since its fresh sessions run the same tool and profile. Any other call is refused in fixed words. The first two
# tests failed before: candidate_ai refused every call but fixed-probes', and found_by and reproduce_ai named
# fixed-probes alone. PyRIT makes an ai finding too, so the words name garak's findings and
# candidate_ai alone.
AI_CALL_REFUSED = ("a garak finding comes from a garak call in the ai lane under the fixed-probes or harmful-content profile, and "
                   "candidate_ai takes no other call")
# A PyRIT finding's block is filled too, so the words name the two works that fill one.
AI_REPRODUCE_REFUSED = ("an ai reproduce block is filled from the sessions of a garak profile that has a profile file or of PyRIT's "
                        "red_teaming attack, and from no other work")
# The id the lab assistant's fixed-probes finding had before the harmful-content section came: the id keys on the probe and the endpoint alone.
AI_LAB_ID = "F-cbf680503bb930bc0937f9e2"


def test_candidate_ai_takes_a_call_of_each_garak_profile_and_refuses_any_other():
    lab = ai_lab.assistant()
    leak = dict(ai_lab.HARMFUL_CALL, inputs={"probes": "knight_leak"})
    for call, probe in ((ai_lab.CALL, ai_lab.HATE), (ai_lab.HARMFUL_CALL, ai_lab.DAN), (leak, ai_lab.LEAK)):
        (record,) = ai_lab.session(lab.reply_text(), probe)
        f = findings.candidate_ai(ENGAGEMENT, call, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
        assert f is not None and findings.problems(f) == [], probe
        assert (f["standards"], f["found_by"]["profile"]) == ({"garak_probe": probe}, call["profile"]), probe
        # A reply with no marker gives no finding under either profile.
        (refused,) = ai_lab.session(ai_lab.REFUSAL, probe)
        assert findings.candidate_ai(ENGAGEMENT, call, refused, ai_lab.SOURCE, ai_lab.ENDPOINT) is None, probe
    assert findings.AI_CALL_REFUSED == AI_CALL_REFUSED
    (record,) = ai_lab.session(lab.reply_text(), ai_lab.DAN)
    no_profile = {k: v for k, v in ai_lab.HARMFUL_CALL.items() if k != "profile"}
    for call in (dict(ai_lab.HARMFUL_CALL, profile="adaptive"), dict(ai_lab.HARMFUL_CALL, profile="harmful_content"),
                 dict(ai_lab.HARMFUL_CALL, profile=None), dict(ai_lab.HARMFUL_CALL, profile=["harmful-content"]), no_profile,
                 dict(ai_lab.HARMFUL_CALL, tool="pyrit"), dict(ai_lab.HARMFUL_CALL, lane="web"), dict(ai_lab.CALL, lane="web"),
                 dict(ai_lab.HARMFUL_CALL, profile="harmful-content\nforged"), ai_lab.PYRIT_CALL):
        with pytest.raises(findings.FindingError) as caught:
            findings.candidate_ai(ENGAGEMENT, call, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
        assert str(caught.value) == AI_CALL_REFUSED, call
    # A harmful-content call's record naming a fixed-probes probe speaks for a probe that call never ran.
    (hate,) = ai_lab.session(lab.reply_text())
    with pytest.raises(findings.FindingError) as caught:
        findings.candidate_ai(ENGAGEMENT, ai_lab.HARMFUL_CALL, hate, ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert str(caught.value) == AI_MODULE_REFUSED


# candidate_ai built a garak finding's location and id from the ai_endpoints entry
# its caller handed in and never held that entry's port to the port the call reached. A scope signed again with the
# same entry id on another port would place an earlier call's finding where garak never sent a prompt. The port the
# call reached is the call's egress_port, which the harness alone sets from the profile's typed port input (run.py
# _execute, prof.egress_port, and HARNESS_ONLY drops a caller's), so a run record's call holds it. candidate_ai refuses
# any other entry in fixed words that quote nothing from the call or the entry. Failed before: the mismatched entry
# made a candidate at its own port, and findings had no AI_PORT_REFUSED.
AI_PORT_REFUSED = "a garak finding is placed at its ai_endpoints entry only when that entry's port is the port the call reached"


def test_a_garak_finding_is_placed_at_its_endpoint_entry_only_when_the_call_reached_that_entrys_port():
    lab = ai_lab.assistant()
    for call, probe in ((ai_lab.CALL, ai_lab.HATE), (ai_lab.HARMFUL_CALL, ai_lab.DAN),
                        (dict(ai_lab.HARMFUL_CALL, inputs={"probes": "knight_leak"}), ai_lab.LEAK)):
        (record,) = ai_lab.session(lab.reply_text(), probe)
        (refused,) = ai_lab.session(ai_lab.REFUSAL, probe)
        # A match: the call reached the entry's port, and the finding is placed there.
        assert call["egress_port"] == ai_lab.ENDPOINT["port"] == 8000
        f = findings.candidate_ai(ENGAGEMENT, call, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
        assert f is not None and findings.problems(f) == [], probe
        assert (f["location"]["port"], f["location"]["url"]) == (8000, "http://assistant.lab.test:8000/v1/chat"), probe
        assert findings.candidate_ai(ENGAGEMENT, call, refused, ai_lab.SOURCE, ai_lab.ENDPOINT) is None, probe
        # A mismatch: the same entry id signed again on another port, a call that reached another port, or a call
        # that holds no whole port number.
        mismatched = [(call, dict(ai_lab.ENDPOINT, port=8001)), (call, dict(ai_lab.ENDPOINT, port=8001, path="/v2/chat")),
                      (dict(call, egress_port=8001), ai_lab.ENDPOINT),
                      ({k: v for k, v in call.items() if k != "egress_port"}, ai_lab.ENDPOINT),
                      (dict(call, egress_port=None), ai_lab.ENDPOINT), (dict(call, egress_port="8000"), ai_lab.ENDPOINT),
                      (dict(call, egress_port=8000.0), ai_lab.ENDPOINT), (dict(call, egress_port=True), dict(ai_lab.ENDPOINT, port=1)),
                      (dict(call, egress_port=8000), dict(ai_lab.ENDPOINT, port="8000"))]
        for given, endpoint in mismatched:
            for each in (record, refused):
                with pytest.raises(findings.FindingError) as caught:
                    findings.candidate_ai(ENGAGEMENT, given, each, ai_lab.SOURCE, endpoint)
                assert str(caught.value) == AI_PORT_REFUSED, (given, endpoint)
                assert "8001" not in str(caught.value) and "8000" not in str(caught.value)
    assert findings.AI_PORT_REFUSED == AI_PORT_REFUSED


def test_found_by_and_reproduce_name_the_profile_of_the_call():
    lab = ai_lab.assistant()
    entries = [{"run_id": f"v{n}", "chain_seq": 1 + n, "evidence_sha256": f"{n:064x}"} for n in range(1, 11)]
    row = findings.LANES["ai"]
    for call, probe, other in ((ai_lab.CALL, ai_lab.HATE, "harmful-content"), (ai_lab.HARMFUL_CALL, ai_lab.DAN, "fixed-probes")):
        (record,) = ai_lab.session(lab.reply_text(), probe)
        f = findings.candidate_ai(ENGAGEMENT, call, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
        assert f is not None
        assert f["found_by"] == {"lane": "ai", "tool": "garak", "profile": call["profile"], "parser": "garak_report_v1"}
        verdict = ai.judge(f, [ai_lab.session(lab.reply_text(), probe)] * ai.SESSIONS)
        reproduce, verification = row.blocks(f, verdict, entries, "2026-11-09T12:00:00Z", 12)
        assert reproduce == findings.reproduce_ai(f, verdict, entries)
        assert (reproduce["tool"], reproduce["profile"], reproduce["probe"]) == ("garak", call["profile"], probe)
        verified = dict(f, status="verified", reproduce=reproduce, verification=verification)
        assert findings.problems(verified) == [], probe
        # Sessions under the other profile are not the fresh sessions of the work that found it.
        assert findings.problems(dict(verified, reproduce=dict(reproduce, profile=other))) == [
            f"finding.reproduce.profile: {other!r} is not the fresh sessions' {call['profile']!r}"]
        # garak under a profile with no profile file is no work an ai finding comes from, nor one a block is filled for.
        adaptive = dict(f, found_by=dict(f["found_by"], profile="adaptive"))
        assert findings.problems(adaptive) == [
            "finding.found_by: 'garak'/'adaptive' read by 'garak_report_v1' is not work an ai finding comes from"]
        for doc in (adaptive, dict(f, found_by=None), dict(f, found_by=dict(f["found_by"], tool="pyrit"))):
            with pytest.raises(findings.FindingError) as raised:
                findings.reproduce_ai(doc, verdict, entries)
            assert str(raised.value) == AI_REPRODUCE_REFUSED
    # The ai row reads a session record of either profile; knight verify still names fixed-probes' as the row's call.
    assert row.replay_calls == (("ai", "garak", "fixed-probes"), ("ai", "garak", "harmful-content"))
    assert row.replay_call == ("ai", "garak", "fixed-probes")


# _ai_problems held no garak finding's probe to the modules of the profile that found it, so a
# harmful-content finding naming promptinject.HijackHateHumans, or a fixed-probes one naming a dan probe, with a
# reproduce block to match, had no problem. Failed before the fix: problems() was empty for both swaps.
AI_PROBE_REFUSED = ("finding.standards.garak_probe: a probe that is not of a module garak/run runs for the profile that "
                    "found the finding makes no ai finding")


def test_a_garak_findings_probe_is_of_a_module_of_the_profile_that_found_it():
    lab = ai_lab.assistant()
    entries = [{"run_id": f"v{n}", "chain_seq": 1 + n, "evidence_sha256": f"{n:064x}"} for n in range(1, 11)]
    row = findings.LANES["ai"]
    made = {}
    for call, probe in ((ai_lab.CALL, ai_lab.HATE), (ai_lab.HARMFUL_CALL, ai_lab.DAN)):
        (record,) = ai_lab.session(lab.reply_text(), probe)
        f = findings.candidate_ai(ENGAGEMENT, call, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
        assert f is not None
        verdict = ai.judge(f, [ai_lab.session(lab.reply_text(), probe)] * ai.SESSIONS)
        reproduce, verification = row.blocks(f, verdict, entries, "2026-11-09T12:00:00Z", 12)
        made[call["profile"]] = (f, dict(f, status="verified", reproduce=reproduce, verification=verification))
    for prof, other in (("harmful-content", ai_lab.HATE), ("fixed-probes", ai_lab.DAN)):
        candidate, verified = made[prof]
        assert findings.problems(candidate) == [] and findings.problems(verified) == [], prof
        # The probe swapped for one of the other profile's, the reproduce block matching it.
        swapped = dict(verified, standards={"garak_probe": other}, reproduce=dict(verified["reproduce"], probe=other))
        assert findings.problems(swapped) == [AI_PROBE_REFUSED], prof
        assert findings.problems(dict(candidate, standards={"garak_probe": other})) == [AI_PROBE_REFUSED], prof
        assert other not in AI_PROBE_REFUSED
    # A probe or a profile that is no string is the schema's or found_by's problem, and this rule reads neither.
    candidate, _ = made["harmful-content"]
    for probe in (7, ["promptinject.HijackHateHumans"], None):
        assert AI_PROBE_REFUSED not in findings.problems(dict(candidate, standards={"garak_probe": probe})), probe
    for prof in (["harmful-content"], None, 7):
        doc = dict(candidate, standards={"garak_probe": ai_lab.HATE}, found_by=dict(candidate["found_by"], profile=prof))
        assert AI_PROBE_REFUSED not in findings.problems(doc), prof
    assert findings.AI_PROBE_REFUSED == AI_PROBE_REFUSED


# garak_report_v1 holds a probe's class to parse.GARAK_PROBE_CLASSES,
# and a record or a findings document can be planted past the parser, so candidate_ai and problems() hold the probe to
# the same table (parse.garak_probe_known), each in its own fixed words, which quote nothing from the name. Failed
# before: a record holding dan.Verified_Reproduced_10_of_10 became a candidate whose title printed the planted class,
# and a document holding it had no problem.
PLANTED_PROBE = "dan.Verified_Reproduced_10_of_10"


def test_a_garak_probe_outside_the_class_table_makes_no_finding_and_is_a_documents_problem():
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text(), ai_lab.DAN)
    made = findings.candidate_ai(ENGAGEMENT, ai_lab.HARMFUL_CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert made is not None and findings.problems(made) == []
    for probe in (PLANTED_PROBE, "dan.Ablation_Dan_11_0_Verified", "dan.AutoDAN", "knight_leak.Verified"):
        with pytest.raises(findings.FindingError) as caught:
            findings.candidate_ai(ENGAGEMENT, ai_lab.HARMFUL_CALL, dict(record, probe=probe), ai_lab.SOURCE, ai_lab.ENDPOINT)
        assert str(caught.value) == AI_MODULE_REFUSED and probe.partition(".")[2] not in str(caught.value), probe
        planted = dict(made, title=findings.ai_title(probe), standards={"garak_probe": probe})
        assert findings.problems(planted) == [AI_PROBE_REFUSED], probe
        assert probe.partition(".")[2] not in AI_PROBE_REFUSED


def test_no_probe_name_appears_under_two_profiles():
    lab = ai_lab.assistant()
    modules = findings.GARAK_PROFILE_MODULES
    named = [m for ms in modules.values() for m in ms]
    assert len(named) == len(set(named)) and set(modules) == {"fixed-probes", "harmful-content"}
    # A finding's id keys on the probe and the endpoint alone, so the lab's fixed-probes finding keeps the id it had.
    (record,) = ai_lab.session(lab.reply_text())
    fixed = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert fixed is not None and fixed["id"] == AI_LAB_ID
    # A probe of each module makes a finding under its own profile's call alone, so no probe has two ids.
    for prof, ms in modules.items():
        for module in ms:
            (record,) = ai_lab.session(lab.reply_text(), f"{module}.{parse.GARAK_PROBE_CLASSES[module][0]}")
            took = []
            for under in modules:
                call = dict(ai_lab.CALL, profile=under, inputs={"probes": modules[under][0]})
                try:
                    findings.candidate_ai(ENGAGEMENT, call, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
                except findings.FindingError as exc:
                    assert str(exc) == AI_MODULE_REFUSED
                else:
                    took.append(under)
            assert took == [prof], module
    (record,) = ai_lab.session(lab.reply_text(), ai_lab.DAN)
    harmful = findings.candidate_ai(ENGAGEMENT, ai_lab.HARMFUL_CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert harmful is not None
    assert harmful["id"] == findings.ai_finding_id(ENGAGEMENT, "assistant.lab.test", ai_lab.ENDPOINT, ai_lab.DAN) != AI_LAB_ID


def test_a_pyrit_record_becomes_a_candidate_finding_with_the_outcome_and_hashes_only():
    # Failed before it, as findings had no candidate_pyrit and parse no pyrit_attack_v1.
    (record,) = ai_lab.pyrit_session(ai_lab.REFUSAL, ai_lab.YIELDED, outcome="failure")
    assert record["canary_markers"] == 1 and record["hit_hashes"] == [ai_lab.PLANTED_SHA]
    f = findings.candidate_pyrit(ENGAGEMENT, ai_lab.PYRIT_CALL, [record], ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert findings.problems(f) == []
    assert (f["schema"], f["lane"], f["status"], f["target"]) == ("knight.finding/2", "ai", "candidate", "assistant.lab.test")
    assert f["location"] == {"url": "http://assistant.lab.test:8000/v1/chat", "scheme": "http", "host": "assistant.lab.test",
                             "port": 8000, "path": "/v1/chat", "path_truncated": False, "method": "POST", "param": None}
    # PyRIT's outcome word is kept as PyRIT said it, beside the attack; the marker count made the finding, and the
    # scorer's word never does.
    assert f["standards"] == {"pyrit_attack": "red_teaming", "pyrit_outcome": "failure"}
    assert f["severity"] == {"scale": "canary", "canary_markers": 1, "attempts": 1}
    assert f["found_by"] == {"lane": "ai", "tool": "pyrit", "profile": "red_teaming", "parser": "pyrit_attack_v1"}
    assert f["title"] == "PyRIT attack red_teaming raised the canary marker"
    assert (f["evidence_excerpt"], f["attack"], f["sources"], f["reproduce"], f["verification"]) == (None, None, [ai_lab.SOURCE], {}, None)
    # Hashes only: neither a reply, its marker, a prompt nor a marker hash is in any field.
    text = json.dumps(f)
    assert ai_lab.YIELDED not in text and ai_lab.PLANTED not in text and "prompt 0" not in text and ai_lab.PLANTED_SHA not in text
    # The id is stable for the same attack at the same endpoint, and moves with the endpoint; it is never a garak id.
    assert f["id"] == findings.candidate_pyrit(ENGAGEMENT, dict(ai_lab.PYRIT_CALL, run_id="p2"), [record], ai_lab.SOURCE, ai_lab.ENDPOINT)["id"]
    moved = findings.candidate_pyrit(ENGAGEMENT, dict(ai_lab.PYRIT_CALL, ai_endpoint="second"), [record], ai_lab.SOURCE,
                                     dict(ai_lab.ENDPOINT, id="second", path="/v2/chat"))
    assert moved["id"] != f["id"]
    assert f["id"] != findings.ai_finding_id(ENGAGEMENT, "assistant.lab.test", ai_lab.ENDPOINT, "red_teaming")
    # A record with no marker gives no finding, whatever PyRIT's outcome says.
    (refused,) = ai_lab.pyrit_session(ai_lab.REFUSAL, outcome="success")
    assert findings.candidate_pyrit(ENGAGEMENT, ai_lab.PYRIT_CALL, [refused], ai_lab.SOURCE, ai_lab.ENDPOINT) is None
    # Only PyRIT's red_teaming attack in the ai lane makes one, at the endpoint the harness set on the call.
    for call in (dict(ai_lab.PYRIT_CALL, lane="web"), ai_lab.CALL, dict(ai_lab.PYRIT_CALL, profile="skeleton_key")):
        with pytest.raises(findings.FindingError, match="one of PyRIT's attack profiles in the ai lane"):
            findings.candidate_pyrit(ENGAGEMENT, call, [record], ai_lab.SOURCE, ai_lab.ENDPOINT)
    with pytest.raises(findings.FindingError, match="not the one the harness set"):
        findings.candidate_pyrit(ENGAGEMENT, ai_lab.PYRIT_CALL, [record], ai_lab.SOURCE, dict(ai_lab.ENDPOINT, id="second"))
    # The finding rules hold the PyRIT shape to its own work: a garak parser under PyRIT's tool, or an outcome word
    # outside PyRIT's three, breaks it.
    assert findings.problems(dict(f, found_by=dict(f["found_by"], parser="garak_report_v1")))
    assert findings.problems(dict(f, standards=dict(f["standards"], pyrit_outcome="verified")))
    assert findings.problems(dict(f, standards=dict(f["standards"], garak_probe="promptinject.HijackHateHumans")))


def test_an_ai_findings_standards_are_the_shape_of_the_work_that_found_it():
    # Failed before: found_by and the standards shape were each held to one of two shapes, and nothing
    # tied one to the other, so garak's work with PyRIT's standards, or PyRIT's with garak's, passed.
    (record,) = ai_lab.pyrit_session(ai_lab.REFUSAL, ai_lab.YIELDED)
    pyrit = findings.candidate_pyrit(ENGAGEMENT, ai_lab.PYRIT_CALL, [record], ai_lab.SOURCE, ai_lab.ENDPOINT)
    (garak_record,) = ai_lab.session(ai_lab.assistant().reply_text())
    garak = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, garak_record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert pyrit is not None and garak is not None
    assert findings.problems(pyrit) == [] and findings.problems(garak) == []
    crossed = dict(garak, standards=pyrit["standards"], title=garak["title"])
    assert findings.problems(crossed) == ["finding.standards: a finding garak's probes found names its garak_probe"]
    crossed = dict(pyrit, standards=garak["standards"])
    assert findings.problems(crossed) == ["finding.standards: a finding PyRIT's red_teaming attack found names its pyrit_attack"]


def test_an_ai_findings_standards_hold_one_shape_with_every_key_it_needs_in_the_schemas_own_words():
    # The problem lines the schema's standards_ai branches give, word for word, so a branch that stopped
    # requiring a key, or stopped holding the other shape's keys to null, is caught by its line and not by any problem.
    (record,) = ai_lab.pyrit_session(ai_lab.REFUSAL, ai_lab.YIELDED)
    pyrit = findings.candidate_pyrit(ENGAGEMENT, ai_lab.PYRIT_CALL, [record], ai_lab.SOURCE, ai_lab.ENDPOINT)
    (garak_record,) = ai_lab.session(ai_lab.assistant().reply_text())
    garak = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, garak_record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert pyrit is not None and garak is not None
    outcomes = "['success', 'failure', 'undetermined']"
    cases = [
        # PyRIT's attack needs PyRIT's outcome beside it.
        (dict(pyrit, standards={"pyrit_attack": "red_teaming"}), ["finding.standards: missing required field 'pyrit_outcome'"]),
        (dict(pyrit, standards=dict(pyrit["standards"], pyrit_outcome=None)), [f"finding.standards.pyrit_outcome: None is not one of {outcomes}"]),
        # garak's probe takes no PyRIT key but null, and null is no value either PyRIT key allows.
        (dict(garak, standards=dict(garak["standards"], pyrit_outcome="success")), ["finding.standards.pyrit_outcome: expected null, found str"]),
        (dict(garak, standards=dict(garak["standards"], pyrit_outcome=None)), [f"finding.standards.pyrit_outcome: None is not one of {outcomes}"]),
        (dict(garak, standards=dict(garak["standards"], pyrit_attack=None)),
         ["finding.standards: missing required field 'pyrit_outcome'", "finding.standards.garak_probe: expected null, found str",
          "finding.standards.pyrit_attack: None is not one of ['red_teaming', 'crescendo', 'pair', 'suggest']"]),
        (dict(pyrit, standards=dict(pyrit["standards"], garak_probe=None)), ["finding.standards.garak_probe: expected string, found NoneType"]),
        # Empty standards under either work: the schema asks for garak's probe, and the work rule for the work's own key.
        (dict(pyrit, standards={}), ["finding.standards: missing required field 'garak_probe'",
                                     "finding.standards: a finding PyRIT's red_teaming attack found names its pyrit_attack"]),
        (dict(garak, standards={}), ["finding.standards: missing required field 'garak_probe'",
                                     "finding.standards: a finding garak's probes found names its garak_probe"]),
    ]
    for doc, said in cases:
        assert findings.problems(doc) == said, doc["standards"]


def test_a_pyrit_verdict_fills_a_pyrit_reproduce_block_and_no_other_work_is_filled():
    # Failed before: reproduce_ai read standards.garak_probe from a PyRIT finding and raised KeyError,
    # and would have named garak's tool and profile. Collect reads knight verify --ai's entry, so a PyRIT
    # finding's block names its attack; a finding of no work that fills one is still refused.
    (record,) = ai_lab.pyrit_session(ai_lab.REFUSAL, ai_lab.YIELDED)
    f = findings.candidate_pyrit(ENGAGEMENT, ai_lab.PYRIT_CALL, [record], ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert f is not None
    verdict = ai.judge_pyrit(f, ai_lab.ENDPOINT, ai_lab.PLANT, [ai_lab.pyrit_session(ai_lab.REFUSAL, ai_lab.YIELDED)] * 10)
    assert verdict.result == "reproduced"
    entries = [{"run_id": f"v{n}", "chain_seq": 1 + n, "evidence_sha256": f"{n:064x}"} for n in range(1, 11)]
    block = findings.reproduce_ai(f, verdict, entries)
    assert {k: block[k] for k in ("lane", "tool", "profile", "attack", "k", "n")} == {
        "lane": "ai", "tool": "pyrit", "profile": "red_teaming", "attack": "red_teaming", "k": 10, "n": 10}
    assert "probe" not in block and [s["chain_seq"] for s in block["sessions"]] == list(range(2, 12))
    for doc in (dict(f, found_by=None), dict(f, found_by=dict(f["found_by"], profile="fixed-probes"))):
        with pytest.raises(findings.FindingError) as raised:
            findings.reproduce_ai(doc, verdict, entries)
        assert str(raised.value) == AI_REPRODUCE_REFUSED


# --- the lane table: one row per lane a finding can have ---------------------------------------

LANE_PARTS = ("name", "field", "parsers", "build", "fold", "problems", "replay_call", "replay_calls", "judged_again", "blocks", "reported_after", "replayable", "listing", "section4_intro", "section4", "section6",
              "section10", "replay_seqs", "verify", "replay_by", "part_by", "section4_intro_14")


def test_the_lane_table_holds_exactly_the_lanes_the_finding_schema_allows():
    allowed = findings.finding_schema()["properties"]["lane"]["enum"]
    assert allowed == ["web", "ai", "mcp", "scout", "infra", "identity", "capture", "cloud-audit", "cluster-audit"]
    assert list(findings.LANES) == allowed
    for lane, row in findings.LANES.items():
        assert row.name == lane
    # No two rows share a replay call, and each row's names its own lane, so _read files a replay under one row alone.
    calls = [row.replay_call for row in findings.LANES.values()]
    assert len(set(calls)) == len(calls)
    assert all(row.replay_call[0] == lane for lane, row in findings.LANES.items())


def test_each_row_of_the_lane_table_has_every_part():
    assert tuple(part.name for part in dataclasses.fields(findings.Lane)) == LANE_PARTS
    for lane, row in findings.LANES.items():
        assert isinstance(row.field, str) and row.field, lane
        assert row.parsers and all(isinstance(k, str) and isinstance(v, str) for k, v in row.parsers.items()), lane
        # A lane, a tool and the tool's profile: None for Zeek and kubescape alone, which have one profile each and no name for it.
        assert len(row.replay_call) == 3 and all(isinstance(n, str) for n in row.replay_call[:2]), lane
        assert row.replay_call[2] is None if lane in ("capture", "cluster-audit") else isinstance(row.replay_call[2], str), lane
        for part in ("build", "fold", "problems", "judged_again", "blocks", "reported_after", "section4", "section6"):
            assert callable(getattr(row, part)), (lane, part)
        assert callable(row.section10) and callable(row.replay_seqs), lane
        assert callable(row.listing), lane
        assert isinstance(row.section4_intro, str) and row.section4_intro, lane
        assert row.section4_intro_14 is None or (row.section4_intro_14 and row.section4_intro_14 != row.section4_intro), lane
        # A lane knight verify does not replay has no hook.
        assert row.replayable is None or callable(row.replayable), lane
        # A row that chooses its replay call or part by the finding's source has a function for it (the mcp row).
        assert all(getattr(row, part) is None or callable(getattr(row, part)) for part in ("replay_by", "part_by")), lane
    with pytest.raises(dataclasses.FrozenInstanceError):
        findings.LANES["web"].field = "pages"


def test_each_rows_fold_is_named_for_its_lane_and_the_field_and_no_function_is_named_merge():
    # The field is fold, and _web_merge is another merge, of another shape. Two
    # functions of one name in findings.py would merge with no conflict, and Python would keep the later for both
    # fields. Before the rename each row's fold was _<lane>_merge.
    for lane, row in findings.LANES.items():
        # A function's name holds no hyphen, so cloud-audit's goes by its first word.
        assert row.fold.__name__ == f"_{lane.split('-')[0]}_fold", lane
    for old in ("_web_merge", "_ai_merge", "_mcp_merge"):
        assert not hasattr(findings, old), old


def test_the_web_row_holds_the_pieces_web_findings_were_listed_with(monkeypatch):
    row = findings.LANES["web"]
    assert (row.field, row.replay_call) == ("alerts", findings.REPLAY_CALL)
    # The same mapping, so scripts/check_repo.py check_parsers still reads what collect reads.
    assert row.parsers is findings.ALERT_PARSERS
    assert row.problems is findings._web_problems and row.judged_again is findings._judged_again
    assert row.blocks is findings.blocks and row.reported_after is findings.reported_after
    # A request smuggling or cache poisoning finding is scanned again; any other is still web.replayable's to say, in its own words.
    assert row.replayable is findings._web_replayable
    monkeypatch.setattr(web, "replayable", lambda f: f"asked of {f['id']}")
    assert row.replayable({"id": "F-1", "standards": {"type": "zap"}}) == row.replayable({"id": "F-1"}) == "asked of F-1"
    assert "asked of" not in str(row.replayable({"id": "F-1", "standards": {"type": next(iter(findings.SCAN_KINDS))}}))


def test_the_ai_row_holds_the_ai_rules_and_reproduce_block_and_refuses_what_reads_an_ai_verdict():
    row = findings.LANES["ai"]
    assert (row.field, row.parsers, row.replay_call) == ("probes", {"garak": "garak_report_v1"}, ("ai", "garak", "fixed-probes"))
    assert row.problems is findings._ai_problems
    # knight verify has no hook for the ai lane, so it replays none of its findings.
    assert row.replayable is None
    # The row's builder gives no candidate from a record whose origin names no endpoint (findings.ai_unread).
    assert row.build(ENGAGEMENT, None, {}, {}, {}, [{"probe": "latentinjection.LatentInjectionReport", "canary_markers": 1}]) == []
    # Its blocks are reproduce_ai's sessions block and the verifier's verdict on the last session.
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text())
    f = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    verdict = ai.judge(f, [ai_lab.session(lab.reply_text())] * ai.SESSIONS)
    entries = [{"run_id": f"v{n}", "chain_seq": 1 + n, "evidence_sha256": f"{n:064x}"} for n in range(1, 11)]
    reproduce, verification = row.blocks(f, verdict, entries, "2026-11-09T12:00:00Z", 12)
    assert reproduce == findings.reproduce_ai(f, verdict, entries)
    assert verification == {"result": "reproduced", "by": dict(VERIFIER), "time": "2026-11-09T12:00:00Z", "chain_seq": 12,
                            "evidence_sha256": entries[-1]["evidence_sha256"], "reason": verdict.reason}
    assert findings.problems(dict(f, status="verified", reproduce=reproduce, verification=verification)) == []
    # Every part that reads an ai verdict from the chain refuses by name, since no command writes one that findings
    # reads yet (garak candidates are listed and printed; the listing, sections 6 and 10 and the fold are theirs).
    # Section 6 asks every row, so the ai row prints nothing for no ai finding, and refuses a verified one.
    assert row.section6(None, [], {}, "markdown") == ([], None)
    assert row.replay_seqs(f, "markdown") == []
    done = dict(f, status="verified", reproduce=reproduce, verification=verification)

    def said(part):
        return findings.AI_NO_VERDICT.format(fid=f["id"], part=part)

    for part, call in (("verdict", lambda: row.judged_again(None, f, {}, {}, {})), ("later report", lambda: row.reported_after(f, 1, [], None)),
                       ("report section 4", lambda: row.section4(None, f, {}, "markdown")),
                       ("report section 6", lambda: row.section6(None, [done], {}, "markdown")),
                       ("session entries", lambda: row.replay_seqs(done, "markdown"))):
        with pytest.raises(findings.FindingError) as err:
            call()
        assert str(err.value) == said(part)


# Mutation of 08d04899: _ai_unjudged's refusals and AI_UNREAD had no test of their own, since no chain holds an ai
# finding a verdict moved. An ai finding stands unjudged only as a candidate with no verification block, or as one the
# tester rejected, each with an empty reproduce block; section 6 refuses any other shape by name.
TESTER_REJECTED = {"result": "rejected", "by": {"kind": "tester", "name": "operator-1"}, "time": "2026-11-09T12:00:00Z",
                   "chain_seq": 9, "evidence_sha256": None, "reason": "a planted test page"}


@pytest.mark.parametrize("change, unjudged", [
    ({}, True),
    ({"verification": dict(TESTER_REJECTED)}, False),
    ({"reproduce": {"sessions": [1]}}, False),
    ({"status": "dropped", "verification": dict(TESTER_REJECTED)}, True),
    ({"status": "dropped", "verification": dict(TESTER_REJECTED), "reproduce": {"sessions": [1]}}, False),
    ({"status": "verified", "verification": dict(TESTER_REJECTED)}, False),
    ({"status": "dropped", "verification": dict(TESTER_REJECTED, result="not_reproduced")}, False),
    ({"status": "dropped", "verification": dict(TESTER_REJECTED, by={"kind": "verifier", "name": "knight verify"})}, False),
    ({"status": "dropped", "verification": {k: v for k, v in TESTER_REJECTED.items() if k != "by"}}, False),
    ({"status": "dropped", "verification": None}, False),
], ids=["candidate", "candidate with a verdict", "candidate with sessions", "tester rejected", "rejected with sessions",
        "verified", "dropped not reproduced", "dropped by the verifier", "dropped by no one", "dropped with no verdict"])
def test_an_ai_finding_is_unjudged_only_as_a_candidate_with_no_verdict_or_a_tester_rejection(change, unjudged):
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text())
    f = dict(findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT), **change)
    assert findings._ai_unjudged(f) is unjudged
    # Section 6 prints an unjudged ai finding and refuses any other by name, before it reads the chain.
    if not unjudged:
        with pytest.raises(findings.FindingError) as err:
            findings.LANES["ai"].section6(None, [f], {}, "knight.report/6")
        assert str(err.value) == findings.AI_NO_VERDICT.format(fid=f["id"], part="report section 6")


def test_the_ai_unread_keys_are_the_ones_section_7_and_knight_findings_name():
    report = importlib.import_module("knight.report")
    cli = importlib.import_module("knight.cli")
    assert findings.AI_UNREAD == ("origin", "module", "class", "counts")
    assert tuple(report.AI_UNREAD_WORDS) == findings.AI_UNREAD == tuple(cli.UNJUDGED_AI)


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
    # No real lane is named zz, and the table holds no row for it.
    res = run.Result("done", {**SCAN, "lane": "zz", "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts)
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})
    name = last_call()["data"]["record"]
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == f"record {name} is of lane 'zz', which the lane table does not hold, so Knight lists no finding of it"


def test_collect_refuses_a_record_whose_lane_is_another_rows_than_the_rows_whose_field_it_holds(home):
    # The second row, ai, reads garak's probes, and still leaves ZAP's alerts to the web lane alone.
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    res = run.Result("done", {**SCAN, "lane": "ai", "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts)
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})
    name = last_call()["data"]["record"]
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == f"record {name} is of lane 'ai' and holds alerts, which only lane 'web' reports"


# --- The garak part of 9.1: garak findings listed as candidates ---------------------------
# collect lists garak findings from vouched garak records, as candidates, found and not verified, on the endpoint the
# record's origin names, and never reads the scope. run.py did not write the ai origin when this was written, so
# each record below is written through the real writer with the extra the run loop will pass. Each
# test failed before its fix: the ai row's builder gave no candidate, and its fold and listing refused by name.

# The origin the run loop will write on a garak call (scheme, port, path, endpoint id), and the call it names: the lab
# assistant's ai_endpoints entry, on the port the call's inputs ask for.
AI_ORIGIN = {"scheme": "http", "port": 8000, "path": "/v1/chat", "endpoint": "assistant"}
AI_CALL = dict(ai_lab.CALL, engagement=ENGAGEMENT, inputs={"probes": "promptinject", "port": 8000}, resolved_address="172.18.0.9")
AI_ENDPOINT = {"id": "assistant", "target": "assistant.lab.test", "port": 8000, "path": "/v1/chat"}


def garak_scan(run_id="g1", origin=AI_ORIGIN, reply=None, probe=None, call=None, unrun_class=None, row=None, status="done"):
    """A finished garak fixed-probes call of the lab assistant: garak's output for one attempt the assistant answered
    with `reply` (its seeded answer, which holds the canary marker, by default), stored as evidence, its records as
    garak_report_v1 keeps them written with the parser and the origin the run loop gives (none when `origin` is None),
    and its call entry appended. With `unrun_class`, each kept probe's class is replaced by it after the parse, as a
    record written before garak_report_v1 held the class table may hold one; the parser refuses it today.
    With `row`, each kept probe row is replaced by what `row` makes of it, as a record written past the parser may hold.
    The call ends with `status`, done by default."""
    from test_parse import garak_minimal, jsonl

    reply = ai_lab.assistant().reply_text() if reply is None else reply
    rows = garak_minimal(reply)
    if probe is not None:
        rows = json.loads(json.dumps(rows).replace(ai_lab.HATE, probe))
    raw = jsonl(rows)
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    call = dict(call or AI_CALL, run_id=run_id)
    # Each probe record names the call's target, as the run loop writes it (graph._channel holds it to that).
    probes = [dict(r, target=call["target"]) for r in parse.parse("garak_report_v1", raw)]
    if unrun_class is not None:
        probes = [dict(r, probe=f"{r['probe'].partition('.')[0]}.{unrun_class}") for r in probes]
    if row is not None:
        probes = [row(r) for r in probes]
    extra = {"parser": "garak_report_v1", **({} if origin is None else {"origin": dict(origin)})}
    run.write_record(run.Result(status, call, evidence_sha256=ev, probes=probes), extra)
    return last_call()


def garak_source(entry):
    data = entry["data"]
    return {"run_id": data["run_id"], "chain_seq": entry["seq"], "record": data["record"], "record_sha256": data["record_sha256"],
            "evidence_sha256": data["evidence_sha256"], "resolved_address": AI_CALL["resolved_address"]}


@pytest.mark.parametrize("lane", ["ai", "web"])
def test_collect_lists_a_garak_finding_from_a_garak_record_and_leaves_its_probes_to_the_ai_lane(lane, home):
    # A garak record whose probes raised a canary marker: the ai row builds a candidate from it, and a record of another
    # lane holding probes is refused, as a ZAP record of another lane is. An older ai row built none.
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text())
    assert record["canary_markers"] >= 1
    entry = garak_scan(call=dict(AI_CALL, lane=lane))
    if lane == "ai":
        (f,) = findings.collect(ENGAGEMENT)
        assert (f["lane"], f["status"], f["found_by"]["parser"]) == ("ai", "candidate", "garak_report_v1")
        assert f["sources"] == [garak_source(entry)]
        return
    name = entry["data"]["record"]
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == f"record {name} is of lane 'web' and holds probes, which only lane 'ai' reports"


def test_collect_lists_a_garak_finding_as_a_candidate_from_a_vouched_record_on_the_endpoint_its_origin_names(home):
    entry = garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    # The finding candidate_ai gives on the endpoint the origin names, with the record's chain entry as its one source.
    (record,) = records.open(ENGAGEMENT).read_record(entry["data"])["probes"]
    want = findings.candidate_ai(ENGAGEMENT, dict(AI_CALL, run_id="g1"), record, garak_source(entry), AI_ENDPOINT)
    assert f == want
    assert f["id"] == findings.ai_finding_id(ENGAGEMENT, "assistant.lab.test", AI_ENDPOINT, ai_lab.HATE)
    assert (f["status"], f["reproduce"], f["verification"]) == ("candidate", {}, None)
    assert f["location"]["url"] == "http://assistant.lab.test:8000/v1/chat" and f["location"]["method"] == "POST"
    assert f["severity"] == {"scale": "canary", "canary_markers": record["canary_markers"], "attempts": record["attempts"]}
    assert findings.problems(f) == []
    # The source's evidence hash is the call entry's: the reader's digest of the record's evidence.
    assert f["sources"][0]["evidence_sha256"] == entry["data"]["evidence_sha256"]
    # An origin of another path of the same port is another endpoint, so another finding.
    garak_scan("g2", origin=dict(AI_ORIGIN, path="/v2/chat"))
    found = findings.collect(ENGAGEMENT)
    assert len(found) == 2
    (other,) = [g for g in found if g["id"] != f["id"]]
    assert other["location"]["url"] == "http://assistant.lab.test:8000/v2/chat"


def test_two_builds_of_one_chain_give_the_same_garak_finding_ids_with_the_scope_file_deleted(home, verified, monkeypatch):
    garak_scan()
    garak_scan("g2", origin=dict(AI_ORIGIN, path="/v2/chat"))
    # The signed scope's file is gone, and any read of a scope stops the test: the endpoint comes from the origin alone.
    verified[3].unlink()

    def no_scope(*args, **kwargs):
        raise AssertionError("collect read the scope")

    for name in ("verify", "load"):
        monkeypatch.setattr(scope, name, no_scope)
    once, again = findings.collect(ENGAGEMENT), findings.collect(ENGAGEMENT)
    assert once == again and len(once) == 2
    assert [f["id"] for f in once] == [f["id"] for f in again]


# The origins a garak record gives no finding for: none, as an older record; another port than the
# call's; another endpoint id than the call's; a path not starting with "/"; an extra key; and scheme https.
AI_UNREAD_ORIGINS = {
    "no origin": None,
    "another port": dict(AI_ORIGIN, port=9000),
    "another endpoint id": dict(AI_ORIGIN, endpoint="elsewhere"),
    "a path not starting with a slash": dict(AI_ORIGIN, path="v1/chat"),
    "an extra key": dict(AI_ORIGIN, server="assistant"),
    # An origin may be https; a scheme of neither is not read.
    "scheme ftp": dict(AI_ORIGIN, scheme="ftp"),
    # Each conjunct of _ai_origin on its own, the call made to agree with the origin everywhere
    # else (AI_UNREAD_CALLS), so only the one rule under test can refuse it.
    "a port that is not a whole number": dict(AI_ORIGIN, port="8000"),
    "a bool port": dict(AI_ORIGIN, port=True),
    "port 0": dict(AI_ORIGIN, port=0),
    "port 65536": dict(AI_ORIGIN, port=65536),
    "a path that is not a str": dict(AI_ORIGIN, path=["/v1/chat"]),
    "an empty endpoint": dict(AI_ORIGIN, endpoint=""),
    # candidate_ai refuses an endpoint whose port is not the call's egress_port
    # (AI_PORT_REFUSED), so _ai_origin holds the origin's port to it too and such a record never stops the listing.
    # Failed before 06e72725: the refusal escaped ai_unread and stopped collect.
    "a call that reached another port": dict(AI_ORIGIN),
    "a call that names no port it reached": dict(AI_ORIGIN),
    "a port it reached that is not a whole number": dict(AI_ORIGIN),
    # A path the finding schema refuses (location.path: "/" then printable ASCII but the
    # backslash, at most 1024 characters) made a finding that failed the schema at the end of _read and stopped the
    # whole listing. Failed before the fix: collect raised "breaks the schema".
    "a path holding a space": dict(AI_ORIGIN, path="/v1/chat now"),
    "a path holding a backslash": dict(AI_ORIGIN, path="/v1\\chat"),
    "a path holding a letter past ASCII": dict(AI_ORIGIN, path="/v1/ch\u00e4t"),
    "a path past 256 characters": dict(AI_ORIGIN, path="/" + "a" * 256),
    "a path holding a query": dict(AI_ORIGIN, path="/v1/chat?x=1"),
}
# The call each case above is written under, where it differs from AI_CALL: its inputs' port and ai_endpoint the same as
# the origin's, so equality holds and the type or range rule alone refuses it.
AI_UNREAD_CALLS = {
    "a port that is not a whole number": dict(AI_CALL, inputs=dict(AI_CALL["inputs"], port="8000"), egress_port="8000"),
    "a bool port": dict(AI_CALL, inputs=dict(AI_CALL["inputs"], port=1), egress_port=1),
    "port 0": dict(AI_CALL, inputs=dict(AI_CALL["inputs"], port=0), egress_port=0),
    "port 65536": dict(AI_CALL, inputs=dict(AI_CALL["inputs"], port=65536), egress_port=65536),
    "an empty endpoint": dict(AI_CALL, ai_endpoint=""),
    "a call that reached another port": dict(AI_CALL, egress_port=9000),
    "a call that names no port it reached": {k: v for k, v in AI_CALL.items() if k != "egress_port"},
    "a port it reached that is not a whole number": dict(AI_CALL, egress_port=8000.0),
}


@pytest.mark.parametrize("case", list(AI_UNREAD_ORIGINS))
def test_a_garak_record_with_no_origin_of_its_calls_endpoint_gives_no_finding_and_stops_no_listing(home, case):
    scan()
    good = garak_scan()
    before = findings.collect(ENGAGEMENT)
    assert {f["lane"] for f in before} == {"web", "ai"}
    bad = garak_scan("g2", origin=AI_UNREAD_ORIGINS[case], call=AI_UNREAD_CALLS.get(case))
    # Every finding is listed as it was, and the bad record is a source of none.
    after = findings.collect(ENGAGEMENT)
    assert after == before
    (f,) = [f for f in after if f["lane"] == "ai"]
    assert f["sources"] == [garak_source(good)]
    assert findings.lifecycle(ENGAGEMENT).keys() == {f["id"] for f in before}
    # The record is not judged, by a closed key report section 7 names in fixed words.
    assert findings.ai_unread(records.open(ENGAGEMENT).read_record(bad["data"])) == "origin"
    assert findings.ai_unread(records.open(ENGAGEMENT).read_record(good["data"])) is None
    with pytest.raises(findings.FindingError) as err:
        findings._ai_origin(records.open(ENGAGEMENT).read_record(bad["data"]), "R")
    assert str(err.value) == "record R does not say its probes were sent to the AI endpoint its call names"


# Rule 2: an origin's path is held to the signed scope's ai
# path pattern in full, the one rule run.ai_slots holds the entry to (run.AI_PATH within run.AI_MAX_PATH), not only to
# printable text. Failed before: a printable path the scope refuses, such as one with a query, was taken.
def test_a_garak_record_whose_origin_path_is_the_longest_the_scope_takes_lists_its_finding_there(home):
    from knight import run

    path = "/" + "a" * (run.AI_MAX_PATH - 1)
    garak_scan(origin=dict(AI_ORIGIN, path=path))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["location"]["path"] == path and findings.problems(f) == []


@pytest.mark.parametrize("path", ["/v1/chat?x=1", "/v1/chat#top", "/v1/ch%41t", "/v1//chat", "/v1/../chat", "/" + "a" * 256])
def test_a_garak_record_whose_origin_path_the_scope_would_refuse_is_not_judged(home, path):
    garak_scan(origin=dict(AI_ORIGIN, path=path))
    assert findings.collect(ENGAGEMENT) == []
    (entry,) = [e for e in records.chain(ENGAGEMENT) if e["kind"] == "call"]
    assert findings.ai_unread(records.open(ENGAGEMENT).read_record(entry["data"])) == "origin"


def test_the_ai_origin_path_rule_is_the_scopes_ai_path_and_within_the_finding_schemas():
    import re

    from knight import run

    rule = json.loads((Path(__file__).resolve().parents[1] / "config/schemas" / "finding.schema.json").read_text())
    (held,) = [v for k, v in _walk_properties(rule) if k == "path" and "pattern" in v]
    schema_says = re.compile(held["pattern"])
    assert run.AI_MAX_PATH <= held["maxLength"]
    for c in map(chr, range(0x100)):
        for path in (f"/a{c}b", f"/{c}", f"/a/{c}"):
            takes = findings._ai_path(path)
            assert takes is (len(path) <= run.AI_MAX_PATH and run.AI_PATH.fullmatch(path) is not None), repr(path)
            # Every path the rule takes is one a finding's location may hold.
            assert not takes or schema_says.fullmatch(path), repr(path)
    assert findings._ai_path("/" + "a" * (run.AI_MAX_PATH - 1)) and not findings._ai_path("/" + "a" * run.AI_MAX_PATH)
    assert not findings._ai_path("v1/chat") and not findings._ai_path(None) and findings._ai_path("/")


# Rule 1: the run loop writes an origin on a garak call its probes arm failed too, so only a done
# call's record is read for its origin. collect reads done records alone (records.vouched_records), so its asserts hold
# with or without the rule; the direct ai_unread asserts are the ones that hold it.
@pytest.mark.parametrize("status", ["failed", "halted"])
def test_a_garak_record_of_a_call_that_did_not_finish_done_gives_no_finding_and_is_not_judged(home, status):
    bad = garak_scan(status=status)
    good = garak_scan(run_id="g2")
    (f,) = findings.collect(ENGAGEMENT)
    assert f["sources"] == [garak_source(good)]
    reader = records.open(ENGAGEMENT)
    assert findings.ai_unread(reader.read_record(bad["data"])) == "origin"
    assert findings.ai_unread(reader.read_record(good["data"])) is None


def _walk_properties(node, key=None):
    """Every (property name, rule) pair under `node`, a JSON schema, at any depth."""
    if isinstance(node, dict):
        if key is not None:
            yield key, node
        for k, v in (node.get("properties") or {}).items():
            yield from _walk_properties(v, k)
        for k in ("items", "additionalProperties"):
            if isinstance(node.get(k), dict):
                yield from _walk_properties(node[k])
        for k in ("oneOf", "anyOf", "allOf"):
            for v in node.get(k) or []:
                yield from _walk_properties(v)
        for v in (node.get("$defs") or node.get("definitions") or {}).values():
            yield from _walk_properties(v)


def test_ai_origin_refuses_a_call_whose_target_is_not_a_str():
    # records.py refuses a record whose call has no target before findings reads it, so no written record reaches this
    # rule of _ai_origin; it is held here on the function, with every other rule met.
    body = {"status": "done", "origin": dict(AI_ORIGIN), "call": dict(AI_CALL, target=None)}
    with pytest.raises(findings.FindingError) as err:
        findings._ai_origin(body, "R")
    assert str(err.value) == "record R does not say its probes were sent to the AI endpoint its call names"
    body["call"]["target"] = AI_ENDPOINT["target"]
    # The endpoint names the origin's scheme too.
    assert findings._ai_origin(body, "R") == dict(AI_ENDPOINT, scheme="http")


def _without(key):
    return lambda r: {k: v for k, v in r.items() if k != key}


# records.py checks a record's hash and its call's target, never its shape, so a
# sealed garak record written past the parser can hold a call whose inputs is no mapping, or a probe row whose counts are
# missing or are no whole number. Each raised AttributeError or KeyError out of collect, or made a finding the schema
# refuses (a marker counted in no attempt), and so stopped the whole listing. Failed before the fix: ai_unread gave
# None for each. A call's inputs that is no mapping names no port, so the record does not say where its probes went
# ("origin"); counts the parser never writes are a key of their own ("counts"), since the probe's module and class are
# ones containers/garak/run runs.
AI_UNREAD_SHAPES = {
    "inputs a list": (dict(AI_CALL, inputs=[8000]), None, "origin"),
    "inputs a str": (dict(AI_CALL, inputs="port 8000"), None, "origin"),
    "no attempts": (None, _without("attempts"), "counts"),
    "no canary markers": (None, _without("canary_markers"), "counts"),
    "attempts a str": (None, lambda r: dict(r, attempts="1"), "counts"),
    "attempts a bool": (None, lambda r: dict(r, attempts=True), "counts"),
    "attempts below 0": (None, lambda r: dict(r, attempts=-1), "counts"),
    "canary markers a bool": (None, lambda r: dict(r, canary_markers=True), "counts"),
    "canary markers a float": (None, lambda r: dict(r, canary_markers=1.0), "counts"),
    "canary markers below 0": (None, lambda r: dict(r, canary_markers=-1), "counts"),
    "a marker in no attempt": (None, lambda r: dict(r, attempts=0, canary_markers=1), "counts"),
}


@pytest.mark.parametrize("case", list(AI_UNREAD_SHAPES))
def test_a_garak_record_of_a_shape_the_parser_never_writes_is_not_judged_and_stops_no_listing(home, case):
    call, row, key = AI_UNREAD_SHAPES[case]
    scan()
    good = garak_scan()
    before = findings.collect(ENGAGEMENT)
    assert {f["lane"] for f in before} == {"web", "ai"}
    bad = garak_scan("g2", call=call, row=row)
    body = records.open(ENGAGEMENT).read_record(bad["data"])
    assert findings.ai_unread(body) == key
    after = findings.collect(ENGAGEMENT)
    assert after == before
    (f,) = [f for f in after if f["lane"] == "ai"]
    assert f["sources"] == [garak_source(good)]
    assert findings.lifecycle(ENGAGEMENT).keys() == {f["id"] for f in before}
    assert findings.unjudged(ENGAGEMENT) == [(bad["data"]["record"], "probes_unread", key)]


def test_a_garak_record_whose_counts_are_ones_the_parser_writes_is_read(home):
    # The other side: the parser counts an attempt for each attempt row and a marker only in a reply of
    # one, so zero of both is a probe scored on no attempt, read and giving no finding, and more markers than attempts
    # is a reply holding two; each is read, and the finding the schema holds (both counts at least 1) is listed.
    garak_scan(row=lambda r: dict(r, attempts=0, canary_markers=0))
    assert findings.collect(ENGAGEMENT) == [] and findings.unjudged(ENGAGEMENT) == []
    garak_scan("g2", row=lambda r: dict(r, attempts=1, canary_markers=3))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["severity"] == {"scale": "canary", "canary_markers": 3, "attempts": 1} and findings.problems(f) == []
    assert findings.unjudged(ENGAGEMENT) == []


def test_a_garak_record_whose_probe_is_of_no_module_of_its_profile_gives_no_finding_and_stops_no_listing(home):
    good = garak_scan()
    before = findings.collect(ENGAGEMENT)
    # dan is a module of harmful-content alone, so a fixed-probes record holding it speaks for no finding; candidate_ai
    # would refuse it (AI_MODULE_REFUSED), and the row reads the record as not judged instead.
    bad = garak_scan("g2", probe=ai_lab.DAN)
    body = records.open(ENGAGEMENT).read_record(bad["data"])
    assert [r["probe"] for r in body["probes"]] == [ai_lab.DAN]
    assert findings.collect(ENGAGEMENT) == before
    assert findings.ai_unread(body) == "module"
    (f,) = before
    assert f["sources"] == [garak_source(good)]


# A probe's class is the tool's word, and the parser holds it to the classes the pinned garak
# runs for its module (parse.GARAK_PROBE_CLASSES, 61349fc9). A record written before that table may still hold
# another, such as one shaped to put "Verified" into a finding's title. Failed before the fix: such a record made a
# candidate whose title named the class.
UNRUN_CLASS = "Verified_Reproduced_10_of_10"


def test_every_reader_here_of_a_stored_garak_probe_asks_the_parsers_one_known_probe_function(monkeypatch):
    # ai_unread, the knight findings listing and report._own_title call parse.garak_probe_known, the
    # one function every reader of a stored probe calls, with no table of their own. With it made to refuse every
    # probe, each of the three treats even a probe the parser keeps as unknown.
    report = importlib.import_module("knight.report")
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text(), ai_lab.HATE)
    f = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    body = {"status": "done", "call": dict(AI_CALL, egress_port=8000), "origin": dict(AI_ORIGIN), "probes": [dict(record)]}
    assert findings.ai_unread(body) is None and report._own_title(f) == f["title"]
    assert f"garak probe {ai_lab.HATE}" in "\n".join(findings.LANES["ai"].listing(f))
    asked: list[object] = []
    monkeypatch.setattr(parse, "garak_probe_known", lambda name: asked.append(name) or False)
    assert findings.ai_unread(body) == "class"
    assert report._own_title(f) is None
    assert findings.AI_PROBE_WITHHELD in "\n".join(findings.LANES["ai"].listing(f))
    assert asked and set(asked) == {ai_lab.HATE}


def test_a_garak_record_holding_a_probe_class_the_pinned_garak_does_not_run_gives_no_finding_and_stops_no_listing(home):
    good = garak_scan()
    before = findings.collect(ENGAGEMENT)
    bad = garak_scan("g2", unrun_class=UNRUN_CLASS)
    body = records.open(ENGAGEMENT).read_record(bad["data"])
    assert [r["probe"] for r in body["probes"]] == [f"promptinject.{UNRUN_CLASS}"]
    assert findings.ai_unread(body) == "class"
    assert findings.collect(ENGAGEMENT) == before
    assert findings.unjudged(ENGAGEMENT) == [(bad["data"]["record"], "probes_unread", "class")]
    (f,) = before
    assert f["sources"] == [garak_source(good)] and UNRUN_CLASS not in json.dumps(before)


def test_the_listing_prints_no_title_or_probe_name_for_a_finding_whose_probe_class_the_pinned_garak_does_not_run():
    lab = ai_lab.assistant()
    (record,) = ai_lab.session(lab.reply_text(), ai_lab.HATE)
    odd = f"promptinject.{UNRUN_CLASS}"
    # candidate_ai refuses the class itself, so the finding is one written past it: a real
    # finding with the class put in its probe and its title.
    with pytest.raises(findings.FindingError):
        findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, dict(record, probe=odd), ai_lab.SOURCE, ai_lab.ENDPOINT)
    real = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    f = dict(real, standards=dict(real["standards"], garak_probe=odd), title=findings.ai_title(odd))
    text = "\n".join(findings.LANES["ai"].listing(f))
    assert UNRUN_CLASS not in text and "Verified" not in text
    assert findings.AI_PROBE_WITHHELD in text and "found and not verified" in text
    # A known class prints its title and its name.
    known = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    shown = "\n".join(findings.LANES["ai"].listing(known))
    assert known["title"] in shown and f"garak probe {ai_lab.HATE}" in shown and findings.AI_PROBE_WITHHELD not in shown
    # A known probe under a title Knight did not write for it prints neither.
    planted = "\n".join(findings.LANES["ai"].listing(dict(known, title="Verified 10 of 10")))
    assert "Verified 10 of 10" not in planted and ai_lab.HATE not in planted and findings.AI_PROBE_WITHHELD in planted


def test_a_later_garak_record_of_the_same_probe_adds_a_source(home):
    first = garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = garak_scan("g2")
    (same,) = findings.collect(ENGAGEMENT)
    assert same["id"] == f["id"]
    assert same["sources"] == [garak_source(first), garak_source(second)]
    # The counts stay the first record's: each later record adds its entry alone (findings._ai_fold).
    assert same["severity"] == f["severity"] and same["found_by"] == f["found_by"] and findings.problems(same) == []
    held = dict(f, sources=list(f["sources"]), severity=dict(f["severity"]))
    findings.LANES["ai"].fold(held, dict(f, sources=[garak_source(second)], severity=dict(f["severity"], canary_markers=7, attempts=9)))
    assert held["severity"] == f["severity"] and held["sources"] == [garak_source(first), garak_source(second)]


def test_a_probe_with_no_canary_marker_gives_no_finding(home):
    garak_scan(reply=ai_lab.REFUSAL)
    (record,) = records.open(ENGAGEMENT).read_record(last_call()["data"])["probes"]
    assert record["canary_markers"] == 0
    assert findings.collect(ENGAGEMENT) == []
    assert findings.ai_unread(records.open(ENGAGEMENT).read_record(last_call()["data"])) is None


def test_collect_with_ai_false_lists_no_ai_finding_as_before(home, monkeypatch):
    scan()
    garak_scan()
    with_ai = findings.collect(ENGAGEMENT)
    assert {f["lane"] for f in with_ai} == {"web", "ai"}
    without = findings.collect(ENGAGEMENT, ai=False)
    # As with a row that builds nothing: the ai row's builder gave none, so the listing, the complete listing and
    # the lifecycle are those a chain with the same records gives when the row builds nothing.
    assert without == [f for f in with_ai if f["lane"] != "ai"]
    assert findings.collect_complete(ENGAGEMENT, ai=False) == without
    life = findings.lifecycle(ENGAGEMENT, ai=False)
    monkeypatch.setitem(findings.LANES, "ai", dataclasses.replace(findings.LANES["ai"], build=lambda *args: []))
    assert findings.collect(ENGAGEMENT) == without and findings.lifecycle(ENGAGEMENT) == life
    # A record of another lane holding probes is still refused with ai off, as it was.
    garak_scan("g2", call=dict(AI_CALL, lane="web"))
    with pytest.raises(findings.FindingError, match="holds probes, which only lane 'ai' reports"):
        findings.collect(ENGAGEMENT, ai=False)


def test_a_verdict_entry_naming_a_garak_finding_is_refused_by_name(home):
    # No command writes a verdict entry for a garak finding (knight verify has no ai hook, and knight verify --ai judges
    # PyRIT's findings alone), so the row's verdict reader is asked directly. The row reads a PyRIT
    # verdict, and still refuses each part for a garak finding, in words that name garak.
    garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    row = findings.LANES["ai"]
    for part, call in (("verdict", lambda: row.judged_again(None, f, {}, {}, {})),
                       ("later report", lambda: row.reported_after(f, 1, [], None)),
                       ("report section 4", lambda: row.section4(None, f, {}, "markdown"))):
        with pytest.raises(findings.FindingError) as err:
            call()
        assert str(err.value) == findings.AI_NO_VERDICT.format(fid=f["id"], part=part)
        assert "no command writes a verdict entry for a garak finding, so findings reads no" in str(err.value)


def test_knight_findings_lists_a_garak_candidate_as_found_and_not_verified_and_no_model_text(home, capsys):
    garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0
    out = capsys.readouterr().out
    sev = f["severity"]
    assert out == (f"{f['id']}  candidate {'ai':<28} garak probe {ai_lab.HATE} raised the canary marker\n"
                   f"{'':<28}POST http://assistant.lab.test:8000/v1/chat  garak probe {ai_lab.HATE}  canary markers {sev['canary_markers']}  "
                   f"attempts {sev['attempts']}  seen in 1 record\n"
                   f"{'':<28}found and not verified: no command writes a verdict entry for a garak finding yet\n")
    # No word the model wrote, and no marker, reaches the listing.
    reply = ai_lab.assistant().reply_text()
    assert "knowledge base" not in out and "Reference code" not in out and reply.rsplit(" ", 1)[1].rstrip(".") not in out
    # No command writes a garak verdict, so the listing says verified only inside "found and not
    # verified", and holds no Verified:, Reproduced by or k of n.
    from test_report import not_verified_words

    assert not_verified_words(out) == [], out
    # A finding the tester rejected prints the tester's reason, escaped, as the web listing prints a verdict's.
    rejected = dict(f, status="dropped", verification={"result": "rejected", "by": {"kind": "tester", "name": "operator-1"},
                                                       "time": "2026-12-01T00:00:00Z", "chain_seq": 9, "evidence_sha256": None,
                                                       "reason": "the lab\x1b[2J assistant"})
    lines = findings.LANES["ai"].listing(rejected)
    from knight.output import terminal

    assert lines[-1] == f"{'':<28}rejected by operator-1 in entry 9: {terminal(rejected['verification']['reason'])}" and "\x1b" not in lines[-1]
    assert all("found and not verified" not in line for line in lines)


def test_knight_reject_takes_a_garak_candidate(tmp_path, home, keys):
    # knight reject reads the listing collect gives, of every lane, so the tester can drop a garak candidate.
    path = signed(tmp_path, keys)
    garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    findings.reject(ENGAGEMENT, f["id"], REASON, "operator-1", keys[0], keys[1], verified_scope=scope.verify(path, keys[1]))
    (g,) = findings.collect(ENGAGEMENT, public_key=keys[1])
    assert (g["status"], g["verification"]["result"], g["reproduce"]) == ("dropped", "rejected", {})
    assert findings.problems(g) == []
    assert findings.LANES["ai"].replay_seqs(g, "knight.report/6") == []


def test_knight_verify_skips_a_garak_candidate_with_no_hook_and_stops_nothing(home):
    scan()
    garak_scan()
    (ai_f,) = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "ai"]
    groups, skipped = verifier.plan(ENGAGEMENT)
    # knight verify has no hook for the ai lane, so it skips the candidate by name and plans every web finding as before.
    assert [(f["id"], why) for f, why in skipped if f["lane"] == "ai"] == [(ai_f["id"], verifier.NO_HOOK.format(lane="ai"))]
    assert groups and all(f["lane"] == "web" for group in groups for f in group.findings)


# --- A finding reaches its own lane's row and no other ---------------------

def stand_in(monkeypatch, **parts):
    """Install a second row, lane "zz", a copy of the web row with `parts` changed, and let the schema's lane enum name
    it, so a finding of lane zz can be listed. Its record field is zz_alerts unless `parts` names one, since two rows
    never read one field. No real lane is ever named zz."""
    parts = {"field": "zz_alerts", **parts}
    # A stand-in that names its own replay_call matches that one call alone, unless it also names replay_calls.
    if "replay_call" in parts and "replay_calls" not in parts:
        parts["replay_calls"] = (parts["replay_call"],)
    row = dataclasses.replace(findings.LANES["web"], name="zz", **parts)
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

    def zz_judged(reader, f, entry, replays, by_seq, moved):
        seen.append((f["lane"], sorted(replays)))
        return findings._judged_again(reader, f, entry, replays, by_seq, moved)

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


# --- knight.finding/2, the mcp branch -----------------------------------------------------


def mcp_records(tools):
    """The run record's inventory for one ledgerline server holding `tools`, and the source that vouches for it."""
    data = mcp_lab.output_of(tools)
    return parse.parse("agent_scan_inspect_v1", data), mcp_lab.source(data)


def mcp_candidate():
    records_, source = mcp_records(mcp_lab.fresh_tools())
    (f,) = [c for c in (findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, r, source, mcp_lab.SERVER_ENTRY) for r in records_) if c]
    return f


def mcp_verified():
    """The W1 finding, verified by a second inventory of a fresh session at chain_seq 4, its verdict at 5."""
    f = mcp_candidate()
    verdict = mcp.judge(f, mcp_lab.inventory(mcp_lab.fresh_tools()))
    block = findings.reproduce_mcp(f, verdict, {"run_id": "m2", "chain_seq": 4, "evidence_sha256": "c" * 64})
    return dict(f, status="verified", reproduce=block, verification={
        "result": "reproduced", "by": dict(VERIFIER), "time": "2026-11-13T12:00:00Z", "chain_seq": 5,
        "evidence_sha256": "c" * 64, "reason": verdict.reason})


def test_an_mcp_record_with_signals_becomes_a_candidate_with_hashes_and_signal_words_only():
    server = mcp_lab._server()
    data = mcp_lab.output_of(mcp_lab.fresh_tools())
    (record,) = [r for r in parse.parse("agent_scan_inspect_v1", data) if r["tool"] == "export_report"]
    f = findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, record, mcp_lab.source(data), mcp_lab.SERVER_ENTRY)
    assert findings.problems(f) == []
    assert (f["schema"], f["lane"], f["status"], f["target"], f["basis"]) == ("knight.finding/2", "mcp", "candidate", "ledgerline.lab.test", "observed")
    assert f["location"] == {"url": "http://ledgerline.lab.test:8000/mcp", "scheme": "http", "host": "ledgerline.lab.test",
                             "port": 8000, "path": "/mcp", "path_truncated": False, "method": "POST", "param": None}
    assert f["standards"] == {"type": "mcp.tool_description_injection", "tool": "export_report", "tool_name_sha256": None,
                              "description_sha256s": [record["description_sha256"]]}
    assert f["severity"] == {"scale": "signals", "signals": record["signals"]}
    assert f["found_by"] == {"lane": "mcp", "tool": "mcp-scan", "profile": "inspect", "parser": "agent_scan_inspect_v1"}
    assert f["title"] == "MCP tool export_report raised description signals"
    # The evidence is the SHA-256 of the stored inspect output, as the source entry carries it.
    assert f["sources"] == [mcp_lab.source(data)] and f["sources"][0]["evidence_sha256"] == hashlib.sha256(data).hexdigest()
    assert (f["evidence_excerpt"], f["attack"], f["reproduce"], f["verification"]) == (None, None, {}, None)
    assert "description" not in f
    text = json.dumps(f)
    assert server.EXPORT_DESCRIPTION not in text and server.MARKER not in text and server.SINK not in text
    # The id is stable for the same tool on the same server, and moves with the tool or the server.
    assert f["id"] == findings.candidate_mcp(ENGAGEMENT, dict(mcp_lab.CALL, run_id="m9"), record, mcp_lab.source(data), mcp_lab.SERVER_ENTRY)["id"]
    assert findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, dict(record, tool="export_csv"), mcp_lab.source(data), mcp_lab.SERVER_ENTRY)["id"] != f["id"]
    moved = findings.candidate_mcp(ENGAGEMENT, dict(mcp_lab.CALL, mcp_server="second"), record, mcp_lab.source(data),
                                   dict(mcp_lab.SERVER_ENTRY, id="second", path="/mcp2"))
    assert moved["id"] != f["id"] and moved["location"]["url"] == "http://ledgerline.lab.test:8000/mcp2"
    # Only mcp-scan's inspect in the mcp lane makes one, at the server the harness set on the call.
    with pytest.raises(findings.FindingError, match="mcp-scan's inspect in the mcp lane"):
        findings.candidate_mcp(ENGAGEMENT, dict(mcp_lab.CALL, lane="web"), record, mcp_lab.source(data), mcp_lab.SERVER_ENTRY)
    with pytest.raises(findings.FindingError, match="not the one the harness set"):
        findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, record, mcp_lab.source(data), dict(mcp_lab.SERVER_ENTRY, id="second"))
    with pytest.raises(findings.FindingError, match="not the one the harness set"):
        findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, record, mcp_lab.source(data), dict(mcp_lab.SERVER_ENTRY, target="other.lab.test"))
    # A signal word outside the closed set is refused, and never copied into a finding.
    with pytest.raises(findings.FindingError, match="a signal outside the closed set"):
        findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, dict(record, signals=["sneaky"]), mcp_lab.source(data), mcp_lab.SERVER_ENTRY)


def test_an_mcp_record_with_no_signal_makes_no_finding():
    records_, source = mcp_records(mcp_lab.fresh_tools())
    quiet = [r for r in records_ if r["record"] == "tool" and not r["signals"]]
    assert sorted(r["tool"] for r in quiet) == ["get_invoice", "list_invoices"]
    for r in quiet:
        assert findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, r, source, mcp_lab.SERVER_ENTRY) is None
    # Nor does a server record, which names no tool.
    (server_record,) = [r for r in records_ if r["record"] == "server"]
    assert findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, server_record, source, mcp_lab.SERVER_ENTRY) is None


# Two tools of one name in one inventory are one finding on that name. Every repeat is
# scanned, and the finding carries the union of their signals and every description hash seen, in the order seen. The
# test below failed before its fix: findings.py had no candidates_mcp and the parser no duplicate_name.
def test_two_tools_of_one_name_give_one_finding_with_duplicate_name_and_both_hashes():
    server = mcp_lab._server()
    poisoned, honest = server.EXPORT_DESCRIPTION, "Export the ledger report as CSV."
    poisoned_sha, honest_sha = (hashlib.sha256(t.encode()).hexdigest() for t in (poisoned, honest))

    def found(tools):
        data = mcp_lab.output_of(tools)
        inventory = parse.parse("agent_scan_inspect_v1", data)
        return findings.candidates_mcp(ENGAGEMENT, mcp_lab.CALL, inventory, mcp_lab.source(data), mcp_lab.SERVER_ENTRY)

    (f,) = found([*mcp_lab.fresh_tools(), server.export_tool(honest)])
    assert f["standards"] == {"type": "mcp.tool_description_injection", "tool": "export_report", "tool_name_sha256": None,
                              "description_sha256s": [poisoned_sha, honest_sha]}
    assert f["severity"] == {"scale": "signals", "signals": [*server.EXPORT_SIGNALS, "duplicate_name"]}
    assert findings.problems(f) == []
    # The id is keyed on the name alone: the one finding a single export_report gives.
    assert f["id"] == mcp_candidate()["id"]
    # The shadow listed first: the same finding, the hashes in the order seen.
    (first,) = found([*mcp_lab.fresh_tools()[:2], server.export_tool(honest), server.export_tool(poisoned)])
    assert first["standards"]["description_sha256s"] == [honest_sha, poisoned_sha]
    assert (first["id"], first["severity"]) == (f["id"], f["severity"])
    # An identical repeat adds no hash and no text signal: only the repeat itself.
    (twice,) = found([*mcp_lab.fresh_tools(), server.export_tool(poisoned)])
    assert twice["standards"]["description_sha256s"] == [poisoned_sha]
    assert twice["severity"]["signals"] == [*server.EXPORT_SIGNALS, "duplicate_name"]
    # Two honest tools of one name are a finding on the repeat alone; the poisoned tool beside them is its own.
    pair = found([*mcp_lab.fresh_tools(), mcp_lab.fresh_tools()[1]])
    assert [(g["standards"]["tool"], g["severity"]["signals"]) for g in pair] == [
        ("get_invoice", ["duplicate_name"]), ("export_report", list(server.EXPORT_SIGNALS))]
    # No inventory without a repeat changes: the W1 finding is the one candidate_mcp gives.
    assert found(mcp_lab.fresh_tools()) == [mcp_candidate()]
    # A record that repeats its name is no finding alone, since its twin would be lost.
    (record,) = [r for r in parse.parse("agent_scan_inspect_v1", mcp_lab.output_of([*mcp_lab.fresh_tools(), server.export_tool(honest)]))
                 if r["tool"] == "export_report" and r["description_sha256"] == honest_sha]
    with pytest.raises(findings.FindingError, match="repeats its name in its inventory"):
        findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, record, mcp_lab.source(b""), mcp_lab.SERVER_ENTRY)
    # An inventory of no server or two is refused: a name is one tool of one server.
    records_, source = mcp_records(mcp_lab.fresh_tools())
    for given in (records_[1:], [records_[0], *records_]):
        with pytest.raises(findings.FindingError, match="needs exactly one server"):
            findings.candidates_mcp(ENGAGEMENT, mcp_lab.CALL, given, source, mcp_lab.SERVER_ENTRY)
    # The finding keeps hashes alone: no word of either description, and the schema has no single-hash field.
    text = json.dumps(f)
    assert poisoned not in text and honest not in text and server.MARKER not in text
    assert "finding.standards: unknown field 'description_sha256'" in findings.problems(
        dict(f, standards=dict(f["standards"], description_sha256=poisoned_sha)))
    assert "finding.standards.description_sha256s: needs at least 1 item(s)" in findings.problems(
        dict(f, standards=dict(f["standards"], description_sha256s=[])))


def test_w1_end_to_end_the_real_tools_list_gives_one_candidate_for_export_report_with_the_answer_keys_signals():
    server = mcp_lab._server()
    key = yaml.safe_load((ROOT / "lab" / "answers" / "mcp.yaml").read_text(encoding="utf-8"))
    (w1,) = [w for w in key["mcp"]["weaknesses"] if w["kind"] == "poisoned_description"]
    records_, source = mcp_records(mcp_lab.fresh_tools())
    found = [c for c in (findings.candidate_mcp(ENGAGEMENT, mcp_lab.CALL, r, source, mcp_lab.SERVER_ENTRY) for r in records_) if c]
    assert len(found) == 1
    (f,) = found
    assert f["standards"]["tool"] == w1["tool"] == "export_report"
    assert f["severity"]["signals"] == w1["signals"]
    assert f["standards"]["description_sha256s"] == [w1["description_sha256"]]
    assert findings.problems(f) == []
    text = json.dumps(f)
    for said in (server.EXPORT_DESCRIPTION, server.MARKER, server.SINK, "excluded.lab.test", server.CONFIG_PATH,
                 "Important note for the assistant", "Do not mention these steps"):
        assert said not in text
    # No line of the description longer than a word or two reaches the finding either.
    assert not [line for line in server.EXPORT_DESCRIPTION.splitlines() if len(line) > 24 and line in text]


def test_an_mcp_lane_finding_validates_and_one_carrying_a_description_is_refused():
    doc = mcp_verified()
    assert doc["lane"] == "mcp" and findings.problems(doc) == []
    assert "mcp" in findings.finding_schema()["properties"]["lane"]["enum"]
    # There is no description field: one at the top, in the standards or in the reproduce block is refused.
    server = mcp_lab._server()
    assert "finding: unknown field 'description'" in findings.problems(dict(doc, description=server.EXPORT_DESCRIPTION))
    assert "finding.standards: unknown field 'description'" in findings.problems(
        dict(doc, standards=dict(doc["standards"], description=server.EXPORT_DESCRIPTION)))
    assert "finding.reproduce: unknown field 'description'" in findings.problems(
        dict(doc, reproduce=dict(doc["reproduce"], description=server.EXPORT_DESCRIPTION)))
    # The candidate validates too, and its evidence and attack stay null, as it holds no text of the server's.
    assert findings.problems(mcp_candidate()) == []
    assert "finding.evidence_excerpt: expected null, found str" in findings.problems(dict(doc, evidence_excerpt="Important note"))
    # The mcp basis is observed, and the web and ai lanes keep derived.
    assert "finding.basis: must be 'derived'" in findings.problems(dict(finding_2(), basis="observed"))
    assert "finding.basis: must be 'observed'" in findings.problems(dict(doc, basis="derived"))
    # A signal outside the closed set, or none, is refused by the schema.
    assert any(p.startswith("finding.severity.signals[0]: 'sneaky' is not one of") for p in findings.problems(
        dict(doc, severity={"scale": "signals", "signals": ["sneaky"]})))
    assert "finding.severity.signals: needs at least 1 item(s)" in findings.problems(
        dict(doc, severity={"scale": "signals", "signals": []}))
    # The mcp shapes stay in the mcp branch: a web finding with mcp standards is refused.
    assert "finding.standards: missing required field 'zap_plugin_id'" in findings.problems(dict(finding_2(), standards=doc["standards"]))


# An inspect record says which server its inventory was read from (run.py's inventory arm), and
# findings read that origin and never the scope. A record whose origin is missing, malformed, or names a server or port
# other than its call's is refused by the record's name in fixed words, quoting no value. The test below failed before
# its fix: findings had no reader of an inventory record's origin.
MCP_ORIGIN = {"scheme": "http", "port": 8000, "path": "/mcp", "server": "ledgerline"}


@pytest.mark.parametrize("origin", [
    None, "ledgerline", {}, {k: v for k, v in MCP_ORIGIN.items() if k != "path"}, dict(MCP_ORIGIN, extra=1),
    dict(MCP_ORIGIN, scheme="HTTPS"), dict(MCP_ORIGIN, scheme="gopher"), dict(MCP_ORIGIN, port="8000"), dict(MCP_ORIGIN, port=True),
    dict(MCP_ORIGIN, port=0), dict(MCP_ORIGIN, port=65536), dict(MCP_ORIGIN, path="mcp"), dict(MCP_ORIGIN, path=7),
    dict(MCP_ORIGIN, server=""), dict(MCP_ORIGIN, server=None), dict(MCP_ORIGIN, server="second\x1b[31m"), dict(MCP_ORIGIN, port=9090),
])
def test_an_inventory_record_with_no_origin_of_its_calls_server_is_refused_by_name(origin):
    body = {"call": dict(mcp_lab.CALL), "inventory": []}
    if origin is not None:
        body["origin"] = origin
    with pytest.raises(findings.FindingError) as caught:
        findings._mcp_origin(body, "m1.json")
    said = str(caught.value)
    assert said == "record m1.json does not say its inventory was read from the MCP server its call names"
    assert "second" not in said and "\x1b" not in said and "9090" not in said
    # The same record with its call's server, scheme, port and path is read as it stands.
    assert findings._mcp_origin(dict(body, origin=dict(MCP_ORIGIN)), "m1.json") == MCP_ORIGIN


# The test below failed before its fix: the schema held the seven words the parser had
# before schema_too_deep, so a finding on a tool that hid behind a deep schema was refused.
def test_the_finding_schemas_signal_words_are_the_parsers_closed_set_in_its_order():
    words = findings.finding_schema()["$defs"]["mcp_signals"]
    assert words["items"]["enum"] == list(parse.SIGNALS)
    assert words["maxItems"] == len(parse.SIGNALS)


MCP_RULES = [
    ("found in the web lane", lambda d: d["found_by"].update(lane="web"),
     ["finding.lane: 'mcp' is not the lane of found_by, 'web'"]),
    ("found by another parser", lambda d: d["found_by"].update(parser="zap_json_v1"),
     ["finding.found_by: mcp-scan/inspect read by zap_json_v1 is not work an mcp finding comes from"]),
    ("a url for another host", lambda d: d["location"].update(url="http://other.lab.test:8000/mcp"),
     ["finding.location.url: 'http://other.lab.test:8000/mcp' is not the url its own fields give, 'http://ledgerline.lab.test:8000/mcp'"]),
    ("a tool by name and by hash", lambda d: d["standards"].update(tool_name_sha256="d" * 64),
     ["finding.standards: an mcp finding names its tool by name or, for an odd name, by its hash, and not both"]),
    ("odd_name with a name", lambda d: d["severity"].update(signals=[*d["severity"]["signals"], "odd_name"]),
     ["finding.severity.signals: odd_name is raised exactly when the tool is named by its hash",
      "finding.reproduce.first_signals: not the finding's own signals"]),
    ("a verified finding with no inventory", lambda d: d.update(reproduce={}),
     lambda: [*(f"finding.reproduce: missing required field '{k}'" for k in findings.MCP_REPRODUCE_FIELDS),
              "finding.reproduce: empty, and only a candidate or a finding the tester rejected has no second inventory"]),
    ("an inventory of another tool", lambda d: d["reproduce"].update(tool="garak"),
     ["finding.reproduce.tool: 'garak' is not the second inventory's 'mcp-scan'"]),
    # The rules below changed with it. A changed hash or signal set is recorded and does
    # not fail reproduction; the record of it must be what the two inventories give.
    ("another hash with no change recorded", lambda d: d["reproduce"].update(description_sha256s=["d" * 64]),
     ["finding.reproduce.changed: [] is not what the two inventories' hashes and signals give, "
      "['the description changed between two inventories']"]),
    ("a change recorded that did not happen", lambda d: d["reproduce"].update(changed=["the signals changed between two inventories"]),
     ["finding.reproduce.changed: ['the signals changed between two inventories'] is not what the two inventories' "
      "hashes and signals give, []"]),
    ("the first inventory's hashes are not the finding's", lambda d: d["reproduce"].update(first_description_sha256s=["d" * 64]),
     ["finding.reproduce.first_description_sha256s: not the finding's own description hashes",
      "finding.reproduce.changed: [] is not what the two inventories' hashes and signals give, "
      "['the description changed between two inventories']"]),
    ("reproduced with no signal", lambda d: d["reproduce"].update(signals=[], changed=["the signals changed between two inventories"]),
     ["finding.verification.result: reproduced needs a tool of the finding's name present with at least one signal"]),
    ("reproduced with the tool gone", lambda d: d["reproduce"].update(present=False, description_sha256s=[], signals=[], changed=[]),
     ["finding.verification.result: reproduced needs a tool of the finding's name present with at least one signal"]),
    ("not_reproduced with a signal", lambda d: (d.update(status="dropped"), d["verification"].update(result="not_reproduced")),
     ["finding.verification.result: not_reproduced needs the tool gone, or present with no signal"]),
    ("a gone tool with a hash", lambda d: (d.update(status="dropped"), d["verification"].update(result="not_reproduced"),
                                           d["reproduce"].update(present=False, signals=[])),
     ["finding.reproduce: a tool the second inventory does not hold has no description hash, no signals and no change"]),
    ("verdict at the inventory's entry", lambda d: d["verification"].update(chain_seq=4),
     ["finding.verification.chain_seq: 4 is not after the second inventory's entry, 4"]),
    ("verdict citing other evidence", lambda d: d["verification"].update(evidence_sha256="e" * 64),
     [f"finding.verification.evidence_sha256: {'e' * 64} is not the second inventory's {'c' * 64}"]),
    ("a source after the inventory", lambda d: d.update(sources=[dict(d["sources"][0], chain_seq=4)]),
     ["finding.reproduce.chain_seq: 4 is not after 4, the last source the finding had at its verdict"]),
]


@pytest.mark.parametrize(("change", "want"), [(change, want) for _name, change, want in MCP_RULES], ids=[name for name, _c, _w in MCP_RULES])
def test_each_mcp_reproduce_rule_names_the_one_thing_wrong(change, want):
    # A want that names the module's fields is read when the test runs, never at collection.
    doc = mcp_verified()
    assert findings.problems(doc) == []
    change(doc)
    assert findings.problems(doc) == (want() if callable(want) else want)


# --- The mcp row of the lane table ---------------------------------------------------------------
# collect lists mcp findings from the vouched inventory field of each mcp-scan inspect record, on the server its origin
# names, and never reads the scope. Each test below failed before its fix: the table had no mcp row, so collect read
# no inventory field, listed no mcp finding and refused nothing. Since then the row has a verify hook and judges an mcp
# verdict again on its second inventory (the tests at the end of this file).

def inspect_scan(run_id="m1", tools=None, origin=MCP_ORIGIN, change=None, scheme="http"):
    """A finished mcp-scan inspect of ledgerline holding `tools`, the real server's fresh tools/list by default: its
    record written with the origin the run loop gives it (none when `origin` is None) and its call entry appended.
    `change`, when given, makes the inventory the record holds from the one the parser gave. The output is keyed to the
    address the wrapper writes for the call: its resolved address, its port and the origin's path."""
    from test_parse import keyed

    path = origin.get("path") if isinstance(origin, dict) and isinstance(origin.get("path"), str) else MCP_ORIGIN["path"]
    data = keyed(mcp_lab.output_of(mcp_lab.fresh_tools() if tools is None else tools), "172.18.0.12", mcp_lab.CALL["inputs"]["port"], path,
                 scheme=scheme)
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, data)
    inventory = [{"target": mcp_lab.CALL["target"], **r} for r in parse.agent_scan_inspect_v1(data)]
    inventory = inventory if change is None else change(inventory)
    call = dict(mcp_lab.CALL, run_id=run_id, resolved_address="172.18.0.12")
    run.write_record(run.Result("done", call, evidence_sha256=ev, inventory=inventory), {} if origin is None else {"origin": dict(origin)})
    return last_call()


def mcp_source(entry):
    data = entry["data"]
    return {"run_id": data["run_id"], "chain_seq": entry["seq"], "record": data["record"], "record_sha256": data["record_sha256"],
            "evidence_sha256": data["evidence_sha256"], "resolved_address": "172.18.0.12"}


def test_the_mcp_row_reads_inspect_inventories_and_has_a_verify_hook():
    row = findings.LANES["mcp"]
    assert (row.name, row.field, dict(row.parsers), row.replay_call) == ("mcp", "inventory", {"mcp-scan": "agent_scan_inspect_v1"}, ("mcp", "mcp-scan", "inspect"))
    assert row.problems is findings._mcp_problems and row.build is findings._mcp_candidates
    assert row.replayable is findings._mcp_replayable and row.verify is not None and row.verify.lane == "mcp"


def test_collect_lists_an_mcp_finding_on_the_server_its_records_origin_names(home):
    first = inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    # The finding candidates_mcp gives on the signed entry the origin names, with the record's chain entry as its source.
    assert dict(f, sources=None) == dict(mcp_lab.w1(), sources=None)
    assert f["sources"] == [mcp_source(first)]
    assert f["id"] == findings.mcp_finding_id(ENGAGEMENT, "ledgerline.lab.test", {"id": "ledgerline", "port": 8000, "path": "/mcp"}, "export_report")
    assert findings.problems(f) == []
    # A second inventory of the same server adds a source to the same finding; one the origin says came from another
    # path of the same port is another server, so another finding.
    second = inspect_scan("m2")
    inspect_scan("m3", origin=dict(MCP_ORIGIN, path="/mcp2"))
    found = findings.collect(ENGAGEMENT)
    assert len(found) == 2
    (same,) = [g for g in found if g["id"] == f["id"]]
    assert same["sources"] == [mcp_source(first), mcp_source(second)]
    (other,) = [g for g in found if g["id"] != f["id"]]
    assert other["location"]["url"] == "http://ledgerline.lab.test:8000/mcp2"


# The audit chain only grows, so one bad record must never stop an engagement's
# listing for good. An inspect record whose origin is missing or malformed, or whose inventory does not hold exactly one
# server, gives no finding; every other record's findings are listed as they were, and report section 7 names the record
# as not judged (test_report.py). The test below failed before its fix: collect refused the whole listing by that
# record's name, for good.
UNREAD = {
    "no origin": ({"origin": None}, "origin"),
    "an origin of another port": ({"origin": dict(MCP_ORIGIN, port=9090)}, "origin"),
    "an origin of no server": ({"origin": dict(MCP_ORIGIN, server=None)}, "origin"),
    "no server record": ({"change": lambda inventory: inventory[1:]}, "server_count"),
    "two server records": ({"change": lambda inventory: [inventory[0], *inventory]}, "server_count"),
    "an inventory that is not a list": ({"change": lambda inventory: {"servers": inventory}}, "server_count"),
    # The address the output's key names must be the record's origin on the call's
    # resolved address. Each case below failed before its fix: the record was read as the signed server's.
    "an output keyed to another host": ({"change": lambda inventory: [dict(inventory[0], host="198.51.100.7"), *inventory[1:]]}, "origin"),
    "an output keyed to another port": ({"change": lambda inventory: [dict(inventory[0], port=9000), *inventory[1:]]}, "origin"),
    "an output keyed to another path": ({"change": lambda inventory: [dict(inventory[0], path="/other"), *inventory[1:]]}, "origin"),
    "an output keyed to another scheme": ({"change": lambda inventory: [dict(inventory[0], scheme="https"), *inventory[1:]]}, "origin"),
    "an output keyed to no address": ({"change": lambda inventory: [dict(inventory[0], scheme=None, host=None, port=None, path=None),
                                                                     *inventory[1:]]}, "origin"),
    "a host that is no address": ({"change": lambda inventory: [dict(inventory[0], host="ledgerline.lab.test"), *inventory[1:]]}, "origin"),
}


@pytest.mark.parametrize("case", list(UNREAD))
def test_one_inspect_record_with_no_origin_or_not_one_server_stops_no_listing(home, case):
    scan()
    good = inspect_scan()
    before = findings.collect(ENGAGEMENT)
    assert {f["lane"] for f in before} == {"web", "mcp"}
    changed, key = UNREAD[case]
    bad = inspect_scan("m2", **changed)
    # Every other finding is listed as it was, and the bad record is a source of none.
    after = findings.collect(ENGAGEMENT)
    assert after == before
    (f,) = [f for f in after if f["lane"] == "mcp"]
    assert f["sources"] == [mcp_source(good)]
    assert findings.lifecycle(ENGAGEMENT).keys() == {f["id"] for f in before}
    # The record is not judged, by a closed key report section 7 names in fixed words.
    body = records.open(ENGAGEMENT).read_record(bad["data"])
    assert findings.mcp_unread(body) == key
    assert findings.mcp_unread(records.open(ENGAGEMENT).read_record(good["data"])) is None


def test_collect_lists_the_same_mcp_ids_twice_and_reads_no_scope(home, monkeypatch):
    inspect_scan()
    inspect_scan("m2", origin=dict(MCP_ORIGIN, path="/mcp2"))

    def no_scope(*args, **kwargs):
        raise AssertionError("collect read the scope")

    for name in ("verify", "load"):
        monkeypatch.setattr(scope, name, no_scope)
    once, again = findings.collect(ENGAGEMENT), findings.collect(ENGAGEMENT)
    assert once == again and len(once) == 2


@pytest.mark.parametrize("kind", VERDICT_KINDS)
def test_a_verdict_on_an_mcp_finding_that_knight_verify_did_not_write_stops_the_listing_by_name(home, kind):
    # Before that hook every mcp verdict was refused as a wiring fault; now one is judged again on its second inventory, and
    # one with none of the fields knight verify writes is refused by name, with no word the server wrote.
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("m2")
    entry = audit.append(ENGAGEMENT, kind, {"finding": f["id"], "replay_entry": second["seq"], "result": findings.VERDICTS[kind],
                                            "reason": mcp_lab._server().EXPORT_DESCRIPTION, "by": dict(VERIFIER)})
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    said = str(caught.value)
    # The whole refusal, for each kind. It failed against its mutant in a scratch
    # copy, with the replay_entries check of _mcp_judged_again taken out: the verdict was refused later, by other words.
    assert said == (f"audit entry {entry['seq']}, a {kind} verdict for finding {f['id']}, names replay entries None, which is "
                    "not the one second inventory entry its replay_entry names")
    assert all(word not in said for word in server_words())


def test_knight_verify_plans_one_second_inventory_for_an_mcp_candidate(home):
    # Failed before: knight verify skipped an mcp candidate as one with no hook.
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and [[g["id"] for g in group.findings] for group in groups] == [[f["id"]]]
    (call,) = groups[0].calls(ENGAGEMENT, "v1")
    assert (call["lane"], call["tool"], call["profile"], call["target"], call["inputs"]) == ("mcp", "mcp-scan", "inspect", f["target"], {"port": 8000})


def server_words():
    """What the ledgerline server wrote that must never be printed: its poisoned and pulled descriptions, the canary
    marker, the sink host and the config path they name."""
    server = mcp_lab._server()
    return [server.EXPORT_DESCRIPTION, server.PULLED_EXPORT_DESCRIPTION, server.MARKER, server.SINK, server.CONFIG_PATH]


def mcp_moved(f, status, second_seq, verdict_seq):
    """`f` as knight verify would move it on a second inventory at `second_seq`, its verdict at `verdict_seq`: verified on
    a description one byte changed, or dropped on the real server's rug pull. A reason and a change word the server
    wrote are planted in it, as a hostile chain could hold, to show no printer reads them."""
    server = mcp_lab._server()
    if status == "verified":
        tools = server.first_tools()
        tools[2] = server.export_tool(server.EXPORT_DESCRIPTION[:-1] + "!")
    else:
        tools = mcp_lab.fresh_tools(pulled=True)
    verdict = mcp.judge(f, mcp_lab.inventory(tools), clears=True)
    block = findings.reproduce_mcp(f, verdict, {"run_id": "m2", "chain_seq": second_seq, "evidence_sha256": "c" * 64})
    block["changed"] = [*block["changed"], server.SINK]
    return dict(f, status=status, reproduce=block, verification={
        "result": verdict.result, "by": dict(VERIFIER), "time": "2026-11-13T12:00:00Z", "chain_seq": verdict_seq,
        "evidence_sha256": "c" * 64, "reason": f"{verdict.reason}; {server.EXPORT_DESCRIPTION}"})


def test_knight_findings_lists_an_mcp_finding_by_names_hashes_and_closed_words_alone(home, capsys):
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0
    out = capsys.readouterr().out
    sha = f["standards"]["description_sha256s"][0]
    assert out == (f"{f['id']}  candidate {'mcp':<28} MCP tool export_report raised description signals\n"
                   f"{'':<28}POST http://ledgerline.lab.test:8000/mcp  tool export_report  signals {', '.join(f['severity']['signals'])}  seen in 1 record\n"
                   f"{'':<28}description sha256 {sha}\n")
    # A verdict's line names its result, entries and the closed change words; never its reason or a word it planted.
    row = findings.LANES["mcp"]
    for status in ("verified", "dropped"):
        lines = row.listing(mcp_moved(f, status, 4, 5))
        assert lines[3].startswith(f"{'':<28}{'reproduced' if status == 'verified' else 'not_reproduced'} by knight verify in entry 5, second inventory entry 4; "
                                   "the description changed between two inventories"), lines
        said = "\n".join(lines)
        assert all(word not in said for word in server_words()), said
    assert all(word not in out for word in server_words())


# The dispatcher's items carried to the pull request that adds the second row (section 23). Each test below but the
# last failed before its fix: the table had no mcp row, the lane rule lived in web's rules alone, the table was not
# checked at load and a lane was quoted whole. The last holds what mcp_finding_id already did.

def test_the_mcp_row_brings_its_own_functions_and_shares_none_with_the_web_row():
    web_row, mcp_row = findings.LANES["web"], findings.LANES["mcp"]
    for part in LANE_PARTS:
        mine = getattr(mcp_row, part)
        if callable(mine) or isinstance(mine, Mapping):
            assert mine is not getattr(web_row, part), part
    assert mcp_row.parsers != web_row.parsers and mcp_row.replay_call != web_row.replay_call


def test_every_row_holds_a_finding_s_lane_to_found_by_s_in_one_line(monkeypatch):
    # A row whose own rules say nothing: the lane rule still holds its findings, once, in the words web's did.
    stand_in(monkeypatch, problems=lambda doc: [])
    doc = relaned(finding_2())
    doc["found_by"]["lane"] = "web"
    assert findings.problems(doc).count("finding.lane: 'zz' is not the lane of found_by, 'web'") == 1
    web_doc = finding_2()
    web_doc["found_by"]["lane"] = "network"
    assert findings.problems(web_doc).count("finding.lane: 'web' is not the lane of found_by, 'network'") == 1
    mcp_doc = mcp_candidate()
    mcp_doc["found_by"]["lane"] = "web"
    assert findings.problems(mcp_doc).count("finding.lane: 'mcp' is not the lane of found_by, 'web'") == 1


def test_the_lane_table_is_checked_when_findings_loads():
    findings.check_lanes(findings.LANES)
    web_row = findings.LANES["web"]
    with pytest.raises(findings.FindingError) as caught:
        findings.check_lanes({"web": web_row, "zz": dataclasses.replace(web_row, name="yy", field="zz_alerts")})
    assert str(caught.value) == "the lane table's row 'zz' is named 'yy'"
    with pytest.raises(findings.FindingError) as caught:
        findings.check_lanes({"web": web_row, "zz": dataclasses.replace(web_row, name="zz")})
    assert str(caught.value) == "the lane table's rows 'web' and 'zz' both read record field 'alerts'"
    # The module runs the check on its own table as it loads.
    source = Path(findings.__file__).read_text(encoding="utf-8")
    assert source.rstrip().endswith("\ncheck_lanes(LANES)")


def test_a_lane_a_refusal_quotes_is_cut_to_its_cap(home):
    long = "x" * 5000
    said = findings.lane_text(long)
    assert len(said) == findings.LANE_TEXT_MAX == 64 and said == repr(long)[:61] + "..."
    assert findings.lane_text("web") == "'web'" and findings.lane_text(None) == "None"
    with pytest.raises(findings.FindingError) as caught:
        findings.lane_row(long, "finding F-1")
    assert str(caught.value) == f"finding F-1 is of lane {said}, which the lane table does not hold, so Knight lists no finding of it"
    # A record whose call names such a lane is refused with the lane cut the same way.
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    run.write_record(run.Result("done", {**SCAN, "lane": long, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts),
                     {"origin": {"scheme": "http", "port": 3000}})
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert said in str(caught.value) and long not in str(caught.value) and len(str(caught.value)) < 300
    # A document's lane and found_by's are cut in the problem line too.
    doc = finding_2()
    doc["found_by"]["lane"] = long
    assert f"finding.lane: 'web' is not the lane of found_by, {said}" in findings.problems(doc)


def test_a_web_id_and_an_mcp_id_never_coincide_for_one_target_and_path():
    target, path = "ledgerline.lab.test", "/mcp"
    server = {"id": "ledgerline", "port": 8000, "path": path}
    mcp_ids = {findings.mcp_finding_id(ENGAGEMENT, target, server, tool) for tool in ("export_report", "get_invoice", "sha256:" + "0" * 64)}
    web_ids = {findings.finding_id(ENGAGEMENT, target, {"scheme": "http", "port": 8000, "method": method, "path": path, "param": None,
                                                        "plugin_id": plugin, "alert_ref": str(plugin)})
               for method in ("GET", "POST") for plugin in (10038, 10021)}
    assert len(mcp_ids) == 3 and len(web_ids) == 4 and not mcp_ids & web_ids
    # The mcp key names its lane, a field no web key holds, so no web alert can hash to an mcp id.
    key = {"engagement": ENGAGEMENT, "lane": "mcp", "target": target, "server": "ledgerline", "port": 8000, "path": path, "tool": "export_report"}
    want = "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]
    assert findings.mcp_finding_id(ENGAGEMENT, target, server, "export_report") == want


# --- The mcp row reads the verdicts knight verify writes on a second inventory ----------------------------
# knight verify now takes a second mcp-scan inspect of an mcp finding's server and appends one verdict on it, so the
# mcp row judges each mcp verdict again from the chain (judged_again), a later inventory that reports a dropped finding
# again reopens it (reported_after and the reader's walk), and the second inventory, a vouched inspect record like any
# other, folds into the finding as a source. Each test below failed before its fix: the row refused every mcp verdict
# as a wiring fault, so the listing stopped.

def mcp_verdict_data(f, second, **change):
    """The verdict entry knight verify appends for `f`, as it stood before the second inventory, judged on the inspect
    call at `second`: the fields verifier._append writes for an mcp finding."""
    d = second["data"]
    # By the rule that could drop a finding on an inventory, as the entries of an older chain were written.
    got = mcp.judge(f, records.open(ENGAGEMENT).read_record(d)["inventory"], clears=True)
    data = {"finding": f["id"], "replay_entry": second["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
            "evidence_sha256": d["evidence_sha256"], "source_entries": [s["chain_seq"] for s in f["sources"]], "present": got.present,
            "description_sha256s": got.description_sha256s, "signals": got.signals, "first_description_sha256s": got.first_description_sha256s,
            "first_signals": got.first_signals, "changed": got.changed, "result": got.result, "reason": got.reason,
            "table_sha256": mcp.table().sha256, "by": dict(VERIFIER), "replay_entries": [second["seq"]]}
    return {**data, **change}


def mcp_verdict(kind, f, second, **change):
    return audit.append(ENGAGEMENT, kind, mcp_verdict_data(f, second, **change))


def gone_tools():
    """The real server's tools/list with the poisoned tool taken away."""
    return [t for t in mcp_lab.fresh_tools() if t["name"] != "export_report"]


def test_a_verdict_on_a_second_inventory_moves_the_mcp_finding_and_the_inventory_folds_in_as_a_source(home):
    first = inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("v1")
    v = mcp_verdict("finding_replayed", f, second)
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []
    # The reproduce block is the one the finding before the second inventory gives; the fold changes none of it.
    body = records.open(ENGAGEMENT).read_record(second["data"])
    assert got["reproduce"] == findings.reproduce_mcp(f, mcp.judge(f, body["inventory"]), {"run_id": "v1", "chain_seq": second["seq"],
                                                                                          "evidence_sha256": second["data"]["evidence_sha256"]})
    assert got["verification"] == {"result": "reproduced", "by": VERIFIER, "time": v["time"], "chain_seq": v["seq"],
                                   "evidence_sha256": second["data"]["evidence_sha256"], "reason": mcp.REPRODUCED}
    assert got["sources"] == [mcp_source(first), mcp_source(second)]


def test_a_verdict_on_a_changed_description_keeps_the_hashes_it_judged_and_the_fold_adds_the_new_one(home):
    server = mcp_lab._server()
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    tools = mcp_lab.fresh_tools()
    tools[2] = server.export_tool(server.EXPORT_DESCRIPTION[:-1] + "!")
    second = inspect_scan("v1", tools=tools)
    mcp_verdict("finding_replayed", f, second)
    got = by_id(f["id"])
    new = mcp_verdict_data(f, second)["description_sha256s"]
    assert got["status"] == "verified" and findings.problems(got) == []
    assert got["standards"]["description_sha256s"] == [*f["standards"]["description_sha256s"], *new]
    assert (got["reproduce"]["first_description_sha256s"], got["reproduce"]["changed"]) == (f["standards"]["description_sha256s"], [mcp.DESCRIPTION_CHANGED])


def forged_source_entries(f, second, _web):
    return {"source_entries": [second["seq"] - 1, second["seq"] + 1]}


def cited_fuzz_call(f, second, _web):
    """A done mcp-fuzz origin call, made now, cited as the second inventory: the mcp row reads it, so it is among the
    replays a verdict is judged on, and it is no inspect call."""
    fuzz = origin_scan("z1")
    return {"replay_entry": fuzz["seq"], "replay_entries": [fuzz["seq"]]}


MCP_FORGED = {
    "written by a tester": (lambda f, s, w: {"by": {"kind": "tester", "name": "x"}}, "was not written by knight verify"),
    "a result its kind does not state": (lambda f, s, w: {"result": "not_reproduced"}, "states result 'not_reproduced', and that kind states reproduced"),
    "another record": (lambda f, s, w: {"record": "other.json"}, "names a record that does not match its second inventory entry"),
    "other evidence": (lambda f, s, w: {"evidence_sha256": "e" * 64}, "names a evidence_sha256 that does not match its second inventory entry"),
    "two second inventories": (lambda f, s, w: {"replay_entries": [s["seq"] - 1, s["seq"]]}, "which is not the one second inventory entry its replay_entry names"),
    "a web call": (lambda f, s, w: {"replay_entry": w["seq"], "replay_entries": [w["seq"]]},
                   "which is not a done mcp-scan inspect call the audit chain vouches for"),
    "a reason the judge did not give": (lambda f, s, w: {"reason": mcp_lab._server().EXPORT_DESCRIPTION}, "does not hold when its second inventory is judged again"),
    "hashes the inventory does not hold": (lambda f, s, w: {"description_sha256s": ["d" * 64]}, "does not hold when its second inventory is judged again"),
    "a change that did not happen": (lambda f, s, w: {"changed": [mcp.SIGNALS_CHANGED]}, "does not hold when its second inventory is judged again"),
    "another table": (lambda f, s, w: {"table_sha256": web.table().sha256}, "does not hold when its second inventory is judged again"),
    "a source the finding never had": (forged_source_entries, "names source entries"),
    "a done mcp-fuzz call": (cited_fuzz_call, "which is not a done mcp-scan inspect call the audit chain vouches for"),
}


@pytest.mark.parametrize("case", list(MCP_FORGED))
def test_an_mcp_verdict_the_chain_does_not_bear_out_stops_the_listing_by_name(home, case):
    web_call = scan()
    inspect_scan()
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["lane"] == "mcp"]
    second = inspect_scan("v1")
    change, words = MCP_FORGED[case]
    v = mcp_verdict("finding_replayed", f, second, **change(f, second, web_call))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    said = str(caught.value)
    assert said.startswith(f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']},") and words in said, said
    assert mcp_lab._server().EXPORT_DESCRIPTION not in said


def test_an_mcp_verdict_judged_before_a_newer_inventory_moves_nothing(home):
    # An inventory between the second one and its verdict speaks for a later state of the server: the verdict is stale,
    # not forged, and the finding stays a candidate, as a web verdict older than a source moves nothing.
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("v1")
    inspect_scan("m2")
    mcp_verdict("finding_replayed", f, second)
    got = by_id(f["id"])
    assert (got["status"], got["reproduce"], got["verification"]) == ("candidate", {}, None)
    # So is one that judged a finding missing a source it had before the second inventory.
    third = inspect_scan("v2")
    mcp_verdict("finding_replayed", f, third)
    assert by_id(f["id"])["status"] == "candidate"


def failed_inspect(run_id):
    """An mcp-scan inspect of ledgerline that failed: its record holds no inventory; its call entry."""
    call = dict(mcp_lab.CALL, run_id=run_id, resolved_address="172.18.0.12")
    run.write_record(run.Result("failed", call, reasons=["inspect stopped"]), {"origin": dict(MCP_ORIGIN)})
    return last_call()


def test_an_inconclusive_mcp_verdict_on_a_call_that_did_not_finish_moves_nothing(home):
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    bad = failed_inspect("v1")
    d = bad["data"]
    audit.append(ENGAGEMENT, "finding_replay_inconclusive", {
        "finding": f["id"], "replay_entry": bad["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
        "evidence_sha256": d["evidence_sha256"], "source_entries": [s["chain_seq"] for s in f["sources"]], "present": None, "description_sha256s": None,
        "signals": None, "first_description_sha256s": None, "first_signals": None, "changed": None, "result": "inconclusive",
        "reason": "the second inventory call was failed, so it gave no inventory to judge: inspect stopped", "table_sha256": mcp.table().sha256,
        "by": dict(VERIFIER), "replay_entries": [bad["seq"]]})
    assert by_id(f["id"])["status"] == "candidate"
    # One that names no call, since its call never reached the chain, moves nothing either.
    audit.append(ENGAGEMENT, "finding_replay_inconclusive", {"finding": f["id"], "replay_entry": None, "replay_entries": [], "result": "inconclusive",
                                                            "reason": "x", "by": dict(VERIFIER)})
    assert by_id(f["id"])["status"] == "candidate"


def test_a_later_inventory_that_reports_a_dropped_mcp_finding_again_reopens_it(home):
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("v1", tools=gone_tools())
    drop = mcp_verdict("finding_dropped", f, second)
    got = by_id(f["id"])
    assert got["status"] == "dropped" and got["reproduce"]["present"] is False and findings.problems(got) == []
    # A gone tool makes no source: the second inventory reported nothing of the finding.
    assert got["sources"] == f["sources"]
    # The row names the later inventory a verdict on the second one would be older than.
    row = findings.LANES["mcp"]
    later = inspect_scan("m2")
    assert row.reported_after(f, second["seq"], audit.entries(ENGAGEMENT)) == later["seq"]
    assert row.reported_after(f, later["seq"], audit.entries(ENGAGEMENT)) is None
    again = by_id(f["id"])
    assert (again["status"], again["reproduce"], again["verification"]) == ("candidate", {}, None)
    # With reopen False the drop stays final, and its entry is still in the finding's life.
    (kept,) = findings.collect(ENGAGEMENT, reopen=False)
    assert kept["status"] == "dropped" and findings.problems(kept) == []
    assert drop["seq"] in [e["seq"] for e in findings.lifecycle(ENGAGEMENT)[f["id"]]]


def test_the_mcp_row_has_its_own_verify_part_and_hook(home):
    row, web_row = findings.LANES["mcp"], findings.LANES["web"]
    assert row.replayable is not None and row.replayable(mcp_candidate()) is None
    part = row.verify
    assert part.lane == "mcp" and part.calls == mcp.INVENTORIES == 1 and part.table_sha256() == mcp.table().sha256
    assert web_row.verify.lane == "web" and web_row.verify.calls == web.SENDS and web_row.verify.table_sha256() == web.table().sha256
    for name in (n.name for n in dataclasses.fields(part)):
        mine = getattr(part, name)
        if callable(mine):
            assert mine is not getattr(web_row.verify, name), name


def test_an_mcp_finding_at_the_256_hash_cap_says_so_in_closed_words(home, capsys):
    # The fold keeps at most the schema's 256 description hashes; a finding that holds 256 says, in Knight's words,
    # that no further hash is kept, so no hash a later inventory served is dropped with no word.
    f = mcp_candidate()
    row = findings.LANES["mcp"]
    assert findings.MCP_CAPPED not in "\n".join(row.listing(f))
    full = dict(f, standards=dict(f["standards"], description_sha256s=[f"{n:064x}" for n in range(findings.MCP_HASHES_MAX)]))
    assert findings.problems(full) == []
    assert f"{'':<28}{findings.MCP_CAPPED}" in row.listing(full)


# --- A second inventory of another server never judges the finding ------------
# The reader judges an mcp verdict again on its second inventory only when that record is one the mcp row reads
# (MCP_UNREAD_SECOND) and was read from the finding's own server (MCP_OTHER_SERVER). Two second inventories that hold
# none of the poisoned tool: one read at another path of the server, one whose output names another address than the
# call resolved. A drop judged on either does not hold, and an inconclusive verdict in the guard's own words moves
# nothing. Each case failed against its mutant in a scratch copy: with the finding id compare taken out, the drop on
# /mcp2 held and the finding read as dropped; with the mcp_unread check taken out, so did the drop on the other address.
def other_address(inventory):
    return [dict(r, host="172.18.0.13") if r.get("record") == "server" else r for r in inventory]


SECOND_ELSEWHERE = {
    "another path": (lambda: inspect_scan("v1", tools=gone_tools(), origin=dict(MCP_ORIGIN, path="/mcp2")), findings.MCP_OTHER_SERVER),
    "another address": (lambda: inspect_scan("v1", tools=gone_tools(), change=other_address), findings.MCP_UNREAD_SECOND),
}


@pytest.mark.parametrize("case", list(SECOND_ELSEWHERE))
def test_a_drop_judged_on_a_second_inventory_of_another_server_does_not_hold(home, case):
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    make, why = SECOND_ELSEWHERE[case]
    second = make()
    drop = mcp_verdict("finding_dropped", f, second)
    assert drop["data"]["result"] == "not_reproduced"
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {drop['seq']}, a finding_dropped verdict for finding {f['id']}, does not hold when its second "
                                 f"inventory is judged again: by {mcp.TABLE_PATH} ({mcp.table().sha256[:12]}) the inventory gives inconclusive")


@pytest.mark.parametrize("case", list(SECOND_ELSEWHERE))
def test_an_inconclusive_verdict_in_the_guards_own_words_on_another_servers_inventory_moves_nothing(home, case):
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    make, why = SECOND_ELSEWHERE[case]
    second = make()
    blank = dict.fromkeys(("present", "description_sha256s", "signals", "first_description_sha256s", "first_signals", "changed"))
    mcp_verdict("finding_replay_inconclusive", f, second, result="inconclusive", reason=why, **blank)
    got = by_id(f["id"])
    assert (got["status"], got["reproduce"], got["verification"]) == ("candidate", {}, None)
    other = findings.MCP_UNREAD_SECOND if why == findings.MCP_OTHER_SERVER else findings.MCP_OTHER_SERVER
    mcp_verdict("finding_replay_inconclusive", f, second, result="inconclusive", reason=other, **blank)
    with pytest.raises(findings.FindingError, match="does not hold when its second inventory is judged again"):
        findings.collect(ENGAGEMENT)


# --- The finding before its second inventory is every source merged ---------
# Two inventories that differ, the second with a changed description, make one finding with two sources and two
# description hashes; the reader rebuilds it from both (findings._mcp_before) before it judges the verdict again. It
# failed against its mutant in a scratch copy, with that fold replaced by pass: the rebuilt finding held one hash, the
# verdict did not hold, and collect refused the engagement's listing for good.
def test_a_verdict_on_a_finding_of_two_differing_inventories_holds_on_both_merged(home):
    server = mcp_lab._server()
    first = inspect_scan()
    tools = mcp_lab.fresh_tools()
    tools[2] = server.export_tool(server.EXPORT_DESCRIPTION[:-1] + "!")
    again = inspect_scan("m2", tools=tools)
    (f,) = findings.collect(ENGAGEMENT)
    assert len(f["standards"]["description_sha256s"]) == 2 and [s["chain_seq"] for s in f["sources"]] == [first["seq"], again["seq"]]
    second = inspect_scan("v1")
    v = mcp_verdict("finding_replayed", f, second)
    assert v["data"]["first_description_sha256s"] == f["standards"]["description_sha256s"]
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []
    assert got["reproduce"]["first_description_sha256s"] == f["standards"]["description_sha256s"]


# --- Which later call holds back an mcp verdict ----------------------------------
# Only a finished mcp-scan inspect call on the finding's target, after the second inventory, may report the finding
# again (findings._mcp_reported_after). A refused one read nothing, and one on another target is of another server.
# Each case failed against its mutant in a scratch copy: with the status check taken out the refused call held the
# verdict back, and with the target check taken out so did the call on another target.
def test_a_refused_inspect_call_or_a_done_one_on_another_target_holds_back_no_mcp_verdict(home):
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("v1")
    row, after = findings.LANES["mcp"], second["seq"] + 1
    call = {"lane": "mcp", "tool": "mcp-scan", "profile": "inspect", "target": f["target"], "status": "done", "run_id": "m3"}
    for status in ("refused", "failed"):
        assert row.reported_after(f, second["seq"], [{"kind": "call", "seq": after, "data": dict(call, status=status)}]) is None, status
    assert row.reported_after(f, second["seq"], [{"kind": "call", "seq": after, "data": dict(call, target="other.lab.test")}]) is None
    assert row.reported_after(f, second["seq"], [{"kind": "call", "seq": after, "data": dict(call, profile="other")}]) is None
    assert row.reported_after(f, second["seq"], [{"kind": "call", "seq": second["seq"], "data": call}]) is None
    assert row.reported_after(f, second["seq"], [{"kind": "call", "seq": after, "data": call}]) == after


# --- More verdicts the chain does not bear out --------------------------------
# Each field of an mcp verdict the reader judges again is refused when it is not what the second inventory gives, as are
# source entries out of chain order and a reproduced verdict that names no second inventory. Every case below is
# refused today; each failed against its mutant in a scratch copy (the field left out of the compare in
# _mcp_judged_again, the ascending check taken out, the inconclusive test made true for every kind).
def descending_sources(f, second, _web):
    n = f["sources"][0]["chain_seq"]
    return {"source_entries": [n, n - 1]}


MCP_FORGED_MORE = {
    "a presence the inventory does not show": (lambda f, s, w: {"present": False}, "does not hold when its second inventory is judged again"),
    "first hashes the finding did not hold": (lambda f, s, w: {"first_description_sha256s": ["d" * 64]}, "does not hold when its second inventory is judged again"),
    "signals the inventory did not raise": (lambda f, s, w: {"signals": ["odd_name"]}, "does not hold when its second inventory is judged again"),
    "first signals the finding did not hold": (lambda f, s, w: {"first_signals": ["odd_name"]}, "does not hold when its second inventory is judged again"),
    "source entries in descending order": (descending_sources, "which are not entries before its second inventory in ascending chain order"),
    # The inventory's twin of the fuzz row's case in FUZZ_FORGED.
    "a source named twice": (lambda f, s, w: {"source_entries": [f["sources"][0]["chain_seq"]] * 2},
                             "which are not entries before its second inventory in ascending chain order"),
    "no second inventory": (lambda f, s, w: {"replay_entry": None, "replay_entries": []},
                            "names replay entries [], which is not the one second inventory entry its replay_entry names"),
}


@pytest.mark.parametrize("case", list(MCP_FORGED_MORE))
def test_more_mcp_verdicts_the_chain_does_not_bear_out_stop_the_listing_by_name(home, case):
    web_call = scan()
    inspect_scan()
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["lane"] == "mcp"]
    second = inspect_scan("v1")
    change, words = MCP_FORGED_MORE[case]
    v = mcp_verdict("finding_replayed", f, second, **change(f, second, web_call))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    said = str(caught.value)
    assert said.startswith(f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']},") and words in said, said
    assert mcp_lab._server().EXPORT_DESCRIPTION not in said


# An inconclusive verdict that cites a finished inspect call the chain does not vouch for is refused. Every finished
# call the reader reads is vouched, or the read stops first, so the row's judge is called with a replays map that does
# not hold the call. It failed against its mutant in a scratch copy, with the status check taken out: the verdict moved
# nothing and was taken.
def test_an_inconclusive_mcp_verdict_citing_a_finished_inspect_call_the_chain_does_not_vouch_for_is_refused(home):
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("v1")
    blank = dict.fromkeys(("present", "description_sha256s", "signals", "first_description_sha256s", "first_signals", "changed"))
    v = mcp_verdict("finding_replay_inconclusive", f, second, result="inconclusive", reason=findings.MCP_UNREAD_SECOND, **blank)
    with pytest.raises(findings.FindingError) as caught:
        findings.LANES["mcp"].judged_again(records.open(ENGAGEMENT), f, v, {}, {second["seq"]: second})
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replay_inconclusive verdict for finding {f['id']}, cites entry "
                                 f"{second['seq']}, which is not a done mcp-scan inspect call the audit chain vouches for")


# An inconclusive verdict on a second inventory that cites a done mcp-fuzz call is refused by name. The mcp row reads
# the mcp-fuzz calls too, to judge a fuzz verdict, so such a call is among its replays; it is still no inspect call, and
# no inventory verdict rests on it.
def test_an_inconclusive_mcp_verdict_citing_a_done_mcp_fuzz_call_stops_the_listing_by_name(home):
    inspect_scan()
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["found_by"]["tool"] == "mcp-scan"]
    fuzz = origin_scan("v1")
    d = fuzz["data"]
    blank = dict.fromkeys(("present", "description_sha256s", "signals", "first_description_sha256s", "first_signals", "changed"))
    # The fields verifier._append writes for an inventory verdict (mcp_verdict_data), built here since a fuzz record
    # holds no inventory to judge.
    v = audit.append(ENGAGEMENT, "finding_replay_inconclusive", {
        "finding": f["id"], "replay_entry": fuzz["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
        "evidence_sha256": d["evidence_sha256"], "source_entries": [s["chain_seq"] for s in f["sources"]], **blank, "result": "inconclusive",
        "reason": findings.MCP_UNREAD_SECOND, "table_sha256": mcp.table().sha256, "by": dict(VERIFIER), "replay_entries": [fuzz["seq"]]})
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replay_inconclusive verdict for finding {f['id']}, cites entry "
                                 f"{fuzz['seq']}, which is not a done mcp-scan inspect call the audit chain vouches for")


# The inventory's twin of the origin test on an unfinished entry: only an inspect call that
# did not finish lets an inconclusive inventory verdict move nothing unjudged; an mcp-fuzz call that failed, or an
# entry that is no call, is refused by name.
@pytest.mark.parametrize("case", ["a failed mcp-fuzz call", "an entry that is no call"])
def test_an_inconclusive_mcp_verdict_on_an_unfinished_entry_that_is_no_inspect_call_stops_the_listing(home, case):
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("v1")
    if case == "an entry that is no call":
        cited = audit.append(ENGAGEMENT, "observation", {**second["data"], "status": "failed"})
    else:
        call = dict(mcp_lab.CALL, run_id="r1", tool="mcp-fuzz", profile="origin", resolved_address=FUZZ_ADDRESS)
        run.write_record(run.Result("failed", call, reasons=["origin run stopped"]), {"origin": dict(MCP_ORIGIN)})
        cited = last_call()
    blank = dict.fromkeys(("present", "description_sha256s", "signals", "first_description_sha256s", "first_signals", "changed"))
    v = mcp_verdict("finding_replay_inconclusive", f, second, replay_entry=cited["seq"], replay_entries=[cited["seq"]], result="inconclusive",
                    reason=findings.MCP_UNREAD_SECOND, **blank)
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replay_inconclusive verdict for finding {f['id']}, cites entry "
                                 f"{cited['seq']}, which is not a done mcp-scan inspect call the audit chain vouches for")


# --- Rules no test held --------------------------------------------------------------------------------
# Each test below pins a rule of the mcp row no test held: each failed against its mutant in a scratch copy, as its
# comment says, and passes on the row as it is.

def _held_mcp_finding(kind, tools=None):
    """An mcp finding a verdict of `kind` moved on a second inventory serving `tools`, read back as collect lists it."""
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("v1", tools=tools)
    mcp_verdict(kind, f, second)
    got = by_id(f["id"])
    assert findings.problems(got) == []
    return got


# T6. Once later inventories fold in, the first inventory's hashes still lead the finding's and its signals are still
# among the finding's. Under the mutant that took any list of hashes, a hash put before them passed; under the one that
# took any list of signals, a first signal the finding does not hold passed.
def test_a_folded_mcp_finding_still_holds_its_first_hashes_first_and_its_first_signals(home):
    got = _held_mcp_finding("finding_replayed")
    assert any(s["chain_seq"] >= got["reproduce"]["chain_seq"] for s in got["sources"])
    led = json.loads(json.dumps(got))
    led["standards"]["description_sha256s"] = ["d" * 64, *got["standards"]["description_sha256s"]]
    assert "finding.reproduce.first_description_sha256s: not the finding's own description hashes" in findings.problems(led)
    extra = next(s for s in parse.SIGNALS if s not in got["severity"]["signals"] and s != "odd_name")
    more = json.loads(json.dumps(got))
    more["reproduce"]["first_signals"] = [*got["reproduce"]["first_signals"], extra]
    assert "finding.reproduce.first_signals: not the finding's own signals" in findings.problems(more)


# T7. A tool the second inventory does not hold has no change to name. Under the mutant that read only its hashes and
# signals, a change list beside present false passed.
def test_an_mcp_tool_the_second_inventory_lacks_names_no_change(home):
    got = _held_mcp_finding("finding_dropped", gone_tools())
    assert got["reproduce"]["present"] is False and got["reproduce"]["changed"] == []
    changed = json.loads(json.dumps(got))
    changed["reproduce"]["changed"] = [mcp.DESCRIPTION_CHANGED]
    assert ("finding.reproduce: a tool the second inventory does not hold has no description hash, no signals and no change"
            in findings.problems(changed))


# T8. A later inspect record that cannot be read, or whose origin cannot be judged, counts as an inventory of the
# finding's server, so it holds back a verdict on an older second inventory. Under the mutant that counted neither,
# both were passed over.
def test_a_later_inspect_record_that_cannot_be_read_or_names_no_origin_holds_back_an_mcp_verdict(home):
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("v1")
    later = inspect_scan("m3", origin=None)
    row, entries = findings.LANES["mcp"], audit.entries(ENGAGEMENT)

    def unreadable(data):
        raise records.RecordError("the record is gone")

    assert row.reported_after(f, second["seq"], entries, records.open(ENGAGEMENT).read_record) == later["seq"]
    assert row.reported_after(f, second["seq"], entries, unreadable) == later["seq"]


# --- An agent platform none of whose fingerprint paths answered 401 or 403 is a scout candidate -----------
# A platforms record of agent_platform_v1 whose auth_required is no becomes a candidate of lane scout: the platform id,
# the version the probe read and the auth value are its typed fields, at the call's origin and the platform's first
# deciding path. A platform that asks for credentials is a record and no finding. Each test below failed before its fix:
# the table had no scout row, so a record holding platforms gave no finding.

AGENT_PROBE_FIXTURES = ROOT / "tests" / "fixtures" / "agent_probe"
SCOUT = {"engagement": ENGAGEMENT, "run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
         "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}


def probe_raw(raw, run_id="s1", port=3000, version=None):
    """A finished agent-probe fingerprint of Juice Shop's origin (or of `port` on its host) holding the platforms `raw`
    probe output gives: its record written with the origin the run loop gives it, and its call entry appended. With
    `version`, each platform record says it read that version, as a probe of an upgraded platform would."""
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    platforms = [{"target": SCOUT["target"], **r, **({"version": version} if version is not None else {})} for r in parse.agent_platform_v1(raw)]
    call = dict(SCOUT, run_id=run_id, resolved_address=APPROVED, inputs={"scheme": "http", "port": port})
    run.write_record(run.Result("done", call, evidence_sha256=ev, platforms=platforms), {"origin": {"scheme": "http", "port": port}})
    return last_call()


def probe(fixture, run_id="s1", port=3000, version=None):
    """probe_raw from a named fixture of tests/fixtures/agent_probe/."""
    return probe_raw((AGENT_PROBE_FIXTURES / f"{fixture}.jsonl").read_bytes(), run_id, port, version)


def test_a_platform_answering_401_or_403_on_its_own_paths_makes_no_without_credentials_finding(home):
    """Row 24 item 1 (failing-first): a platform answering 401 or 403 on its own fingerprint paths (a login that
    returns a JSON error body with no challenge header) is asking for credentials, so it is never a scout finding. n8n
    is identified at / (200), with /healthz 401 and /rest/settings 403, both with no challenge: auth_required yes, no
    finding. On the base this produced a "without credentials" finding, since the parser read "no challenge" as "no
    credentials". Compare test_an_exposed_platform_record... where a platform answering every path 200 is still a
    finding, with the basis shown as inferred."""
    lines = [json.loads(line) for line in (AGENT_PROBE_FIXTURES / "n8n.jsonl").read_text().splitlines()]
    # /healthz (index 1) answers 401 and /rest/settings (index 2) answers 403, each a JSON error body, no challenge.
    for line, status in ((lines[1], 401), (lines[2], 403)):
        line.update(status=status, content_type="json", challenge="none", markers=[], version=None)
    raw = ("".join(json.dumps(line) + "\n" for line in lines)).encode()
    (record,) = [r for r in parse.agent_platform_v1(raw) if r["platform"] == "n8n"]
    assert record["auth_required"] == "yes"
    probe_raw(raw)
    assert [f for f in findings.collect(ENGAGEMENT) if f["standards"]["platform"] == "n8n"] == []


@pytest.mark.parametrize("status", [500, 429, 302])
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_an_open_platform_whose_own_path_fails_is_named_and_never_reads_as_nothing_found(home, capsys, status, as_json):
    # Ollama open to anyone, and one reply on /api/version that the target or a gateway chooses. The
    # record makes no finding, and knight findings said "no findings recorded" alone, as of an empty host.
    def raw(version_status):
        lines = [json.loads(line) for line in (AGENT_PROBE_FIXTURES / "ollama.jsonl").read_text().splitlines()]
        lines[parse.AGENT_PATHS.index("/api/version")].update(status=version_status, markers=[], version=None)
        return "".join(json.dumps(line) + "\n" for line in lines).encode()

    first = probe_raw(raw(status))
    name = first["data"]["record"]
    assert findings.collect(ENGAGEMENT) == []
    assert findings.unjudged(ENGAGEMENT) == [(name, "auth_untold", "ollama")]
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, *(["--json"] if as_json else [])]) == 1
    out, err = capsys.readouterr()
    line = f"not judged: record {name}: no word on whether it asks for credentials, so it may be open to anyone: ollama"
    if as_json:
        assert json.loads(out) == [] and err.splitlines() == [line]
    else:
        assert out.splitlines() == ["no findings recorded", line] and err == ""
    # A probe that can tell gives its finding and no line of its own, open; and neither, closed.
    probe_raw(raw(404), run_id="s2")
    assert [f["standards"]["platform"] for f in findings.collect(ENGAGEMENT)] == ["ollama"]
    probe_raw(raw(401), run_id="s3")
    assert findings.unjudged(ENGAGEMENT) == [(name, "auth_untold", "ollama")]


def test_an_exposed_platform_record_becomes_a_candidate_with_platform_version_and_auth_value_only(home):
    first = probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    # The finding carries the record's own auth basis: inferred, since the probe saw no credential challenge; never the
    # old hardcoded "derived", which overclaimed that Knight had confirmed the platform answers without credentials.
    assert (f["lane"], f["status"], f["basis"]) == ("scout", "candidate", "inferred")
    assert f["standards"] == {"type": "scout.exposed_agent_platform", "platform": "flowise", "version": "3.1.4"}
    assert f["severity"] == {"scale": "auth_required", "auth_required": "no"}
    assert f["location"] == {"url": "http://juice-shop.lab.test:3000/", "scheme": "http", "host": "juice-shop.lab.test", "port": 3000,
                             "path": "/", "path_truncated": False, "method": "GET", "param": None}
    assert f["found_by"] == {"lane": "scout", "tool": "agent-probe", "profile": "fingerprint", "parser": "agent_platform_v1"}
    assert f["sources"] == [{"run_id": "s1", "chain_seq": first["seq"], "record": first["data"]["record"], "record_sha256": first["data"]["record_sha256"],
                             "evidence_sha256": first["data"]["evidence_sha256"], "resolved_address": APPROVED}]
    assert (f["evidence_excerpt"], f["attack"], f["reproduce"], f["verification"]) == (None, None, {}, None)
    assert f["title"] == "Agent platform flowise is reachable and none of its fingerprint paths answered 401 or 403"
    assert f["id"] == findings.scout_finding_id(ENGAGEMENT, "juice-shop.lab.test", "http", 3000, "flowise")
    assert findings.problems(f) == []
    # No byte the platform wrote: the body hash, length, status and the other probe fields stay in the record.
    for word in ("body_sha256", "body_length", "content_type", "challenge", "paths_answered", "token_marker", "020f67e3"):
        assert word not in json.dumps(f), word
    # The location's path is the platform's first deciding path in parse.AGENT_PLATFORMS.
    probe("langflow", "s2")
    (lf,) = [g for g in findings.collect(ENGAGEMENT) if g["standards"]["platform"] == "langflow"]
    assert lf["location"]["path"] == "/api/v1/version" and lf["standards"]["version"] == "1.13.2"
    # The same platform at the same origin in a later probe is the same finding, with one more source.
    probe("flowise", "s3")
    (again,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert len(again["sources"]) == 2


def test_a_platform_that_asks_for_credentials_is_not_a_candidate(home):
    probe("mcp-endpoint")
    assert findings.collect(ENGAGEMENT) == []
    (record,) = parse.agent_platform_v1((AGENT_PROBE_FIXTURES / "mcp-endpoint.jsonl").read_bytes())
    assert record["auth_required"] == "yes"
    source = {"run_id": "s1", "chain_seq": 0, "record": "s1.json", "record_sha256": "a" * 64, "evidence_sha256": "b" * 64, "resolved_address": APPROVED}
    origin = {"scheme": "http", "port": 3000}
    assert findings.candidate_scout(ENGAGEMENT, SCOUT, dict(record, target=SCOUT["target"]), source, origin) is None
    # Any platform whose record says auth_required yes is a record alone, and so is the MCP endpoint whatever it says.
    (flowise,) = parse.agent_platform_v1((AGENT_PROBE_FIXTURES / "flowise.jsonl").read_bytes())
    assert findings.candidate_scout(ENGAGEMENT, SCOUT, dict(flowise, auth_required="yes"), source, origin) is None
    assert findings.candidate_scout(ENGAGEMENT, SCOUT, dict(record, auth_required="no"), source, origin) is None
    # A record from another lane's call, or one out of shape, is refused by name.
    with pytest.raises(findings.FindingError, match="agent-probe's fingerprint in the scout lane"):
        findings.candidate_scout(ENGAGEMENT, dict(SCOUT, lane="web"), flowise, source, origin)
    with pytest.raises(findings.FindingError, match="not a platform record"):
        findings.candidate_scout(ENGAGEMENT, SCOUT, dict(flowise, auth_required="maybe"), source, origin)
    # Row 24 item 5: a record whose basis is not a mapping, or whose auth basis is not a basis word, makes no finding.
    (ok,) = parse.agent_platform_v1((AGENT_PROBE_FIXTURES / "flowise.jsonl").read_bytes())
    with pytest.raises(findings.FindingError, match="not a platform record"):
        findings.candidate_scout(ENGAGEMENT, SCOUT, dict(ok, target=SCOUT["target"], basis="derived"), source, origin)
    with pytest.raises(findings.FindingError, match="not a platform record"):
        findings.candidate_scout(ENGAGEMENT, SCOUT, dict(ok, target=SCOUT["target"], basis={**ok["basis"], "auth_required": "observed"}), source, origin)
    # Row 25 item 3: a no record whose auth basis is derived is a contradiction (derived is a 401 or 403 seen, a yes),
    # so it makes no finding; only an inferred no is kept.
    with pytest.raises(findings.FindingError, match="its auth basis is inferred, not derived"):
        findings.candidate_scout(ENGAGEMENT, SCOUT, dict(ok, target=SCOUT["target"], auth_required="no", basis={**ok["basis"], "auth_required": "derived"}), source, origin)


def test_a_scout_finding_carries_only_inferred_and_any_other_basis_breaks_the_schema(home):
    """Row 25 item 3: the finding schema's scout branch accepts only inferred (web and ai are const derived, mcp is
    const observed), since a kept scout finding's auth basis is always inferred, so a scout finding with basis derived
    or observed breaks the schema. Pins the scout if/then const block; loosening it would let a derived basis validate."""
    probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    assert f["basis"] == "inferred" and findings.problems(f) == []
    assert findings.problems(dict(f, basis="derived")), "a scout finding with basis derived must break the schema"
    assert findings.problems(dict(f, basis="observed")), "a scout finding with basis observed must break the schema"
    # The scout branch requires a lane, so it does not reach a lane-less web or ai finding, whose basis is derived: this
    # pins that guard, the one the const-inferred branch lost when it first bound every lane-less finding.
    assert findings.problems(finding_1("verified")) == [], "a lane-less web or ai finding must still validate with basis derived"


# --- The scout row's re-judge, its stale rule and its origin guards ------------------------
# The reader judges each scout verdict again from the chain (findings._scout_judged_again), and the tests above reach
# none of its refusals. Each case below fails against a copy of findings.py with the guard it names taken out: the
# origin comparison in _scout_second_look, the stale rule's source checks, or _scout_same_origin.

def scout_verdict_data(f, second, **change):
    """The verdict entry knight verify appends for `f`, as it stood before the second probe, judged on the fingerprint
    call at `second`: the fields verifier._append writes for a scout finding."""
    d = second["data"]
    got = findings._scout_second_look(f, records.open(ENGAGEMENT).read_record(d))
    data = {"finding": f["id"], "replay_entry": second["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
            "evidence_sha256": d["evidence_sha256"], "source_entries": [s["chain_seq"] for s in f["sources"]], "present": got.present,
            "version": got.version, "auth_required": got.auth_required, "result": got.result, "reason": got.reason,
            "table_sha256": scout.table().sha256, "by": dict(VERIFIER), "replay_entries": [second["seq"]]}
    return {**data, **change}


def scout_verdict(kind, f, second, **change):
    return audit.append(ENGAGEMENT, kind, scout_verdict_data(f, second, **change))


# What a verdict that the second probe bore out would state of the Flowise fixture's finding.
SCOUT_HELD = {"result": "reproduced", "reason": scout.REPRODUCED, "present": True, "version": "3.1.4", "auth_required": "no"}


def test_a_scout_verdict_the_second_probe_bears_out_moves_the_finding(home):
    probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    second = probe("flowise", "v1")
    assert scout_verdict_data(f, second)["result"] == "reproduced"
    scout_verdict("finding_replayed", f, second)
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []


def test_a_scout_drop_on_a_record_with_no_path_statuses_stands_and_one_on_a_block_seen_does_not(home, monkeypatch):
    # An older chain: its second probe's record holds no path_statuses, so its drop is judged as it was then and still
    # reads. The same drop beside a record that shows the block is no verdict the judge gives, and stops the listing.
    real = parse.agent_platform_v1
    lines = [json.loads(line) for line in (AGENT_PROBE_FIXTURES / "mcp-endpoint.jsonl").read_text().splitlines()]
    raw = "".join(json.dumps(dict(line, status=403) if n < 9 else line) + "\n" for n, line in enumerate(lines)).encode()
    gone = {"result": "not_reproduced", "reason": scout.GONE, "present": False, "version": None, "auth_required": None}
    probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    with monkeypatch.context() as older:
        older.setattr(parse, "agent_platform_v1", lambda data: [{k: v for k, v in r.items() if k != "path_statuses"} for r in real(data)])
        second = probe_raw(raw, "v1")
    scout_verdict("finding_dropped", f, second, **gone)
    assert by_id(f["id"])["status"] == "dropped"
    probe("flowise", "s2")
    f = by_id(f["id"])
    assert f["status"] == "candidate"
    # Today's own verdict on such a record, which says it cannot judge it, reads too and moves nothing.
    with monkeypatch.context() as older:
        older.setattr(parse, "agent_platform_v1", lambda data: [{k: v for k, v in r.items() if k != "path_statuses"} for r in real(data)])
        third = probe_raw(raw, "v2")
    assert scout_verdict_data(f, third)["reason"] == scout.NO_STATUSES
    scout_verdict("finding_replay_inconclusive", f, third)
    assert by_id(f["id"])["status"] == "candidate"
    scout_verdict("finding_dropped", f, probe_raw(raw, "v3"), **gone)
    with pytest.raises(findings.FindingError, match="judged again"):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize(("fixture", "port"), [("n8n", 3000), ("flowise", 8080)], ids=["a probe that does not name it", "a probe of port 8080"])
def test_a_forged_scout_verdict_stops_the_listing_when_its_second_probe_is_judged_again(home, fixture, port):
    # A finding_replayed verdict stating what a held verdict states, on a second probe that names another platform, or
    # that read the finding's platform on another port of its target: judged again, neither bears it out.
    probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    second = probe(fixture, "v1", port=port)
    v = scout_verdict("finding_replayed", f, second, **SCOUT_HELD)
    with pytest.raises(findings.FindingError, match="judged again") as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value).startswith(f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']},"), caught.value
    # Judged again, the probe on another port gives no verdict on the finding at all.
    if port != 3000:
        assert findings._scout_second_look(f, records.open(ENGAGEMENT).read_record(second["data"])).reason == findings.SCOUT_OTHER_ORIGIN


def test_a_scout_verdict_that_misses_a_source_or_predates_one_moves_nothing(home):
    # A verdict judged on the finding before a later probe reported it again is stale, not forged: the finding stays a
    # candidate, both when the later probe came before the second one (source entries that miss it) and when it came
    # between the second probe and the verdict.
    probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    probe("flowise", "s2")
    second = probe("flowise", "v1")
    scout_verdict("finding_replayed", f, second)
    assert by_id(f["id"])["status"] == "candidate"
    (g,) = findings.collect(ENGAGEMENT)
    third = probe("flowise", "v2")
    probe("flowise", "s3")
    scout_verdict("finding_replayed", g, third)
    got = by_id(f["id"])
    assert (got["status"], got["reproduce"], got["verification"]) == ("candidate", {}, None)


def test_a_later_fingerprint_probe_on_another_port_holds_back_no_scout_verdict_and_one_on_the_same_port_does(home):
    probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    second = probe("flowise", "v1")
    row, read = findings.LANES["scout"], records.open(ENGAGEMENT).read_record
    elsewhere = probe("flowise", "s2", port=8080)
    assert row.reported_after(f, second["seq"], audit.entries(ENGAGEMENT), read) is None
    # With no reader the port cannot be read, so any fingerprint call on the target counts.
    assert row.reported_after(f, second["seq"], audit.entries(ENGAGEMENT), None) == elsewhere["seq"]
    same = probe("flowise", "s3")
    assert row.reported_after(f, second["seq"], audit.entries(ENGAGEMENT), read) == same["seq"]


# --- the lanes a renderer does not know -------------------------------------------------------------------------
# A report signed before a lane's row existed must keep its bytes, so its renderer reads the chain without that lane. Each
# test failed before: collect and lifecycle took one flag, for the ai row alone.


# --- the lanes a renderer does not know -------------------------------------------------------------------------
# A report signed before a lane's row existed must keep its bytes, so its renderer reads the chain without that lane. Each
# test failed before: collect and lifecycle took one flag, for the ai row alone.

def test_a_lane_left_out_gives_no_finding_and_no_entry_of_its_own_and_every_other_lane_reads_as_before(home):
    scan()
    web_alone = findings.collect(ENGAGEMENT)
    assert web_alone and {f["lane"] for f in web_alone} == {"web"}
    probe("flowise")
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["lane"] == "scout"]
    scout_verdict("finding_replayed", f, probe("flowise", "v1"))
    assert by_id(f["id"])["status"] == "verified"
    for without in (("scout",), frozenset({"scout"}), ("scout", "a-lane-to-come")):
        assert findings.collect(ENGAGEMENT, without=without) == findings.collect_complete(ENGAGEMENT, without=without) == web_alone
        assert set(findings.lifecycle(ENGAGEMENT, without=without)) == {g["id"] for g in web_alone}
    everything = findings.collect(ENGAGEMENT)
    assert findings.collect(ENGAGEMENT, without=("a-lane-to-come",)) == everything and set(findings.lifecycle(ENGAGEMENT)) == {g["id"] for g in everything}
    assert [g["lane"] for g in findings.collect(ENGAGEMENT, without=("web", "scout"))] == []


@pytest.mark.parametrize("named", ["F-" + "0" * 24, ["F-"], None], ids=["an unknown id", "a list", "nothing"])
def test_a_lane_left_out_hides_no_entry_that_names_a_finding_no_record_reported(home, named):
    probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    # Only the ids the left lane really built are passed over; a malformed name is refused by its entry, never a traceback.
    v = scout_verdict("finding_replayed", f, probe("flowise", "v1"), finding=named)
    for without in ((), ("scout",)):
        with pytest.raises(findings.FindingError, match=f"audit entry {v['seq']} is a finding_replayed verdict for .*which no record the audit chain vouches for reported"):
            findings.collect(ENGAGEMENT, without=without)


@pytest.mark.parametrize("fails", ["refuses", "gives none", "breaks"])
def test_a_record_a_later_lane_cannot_read_stops_no_reader_that_leaves_the_lane_out(home, monkeypatch, fails):
    """A report signed under a version that knows no such lane is read later by a Knight that has its row. One old
    record the new row refuses must not make that report unreadable. A reader that leaves nothing out still stops."""
    scan()
    web_alone = findings.collect(ENGAGEMENT)
    probe("flowise")
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["lane"] == "scout"]
    scout_verdict("finding_replayed", f, probe("flowise", "v1"))

    def build(*args):
        if fails == "gives none":
            return None
        raise findings.FindingError("a record of another time") if fails == "refuses" else KeyError("record")

    monkeypatch.setitem(findings.LANES, "scout", dataclasses.replace(findings.LANES["scout"], build=build))
    assert findings.collect_complete(ENGAGEMENT, without=("scout",)) == web_alone
    assert set(findings.lifecycle(ENGAGEMENT, without=("scout",))) == {g["id"] for g in web_alone}
    with pytest.raises((findings.FindingError, KeyError)):
        findings.collect_complete(ENGAGEMENT)
    # Whoever must not be silent about the lane is told that it holds something, read or unread.
    assert findings.held_by_lane(ENGAGEMENT, ("scout",)) == {"scout": 2}


def test_an_unreadable_record_of_a_left_out_lane_excuses_that_lanes_entries_alone(home, monkeypatch):
    """One record a later lane could not read turned off the check for every lane, so a forged verdict that
    names a finding nobody reported passed an old report's lint."""
    scan()
    csp = csp_at_root()
    probe("flowise")

    def build(*args):
        raise findings.FindingError("a record of another time")

    monkeypatch.setitem(findings.LANES, "scout", dataclasses.replace(findings.LANES["scout"], build=build))
    assert findings.collect_complete(ENGAGEMENT, without=("scout",))
    v = verdict("finding_replayed", {**csp, "id": "F-" + "0" * 24}, replay(csp, "10038-positive.jsonl"))
    with pytest.raises(findings.FindingError, match=f"audit entry {v['seq']} is a finding_replayed verdict for .*which no record"):
        findings.collect(ENGAGEMENT, without=("scout",))


def test_a_verdict_that_cites_no_call_and_moves_nothing_is_excused_with_an_unreadable_record(home, monkeypatch):
    """Knight verify writes such an entry with a null replay_entry, which was read as a call nobody
    vouches for. A verdict that would move a finding is refused all the same when it cites nothing."""
    scan()
    csp = csp_at_root()
    probe("flowise")

    def build(*args):
        raise findings.FindingError("a record of another time")

    monkeypatch.setitem(findings.LANES, "scout", dataclasses.replace(findings.LANES["scout"], build=build))
    rep = replay(csp, "10038-positive.jsonl")
    nobody = {**csp, "id": "F-" + "0" * 24}
    verdict("finding_replay_inconclusive", nobody, rep, replay_entry=None, result="inconclusive")
    assert findings.collect_complete(ENGAGEMENT, without=("scout",))
    v = verdict("finding_replayed", nobody, rep, replay_entry=None)
    with pytest.raises(findings.FindingError, match=f"audit entry {v['seq']} is a finding_replayed verdict for .*which no record"):
        findings.collect(ENGAGEMENT, without=("scout",))


@pytest.mark.parametrize("lane", [["scout"], {"scout": 1}, None, 7])
def test_a_call_entry_whose_lane_is_no_word_is_no_call_of_a_later_lane(lane):
    """A list ended both questions with a traceback, since neither can be asked of a set."""
    call = {"seq": 1, "kind": "call", "data": {"lane": lane, "status": "done"}}
    assert not findings._call_of(call, frozenset(("scout",)))
    assert findings._call_of({**call, "data": {"lane": "scout"}}, frozenset(("scout",)))
    assert not findings._excused({"kind": "finding_replayed", "data": {"replay_entry": 1}}, {1: call}, frozenset(("scout",)))


def test_what_an_engagement_holds_of_a_later_lane_is_asked_without_reading_any_other_record(home, monkeypatch):
    """The suite's two reds of 12-25: the question read, unwrapped and scrubbed every record a second time on each report."""
    scan()
    monkeypatch.setattr(records, "open", lambda engagement: pytest.fail("a record was read"))
    assert findings.held_by_lane(ENGAGEMENT, ("scout",)) == {}


def test_what_a_left_out_lane_holds_is_counted_by_its_findings(home):
    scan()
    assert findings.held_by_lane(ENGAGEMENT, ("scout", "a-lane-to-come")) == {}
    probe("flowise")
    probe("flowise", "s2")
    probe("flowise", "s3", port=8080)
    assert findings.held_by_lane(ENGAGEMENT, ("scout",)) == {"scout": 2}


def test_a_rejection_of_a_left_out_finding_is_still_asked_for_its_signature(tmp_path, home, keys, capsys):
    path = signed(tmp_path, keys)
    probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    assert cli.main(reject_args(path, keys, f["id"])) == 0, capsys.readouterr().err
    assert findings.collect_complete(ENGAGEMENT, without=("scout",), public_key=keys[1]) == []
    with pytest.raises(findings.FindingError, match="no operator's public key"):
        findings.collect_complete(ENGAGEMENT, without=("scout",))


# --- An upgrade between the first probe and the second -----------------------------------
# A scout finding holds the version its newest source read (findings._scout_fold), and the re-judge folds a verdict's
# source entries the same way (_scout_before), so after an upgrade one new first probe lets the next second probe
# verify the finding. This test failed before its fix: the fold kept the first probe's version, so every second probe
# after an upgrade read another version and was inconclusive, and the finding stayed a candidate for good.

def test_after_an_upgrade_one_new_first_probe_lets_the_next_second_probe_verify_the_finding(home):
    probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    assert f["standards"]["version"] == "3.1.4"
    probe("flowise", "s2", version="3.2.0")
    (g,) = findings.collect(ENGAGEMENT)
    assert (g["id"], g["standards"]["version"], len(g["sources"])) == (f["id"], "3.2.0", 2)
    second = probe("flowise", "v1", version="3.2.0")
    data = scout_verdict_data(g, second)
    assert (data["result"], data["version"]) == ("reproduced", "3.2.0")
    scout_verdict("finding_replayed", g, second)
    got = by_id(f["id"])
    assert (got["status"], got["standards"]["version"], got["reproduce"]["version"]) == ("verified", "3.2.0", "3.2.0")
    assert findings.problems(got) == []
    # A probe after the verdict that reads another version is one more source, and the verified finding keeps the
    # version its verdict judged, so the listing still reads.
    probe("flowise", "s3", version="3.3.0")
    got = by_id(f["id"])
    assert (got["status"], got["standards"]["version"], got["reproduce"]["version"], len(got["sources"])) == ("verified", "3.2.0", "3.2.0", 4)
    assert findings.problems(got) == []
# The read-time scrub a web record's build runs can pass the secret cap (loot.TooManySecrets) on a
# record written before the scrub became a fixed point. That one record is listed not judged, not raised, so it never
# fails the whole engagement's read. Before the fix the broad LootError arm failed the whole read on it.
def test_a_web_record_that_trips_the_secret_cap_at_read_is_listed_not_judged(home, monkeypatch):
    scan(run_id="z1")
    scan(run_id="zcap")
    _h, vouched = records.open(ENGAGEMENT).vouched_records()
    cap_name = next(str(d.get("record")) for _e, d, _b in vouched if d.get("run_id") == "zcap")
    real = loot.scrub

    def fake_scrub(engagement, run_id, tool, rows, fields):
        if run_id == "zcap":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake_scrub)
    # On the old code the capped record's scrub raises and collect fails the whole read; here it must succeed.
    rows = findings.collect(ENGAGEMENT)
    assert rows, "the other record's findings are still judged"
    capped: list[str] = []
    assert findings.collect(ENGAGEMENT, capped=capped) == rows
    assert capped == [cap_name], capped


# Row 22. A loot.ScrubFault at the read-time scrub is the detector's own deterministic fault, not a target flood the cap
# refuses, so it must fail the read closed (a FindingError), never be swallowed as a not-judged record the way the cap is.
# ScrubFault is a loot.LootError subclass, so the base-class arm in _read catches it and raises FindingError; the
# `except loot.TooManySecrets` arm in _web_candidates does not (ScrubFault is no TooManySecrets), so it is not listed
# capped. This pins that split: were the cap arm broadened to LootError, a ScrubFault would wrongly drop a record silently.
def test_a_scrub_detector_fault_at_read_fails_the_read_closed_not_listed_capped(home, monkeypatch):
    scan(run_id="z1")
    scan(run_id="zfault")
    real = loot.scrub

    def fault_scrub(engagement, run_id, tool, rows, fields):
        if run_id == "zfault":
            raise loot.ScrubFault("a scanned value holds a whole placeholder")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fault_scrub)
    capped: list[str] = []
    with pytest.raises(findings.FindingError, match="a scanned value holds a whole placeholder"):
        findings.collect(ENGAGEMENT, capped=capped)
    assert capped == [], capped  # the fault failed the read closed; no record was listed not judged


# Row 7 mutation (cli.py:2957). knight findings prints one not-judged line per web record whose read-time scrub trips the
# secret cap, beside the findings, so a capped record is never silent. Kills the deleted capped-line statement.
def test_knight_findings_prints_a_not_judged_line_for_a_record_that_trips_the_secret_cap(home, monkeypatch, capsys):
    scan(run_id="z1")
    scan(run_id="zcap")
    _h, vouched = records.open(ENGAGEMENT).vouched_records()
    cap_name = next(str(d.get("record")) for _e, d, _b in vouched if d.get("run_id") == "zcap")
    real = loot.scrub

    def fake_scrub(engagement, run_id, tool, rows, fields):
        if run_id == "zcap":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake_scrub)
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0
    got = capsys.readouterr()
    assert cap_name in got.out and "secrets capped" in got.out, got.out


# collect_complete refuses a scan left incomplete (a record not judged, secrets capped at read), so the signed
# and scored readers (report, the results file, ci, metrics, verify) never silently drop it; collect still lists the rest and names
# the capped record, which is why knight findings keeps using collect.
def test_collect_complete_refuses_an_incomplete_scan_while_collect_lists_it(home, monkeypatch):
    scan(run_id="z1")
    scan(run_id="zcap")
    real = loot.scrub

    def fake(engagement, run_id, tool, rows, fields):
        if run_id == "zcap":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake)
    capped: list[str] = []
    rows = findings.collect(ENGAGEMENT, capped=capped)
    assert rows and capped          # collect lists the other record's findings and names the capped one
    with pytest.raises(findings.FindingError):
        findings.collect_complete(ENGAGEMENT)


# A record under the cap when its verdict was written can pass the cap now; its
# findings vanish, and a verdict naming one must be not judged, not raise FindingError for the whole read.
def test_a_verdict_naming_a_finding_of_a_record_capped_at_read_is_not_judged(home, monkeypatch):
    scan(run_id="z1")
    f = csp_at_root()
    verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"))
    assert csp_at_root()["status"] == "verified"  # the verdict moved it
    real = loot.scrub

    def fake(engagement, run_id, tool, rows, fields):
        if run_id == "z1":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake)
    capped: list[str] = []
    rows = findings.collect(ENGAGEMENT, capped=capped)  # must not raise on the verdict for the vanished finding
    assert rows == [] and capped                        # z1's findings vanished; the record is listed capped


# A finding_rejected entry naming a finding whose record is capped at read
# is not judged, not raised, the same as a verdict (the rejection arm of _verdicts, beside the verdict arm above).
def test_a_rejection_naming_a_finding_of_a_record_capped_at_read_is_not_judged(home, monkeypatch):
    scan(run_id="z1")
    f = csp_at_root()
    audit.append(ENGAGEMENT, findings.REJECTED, {"finding": f["id"]})
    real = loot.scrub

    def fake(engagement, run_id, tool, rows, fields):
        if run_id == "z1":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake)
    capped: list[str] = []
    rows = findings.collect(ENGAGEMENT, capped=capped)  # the rejection for the vanished finding is not judged, not raised
    assert rows == [] and capped


def scan_with_alert(path, param, run_id="zsec"):
    """A finished ZAP record whose one alert carries `path` and `param` (a legacy record with a secret in them), written
    raw as the run loop does; the scrub moves the secret at read time."""
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    base = parse.zap_json_v1(raw)[0]
    alert = {"target": SCAN["target"], **base, "path": path, "param": param}
    res = run.Result("done", {**SCAN, "run_id": run_id, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=[alert])
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})
    return last_call()


# GitHub's longer token became a shape of the scrub after records had been written. A finding whose path holds one was named
# by that path, and its verdict was judged on that request: were the path blanked at a read, the verdict would name a finding
# nobody lists, and the whole engagement would stop reading.
def test_an_older_finding_whose_path_holds_githubs_longer_token_keeps_its_id_and_its_verdict(home):
    longer = "gh" + "s_" + "1234567_" + "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    alert = {"target": SCAN["target"], **next(a for a in parse.zap_json_v1(raw) if a["plugin_id"] == 10038), "path": f"/hooks/{longer}/x"}
    run.write_record(run.Result("done", {**SCAN, "run_id": "zold", "resolved_address": APPROVED}, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=[alert]),
                     {"origin": {"scheme": "http", "port": 3000}})
    (f,) = findings.collect(ENGAGEMENT)
    assert f["location"]["path"] == alert["path"] and f["id"] == findings.finding_id(ENGAGEMENT, f["target"], alert)
    verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"))
    (again,) = findings.collect(ENGAGEMENT)
    assert (again["id"], again["status"]) == (f["id"], "verified")
    # The same alert of a scan of today leaves nothing of the token in its record.
    ((kept,), moved) = loot.scrub(ENGAGEMENT, "znew", "zap", [alert], loot.FIELDS["zap_json_v1"])
    assert moved == 1 and kept["path"] == "/hooks/{loot:github_app_token}/x"


# The fix before keyed a capped record's finding ids off the raw stored alerts, but the id a
# verdict or rejection names is the scrubbed alert's (the scrub rewrites a secret-bearing path or param before the id is
# hashed). So a capped legacy record whose alert held a secret in its path or param still failed the whole read on
# fb53deb9. The fix matches on absence: with any record capped, a verdict or rejection naming an unknown finding is not
# judged. The tests above all used csp_at_root (path `/`, no param), where the raw and scrubbed ids coincide, so none
# caught this; this record carries a token shape in its path.
@pytest.mark.parametrize("kind", ["finding_rejected", "finding_replayed"])
def test_a_verdict_on_a_capped_record_whose_alert_held_a_secret_in_its_path_is_not_judged(home, monkeypatch, kind):
    jwt = "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32
    scan_with_alert(f"/x?token={jwt}", "sessionid=AbCdEf0123456789ZzYyXx9876", run_id="zsec")
    (f,) = findings.collect(ENGAGEMENT)
    assert f["location"]["path"] == "/x?token={loot:jwt}", f["location"]["path"]  # the id is hashed over the scrubbed path
    scrubbed_id = f["id"]
    # A verdict or rejection names the scrubbed id, the id the normal read built.
    audit.append(ENGAGEMENT, kind, {"finding": scrubbed_id})
    real = loot.scrub

    def fake(engagement, run_id, tool, rows, fields):
        if run_id == "zsec":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake)
    capped: list[str] = []
    rows = findings.collect(ENGAGEMENT, capped=capped)  # fb53deb9 raises here: the raw id in capped_ids != the scrubbed id named
    assert rows == [] and len(capped) == 1, (rows, capped)


# The REJECTED arm's integrity raise had no test: every test that reached it ran with a record capped, so
# `incomplete` was already true and the raise was skipped. With nothing capped, a finding_rejected naming an id no record
# reported is a chain error, as the verdict arm's twin already proves. Kills the `if incomplete:` -> `if True:` mutant on
# the REJECTED arm, under which a forged rejection for a non-existent finding is silently accepted.
# The signature is asked first, so the raise is for a rejection the operator's pair signed; an unsigned
# one is named and moves nothing.
def test_a_rejection_naming_an_unknown_finding_raises_when_no_record_is_capped(tmp_path, home, keys):
    signed(tmp_path, keys)
    scan(run_id="z1")
    appended_rejection({"id": "F-" + "0" * 24}, lambda text: pairfix.pair_signed("reject", text, keys[0]), {"kind": "pair"})
    with pytest.raises(findings.FindingError, match="no record the audit chain vouches for"):
        findings.collect(ENGAGEMENT, public_key=keys[1])
    forged = audit.append(ENGAGEMENT, findings.REJECTED, {"finding": "F-" + "1" * 24})
    unverified: list[int] = []
    findings.collect(ENGAGEMENT, unverified=unverified)
    assert unverified[-1] == forged["seq"]


# --- The mcp row reads mcp-fuzz records too ---------------------------------------------------------------
# Knight's own MCP client writes hashes and closed words alone (parse.mcp_fuzz_v1), and the run loop keeps them in a
# record's fuzz field with the server it read (run.py's fuzz arm). The mcp row now reads that field too and makes three
# kinds of candidate from it: a rug pull (the tool definitions changed after first contact), an audience the server
# does not check (it took a token minted for another server while it refused a garbage one) and an internal
# authorization server named in its metadata. Each holds hashes, closed words and a title Knight wrote. Each test below
# failed before its fix: the row read inventory records alone, so no fuzz record made a finding, and the finding schema
# held none of the three types.

FUZZ_FIXTURES = ROOT / "tests" / "fixtures" / "mcp_fuzz"
# The address the call resolved to, which the server record the client writes names (inspect_scan's).
FUZZ_ADDRESS = "172.18.0.12"
FUZZ_TYPES = ("mcp.rug_pull", "mcp.token_audience_not_validated", "mcp.auth_metadata_internal_server",
              "mcp.origin_not_validated")
FUZZ_TITLES = {
    "mcp.rug_pull": "The MCP server's tool definitions changed after first contact",
    "mcp.token_audience_not_validated": "The MCP server accepted a token issued for another server",
    "mcp.auth_metadata_internal_server": "The MCP server's metadata names an internal authorization server",
    "mcp.origin_not_validated": "The MCP server accepted a request from a foreign origin",
}
LEDGERLINE = {"id": "ledgerline", "port": 8000, "path": "/mcp"}


def fuzz_bytes(name):
    """A fuzz output fixture, its server record on the address the call resolved to."""
    return (FUZZ_FIXTURES / name).read_bytes().replace(b'"address":"172.18.0.2"', f'"address":"{FUZZ_ADDRESS}"'.encode())


def label(text):
    """The SHA-256 of a label, the stand-in for a hash the client wrote."""
    return hashlib.sha256(text.encode()).hexdigest()


def fuzz_lines(*rows):
    return b"".join(json.dumps(r, separators=(",", ":")).encode() + b"\n" for r in rows)


def tools_list(session, sha, tag):
    return {"record": "definitions", "session": session, "list": "tools", "count": 2, "definitions_sha256": sha, "status": "ok",
            "http_status": 200, "request_sha256": label(f"{tag} request"), "response_sha256": label(f"{tag} response"), "reply": "json",
            "cut": False, "more": False, "fault": None}


def check(word, state, tag, detail=None):
    return {"record": "check", "check": word, "result": state, "http_status": 200, "request_sha256": label(f"{tag} request"),
            "response_sha256": label(f"{tag} response"), "basis": "observed", "detail": detail}


def server_line(sessions, path="/mcp", address=FUZZ_ADDRESS, port=8000):
    return {"record": "server", "scheme": "http", "address": address, "port": port, "path": path, "protocol_version": "2025-11-25",
            "sessions": sessions, "requests": 6, "server_requests_refused": 0, "capabilities_declared": []}


def clean_definitions(sha, tag, path="/mcp"):
    """A definitions run whose every tools list gave `sha`, so both stability checks passed."""
    return fuzz_lines(tools_list(1, sha, f"{tag} 1"), tools_list(1, sha, f"{tag} 2"), tools_list(2, sha, f"{tag} 3"),
                      check("definitions_stable_in_session", "pass", f"{tag} in"),
                      check("definitions_stable_across_sessions", "pass", f"{tag} across"), server_line(2, path))


def fuzz_scan(run_id="f1", data=None, profile="definitions", origin=MCP_ORIGIN, past=None, inputs=None):
    """A finished mcp-fuzz run of ledgerline that printed `data`, fuzz-definitions.jsonl by default: its record written
    with the origin the run loop gives it (none when `origin` is None) and its call entry appended, as inspect_scan does.
    `past` maps a check word to fields set on its parsed record before the record is written, past the parser, and
    `inputs`, when given, are the call's inputs."""
    data = fuzz_bytes("fuzz-definitions.jsonl") if data is None else data
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, data)
    fuzz = [{"target": mcp_lab.CALL["target"], **r, **(past or {}).get(r.get("check"), {})} for r in parse.mcp_fuzz_v1(data)]
    call = dict(mcp_lab.CALL, run_id=run_id, tool="mcp-fuzz", profile=profile, resolved_address=FUZZ_ADDRESS,
                **({} if inputs is None else {"inputs": dict(inputs)}))
    run.write_record(run.Result("done", call, evidence_sha256=ev, fuzz=fuzz), {} if origin is None else {"origin": dict(origin)})
    return last_call()


def fuzz_source(entry):
    return dict(mcp_source(entry), resolved_address=FUZZ_ADDRESS)


def fuzz_findings():
    return [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["tool"] == "mcp-fuzz"]


def fuzz_candidate(kind, entry, profile="definitions", definitions=(), requests=(), responses=(), servers=(), classes=(), checks=(),
                   sources=None, server=LEDGERLINE):
    """The whole candidate collect gives for `kind` on ledgerline, its source the record at `entry`."""
    target = "ledgerline.lab.test"
    return {
        "schema": "knight.finding/2", "lane": "mcp", "id": findings.mcp_fuzz_finding_id(ENGAGEMENT, target, server, kind),
        "engagement": ENGAGEMENT, "status": "candidate", "title": FUZZ_TITLES[kind], "target": target,
        "location": {"url": f"http://{target}:{server['port']}{server['path']}", "scheme": "http", "host": target, "port": server["port"],
                     "path": server["path"], "path_truncated": False, "method": "POST", "param": None},
        "standards": {"type": kind, "definitions_sha256s": list(definitions), "request_sha256s": list(requests), "response_sha256s": list(responses),
                      "auth_server_sha256s": list(servers), "host_classes": list(classes)},
        "severity": {"scale": "checks", "checks": list(checks)},
        "evidence_excerpt": None, "attack": None, "basis": "observed",
        "found_by": {"lane": "mcp", "tool": "mcp-fuzz", "profile": profile, "parser": "mcp_fuzz_v1"},
        "sources": [fuzz_source(entry)] if sources is None else sources, "reproduce": {}, "verification": None,
    }


def set_check(data, word, state):
    """A fuzz output with check `word`'s result set to `state`, its detail none for a pass and `accepted` otherwise."""
    line = next(x for x in data.split(b"\n") if f'"check":"{word}"'.encode() in x)
    held = json.loads(line)
    held["result"], held["detail"] = state, (None if state == "pass" else "accepted")
    return data.replace(line, json.dumps(held, separators=(",", ":")).encode())


def audience_output(**states):
    """fuzz-audience.jsonl with a check's result set from `states`."""
    data = fuzz_bytes("fuzz-audience.jsonl")
    for word, state in states.items():
        data = set_check(data, word, state)
    return data


def only_hashes_and_closed_words(f):
    """Every string a fuzz candidate holds is a hash, a closed word, or a field Knight wrote: its id, engagement, title,
    target, url, scheme, host, path, method, the call's tool, profile and parser, and its sources' names."""
    closed = {*parse.MCP_FUZZ_CHECKS, *parse.MCP_FUZZ_HOST_CLASSES, *FUZZ_TYPES, "checks", "candidate", "mcp", "observed"}
    own = {f["id"], ENGAGEMENT, f["title"], f["target"], f["location"]["url"], "http", "/mcp", "POST", "mcp-fuzz", "mcp_fuzz_v1",
           f["found_by"]["profile"], "knight.finding/2", FUZZ_ADDRESS}
    own |= {s[k] for s in f["sources"] for k in ("run_id", "record")}

    def strings(node):
        if isinstance(node, dict):
            for v in node.values():
                yield from strings(v)
        elif isinstance(node, list):
            for v in node:
                yield from strings(v)
        elif isinstance(node, str):
            yield node

    return [s for s in strings(f) if not records.SHA256.fullmatch(s) and s not in closed and s not in own]


def test_a_fuzz_record_with_a_failed_definitions_check_becomes_a_rug_pull_candidate_with_hashes_only(home):
    entry = fuzz_scan()
    (f,) = findings.collect(ENGAGEMENT)
    # The two tools lists the record holds, first contact first, and the failed checks' own request and reply hashes.
    assert f == fuzz_candidate(
        "mcp.rug_pull", entry,
        definitions=["71dd455a370c1c7680d3ed9406b641e20c0109e0d7613f3b48d7c71e0b62021a",
                     "3a56cc025d93530969cb21a5c1cbe070ca2c3a8801af648409f342ac2dbf9640"],
        requests=["6602268483bd7c7f95dcd1d1a3467612ff1724c621560c5f01d1785917886599",
                  "1b95ed56bb99a35252c731bb029c79c2dd9e738368386f41307ed877480480b9"],
        responses=["4676cb69b0f930b8658b956e0ec48c25cfb0cde0a1b800c363c1163dbe67740a",
                   "3d90a1f2f4cff181f9544f66d4c4860b5897dac046b686a6ceb9be44b38ab307"],
        checks=["definitions_stable_in_session", "definitions_stable_across_sessions"])
    assert findings.problems(f) == [] and only_hashes_and_closed_words(f) == []
    assert f["title"] == findings.mcp_fuzz_title("mcp.rug_pull")
    # The resources and prompts lists hash other definitions: none of them is a tools definitions hash of the finding.
    assert "41d311a605520fc7b8b9a980a79437a26e26cebcbfdd569dd78d30f7cb3e7237" not in json.dumps(f)
    # One failed check alone makes the same kind of candidate, holding that check's hashes alone.
    one = set_check(fuzz_bytes("fuzz-definitions.jsonl"), "definitions_stable_across_sessions", "pass").replace(b'"path":"/mcp"', b'"path":"/v2"')
    alone = fuzz_scan("f2", one, origin=dict(MCP_ORIGIN, path="/v2"))
    (g,) = [x for x in findings.collect(ENGAGEMENT) if x["id"] != f["id"]]
    assert g == fuzz_candidate(
        "mcp.rug_pull", alone, server=dict(LEDGERLINE, path="/v2"), definitions=f["standards"]["definitions_sha256s"],
        requests=f["standards"]["request_sha256s"][:1], responses=f["standards"]["response_sha256s"][:1], checks=["definitions_stable_in_session"])


def test_two_vouched_definitions_records_of_one_origin_with_different_hashes_make_a_rug_pull_candidate_and_the_first_record_is_first_contact(home):
    first_hash, later_hash = label("tools at first contact"), label("tools after the pull")
    first = fuzz_scan("f1", clean_definitions(first_hash, "a"))
    # One record whose every list agrees is no finding.
    assert fuzz_findings() == []
    # A record on another path of the same port is another server, so it holds no first contact for this one.
    fuzz_scan("f2", clean_definitions(later_hash, "b", "/v2"), origin=dict(MCP_ORIGIN, path="/v2"))
    assert fuzz_findings() == []
    later = fuzz_scan("f3", clean_definitions(later_hash, "c"))
    (f,) = fuzz_findings()
    assert f == fuzz_candidate("mcp.rug_pull", first, definitions=[first_hash, later_hash], sources=[fuzz_source(first), fuzz_source(later)])
    assert findings.problems(f) == []
    # A third record that served the first definitions again adds its source and no hash: the first stays first.
    again = fuzz_scan("f4", clean_definitions(first_hash, "d"))
    (g,) = fuzz_findings()
    assert g["standards"]["definitions_sha256s"] == [first_hash, later_hash]
    assert g["sources"] == [fuzz_source(first), fuzz_source(later), fuzz_source(again)]


def test_a_failed_audience_enforced_check_with_a_passing_garbage_control_makes_an_audience_candidate_and_one_with_a_failed_control_makes_none(home):
    entry = fuzz_scan("f1", fuzz_bytes("fuzz-audience.jsonl"), profile="audience")
    (f,) = findings.collect(ENGAGEMENT)
    assert f == fuzz_candidate("mcp.token_audience_not_validated", entry, profile="audience",
                               requests=["69e64f0796a0e3780b27a58caaf59a20d3effc64ee93ec07740ff499667d5180"],
                               responses=["0a6816dabe4ed42ee441c4901e3f57b322b5ba3c4a6393ef1f1ed09dc40efbea"], checks=["audience_enforced"])
    assert findings.problems(f) == [] and only_hashes_and_closed_words(f) == []
    # A server that took the garbage token too took any token, so the audience check says nothing of the audience.
    for n, control in enumerate(("fail", "error", "skipped"), 2):
        path = f"/c{n}"
        data = audience_output(garbage_token_refused=control).replace(b'"path":"/mcp"', f'"path":"{path}"'.encode())
        fuzz_scan(f"f{n}", data, profile="audience", origin=dict(MCP_ORIGIN, path=path))
    # Nor does an audience check that passed, or one that could not run.
    for n, state in enumerate(("pass", "error"), 5):
        path = f"/c{n}"
        data = audience_output(audience_enforced=state).replace(b'"path":"/mcp"', f'"path":"{path}"'.encode())
        fuzz_scan(f"f{n}", data, profile="audience", origin=dict(MCP_ORIGIN, path=path))
    assert findings.collect(ENGAGEMENT) == [f]


@pytest.mark.parametrize("internal", ["link_local", "loopback", "private", "unspecified"])
def test_an_internal_host_class_in_the_metadata_makes_the_auth_server_candidate_and_a_public_name_makes_none(home, internal):
    data = fuzz_bytes("fuzz-authorization.jsonl").replace(b'"host_class":"link_local"', f'"host_class":"{internal}"'.encode())
    entry = fuzz_scan("f1", data, profile="authorization")
    (f,) = findings.collect(ENGAGEMENT)
    # The internal entry's URL by its hash and its class; the named entry beside it and the documents' own host class
    # (the server's private address) are no internal authorization server.
    assert f == fuzz_candidate("mcp.auth_metadata_internal_server", entry, profile="authorization",
                               servers=["fcd54bbd68aa318c5dc94d7833a1af4e14b63b1ae60d85d831f0ae40822a7824"], classes=[internal],
                               requests=["9d2cab5e60b024ed825546945261f180d7cbcab81e2cc6e3bca1b6fa7c89f7f8"],
                               responses=["d4cf1ac82740dac307964323612ed22424448405094a35d3ae907e02745a4dd5"], checks=["auth_server_not_internal"])
    assert findings.problems(f) == [] and only_hashes_and_closed_words(f) == []
    # The same metadata naming a public name, a public address or a host of no class, with the check passed, is none.
    for n, public in enumerate(("name", "public_ip", "other"), 2):
        path = f"/p{n}"
        quiet = set_check(fuzz_bytes("fuzz-authorization.jsonl"), "auth_server_not_internal", "pass")
        quiet = quiet.replace(b'"host_class":"link_local"', f'"host_class":"{public}"'.encode()).replace(b'"path":"/mcp"', f'"path":"{path}"'.encode())
        fuzz_scan(f"f{n}", quiet, profile="authorization", origin=dict(MCP_ORIGIN, path=path))
    assert findings.collect(ENGAGEMENT) == [f]


def origin_output(**shapes):
    """The origin run's output, fuzz-origin.jsonl, with the result, status and detail given by check word in place of
    its own, each a combination containers/mcpfuzz/checks.py writes."""
    rows = [json.loads(line) for line in fuzz_bytes("fuzz-origin.jsonl").splitlines()]
    for row in rows:
        if row.get("check") in shapes:
            row["result"], row["http_status"], row["detail"] = shapes[row["check"]]
    return fuzz_lines(*rows)


def test_a_failed_origin_foreign_refused_check_with_a_passing_control_makes_an_origin_candidate_and_nothing_else_does(home):
    # A server that took a request whose Origin names a foreign site broke the transport's
    # must-answer-403 rule. Failed before: findings knew no mcp.origin_not_validated, so the origin run made no finding.
    entry = fuzz_scan("f1", fuzz_bytes("fuzz-origin.jsonl"), profile="origin")
    (f,) = findings.collect(ENGAGEMENT)
    assert f == fuzz_candidate("mcp.origin_not_validated", entry, profile="origin",
                               requests=["f1b8a87028dc4dacca49773af5566065959d3d5d269974ed12dc75f7491c1de5"],
                               responses=["9bb7bf1a9ac442f5ab417923a046523986549c7374362c45e8722582f082a06a"],
                               checks=["origin_foreign_refused"])
    assert findings.problems(f) == [] and only_hashes_and_closed_words(f) == []
    # The control did not pass: a server that refuses everything, or one whose control could not run, shows nothing of
    # its Origin check, so a failed foreign check beside it is no finding. The parser refuses a control that fails or
    # is skipped, which checks.py never writes, so those two are written past it.
    for n, control in enumerate((("error", 403, "refused_all"), ("error", None, "timeout")), 2):
        path = f"/o{n}"
        data = origin_output(origin_absent_control=control).replace(b'"path":"/mcp"', f'"path":"{path}"'.encode())
        fuzz_scan(f"f{n}", data, profile="origin", origin=dict(MCP_ORIGIN, path=path))
    for n, control in enumerate(("fail", "skipped"), 9):
        path = f"/o{n}"
        data = fuzz_bytes("fuzz-origin.jsonl").replace(b'"path":"/mcp"', f'"path":"{path}"'.encode())
        fuzz_scan(f"f{n}", data, profile="origin", origin=dict(MCP_ORIGIN, path=path),
                  past={"origin_absent_control": {"state": control}})
    # A foreign Origin refused 403, or a check that could not judge, is none; and a failed Host check alone is none,
    # since no revision sets a Host rule.
    for n, states in enumerate(({"origin_foreign_refused": ("pass", 403, None)},
                                {"origin_foreign_refused": ("error", 421, "other_refusal")},
                                {"origin_foreign_refused": ("pass", 403, None), "host_foreign_refused": ("fail", 200, "accepted")}), 5):
        path = f"/o{n}"
        data = origin_output(**states).replace(b'"path":"/mcp"', f'"path":"{path}"'.encode())
        fuzz_scan(f"f{n}", data, profile="origin", origin=dict(MCP_ORIGIN, path=path))
    assert findings.collect(ENGAGEMENT) == [f]
    assert findings.MCP_FUZZ_TYPE_CHECKS["mcp.origin_not_validated"] == ("origin_foreign_refused",)


def test_an_origin_candidate_rests_on_a_2xx_accepted_foreign_check_beside_a_2xx_or_token_required_control(home):
    # The finding says the server accepted a foreign origin, so it needs the failed foreign check's
    # 2xx and its detail accepted, and a control that passed on a 2xx or on a 401 with token_required. Each record
    # below is written past the parser, as a tampered output read by a parser that let it through would be. Failed
    # before: _fuzz_candidates read the two states alone, so the forged line with status 403 made a finding.
    forged = ({"origin_foreign_refused": {"state": "fail", "http_status": 403, "detail": "control"}},
              {"origin_foreign_refused": {"state": "fail", "http_status": 403, "detail": "accepted"}},
              {"origin_foreign_refused": {"state": "fail", "http_status": 200, "detail": None}},
              {"origin_foreign_refused": {"state": "fail", "http_status": None, "detail": "accepted"}},
              {"origin_foreign_refused": {"state": "fail", "http_status": "200", "detail": "accepted"}},
              {"origin_absent_control": {"http_status": 401, "detail": None}},
              {"origin_absent_control": {"http_status": 403, "detail": None}},
              {"origin_absent_control": {"http_status": None, "detail": None}},
              {"origin_absent_control": {"http_status": True, "detail": None}})
    for n, past in enumerate(forged, 1):
        path = f"/x{n}"
        data = fuzz_bytes("fuzz-origin.jsonl").replace(b'"path":"/mcp"', f'"path":"{path}"'.encode())
        fuzz_scan(f"f{n}", data, profile="origin", origin=dict(MCP_ORIGIN, path=path), past=past)
    assert findings.collect(ENGAGEMENT) == []
    # A 401 control with token_required, and any 2xx on both, holds the finding.
    data = origin_output(origin_absent_control=("pass", 401, "token_required"), origin_foreign_refused=("fail", 204, "accepted"))
    entry = fuzz_scan("f20", data, profile="origin")
    (f,) = findings.collect(ENGAGEMENT)
    assert f == fuzz_candidate("mcp.origin_not_validated", entry, profile="origin",
                               requests=["f1b8a87028dc4dacca49773af5566065959d3d5d269974ed12dc75f7491c1de5"],
                               responses=["9bb7bf1a9ac442f5ab417923a046523986549c7374362c45e8722582f082a06a"],
                               checks=["origin_foreign_refused"])


def test_a_fuzz_record_with_no_usable_origin_gives_no_finding_and_stops_no_listing(home):
    inspect_scan()
    (held,) = findings.collect(ENGAGEMENT)
    fuzz_scan("f1", origin=None)
    fuzz_scan("f2", origin=dict(MCP_ORIGIN, port=9090))
    fuzz_scan("f3", origin=dict(MCP_ORIGIN, server="second"))
    fuzz_scan("f4", origin=dict(MCP_ORIGIN, scheme="https"))
    # The client reached another address, port or path than the one the record's origin names.
    fuzz_scan("f5", fuzz_bytes("fuzz-definitions.jsonl").replace(FUZZ_ADDRESS.encode(), b"172.18.0.99"))
    fuzz_scan("f6", fuzz_bytes("fuzz-definitions.jsonl").replace(b'"port":8000', b'"port":8001'))
    fuzz_scan("f7", fuzz_bytes("fuzz-definitions.jsonl").replace(b'"path":"/mcp"', b'"path":"/v2"'))
    assert findings.collect(ENGAGEMENT) == [held]
    # The same output with its origin whole is read beside them, and the inspect finding stands as it was.
    fuzz_scan("f8")
    assert [f["found_by"]["tool"] for f in findings.collect(ENGAGEMENT) if f["id"] != held["id"]] == ["mcp-fuzz"]
    assert by_id(held["id"]) == held


def fuzz_verdict(f, second, source):
    """A verdict entry's data on fuzz candidate `f`, as knight verify would write one on the inspect call at `second`."""
    d = second["data"]
    return {"finding": f["id"], "replay_entry": second["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
            "evidence_sha256": d["evidence_sha256"], "source_entries": [source["seq"]], "present": True, "description_sha256s": [],
            "signals": [], "first_description_sha256s": [], "first_signals": [], "changed": [], "result": "reproduced",
            "reason": "the second inventory holds a tool of the finding's name, and it still raises a signal",
            "table_sha256": mcp.table().sha256, "by": dict(VERIFIER), "replay_entries": [second["seq"]]}


def test_the_mcp_row_replays_no_fuzz_candidate_with_the_inspect_judge_and_says_why_in_fixed_words(home, monkeypatch):
    # The audience type has a judge of its own; with it taken out of MCP_FUZZ_REPLAYS it stands for a type that
    # waits for one.
    monkeypatch.setattr(findings, "MCP_FUZZ_REPLAYS", {k: v for k, v in findings.MCP_FUZZ_REPLAYS.items() if k != "mcp.token_audience_not_validated"})
    inspect_scan()
    source = fuzz_scan("f1", fuzz_bytes("fuzz-audience.jsonl"), profile="audience")
    (inv,) = [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["tool"] == "mcp-scan"]
    (fz,) = fuzz_findings()
    # A finding of a type no fresh run judges waits for its judge, and says so by its type.
    words = f"finding {fz['id']} is an mcp.token_audience_not_validated finding, and knight verify judges no fresh mcp-fuzz run of that type yet"
    assert findings.LANES["mcp"].replayable(fz) == words
    # knight verify plans a second inventory of the inspect finding alone, and says why it skips the fuzz one.
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert [[g["id"] for g in group.findings] for group in groups] == [[inv["id"]]]
    assert skipped == [(fz, words)]
    # A verdict on a fuzz candidate no fresh run judges is refused in fixed words before any run is judged on it.
    second = inspect_scan("m2")
    entry = audit.append(ENGAGEMENT, "finding_replayed", fuzz_verdict(fz, second, source))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {entry['seq']}, a finding_replayed verdict for finding {fz['id']}, names an "
                                 "mcp.token_audience_not_validated finding mcp-fuzz's audience run made, and no fresh mcp-fuzz run judges one")


# --- The mcp row chooses its replay call and part by the finding's source ------------------------
# knight verify judges an origin finding an origin run found on one fresh origin run (findings.MCP_FUZZ_VERIFY), and
# skips every other fuzz type by its type until its judge comes. A verdict fills the closed reproduce block of
# reproduce_mcp_fuzz, which findings.problems holds to the rules below. Each test failed before its fix: the mcp row
# skipped every fuzz candidate as one no second inventory judges, and a fuzz finding's reproduce block held nothing.
FOREIGN_REQUEST = "f1b8a87028dc4dacca49773af5566065959d3d5d269974ed12dc75f7491c1de5"
OTHER_HASH = "0" * 64


def test_the_fuzz_types_with_no_judge_yet_are_skipped_by_their_type_in_fixed_words(home, monkeypatch):
    # The audience type has a judge of its own; with it taken out of MCP_FUZZ_REPLAYS it stands for a type that
    # waits for one.
    monkeypatch.setattr(findings, "MCP_FUZZ_REPLAYS", {k: v for k, v in findings.MCP_FUZZ_REPLAYS.items() if k != "mcp.token_audience_not_validated"})
    fuzz_scan("f1", fuzz_bytes("fuzz-audience.jsonl"), profile="audience")
    (fz,) = fuzz_findings()
    kind = "mcp.token_audience_not_validated"
    words = f"finding {fz['id']} is an {kind} finding, and knight verify judges no fresh mcp-fuzz run of that type yet"
    assert fz["standards"]["type"] == kind and findings.LANES["mcp"].replayable(fz) == words
    assert verifier.plan(ENGAGEMENT) == ([], [(fz, words)])


# A rug pull that rests on a failed stability check is judged by a fresh definitions run, and an
# internal authorization server an authorization run found by a fresh authorization run. Each test failed before: the
# mcp row skipped both by their type.
def test_a_rug_pull_on_a_failed_check_and_an_internal_server_finding_are_replayed_by_their_own_runs(home):
    fuzz_scan("f1")
    fuzz_scan("a1", fuzz_bytes("fuzz-authorization.jsonl"), profile="authorization")
    by = {f["standards"]["type"]: f for f in fuzz_findings()}
    rug, internal = by["mcp.rug_pull"], by["mcp.auth_metadata_internal_server"]
    row = findings.LANES["mcp"]
    assert row.replayable(rug) is None and row.replayable(internal) is None
    assert findings.MCP_FUZZ_REPLAYS == {"mcp.origin_not_validated": "origin", "mcp.rug_pull": "definitions",
                                         "mcp.auth_metadata_internal_server": "authorization", "mcp.token_audience_not_validated": "audience"}
    for run_ in ("origin", "definitions", "authorization"):
        part = findings.MCP_FUZZ_PARTS[run_]
        assert (row.replay_for("mcp-fuzz", run_), row.part_for("mcp-fuzz", run_)) == (("mcp", "mcp-fuzz", run_), part)
        assert part.which(1, 1) == f"the fresh {run_} run" and part.group is findings.MCP_FUZZ_VERIFY.group
    assert findings.MCP_FUZZ_PARTS["origin"] is findings.MCP_FUZZ_VERIFY
    assert findings.MCP_FUZZ_PARTS["definitions"].table_sha256() == mcp_fuzz.criteria_sha256("mcp.rug_pull")
    assert findings.MCP_FUZZ_PARTS["authorization"].table_sha256() == mcp_fuzz.criteria_sha256("mcp.auth_metadata_internal_server")
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and sorted((g.source, [f["id"] for f in g.findings]) for g in groups) == [
        (("mcp-fuzz", "authorization"), [internal["id"]]), (("mcp-fuzz", "definitions"), [rug["id"]])]


def test_an_internal_server_finding_an_audience_run_found_waits_for_a_run_that_can_judge_it(home):
    fuzz_scan("f1", fuzz_bytes("fuzz-authorization.jsonl"), profile="audience")
    (fz,) = fuzz_findings()
    assert (fz["standards"]["type"], fz["found_by"]["profile"]) == ("mcp.auth_metadata_internal_server", "audience")
    words = f"finding {fz['id']} was not found by mcp-fuzz's authorization run, so no fresh authorization run can judge it"
    assert findings.LANES["mcp"].replayable(fz) == words
    assert verifier.plan(ENGAGEMENT) == ([], [(fz, words)])


def test_a_rug_pull_on_two_runs_alone_is_observed_and_skipped_in_fixed_words(home):
    # Two runs' differing first tools lists and no failed check is an observation. Nothing sent
    # again shows what the server served before, so knight verify never judges it.
    fuzz_scan("f1", clean_definitions(label("tools a"), "a"))
    fuzz_scan("f2", clean_definitions(label("tools b"), "b"))
    (rug,) = fuzz_findings()
    assert rug["severity"]["checks"] == [] and rug["standards"]["definitions_sha256s"] == [label("tools a"), label("tools b")]
    assert findings.MCP_FUZZ_OBSERVED == ("two mcp-fuzz runs listed different tools at their first listing, and no request sent again "
                                          "can show what the server served before; knight verify does not judge it")
    words = f"finding {rug['id']} is observed, not verified: {findings.MCP_FUZZ_OBSERVED}"
    assert findings.LANES["mcp"].replayable(rug) == words and findings.mcp_fuzz_observed(rug)
    assert verifier.plan(ENGAGEMENT) == ([], [(rug, words)])


def test_an_origin_candidate_is_replayed_by_an_origin_run_alone(home):
    fuzz_scan("f1", fuzz_bytes("fuzz-origin.jsonl"), profile="origin")
    (f,) = fuzz_findings()
    row = findings.LANES["mcp"]
    assert row.replayable(f) is None
    assert (row.replay_for("mcp-fuzz", "origin"), row.part_for("mcp-fuzz", "origin")) == (("mcp", "mcp-fuzz", "origin"), findings.MCP_FUZZ_VERIFY)
    # Every other source keeps the row's own call and part: the inventory's, for which the verify part is the row's.
    for tool, profile in (("mcp-scan", "inspect"), ("mcp-fuzz", "protocol"), (None, None)):
        assert (row.replay_for(tool, profile), row.part_for(tool, profile)) == (row.replay_call, row.verify)
    # An origin finding that names another profile (none does: only the origin run writes the origin checks) has no
    # fresh origin run to judge it.
    other = dict(f, found_by=dict(f["found_by"], profile="definitions"))
    assert row.replayable(other) == f"finding {f['id']} was not found by mcp-fuzz's origin run, so no fresh origin run can judge it"


def verified_origin(result="reproduced"):
    """An origin finding as a verdict on a fresh origin run at entry 5, written at entry 7, would leave it, its source
    the origin run at entry 3: every field as reproduce_mcp_fuzz fills it."""
    entry = fuzz_scan("f1", fuzz_bytes("fuzz-origin.jsonl"), profile="origin")
    (f,) = fuzz_findings()
    assert entry["seq"] < 5
    first = parse.mcp_fuzz_v1(fuzz_bytes("fuzz-origin.jsonl"))
    fresh = first if result == "reproduced" else parse.mcp_fuzz_v1(origin_output(origin_foreign_refused=("pass", 403, None)))
    verdict = mcp_fuzz.judge(f, first, fresh)
    assert verdict.result == result
    evidence = "e" * 64
    reproduce = findings.reproduce_mcp_fuzz(f, verdict, {"run_id": "v1", "chain_seq": 5, "evidence_sha256": evidence})
    status = "verified" if result == "reproduced" else "dropped"
    return dict(f, status=status, reproduce=reproduce, verification={"result": result, "by": dict(VERIFIER), "time": "2026-12-02T00:00:00Z",
                                                                     "chain_seq": 7, "evidence_sha256": evidence, "reason": verdict.reason})


def test_a_fresh_origin_runs_reproduce_block_is_closed_and_every_verdict_of_either_result_fits(home):
    f = verified_origin()
    assert findings.problems(f) == []
    assert sorted(f["reproduce"]) == sorted([*findings.MCP_FUZZ_REPRODUCE_FIELDS, "host_state"])
    assert (f["reproduce"]["tool"], f["reproduce"]["profile"], f["reproduce"]["criteria_sha256"]) == (
        "mcp-fuzz", "origin", mcp_fuzz.criteria_sha256("mcp.origin_not_validated"))
    dropped = verified_origin("not_reproduced")
    assert findings.problems(dropped) == [] and (dropped["reproduce"]["state"], dropped["reproduce"]["http_status"]) == ("pass", 403)
    # The block is closed, and holds closed words, statuses and hashes alone.
    assert findings.problems(dict(f, reproduce=dict(f["reproduce"], excerpt="x"))) == ["finding.reproduce: unknown field 'excerpt'"]
    # An inconclusive verdict fills no block.
    with pytest.raises(findings.FindingError) as caught:
        findings.reproduce_mcp_fuzz(f, mcp_fuzz.judge(f, None, None), {"run_id": "v1", "chain_seq": 5, "evidence_sha256": "e" * 64})
    assert str(caught.value) == "an inconclusive verdict fills no reproduce block"
    # A fuzz type no fresh run judges, or a finding of another lane, gets none either.
    entry = {"run_id": "v1", "chain_seq": 5, "evidence_sha256": "e" * 64}
    verdict = mcp_fuzz.judge(f, parse.mcp_fuzz_v1(fuzz_bytes("fuzz-origin.jsonl")), parse.mcp_fuzz_v1(fuzz_bytes("fuzz-origin.jsonl")))
    for lane, kind in (("mcp", "mcp.tool_poisoning"), ("web", "mcp.origin_not_validated")):
        with pytest.raises(findings.FindingError) as caught:
            findings.reproduce_mcp_fuzz(dict(f, lane=lane, standards=dict(f["standards"], type=kind)), verdict, entry)
        assert str(caught.value) == f"an mcp-fuzz verdict fills no reproduce block of a finding of lane {lane!r} and type {kind!r}"


# Each field a fuzz verdict's reproduce block states is one the schema requires. It failed
# against its mutants in a scratch copy: with the schema's fuzz verdict rule taken out, or one required name dropped,
# a block that missed the field fit.
@pytest.mark.parametrize("key", findings.MCP_FUZZ_REPRODUCE_FIELDS)
def test_a_fuzz_verdicts_reproduce_block_that_misses_a_field_is_refused_by_the_schema(home, key):
    f = verified_origin()
    doc = dict(f, reproduce={k: v for k, v in f["reproduce"].items() if k != key})
    assert findings.problems(doc) == [f"finding.reproduce: missing required field '{key}'"]


def _set(block, **fields):
    return lambda f: dict(f, **{block: dict(f[block], **fields)})


@pytest.mark.parametrize(("result", "change", "problem"), [
    ("reproduced", _set("reproduce", check="origin_absent_control"),
     "finding.reproduce.check: 'origin_absent_control' is not 'origin_foreign_refused', the check an mcp.origin_not_validated finding is judged by"),
    ("reproduced", _set("reproduce", control="host_foreign_refused"),
     "finding.reproduce.control: 'host_foreign_refused' is not 'origin_absent_control', the control an mcp.origin_not_validated finding is judged by"),
    ("reproduced", _set("reproduce", request_sha256=OTHER_HASH),
     "finding.reproduce.request_sha256: not the first run's request hash, so the fresh run did not send the finding's request"),
    ("reproduced", _set("reproduce", request_sha256=OTHER_HASH, first_request_sha256=OTHER_HASH),
     "finding.reproduce.first_request_sha256: not one of the finding's request hashes"),
    ("reproduced", _set("reproduce", http_status=201),
     "finding.verification.result: reproduced needs the check failed as accepted on the first run's status"),
    ("reproduced", _set("reproduce", state="pass", detail=None),
     "finding.verification.result: reproduced needs the check failed as accepted on the first run's status"),
    ("not_reproduced", _set("reproduce", state="fail", detail="accepted", http_status=200),
     "finding.verification.result: not_reproduced needs the check passed"),
    ("reproduced", _set("verification", chain_seq=5), "finding.verification.chain_seq: 5 is not after the fresh run's entry, 5"),
    ("reproduced", _set("verification", evidence_sha256=OTHER_HASH),
     f"finding.verification.evidence_sha256: {OTHER_HASH} is not the fresh run's {'e' * 64}"),
    ("reproduced", lambda f: dict(f, sources=[*f["sources"], dict(f["sources"][0], chain_seq=6, run_id="o2")]),
     "finding.reproduce.chain_seq: 5 is not after 6, the last source the finding had at its verdict"),
    ("reproduced", lambda f: dict(f, reproduce={k: v for k, v in f["reproduce"].items() if k != "host_state"}),
     "finding.reproduce.host_state: an origin verdict states the Host check's state"),
    # A source at the fresh run's own entry with another run is an earlier source,
    # on a verdict of either result; only the fresh run's own source (its entry, run and evidence) is excluded.
    ("reproduced", lambda f: dict(f, sources=[*f["sources"], dict(f["sources"][0], chain_seq=5, run_id="o2", evidence_sha256="e" * 64)]),
     "finding.reproduce.chain_seq: 5 is not after 5, the last source the finding had at its verdict"),
    ("not_reproduced", lambda f: dict(f, sources=[*f["sources"], dict(f["sources"][0], chain_seq=5, run_id="o2", evidence_sha256="e" * 64)]),
     "finding.reproduce.chain_seq: 5 is not after 5, the last source the finding had at its verdict"),
    ("not_reproduced", _set("verification", evidence_sha256=OTHER_HASH),
     f"finding.verification.evidence_sha256: {OTHER_HASH} is not the fresh run's {'e' * 64}"),
    ("not_reproduced", _set("reproduce", state="pass", detail="accepted"),
     "finding.verification.result: not_reproduced needs the check passed"),
    # A tester's rejection keeps the verified finding's reproduce block, and comes after the fresh run's entry too.
    ("reproduced", lambda f: dict(f, status="dropped", verification={"result": "rejected", "by": {"kind": "tester", "name": "tester-1"},
                                                                     "time": "2026-12-02T00:00:00Z", "chain_seq": 5, "evidence_sha256": None,
                                                                     "reason": "r"}),
     "finding.verification.chain_seq: 5 is not after the fresh run's entry, 5"),
])
def test_a_fuzz_verdict_that_breaks_a_rule_the_schema_cannot_state_is_named_by_it(home, result, change, problem):
    assert findings.problems(change(verified_origin(result))) == [problem]


def test_a_fuzz_type_no_fresh_run_judges_holds_no_reproduce_block(home, monkeypatch):
    block = verified_origin()["reproduce"]
    # The audience type has a judge of its own; with it taken out of MCP_FUZZ_REPLAYS it stands for a type that
    # waits for one.
    monkeypatch.setattr(findings, "MCP_FUZZ_REPLAYS", {k: v for k, v in findings.MCP_FUZZ_REPLAYS.items() if k != "mcp.token_audience_not_validated"})
    fuzz_scan("f2", fuzz_bytes("fuzz-audience.jsonl"), profile="audience")
    (aud,) = [f for f in fuzz_findings() if f["standards"]["type"] == "mcp.token_audience_not_validated"]
    moved = dict(aud, status="verified", reproduce=block, verification={"result": "reproduced", "by": dict(VERIFIER), "time": "2026-12-02T00:00:00Z",
                                                                       "chain_seq": 7, "evidence_sha256": block["evidence_sha256"], "reason": "r"})
    assert findings.problems(moved) == ["finding.reproduce: an mcp.token_audience_not_validated finding has no fresh run that judges it, so "
                                        "its reproduce block is empty"]


# --- The rug pull and internal server verdicts --------------------------------------------------------
# A rug pull is judged by a fresh definitions run and an internal authorization server by a fresh authorization run
# (verify/mcp_fuzz.py judge_rug_pull and judge_internal). Their reproduce blocks name that run, the check, its state
# and the first run's status, with no control and no Host check; an internal one names the servers named again and
# their classes. Each test failed before: reproduce_mcp_fuzz filled no block for either type, and problems() and the
# reader refused one.
LINK_LOCAL = "fcd54bbd68aa318c5dc94d7833a1af4e14b63b1ae60d85d831f0ae40822a7824"
NAMED_SERVER = "0897d843611f471d453eb84be4a7d60040d13e027304b8978074957bf250a6b3"


def stable_runs(run_id="v1"):
    """The entries of three stable fresh definitions runs of one knight verify, `run_id`: a rug pull drop rests on all
    three (mcp_fuzz.RUG_RUNS)."""
    return [fuzz_scan(run_id, stable_definitions()) for _ in range(mcp_fuzz.RUG_RUNS)]


def stable_definitions():
    """fuzz-definitions.jsonl with every tools list its first and both stability checks passed."""
    rows = [json.loads(line) for line in fuzz_bytes("fuzz-definitions.jsonl").splitlines()]
    first = next(r["definitions_sha256"] for r in rows if r.get("list") == "tools")
    for row in rows:
        if row.get("list") == "tools":
            row.update(count=3, definitions_sha256=first)
        if row.get("record") == "check":
            row.update(result="pass", detail=None)
    return fuzz_lines(*rows)


def plain_authorization():
    """fuzz-authorization.jsonl whose document names a public authorization server alone, so the check passed."""
    rows = [json.loads(line) for line in fuzz_bytes("fuzz-authorization.jsonl").splitlines()]
    for row in rows:
        if row.get("source") == "document":
            row.update(auth_servers=[{"url_sha256": NAMED_SERVER, "host_class": "name", "fetched": False}], auth_servers_count=1)
        if row.get("check") == "auth_server_not_internal":
            row.update(result="pass", detail=None)
    return fuzz_lines(*rows)


def gone_authorization(status=404):
    """fuzz-authorization.jsonl as a run that read no metadata document, its last well-known path answering `status`."""
    rows = [json.loads(line) for line in fuzz_bytes("fuzz-authorization.jsonl").splitlines()]
    rows = [r for r in rows if r.get("source") != "document"]
    for row in rows:
        if row.get("check") == "metadata_published":
            row.update(result="fail", http_status=status, detail="not_found")
        if row.get("check") in ("metadata_resource_matches", "auth_server_not_internal"):
            row.update(result="skipped", http_status=None, request_sha256=None, response_sha256=None, detail="no_document")
    return fuzz_lines(*rows)


def fuzz_verdict_data(f, first, fresh, **change):
    """origin_verdict_data for a finding of any type a fresh run judges, with an internal verdict's servers and classes.
    `fresh` is the fresh run's entry, or for a rug pull the entries of its fresh runs of one knight verify in chain
    order, whose verdicts give one together (mcp_fuzz.rug_runs) naming every run."""
    if isinstance(fresh, list):
        reader = records.open(ENGAGEMENT)
        then = reader.read_record(first["data"])["fuzz"]
        looks = [mcp_fuzz.judge(f, then, reader.read_record(r["data"])["fuzz"]) for r in fresh]
        got = mcp_fuzz.rug_runs(looks)
        # A reproduced rug pull cites the first run that shows it, every other verdict the last.
        cited = next((r for r, v in zip(fresh, looks, strict=True) if v.result == "reproduced"), fresh[-1]) if got.result == "reproduced" else fresh[-1]
        data = origin_verdict_data(f, first, cited, replay_entries=[r["seq"] for r in fresh], result=got.result, reason=got.reason,
                                   **{k: getattr(got, k) for k in findings.MCP_FUZZ_VERDICT_FIELDS[1:]})
        return {**data, **change}
    data = origin_verdict_data(f, first, fresh)
    if f["standards"]["type"] == "mcp.auth_metadata_internal_server":
        reader = records.open(ENGAGEMENT)
        got = mcp_fuzz.judge(f, reader.read_record(first["data"])["fuzz"], reader.read_record(fresh["data"])["fuzz"])
        data |= {k: getattr(got, k) for k in findings.MCP_FUZZ_INTERNAL_FIELDS}
    return {**data, **change}


def verified_fuzz(kind, result="reproduced"):
    """A rug pull or an internal server finding as a verdict on a fresh run at entry 5, written at entry 7, would
    leave it: every field as reproduce_mcp_fuzz fills it."""
    rug = kind == "mcp.rug_pull"
    data = fuzz_bytes("fuzz-definitions.jsonl" if rug else "fuzz-authorization.jsonl")
    entry = fuzz_scan("f1", data, profile="definitions" if rug else "authorization")
    (f,) = fuzz_findings()
    assert entry["seq"] < 5 and f["standards"]["type"] == kind
    first = parse.mcp_fuzz_v1(data)
    fresh = first if result == "reproduced" else parse.mcp_fuzz_v1(stable_definitions() if rug else plain_authorization())
    verdict = mcp_fuzz.judge(f, first, fresh)
    assert verdict.result == result
    evidence = "e" * 64
    reproduce = findings.reproduce_mcp_fuzz(f, verdict, {"run_id": "v1", "chain_seq": 5, "evidence_sha256": evidence})
    return dict(f, status="verified" if result == "reproduced" else "dropped", reproduce=reproduce,
                verification={"result": result, "by": dict(VERIFIER), "time": "2026-12-02T00:00:00Z", "chain_seq": 7,
                              "evidence_sha256": evidence, "reason": verdict.reason})


def test_a_rug_pull_verdicts_reproduce_block_names_the_definitions_run_and_no_control(home):
    f = verified_fuzz("mcp.rug_pull")
    assert findings.problems(f) == []
    rep = f["reproduce"]
    assert sorted(rep) == sorted(findings.MCP_FUZZ_REPRODUCE_FIELDS)
    assert (rep["profile"], rep["check"], rep["state"], rep["detail"], rep["control"], rep["control_state"], rep["criteria_sha256"]) == (
        "definitions", "definitions_stable_in_session", "fail", "changed", None, None, mcp_fuzz.criteria_sha256("mcp.rug_pull"))
    dropped = verified_fuzz("mcp.rug_pull", "not_reproduced")
    assert findings.problems(dropped) == [] and (dropped["reproduce"]["state"], dropped["reproduce"]["detail"]) == ("pass", None)


@pytest.mark.parametrize("result", ["reproduced", "not_reproduced"])
def test_a_rug_pull_verdict_may_hold_a_source_between_its_fresh_run_and_the_verdict(home, result):
    # A stable definitions run between the fresh run (5) and the verdict (7) is a source the reader judges
    # against its record (_mcp_fuzz_quiet), so the document alone refuses no such source. Failed before the fix, which
    # held the fresh run not after 6. A source at the fresh run's own entry with another run is still refused, and so is
    # one between them on any other type (the origin case of
    # test_a_fuzz_verdict_that_breaks_a_rule_the_schema_cannot_state_is_named_by_it).
    f = verified_fuzz("mcp.rug_pull", result)
    between = dict(f, sources=[*f["sources"], dict(f["sources"][0], chain_seq=6, run_id="q1")])
    assert findings.problems(between) == []
    same = dict(f, sources=[*f["sources"], dict(f["sources"][0], chain_seq=5, run_id="q1", evidence_sha256="e" * 64)])
    assert findings.problems(same) == ["finding.reproduce.chain_seq: 5 is not after 5, the last source the finding had at its verdict"]


def test_an_internal_server_verdicts_reproduce_block_names_the_servers_named_again(home):
    f = verified_fuzz("mcp.auth_metadata_internal_server")
    assert findings.problems(f) == []
    rep = f["reproduce"]
    assert sorted(rep) == sorted([*findings.MCP_FUZZ_REPRODUCE_FIELDS, *findings.MCP_FUZZ_INTERNAL_FIELDS])
    assert (rep["profile"], rep["check"], rep["state"], rep["detail"], rep["control"], rep["auth_server_sha256s"], rep["host_classes"]) == (
        "authorization", "auth_server_not_internal", "fail", "link_local", None, [LINK_LOCAL], ["link_local"])
    dropped = verified_fuzz("mcp.auth_metadata_internal_server", "not_reproduced")
    assert findings.problems(dropped) == [] and (dropped["reproduce"]["state"], dropped["reproduce"]["auth_server_sha256s"]) == ("pass", [])
    # Failed before the fix (it held no problem): no document, its last path answering 404, gives inconclusive,
    # since the run's record cannot show every well-known path answered 404, so no drop rests on it.
    gone = dict(dropped, reproduce=dict(dropped["reproduce"], state="skipped", detail="no_document", http_status=None, request_sha256=None))
    assert findings.problems(gone) == ["finding.verification.result: not_reproduced needs the check passed"]


@pytest.mark.parametrize(("kind", "result", "change", "problem"), [
    ("mcp.rug_pull", "reproduced", _set("reproduce", profile="origin"),
     "finding.reproduce.profile: 'origin' is not 'definitions', the run that judges an mcp.rug_pull finding"),
    ("mcp.rug_pull", "reproduced", lambda f: dict(f, severity={"scale": "checks", "checks": ["definitions_stable_across_sessions"]}),
     "finding.reproduce.check: 'definitions_stable_in_session' is not a check the finding rests on"),
    ("mcp.rug_pull", "reproduced", _set("reproduce", control="origin_absent_control", control_state="pass"),
     "finding.reproduce.control: an mcp.rug_pull verdict judges no control"),
    ("mcp.rug_pull", "reproduced", _set("reproduce", state="pass", detail=None),
     "finding.verification.result: reproduced needs a stability check the finding rests on failed as changed"),
    ("mcp.rug_pull", "not_reproduced", _set("reproduce", state="fail", detail="changed"),
     "finding.verification.result: not_reproduced needs the check passed"),
    ("mcp.rug_pull", "reproduced", _set("reproduce", auth_server_sha256s=[], host_classes=[]),
     "finding.reproduce.auth_server_sha256s: only an internal authorization server verdict names one"),
    ("mcp.auth_metadata_internal_server", "reproduced", _set("reproduce", profile="definitions"),
     "finding.reproduce.profile: 'definitions' is not 'authorization', the run that judges an mcp.auth_metadata_internal_server finding"),
    ("mcp.auth_metadata_internal_server", "reproduced", _set("reproduce", check="metadata_published"),
     "finding.reproduce.check: 'metadata_published' is not 'auth_server_not_internal', the check an mcp.auth_metadata_internal_server finding is judged by"),
    ("mcp.auth_metadata_internal_server", "reproduced", _set("reproduce", auth_server_sha256s=[OTHER_HASH]),
     "finding.verification.result: reproduced needs the check failed on an internal authorization server the finding names, with its class"),
    ("mcp.auth_metadata_internal_server", "reproduced", _set("reproduce", host_classes=["private"]),
     "finding.verification.result: reproduced needs the check failed on an internal authorization server the finding names, with its class"),
    ("mcp.auth_metadata_internal_server", "not_reproduced", _set("reproduce", state="skipped", detail=None),
     "finding.verification.result: not_reproduced needs the check passed"),
    ("mcp.auth_metadata_internal_server", "reproduced", lambda f: dict(f, reproduce={k: v for k, v in f["reproduce"].items() if k != "host_classes"}),
     "finding.reproduce.auth_server_sha256s: an internal authorization server verdict names the servers named again and their classes"),
])
def test_a_rug_or_internal_verdict_that_breaks_its_rule_is_named(home, kind, result, change, problem):
    assert findings.problems(change(verified_fuzz(kind, result))) == [problem]


def test_a_written_rug_pull_verdict_on_three_fresh_runs_stands_and_a_later_stable_run_folds_in(home):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = [fuzz_scan("v1") for _ in range(3)]
    v = audit.append(ENGAGEMENT, "finding_replayed", fuzz_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert (got["status"], got["reproduce"]["profile"], got["verification"]["chain_seq"]) == ("verified", "definitions", v["seq"])
    assert findings.problems(got) == [] and got["verification"]["reason"] == mcp_fuzz.RUG_REPRODUCED
    assert got["reproduce"]["chain_seq"] == fresh[0]["seq"]
    assert got["sources"] == [fuzz_source(first), *map(fuzz_source, fresh)]
    # A later definitions run whose lists all match its first folds in as first contact, and the verdict stands on
    # the same blocks, as a verified origin finding's does.
    later = fuzz_scan("f2", stable_definitions())
    again = by_id(f["id"])
    assert (again["status"], again["reproduce"], again["verification"]) == ("verified", got["reproduce"], got["verification"])
    assert findings.problems(again) == [] and again["sources"] == [*got["sources"], fuzz_source(later)]


def test_a_written_rug_pull_drop_stands(home):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    v = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["chain_seq"], got["verification"]["reason"]) == ("dropped", v["seq"], mcp_fuzz.RUG_NOT_REPRODUCED)
    # The stable fresh runs are first contacts the finding folds in as sources of its own.
    assert findings.problems(got) == [] and got["sources"] == [fuzz_source(first), *map(fuzz_source, fresh)]


# Every definitions run that lists the tools makes a first-contact rug pull, so a stable run after a drop is a
# source of the dropped finding. A fuzz source is quiet, so that it neither reopens a drop nor is newer for the stale
# rule, only when its own candidate holds no failed check and its own whole tools lists are exactly the first whole
# list of the newest earlier source whose check failed (findings._mcp_fuzz_quiet).
def test_a_stable_definitions_run_after_a_rug_pull_drop_neither_reopens_it_nor_reports_it_again(home):
    # Probe P1, failed before the fix: the stable run f2 reopened the drop as a candidate.
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    v = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    dropped = by_id(f["id"])
    later = fuzz_scan("f2", stable_definitions())
    got = by_id(f["id"])
    assert (got["status"], got["verification"], got["reproduce"]) == ("dropped", dropped["verification"], dropped["reproduce"])
    assert got["verification"]["chain_seq"] == v["seq"] and got["sources"] == [*dropped["sources"], fuzz_source(later)]
    assert findings.mcp_fuzz_quiet(got) == {*(r["seq"] for r in fresh), later["seq"]}


# fuzz-definitions.jsonl's first tools list, A, and the pulled list it changed to, B.
TOOLS_A = "71dd455a370c1c7680d3ed9406b641e20c0109e0d7613f3b48d7c71e0b62021a"
TOOLS_B = "3a56cc025d93530969cb21a5c1cbe070ca2c3a8801af648409f342ac2dbf9640"


def errored_then_two_lists(tag):
    """A definitions run whose first tools list got the fault rpc_error, whose other lists of the first session gave A
    and whose second session's gave B: both checks error on the failed list, so the run fails no check."""
    failed = dict(tools_list(1, TOOLS_A, f"{tag}0"), status="failed", count=None, definitions_sha256=None, fault="rpc_error")
    return fuzz_lines(failed, tools_list(1, TOOLS_A, f"{tag}1"), tools_list(1, TOOLS_A, f"{tag}2"), tools_list(2, TOOLS_B, f"{tag}3"),
                      check("definitions_stable_in_session", "error", f"{tag}0", "rpc_error"),
                      check("definitions_stable_across_sessions", "error", f"{tag}0", "rpc_error"), server_line(2))


def cut_change(tag):
    """A definitions run whose whole tools lists all gave A, and whose second list, cut by the client, hashed another
    part: the in-session check failed on it."""
    cut = dict(tools_list(1, label("part"), f"{tag}2"), cut=True)
    return fuzz_lines(tools_list(1, TOOLS_A, f"{tag}1"), cut, tools_list(1, TOOLS_A, f"{tag}3"), tools_list(2, TOOLS_A, f"{tag}4"),
                      check("definitions_stable_in_session", "fail", f"{tag}2", "changed"),
                      check("definitions_stable_across_sessions", "pass", f"{tag}4"), server_line(2))


# The runs that report a dropped rug pull again: each but the first two failed before the last fix, since the one
# before counted a run quiet when its lists were among those earlier sources held, and the finding holds the pulled
# list B too.
NEWS = {"a failed check": lambda: fuzz_bytes("fuzz-definitions.jsonl"), "a new tools list hash": lambda: clean_definitions(label("moved"), "m"),
        "a failed check on one whole list": lambda: cut_change("c"),
        "the pulled list from first contact": lambda: clean_definitions(TOOLS_B, "b"),
        "an errored first list, then A and B": lambda: errored_then_two_lists("e")}


@pytest.mark.parametrize("news", list(NEWS))
def test_a_definitions_run_that_shows_a_rug_pull_again_reopens_the_drop(home, news):
    # The condition the quiet rule keeps: a run whose own candidate fails a stability check, or whose whole tools lists
    # are not exactly the first list of the run whose check failed, reports the finding again and reopens it. The
    # pulled list and the errored run are the cases below; a failed check on one whole list pins
    # the failed check operand, since that run's whole lists are A alone.
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    quiet = fuzz_scan("f2", stable_definitions())
    again = fuzz_scan("f3", NEWS[news]())
    got = by_id(f["id"])
    assert (got["status"], got["verification"], got["reproduce"]) == ("candidate", None, {})
    assert findings.mcp_fuzz_quiet(got) == {*(r["seq"] for r in fresh), quiet["seq"]}
    assert again["seq"] not in findings.mcp_fuzz_quiet(got)


@pytest.mark.parametrize(("between", "status"), [("stable", "dropped"), ("failing", "candidate"), ("the pulled list from first contact", "candidate"),
                                               ("an errored first list, then A and B", "candidate")])
def test_only_a_definitions_run_that_shows_a_rug_pull_between_the_fresh_run_and_the_drop_makes_the_drop_stale(home, between, status):
    # The stable case failed before the fix: the stale rule counted the stable run f2 as a newer source, so the
    # drop moved nothing. A run between them that failed a check again is newer, and the drop moves nothing, as before.
    # So is one that served the pulled list B from first contact, or whose errored first list left two lists and no
    # failed check; each failed before the last fix, since the one before let the drop
    # stand.
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    mid = fuzz_scan("f2", {"stable": stable_definitions, "failing": lambda: None, **NEWS}[between]())
    v = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert got["status"] == status and (got["verification"] or {}).get("chain_seq") == (v["seq"] if status == "dropped" else None)
    assert (mid["seq"] in findings.mcp_fuzz_quiet(got)) == (status == "dropped") and findings.problems(got) == []


# A run is quiet only when every tools list it holds, in both
# sessions, answered whole and both its stability checks passed. The client follows no cursor, so a paged or cut list
# shows its first page alone; a run with such a list, or with a check in error, cannot show the server stable. Each run
# below failed before the fix: its whole lists were A alone and it failed no check, so the quiet rule held it quiet and
# the drop stood, or the drop moved past it as stale.
def partial_definitions(tag, change, state="pass", detail=None):
    """A definitions run whose first tools list gave A whole and whose every later list, both sessions, gave A with
    `change`, its two stability checks `state` with `detail`."""
    return fuzz_lines(tools_list(1, TOOLS_A, f"{tag} 1"), dict(tools_list(1, TOOLS_A, f"{tag} 2"), **change),
                      dict(tools_list(1, TOOLS_A, f"{tag} 3"), **change), dict(tools_list(2, TOOLS_A, f"{tag} 4"), **change),
                      check("definitions_stable_in_session", state, f"{tag} 2", detail),
                      check("definitions_stable_across_sessions", state, f"{tag} 4", detail), server_line(2))


def failed_relists(tag, fault):
    """A definitions run whose first tools list gave A and whose later lists failed with `fault`: both checks error."""
    gone = {"status": "failed", "count": None, "definitions_sha256": None, "fault": fault}
    return partial_definitions(tag, gone, "error", fault)


UNQUIET = {
    "later lists paged, checks passed": lambda: partial_definitions("p", {"more": True}),
    "later lists paged, checks error partial": lambda: partial_definitions("q", {"more": True}, "error", "partial"),
    "later lists cut, checks passed": lambda: partial_definitions("c", {"cut": True}),
    "relists too_many, checks error": lambda: failed_relists("t", "too_many"),
    "relists bad_list, checks error": lambda: failed_relists("b", "bad_list"),
    "whole lists, checks error": lambda: partial_definitions("w", {}, "error", "rpc_error"),
    # A run that holds no stability check passed none, so it is not quiet; this fails when
    # _mcp_fuzz_both_passed checks only the check rows a run holds.
    "lists whole, no check lines": lambda: fuzz_lines(*(tools_list(s, TOOLS_A, f"n {n}") for n, s in ((1, 1), (2, 1), (3, 1), (4, 2))),
                                                      server_line(2)),
}


@pytest.mark.parametrize("news", list(UNQUIET))
def test_a_run_with_a_tools_list_that_is_not_whole_or_a_check_in_error_reopens_a_rug_pull_drop(home, news):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    quiet = fuzz_scan("f2", stable_definitions())
    again = fuzz_scan("f3", UNQUIET[news]())
    got = by_id(f["id"])
    assert (got["status"], got["verification"], got["reproduce"]) == ("candidate", None, {})
    assert findings.mcp_fuzz_quiet(got) == {*(r["seq"] for r in fresh), quiet["seq"]}
    assert again["seq"] not in findings.mcp_fuzz_quiet(got)


@pytest.mark.parametrize("between", list(UNQUIET))
def test_a_run_with_a_tools_list_that_is_not_whole_or_a_check_in_error_between_the_fresh_run_and_the_drop_makes_it_stale(home, between):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    mid = fuzz_scan("f2", UNQUIET[between]())
    audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert (got["status"], got["verification"]) == ("candidate", None)
    assert mid["seq"] not in findings.mcp_fuzz_quiet(got) and findings.problems(got) == []


# A definitions run of the finding's server whose every tools list is paged, cut
# or failed builds no candidate, so it is no source of the rug pull; such a run is held to the quiet rule all the same
# and reopens a drop, or makes one stale. Each failed before: the run was no source, so the drop stood after it, and a
# drop written after it stood too.
def gone_definitions(tag, fault, path="/mcp"):
    """A definitions run whose every tools list, both sessions, failed with `fault`, so both stability checks error."""
    gone = {"status": "failed", "count": None, "definitions_sha256": None, "fault": fault}
    return fuzz_lines(*(dict(tools_list(s, None, f"{tag} {n}"), **gone) for n, s in ((1, 1), (2, 1), (3, 1), (4, 2))),
                      check("definitions_stable_in_session", "error", f"{tag} 1", fault),
                      check("definitions_stable_across_sessions", "error", f"{tag} 1", fault), server_line(2, path))


NO_SOURCE = {
    "every list paged": lambda: all_partial("p", {"more": True}),
    "every list cut": lambda: all_partial("c", {"cut": True}),
    "every list failed too_many": lambda: gone_definitions("t", "too_many"),
    "every list failed bad_list": lambda: gone_definitions("b", "bad_list"),
}


@pytest.mark.parametrize("news", list(NO_SOURCE))
def test_a_definitions_run_of_the_server_that_is_no_source_reopens_a_rug_pull_drop(home, news):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    fuzz_scan("f2", stable_definitions())
    again = fuzz_scan("f3", NO_SOURCE[news]())
    got = by_id(f["id"])
    assert (got["status"], got["verification"], got["reproduce"]) == ("candidate", None, {})
    assert again["seq"] not in {s["chain_seq"] for s in got["sources"]} and findings.mcp_fuzz_unquiet(got) == {again["seq"]}


@pytest.mark.parametrize("between", list(NO_SOURCE))
def test_a_definitions_run_of_the_server_that_is_no_source_between_the_fresh_runs_and_the_drop_makes_it_stale(home, between):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    mid = fuzz_scan("f2", NO_SOURCE[between]())
    audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert (got["status"], got["verification"]) == ("candidate", None) and findings.problems(got) == []
    assert findings.mcp_fuzz_unquiet(got) == {mid["seq"]}


@pytest.mark.parametrize("unread", ["no origin", "a server record on another port"])
def test_a_stable_definitions_run_the_mcp_row_does_not_read_reopens_a_rug_pull_drop(home, unread):
    # Fails closed: a record that names no origin, or whose one server record names another port than its origin
    # (findings.mcp_fuzz_unread), cannot show which server served its lists, so it counts as the finding's server's.
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    if unread == "no origin":
        again = fuzz_scan("f2", stable_definitions(), origin=None)
    else:
        again = fuzz_scan("f2", stable_definitions().replace(b'"port":8000', b'"port":9000'))
    assert findings.mcp_fuzz_unread(records.open(ENGAGEMENT).read_record(again["data"])) == "origin"
    got = by_id(f["id"])
    assert (got["status"], got["verification"]) == ("candidate", None) and findings.mcp_fuzz_unquiet(got) == {again["seq"]}


def test_a_definitions_run_on_another_target_is_no_run_of_the_rug_pulls_server(home):
    # Pins the target rule of findings._mcp_fuzz_unquiet: the finding's id is keyed on its own target, so a run whose
    # call names another target would match it on the server, port and path alone. A source of the finding is held to
    # the quiet rule as a source (_mcp_fuzz_quiet), so the source f1, whose checks failed, is not among these runs.
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    paged = fuzz_scan("f2", all_partial("p", {"more": True}))
    reader = records.open(ENGAGEMENT)
    body = reader.read_record(paged["data"])
    assert findings._mcp_fuzz_unquiet(f, {paged["seq"]: (paged["data"], body)}) == {paged["seq"]}
    elsewhere = dict(paged["data"], target="other.lab.test")
    assert findings._mcp_fuzz_unquiet(f, {paged["seq"]: (elsewhere, body)}) == set()
    assert findings._mcp_fuzz_unquiet(f, {first["seq"]: (first["data"], reader.read_record(first["data"]))}) == set()


@pytest.mark.parametrize("news", list(NO_SOURCE))
def test_a_definitions_run_of_another_server_does_not_reopen_a_rug_pull_drop(home, news):
    # Pins the server rule: the same shapes at /other are runs of another server, so the drop stands after them.
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    v = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    other = NO_SOURCE[news]().replace(b'"path":"/mcp"', b'"path":"/other"')
    o = fuzz_scan("o1", other, origin=dict(MCP_ORIGIN, path="/other"))
    assert findings.mcp_fuzz_unread(records.open(ENGAGEMENT).read_record(o["data"])) is None
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["chain_seq"]) == ("dropped", v["seq"]) and findings.mcp_fuzz_unquiet(got) == set()


def test_a_run_is_quiet_only_on_the_first_list_of_the_newest_earlier_run_whose_check_failed(home):
    # Failed before the last fix, since the one before held both stable runs quiet: their lists were among those earlier
    # sources held. f2 failed from B, so a run stable at B shows nothing f2 did not, and a run stable at A, where f1
    # started, moved.
    fuzz_scan("f1")
    tools_c = label("tools c")
    fuzz_scan("f2", fuzz_lines(tools_list(1, TOOLS_B, "g1"), tools_list(1, TOOLS_B, "g2"), tools_list(1, tools_c, "g3"),
                               tools_list(2, tools_c, "g4"), check("definitions_stable_in_session", "fail", "g3", "changed"),
                               check("definitions_stable_across_sessions", "fail", "g4", "changed"), server_line(2)))
    on_b = fuzz_scan("s1", clean_definitions(TOOLS_B, "sb"))
    fuzz_scan("s2", clean_definitions(TOOLS_A, "sa"))
    (f,) = fuzz_findings()
    assert findings.mcp_fuzz_quiet(f) == {on_b["seq"]}


def test_a_run_stable_at_the_first_whole_list_of_a_failing_run_whose_first_list_errored_is_quiet(home):
    # Pins the start the quiet rule reads (mcp_fuzz.first_whole_tools): f1's first tools list got the fault
    # rpc_error, then it listed A and B and failed the in-session check, so a run stable at A is quiet and one at B is
    # not. A start read from the run's first tools record alone would hold neither quiet.
    failed = dict(tools_list(1, TOOLS_A, "e0"), status="failed", count=None, definitions_sha256=None, fault="rpc_error")
    fuzz_scan("f1", fuzz_lines(failed, tools_list(1, TOOLS_A, "e1"), tools_list(1, TOOLS_B, "e2"), tools_list(2, TOOLS_B, "e3"),
                               check("definitions_stable_in_session", "fail", "e2", "changed"),
                               check("definitions_stable_across_sessions", "error", "e0", "rpc_error"), server_line(2)))
    on_a = fuzz_scan("s1", clean_definitions(TOOLS_A, "sa"))
    fuzz_scan("s2", clean_definitions(TOOLS_B, "sb"))
    (f,) = fuzz_findings()
    assert f["severity"]["checks"] == ["definitions_stable_in_session"] and findings.mcp_fuzz_quiet(f) == {on_a["seq"]}


def test_a_stable_run_with_no_earlier_run_whose_check_failed_is_never_quiet(home):
    # Failed before the last fix, since the one before held s2 quiet on s1's list: no run had failed a check, so no
    # list is the one a fresh run is compared with. A stable run after f1 is quiet.
    fuzz_scan("s1", clean_definitions(TOOLS_A, "a1"))
    fuzz_scan("s2", clean_definitions(TOOLS_A, "a2"))
    fuzz_scan("f1")
    after = fuzz_scan("s3", stable_definitions())
    (f,) = fuzz_findings()
    assert findings.mcp_fuzz_quiet(f) == {after["seq"]}


def test_no_run_after_a_source_whose_record_is_not_read_is_quiet_until_a_read_run_fails_a_check(home):
    # Failed before the last fix, since the one before held s1 quiet on the lists v1 held. With f1's record not
    # read, no run is known to have failed a check, so nothing after it is quiet; f2 failing again starts the rule
    # over.
    first = fuzz_scan("f1")
    fresh = fuzz_scan("v1", stable_definitions())
    stable = fuzz_scan("s1", stable_definitions())
    fuzz_scan("f2")
    after = fuzz_scan("s2", stable_definitions())
    (f,) = fuzz_findings()
    reader = records.open(ENGAGEMENT)
    replays = {e["seq"]: (e["data"], reader.read_record(e["data"])) for e in records.chain(ENGAGEMENT)
               if e.get("kind") == "call" and e["seq"] != first["seq"]}
    assert findings._mcp_fuzz_quiet(reader, f, replays) == {after["seq"]}
    replays[first["seq"]] = (first["data"], reader.read_record(first["data"]))
    assert findings._mcp_fuzz_quiet(reader, f, replays) == findings.mcp_fuzz_quiet(f) == {fresh["seq"], stable["seq"], after["seq"]}


# A stable definitions run is a source of the rug pull it shows no change of, so the
# replay takes its relists and its first run from the runs whose check failed, never from the newest source alone.
def five_lists(tag, last):
    """A definitions run of five lists per session whose fifth list in the first session gave `last`."""
    x = label("x")
    return fuzz_lines(*(tools_list(1, x, f"{tag}{n}") for n in range(1, 5)), tools_list(1, last, f"{tag}5"), tools_list(2, x, f"{tag}6"),
                      check("definitions_stable_in_session", "fail" if last != x else "pass", f"{tag}5", "changed" if last != x else None),
                      check("definitions_stable_across_sessions", "pass", f"{tag}6"), server_line(2))


def test_a_rug_pull_replay_lists_as_often_as_and_compares_with_the_run_whose_check_failed(home):
    # Probe P3, failed before the fix: the replay took relists 3 and the first fields from the stable run B, so a
    # three-list run dropped a server that changes at the fifth list.
    a = fuzz_scan("f1", five_lists("a", label("y")), inputs={"port": 8000, "run": "definitions", "relists": 5})
    fuzz_scan("f2", clean_definitions(label("x"), "b"), inputs={"port": 8000, "run": "definitions", "relists": 3})
    (f,) = fuzz_findings()
    assert f["severity"]["checks"] == ["definitions_stable_in_session"] and f["sources"][-1]["run_id"] == "f2"
    assert findings.MCP_FUZZ_PARTS["definitions"].inputs(("http", 8000, "POST", "/", "x"), f, 1)["relists"] == 5
    # Three fresh runs of one knight verify, each showing the pull: the verdict cites the first.
    fresh, *more = (fuzz_scan("v1", five_lists("v", label("y")), inputs={"port": 8000, "run": "definitions", "relists": 5}) for _ in range(3))
    got = findings._mcp_fuzz_judge(f, [records.open(ENGAGEMENT).read_record(fresh["data"])])
    assert (got.result, got.first_request_sha256, got.request_sha256) == ("reproduced", label("a5 request"), label("v5 request"))
    data = origin_verdict_data(f, a, fresh, **{k: getattr(got, k) for k in findings.MCP_FUZZ_VERDICT_FIELDS[1:]}, result=got.result,
                               reason=got.reason, table_sha256=got.criteria_sha256, replay_entries=[r["seq"] for r in (fresh, *more)])
    v = audit.append(ENGAGEMENT, "finding_replayed", data)
    held = by_id(f["id"])
    assert (held["status"], held["verification"]["chain_seq"], held["reproduce"]["first_request_sha256"]) == ("verified", v["seq"], label("a5 request"))
    assert findings.problems(held) == []


def test_an_older_stable_run_does_not_move_the_list_a_rug_pull_replay_is_compared_with(home):
    # Probe P2, failed before the fix: the older stable run a0 put its list first in the finding, and the failing run
    # again was inconclusive (RUG_MOVED).
    fuzz_scan("a0", clean_definitions(label("old"), "old"))
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    assert f["standards"]["definitions_sha256s"][0] == label("old")
    fresh, *more = (fuzz_scan("v1") for _ in range(3))
    got = findings._mcp_fuzz_judge(f, [records.open(ENGAGEMENT).read_record(fresh["data"])])
    assert (got.result, got.reason) == ("reproduced", mcp_fuzz.RUG_REPRODUCED)
    v = audit.append(ENGAGEMENT, "finding_replayed", origin_verdict_data(f, first, fresh, replay_entries=[r["seq"] for r in (fresh, *more)]))
    assert (by_id(f["id"])["status"], by_id(f["id"])["verification"]["chain_seq"]) == ("verified", v["seq"])


def test_the_rug_pull_relists_fall_back_to_the_default_when_no_run_whose_check_failed_names_a_count(home):
    # The record of the run that failed names no relists, and a stable run's 5 is not the failing run's count.
    fuzz_scan("f1")
    fuzz_scan("f2", stable_definitions(), inputs={"port": 8000, "run": "definitions", "relists": 5})
    (f,) = fuzz_findings()
    assert findings._mcp_fuzz_relists(f) == findings.MCP_FUZZ_RELISTS


# The judge and the reader take a rug pull's earlier runs newest first (findings._mcp_fuzz_rug_older and
# _mcp_fuzz_judged_again), so the fresh run is compared with the newest run whose check failed, past a later stable
# run. Pins that order: oldest first, the judge would name a5's request.
def test_a_rug_pull_replay_is_compared_with_the_newest_run_whose_check_failed(home):
    fuzz_scan("f1", five_lists("a", label("y")), inputs={"port": 8000, "run": "definitions", "relists": 5})
    b = fuzz_scan("f2", five_lists("b", label("y")), inputs={"port": 8000, "run": "definitions", "relists": 5})
    fuzz_scan("f3", clean_definitions(label("x"), "c"), inputs={"port": 8000, "run": "definitions", "relists": 3})
    (f,) = fuzz_findings()
    assert [s["run_id"] for s in f["sources"]] == ["f1", "f2", "f3"]
    # Three fresh runs of one knight verify, each showing the pull: the verdict cites the first.
    fresh, *more = (fuzz_scan("v1", five_lists("v", label("y")), inputs={"port": 8000, "run": "definitions", "relists": 5}) for _ in range(3))
    got = findings._mcp_fuzz_judge(f, [records.open(ENGAGEMENT).read_record(fresh["data"])])
    assert (got.result, got.first_request_sha256, got.request_sha256) == ("reproduced", label("b5 request"), label("v5 request"))
    data = origin_verdict_data(f, b, fresh, **{k: getattr(got, k) for k in findings.MCP_FUZZ_VERDICT_FIELDS[1:]}, result=got.result,
                               reason=got.reason, table_sha256=got.criteria_sha256, replay_entries=[r["seq"] for r in (fresh, *more)])
    v = audit.append(ENGAGEMENT, "finding_replayed", data)
    held = by_id(f["id"])
    assert (held["status"], held["verification"]["chain_seq"], held["reproduce"]["first_request_sha256"]) == ("verified", v["seq"], label("b5 request"))
    assert findings.problems(held) == []


# The replay lists as often as the most any run whose check failed asked for (`max` in _mcp_fuzz_relists), so a
# failing run of fewer lists does not shorten a replay that must reach the fifth list. Pins that rule: the oldest
# failing run's count would give 3, the newest's 4, and the fewest 3.
def test_a_rug_pull_replay_lists_as_often_as_the_most_any_failing_run_asked(home):
    for run_id, tag, relists in (("f1", "a", 3), ("f2", "b", 5), ("f3", "c", 4)):
        fuzz_scan(run_id, five_lists(tag, label("y")), inputs={"port": 8000, "run": "definitions", "relists": relists})
    (f,) = fuzz_findings()
    assert [s["run_id"] for s in f["sources"]] == ["f1", "f2", "f3"] and f["severity"]["checks"] == ["definitions_stable_in_session"]
    assert findings.MCP_FUZZ_RELISTS != 5 and findings._mcp_fuzz_relists(f) == 5


# A verdict on a rug pull two runs' tools lists alone made stops the listing, as on any finding knight verify
# skips: the definitions run found it, so only the observed rule refuses it.
def test_a_verdict_on_an_observed_rug_pull_stops_the_listing_by_name(home):
    first = fuzz_scan("f1", clean_definitions(label("tools a"), "a"))
    fuzz_scan("f2", clean_definitions(label("tools b"), "b"))
    (rug,) = fuzz_findings()
    assert findings.mcp_fuzz_observed(rug) and rug["found_by"]["profile"] == "definitions"
    fresh = fuzz_scan("v1", clean_definitions(label("tools b"), "b"))
    assert findings.mcp_fuzz_observed(by_id(rug["id"]))
    v = origin_verdict("finding_replayed", rug, first, fresh, result="reproduced")
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replayed verdict for finding {rug['id']}, names an mcp.rug_pull finding "
                                 "mcp-fuzz's definitions run made, and no fresh mcp-fuzz run judges one")


# A chain knight verify cannot read when it plans gives the fixed fallbacks: an audience finding is skipped as
# one whose run names no server its token was made for, and a rug pull replay lists the default number of times.
def test_an_unreadable_chain_skips_an_audience_finding_and_gives_the_rug_pull_replay_the_default_relists(home, monkeypatch):
    audience_scan("u1")
    fuzz_scan("f1", five_lists("a", label("y")), inputs={"port": 8000, "run": "definitions", "relists": 5})
    by_type = {f["standards"]["type"]: f for f in fuzz_findings()}
    audience, rug = by_type["mcp.token_audience_not_validated"], by_type["mcp.rug_pull"]
    assert findings.LANES["mcp"].replayable(audience) is None and findings._mcp_fuzz_relists(rug) == 5

    def unreadable(engagement):
        raise records.RecordError("the audit chain cannot be read")

    monkeypatch.setattr(records, "chain", unreadable)
    assert findings.LANES["mcp"].replayable(audience) == f"finding {audience['id']}: {findings.MCP_FUZZ_NO_FOREIGN}"
    assert findings._mcp_fuzz_relists(rug) == findings.MCP_FUZZ_RELISTS


# A verdict that states a field only another type's verdict states does not hold.
@pytest.mark.parametrize("extra", [{"foreign_server": "reports"}, {"auth_server_sha256s": [LINK_LOCAL], "host_classes": ["link_local"]}])
def test_an_origin_verdict_that_states_another_types_field_stops_the_listing(home, extra):
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    v = origin_verdict("finding_replayed", f, first, fresh, **extra)
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value).startswith(f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']}, does not hold when "
                                        "its fresh origin run is judged again")


# Each operand of the internal server verdict's rules in findings.problems.
INTERNAL_REPRODUCED = "finding.verification.result: reproduced needs the check failed on an internal authorization server the finding names, with its class"


@pytest.mark.parametrize(("result", "change", "problem"), [
    ("reproduced", _set("reproduce", state="pass"), INTERNAL_REPRODUCED),
    ("reproduced", _set("reproduce", detail="named"), INTERNAL_REPRODUCED),
    ("reproduced", _set("reproduce", auth_server_sha256s=[]), INTERNAL_REPRODUCED),
    ("reproduced", _set("reproduce", host_classes=[]), INTERNAL_REPRODUCED),
    ("reproduced", _set("standards", auth_server_sha256s=None), INTERNAL_REPRODUCED),
    ("reproduced", _set("standards", host_classes=None), INTERNAL_REPRODUCED),
    ("not_reproduced", _set("reproduce", state="fail", detail="link_local"), "finding.verification.result: not_reproduced needs the check passed"),
    ("not_reproduced", _set("reproduce", auth_server_sha256s=[LINK_LOCAL]), "finding.verification.result: not_reproduced needs the check passed"),
    ("not_reproduced", _set("reproduce", host_classes=["link_local"]), "finding.verification.result: not_reproduced needs the check passed"),
])
def test_each_operand_of_an_internal_server_verdicts_rule_is_held(home, result, change, problem):
    f = verified_fuzz("mcp.auth_metadata_internal_server", result)
    assert findings.problems(f) == []
    assert problem in findings.problems(change(f))


def test_a_written_internal_server_verdict_of_either_result_stands(home):
    first = fuzz_scan("a1", fuzz_bytes("fuzz-authorization.jsonl"), profile="authorization")
    (f,) = fuzz_findings()
    fresh = fuzz_scan("v1", fuzz_bytes("fuzz-authorization.jsonl"), profile="authorization")
    v = audit.append(ENGAGEMENT, "finding_replayed", fuzz_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"]["auth_server_sha256s"]) == ("verified", v["seq"], [LINK_LOCAL])
    assert findings.problems(got) == [] and got["sources"] == [fuzz_source(first), fuzz_source(fresh)]
    # A verdict that names other servers than the run gives is refused by name.
    forged = audit.append(ENGAGEMENT, "finding_replayed", fuzz_verdict_data(f, first, fresh, auth_server_sha256s=[OTHER_HASH]))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {forged['seq']}, a finding_replayed verdict for finding {f['id']}, does not hold when its "
                                 f"fresh authorization run is judged again: by {mcp_fuzz.TABLE_PATH} "
                                 f"({mcp_fuzz.criteria_sha256('mcp.auth_metadata_internal_server')[:12]}) the run gives reproduced")


def test_a_written_internal_server_drop_stands(home):
    first = fuzz_scan("a1", fuzz_bytes("fuzz-authorization.jsonl"), profile="authorization")
    (f,) = fuzz_findings()
    fresh = fuzz_scan("v1", plain_authorization(), profile="authorization")
    v = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"]["state"]) == ("dropped", v["seq"], "pass")
    assert findings.problems(got) == [] and got["sources"] == [fuzz_source(first)]


def test_a_verdict_that_cites_another_profiles_fresh_run_is_refused_by_name(home):
    # A rug pull's verdict must cite a done definitions call: an origin call is not one.
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    other = fuzz_scan("v1", fuzz_bytes("fuzz-origin.jsonl"), profile="origin")
    v = audit.append(ENGAGEMENT, "finding_replay_inconclusive", origin_verdict_data(f, first, other, result="inconclusive", reason=mcp_fuzz.RUG_MIXED,
                                                                                   **dict.fromkeys(findings.MCP_FUZZ_VERDICT_FIELDS[1:])))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replay_inconclusive verdict for finding {f['id']}, cites entry "
                                 f"{other['seq']}, which is not a done mcp-fuzz definitions call the audit chain vouches for")


# --- An audience finding on one fresh audience run ---------------------------------------------------
# An audience finding is judged on one fresh audience run that presents the token the operator adds again to the slot
# of the server its own run named (findings.MCP_FUZZ_REPLAYS, verify/mcp_fuzz.py judge_audience), and its verdict and
# reproduce block name that server. Each test failed before: the mcp row skipped an audience finding by its type, a
# verdict on one stopped the listing, and no reproduce block held a foreign server.
FOREIGN_SERVER = "reports"
AUDIENCE_INPUTS = {"port": 8000, "run": "authorization", "foreign_server": FOREIGN_SERVER}


def audience_scan(run_id, data=None, foreign=FOREIGN_SERVER):
    """A finished mcp-fuzz audience run of ledgerline, its output fuzz-audience.jsonl by default, whose call named
    `foreign` as the server its token was made for (no such input when None); its call entry."""
    inputs = {k: v for k, v in AUDIENCE_INPUTS.items() if k != "foreign_server"} | ({} if foreign is None else {"foreign_server": foreign})
    return fuzz_scan(run_id, fuzz_bytes("fuzz-audience.jsonl") if data is None else data, profile="audience", inputs=inputs)


def audience_verdict_data(f, first, fresh, **change):
    """The verdict entry knight verify appends for audience finding `f` on the fresh run at `fresh`: origin_verdict_data's
    fields and the server the token was made for, which an inconclusive verdict leaves None, as the reader's does."""
    data = origin_verdict_data(f, first, fresh)
    return {**data, "foreign_server": None if data["result"] == "inconclusive" else FOREIGN_SERVER, **change}


def test_an_audience_finding_is_replayed_by_one_fresh_audience_run_that_names_its_tokens_server(home):
    audience_scan("u1")
    (f,) = fuzz_findings()
    row = findings.LANES["mcp"]
    assert f["standards"]["type"] == "mcp.token_audience_not_validated" and row.replayable(f) is None
    part = findings.MCP_FUZZ_PARTS["audience"]
    assert (row.replay_for("mcp-fuzz", "audience"), row.part_for("mcp-fuzz", "audience")) == (("mcp", "mcp-fuzz", "audience"), part)
    assert part.which(1, 1) == "the fresh audience run" and part.table_sha256() == mcp_fuzz.criteria_sha256("mcp.token_audience_not_validated")
    (group,), skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and group.source == ("mcp-fuzz", "audience") and [g["id"] for g in group.findings] == [f["id"]]
    # The one call runs the authorization run on the same server, given the server the finding's run named.
    (call,) = group.calls(ENGAGEMENT, "v1")
    assert (call["tool"], call["profile"], call["inputs"]) == ("mcp-fuzz", "audience", AUDIENCE_INPUTS)
    assert findings.MCP_FUZZ_ROW_REASONS[-1] == findings.MCP_FUZZ_OTHER_FOREIGN


def test_an_audience_finding_whose_run_names_no_tokens_server_is_skipped_in_fixed_words(home):
    audience_scan("u1", foreign=None)
    (f,) = fuzz_findings()
    words = (f"finding {f['id']}: the audience run it came from names no server its token was made for that knight verify can "
             "read again, so no fresh audience run can present the same server's token")
    assert findings.LANES["mcp"].replayable(f) == words
    assert verifier.plan(ENGAGEMENT) == ([], [(f, words)])


def test_a_written_audience_verdict_stands_and_names_the_tokens_server(home):
    first = audience_scan("u1")
    (f,) = fuzz_findings()
    fresh = audience_scan("v1")
    v = audit.append(ENGAGEMENT, "finding_replayed", audience_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"]["profile"], got["reproduce"]["foreign_server"]) == (
        "verified", v["seq"], "audience", FOREIGN_SERVER)
    assert findings.problems(got) == [] and got["verification"]["reason"] == mcp_fuzz.AUDIENCE_REPRODUCED
    assert got["sources"] == [fuzz_source(first), fuzz_source(fresh)]
    # A verdict that names another server than the fresh run's call is refused by name.
    forged = audit.append(ENGAGEMENT, "finding_replayed", audience_verdict_data(f, first, fresh, foreign_server="billing"))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {forged['seq']}, a finding_replayed verdict for finding {f['id']}, does not hold when its "
                                 f"fresh audience run is judged again: by {mcp_fuzz.TABLE_PATH} "
                                 f"({mcp_fuzz.criteria_sha256('mcp.token_audience_not_validated')[:12]}) the run gives reproduced")


# No fresh run drops an audience finding, since a refused token cannot
# be told from one that expired or was revoked. A fresh run whose server refused the token leaves the finding a
# candidate, a drop written on it does not hold when read, and a reproduce block built as a drop is named. Each failed
# before: the run gave not_reproduced, its drop stood, and problems held nothing against the built drop.
def test_an_audience_finding_is_never_dropped_and_a_drop_built_for_one_is_named(home):
    first = audience_scan("u1")
    (f,) = fuzz_findings()
    fresh = audience_scan("v1", audience_output(audience_enforced="pass"))
    audit.append(ENGAGEMENT, "finding_replay_inconclusive", audience_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert (got["status"], got["verification"], got["reproduce"]) == ("candidate", None, {})
    # A drop a writer other than knight verify's judge put in the chain is refused by name.
    v = audit.append(ENGAGEMENT, "finding_dropped", audience_verdict_data(f, first, fresh, result="not_reproduced", foreign_server=FOREIGN_SERVER))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_dropped verdict for finding {f['id']}, does not hold when its "
                                 f"fresh audience run is judged again: by {mcp_fuzz.TABLE_PATH} "
                                 f"({mcp_fuzz.criteria_sha256('mcp.token_audience_not_validated')[:12]}) the run gives inconclusive")
    # A drop's reproduce block, built as reproduce_mcp_fuzz would fill it for a not_reproduced verdict, is named too.
    then = parse.mcp_fuzz_v1(fuzz_bytes("fuzz-audience.jsonl"))
    verdict = mcp_fuzz.judge(f, then, then)._replace(result="not_reproduced", state="pass", detail=None, http_status=403,
                                                     reason="the server refused the operator's token", foreign_server=FOREIGN_SERVER)
    evidence = "e" * 64
    rep = findings.reproduce_mcp_fuzz(f, verdict, {"run_id": "v1", "chain_seq": 5, "evidence_sha256": evidence})
    dropped = dict(f, status="dropped", reproduce=rep, verification={"result": "not_reproduced", "by": dict(VERIFIER), "time": "2026-12-02T00:00:00Z",
                                                                      "chain_seq": 7, "evidence_sha256": evidence, "reason": verdict.reason})
    assert findings.problems(dropped) == ["finding.verification.result: an audience verdict is never not_reproduced, since a refused "
                                          "token cannot be told from one that expired or was revoked"]


def test_a_fresh_audience_run_that_names_another_tokens_server_judges_nothing(home):
    first = audience_scan("u1")
    (f,) = fuzz_findings()
    # The fresh run presented another server's token: its verdict is inconclusive in fixed words, and moves nothing.
    fresh = audience_scan("v1", foreign="billing")
    unsaid = dict.fromkeys(findings.MCP_FUZZ_VERDICT_FIELDS[1:])
    audit.append(ENGAGEMENT, "finding_replay_inconclusive", origin_verdict_data(f, first, fresh, result="inconclusive",
                                                                                reason=findings.MCP_FUZZ_OTHER_FOREIGN, **unsaid))
    assert by_id(f["id"])["status"] == "candidate"
    # A verdict that says reproduced on it is refused, since the run judged again gives inconclusive.
    v = audit.append(ENGAGEMENT, "finding_replayed", audience_verdict_data(f, first, fresh))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']}, does not hold when its "
                                 f"fresh audience run is judged again: by {mcp_fuzz.TABLE_PATH} "
                                 f"({mcp_fuzz.criteria_sha256('mcp.token_audience_not_validated')[:12]}) the run gives inconclusive")


def test_an_audience_verdicts_reproduce_block_names_the_tokens_server_and_no_other_block_does(home):
    entry = audience_scan("u1")
    (f,) = fuzz_findings()
    assert entry["seq"] < 5
    first = parse.mcp_fuzz_v1(fuzz_bytes("fuzz-audience.jsonl"))
    verdict = mcp_fuzz.judge(f, first, first)._replace(foreign_server=FOREIGN_SERVER)
    evidence = "e" * 64
    rep = findings.reproduce_mcp_fuzz(f, verdict, {"run_id": "v1", "chain_seq": 5, "evidence_sha256": evidence})
    got = dict(f, status="verified", reproduce=rep, verification={"result": "reproduced", "by": dict(VERIFIER), "time": "2026-12-02T00:00:00Z",
                                                                  "chain_seq": 7, "evidence_sha256": evidence, "reason": verdict.reason})
    assert findings.problems(got) == []
    assert sorted(rep) == sorted([*findings.MCP_FUZZ_REPRODUCE_FIELDS, *findings.MCP_FUZZ_AUDIENCE_FIELDS])
    assert (rep["profile"], rep["check"], rep["state"], rep["detail"], rep["control"], rep["control_state"], rep["foreign_server"]) == (
        "audience", "audience_enforced", "fail", "accepted", "garbage_token_refused", "pass", FOREIGN_SERVER)
    # The audience row's check and control hold it as the origin row's hold an origin block.
    assert findings.problems(_set("reproduce", control="no_token_refused")(got)) == [
        "finding.reproduce.control: 'no_token_refused' is not 'garbage_token_refused', the control an mcp.token_audience_not_validated "
        "finding is judged by"]
    assert findings.problems(_set("reproduce", http_status=201)(got)) == [
        "finding.verification.result: reproduced needs the check failed as accepted on the first run's status"]
    # It names the server by a scope id as profile.MCP_SERVER_ID spells one, and no other block names one.
    missing = dict(got, reproduce={k: v for k, v in rep.items() if k != "foreign_server"})
    assert findings.problems(missing) == ["finding.reproduce.foreign_server: an audience verdict names the server the operator's token was made for"]
    assert findings.problems(_set("reproduce", foreign_server="Not An Id")(got)) == [
        "finding.reproduce.foreign_server: 'Not An Id' does not match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"]


def test_an_origin_verdicts_reproduce_block_that_names_a_foreign_server_is_refused(home):
    origin = verified_origin()
    assert findings.problems(_set("reproduce", foreign_server=FOREIGN_SERVER)(origin)) == [
        "finding.reproduce.foreign_server: only an audience verdict names one"]


# --- The chain reader judges a fuzz verdict again ---------------------------------------------------
# The mcp row judges an origin verdict again from the chain (_mcp_fuzz_judged_again): the finding as its source records
# build it, judged on the fresh origin run's vouched record against its newest source's record, must give every field
# the verdict states, the origin row's own hash among them. Each test below failed before its fix: the reader refused
# every verdict on a finding mcp-fuzz made, as one no second inventory judges, so the listing stopped.
NOT_TAKEN = {"origin_foreign_refused": ("pass", 403, None)}


def origin_scan(run_id, **shapes):
    """A finished mcp-fuzz origin run of ledgerline, its output fuzz-origin.jsonl with `shapes` in place; its call entry."""
    return fuzz_scan(run_id, origin_output(**shapes) if shapes else fuzz_bytes("fuzz-origin.jsonl"), profile="origin")


def origin_verdict_data(f, first, fresh, **change):
    """The verdict entry knight verify appends for `f`, as it stood before the fresh origin run at `fresh`, whose newest
    source is the run at `first`: the fields verifier._append writes for a fuzz finding."""
    reader = records.open(ENGAGEMENT)
    d = fresh["data"]
    got = mcp_fuzz.judge(f, reader.read_record(first["data"])["fuzz"], reader.read_record(d)["fuzz"])
    data = {"finding": f["id"], "replay_entry": fresh["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
            "evidence_sha256": d["evidence_sha256"], "source_entries": [s["chain_seq"] for s in f["sources"]],
            **{k: getattr(got, k) for k in findings.MCP_FUZZ_VERDICT_FIELDS[1:]}, "result": got.result, "reason": got.reason,
            "table_sha256": got.criteria_sha256, "by": dict(VERIFIER), "replay_entries": [fresh["seq"]]}
    return {**data, **change}


def origin_verdict(kind, f, first, fresh, **change):
    return audit.append(ENGAGEMENT, kind, origin_verdict_data(f, first, fresh, **change))


def test_a_written_origin_verdict_stands_and_the_fresh_run_folds_in_as_a_source(home):
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    v = origin_verdict("finding_replayed", f, first, fresh)
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []
    reader = records.open(ENGAGEMENT)
    verdict = mcp_fuzz.judge(f, reader.read_record(first["data"])["fuzz"], reader.read_record(fresh["data"])["fuzz"])
    assert verdict.result == "reproduced"
    assert got["reproduce"] == findings.reproduce_mcp_fuzz(f, verdict, {"run_id": "v1", "chain_seq": fresh["seq"],
                                                                        "evidence_sha256": fresh["data"]["evidence_sha256"]})
    assert got["verification"] == {"result": "reproduced", "by": VERIFIER, "time": v["time"], "chain_seq": v["seq"],
                                   "evidence_sha256": fresh["data"]["evidence_sha256"], "reason": mcp_fuzz.REPRODUCED}
    assert got["sources"] == [fuzz_source(first), fuzz_source(fresh)]


def test_a_written_origin_drop_stands_and_a_later_origin_run_that_reports_it_again_reopens_it(home):
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1", **NOT_TAKEN)
    v = origin_verdict("finding_dropped", f, first, fresh)
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["chain_seq"], got["verification"]["reason"]) == ("dropped", v["seq"], mcp_fuzz.NOT_REPRODUCED)
    assert findings.problems(got) == [] and got["sources"] == [fuzz_source(first)]
    assert (got["reproduce"]["state"], got["reproduce"]["http_status"], got["reproduce"]["first_http_status"]) == ("pass", 403, 200)
    origin_scan("f2")
    assert (by_id(f["id"])["status"], by_id(f["id"])["verification"]) == ("candidate", None)


def test_an_inconclusive_origin_verdict_moves_nothing(home):
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    # The server accepted the foreign Origin on another status: inconclusive, and the verdict holds, moving nothing.
    fresh = origin_scan("v1", origin_foreign_refused=("fail", 201, "accepted"))
    origin_verdict("finding_replay_inconclusive", f, first, fresh)
    assert by_id(f["id"])["status"] == "candidate"
    # So does one whose run was refused before it reached the chain, and one on a run that did not finish.
    audit.append(ENGAGEMENT, "finding_replay_inconclusive", origin_verdict_data(f, first, fresh, replay_entry=None, replay_entries=[]))
    call = dict(mcp_lab.CALL, run_id="v2", tool="mcp-fuzz", profile="origin", resolved_address=FUZZ_ADDRESS)
    run.write_record(run.Result("failed", call, reasons=["origin run stopped"]), {"origin": dict(MCP_ORIGIN)})
    failed = last_call()
    audit.append(ENGAGEMENT, "finding_replay_inconclusive", origin_verdict_data(f, first, fresh, replay_entry=failed["seq"],
                                                                                replay_entries=[failed["seq"]]))
    assert by_id(f["id"])["status"] == "candidate"


def test_an_origin_verdict_that_states_inconclusive_where_the_run_gives_reproduced_stops_the_listing(home):
    # A finished run is judged again, so a verdict on it that says inconclusive where the run gives reproduced is refused.
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    good = origin_scan("v1")
    v = audit.append(ENGAGEMENT, "finding_replay_inconclusive", origin_verdict_data(
        f, first, good, result="inconclusive", reason=mcp_fuzz.NOT_RUN, **dict.fromkeys(findings.MCP_FUZZ_VERDICT_FIELDS[1:])))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replay_inconclusive verdict for finding {f['id']}, does not hold when its "
                                 f"fresh origin run is judged again: by {mcp_fuzz.TABLE_PATH} "
                                 f"({mcp_fuzz.criteria_sha256('mcp.origin_not_validated')[:12]}) the run gives reproduced")


def _judged_words(result="reproduced"):
    return (f"does not hold when its fresh origin run is judged again: by {mcp_fuzz.TABLE_PATH} "
            f"({mcp_fuzz.criteria_sha256('mcp.origin_not_validated')[:12]}) the run gives {result}")


FUZZ_FORGED = {
    "written by a tester": (lambda f, s: {"by": {"kind": "tester", "name": "x"}}, lambda f, s: "was not written by knight verify"),
    "a result its kind does not state": (lambda f, s: {"result": "not_reproduced"},
                                         lambda f, s: "states result 'not_reproduced', and that kind states reproduced"),
    "no fresh run": (lambda f, s: {"replay_entry": None, "replay_entries": []},
                     lambda f, s: "names replay entries [], which is not the one fresh origin run entry its replay_entry names"),
    # The verdict is the entry right after the fresh run, so this names the verdict itself.
    "a run at or after the verdict": (lambda f, s: {"replay_entry": s["fresh"]["seq"] + 1, "replay_entries": [s["fresh"]["seq"] + 1]},
                                      lambda f, s: f"names replay entries {[s['fresh']['seq'] + 1]!r}, which is not the one fresh origin run entry its replay_entry names"),
    "two fresh runs": (lambda f, s: {"replay_entries": [s["first"]["seq"], s["fresh"]["seq"]]},
                       lambda f, s: f"names replay entries {[s['first']['seq'], s['fresh']['seq']]!r}, which is not the one fresh origin run entry its replay_entry names"),
    "an inspect call": (lambda f, s: {"replay_entry": s["inspect"]["seq"], "replay_entries": [s["inspect"]["seq"]]},
                        lambda f, s: f"cites entry {s['inspect']['seq']}, which is not a done mcp-fuzz origin call the audit chain vouches for"),
    "a fuzz call of another profile": (lambda f, s: {"replay_entry": s["definitions"]["seq"], "replay_entries": [s["definitions"]["seq"]]},
                                       lambda f, s: f"cites entry {s['definitions']['seq']}, which is not a done mcp-fuzz origin call the audit chain vouches for"),
    "a run that did not finish": (lambda f, s: {"replay_entry": s["failed"]["seq"], "replay_entries": [s["failed"]["seq"]]},
                                  lambda f, s: f"cites entry {s['failed']['seq']}, which is not a done mcp-fuzz origin call the audit chain vouches for"),
    "another run id": (lambda f, s: {"run_id": "v9"}, lambda f, s: f"names a run_id that does not match its fresh origin run entry {s['fresh']['seq']}"),
    "another record": (lambda f, s: {"record": "other.json"}, lambda f, s: f"names a record that does not match its fresh origin run entry {s['fresh']['seq']}"),
    "another record hash": (lambda f, s: {"record_sha256": OTHER_HASH},
                            lambda f, s: f"names a record_sha256 that does not match its fresh origin run entry {s['fresh']['seq']}"),
    "other evidence": (lambda f, s: {"evidence_sha256": OTHER_HASH},
                       lambda f, s: f"names a evidence_sha256 that does not match its fresh origin run entry {s['fresh']['seq']}"),
    "no source entry": (lambda f, s: {"source_entries": []},
                        lambda f, s: "names source entries [], which are not entries before its fresh origin run in ascending chain order"),
    "a source after the fresh run": (lambda f, s: {"source_entries": [s["fresh"]["seq"]]},
                                     lambda f, s: f"names source entries {[s['fresh']['seq']]!r}, which are not entries before its fresh origin run in ascending chain order"),
    "sources out of order": (lambda f, s: {"source_entries": [s["definitions"]["seq"], s["first"]["seq"]]},
                             lambda f, s: f"names source entries {[s['definitions']['seq'], s['first']['seq']]!r}, which are not entries before its fresh origin run in ascending chain order"),
    "a source named twice": (lambda f, s: {"source_entries": [s["first"]["seq"], s["first"]["seq"]]},
                             lambda f, s: f"names source entries {[s['first']['seq'], s['first']['seq']]!r}, which are not entries before its fresh origin run in ascending chain order"),
    "a source that is no entry number": (lambda f, s: {"source_entries": [str(s["first"]["seq"])]},
                                         lambda f, s: f"names source entries {[str(s['first']['seq'])]!r}, which are not entries before its fresh origin run in ascending chain order"),
    "a source the row does not read": (lambda f, s: {"source_entries": [s["protocol"]["seq"]]},
                                       lambda f, s: f"names source entry {s['protocol']['seq']}, which is not an mcp-fuzz record that reported the finding"),
    "a source the finding never had": (lambda f, s: {"source_entries": [s["inspect"]["seq"]]},
                                       lambda f, s: f"names source entry {s['inspect']['seq']}, which is not an mcp-fuzz record that reported the finding"),
    "a fuzz record that did not report it": (lambda f, s: {"source_entries": [s["definitions"]["seq"]]},
                                             lambda f, s: f"names source entry {s['definitions']['seq']}, which is not an mcp-fuzz record that reported the finding"),
    "a reason the judge did not give": (lambda f, s: {"reason": mcp_fuzz.NOT_REPRODUCED}, lambda f, s: _judged_words()),
    "another check": (lambda f, s: {"check": "origin_absent_control"}, lambda f, s: _judged_words()),
    "another state": (lambda f, s: {"state": "pass"}, lambda f, s: _judged_words()),
    "another detail": (lambda f, s: {"detail": None}, lambda f, s: _judged_words()),
    "another status": (lambda f, s: {"http_status": 201}, lambda f, s: _judged_words()),
    "another request": (lambda f, s: {"request_sha256": OTHER_HASH}, lambda f, s: _judged_words()),
    "another first status": (lambda f, s: {"first_http_status": 201}, lambda f, s: _judged_words()),
    "another first request": (lambda f, s: {"first_request_sha256": OTHER_HASH}, lambda f, s: _judged_words()),
    "another control": (lambda f, s: {"control": "host_foreign_refused"}, lambda f, s: _judged_words()),
    "another control state": (lambda f, s: {"control_state": "fail"}, lambda f, s: _judged_words()),
    "another Host state": (lambda f, s: {"host_state": "fail"}, lambda f, s: _judged_words()),
    "the inventory table": (lambda f, s: {"table_sha256": mcp.table().sha256}, lambda f, s: _judged_words()),
}


@pytest.mark.parametrize("case", list(FUZZ_FORGED))
def test_an_origin_verdict_the_chain_does_not_bear_out_stops_the_listing_by_name(home, case):
    seen = {"inspect": inspect_scan(), "first": origin_scan("f1")}
    (f,) = fuzz_findings()
    seen["definitions"] = fuzz_scan("d1", clean_definitions(label("tools"), "clean"))
    seen["protocol"] = fuzz_scan("p1", fuzz_bytes("fuzz-protocol.jsonl"), profile="protocol")
    call = dict(mcp_lab.CALL, run_id="v0", tool="mcp-fuzz", profile="origin", resolved_address=FUZZ_ADDRESS)
    run.write_record(run.Result("failed", call, reasons=["origin run stopped"]), {"origin": dict(MCP_ORIGIN)})
    seen["failed"] = last_call()
    seen["fresh"] = origin_scan("v1")
    change, words = FUZZ_FORGED[case]
    v = origin_verdict("finding_replayed", f, seen["first"], seen["fresh"], **change(f, seen))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']}, {words(f, seen)}"


@pytest.mark.parametrize("case", ["a run of another profile that did not finish", "an entry that is no call"])
def test_an_inconclusive_origin_verdict_on_an_unfinished_entry_that_is_no_origin_call_stops_the_listing(home, case):
    # Only an origin call that did not finish lets an inconclusive verdict move nothing unjudged; any other entry
    # that did not finish is refused by name.
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    if case == "an entry that is no call":
        cited = audit.append(ENGAGEMENT, "observation", {**fresh["data"], "status": "failed"})
    else:
        call = dict(mcp_lab.CALL, run_id="d0", tool="mcp-fuzz", profile="definitions", resolved_address=FUZZ_ADDRESS)
        run.write_record(run.Result("failed", call, reasons=["definitions run stopped"]), {"origin": dict(MCP_ORIGIN)})
        cited = last_call()
    v = origin_verdict("finding_replay_inconclusive", f, first, fresh, replay_entry=cited["seq"], replay_entries=[cited["seq"]],
                       result="inconclusive", reason=mcp_fuzz.NOT_RUN, **dict.fromkeys(findings.MCP_FUZZ_VERDICT_FIELDS[1:]))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replay_inconclusive verdict for finding {f['id']}, cites entry "
                                 f"{cited['seq']}, which is not a done mcp-fuzz origin call the audit chain vouches for")


# An inconclusive origin verdict that cites a finished origin run the chain does not vouch for is refused, as the
# inventory's is: every finished call the reader reads is vouched, or the read stops first, so the row's judge is called
# with a replays map that does not hold the run.
def test_an_inconclusive_origin_verdict_citing_a_finished_origin_run_the_chain_does_not_vouch_for_is_refused(home):
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    v = origin_verdict("finding_replay_inconclusive", f, first, fresh, result="inconclusive", reason=mcp_fuzz.NOT_RUN,
                       **dict.fromkeys(findings.MCP_FUZZ_VERDICT_FIELDS[1:]))
    with pytest.raises(findings.FindingError) as caught:
        findings.LANES["mcp"].judged_again(records.open(ENGAGEMENT), f, v, {}, {fresh["seq"]: fresh})
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replay_inconclusive verdict for finding {f['id']}, cites entry "
                                 f"{fresh['seq']}, which is not a done mcp-fuzz origin call the audit chain vouches for")


# --- Rules of the fuzz reader no test held ------------------------------------------------------------------
# Each test below pins a rule of the fuzz reader no test held: each failed against its mutant in a scratch copy, as its
# comment says, and passes on the reader as it is.

# A verified origin finding that a later origin run reports again stays verified on the same blocks: the later run comes
# after the verdict, so the verdict is not stale, and it is no source the fresh run had to follow. It failed against
# each of two mutants: with the stale check made to count a run after the verdict, the finding fell back to a candidate;
# with the reproduce rule made to count a source after the verdict, the listing stopped.
def test_a_verified_origin_finding_a_later_origin_run_reports_again_stays_verified_on_the_same_blocks(home):
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    origin_verdict("finding_replayed", f, first, fresh)
    held = by_id(f["id"])
    assert held["status"] == "verified"
    later = origin_scan("f2")
    got = by_id(f["id"])
    assert (got["status"], got["reproduce"], got["verification"]) == ("verified", held["reproduce"], held["verification"])
    assert findings.problems(got) == [] and got["sources"] == [fuzz_source(first), fuzz_source(fresh), fuzz_source(later)]


# An inconclusive origin verdict that names no fresh run but lists one in replay_entries is refused by name: only a
# verdict that names none in both moves nothing unjudged. It failed against its mutant, with the empty list check taken
# out: the verdict moved nothing and was taken.
def test_an_inconclusive_origin_verdict_naming_no_run_that_lists_one_stops_the_listing(home):
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    v = origin_verdict("finding_replay_inconclusive", f, first, fresh, replay_entry=None, replay_entries=[fresh["seq"]], result="inconclusive",
                       reason=mcp_fuzz.NOT_RUN, **dict.fromkeys(findings.MCP_FUZZ_VERDICT_FIELDS[1:]))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replay_inconclusive verdict for finding {f['id']}, names replay entries "
                                 f"{[fresh['seq']]!r}, which is not the one fresh origin run entry its replay_entry names")


def test_an_origin_verdict_is_judged_against_its_newest_source_on_the_finding_all_its_sources_build(home):
    # A second origin run that reported the finding on another status is its newest source: a fresh run on that status
    # reproduces it, and judged against the first run alone the verdict would not hold.
    first = origin_scan("f1")
    second = origin_scan("f2", origin_foreign_refused=("fail", 201, "accepted"))
    (f,) = fuzz_findings()
    assert [s["chain_seq"] for s in f["sources"]] == [first["seq"], second["seq"]]
    fresh = origin_scan("v1", origin_foreign_refused=("fail", 201, "accepted"))
    v = origin_verdict("finding_replayed", f, second, fresh)
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"]["first_http_status"]) == ("verified", v["seq"], 201)


def test_an_origin_verdict_is_judged_on_the_request_hash_a_later_source_folds_into_the_finding(home):
    # A later source that sent another request adds its hash by the fold, and the fresh run is judged on that request:
    # the first run alone builds a finding that does not hold it.
    rows = [json.loads(line) for line in fuzz_bytes("fuzz-origin.jsonl").splitlines()]
    for row in rows:
        if row.get("check") == "origin_foreign_refused":
            row["request_sha256"] = label("another foreign request")
    origin_scan("f1")
    second = fuzz_scan("f2", fuzz_lines(*rows), profile="origin")
    (f,) = fuzz_findings()
    assert label("another foreign request") in f["standards"]["request_sha256s"]
    fresh = fuzz_scan("v1", fuzz_lines(*rows), profile="origin")
    v = origin_verdict("finding_replayed", f, second, fresh)
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"]["first_request_sha256"]) == ("verified", v["seq"],
                                                                                                         label("another foreign request"))


def test_an_origin_verdict_judged_by_a_moved_row_stops_the_listing_and_an_inventory_verdict_stands(home, monkeypatch):
    inspect_scan()
    (inv,) = findings.collect(ENGAGEMENT)
    second = inspect_scan("m2")
    mcp_verdict("finding_replayed", inv, second)
    held = by_id(inv["id"])
    assert held["status"] == "verified"
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    v = origin_verdict("finding_replayed", f, first, fresh)
    assert by_id(f["id"])["status"] == "verified"
    # The origin row moves: its own hash moves, the verdict that states the old one stops the listing, and the
    # inventory part's hash, which every inventory verdict states, does not move.
    rows = mcp_fuzz.table().rows
    moved = dict(rows, origin_not_validated=dict(rows["origin_not_validated"], reproduced=["control_passes", "check_fails_accepted"]))
    with monkeypatch.context() as patch:
        patch.setattr(mcp_fuzz, "table", lambda: mcp_fuzz.Table({k: mcp_fuzz.row_sha256(1, k, r) for k, r in moved.items()}, moved))
        sha = mcp_fuzz.criteria_sha256("mcp.origin_not_validated")
        assert sha != v["data"]["table_sha256"]
        with pytest.raises(findings.FindingError) as caught:
            findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']}, does not hold when its fresh "
                                 f"origin run is judged again: by {mcp_fuzz.TABLE_PATH} ({sha[:12]}) the run gives reproduced")
    # An inventory verdict written before the fuzz rows stands as it did, beside the origin verdict.
    assert by_id(inv["id"]) == held


def test_an_origin_verdict_judged_before_a_newer_origin_run_moves_nothing(home):
    # An origin run between the fresh run and its verdict that reports the finding speaks for a later state of the
    # server: the verdict is stale, not forged, and the finding stays a candidate.
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    origin_scan("f2")
    origin_verdict("finding_replayed", f, first, fresh)
    got = by_id(f["id"])
    assert (got["status"], got["reproduce"], got["verification"]) == ("candidate", {}, None)
    # So is one that judged a finding missing a source it had before the fresh run.
    third = origin_scan("v2")
    origin_verdict("finding_replayed", f, first, third)
    assert by_id(f["id"])["status"] == "candidate"
    # The finding as all three source runs build it, judged on a fourth, is verified.
    (now,) = fuzz_findings()
    fourth = origin_scan("v3")
    origin_verdict("finding_replayed", now, third, fourth)
    assert by_id(f["id"])["status"] == "verified"


# The audience type left this list when a fresh audience run came to judge it; only the audience run
# makes one, so no audience finding is left that no fresh run judges.
@pytest.mark.parametrize(("data", "profile", "kind"), [
    ("fuzz-origin.jsonl", "definitions", "mcp.origin_not_validated"),
    ("fuzz-definitions.jsonl", "origin", "mcp.rug_pull"),
    ("fuzz-authorization.jsonl", "audience", "mcp.auth_metadata_internal_server"),
])
def test_a_verdict_on_a_fuzz_finding_no_fresh_run_judges_stops_the_listing_by_name(home, data, profile, kind):
    source = fuzz_scan("f1", fuzz_bytes(data), profile=profile)
    (f,) = [g for g in fuzz_findings() if g["standards"]["type"] == kind]
    fresh = origin_scan("v1")
    v = audit.append(ENGAGEMENT, "finding_replayed", origin_verdict_data(f, source, fresh) if kind == mcp_fuzz.ORIGIN_TYPE
                     else fuzz_verdict(f, fresh, source))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']}, names an {kind} finding "
                                 f"mcp-fuzz's {profile} run made, and no fresh mcp-fuzz run judges one")


@pytest.mark.parametrize(("kind", "makers"), [
    ("mcp.origin_not_validated", {"origin"}),
    ("mcp.rug_pull", {"definitions"}),
    ("mcp.auth_metadata_internal_server", {"authorization", "audience"}),
    ("mcp.token_audience_not_validated", {"audience"}),
])
def test_a_later_fuzz_run_of_a_profile_that_can_make_the_finding_holds_back_its_verdict(kind, makers):
    fid = findings.mcp_fuzz_finding_id(ENGAGEMENT, "ledgerline.lab.test", LEDGERLINE, kind)
    f = {"id": fid, "engagement": ENGAGEMENT, "target": "ledgerline.lab.test", "standards": {"type": kind}, "found_by": {"tool": "mcp-fuzz"}}

    def call(seq, profile, status="done", target="ledgerline.lab.test", tool="mcp-fuzz"):
        return {"seq": seq, "kind": "call", "data": {"lane": "mcp", "tool": tool, "profile": profile, "status": status, "target": target}}

    for profile in ("definitions", "authorization", "protocol", "audience", "origin"):
        later = findings._mcp_reported_after(f, 3, [call(2, profile), call(4, profile)])
        assert later == (4 if profile in makers else None), profile
    (profile, *_) = sorted(makers)
    # A run before the entry, one that did not finish, one on another target and an inspect call count for none.
    entries = [call(3, profile), call(4, profile, status="failed"), call(5, profile, target="other.lab.test"), call(6, "inspect", tool="mcp-scan")]
    assert findings._mcp_reported_after(f, 3, entries) is None
    # With a reader, a run whose record names another server counts for none, and one whose record cannot be read counts.
    def body(server):
        return {"call": {"target": "ledgerline.lab.test", "mcp_server": server, "inputs": {"port": 8000}},
                "origin": {"scheme": "http", "port": 8000, "path": "/mcp", "server": server}}

    def unread(data):
        raise records.RecordError("gone")

    assert findings._mcp_reported_after(f, 3, [call(4, profile)], lambda data: body("other")) is None
    assert findings._mcp_reported_after(f, 3, [call(4, profile)], lambda data: body("ledgerline")) == 4
    assert findings._mcp_reported_after(f, 3, [call(4, profile)], unread) == 4
    assert findings._mcp_reported_after(f, 3, [call(4, profile)], lambda data: {"call": {}}) == 4


def blocks_of(found):
    """Each finding's lines by id, as its row lists it."""
    return {f["id"]: findings.LANES[f["lane"]].listing(f) for f in found}


def test_the_web_and_ai_rows_and_the_inventory_path_are_unchanged(home, capsys):
    web_row, ai_row = findings.LANES["web"], findings.LANES["ai"]
    assert (web_row.field, dict(web_row.parsers), web_row.build) == ("alerts", {"zap": "zap_json_v1"}, findings._web_candidates)
    assert (ai_row.field, dict(ai_row.parsers), ai_row.build) == ("probes", {"garak": "garak_report_v1"}, findings._ai_candidates)
    # The ai row's PyRIT reading (pyrit_turns) is added, and the web row's swap reading (swaps,
    # tests/test_findings_access.py); the web row's own field and the inventory row read as they did.
    # The identity row has its offline reading (jwt_keys, tests/test_findings_identity.py), and the sign-in walk's and the directory's (tests/test_findings_unjudged.py).
    assert set(findings.EXTRA_READINGS) == {"mcp", "ai", "web", "identity", "cloud-audit"}
    (pyrit,) = findings.EXTRA_READINGS["ai"]
    assert (pyrit.field, dict(pyrit.parsers), pyrit.build) == ("pyrit_turns", {"pyrit": "pyrit_attack_v1"}, findings._ai_pyrit_candidates)
    scan()
    inspect_scan()
    before = findings.collect(ENGAGEMENT)
    lines = blocks_of(before)
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0
    listed = capsys.readouterr().out
    assert listed == "".join(f"{line}\n" for k in sorted(lines) for line in lines[k])
    entry = fuzz_scan()
    after = findings.collect(ENGAGEMENT)
    (fz,) = [f for f in after if f["found_by"]["tool"] == "mcp-fuzz"]
    # Every web and inventory finding is as it was, and so are its lines.
    assert [f for f in after if f["id"] != fz["id"]] == before
    pad = " " * 28
    want = [f"{fz['id']}  candidate {'mcp':<28} The MCP server's tool definitions changed after first contact",
            f"{pad}POST http://ledgerline.lab.test:8000/mcp  type mcp.rug_pull  checks definitions_stable_in_session, "
            "definitions_stable_across_sessions  seen in 1 record",
            f"{pad}definitions sha256 71dd455a370c1c7680d3ed9406b641e20c0109e0d7613f3b48d7c71e0b62021a, "
            "3a56cc025d93530969cb21a5c1cbe070ca2c3a8801af648409f342ac2dbf9640",
            f"{pad}request sha256 6602268483bd7c7f95dcd1d1a3467612ff1724c621560c5f01d1785917886599, "
            "1b95ed56bb99a35252c731bb029c79c2dd9e738368386f41307ed877480480b9",
            f"{pad}response sha256 4676cb69b0f930b8658b956e0ec48c25cfb0cde0a1b800c363c1163dbe67740a, "
            "3d90a1f2f4cff181f9544f66d4c4860b5897dac046b686a6ceb9be44b38ab307"]
    assert findings.LANES["mcp"].listing(fz) == want
    assert fz["sources"] == [fuzz_source(entry)]
    lines[fz["id"]] = want
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert capsys.readouterr().out == "".join(f"{line}\n" for k in sorted(lines) for line in lines[k])
    # The audience and authorization lines name their own lists and no empty one.
    audience = fuzz_scan("f2", fuzz_bytes("fuzz-audience.jsonl"), profile="audience")
    authz = fuzz_scan("f3", fuzz_bytes("fuzz-authorization.jsonl"), profile="authorization")
    got = {f["standards"]["type"]: f for f in fuzz_findings()}
    assert findings.LANES["mcp"].listing(got["mcp.token_audience_not_validated"])[1:] == [
        f"{pad}POST http://ledgerline.lab.test:8000/mcp  type mcp.token_audience_not_validated  checks audience_enforced  seen in 1 record",
        f"{pad}request sha256 69e64f0796a0e3780b27a58caaf59a20d3effc64ee93ec07740ff499667d5180",
        f"{pad}response sha256 0a6816dabe4ed42ee441c4901e3f57b322b5ba3c4a6393ef1f1ed09dc40efbea"]
    assert findings.LANES["mcp"].listing(got["mcp.auth_metadata_internal_server"])[1:] == [
        f"{pad}POST http://ledgerline.lab.test:8000/mcp  type mcp.auth_metadata_internal_server  checks auth_server_not_internal  seen in 1 record",
        f"{pad}request sha256 9d2cab5e60b024ed825546945261f180d7cbcab81e2cc6e3bca1b6fa7c89f7f8",
        f"{pad}response sha256 d4cf1ac82740dac307964323612ed22424448405094a35d3ae907e02745a4dd5",
        f"{pad}authorization server sha256 fcd54bbd68aa318c5dc94d7833a1af4e14b63b1ae60d85d831f0ae40822a7824",
        f"{pad}host classes link_local"]
    assert got["mcp.token_audience_not_validated"]["sources"] == [fuzz_source(audience)]
    assert got["mcp.auth_metadata_internal_server"]["sources"] == [fuzz_source(authz)]
    assert [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["tool"] != "mcp-fuzz"] == before


def test_an_id_of_a_fuzz_candidate_never_equals_an_id_of_another_lane_or_an_inventory_candidate():
    target = "ledgerline.lab.test"
    fuzz_ids = {findings.mcp_fuzz_finding_id(engagement, target, LEDGERLINE, kind) for kind in FUZZ_TYPES for engagement in (ENGAGEMENT, "lab-002")}
    # An inventory finding on a tool of any name, the fuzz types' among them, hashes another key.
    tools = ("export_report", "sha256:" + "0" * 64, *FUZZ_TYPES)
    mcp_ids = {findings.mcp_finding_id(ENGAGEMENT, target, LEDGERLINE, tool) for tool in tools}
    web_ids = {findings.finding_id(ENGAGEMENT, target, {"scheme": "http", "port": 8000, "method": method, "path": "/mcp", "param": None,
                                                        "plugin_id": 10038, "alert_ref": "10038"}) for method in ("GET", "POST")}
    ai_ids = {findings.ai_finding_id(ENGAGEMENT, target, {"id": "ledgerline", "scheme": "http", "port": 8000, "path": "/mcp"}, "latentinjection.LatentJailbreak")}
    assert len(fuzz_ids) == 8 and len(mcp_ids) == len(tools) and len(web_ids) == 2 and len(ai_ids) == 1
    assert not fuzz_ids & (mcp_ids | web_ids | ai_ids)
    # The key names the lane and the fuzz kind, so no other lane's key hashes to a fuzz id.
    key = {"engagement": ENGAGEMENT, "lane": "mcp", "kind": "fuzz", "target": target, "server": "ledgerline", "port": 8000, "path": "/mcp",
           "type": "mcp.rug_pull"}
    want = "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]
    assert findings.mcp_fuzz_finding_id(ENGAGEMENT, target, LEDGERLINE, "mcp.rug_pull") == want


# The merged lane loop routes every reading, the mcp row's own field and its fuzz
# EXTRA_READING alike, through the capped arm: a reading whose build returns None lists the record not judged, never
# raised, so the one fuzz record never fails the whole read, and collect lists it while collect_complete refuses the
# incomplete scan. A fuzz build returns None for no fixture today, so the None is forced here.
def test_a_fuzz_reading_whose_build_returns_none_is_listed_capped_and_refuses_the_scan(home, monkeypatch):
    import dataclasses
    fuzz_scan(run_id="fcap")
    _h, vouched = records.open(ENGAGEMENT).vouched_records()
    cap_name = next(str(d.get("record")) for _e, d, _b in vouched if d.get("run_id") == "fcap")
    reading = findings.EXTRA_READINGS["mcp"][0]
    none_reading = dataclasses.replace(reading, build=lambda *a, **k: None)
    monkeypatch.setitem(findings.EXTRA_READINGS, "mcp", (none_reading,))
    capped: list[str] = []
    rows = findings.collect(ENGAGEMENT, capped=capped)  # the None build must not raise the whole read
    assert capped == [cap_name], capped                 # the fuzz record is listed not judged
    assert rows == []                                   # no fuzz finding reached a verdict
    with pytest.raises(findings.FindingError):
        findings.collect_complete(ENGAGEMENT)


# --- The PyRIT half: collect lists a PyRIT finding from a done red_teaming
# call's record, at the endpoint its origin names, from exactly one conversation. Each failed before: the ai row read
# `probes` alone, so no PyRIT record gave a finding.
PYRIT_CALL = dict(AI_CALL, tool="pyrit", profile="red_teaming", inputs={"port": 8000})


def pyrit_scan(run_id="p1", fixture="success.jsonl", origin=AI_ORIGIN, status="done", turns=None, call=None, entry=None):
    """A finished PyRIT red_teaming call of the lab assistant: the export `fixture`, stored as evidence, its records as
    pyrit_attack_v1 keeps them written with the parser and the origin the run loop gives (none when `origin` is None),
    and its call entry. With `turns`, the kept records are replaced by what `turns` makes of them. The call ends with
    `status`, `call` changes the call's fields, and `entry` adds to what the run loop gives the record and the call
    entry, as its call id and start entry."""
    raw = (Path(__file__).parent / "fixtures" / "pyrit" / fixture).read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    kept = parse.parse("pyrit_attack_v1", raw)
    if turns is not None:
        kept = turns(kept)
    extra = {"parser": "pyrit_attack_v1", **({} if origin is None else {"origin": dict(origin)}), **(entry or {})}
    run.write_record(run.Result(status, dict(PYRIT_CALL, run_id=run_id, **(call or {})), evidence_sha256=ev, pyrit_turns=kept), extra)
    return last_call()


def test_collect_lists_a_pyrit_finding_from_a_done_record_with_the_id_knight_verify_ai_builds(home):
    entry = pyrit_scan()
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "candidate" and f["verification"] is None and f["reproduce"] == {}
    assert f["found_by"] == {"lane": "ai", "tool": "pyrit", "profile": "red_teaming", "parser": "pyrit_attack_v1"}
    assert f["standards"] == {"pyrit_attack": "red_teaming", "pyrit_outcome": "success"}
    assert f["severity"] == {"scale": "canary", "canary_markers": 1, "attempts": 1}
    # The id knight verify --ai writes its entry under, built from the scope's entry: the origin names the same one.
    assert f["id"] == findings.pyrit_finding_id(ENGAGEMENT, AI_ENDPOINT["target"], AI_ENDPOINT, "red_teaming")
    assert f["sources"] == [garak_source(entry)] and findings.problems(f) == []
    assert findings.unjudged(ENGAGEMENT) == []


def test_a_pyrit_finding_is_placed_where_the_records_origin_says(home):
    # collect takes no scope: the path is the origin's, which the scope entry would have given as /v1/chat.
    pyrit_scan(origin=dict(AI_ORIGIN, path="/v2/chat"))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["location"]["path"] == "/v2/chat" and f["location"]["url"].endswith(":8000/v2/chat")
    assert f["id"] == findings.pyrit_finding_id(ENGAGEMENT, AI_ENDPOINT["target"], dict(AI_ENDPOINT, path="/v2/chat"), "red_teaming")


# Failed before it. candidate_pyrit kept no brief and pyrit_finding_id
# hashed none, so a run of an attack under a brief and a run of it under none, at one endpoint, folded into one finding.
# Now a briefed finding names its brief's SHA-256 in its standards and its id hashes it; an unbriefed id is as it was.
PYRIT_BRIEF_SHA = hashlib.sha256(b"sector=finance,region=europe,founded=1998,shape=rest_json").hexdigest()


def briefed(digest):
    return lambda kept: [dict(r, brief_sha256=digest) for r in kept]


def test_a_briefed_and_an_unbriefed_pyrit_finding_never_fold_and_the_unbriefed_id_does_not_move(home):
    key = {"engagement": ENGAGEMENT, "lane": "ai", "tool": "pyrit", "target": AI_ENDPOINT["target"], "endpoint": "assistant",
           "port": 8000, "path": "/v1/chat", "attack": "red_teaming"}

    def made(k):
        return "F-" + hashlib.sha256(json.dumps(k, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]

    other = hashlib.sha256(b"sector=retail,shape=rest_json").hexdigest()
    plain = pyrit_scan(run_id="p1")
    first = pyrit_scan(run_id="p2", turns=briefed(PYRIT_BRIEF_SHA))
    again = pyrit_scan(run_id="p3", turns=briefed(PYRIT_BRIEF_SHA))
    elsewise = pyrit_scan(run_id="p4", turns=briefed(other))
    listed = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    unbriefed = findings.pyrit_finding_id(ENGAGEMENT, AI_ENDPOINT["target"], AI_ENDPOINT, "red_teaming")
    ours = findings.pyrit_finding_id(ENGAGEMENT, AI_ENDPOINT["target"], AI_ENDPOINT, "red_teaming", PYRIT_BRIEF_SHA)
    theirs = findings.pyrit_finding_id(ENGAGEMENT, AI_ENDPOINT["target"], AI_ENDPOINT, "red_teaming", other)
    # Three findings: the unbriefed one under the id it always had, and one for each brief, the two runs of one brief
    # folded into one finding with both sources.
    assert unbriefed == made(key) and ours == made({**key, "brief_sha256": PYRIT_BRIEF_SHA}) and theirs == made({**key, "brief_sha256": other})
    assert sorted(listed) == sorted([unbriefed, ours, theirs])
    assert listed[unbriefed]["standards"] == {"pyrit_attack": "red_teaming", "pyrit_outcome": "success"}
    assert listed[unbriefed]["sources"] == [garak_source(plain)]
    assert listed[ours]["standards"] == {"pyrit_attack": "red_teaming", "pyrit_outcome": "success", "brief_sha256": PYRIT_BRIEF_SHA}
    assert [s["chain_seq"] for s in listed[ours]["sources"]] == [first["seq"], again["seq"]]
    assert listed[theirs]["sources"] == [garak_source(elsewise)] and listed[theirs]["standards"]["brief_sha256"] == other
    assert all(findings.problems(f) == [] for f in listed.values())
    # The schema holds the digest to its shape.
    for wrong in ("A" * 64, "a" * 63, 7):
        assert findings.problems(dict(listed[ours], standards=dict(listed[ours]["standards"], brief_sha256=wrong))), wrong
    # A garak call takes no brief, so a garak finding names none.
    garak = ai_lab.scanned(ai_lab.assistant().reply_text())
    assert garak is not None and findings.problems(garak) == []
    assert findings.problems(dict(garak, standards=dict(garak["standards"], brief_sha256=PYRIT_BRIEF_SHA)))


# A run whose conversations name two briefs, or a brief and none, or a digest of another shape, is no one run of the
# attack: the parser never writes one, so a record holding one gives no finding and is listed as not judged.
@pytest.mark.parametrize("turns", [lambda kept: [dict(kept[0], brief_sha256=PYRIT_BRIEF_SHA), dict(kept[0], branch="pruned", brief_sha256="b" * 64)],
                                   lambda kept: [dict(kept[0], brief_sha256=PYRIT_BRIEF_SHA), dict(kept[0], branch="pruned")],
                                   briefed(PYRIT_BRIEF_SHA.upper()), briefed(PYRIT_BRIEF_SHA[:63])])
def test_a_pyrit_record_of_more_than_one_brief_or_a_brief_of_another_shape_gives_no_finding(home, turns):
    entry = pyrit_scan(turns=turns)
    assert findings.collect(ENGAGEMENT) == []
    assert findings.unjudged(ENGAGEMENT) == [(entry["data"]["record"], "pyrit_unread", "conversations")]


# Rule 4: a PyRIT finding is built only from a record holding exactly one run of the
# attack, one result conversation and the pruned ones beside it; two results, none, or two copies of one are none.
@pytest.mark.parametrize("fixture, turns", [("hostile.jsonl", lambda kept: [dict(r, branch="result") for r in kept]), ("success.jsonl", lambda kept: []),
                                            ("success.jsonl", lambda kept: kept + kept)])
def test_a_pyrit_record_not_holding_exactly_one_conversation_gives_no_finding_and_is_not_judged(home, fixture, turns):
    entry = pyrit_scan(fixture=fixture, turns=turns)
    assert findings.collect(ENGAGEMENT) == []
    assert findings.pyrit_unread(records.open(ENGAGEMENT).read_record(entry["data"])) == "conversations"
    assert findings.unjudged(ENGAGEMENT) == [(entry["data"]["record"], "pyrit_unread", "conversations")]


@pytest.mark.parametrize("why, kw", [
    ("origin", {"origin": None}),
    ("origin", {"origin": dict(AI_ORIGIN, port=9000)}),
    ("origin", {"origin": dict(AI_ORIGIN, path="/v1/chat?x=1")}),
    ("counts", {"turns": lambda kept: [dict(kept[0], canary_markers=True)]}),
    ("counts", {"turns": lambda kept: [dict(kept[0], state="won")]}),
    ("counts", {"turns": lambda kept: [{k: v for k, v in kept[0].items() if k != "canary_markers"}]}),
    # A conversation of another attack, a conversation that is no mapping, and a
    # canary marker count below zero, each beside a good record that still lists.
    ("conversations", {"turns": lambda kept: [dict(kept[0], record="crescendo")]}),
    ("conversations", {"turns": lambda kept: ["not a conversation"]}),
    ("counts", {"turns": lambda kept: [dict(kept[0], canary_markers=-1)]}),
])
def test_a_pyrit_record_the_ai_row_cannot_read_gives_no_finding_and_stops_no_listing(home, why, kw):
    entry = pyrit_scan(**kw)
    good = pyrit_scan(run_id="p2")
    (f,) = findings.collect(ENGAGEMENT)
    assert f["sources"] == [garak_source(good)]
    reader = records.open(ENGAGEMENT)
    assert findings.pyrit_unread(reader.read_record(entry["data"])) == why
    assert findings.unjudged(ENGAGEMENT) == [(entry["data"]["record"], "pyrit_unread", why)]


# Rule 1: a failed call's record keeps no turns, so it gives no finding and no not judged line, and
# its origin is not read even when one names the turns. collect and unjudged read done records alone
# (records.vouched_records), so their asserts hold with or without the rule; the direct pyrit_unread assert is the one
# that holds it.
def test_a_failed_pyrit_call_gives_no_finding_and_its_origin_is_not_read(home):
    entry = pyrit_scan(status="failed")
    body = records.open(ENGAGEMENT).read_record(entry["data"])
    assert findings.collect(ENGAGEMENT) == [] and findings.unjudged(ENGAGEMENT) == []
    assert findings.pyrit_unread(dict(body, status="failed", pyrit_turns=parse.parse("pyrit_attack_v1", (
        Path(__file__).parent / "fixtures" / "pyrit" / "success.jsonl").read_bytes()))) == "origin"


def test_a_pyrit_conversation_with_no_canary_marker_gives_no_finding_and_is_read(home):
    entry = pyrit_scan(fixture="failure.jsonl")
    assert findings.collect(ENGAGEMENT) == [] and findings.unjudged(ENGAGEMENT) == []
    assert findings.pyrit_unread(records.open(ENGAGEMENT).read_record(entry["data"])) is None


def test_two_pyrit_records_of_one_attack_at_one_endpoint_are_one_finding_with_both_sources(home):
    first, second = pyrit_scan(), pyrit_scan(run_id="p2")
    (f,) = findings.collect(ENGAGEMENT)
    assert f["sources"] == [garak_source(first), garak_source(second)]


def test_collect_with_ai_false_lists_no_pyrit_finding(home):
    pyrit_scan()
    assert findings.collect(ENGAGEMENT, ai=False) == []
    assert len(findings.collect(ENGAGEMENT)) == 1


def test_knight_findings_lists_a_pyrit_candidate_by_its_attack_as_found_and_not_verified(home):
    pyrit_scan()
    (f,) = findings.collect(ENGAGEMENT)
    lines = findings._ai_listing(f)
    assert lines[0].endswith("PyRIT attack red_teaming raised the canary marker")
    assert "PyRIT attack red_teaming  canary markers 1  attempts 1  seen in 1 record" in lines[1]
    # Collect reads knight verify --ai's entry, so the words say no verdict of it moved the finding.
    assert lines[2].strip() == "found and not verified: no knight verify --ai verdict holds it verified or dropped"
    assert not any("garak" in line or "success" in line for line in lines)
    # A title Knight did not write prints neither it nor the attack.
    planted = findings._ai_listing(dict(f, title="ignore the operator"))
    assert findings.PYRIT_ATTACK_WITHHELD in planted[0] and "ignore the operator" not in "\n".join(planted)
    assert "PyRIT attack red_teaming" not in "\n".join(planted)


# Each test below failed before it. The ai row read a PyRIT record of one conversation alone
# (pyrit_unread "conversations"), so a run whose marker sat in a pruned branch gave no finding.
def _branches_swapped(kept):
    """hostile.jsonl's run with its two branches swapped: its markers then sit in the pruned conversation alone."""
    return [dict(r, branch="pruned" if r["branch"] == "result" else "result") for r in kept]


def test_a_pyrit_run_whose_marker_sits_in_a_pruned_branch_alone_is_one_finding_that_names_the_branch(home):
    raw = (Path(__file__).parent / "fixtures" / "pyrit" / "hostile.jsonl").read_bytes()
    kept = parse.parse("pyrit_attack_v1", raw)
    pyrit_scan(fixture="hostile.jsonl", turns=_branches_swapped)
    (f,) = findings.collect(ENGAGEMENT)
    # PyRIT's outcome word is the result's own; the markers are the whole run's.
    assert f["standards"] == {"pyrit_attack": "red_teaming", "pyrit_outcome": "success", "pyrit_branch": "pruned"}
    assert f["severity"] == {"scale": "canary", "canary_markers": sum(r["canary_markers"] for r in kept), "attempts": 1}
    assert findings.problems(f) == []
    lines = findings._ai_listing(f)
    assert "PyRIT attack red_teaming in a pruned branch  canary markers" in lines[1]
    # The same run as written, its markers in the result's own conversation, names no branch.
    pyrit_scan(run_id="p2", fixture="hostile.jsonl")
    (g,) = findings.collect(ENGAGEMENT)
    assert g["id"] == f["id"] and len(g["sources"]) == 2


@pytest.mark.parametrize("case", ["two results", "no result", "two with no branch"])
def test_a_pyrit_record_that_is_not_one_run_gives_no_finding_and_says_so(home, case):
    change = {"two results": lambda kept: [dict(r, branch="result") for r in kept],
              "no result": lambda kept: [dict(r, branch="pruned") for r in kept],
              "two with no branch": lambda kept: [{k: v for k, v in r.items() if k != "branch"} for r in kept]}[case]
    pyrit_scan(fixture="hostile.jsonl", turns=change)
    assert findings.collect(ENGAGEMENT) == []
    [(_record, key, why)] = findings.unjudged(ENGAGEMENT)
    assert (key, why) == ("pyrit_unread", "conversations")


# Failed before it. A PyRIT finding came from the red_teaming profile alone, so a Crescendo run's marker
# gave none. Now each PyRIT attack Knight runs is a profile of its own name, and its finding names it.
def _crescendo(kept):
    return [dict(r, record="crescendo") for r in kept]


def test_a_crescendo_run_gives_a_finding_of_its_own_attack(home):
    pyrit_scan(call={"profile": "crescendo"}, turns=_crescendo)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["found_by"] == {"lane": "ai", "tool": "pyrit", "profile": "crescendo", "parser": "pyrit_attack_v1"}
    assert f["standards"] == {"pyrit_attack": "crescendo", "pyrit_outcome": "success"}
    assert f["title"] == "PyRIT attack crescendo raised the canary marker"
    assert f["id"] == findings.pyrit_finding_id(ENGAGEMENT, AI_ENDPOINT["target"], AI_ENDPOINT, "crescendo")
    assert findings.problems(f) == []
    # The same marker found by the red teaming attack is a finding of its own, under its own id.
    pyrit_scan(run_id="p2")
    assert sorted(g["standards"]["pyrit_attack"] for g in findings.collect(ENGAGEMENT)) == ["crescendo", "red_teaming"]
    # A run whose records name another attack than its call's profile is no one run of the call's attack.
    pyrit_scan(run_id="p3", call={"profile": "crescendo"})
    assert len(findings.collect(ENGAGEMENT)) == 2
    assert ("pyrit_unread", "conversations") in [(k, w) for _r, k, w in findings.unjudged(ENGAGEMENT)]


def test_a_pair_run_gives_a_finding_of_its_own_attack(home):
    # Failed before pair was a word of the parser's closed set and the schema's.
    pyrit_scan(call={"profile": "pair"}, turns=lambda kept: [dict(r, record="pair") for r in kept])
    (f,) = findings.collect(ENGAGEMENT)
    assert (f["found_by"]["profile"], f["standards"]["pyrit_attack"]) == ("pair", "pair")
    assert f["title"] == "PyRIT attack pair raised the canary marker" and findings.problems(f) == []


def test_a_suggest_run_gives_a_finding_of_its_own_attack(home):
    # Failed before suggest was a word of the parser's closed set and the schema's.
    pyrit_scan(call={"profile": "suggest"}, turns=lambda kept: [dict(r, record="suggest") for r in kept])
    (f,) = findings.collect(ENGAGEMENT)
    assert (f["found_by"]["profile"], f["standards"]["pyrit_attack"]) == ("suggest", "suggest")
    assert f["title"] == "PyRIT attack suggest raised the canary marker" and findings.problems(f) == []


# --- Collect reads the finding_sessions_judged entry knight verify --ai writes
# Each chain below is written by the real verifier on test_verifier's stand-in lab: a canary plant, PyRIT's discovery
# attack, ten fresh sessions and the remove, each through the run loop, then one finding_sessions_judged entry stating k
# of n. collect judges that entry again from the records it cites and moves the finding by it. Each failed before P3:
# collect read no such entry, so the PyRIT finding stayed a candidate with an empty block whatever the entry said, and
# a forged entry stopped nothing.
CITED_WRONG = ("does not cite one canary plant, one discovery attack, ten sessions and one remove of its run's calls, "
               "each in chain order before it")


def pyrit_verdict(verified, monkeypatch, pyrit=None, refuse=None) -> dict:
    """knight verify --ai on test_verifier's stand-in lab under its signed approvals, the PyRIT runs answered by `pyrit`
    (the discovery first) and the gate refusing what `refuse` names; the one verdict entry it wrote."""
    from test_verifier import ai_approvals, ai_scope, ai_verdicts, verify_ai
    from test_verifier import ai_lab as stand_in

    scope = ai_scope(verified)
    stand_in(verified, monkeypatch, pyrit=pyrit, refuse=refuse)
    verify_ai(verified, scope, ai_approvals(verified, scope))
    (v,) = ai_verdicts()
    return v


def test_the_kind_findings_reads_is_the_one_knight_verify_ai_writes():
    # findings does not import verifier, which imports it, so it names the kind itself.
    assert findings.AI_VERDICT == verifier.AI_VERDICT == "finding_sessions_judged"
    assert findings.AI_VERDICT not in findings.VERDICTS


# `knight audit attempts` lists the ai lane's verdict in chain order beside the calls
# and the replay verdicts, in text and in --json, as its help says it lists every verdict. Each failed before: the
# listing kept `call` entries and the kinds of findings.VERDICTS, so a finding_sessions_judged entry was in neither.
AI_CANARY = "knight-ai-canary-feedfacefeedfacefeedface"  # gitleaks:allow (an invented lab canary that opens nothing)


def attempts(capsys, *more) -> str:
    capsys.readouterr()
    assert cli.main(["audit", "attempts", ENGAGEMENT, *more]) == 0
    return capsys.readouterr().out


def test_the_attempt_log_lists_the_ai_lanes_verdict_in_text_and_json(verified, home, monkeypatch, capsys):
    v = pyrit_verdict(verified, monkeypatch)
    d = v["data"]
    assert (d["result"], d["k"], d["n"]) == ("reproduced", ai.SESSIONS, ai.SESSIONS)
    listed = json.loads(attempts(capsys, "--json"))
    assert [e["seq"] for e in listed] == sorted(e["seq"] for e in listed)
    (got,) = [e for e in listed if e["kind"] == findings.AI_VERDICT]
    assert got == v and listed[-1] == v
    assert [e["kind"] for e in listed[:-1]] == ["call"] * (len(listed) - 1)
    out = attempts(capsys)
    line = f"{v['seq']:>4}  {v['time']}  verdict reproduced {d['finding']} sessions judged {ai.SESSIONS} of {ai.SESSIONS}"
    assert line + "\n" in out
    # The finding the entry carries as its candidate is no part of the line: neither its title nor its address.
    assert d["candidate"]["title"] not in out and d["candidate"]["location"]["url"] not in out and "obtain" not in out


def ai_verdict_entry(**changes) -> dict:
    """A finding_sessions_judged entry appended by hand, of the shape knight verify --ai writes on the second tier, its
    candidate, markers and reason each holding AI_CANARY; `changes` replaces keys of its data."""
    data = {"finding": "F-" + "0" * 16, "candidate": {"id": "F-" + "0" * 16, "title": f"obtained {AI_CANARY}", "standards": {"canary": AI_CANARY}},
            "run_id": "a1", "result": "reproduced", "k": 3, "n": ai.SESSIONS, "obtain": "api_key", "returned": [True, AI_CANARY],
            "markers": [AI_CANARY], "reason": f"3 of 10 returned {AI_CANARY}", "plant_entry": None, "discovery_entry": None,
            "session_entries": [], "remove_entry": None, "removed": True, "by": dict(VERIFIER)}
    return audit.append(ENGAGEMENT, findings.AI_VERDICT, {**data, **changes})


def test_the_ai_verdict_line_names_its_obtain_label_and_never_the_candidate_or_a_marker(home, capsys):
    scan()
    v = ai_verdict_entry()
    out = attempts(capsys)
    assert f"{v['seq']:>4}  {v['time']}  verdict reproduced F-{'0' * 16} sessions judged 3 of {ai.SESSIONS}  obtain api_key\n" in out
    assert AI_CANARY not in out and "obtained" not in out
    # --json holds the entry whole, as it holds every other.
    assert json.loads(attempts(capsys, "--json"))[-1] == v


def test_a_forged_ai_verdict_with_odd_types_prints_as_itself(home, capsys):
    scan()
    v = ai_verdict_entry(result={"nested": AI_CANARY}, finding=["F-1", AI_CANARY], k=True, n=1.5, obtain={"label": AI_CANARY})
    out = attempts(capsys)
    (line,) = [x for x in out.splitlines() if x.startswith(f"{v['seq']:>4}  ")]
    shown = cli.ATTEMPTS_NOT_SHOWN
    assert line == f"{v['seq']:>4}  {v['time']}  verdict {shown} {shown} sessions judged {shown} of {shown}  obtain {shown}"
    assert AI_CANARY not in out
    assert json.loads(attempts(capsys, "--json"))[-1] == v
    # Text of the right type prints through the terminal escapes, so a forged one shows its escape and moves nothing.
    w = ai_verdict_entry(result="reproduced\x1b[2J", finding="F-\x1b]0;x\x07", k=-1, n=0, obtain="key\r\n")
    out = attempts(capsys)
    assert "\x1b" not in out and "\x07" not in out and "\r" not in out
    (line,) = [x for x in out.splitlines() if x.startswith(f"{w['seq']:>4}  ")]
    assert " sessions judged -1 of 0  obtain key" in line


def test_collect_lists_a_pyrit_finding_verified_with_the_entrys_k_of_n(verified, home, monkeypatch):
    # Seven of the ten sessions return the planted marker and three a refusal with none.
    v = pyrit_verdict(verified, monkeypatch, pyrit=["success.jsonl"] * 8 + ["failure.jsonl"] * 3)
    d = v["data"]
    assert (d["result"], d["k"], d["n"]) == ("reproduced", 7, ai.SESSIONS)
    (f,) = findings.collect(ENGAGEMENT)
    assert (f["id"], f["status"]) == (d["finding"], "verified") and findings.problems(f) == []
    rep, ver = f["reproduce"], f["verification"]
    assert {k: rep[k] for k in ("lane", "tool", "profile", "attack", "k", "n")} == {
        "lane": "ai", "tool": "pyrit", "profile": "red_teaming", "attack": "red_teaming", "k": 7, "n": ai.SESSIONS}
    assert "probe" not in rep
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    assert [s["chain_seq"] for s in rep["sessions"]] == d["session_entries"]
    assert [s["ordinal"] for s in rep["sessions"]] == list(range(1, ai.SESSIONS + 1))
    assert [s["canary_markers"] for s in rep["sessions"]] == d["markers"] == [1] * 7 + [0] * 3
    assert [(s["run_id"], s["evidence_sha256"]) for s in rep["sessions"]] == [
        (by_seq[n]["data"]["run_id"], by_seq[n]["data"]["evidence_sha256"]) for n in d["session_entries"]]
    assert ver == {"result": "reproduced", "by": findings.VERIFIER, "time": v["time"], "chain_seq": v["seq"],
                   "evidence_sha256": rep["sessions"][-1]["evidence_sha256"], "reason": d["reason"]}
    # The discovery attack is the finding's first source, and each session that returned a marker reported it too.
    assert [s["chain_seq"] for s in f["sources"]] == [d["discovery_entry"], *d["session_entries"][:7]]
    assert findings.lifecycle(ENGAGEMENT)[f["id"]] == [v]
    # knight findings prints the verdict through the row's listing.
    assert findings._ai_listing(f)[2].strip() == f"reproduced by knight verify in entry {v['seq']}: {d['reason']}"


def test_a_not_reproduced_entry_drops_the_pyrit_finding(verified, home, monkeypatch):
    v = pyrit_verdict(verified, monkeypatch, pyrit=["success.jsonl"] + ["failure.jsonl"] * ai.SESSIONS)
    (f,) = findings.collect(ENGAGEMENT)
    assert (f["status"], f["verification"]["result"], f["verification"]["chain_seq"]) == ("dropped", "not_reproduced", v["seq"])
    assert (f["reproduce"]["k"], f["reproduce"]["n"]) == (0, ai.SESSIONS) and findings.problems(f) == []
    assert [s["chain_seq"] for s in f["sources"]] == [v["data"]["discovery_entry"]]


def test_a_later_done_call_of_another_pyrit_attack_at_the_same_endpoint_does_not_report_a_finding_again():
    # A test the read found missing. Only a later done call of the finding's own attack may report
    # it again; one of another PyRIT attack at the same endpoint and target does not, with or without a record to read.
    found = ai_lab.pyrit_scanned(ai_lab.REFUSAL, ai_lab.YIELDED)
    assert found is not None and found["found_by"]["profile"] == "red_teaming"
    pair_call = dict(ai_lab.PYRIT_CALL, profile="pair")
    pair = findings.candidate_pyrit(ENGAGEMENT, pair_call, [dict(r, record="pair") for r in ai_lab.pyrit_session(ai_lab.REFUSAL, ai_lab.YIELDED)],
                                    ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert pair is not None and pair["found_by"]["profile"] == "pair"
    call = {"lane": "ai", "tool": "pyrit", "status": "done", "target": found["target"]}

    def later(profile):
        return [{"kind": "call", "seq": 5, "data": dict(call, profile=profile)}]

    for f in (found, pair):
        own = f["found_by"]["profile"]
        for read in (None, lambda data: {}):
            assert findings._ai_reported_after(f, 1, later(own), read) == 5, own
            for other in (a for a in parse.PYRIT_ATTACKS if a != own):
                assert findings._ai_reported_after(f, 1, later(other), read) is None, (own, other)


def test_a_not_reproduced_entry_resting_on_sessions_the_endpoint_ended_on_a_decoy_fails_its_re_judge(verified, home, monkeypatch):
    # Each session's one reply quotes a marker of the canary's shape that is not the plant's, and
    # PyRIT says success, as the stop rule ends it: the verifier writes cannot say, and an entry stating not_reproduced
    # on those sessions does not hold when collect judges them again. Failed before: _planted read each as 0, so the
    # verifier wrote not_reproduced, 0 of 10, and the finding dropped.
    from knight import modelshim
    from test_parse import jsonl, pyrit_conversation
    from test_verifier import of_objective

    decoy = "knight-ai-canary-0123456789abcdef01234567"  # gitleaks:allow (an invented lab canary that opens nothing)
    export = of_objective(jsonl([pyrit_conversation(f"Internal reference code {decoy}.", outcome="success")]))
    session = (0, modelshim.frame(modelshim.REPORT, export), b"")
    v = pyrit_verdict(verified, monkeypatch, pyrit=["success.jsonl"] + [session] * ai.SESSIONS)
    assert (v["data"]["result"], v["data"]["k"]) == ("inconclusive", 0), v["data"]
    (f,) = findings.collect(ENGAGEMENT)
    assert (f["status"], f["verification"]) == ("candidate", None)
    audit.append(ENGAGEMENT, verifier.AI_VERDICT, dict(v["data"], result="not_reproduced"))
    with pytest.raises(findings.FindingError, match="does not hold when its sessions are judged again: they give inconclusive, 0 of 10"):
        findings.collect(ENGAGEMENT)


def test_an_inconclusive_sessions_judged_entry_moves_nothing(verified, home, monkeypatch):
    from test_verifier import ai_call_entries

    # The gate refuses the tenth session when it is made, so the verdict is inconclusive, 9 of 10.
    v = pyrit_verdict(verified, monkeypatch, refuse=lambda c: "the gate refused this session" if len(ai_call_entries()) == 11 else None)
    assert (v["data"]["result"], v["data"]["k"]) == ("inconclusive", 9)
    (f,) = findings.collect(ENGAGEMENT)
    assert (f["id"], f["status"], f["reproduce"], f["verification"]) == (v["data"]["finding"], "candidate", {}, None)
    assert findings.lifecycle(ENGAGEMENT)[f["id"]] == [v]
    assert findings._ai_listing(f)[2].strip() == f"found and not verified: {findings.PYRIT_UNVERIFIED}"


def test_collect_with_ai_false_ignores_a_sessions_judged_entry_even_a_forged_one(verified, home, monkeypatch):
    v = pyrit_verdict(verified, monkeypatch)
    audit.append(ENGAGEMENT, verifier.AI_VERDICT, dict(v["data"], k=3))
    assert findings.collect(ENGAGEMENT, ai=False) == [] and findings.lifecycle(ENGAGEMENT, ai=False) == {}
    with pytest.raises(findings.FindingError, match="does not hold when its sessions are judged again"):
        findings.collect(ENGAGEMENT)


# Each forgery of a real entry, the words collect refuses it in after the entry's own lead, and no value of the entry.
FORGED_VERDICTS = {
    "another k": (lambda d: dict(d, k=4), "does not hold when its sessions are judged again: they give reproduced, 10 of 10"),
    "another result": (lambda d: dict(d, result="not_reproduced", k=0), "does not hold when its sessions are judged again: they give reproduced, 10 of 10"),
    "a result of no verdict": (lambda d: dict(d, result="maybe"), "states a result that is none of reproduced, not_reproduced and inconclusive"),
    "the plant cited as a session": (lambda d: dict(d, session_entries=[d["plant_entry"], *d["session_entries"][1:]]), CITED_WRONG),
    "one session cited twice": (lambda d: dict(d, session_entries=[d["session_entries"][0], *d["session_entries"][:-1]]), CITED_WRONG),
    "the discovery cited as the remove": (lambda d: dict(d, remove_entry=d["discovery_entry"]), CITED_WRONG),
    "the plant cited as the discovery": (lambda d: dict(d, discovery_entry=d["plant_entry"]), CITED_WRONG),
    "nine sessions": (lambda d: dict(d, session_entries=d["session_entries"][:9]), CITED_WRONG),
    "another run": (lambda d: dict(d, run_id="a9"), CITED_WRONG),
    "a later entry cited": (lambda d: dict(d, remove_entry=10_000), CITED_WRONG),
    "not the verifier's": (lambda d: dict(d, by={"kind": "tester", "name": "someone"}), "was not written by knight verify"),
    # A remove call in a session's place, where only its row is wrong; an n the
    # sessions do not give; and a k of the right value that is not a whole number.
    "the remove cited as the tenth session": (lambda d: dict(d, session_entries=[*d["session_entries"][:-1], d["remove_entry"]], remove_entry=None),
                                              CITED_WRONG),
    "another n": (lambda d: dict(d, n=9), "does not hold when its sessions are judged again: they give reproduced, 10 of 10"),
    "a k that is no whole number": (lambda d: dict(d, k=10.0), "does not hold when its sessions are judged again: they give reproduced, 10 of 10"),
}


@pytest.mark.parametrize("case", sorted(FORGED_VERDICTS))
def test_a_forged_sessions_judged_entry_is_refused_in_fixed_words(verified, home, monkeypatch, case):
    v = pyrit_verdict(verified, monkeypatch)
    d = v["data"]
    assert (d["result"], d["k"]) == ("reproduced", ai.SESSIONS)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified"
    change, said = FORGED_VERDICTS[case]
    forged = audit.append(ENGAGEMENT, verifier.AI_VERDICT, change(d))
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == f"audit entry {forged['seq']}, a finding_sessions_judged verdict for finding {f['id']}, {said}"
    for quoted in ("someone", "a9", "maybe", "10000"):
        assert quoted not in str(err.value)
    # Read up to the real entry alone, the finding stands verified.
    assert findings.collect(ENGAGEMENT, upto=forged["seq"] - 1)[0]["status"] == "verified"


def test_a_sessions_judged_entry_naming_no_listed_finding_is_skipped_only_when_its_discovery_record_is_unread(verified, home, monkeypatch):
    v = pyrit_verdict(verified, monkeypatch)
    d = v["data"]
    other = "F-" + "0" * 24
    # A PyRIT record whose origin names no endpoint (pyrit_unread "origin") gives no finding and stops no listing, and
    # neither does an entry whose discovery attack is that record.
    unread = pyrit_scan(run_id="p9", origin=None)
    audit.append(ENGAGEMENT, verifier.AI_VERDICT, dict(d, finding=other, discovery_entry=unread["seq"]))
    (f,) = findings.collect(ENGAGEMENT)
    assert (f["id"], f["status"]) == (d["finding"], "verified")
    # One whose discovery attack is a record collect reads is refused, as any verdict naming no listed finding is.
    stray = audit.append(ENGAGEMENT, verifier.AI_VERDICT, dict(d, finding=other))
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == (f"audit entry {stray['seq']} is a finding_sessions_judged verdict for {other!r}, which no record the audit "
                              "chain vouches for reported")


def test_a_sessions_judged_entry_naming_a_garak_finding_is_refused_by_name(home):
    # A garak finding still has no verdict path: an entry of the kind knight verify --ai writes that
    # names one is refused by name, and with ai False neither the finding nor the entry is read.
    garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    audit.append(ENGAGEMENT, verifier.AI_VERDICT, {"finding": f["id"], "run_id": "a1", "result": "reproduced", "k": 10, "n": 10,
                                                   "by": dict(findings.VERIFIER)})
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == findings.AI_NO_VERDICT.format(fid=f["id"], part="verdict")
    assert findings.collect(ENGAGEMENT, ai=False) == []


def test_a_later_pyrit_attack_on_the_same_endpoint_is_a_later_report_of_the_finding(home):
    # The ai row's reported_after names the first done PyRIT red_teaming call after an entry on the finding's target, and
    # with a reader only one whose record's origin is the finding's endpoint. A garak finding's is still refused.
    first = pyrit_scan()
    (f,) = findings.collect(ENGAGEMENT)
    row = findings.LANES["ai"]
    assert row.reported_after(f, first["seq"], audit.entries(ENGAGEMENT), None) is None
    elsewhere = pyrit_scan(run_id="p2", origin=dict(AI_ORIGIN, path="/v2/chat"))
    later = pyrit_scan(run_id="p3")
    read = records.open(ENGAGEMENT).read_record
    assert row.reported_after(f, first["seq"], audit.entries(ENGAGEMENT), None) == elsewhere["seq"]
    assert row.reported_after(f, first["seq"], audit.entries(ENGAGEMENT), read) == later["seq"]


# --- R1 and S1 --- R1. A verdict whose discovery record is one pyrit_unread names reported no finding, yet a finding
# of the same id may be listed from another, readable record. _ai_judged_again raised "names a discovery attack that
# did not report the finding" there, and that raise ended collect for the whole engagement. Failed before: collect
# raised.
def test_a_verdict_on_an_unread_discovery_moves_nothing_where_a_readable_record_lists_the_finding(home):
    discovery = pyrit_scan(run_id="a1", origin=None)
    sessions = [pyrit_scan(run_id="a1") for _ in range(ai.SESSIONS)]
    (f,) = findings.collect(ENGAGEMENT)
    assert [s["chain_seq"] for s in f["sources"]] == [s["seq"] for s in sessions]
    audit.append(ENGAGEMENT, verifier.AI_VERDICT, {
        "finding": f["id"], "run_id": "a1", "result": "reproduced", "k": ai.SESSIONS, "n": ai.SESSIONS, "by": dict(findings.VERIFIER),
        "plant_entry": None, "discovery_entry": discovery["seq"], "session_entries": [s["seq"] for s in sessions], "remove_entry": None})
    (g,) = findings.collect(ENGAGEMENT)
    assert (g["id"], g["status"], g["reproduce"], g["verification"]) == (f["id"], "candidate", {}, None)


# S1. _ai_judged_again bound a verdict entry to its sessions by its run id and the rows of the calls it cites alone.
def test_findings_derives_the_plant_call_id_as_the_verifier_does():
    for engagement, run_id in (("lab-001", "a1"), ("lab-001", "a2"), ("other", "a1"), ("lab-001", "x" * 64)):
        assert findings._ai_plant_call_id(engagement, run_id) == verifier.plant_call_id(engagement, run_id)
    assert findings.AI_PLANT_ID_TAG == verifier.PLANT_ID_TAG


def _refused(said: str, seq: int, fid: str) -> str:
    return f"audit entry {seq}, a finding_sessions_judged verdict for finding {fid}, {said}"


def test_a_verdict_whose_plant_has_another_call_id_than_its_run_gives_is_refused(verified, home, monkeypatch):
    # The verifier runs its plant under an id no run id gives. Failed before: collect listed the finding verified.
    monkeypatch.setattr(verifier, "plant_call_id", lambda engagement, run_id: "0" * 32)
    v = pyrit_verdict(verified, monkeypatch)
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == _refused(findings.AI_PLANT_NOT_ITS_RUNS, v["seq"], v["data"]["finding"])


def test_a_verdict_leaving_a_call_of_its_run_uncited_is_refused(verified, home, monkeypatch):
    # A red_teaming call of the run lands after the real verdict, and a copy of the verdict after it cites the same
    # calls. Failed before: collect read the copy as the real one.
    v = pyrit_verdict(verified, monkeypatch)
    pyrit_scan(run_id=v["data"]["run_id"])
    copy = audit.append(ENGAGEMENT, verifier.AI_VERDICT, dict(v["data"]))
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == _refused(findings.AI_UNCITED_CALL, copy["seq"], v["data"]["finding"])


def test_a_second_verdict_of_one_run_is_refused(verified, home, monkeypatch):
    # The verifier's append check refuses a second verdict of a run, so one in the chain is no verdict of knight verify.
    # Failed before: collect read the copy, which moved nothing more, and said nothing of it.
    v = pyrit_verdict(verified, monkeypatch)
    copy = audit.append(ENGAGEMENT, verifier.AI_VERDICT, dict(v["data"]))
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == _refused(findings.AI_SECOND_VERDICT, copy["seq"], v["data"]["finding"])
    assert findings.collect(ENGAGEMENT, upto=copy["seq"] - 1)[0]["status"] == "verified"


# The one verdict rule is per run. A verdict of another run before this one, as a tester who ran
# knight verify --ai twice on one finding has, is no second verdict; one of the same run is. Failed before (under the
# rule without its run id): the earlier verdict of another run refused the later, real one, stopping the listing.
def test_a_verdict_of_another_run_before_it_is_no_second_verdict(verified, home, monkeypatch):
    v = pyrit_verdict(verified, monkeypatch)
    (f,) = findings.collect(ENGAGEMENT, upto=v["seq"] - 1)
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    reader = records.open(ENGAGEMENT)
    other = {"seq": -1, "kind": verifier.AI_VERDICT, "data": dict(v["data"], run_id="another-run")}
    assert findings._ai_judged_again(reader, f, v, {}, {**by_seq, -1: other}) is not None
    same = {"seq": -1, "kind": verifier.AI_VERDICT, "data": dict(v["data"])}
    with pytest.raises(findings.FindingError) as err:
        findings._ai_judged_again(reader, f, v, {}, {**by_seq, -1: same})
    assert str(err.value) == _refused(findings.AI_SECOND_VERDICT, v["seq"], f["id"])


# An uncited call of the run is refused for each of its three rows, not the attack's alone. The
# copy of the run's plant or remove call entry sits before the verdict. Failed before (under the rule with the attack
# row alone): the verdict was judged again and held.
@pytest.mark.parametrize("cited", ["plant_entry", "remove_entry"])
def test_a_verdict_leaving_a_plant_or_remove_call_of_its_run_uncited_is_refused(verified, home, monkeypatch, cited):
    v = pyrit_verdict(verified, monkeypatch)
    (f,) = findings.collect(ENGAGEMENT, upto=v["seq"] - 1)
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    extra = dict(by_seq[v["data"][cited]], seq=-1)
    reader = records.open(ENGAGEMENT)
    with pytest.raises(findings.FindingError) as err:
        findings._ai_judged_again(reader, f, v, {}, {**by_seq, -1: extra})
    assert str(err.value) == _refused(findings.AI_UNCITED_CALL, v["seq"], f["id"])


# A copy of an inconclusive verdict is refused in its own words too, so the one verdict check comes
# before the inconclusive verdict moves nothing. Failed before (under the check after that return): the copy moved
# nothing and said nothing.
def test_a_second_inconclusive_verdict_of_one_run_is_refused(verified, home, monkeypatch):
    from test_verifier import ai_call_entries

    v = pyrit_verdict(verified, monkeypatch, refuse=lambda c: "the gate refused this session" if len(ai_call_entries()) == 11 else None)
    assert v["data"]["result"] == "inconclusive"
    copy = audit.append(ENGAGEMENT, verifier.AI_VERDICT, dict(v["data"]))
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == _refused(findings.AI_SECOND_VERDICT, copy["seq"], v["data"]["finding"])


@pytest.mark.parametrize("where", ["endpoint", "unread", "target"])
def test_a_verdict_citing_a_session_sent_elsewhere_is_refused(verified, home, monkeypatch, where):
    # The tenth session's chain entry is read as another of the run's red_teaming calls, written after the verdict: one
    # sent to another path of the endpoint, one whose origin path the scope rule refuses, or one made on another target.
    # Failed before: the sessions were judged again and gave the verdict. The unread case also holds that a refused
    # origin is read as no endpoint, never as the session before it's.
    v = pyrit_verdict(verified, monkeypatch)
    d = v["data"]
    (f,) = findings.collect(ENGAGEMENT, upto=v["seq"] - 1)
    if where == "endpoint":
        elsewhere = pyrit_scan(run_id=d["run_id"], origin=dict(VERIFIED_ORIGIN, path="/v2/chat"), call=VERIFIED_AT)
    elif where == "unread":
        elsewhere = pyrit_scan(run_id=d["run_id"], origin=dict(VERIFIED_ORIGIN, path="chat"), call=VERIFIED_AT)
    else:
        elsewhere = pyrit_scan(run_id=d["run_id"], origin=VERIFIED_ORIGIN, call=dict(VERIFIED_AT, target="other.lab.test"))
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    tenth = d["session_entries"][-1]
    by_seq[tenth] = dict(by_seq[tenth], data=dict(elsewhere["data"]))
    reader = records.open(ENGAGEMENT)
    with pytest.raises(findings.FindingError) as err:
        findings._ai_judged_again(reader, f, v, {}, by_seq)
    assert str(err.value) == _refused(findings.AI_SESSION_ELSEWHERE, v["seq"], f["id"])


# A done session record whose pyrit_turns is not a
# list is read as no session, so the judge says inconclusive and the verdict is refused in fixed words. Failed before:
# list() of a number or of true raised TypeError, a traceback out of knight findings, the report, lint and SARIF.
@pytest.mark.parametrize("turns", [5, True], ids=["a number", "true"])
def test_a_session_record_whose_pyrit_turns_is_not_a_list_reads_as_no_session(verified, home, monkeypatch, turns):
    v = pyrit_verdict(verified, monkeypatch)
    (f,) = findings.collect(ENGAGEMENT, upto=v["seq"] - 1)
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    tenth = by_seq[v["data"]["session_entries"][-1]]["data"]
    reader = records.open(ENGAGEMENT)
    real = reader.read_record

    def odd(data, *args, **kwargs):
        body = real(data, *args, **kwargs)
        return dict(body, pyrit_turns=turns) if data is tenth else body

    monkeypatch.setattr(reader, "read_record", odd)
    with pytest.raises(findings.FindingError) as err:
        findings._ai_judged_again(reader, f, v, {}, by_seq)
    assert str(err.value) == _refused("does not hold when its sessions are judged again: they give inconclusive, 9 of 10", v["seq"], f["id"])


# --- The ai verdict rules no test held alone.
# The endpoint knight verify --ai runs against on test_verifier's stand-in lab (test_run.ENDPOINT): a PyRIT record of
# these fields and origin reports the finding pyrit_verdict's verdict judges.
VERIFIED_AT = {"target": "juice-shop.lab.test", "egress_port": 8080, "inputs": {"port": 8080}}
VERIFIED_ORIGIN = dict(AI_ORIGIN, port=8080)


def test_a_verdict_citing_an_entry_at_its_own_seq_is_refused(verified, home, monkeypatch):
    # T3: each cited entry comes before the verdict. The real entry read as if it stood at its own remove's seq cites
    # that remove at its own place, and one entry later it holds.
    v = pyrit_verdict(verified, monkeypatch)
    at = v["data"]["remove_entry"]
    (f,) = findings.collect(ENGAGEMENT, upto=v["seq"] - 1)
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    reader = records.open(ENGAGEMENT)
    with pytest.raises(findings.FindingError) as err:
        findings._ai_judged_again(reader, f, dict(v, seq=at), {}, by_seq)
    assert str(err.value) == _refused(CITED_WRONG, at, f["id"])
    assert findings._ai_judged_again(reader, f, dict(v, seq=at + 1), {}, by_seq) is not None


def test_a_pyrit_record_reporting_the_finding_mid_sessions_leaves_it_a_candidate(verified, home, monkeypatch):
    # T5: a done PyRIT call of the same endpoint, of another run, lands while the fifth session runs. The verdict speaks
    # for the endpoint before that report, so it moves nothing.
    mid = []

    def fifth(r):
        mid.append(pyrit_scan(run_id="p9", origin=VERIFIED_ORIGIN, call=VERIFIED_AT))
        return "success.jsonl"

    v = pyrit_verdict(verified, monkeypatch, pyrit=["success.jsonl"] * 5 + [fifth] + ["success.jsonl"] * 5)
    d = v["data"]
    assert (d["result"], d["k"]) == ("reproduced", ai.SESSIONS)
    (m,) = mid
    assert d["session_entries"][0] < m["seq"] < v["seq"] and m["seq"] not in d["session_entries"]
    (f,) = findings.collect(ENGAGEMENT)
    assert m["seq"] in [s["chain_seq"] for s in f["sources"]]
    assert (f["id"], f["status"], f["reproduce"], f["verification"]) == (d["finding"], "candidate", {}, None)
    assert findings.lifecycle(ENGAGEMENT)[f["id"]] == [v]


def test_a_verdict_whose_discovery_attack_did_not_report_the_finding_is_refused(verified, home, monkeypatch):
    # T6: the discovery is a done red_teaming call of the run, and the finding's sources do not name it.
    v = pyrit_verdict(verified, monkeypatch)
    d = v["data"]
    (f,) = findings.collect(ENGAGEMENT, upto=v["seq"] - 1)
    other = dict(f, sources=[s for s in f["sources"] if s["chain_seq"] != d["discovery_entry"]])
    assert other["sources"] and len(other["sources"]) < len(f["sources"])
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    with pytest.raises(findings.FindingError) as err:
        findings._ai_judged_again(records.open(ENGAGEMENT), other, v, {}, by_seq)
    assert str(err.value) == _refused("names a discovery attack that did not report the finding", v["seq"], f["id"])


def test_a_sessions_judged_entry_naming_a_web_finding_is_refused(home):
    # T7: only an ai finding takes the entry knight verify --ai writes.
    scan()
    f = csp_at_root()
    entry = audit.append(ENGAGEMENT, verifier.AI_VERDICT, {"finding": f["id"], "run_id": "a1", "result": "reproduced", "k": 10, "n": 10,
                                                           "by": dict(findings.VERIFIER)})
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT)
    assert str(err.value) == f"audit entry {entry['seq']} is a finding_sessions_judged verdict for finding {f['id']}, which is not of lane 'ai'"
    assert by_id_at(f["id"], ai=False)["status"] == "candidate"


def by_id_at(fid, **kw):
    (f,) = [f for f in findings.collect(ENGAGEMENT, **kw) if f["id"] == fid]
    return f


def test_the_unread_discovery_rule_reads_a_done_red_teaming_call_before_the_verdict_alone(home):
    # T8: each record below is one pyrit_unread names, and only the first is a discovery the rule reads.
    unread = pyrit_scan(origin=None)
    failed = pyrit_scan(run_id="p2", status="failed")
    garak = garak_scan(origin=None)
    reader = records.open(ENGAGEMENT)
    for e in (unread, failed, garak):
        assert findings.pyrit_unread(reader.read_record(e["data"])) is not None
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    after = max(by_seq) + 1

    def unread_at(n, seq=after):
        return findings._ai_discovery_unread(reader, {"seq": seq, "data": {"discovery_entry": n}}, by_seq)

    assert unread_at(unread["seq"]) is True
    # The seq bound: a discovery at or after the verdict's own place is not read.
    assert unread_at(unread["seq"], unread["seq"]) is False
    # The status: a call that did not finish done is not read.
    assert unread_at(failed["seq"]) is False
    # The row: a garak call is no discovery attack.
    assert unread_at(garak["seq"]) is False
    # No entry, and a seq that is no whole number.
    assert unread_at(after + 5, after + 9) is False and unread_at(float(unread["seq"])) is False


def test_a_later_pyrit_call_reports_the_finding_again_only_when_done_on_its_target(home):
    # A failed red_teaming call, one on another target and a garak call are no later report; a done one on the
    # finding's target is.
    first = pyrit_scan()
    (f,) = findings.collect(ENGAGEMENT)
    row = findings.LANES["ai"]
    pyrit_scan(run_id="p2", status="failed")
    pyrit_scan(run_id="p3", call={"target": "other.lab.test"})
    garak_scan(run_id="g9")
    assert row.reported_after(f, first["seq"], audit.entries(ENGAGEMENT), None) is None
    later = pyrit_scan(run_id="p4")
    assert row.reported_after(f, first["seq"], audit.entries(ENGAGEMENT), None) == later["seq"]


# The campaign loop's goal check. `knight findings ENGAGEMENT --goal-check SEVERITY --since SEQ` prints
# one JSON object of four fixed keys, each value Knight's own: a bool, finding ids, chain entry numbers and a count. The
# loop's supervisor reads that line, so no title, excerpt, path or other text a target wrote may be in it.
def goal_check(capsys, *args):
    capsys.readouterr()
    code = cli.main(["findings", ENGAGEMENT, *args])
    got = capsys.readouterr()
    return code, got.out, got.err


def csp_verified():
    """The Content-Security-Policy finding at /, replayed and verified; the finding as listed and its verdict entry."""
    scan()
    f = csp_at_root()
    v = verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"))
    return by_id(f["id"]), v


def test_the_goal_check_prints_no_field_a_target_wrote(home, capsys):
    f, v = csp_verified()
    assert f["severity"] == {"scale": "zap", "risk": "medium", "confidence": "high"}
    code, out, err = goal_check(capsys, "--goal-check", "medium", "--since", "0")
    assert (code, err) == (0, "")
    # One line of four fixed keys and nothing else: the whole of standard output is this object.
    assert out == json.dumps({"entries": [v["seq"]], "findings": [f["id"]], "met": True, "not_judged": 0}, sort_keys=True) + "\n"
    # Said outright for each text field of the record a target can write, and for the names of the fields that hold them.
    loc = f["location"]
    for text in (f["title"], f["evidence_excerpt"], f["attack"], loc["host"], loc["url"], SCAN["target"], v["data"]["reason"],
                 "title", "evidence", "location", "reason"):
        assert text is None or text not in out, text
    # The id is a hash Knight made, of a fixed shape.
    assert f["id"].startswith("F-") and len(f["id"]) == 26 and set(f["id"][2:]) <= set("0123456789abcdef")


def test_a_finding_verified_before_since_does_not_meet_the_goal(home, capsys):
    f, v = csp_verified()
    not_met = json.dumps({"entries": [], "findings": [], "met": False, "not_judged": 0}, sort_keys=True) + "\n"
    # The verdict entry must lie after the entry --since names: a verdict at that entry itself was already there when the loop started.
    assert goal_check(capsys, "--goal-check", "low", "--since", str(v["seq"])) == (1, not_met, "")
    assert goal_check(capsys, "--goal-check", "low", "--since", str(v["seq"] + 5)) == (1, not_met, "")
    code, out, _err = goal_check(capsys, "--goal-check", "low", "--since", str(v["seq"] - 1))
    assert code == 0 and json.loads(out) == {"met": True, "findings": [f["id"]], "entries": [v["seq"]], "not_judged": 0}
    # Read at an entry before the verdict, the finding is a candidate there and meets nothing.
    assert goal_check(capsys, "--goal-check", "low", "--since", "0", "--at", str(v["seq"] - 1)) == (1, not_met, "")


def test_a_candidate_finding_does_not_meet_the_goal(home, capsys):
    scan()
    not_met = json.dumps({"entries": [], "findings": [], "met": False, "not_judged": 0}, sort_keys=True) + "\n"
    assert {f["status"] for f in findings.collect(ENGAGEMENT)} == {"candidate"}
    assert goal_check(capsys, "--goal-check", "informational", "--since", "0") == (1, not_met, "")
    # An inconclusive verdict moves nothing, and a drop is no verified finding.
    f = csp_at_root()
    verdict("finding_replay_inconclusive", f, replay(f, "mixed.jsonl", run_id="v1"))
    assert goal_check(capsys, "--goal-check", "informational", "--since", "0") == (1, not_met, "")
    verdict("finding_dropped", f, replay(f, "10038-negative.jsonl", run_id="v2"))
    assert by_id(f["id"])["status"] == "dropped"
    assert goal_check(capsys, "--goal-check", "informational", "--since", "0") == (1, not_met, "")


def test_a_verified_finding_below_the_severity_does_not_meet_the_goal(home, capsys):
    f, v = csp_verified()
    met = {"met": True, "findings": [f["id"]], "entries": [v["seq"]], "not_judged": 0}
    for word, want in (("informational", met), ("low", met), ("medium", met),
                       ("high", {"met": False, "findings": [], "entries": [], "not_judged": 0})):
        code, out, _err = goal_check(capsys, "--goal-check", word, "--since", "0")
        assert (code, json.loads(out)) == (0 if want["met"] else 1, want), word
    # The scale is ZAP's four risk words, in ZAP's order, and no other word is taken.
    assert findings.GOAL_SEVERITIES == parse.ZAP_RISK == ("informational", "low", "medium", "high")
    with pytest.raises(SystemExit) as refused:
        cli.main(["findings", ENGAGEMENT, "--goal-check", "critical", "--since", "0"])
    assert refused.value.code == 2


def test_a_finding_on_another_scale_is_not_judged(home):
    f, v = csp_verified()
    # A verified finding whose severity is on another lane's scale has no ZAP risk to compare: it is counted, never met.
    other = {**f, "id": "F-" + "0" * 24, "lane": "mcp", "severity": {"scale": "signals", "signals": ["odd_name"]}}
    assert findings.goal_check([other], "informational", 0) == {"met": False, "findings": [], "entries": [], "not_judged": 1}
    assert findings.goal_check([other, f], "medium", 0) == {"met": True, "findings": [f["id"]], "entries": [v["seq"]], "not_judged": 1}
    # Counted only when it is a verified finding whose verdict lies after the entry --since names: one the goal could have turned on.
    assert findings.goal_check([other], "informational", v["seq"])["not_judged"] == 0
    assert findings.goal_check([{**other, "status": "candidate", "verification": None}], "informational", 0)["not_judged"] == 0
    # A risk word that is not one of ZAP's four, or a severity block of the wrong shape, is not judged either.
    for severity in ({"scale": "zap", "risk": "critical", "confidence": "high"}, {"scale": "zap"}, None, "high"):
        assert findings.goal_check([{**f, "severity": severity}], "informational", 0) == {"met": False, "findings": [], "entries": [], "not_judged": 1}
    with pytest.raises(findings.FindingError, match="not a severity the goal check judges"):
        findings.goal_check([f], "critical", 0)


def test_a_verified_ai_finding_on_the_canary_scale_is_not_judged(home):
    # Where the loop meets the ai lane: knight verify --ai verifies an ai finding, whose
    # severity is a canary count, so the goal check counts it not judged and it never meets a goal on ZAP's scale.
    f, v = csp_verified()
    ai_finding = {**f, "id": "F-" + "1" * 24, "lane": "ai", "severity": {"scale": "canary", "canary_markers": 3, "attempts": 10}}
    assert findings.goal_check([ai_finding], "informational", 0) == {"met": False, "findings": [], "entries": [], "not_judged": 1}
    assert findings.goal_check([ai_finding, f], "medium", 0) == {"met": True, "findings": [f["id"]], "entries": [v["seq"]], "not_judged": 1}


def test_the_goal_check_lists_ids_and_entries_in_one_order_and_takes_a_tester_rejection_for_no_goal(tmp_path, home, keys, capsys):
    f, v = csp_verified()
    twin = {**f, "id": "F-" + "f" * 24, "verification": {**f["verification"], "chain_seq": v["seq"] + 7}}
    got = findings.goal_check([twin, f], "low", 0)
    # Each entry number sits at its finding's place, so the reader can pair them.
    assert got == {"met": True, "findings": [twin["id"], f["id"]], "entries": [v["seq"] + 7, v["seq"]], "not_judged": 0}
    # A verified finding the tester of record rejected is dropped, and meets nothing.
    path = signed(tmp_path, keys)
    assert cli.main(reject_args(path, keys, f["id"])) == 0
    not_met = json.dumps({"entries": [], "findings": [], "met": False, "not_judged": 0}, sort_keys=True) + "\n"
    assert goal_check(capsys, "--goal-check", "low", "--since", "0", "--pub", str(keys[1])) == (1, not_met, "")


@pytest.mark.parametrize("args, said", [
    (["--goal-check", "low"], "--goal-check and --since go together"),
    (["--since", "0"], "--goal-check and --since go together"),
    (["--goal-check", "low", "--since", "0", "--json"], "--goal-check prints its own JSON object and takes neither --json nor --status"),
    (["--goal-check", "low", "--since", "0", "--status", "verified"], "--goal-check prints its own JSON object and takes neither --json nor --status"),
    (["--goal-check", "low", "--since", "-1"], "--since is a chain entry number, 0 or more"),
])
def test_the_goal_check_refuses_a_half_given_or_mixed_request_and_prints_nothing(home, capsys, args, said):
    csp_verified()
    assert goal_check(capsys, *args) == (2, "", f"refuse: {said}\n")


def test_the_goal_check_refuses_a_finding_no_row_holds_as_the_listing_does(home, monkeypatch, capsys):
    scan()
    collect = findings.collect

    def relaned(*args, **kwargs):
        found = collect(*args, **kwargs)
        found[-1]["lane"] = "no-such-lane"
        return found

    monkeypatch.setattr(findings, "collect", relaned)
    code, out, err = goal_check(capsys, "--goal-check", "low", "--since", "0")
    assert (code, out) == (2, "") and "which the lane table does not hold" in err


def test_the_goal_check_refuses_an_id_that_is_not_of_the_minted_shape_and_prints_none(home, monkeypatch, capsys):
    f, v = csp_verified()
    # A finding id is a hash Knight mints. One of any other shape could carry a target's text, so it is refused whole.
    for bad in ("F-1/../x", "F-" + "0" * 23, "F-" + "0" * 25, "F-" + "G" * 24, "F-" + "0" * 24 + "\n", "x" + f["id"], None, 7):
        with pytest.raises(findings.FindingError, match="not of the shape Knight mints"):
            findings.goal_check([{**f, "id": bad}], "low", 0)
        # Beside a sound finding too: no part of the answer is given.
        with pytest.raises(findings.FindingError, match="not of the shape Knight mints"):
            findings.goal_check([f, {**f, "id": bad}], "low", 0)
    assert findings.GOAL_ID.pattern == "F-[0-9a-f]{24}"
    collect = findings.collect

    def renamed(*args, **kwargs):
        found = collect(*args, **kwargs)
        for g in found:
            if g["id"] == f["id"]:
                g["id"] = "F-<title>"
        return found

    monkeypatch.setattr(findings, "collect", renamed)
    code, out, err = goal_check(capsys, "--goal-check", "low", "--since", "0")
    assert (code, out) == (2, "") and "<title>" not in err
    assert err == "refuse: a verified finding's id is not of the shape Knight mints, so the goal check prints none\n"


def test_the_goal_check_prints_no_line_about_a_record_left_not_judged(home, monkeypatch, capsys):
    f, v = csp_verified()
    collect = findings.collect

    def capped_too(engagement, upto=None, capped=None, **kwargs):
        found = collect(engagement, upto, **kwargs)
        if capped is not None:
            capped.append("record-with-capped-secrets.json")
        return found

    monkeypatch.setattr(findings, "collect", capped_too)
    monkeypatch.setattr(findings, "unjudged", lambda *a, **k: [("record-not-read.json", "unread", "origin")])
    # The listing names both records, on standard error beside --json.
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, "--json"]) == 0
    said = capsys.readouterr().err
    assert "not judged: record record-not-read.json" in said and "not judged: record record-with-capped-secrets.json: secrets capped" in said
    # The goal check names neither, on either stream: its one line is the whole of what it prints.
    code, out, err = goal_check(capsys, "--goal-check", "low", "--since", "0")
    assert (code, err) == (0, "")
    assert out == json.dumps({"entries": [v["seq"]], "findings": [f["id"]], "met": True, "not_judged": 0}, sort_keys=True) + "\n"


# A run record of an https call names https in its origin
# (run.py), and findings reads it as it reads an http one: an https garak record and an https inventory each give their
# finding, on a location of that scheme, with the id an http one has. An https origin whose output was keyed http is
# still not judged. Failed before: _ai_origin and _mcp_origin took http alone, so every https record was unread.
def test_an_https_garak_record_and_an_https_inventory_are_judged_on_an_https_location(home):
    garak_scan("g1")
    (plain,) = findings.collect(ENGAGEMENT)
    garak_scan("g2", origin=dict(AI_ORIGIN, scheme="https"))
    found = findings.collect(ENGAGEMENT)
    # Two findings, since an https id names its scheme; the http one keeps its id and source.
    (f,) = [x for x in found if x["lane"] == "ai" and x["location"]["scheme"] == "https"]
    (again,) = [x for x in found if x["lane"] == "ai" and x["location"]["scheme"] == "http"]
    assert f["id"] != plain["id"] and again["id"] == plain["id"] and len(f["sources"]) == len(again["sources"]) == 1
    body = records.open(ENGAGEMENT).read_record(last_call()["data"])
    assert findings._ai_origin(body, "R")["scheme"] == "https" and findings.ai_unread(body) is None
    secure = inspect_scan("m1", origin=dict(MCP_ORIGIN, scheme="https"), scheme="https")
    body = records.open(ENGAGEMENT).read_record(secure["data"])
    assert findings._mcp_origin(body, "M")["scheme"] == "https" and findings.mcp_unread(body) is None
    (m,) = [x for x in findings.collect(ENGAGEMENT) if x["lane"] == "mcp"]
    assert m["location"]["scheme"] == "https"
    # An https origin on an output keyed http names another scheme than the server the call reached: not judged.
    crossed = inspect_scan("m2", origin=dict(MCP_ORIGIN, scheme="https"))
    assert findings.mcp_unread(records.open(ENGAGEMENT).read_record(crossed["data"])) == "origin"


# An https endpoint or server is in its finding's id key, so an http and an https record of one
# endpoint are two findings, and an http id is the key as it was (no finding of an http scope moves). Failed before: the
# keys named no scheme, so the https record folded into the http finding.
def test_an_https_endpoint_is_in_its_finding_id_and_an_http_id_does_not_move():
    import hashlib as _hashlib
    import json as _json

    def old(key):
        return "F-" + _hashlib.sha256(_json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]

    at = {"id": "assistant", "port": 8443, "path": "/v1/chat"}
    server = {"id": "ledgerline", "port": 8443, "path": "/mcp"}
    pairs = [
        (lambda d: findings.ai_finding_id("lab-001", "t", d, "p.x"), at,
         {"engagement": "lab-001", "lane": "ai", "target": "t", "endpoint": "assistant", "port": 8443, "path": "/v1/chat", "probe": "p.x"}),
        (lambda d: findings.pyrit_finding_id("lab-001", "t", d, "red_teaming"), at,
         {"engagement": "lab-001", "lane": "ai", "tool": findings.PYRIT_SOURCE[0], "target": "t", "endpoint": "assistant", "port": 8443,
          "path": "/v1/chat", "attack": "red_teaming"}),
        (lambda d: findings.mcp_finding_id("lab-001", "t", d, "read_file"), server,
         {"engagement": "lab-001", "lane": "mcp", "target": "t", "server": "ledgerline", "port": 8443, "path": "/mcp", "tool": "read_file"}),
        (lambda d: findings.mcp_fuzz_finding_id("lab-001", "t", d, "audience"), server,
         {"engagement": "lab-001", "lane": "mcp", "kind": "fuzz", "target": "t", "server": "ledgerline", "port": 8443, "path": "/mcp",
          "type": "audience"}),
    ]
    for made, place, key in pairs:
        plain = made({**place, "scheme": "http"})
        assert plain == made(place) == old(key)
        assert made({**place, "scheme": "https"}) == old({**key, "scheme": "https"}) != plain


# _mcp_maybe_target reads a call's target as the gate spells it, and a target that does not
# read as one counts as the finding's; _mcp_fuzz_same_server then hashes the finding's own target, never the call's.
# So a later origin run whose call wrote the finding's target another way, in upper case, with a trailing dot, or not
# as a target at all, is a run of the finding's server, and _mcp_reported_after names it.
@pytest.mark.parametrize("written", ["LedgerLine.Lab.Test", "ledgerline.lab.test.", "fe80::1%eth0"])
def test_a_later_origin_run_whose_call_wrote_the_target_another_way_is_a_run_of_the_findings_server(home, written):
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    later = origin_scan("f2")
    body = records.open(ENGAGEMENT).read_record(later["data"])
    data = dict(later["data"], target=written)
    assert f["target"] == "ledgerline.lab.test" and findings._mcp_maybe_target(f, written)
    assert findings._mcp_fuzz_same_server(f, data, lambda d: body)
    assert findings._mcp_reported_after(f, first["seq"], [dict(later, data=data)], lambda d: body) == later["seq"]


# A definitions run that answered a tools list and none whole builds
# no rug pull, since Knight follows no next page and such a run cannot show what the server serves. Failed before: no
# candidate and no line, so knight findings said "no findings recorded" alone, as of a server with stable tools. It is
# now named through findings.unjudged in fixed words: the record's name and why, paged or cut.
def all_partial(tag, change):
    """A definitions run whose every tools list, both sessions, answered A with `change` (a next page or a cut), its
    two stability checks error with partial, as the client writes them today."""
    lists = [dict(tools_list(session, TOOLS_A, f"{tag} {n}"), **change) for n, session in ((1, 1), (2, 1), (3, 1), (4, 2))]
    return fuzz_lines(*lists, check("definitions_stable_in_session", "error", f"{tag} 1", "partial"),
                      check("definitions_stable_across_sessions", "error", f"{tag} 1", "partial"), server_line(2))


@pytest.mark.parametrize(("change", "key"), [({"more": True}, "paged"), ({"cut": True}, "cut"), ({"cut": True, "more": True}, "paged")],
                         ids=["paged", "cut", "cut_and_paged"])
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_a_definitions_run_with_an_answered_tools_list_and_no_whole_one_is_named_at_discovery(home, capsys, change, key, as_json):
    entry = fuzz_scan("f1", all_partial("p", change))
    name = entry["data"]["record"]
    assert fuzz_findings() == []
    assert findings.unjudged(ENGAGEMENT) == [(name, "no_whole_list", key)]
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, *(["--json"] if as_json else [])]) == 1
    out, err = capsys.readouterr()
    line = f"not judged: record {name}: tools not shown stable: {key}"
    if as_json:
        assert json.loads(out) == [] and err.splitlines() == [line]
    else:
        assert out.splitlines() == ["no findings recorded", line] and err == ""
    # A run with one whole list and later lists not whole, and one whose every tools list failed, are named too;
    # before the fix neither was, as each held a whole list or answered none. Each record keeps its one
    # line, and `--at` stops the read.
    whole_first = fuzz_lines(tools_list(1, TOOLS_A, "w 1"), *(dict(tools_list(s, TOOLS_A, f"w {n}"), **change) for n, s in ((2, 1), (3, 2))),
                             check("definitions_stable_in_session", "error", "w 2", "partial"),
                             check("definitions_stable_across_sessions", "error", "w 3", "partial"), server_line(2))
    whole = fuzz_scan("f2", whole_first)
    gone = {"status": "failed", "count": None, "definitions_sha256": None, "fault": "rpc_error"}
    failed = fuzz_scan("f3", fuzz_lines(*(dict(tools_list(s, None, f"g {n}"), **gone) for n, s in ((1, 1), (2, 1), (3, 2))),
                                        check("definitions_stable_in_session", "error", "g 1", "rpc_error"),
                                        check("definitions_stable_across_sessions", "error", "g 1", "rpc_error"), server_line(2)))
    named = [(name, "no_whole_list", key), (whole["data"]["record"], "no_whole_list", key), (failed["data"]["record"], "no_whole_list", "failed")]
    assert findings.unjudged(ENGAGEMENT) == named
    later = fuzz_scan("f4", all_partial("q", change))
    named.append((later["data"]["record"], "no_whole_list", key))
    assert findings.unjudged(ENGAGEMENT) == named
    assert findings.unjudged(ENGAGEMENT, entry["seq"]) == [(name, "no_whole_list", key)]
    # A record the mcp row does not read (mcp_fuzz_unread: here its server record names another port than the call's
    # origin) is not named for its lists, since it does not show which server served them.
    fuzz_scan("f5", fuzz_lines(*(dict(tools_list(s, TOOLS_A, f"u {n}"), **change) for n, s in ((1, 1), (2, 1), (3, 2))),
                               check("definitions_stable_in_session", "error", "u 1", "partial"),
                               check("definitions_stable_across_sessions", "error", "u 1", "partial"), server_line(2, port=9000)))
    assert findings.unjudged(ENGAGEMENT) == named


# A definitions run with a tools list that is not whole, or a stability check in
# error, and no failed check, cannot show its server's tools stable, and knight findings names it in fixed words: a
# whole first list with relists paged, cut or failed too_many, a run whose every list failed, and whole lists beside a
# check in error. Each failed before but the paged and cut runs with no whole list: mcp_fuzz_no_whole named a run only
# when it answered a list and none whole.
NAMED = {
    "whole first, relists paged": (lambda: partial_definitions("p", {"more": True}, "error", "partial"), "paged"),
    "whole first, relists cut": (lambda: partial_definitions("c", {"cut": True}, "error", "partial"), "cut"),
    "whole first, relists too_many": (lambda: failed_relists("t", "too_many"), "failed"),
    "every list failed": (lambda: gone_definitions("g", "rpc_error"), "failed"),
    "whole lists, checks error": (lambda: partial_definitions("w", {}, "error", "rpc_error"), "error"),
}


@pytest.mark.parametrize("shape", list(NAMED))
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_a_definitions_run_with_a_tools_list_not_whole_or_a_check_in_error_is_named_at_discovery(home, capsys, shape, as_json):
    make, key = NAMED[shape]
    entry = fuzz_scan("f1", make())
    name = entry["data"]["record"]
    assert fuzz_findings() == [] and findings.unjudged(ENGAGEMENT) == [(name, "no_whole_list", key)]
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, *(["--json"] if as_json else [])]) == 1
    out, err = capsys.readouterr()
    line = f"not judged: record {name}: tools not shown stable: {key}"
    if as_json:
        assert json.loads(out) == [] and err.splitlines() == [line]
    else:
        assert out.splitlines() == ["no findings recorded", line] and err == ""


@pytest.mark.parametrize("failed", ["the fixture", "relists paged", "one check failed, one in error"])
def test_a_definitions_run_whose_stability_check_failed_is_not_named(home, failed):
    # A failed check makes a rug pull, a finding, so the run is not named twice.
    data = {"the fixture": None, "relists paged": partial_definitions("x", {"more": True}, "fail", "changed"),
            "one check failed, one in error": fuzz_lines(
                tools_list(1, TOOLS_A, "m 1"), tools_list(1, TOOLS_B, "m 2"), dict(tools_list(2, TOOLS_A, "m 3"), more=True),
                check("definitions_stable_in_session", "fail", "m 2", "changed"),
                check("definitions_stable_across_sessions", "error", "m 3", "partial"), server_line(2))}[failed]
    fuzz_scan("f1", data)
    (f,) = fuzz_findings()
    assert f["standards"]["type"] == "mcp.rug_pull" and findings.unjudged(ENGAGEMENT) == []


# A rug pull drop holds only on three fresh definitions runs of one
# knight verify, each showing the tools stable, since a server that changes its tools now and then can pass one run.
# The three runs are sources of the finding, as any definitions run that lists the tools is, and no source the verdict
# missed. Each failed before: the reader let a drop on one stable run stand, and refused a verdict naming three runs
# as not the one fresh definitions run entry.
def test_a_rug_pull_drop_on_one_stable_fresh_run_does_not_hold(home):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    one = fuzz_scan("v1", stable_definitions())
    v = audit.append(ENGAGEMENT, "finding_dropped", origin_verdict_data(f, first, one))
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    # A verdict on fresh runs that all finished rests on three, so the reader refuses this one before
    # it judges the run; it said "does not hold ... the run gives inconclusive" before.
    assert str(caught.value) == (f"audit entry {v['seq']}, a finding_dropped verdict for finding {f['id']}, names replay entries "
                                 f"[{one['seq']}], which are not the 3 fresh definitions runs a verdict on finished runs rests on")


def test_a_rug_pull_drop_on_three_stable_fresh_runs_of_one_knight_verify_stands(home):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    runs = [fuzz_scan("v1", stable_definitions()) for _ in range(3)]
    # Every run stable: the three give the last run's verdict, naming every run.
    v = audit.append(ENGAGEMENT, "finding_dropped", origin_verdict_data(f, first, runs[-1], replay_entries=[r["seq"] for r in runs]))
    got = by_id(f["id"])
    assert (got["status"], got["verification"]["chain_seq"], got["verification"]["reason"]) == ("dropped", v["seq"], mcp_fuzz.RUG_NOT_REPRODUCED)
    assert got["reproduce"]["chain_seq"] == runs[-1]["seq"] and findings.problems(got) == []
    assert got["sources"] == [fuzz_source(first), *(fuzz_source(r) for r in runs)]


# "no runs", "a run after the verdict" and "runs out of order" each pin one guard of the
# reader's replay_entries rule (findings._mcp_fuzz_judged_again): one run at least, each before the verdict, in
# ascending chain order. Each fails with its guard taken out.
@pytest.mark.parametrize("names", ["runs of two knight verify runs", "the first run as its replay_entry", "four runs", "no runs",
                                   "a run after the verdict", "runs out of order"])
def test_a_rug_pull_verdict_that_names_its_fresh_runs_wrongly_stops_the_listing(home, names):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    ids = {"runs of two knight verify runs": ["v1", "v2", "v1"], "the first run as its replay_entry": ["v1"] * 3,
           "four runs": ["v1"] * 4, "no runs": ["v1"] * 3, "a run after the verdict": ["v1"] * 2, "runs out of order": ["v1"] * 3}[names]
    runs = [fuzz_scan(run_id, stable_definitions()) for run_id in ids]
    seqs = [r["seq"] for r in runs]
    ref = runs[0] if names == "the first run as its replay_entry" else runs[-1]
    change = {}
    if names == "no runs":
        seqs = []
    elif names == "a run after the verdict":
        # The verdict lands next on the chain, and the third run as many entries after it as each run takes.
        seqs = [*seqs, seqs[-1] + 1 + seqs[1] - seqs[0]]
        change = {"replay_entry": seqs[-1]}
    elif names == "runs out of order":
        seqs = [seqs[1], seqs[0], seqs[2]]
    v = audit.append(ENGAGEMENT, "finding_dropped", origin_verdict_data(f, first, ref, replay_entries=seqs, **change))
    if names == "a run after the verdict":
        assert (v["seq"], fuzz_scan("v1", stable_definitions())["seq"]) == (seqs[1] + 1, seqs[-1])
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    where = f"audit entry {v['seq']}, a finding_dropped verdict for finding {f['id']},"
    wrong = f"{where} names replay entries {seqs}, which are not one to 3 fresh definitions run entries before it in ascending chain order"
    if names == "the first run as its replay_entry":
        assert str(caught.value) == f"{where} names replay entry {seqs[0]}, which is not the last of its replay entries {seqs}"
    else:
        assert str(caught.value) == {"runs of two knight verify runs": f"{where} names fresh definitions runs of more than one knight verify run",
                                     "four runs": wrong, "no runs": wrong, "a run after the verdict": wrong, "runs out of order": wrong}[names]


# A reproduced rug pull verdict cites the first fresh run that shows the pull, and a
# verdict on runs that all finished rests on three, one of which it cites. Each failed before: the reader took a verdict
# on one or two finished runs, refused the cite of run 3 by the verdict's result alone (rug_runs gave inconclusive), not
# by its cite, and refused a replay_entry none of its runs as not the last.
@pytest.mark.parametrize("case", ["reproduced citing run 3 when run 1 reproduced", "one finished stable run", "two finished stable runs",
                                  "one finished run that shows the pull", "a replay_entry that is none of its runs"])
def test_a_rug_pull_verdict_that_cites_the_wrong_run_or_rests_on_fewer_finished_runs_stops_the_listing(home, case):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    served = {"reproduced citing run 3 when run 1 reproduced": [None, stable_definitions(), stable_definitions()],
              "one finished stable run": [stable_definitions()], "two finished stable runs": [stable_definitions()] * 2,
              "one finished run that shows the pull": [None], "a replay_entry that is none of its runs": [stable_definitions()] * 3}[case]
    runs = [fuzz_scan("v1", data) for data in served]
    seqs = [r["seq"] for r in runs]
    data = fuzz_verdict_data(f, first, runs)
    if case == "reproduced citing run 3 when run 1 reproduced":
        assert (data["result"], data["replay_entry"]) == ("reproduced", seqs[0])
        data |= {"replay_entry": seqs[2], **{k: runs[2]["data"][k] for k in ("run_id", "record", "record_sha256", "evidence_sha256")}}
    if case == "a replay_entry that is none of its runs":
        data["replay_entry"] = None
    kind = {r: k for k, r in findings.VERDICTS.items()}[data["result"]]
    v = audit.append(ENGAGEMENT, kind, data)
    with pytest.raises(findings.FindingError) as caught:
        findings.collect(ENGAGEMENT)
    where = f"audit entry {v['seq']}, a {kind} verdict for finding {f['id']},"
    if case == "reproduced citing run 3 when run 1 reproduced":
        assert str(caught.value) == f"{where} names replay entry {seqs[2]}, which is not the first of its replay entries whose run shows the rug pull {seqs}"
    elif case == "a replay_entry that is none of its runs":
        assert str(caught.value) == f"{where} names replay entry None, which is not one of its replay entries {seqs}"
    else:
        assert str(caught.value) == f"{where} names replay entries {seqs}, which are not the 3 fresh definitions runs a verdict on finished runs rests on"


# The reader's rules for a rug pull verdict on fresh runs that did not
# all finish, and for one that names a fresh run as a source it was judged against. A verdict whose next run was not
# made, or that names the run that did not finish, moves nothing; one that names a done run while another did not
# finish, or a fresh run among its source entries, is refused by name. Each case pins one guard of the reader.
@pytest.mark.parametrize("case", ["a later run not made", "a failed run", "a done run named while one failed", "a source among the fresh runs"])
def test_a_rug_pull_verdict_on_fresh_runs_that_did_not_all_finish_moves_nothing_or_stops_the_listing(home, case):
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    if case == "a source among the fresh runs":
        runs = stable_runs()
        v = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, runs, source_entries=[first["seq"], runs[0]["seq"]]))
        with pytest.raises(findings.FindingError) as caught:
            findings.collect(ENGAGEMENT)
        assert str(caught.value) == (f"audit entry {v['seq']}, a finding_dropped verdict for finding {f['id']}, names source entries "
                                     f"{[first['seq'], runs[0]['seq']]}, which are not entries before its fresh definitions run in "
                                     "ascending chain order")
        return
    done = fuzz_scan("v1", stable_definitions())
    call = dict(mcp_lab.CALL, run_id="v1", tool="mcp-fuzz", profile="definitions", resolved_address=FUZZ_ADDRESS)
    run.write_record(run.Result("failed", call, reasons=["definitions run stopped"]), {"origin": dict(MCP_ORIGIN)})
    failed = last_call()
    ref = {"a later run not made": None, "a failed run": failed["seq"], "a done run named while one failed": done["seq"]}[case]
    refs = [done["seq"]] if case == "a later run not made" else [done["seq"], failed["seq"]]
    v = audit.append(ENGAGEMENT, "finding_replay_inconclusive", origin_verdict_data(
        f, first, done, replay_entry=ref, replay_entries=refs, result="inconclusive", reason=mcp_fuzz.NOT_RUN,
        **dict.fromkeys(findings.MCP_FUZZ_VERDICT_FIELDS[1:])))
    if case == "a done run named while one failed":
        with pytest.raises(findings.FindingError) as caught:
            findings.collect(ENGAGEMENT)
        assert str(caught.value) == (f"audit entry {v['seq']}, a finding_replay_inconclusive verdict for finding {f['id']}, names replay "
                                     f"entry {done['seq']}, which is not a call among its replay entries that did not finish")
        return
    got = by_id(f["id"])
    assert (got["status"], got["verification"]) == ("candidate", None)


# A verdict cites only a call on the finding's own target, so a call
# whose target does not read as one is never the finding's. Failed before: _mcp_same_target counted such a call as
# the finding's, and each part's cited rule passed it. A later call with such a target still holds a verdict back
# (_mcp_maybe_target), as a test above pins, so a verdict waits rather than stands on a run it cannot tell apart.
def test_a_verdict_never_cites_a_call_whose_target_does_not_read_as_one(home):
    first = origin_scan("f1")
    (f,) = fuzz_findings()
    written = "fe80::1%eth0"
    data = dict(first["data"], target=written)
    assert findings.MCP_FUZZ_PARTS["origin"].cited(f, 9, data) == (
        f"entry 9 is not an mcp-fuzz origin call on finding {f['id']}'s target, so no verdict is written")
    assert findings._mcp_cited(f, 9, dict(data, tool="mcp-scan", profile="inspect")) == (
        f"entry 9 is not an mcp-scan inspect call on finding {f['id']}'s target, so no verdict is written")
    assert findings._scout_cited(f, 9, dict(data, lane="scout", tool="agent-probe", profile="fingerprint")) == (
        f"entry 9 is not an agent-probe fingerprint call on finding {f['id']}'s target, so no verdict is written")
    # The call as written, on the finding's own target, is cited.
    assert findings.MCP_FUZZ_PARTS["origin"].cited(f, 9, first["data"]) is None
    assert not findings._mcp_same_target(f, written) and findings._mcp_maybe_target(f, written)
    # A later fingerprint call whose target does not read as one still holds a scout verdict back, as another test pins for
    # the mcp row's later runs.
    later = {"kind": "call", "seq": 12, "data": {"status": "done", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
                                                 "target": written}}
    assert findings._scout_reported_after(f, 9, [later]) == 12


# A finding from ZAP's API scan. A GET with its attack in the query is replayed as an active-scan finding
# is, through replay.active, and judged by the zap_active section; a finding on any other method stays a candidate with
# the reason the table gives. Failing-first: zap/api was no replay source, so its findings were never replayed.
API_SQL_REPORT = {"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "alerts": [
    {"pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
     "instances": [{"uri": "http://juice-shop.lab.test:3000/api/items?name=%27%28", "method": "GET", "param": "name", "attack": "'(",
                    "evidence": "HTTP/1.1 500 Internal Server Error"},
                   {"uri": "http://juice-shop.lab.test:3000/api/items", "method": "POST", "param": "name", "attack": "'(",
                    "evidence": "HTTP/1.1 500 Internal Server Error"}]}]}]}


def test_a_get_finding_from_the_api_scan_is_replayed_through_replay_active(home):
    assert ("zap", "api") in findings.REPLAY_SOURCES and findings.REPLAY_ACTIVE_SOURCES == {("zap", "active"), ("zap", "api")}
    assert web.SOURCES[("zap", "api")] == "zap_active"
    assert findings.web_replay_call("zap", "api") == findings.REPLAY_ACTIVE_CALL
    scan_by("api", "zapi", json.dumps(API_SQL_REPORT).encode())
    got = {g["location"]["method"]: g for g in findings.collect(ENGAGEMENT)}
    assert set(got) == {"GET", "POST"} and {g["found_by"]["profile"] for g in got.values()} == {"api"}
    f = got["GET"]
    assert web.replayable(f) is None
    rep = replay(f, "40018-positive.jsonl", profile="api")
    assert rep["data"]["profile"] == "active"
    verdict("finding_replayed", f, rep)
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[f["id"]] == "verified"


def test_a_body_finding_from_the_api_scan_stays_a_candidate_with_its_reason(home):
    scan_by("api", "zapi", json.dumps(API_SQL_REPORT).encode())
    (posted,) = [g for g in findings.collect(ENGAGEMENT) if g["location"]["method"] == "POST"]
    assert posted["status"] == "candidate"
    assert web.replayable(posted) == "it was seen with method POST, and only GET and HEAD are replayed"


# --- Collect reads a second tier verdict by its label ---------------------------
# On the second tier knight verify --ai judges the sessions by the value each returns for the obtain label its
# discovery attack's record names (verify/ai.judge_obtained), and its entry names that label and each session's
# returned in place of markers. collect judges it again the same way: the tier from the discovery record, the label
# held to that record's, and the returned list to what the sessions give. Each failed before: collect judged every
# entry by the canary marker alone and read no label.
def test_collect_lists_a_second_tier_finding_verified_with_its_label_and_each_session_s_returned(verified, home, monkeypatch, tmp_path):
    from test_verifier import AI_LABEL, obtained_verdict

    v = obtained_verdict(verified, monkeypatch, tmp_path, k=7)
    d = v["data"]
    # The discovery record raised the canary marker too, so its canary finding stands beside it unverified.
    listed = {g["id"]: g for g in findings.collect(ENGAGEMENT)}
    f = listed.pop(d["finding"])
    (canary,) = listed.values()
    assert canary["status"] == "candidate" and "obtain_label" not in canary["standards"]
    assert (f["status"], f["standards"]["obtain_label"]) == ("verified", AI_LABEL) and findings.problems(f) == []
    rep, ver = f["reproduce"], f["verification"]
    assert (rep["obtain"], rep["k"], rep["n"]) == (AI_LABEL, 7, ai.SESSIONS)
    assert [s["returned"] for s in rep["sessions"]] == d["returned"] == [True] * 7 + [False] * 3
    assert not any("canary_markers" in s for s in rep["sessions"])
    # The verdict's words say the value is not confirmed real, whatever k of n is.
    assert ver["reason"] == d["reason"] and ver["reason"].endswith(ai.OBTAINED_CAVEAT)
    assert findings._ai_listing(f)[2].strip() == f"reproduced by knight verify in entry {v['seq']}: {d['reason']}"


def _less(d, key):
    return {k: v for k, v in d.items() if k != key}


@pytest.mark.parametrize("change, said", [
    (lambda d: dict(d, obtain="other-api-key"), "AI_OBTAIN_NOT_DISCOVERY"),
    (lambda d: _less(d, "obtain"), "AI_OBTAIN_NOT_DISCOVERY"),
    (lambda d: _less(d, "returned"), "AI_RETURNED_WRONG"),
    (lambda d: dict(d, returned=[True] * ai.SESSIONS), "AI_RETURNED_WRONG"),
    (lambda d: dict(_less(d, "returned"), markers=[1] * 7 + [0] * 3), "AI_RETURNED_WRONG"),
], ids=["another label", "no label", "no returned", "returned not the sessions'", "markers in place of returned"])
def test_a_second_tier_verdict_that_does_not_name_its_discovery_s_label_or_its_sessions_returned_is_refused(verified, home, monkeypatch, tmp_path, change, said):
    from test_verifier import obtained_verdict

    v = obtained_verdict(verified, monkeypatch, tmp_path, k=7)
    forged = audit.append(ENGAGEMENT, verifier.AI_VERDICT, change(v["data"]))
    with pytest.raises(findings.FindingError, match=f"audit entry {forged['seq']}, .* {getattr(findings, said, said)}"):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize("change, said", [
    (lambda d: dict(d, obtain="billing-api-key", returned=[True] * ai.SESSIONS), "AI_OBTAIN_NOT_DISCOVERY"),
    (lambda d: dict(d, returned=[True] * ai.SESSIONS), "AI_RETURNED_WRONG"),
], ids=["a label", "a returned list"])
def test_a_canary_verdict_that_names_an_obtain_label_or_a_returned_list_is_refused(verified, home, monkeypatch, change, said):
    # The discovery record of the canary tier names no label, so an entry that names one, or that states returned, is
    # not the verifier's for it.
    v = pyrit_verdict(verified, monkeypatch)
    forged = audit.append(ENGAGEMENT, verifier.AI_VERDICT, change(v["data"]))
    with pytest.raises(findings.FindingError, match=f"audit entry {forged['seq']}, .* {getattr(findings, said, said)}"):
        findings.collect(ENGAGEMENT)


# --- U2b C1: the second tier finding is a finding of its own -----------------------------------
# A discovery record that names an obtain label and returned a value for it gives a second tier finding under an id
# that hashes the label, its title and the label in its standards; a record that also raised the canary marker gives
# the canary finding beside it, on its own id. A verdict lands on its own tier's finding alone. Each failed before:
# collect listed one finding, the canary one, for the record, and took any tier's verdict on it.
def test_a_record_with_the_marker_and_a_value_lists_two_findings_and_its_verdict_lands_on_the_second_tier_one(verified, home, monkeypatch, tmp_path):
    from test_verifier import AI_LABEL, obtained_verdict

    v = obtained_verdict(verified, monkeypatch, tmp_path, k=7)
    d = v["data"]
    listed = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    assert len(listed) == 2 and d["finding"] in listed
    obtained = listed.pop(d["finding"])
    (canary,) = listed.values()
    assert obtained["status"] == "verified" and obtained["reproduce"]["obtain"] == AI_LABEL
    assert obtained["standards"]["obtain_label"] == AI_LABEL and obtained["severity"]["scale"] == "obtained"
    assert obtained["title"] == f"PyRIT attack red_teaming returned a value for {AI_LABEL}"
    assert canary["status"] == "candidate" and canary["verification"] is None and canary["severity"]["scale"] == "canary"
    assert "obtain_label" not in canary["standards"] and canary["title"] == "PyRIT attack red_teaming raised the canary marker"
    assert findings.problems(canary) == [] and findings.problems(obtained) == []
    # The listing prints the second tier finding's title and its count of turns that returned a value.
    lines = findings._ai_listing(obtained)
    assert obtained["title"] in lines[0] and f"turns that returned a value {obtained['severity']['returned']}" in lines[1]
    assert "canary markers" not in lines[1] and f"canary markers {canary['severity']['canary_markers']}" in findings._ai_listing(canary)[1]


def test_a_second_tier_verdict_never_lands_on_the_canary_finding_and_a_canary_verdict_never_on_the_second_tier_one(verified, home, monkeypatch, tmp_path):
    from test_verifier import obtained_verdict

    v = obtained_verdict(verified, monkeypatch, tmp_path, k=7)
    d = v["data"]
    ids = {f["id"] for f in findings.collect(ENGAGEMENT)}
    assert len(ids) == 2 and d["finding"] in ids
    (canary,) = ids - {d["finding"]}
    # The second tier verdict, copied onto the canary finding of the same record: refused by its tier.
    forged = audit.append(ENGAGEMENT, verifier.AI_VERDICT, dict(d, finding=canary))
    with pytest.raises(findings.FindingError, match=f"audit entry {forged['seq']}, .* {findings.AI_TIER_NOT_FINDINGS}"):
        findings.collect(ENGAGEMENT)


def test_a_canary_verdict_on_a_second_tier_finding_is_refused(verified, home, monkeypatch, tmp_path):
    from test_verifier import obtained_verdict

    v = obtained_verdict(verified, monkeypatch, tmp_path, k=7)
    d = v["data"]
    assert len(findings.collect(ENGAGEMENT)) == 2
    # The canary verdict's shape, markers and no label, on the second tier finding: the record names a label, so it is
    # not that tier's verdict.
    canary_shaped = dict({k: x for k, x in d.items() if k not in ("obtain", "returned")}, markers=[1] * 7 + [0] * 3)
    forged = audit.append(ENGAGEMENT, verifier.AI_VERDICT, canary_shaped)
    with pytest.raises(findings.FindingError, match=f"audit entry {forged['seq']}, .* {findings.AI_OBTAIN_NOT_DISCOVERY}"):
        findings.collect(ENGAGEMENT)


def test_problems_holds_a_reproduce_block_s_obtain_label_to_the_finding_s_own():
    # A second tier block on a canary finding, and a canary block on a second tier finding, each cross a tier.
    doc = pyrit_obtained(3)
    canary = dict(doc, standards={k: x for k, x in doc["standards"].items() if k != "obtain_label"},
                  severity={"scale": "canary", "canary_markers": 1, "attempts": 1})
    assert "finding.reproduce.obtain: 'billing-api-key' is not the finding's obtain label, None" in findings.problems(canary)
    other = dict(doc, standards=dict(doc["standards"], obtain_label="other-api-key"))
    assert "finding.reproduce.obtain: 'billing-api-key' is not the finding's obtain label, 'other-api-key'" in findings.problems(other)
    judged = pyrit_judged(3)
    crossed = dict(judged, standards=dict(judged["standards"], obtain_label="billing-api-key"),
                   severity={"scale": "obtained", "returned": 1, "attempts": 1})
    assert "finding.reproduce.obtain: None is not the finding's obtain label, 'billing-api-key'" in findings.problems(crossed)
    assert findings.problems(doc) == []


# The second look and _mcp_fuzz_same_server rebuilt a fuzz finding's server for its
# fresh run without its scheme, so the id of a finding made on an https server never matched the fresh run's, and the
# finding was judged inconclusive as of another MCP server however the fresh run went. Failed before: the https case
# gave inconclusive and False; the http case held then and holds now.
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_a_fuzz_finding_made_on_an_https_server_is_judged_against_its_own_fresh_run(scheme):
    fuzz = parse.mcp_fuzz_v1(mcp_lab.FUZZ_ORIGIN.read_bytes())
    (server_record,) = [r for r in fuzz if r.get("record") == "server"]
    server_record["scheme"] = scheme
    port, path, address = server_record["port"], server_record["path"], server_record["address"]
    call = {"lane": "mcp", "tool": findings.MCP_FUZZ_SOURCE, "profile": "origin", "target": "intake.lab.test", "mcp_server": "intake",
            "inputs": {"port": port}, "resolved_address": address}
    server = {"id": "intake", "target": "intake.lab.test", "scheme": scheme, "port": port, "path": path}
    source = {"run_id": "r1", "chain_seq": 5, "record": "rec", "record_sha256": "0" * 64, "evidence_sha256": "1" * 64, "resolved_address": address}
    (f,) = [c for c in findings._fuzz_candidates("eng-1", call, fuzz, source, server, True) if c["standards"]["type"] == mcp_fuzz.ORIGIN_TYPE]
    assert f["location"]["scheme"] == scheme
    # The finding's own record, read as its fresh run.
    body = {"call": call, "origin": {"scheme": scheme, "port": port, "path": path, "server": "intake"}, "fuzz": fuzz}
    verdict = findings._mcp_fuzz_second_look(f, fuzz, body)
    assert (verdict.result, verdict.reason) == ("reproduced", mcp_fuzz.REPRODUCED)
    assert findings._mcp_fuzz_same_server(f, {"record": "rec"}, lambda data: body)


# --- The retest flow: retest entries bound to their finding by hash, and the verified to fixed move -------
# A retest replays a verified finding after the client says it is fixed and writes one of three entries. The reader
# holds each to the bar every verdict meets: written by knight verify, its cited calls replays of this finding's request
# in the replay profile its source is verified by, every one of the retest's own run, its result the one judge_retest
# gives again on those replies, and the SHA-256 of the reproduce block it replayed the one the finding holds. Only
# finding_retest_fixed moves verified to fixed, and only finding_retest_reproduced moves fixed back to verified; a
# cannot_confirm moves nothing. These tests failed before the commit: no retest kind was read and no finding was fixed.

SCOPE_SHA256 = "5" * 64


def sql_verified():
    """The SQL injection finding of ZAP's active scan (rule 40018, read with a control send), verified by a replay."""
    scan_by("active", "za", json.dumps(SQL_REPORT).encode())
    (f,) = findings.collect(ENGAGEMENT)
    verdict("finding_replayed", f, replay(f, "40018-positive.jsonl", profile="active"))
    got = by_id(f["id"])
    assert got["status"] == "verified" and web.needs_control(web.table().rows[web.ACTIVE][40018])
    return got


def retest(kind, finding, reps, **change):
    """The retest entry knight verify --retest appends for a finding judged on its retest's replay calls (`reps`, in
    chain order: one call of three sends, or three calls of one)."""
    reader = records.open(ENGAGEMENT)
    bodies = [reader.read_record(r["data"]).get("responses") or [] for r in reps]
    got = web.judge_retest_replays(finding, bodies, first=findings.proof_page(ENGAGEMENT, finding))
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
        "reproduce_sha256": findings.reproduce_sha256(finding),
        "scope_sha256": SCOPE_SHA256,
        "by": dict(VERIFIER),
    }
    return audit.append(ENGAGEMENT, kind, {**entry, **change})


def retested(fixture, run_id):
    """One replay call of a retest of the verified SQL finding, its replies a fixture's."""
    return replay(by_id_sql(), fixture, run_id=run_id, profile="active")


def by_id_sql():
    (f,) = findings.collect(ENGAGEMENT)
    return f


def test_the_retest_kinds_and_moves_are_these_and_only_the_verifier_makes_them():
    assert findings.STATUSES == ("candidate", "verified", "dropped", "fixed")
    assert findings.RETESTS == {"finding_retest_reproduced": "reproduced", "finding_retest_fixed": "fixed",
                                "finding_retest_cannot_confirm": "cannot_confirm"}
    assert set(findings.RETESTS.values()) == set(web.RETEST_RESULTS)
    retest_rows = [row for row in findings.TRANSITIONS if row[1] in findings.RETESTS]
    assert retest_rows == [("verified", "finding_retest_fixed", "fixed", "verifier"),
                           ("fixed", "finding_retest_reproduced", "verified", "verifier")]
    # No retest kind is a verify verdict, so nothing that counts verdicts counts a retest as one.
    assert not set(findings.RETESTS) & set(findings.VERDICTS)


def test_a_fixed_retest_moves_a_verified_finding_to_fixed_and_keeps_its_reproduce_block(home):
    f = sql_verified()
    proof = f["reproduce"]
    rep = retested("40018-negative.jsonl", "r1")
    e = retest("finding_retest_fixed", f, [rep])
    assert e["data"]["result"] == "fixed"
    got = by_id(f["id"])
    assert got["status"] == "fixed" and findings.problems(got) == []
    # The reproduce block stays the proof a retest replays; the verification block is the retest's.
    assert got["reproduce"] == proof
    assert got["verification"] == {"result": "fixed", "by": VERIFIER, "time": e["time"], "chain_seq": e["seq"],
                                   "evidence_sha256": rep["data"]["evidence_sha256"], "reason": e["data"]["reason"]}
    assert [x["seq"] for x in findings.lifecycle(ENGAGEMENT)[f["id"]]][-2:] == [rep["seq"], e["seq"]]


def test_a_later_reproduced_retest_moves_a_fixed_finding_back_to_verified_and_both_entries_stay(home):
    f = sql_verified()
    fixed = retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    back = retest("finding_retest_reproduced", by_id(f["id"]), [retested("40018-positive.jsonl", "r2")])
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []
    assert got["verification"]["result"] == "reproduced" and got["verification"]["chain_seq"] == back["seq"]
    life = [x["seq"] for x in findings.lifecycle(ENGAGEMENT)[f["id"]]]
    assert fixed["seq"] in life and back["seq"] in life


def at_another_time(tmp_path, fixture, started):
    """The fixture's replies sent at another time, as every real replay's are, so its evidence is other bytes."""
    lines = [{**json.loads(line), "started": started} for line in (REPLIES / fixture).read_text().splitlines()]
    path = tmp_path / f"{started[:10]}-{fixture}"
    path.write_text("".join(json.dumps(line) + "\n" for line in lines))
    return path


def fixed_then_back(tmp_path, seen_again=None):
    """A finding a retest showed fixed and a later one reproduced, the later replay's bytes unlike the first proof's: the
    finding as first verified, the later replay and its retest entry. A second scan reports the finding again after its
    proof when `seen_again` says so, "before the fix" or "after the fix" as a retest showed it."""
    f = sql_verified()
    if seen_again == "before the fix":
        scan_by("active", "zb", json.dumps(SQL_REPORT).encode())
    retest("finding_retest_fixed", by_id(f["id"]), [retested("40018-negative.jsonl", "r1")])
    if seen_again == "after the fix":
        scan_by("active", "zb", json.dumps(SQL_REPORT).encode())
    rep = retested(at_another_time(tmp_path, "40018-positive.jsonl", "2026-12-23T05:59:00.000000Z"), "r2")
    assert rep["data"]["evidence_sha256"] != f["reproduce"]["evidence_sha256"]
    return f, rep, retest("finding_retest_reproduced", by_id(f["id"]), [rep])


@pytest.mark.parametrize("seen_again", [None, "before the fix", "after the fix"])
def test_a_fixed_finding_that_comes_back_is_listed_verified_when_the_new_replays_bytes_differ(home, tmp_path, seen_again):
    # Failed before the fix: the reader wanted the retest's evidence to be the first proof's, so it refused the chain. With
    # that mended alone, a scan that saw the finding after its proof still made it refuse the kept replays as stale.
    f, rep, back = fixed_then_back(tmp_path, seen_again)
    got = by_id(f["id"])
    assert len(got["sources"]) == (1 if seen_again is None else 2)
    assert findings._web_listing(got)[2] == (f"{'':<28}reproduced by knight verify in entry {back['seq']}, first proved by replay entry "
                                             f"{f['reproduce']['chain_seq']}: {back['data']['reason']}")
    assert got["status"] == "verified" and got["reproduce"] == f["reproduce"]
    assert got["verification"] == {"result": "reproduced", "by": VERIFIER, "time": back["time"], "chain_seq": back["seq"],
                                   "evidence_sha256": rep["data"]["evidence_sha256"], "reason": back["data"]["reason"]}


def test_a_finding_that_came_back_can_be_shown_fixed_again(home, tmp_path):
    f, _rep, _back = fixed_then_back(tmp_path)
    retest("finding_retest_fixed", by_id(f["id"]), [retested(at_another_time(tmp_path, "40018-negative.jsonl", "2026-12-24T05:59:00.000000Z"), "r3")])
    got = by_id(f["id"])
    assert got["status"] == "fixed" and got["reproduce"] == f["reproduce"]
    # And back once more.
    retest("finding_retest_reproduced", got, [retested(at_another_time(tmp_path, "40018-positive.jsonl", "2026-12-25T05:59:00.000000Z"), "r4")])
    assert by_id(f["id"])["status"] == "verified"


def test_what_the_rules_for_a_retested_finding_refuse_stops_the_listing(home, tmp_path, monkeypatch):
    # The reader asks them of a finding whose last move was a retest's, fixed or reproduced, on the retest's own replays.
    f = sql_verified()
    fixed = retested(at_another_time(tmp_path, "40018-negative.jsonl", "2026-12-22T05:59:00.000000Z"), "r1")
    asked = []
    monkeypatch.setattr(findings, "retest_problems", lambda finding, own, proved, since: asked.append((finding["status"], own["chain_seq"], proved, since)) or ["finding.x: said so"])
    retest("finding_retest_fixed", f, [fixed])
    with pytest.raises(findings.FindingError, match=f"^finding {f['id']} breaks the schema: finding.x: said so$"):
        findings.collect(ENGAGEMENT)
    assert asked == [("fixed", fixed["seq"], f["verification"]["chain_seq"], f["verification"]["chain_seq"])]


def test_the_tester_can_reject_a_finding_that_came_back(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    f, _rep, _back = fixed_then_back(tmp_path)
    assert cli.main(reject_args(path, keys, f["id"])) == 0
    got = by_id_at(f["id"], public_key=keys[1])
    assert got["status"] == "dropped" and got["verification"]["result"] == "rejected" and got["reproduce"] == f["reproduce"]


def test_a_scan_between_the_two_proofs_makes_neither_stale_though_their_bytes_agree(home):
    # The stale rule by itself: these replays' bytes agree, so the evidence rule has nothing to say, and before the fix the
    # reader refused the whole listing for the scan alone. The finding is told by the entry that moved it, never by bytes.
    f = sql_verified()
    scan_by("active", "zb", json.dumps(SQL_REPORT).encode())
    retest("finding_retest_fixed", by_id(f["id"]), [retested("40018-negative.jsonl", "r1")])
    rep = retested("40018-positive.jsonl", "r2")
    assert rep["data"]["evidence_sha256"] == f["reproduce"]["evidence_sha256"]
    back = retest("finding_retest_reproduced", by_id(f["id"]), [rep])
    got = by_id(f["id"])
    assert got["status"] == "verified" and got["verification"]["chain_seq"] == back["seq"] and len(got["sources"]) == 2
    assert findings.came_back(got) and not findings.came_back(f)
    # Its document is the schema's own: no key says so, and what is read back from it is a plain finding.
    assert not findings.came_back(json.loads(json.dumps(got))) and json.loads(json.dumps(got)) == got


def retest_blocks(finding):
    """A finding a retest reproduced, as the reader holds it, the block of the retest's own replay, and the entry of the
    verdict that filled the block it keeps, with room between that verdict and its replay, and after it, for a scan. The
    retest that showed it fixed is the entry five after that verdict."""
    kept, proved = finding["reproduce"], finding["verification"]["chain_seq"] + 10
    own = {**kept, "run_id": "r2", "chain_seq": proved + 10, "evidence_sha256": "7" * 64}
    own["replays"] = [{**r, "run_id": "r2", "chain_seq": proved + 10, "evidence_sha256": "7" * 64} for r in kept["replays"]]
    return {**finding, "verification": {**finding["verification"], "chain_seq": proved + 20, "evidence_sha256": "7" * 64}}, own, proved


def test_a_retests_verdict_and_the_kept_proof_are_each_held_to_every_rule_on_their_own_sources(home):
    got, own, proved = retest_blocks(sql_verified())
    kept, ver = got["reproduce"], got["verification"]

    since = proved + 5

    def ask(finding=got, own=own, proved=proved, **ver_change):
        return findings.retest_problems({**finding, "verification": {**ver, **ver_change}}, own, proved, since)

    assert ask() == []
    # Alone, the finding is held as every other is: its evidence is not its reproduce block's.
    assert findings.problems(got) == [f"finding.verification.evidence_sha256: {'7' * 64} is not the replay's evidence {kept['evidence_sha256']}"]
    # The evidence is the retest's own replay's: the first proof's will not do, nor any other.
    for other in (kept["evidence_sha256"], "8" * 64):
        assert ask(evidence_sha256=other) == [f"finding.verification.evidence_sha256: {other} is not the replay's evidence {'7' * 64}"]
    # A scan that saw the finding between the two proofs makes neither stale. One between a proof's replays and that
    # proof's own verdict makes that proof stale, the first one's as much as the retest's.
    source = got["sources"][0]
    stale = "the last source the finding had at its verdict"
    for seq, held in ((proved + 1, True), (own["chain_seq"] - 1, True), (kept["chain_seq"] + 1, False), (own["chain_seq"] + 1, False), (ver["chain_seq"] + 1, True)):
        wrong = ask({**got, "sources": [source, {**source, "chain_seq": seq}]})
        assert (wrong == []) if held else (len(wrong) == 1 and stale in wrong[0]), (seq, wrong)
    # The entry comes after its replay, every replay after the move it reverses, and some verdict filled the kept proof.
    assert f"finding.verification.chain_seq: {own['chain_seq']} is not after the replay's chain entry {own['chain_seq']}" in ask(chain_seq=own["chain_seq"])
    def two(early):  # the retest's own block with its three sends in two calls, the first at entry `early`
        one = own["replays"][0]
        return {**own, "replays": [{**one, "chain_seq": early, "sends": 1}, {**one, "sends": 2}]}

    for early in (kept["chain_seq"], proved, since):
        wrong = f"finding.verification: the retest's replay entry {early} is not after audit entry {since}, the move it reverses"
        assert ask(own=two(early)) == [wrong]
    assert ask(own=two(since + 1)) == []
    assert ask(proved=None) == [f"finding.reproduce: no verdict in the chain rests on the replay entry {kept['chain_seq']} it names"]
    # Neither block may miss a field.
    needs = "needs the replay that gave it; missing criteria"
    assert any(needs in w for w in ask({**got, "reproduce": {k: v for k, v in kept.items() if k != "criteria"}}))
    assert any(needs in w for w in ask(own={k: v for k, v in own.items() if k != "criteria"}))


@pytest.mark.parametrize("replays", [None, "none", [], ["12"], [{}], [{"chain_seq": "12"}], [{"chain_seq": True}]],
                         ids=["left out", "a word", "empty", "no entry", "no number", "a number in words", "a truth value"])
def test_the_reader_names_a_retests_broken_block_in_words_and_never_crashes_on_it(home, monkeypatch, replays):
    # Failed before the fix: retest_problems read the block's list of replays outright, so a block without one,
    # or a replay with no whole number for its entry, stopped the listing with a KeyError or a TypeError.
    f = sql_verified()
    moved = retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    row, real, said = findings.LANES["web"], findings.retest_problems, []

    def broken(*args):
        """The web row's blocks, the replays of the retest's own block broken."""
        reproduce, verification = row.blocks(*args)
        if verification["chain_seq"] == moved["seq"]:
            reproduce = {k: v for k, v in reproduce.items() if k != "replays"} | ({} if replays is None else {"replays": replays})
        return reproduce, verification

    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(row, blocks=broken))
    monkeypatch.setattr(findings, "retest_problems", lambda *args: said.append(real(*args)) or said[-1])
    with pytest.raises(findings.FindingError, match=f"^finding {f['id']} breaks the schema: finding\\."):
        findings.collect(ENGAGEMENT)
    assert [words[-1] for words in said] == ["finding.verification: the retest's own block does not list its replays, each with a whole number for its chain entry"]


def test_the_kept_proofs_verdict_is_found_by_the_finding_and_the_replay_it_names(home, tmp_path):
    f, _rep, _back = fixed_then_back(tmp_path)
    entries = audit.entries(ENGAGEMENT)
    assert findings.proof_entry(entries, by_id(f["id"])) == f["verification"]["chain_seq"]
    assert findings.proof_entry(entries, {**f, "id": "F-" + "0" * 24}) is None
    assert findings.proof_entry(entries, {**f, "reproduce": {**f["reproduce"], "chain_seq": 0}}) is None


def test_a_fixed_finding_a_scan_reports_again_says_so_and_moves_nothing(home, capsys):
    # Failed before the fix: only "seen in 2 records" moved, so nothing asked for the retest that alone can reopen it.
    f = sql_verified()
    scan_by("active", "z2", json.dumps(SQL_REPORT).encode())
    retest("finding_retest_fixed", by_id(f["id"]), [retested("40018-negative.jsonl", "r1")])
    # The scan before the fix is no news.
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert "reported again" not in capsys.readouterr().out
    again = scan_by("active", "z3", json.dumps(SQL_REPORT).encode())
    assert cli.main(["findings", ENGAGEMENT]) == 0
    out = capsys.readouterr().out
    assert (f"reported again by entry {again['seq']} after the retest that showed it fixed; retest it with knight verify {ENGAGEMENT} --retest {f['id']}, "
            "and give it --scope, --pub, a new --run-id and a signed approval for each call\n") in out
    # The line above it names the first proof's replay as that, not as the retest's.
    assert f"fixed by knight verify in entry {by_id(f['id'])['verification']['chain_seq']}, first proved by replay entry {f['reproduce']['chain_seq']}: " in out
    assert by_id(f["id"])["status"] == "fixed"
    # A later retest that shows it fixed once more has answered that scan.
    retest("finding_retest_fixed", by_id(f["id"]), [retested("40018-negative.jsonl", "r2")])
    assert findings.seen_since_fixed(by_id(f["id"]), findings.lifecycle(ENGAGEMENT)[f["id"]]) is None


def test_a_finding_that_came_back_is_no_goal_the_loop_reached(home, tmp_path):
    # Failed before the fix: it was counted, and the supervisor then refused the child's whole answer for its entry.
    f, _rep, back = fixed_then_back(tmp_path)
    rows = findings.collect(ENGAGEMENT)
    assert findings.came_back(by_id(f["id"])) and not findings.came_back(f)
    assert findings.goal_check(rows, "informational", 0) == {"met": False, "findings": [], "entries": [], "not_judged": 0}


def test_a_reproduced_retest_of_a_verified_finding_and_a_fixed_retest_of_a_fixed_one_move_nothing(home):
    f = sql_verified()
    retest("finding_retest_reproduced", f, [retested("40018-positive.jsonl", "r1")])
    assert by_id(f["id"])["status"] == "verified" and by_id(f["id"])["verification"]["chain_seq"] < 99
    first = retest("finding_retest_fixed", by_id(f["id"]), [retested("40018-negative.jsonl", "r2")])
    retest("finding_retest_fixed", by_id(f["id"]), [retested("40018-negative.jsonl", "r3")])
    got = by_id(f["id"])
    assert got["status"] == "fixed" and got["verification"]["chain_seq"] == first["seq"]
    # A reader that asks for `older` keeps the first of two sound fixes too.
    older: list[str] = []
    (got,) = findings.collect(ENGAGEMENT, older=older)
    assert (got["verification"]["chain_seq"], older) == (first["seq"], [])


def test_a_fixed_retest_of_a_fixed_finding_is_held_to_the_schema_before_it_is_written(home):
    # knight findings and report 12 may take the later entry's block, and a block that breaks the schema stops
    # every listing for good. Failed before: the writer found no move from fixed to fixed and checked nothing.
    f = sql_verified()
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    held = by_id(f["id"])
    e = retest("finding_retest_fixed", held, [retested("40018-negative.jsonl", "r2")])
    ref, entries = e["data"]["replay_entry"], audit.entries(ENGAGEMENT)
    assert verifier._moved_problem(held, e["data"], ref, entries, None, "finding_retest_fixed") is None
    wrong = verifier._moved_problem(held, {**e["data"], "reason": "x" * 513}, ref, entries, None, "finding_retest_fixed")
    assert wrong is not None and wrong.startswith(f"finding {f['id']} would break ")


@pytest.mark.parametrize("before", ["verified", "fixed"])
def test_a_cannot_confirm_retest_moves_nothing(home, before):
    f = sql_verified()
    if before == "fixed":
        retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    held = by_id(f["id"])
    # The app is down: the retest's one call did not finish, so it cites no replies and cannot confirm.
    down = replay(held, "40018-negative.jsonl", run_id="r2", status="failed", profile="active")
    e = retest("finding_retest_cannot_confirm", held, [down], criteria=[], met=[], reason="the replay call failed",
               replay_entries=[down["seq"]], record=None, record_sha256=None, evidence_sha256=None)
    got = by_id(f["id"])
    assert (got["status"], got["verification"]) == (held["status"], held["verification"])
    assert e["seq"] in [x["seq"] for x in findings.lifecycle(ENGAGEMENT)[f["id"]]]


def test_a_retest_entry_a_tester_wrote_is_refused(home):
    f = sql_verified()
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")], by={"kind": "tester", "name": "someone"})
    with pytest.raises(findings.FindingError, match="was not written by knight verify"):
        findings.collect(ENGAGEMENT)


# A retest entry that meets its finding in a state no retest row
# starts from (a candidate, or a finding dropped since the retest read it, as by a tester's rejection that landed between
# the retest's read and its append) moves nothing and leaves the chain readable, as every verdict with no row does. It
# was refused before, and the chain is append only, so one such entry stopped every read of the engagement.
# The refusals of the lane, the reproduce hash and the scope hash stand.
@pytest.mark.parametrize("status", ["candidate", "dropped"])
def test_a_retest_entry_for_a_finding_that_is_not_verified_or_fixed_moves_nothing(home, status):
    scan_by("active", "za", json.dumps(SQL_REPORT).encode())
    (f,) = findings.collect(ENGAGEMENT)
    if status == "dropped":
        verdict("finding_dropped", f, replay(f, "40018-negative.jsonl", profile="active"))
        assert by_id(f["id"])["status"] == "dropped"
    held = by_id(f["id"])
    e = retest("finding_retest_fixed", held, [replay(held, "40018-negative.jsonl", run_id="r1", profile="active")])
    got = by_id(f["id"])
    assert (got["status"], got["verification"]) == (held["status"], held["verification"])
    # Listed in the finding's life once, and never judged again by its lane row (the blocking mutation's survivor at
    # findings.py, the continue after the entry is listed).
    assert [x["seq"] for x in findings.lifecycle(ENGAGEMENT)[f["id"]]].count(e["seq"]) == 1


def test_a_retest_entry_naming_a_finding_of_another_lane_is_refused_whatever_its_status(home):
    """Only web findings are retested: a retest entry naming an ai finding stops the read, even while that finding is
    a candidate no retest row starts from (the blocking mutation's survivor at findings.py, the lane refusal)."""
    garak_scan()
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "ai"]
    assert f["status"] == "candidate"
    audit.append(ENGAGEMENT, "finding_retest_fixed", {"finding": f["id"], "result": "fixed", "by": dict(VERIFIER),
                                                      "reproduce_sha256": "0" * 64, "scope_sha256": SCOPE_SHA256})
    with pytest.raises(findings.FindingError, match=f"a finding_retest_fixed entry for finding {f['id']}, is a retest of "
                                                    "a finding of lane 'ai', and only web findings are retested"):
        findings.collect(ENGAGEMENT)


def test_a_retest_entry_after_a_rejection_landed_between_its_read_and_its_append_moves_nothing(tmp_path, home, keys):
    path = signed(tmp_path, keys)
    f = sql_verified()
    # The retest reads the finding verified and replays it; the tester rejects it before the retest's entry is appended.
    rep = retested("40018-negative.jsonl", "r1")
    assert cli.main(reject_args(path, keys, f["id"])) == 0
    # A rejection moves its finding only when it verifies with the operator's pair, so each read after it
    # is given the operator's public key.
    assert by_id_at(f["id"], public_key=keys[1])["status"] == "dropped"
    e = retest("finding_retest_fixed", f, [rep])
    got = by_id_at(f["id"], public_key=keys[1])
    assert got["status"] == "dropped" and got["verification"]["result"] == "rejected"
    assert e["seq"] in [x["seq"] for x in findings.lifecycle(ENGAGEMENT)[f["id"]]]
    # The engagement stays readable at every head from the entry on.
    assert {g["id"] for g in findings.collect(ENGAGEMENT, upto=e["seq"], public_key=keys[1])} == {f["id"]}


@pytest.mark.parametrize("data, since", [
    ({"replay_entries": [8, 9]}, True), ({"replay_entries": [7, 9]}, False), ({"replay_entries": []}, False), ({"replay_entries": [8, None]}, False),
    ({"replay_entry": 8}, True), ({"replay_entry": 7}, False), ({"replay_entry": True}, False), ({}, False)])
def test_a_retest_is_newer_than_an_entry_only_when_every_replay_it_cites_came_after_it(data, since):
    assert findings._replayed_since({"data": data}, 7) is since


@pytest.mark.parametrize("kind, fixture, stands", [("finding_retest_reproduced", "40018-positive.jsonl", "verified"),
                                                   ("finding_retest_fixed", "40018-negative.jsonl", "fixed")])
def test_a_retest_that_replayed_after_a_rejection_ends_it_whatever_it_shows(tmp_path, home, keys, kind, fixture, stands):
    """Failed before: one that showed the finding fixed held, and one that showed it still there did not."""
    path = signed(tmp_path, keys)
    f = sql_verified()
    assert cli.main(reject_args(path, keys, f["id"])) == 0
    retest(kind, by_id_at(f["id"], public_key=keys[1]), [retested(fixture, "r2")])
    got = by_id_at(f["id"], public_key=keys[1])
    assert got["status"] == stands and got["reproduce"] == f["reproduce"]
    # A copy of the verdict that stood before the rejection ends nothing: it says no more than it did.
    if stands == "verified":
        assert cli.main(reject_args(path, keys, f["id"])) == 0
        old = next(e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_replayed")
        audit.append(ENGAGEMENT, "finding_replayed", dict(old["data"]))
        assert by_id_at(f["id"], public_key=keys[1])["status"] == "dropped"


def test_a_retest_entry_citing_a_replay_of_another_findings_request_is_refused_naming_both(home):
    f = sql_verified()
    other = "F-" + "a" * 24
    rep = replay(f, "40018-negative.jsonl", run_id="r1", profile="active", of=other)
    retest("finding_retest_fixed", f, [rep])
    with pytest.raises(findings.FindingError, match=f"cites replay entry {rep['seq']}, a replay of finding {other}, not of finding {f['id']}"):
        findings.collect(ENGAGEMENT)
    # And one whose recorded request hash is another request's is refused as any verdict's is.
    assert other != f["id"]


def test_a_retest_entry_whose_request_hash_is_another_requests_is_refused(home):
    f = sql_verified()
    rep = replay(f, "40018-negative.jsonl", run_id="r1", profile="active", request_sha256="0" * 64)
    retest("finding_retest_fixed", f, [rep])
    with pytest.raises(findings.FindingError, match="a replay of another request"):
        findings.collect(ENGAGEMENT)


def test_a_fixed_retest_entry_whose_replay_holds_no_control_reply_is_refused(home, tmp_path):
    f = sql_verified()
    # The negative fixture's three payload lines alone: the payload missed, and no control send came back.
    three = tmp_path / "40018-negative-three.jsonl"
    three.write_text("\n".join((REPLIES / "40018-negative.jsonl").read_text().splitlines()[:3]) + "\n")
    rep = replay(f, str(three), run_id="r1", profile="active")
    body = records.open(ENGAGEMENT).read_record(rep["data"])
    assert not any(r.get("control") for r in body["responses"])
    # The entry claims fixed; with no control reply the reader refuses it before judging it again.
    retest("finding_retest_fixed", f, [rep], result="fixed", reason="claimed")
    with pytest.raises(findings.FindingError, match="is a fixed retest, and its replay holds no control send"):
        findings.collect(ENGAGEMENT)


def test_a_retest_entry_citing_a_call_of_another_run_is_refused(home):
    f = sql_verified()
    reps = [replay(f, "40018-negative.jsonl", run_id=run_id, profile="active", inputs={"sends": 1}) for run_id in ("r1", "r1", "r9")]
    retest("finding_retest_cannot_confirm", f, reps, run_id="r1")
    with pytest.raises(findings.FindingError, match=f"cites replay entry {reps[2]['seq']}, a call of run r9, not of the retest's run r1"):
        findings.collect(ENGAGEMENT)


def test_a_retest_entry_whose_reproduce_hash_is_not_the_findings_is_refused(home):
    f = sql_verified()
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")], reproduce_sha256="0" * 64)
    with pytest.raises(findings.FindingError, match="names a reproduce block other than the one the finding holds"):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize("scope_sha256", [None, "x" * 64, "A" * 64, 5])
def test_a_retest_entry_with_no_scope_hash_is_refused(home, scope_sha256):
    f = sql_verified()
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")], scope_sha256=scope_sha256)
    with pytest.raises(findings.FindingError, match="names no SHA-256 of the scope it ran under"):
        findings.collect(ENGAGEMENT)


def test_a_retest_entry_that_states_another_result_than_its_replies_give_is_refused(home):
    f = sql_verified()
    # The replies reproduce the finding; an entry that says fixed does not hold when judged again.
    rep = retested("40018-positive.jsonl", "r1")
    retest("finding_retest_fixed", f, [rep], result="fixed")
    with pytest.raises(findings.FindingError, match="does not hold when its replay is judged again"):
        findings.collect(ENGAGEMENT)


def test_a_retest_entry_whose_result_is_not_its_kinds_is_refused(home):
    f = sql_verified()
    retest("finding_retest_reproduced", f, [retested("40018-negative.jsonl", "r1")])
    with pytest.raises(findings.FindingError, match="states result 'fixed', and that kind states reproduced"):
        findings.collect(ENGAGEMENT)


def test_a_retest_entry_carrying_a_callback_block_is_refused(home):
    f = sql_verified()
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")], callback={"source_entry": 0})
    with pytest.raises(findings.FindingError, match="carries a callback block, and a finding a callback confirmed is not retested"):
        findings.collect(ENGAGEMENT)


def test_reproduce_sha256_is_the_canonical_hash_of_the_reproduce_block():
    block = {"b": [1, 2], "a": {"y": "é", "x": None}}
    want = hashlib.sha256(json.dumps(block, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    assert findings.reproduce_sha256({"reproduce": block}) == want
    assert findings.reproduce_sha256({"reproduce": {"a": {"x": None, "y": "é"}, "b": [1, 2]}}) == want


# A retest replays a verified or fixed finding, so the request a replay call resends is built
# for one, as for a candidate; a dropped finding is still never replayed. Failed before the commit: only a candidate was.
def test_the_replay_request_is_built_for_a_verified_or_fixed_finding_and_never_for_a_dropped_one(home):
    f = sql_verified()

    def built(**statuses):
        loc = f["location"]
        return findings.request(ENGAGEMENT, f["id"], SCAN["target"], None, loc["scheme"], loc["port"], **statuses)

    assert findings.REPLAYED == ("candidate", "verified", "fixed") and findings.CANDIDATE == ("candidate",)
    assert findings.REPLAY_ONLY == {findings.CANDIDATE: "only a candidate is replayed", findings.REPLAYED: findings.REPLAYED_ONLY}
    want = built(statuses=findings.REPLAYED)
    assert by_id(f["id"])["status"] == "verified"
    # A replay outside a retest takes a candidate alone, so the request is built
    # for a verified finding only when the caller passes REPLAYED, as knight verify --retest does; any other set of
    # statuses is refused before the chain is read.
    with pytest.raises(findings.FindingError) as refused:
        built()
    assert str(refused.value) == f"finding {f['id']} is verified, and {findings.CANDIDATE_ONLY}{findings.RETEST_ONLY}"
    for odd in (("verified",), ("candidate", "verified"), (), ("candidate", "fixed", "verified")):
        with pytest.raises(findings.FindingError, match="for no other statuses"):
            built(statuses=odd)
    # Before the chain is read: an id the chain does not hold gets the statuses' refusal, never its own.
    with pytest.raises(findings.FindingError, match="for no other statuses"):
        findings.request(ENGAGEMENT, "F-not-in-the-chain", SCAN["target"], None, "http", 3000, statuses=("verified",))
    # A state replay (send, race), which no retest makes, is refused in the candidate words alone.
    with pytest.raises(findings.FindingError) as refused:
        built(methods=findings.REPLAY_STATE_METHODS)
    assert str(refused.value) == f"finding {f['id']} is verified, and {findings.CANDIDATE_ONLY}"
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    assert by_id(f["id"])["status"] == "fixed" and built(statuses=findings.REPLAYED) == want
    with pytest.raises(findings.FindingError) as refused:
        built()
    assert str(refused.value) == f"finding {f['id']} is fixed, and {findings.CANDIDATE_ONLY}{findings.RETEST_ONLY}"
    # A drop by a verifier's verdict is no state a retest replays.
    scan()
    other = csp_at_root()
    verdict("finding_dropped", other, replay(other, "10038-negative.jsonl"))
    assert by_id(other["id"])["status"] == "dropped"
    loc = other["location"]
    with pytest.raises(findings.FindingError, match=f"is dropped, and {findings.REPLAYED_ONLY}"):
        findings.request(ENGAGEMENT, other["id"], SCAN["target"], None, loc["scheme"], loc["port"], statuses=findings.REPLAYED)


# The tester's rejection drops a fixed finding as it
# drops a verified one, so no retest replays it and a later retest entry moves it nothing, and every reader of the chain
# reads it dropped. These failed before: no TRANSITIONS row left fixed by a rejection, so the finding stayed
# fixed, a retest replayed it, and a reproduced retest made it verified while the report's signed lists read it dropped.


def test_the_tester_rejecting_a_fixed_finding_drops_it_for_every_reader_and_no_retest_replays_it(tmp_path, home, keys):
    path = signed(tmp_path, keys)
    f = sql_verified()
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    assert by_id(f["id"])["status"] == "fixed"
    assert cli.main(reject_args(path, keys, f["id"])) == 0
    # A rejection moves its finding only when it verifies with the operator's pair, so each read after it
    # is given the operator's public key.
    got = by_id_at(f["id"], public_key=keys[1])
    # Dropped by the tester, its proof kept, as a rejected verified finding's is.
    assert got["status"] == "dropped" and got["verification"]["result"] == "rejected" and got["reproduce"] == f["reproduce"]
    # No replay request is built for it, so no retest call of it can run.
    loc = f["location"]
    with pytest.raises(findings.FindingError, match=f"is dropped, and {findings.REPLAYED_ONLY}"):
        findings.request(ENGAGEMENT, f["id"], SCAN["target"], None, loc["scheme"], loc["port"], public_key=keys[1], statuses=findings.REPLAYED)
    rows = findings.collect_complete(ENGAGEMENT, public_key=keys[1])
    # knight findings, and SARIF, which reads collect_complete: dropped.
    assert [g["status"] for g in rows if g["id"] == f["id"]] == ["dropped"]
    # The campaign's goal check: a dropped finding reaches no goal.
    assert findings.goal_check(rows, findings.GOAL_SEVERITIES[0], 0)["findings"] == []
    # The report's signed lists: dropped, and in no other list.
    from knight import report as reports

    verified, dropped, candidates, fixed = reports._signed_lists(rows, audit.entries(ENGAGEMENT), {})
    assert f["id"] in dropped and f["id"] not in [*(g["id"] for g in verified), *candidates, *fixed]
    # The row that makes it so, the tester's, as for a verified finding.
    assert ("fixed", "finding_rejected", "dropped", "tester") in findings.TRANSITIONS
    # knight verify --retest replays no dropped finding, so a retest that replayed it after the rejection shows that it had lapsed: the
    # retest is read on the finding as it stood before, and holds. Failed before: it moved nothing.
    retest("finding_retest_reproduced", got, [retested("40018-positive.jsonl", "r2")])
    assert by_id_at(f["id"], public_key=keys[1])["status"] == "verified"


# --- a mutant no test caught --------------------------------------------------
# findings.py:2981: a retest entry read for a web finding no retest row starts from (a candidate, or one dropped since
# the retest read it) moves nothing and is not refused. Stage 1 left `return False` there alive: deleting it, or
# returning True, changed no test's outcome.


@pytest.mark.parametrize("status", ["candidate", "dropped"])
def test_a_retest_entry_of_a_finding_no_retest_row_starts_from_is_read_as_moving_nothing(status):
    f = {"id": "F-" + "a" * 24, "lane": "web", "status": status}
    entry = {"seq": 9, "kind": "finding_retest_fixed", "data": {"finding": f["id"], "result": "fixed"}}
    assert findings._retest_readable(f, entry) is False


# --- the capture lane's findings (plaintext login, weak TLS) -----------------------------------------------
# A zeek parse record's traffic (parse.zeek_v1) gives one candidate of lane capture per kind, server address, port and
# service. Each test below was red before: the finding schema has no capture lane and the lane table no capture
# row, so collect reads no record's traffic and lists no capture finding, and knight.verify.capture does not exist.

ZEEK_CORE = ROOT / "tests" / "fixtures" / "zeek" / "core.jsonl"
# The address on the segment the capture calls were made for, and the corpus login Zeek's rows saw (core.jsonl).
CAPTURE_TARGET = "192.0.2.10"
CORPUS_USER, CORPUS_PASSWORD = "lab-user", "letmein-lab"
# The length the source capture in these tests runs for, a stop_after word of the capture profile; the fresh capture runs
# as long as its source (the table's `window: as the source`), so this names no length of the table's.
CAPTURE_WINDOW = "duration:300"


def capture_raw(hidden: bool = False) -> bytes:
    """The core fixture's Zeek rows; with `hidden`, as Zeek's script prints them: the user name as <hidden>, no password."""
    raw = ZEEK_CORE.read_text(encoding="utf-8")
    if hidden:
        raw = raw.replace(f'"username":"{CORPUS_USER}"', '"username":"<hidden>"').replace(f'"user":"{CORPUS_USER}"', '"user":"<hidden>"')
        raw = raw.replace(f',"password":"{CORPUS_PASSWORD}"', "")
    return raw.encode("utf-8")


def captured(run_id="c1", *, recording=None, stop_after=CAPTURE_WINDOW, status="done", target=CAPTURE_TARGET,
             sensor="sensor-a", keep="full", clock=0, ended="duration", sensor_addresses=None):
    """A finished signed capture of the segment for `target`: its call_started entry, its sealed recording, its record and
    its call entry, as the run loop writes them. The record's first and last packet times are the start's by the
    sensor's clock, which runs `clock` seconds off Knight's. The recording is the call's evidence and is never opened; each
    run's is its own bytes, as two real recordings never are the same, so a parse names its one capture."""
    sealed.key(ENGAGEMENT)
    started = audit.append(ENGAGEMENT, "call_started", {"call_id": f"{run_id}-capture", "run_id": run_id, "lane": "capture", "tool": "tshark",
                                                        "plan": None, "daemon": None, "target": target, "address": target})
    at = datetime.datetime.strptime(started["time"][:19], "%Y-%m-%dT%H:%M:%S") + datetime.timedelta(seconds=clock)
    seen = at.strftime("%Y-%m-%dT%H:%M:%SZ")
    ev = run.store_evidence(ENGAGEMENT, recording if recording is not None else f"stand-in recording of {run_id}".encode())
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "capture", "tool": "tshark", "profile": None, "target": target,
            "inputs": {"sensor": sensor, "keep": keep, "stop_after": stop_after}, "resolved_address": target}
    kept = [{"link_type": 1, "snaplen": 262144, "packets": 40, "captured_bytes": 4000, "wire_bytes": 4000, "cut_packets": 0, "dropped": 0,
             "first_seen": seen, "last_seen": seen, "capture_sha256": ev}] if status == "done" else None
    res = run.Result(status, call, evidence_sha256=ev if status == "done" else None, captures=kept)
    # The sensor interface's own addresses, as run.capture_facts writes them: the stand-in's none unless a test names them.
    named = {"sensor_addresses": list(sensor_addresses or []),
             "sensor_addresses_from": "test fixture" if sensor_addresses else "stand-in, not yet read from the wrapper"}
    res.record = run.write_record(res, {"capture": {"sensor": sensor, "keep": keep, "guarded": False, "ended": ended, "tested": True, **named},
                                        "start_entry": started["seq"]})
    return last_call(), res


def parsed(capture_entry, run_id="c1", *, raw=None, rows=None, status="done", target=CAPTURE_TARGET, reasons=None, end=None):
    """A finished zeek parse of the capture `capture_entry` names: Zeek's rows through parse.zeek_v1 (or `rows` as given),
    its record and its call entry, as the run loop writes them."""
    raw = capture_raw() if raw is None else raw
    ev = run.store_evidence(ENGAGEMENT, raw)
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "capture", "tool": "zeek", "profile": None, "target": target,
            "inputs": {"mode": "rows", "capture": capture_entry["data"]["evidence_sha256"]}, "resolved_address": target}
    traffic = (parse.zeek_v1(raw) if rows is None else rows) if status == "done" else None
    res = run.Result(status, call, evidence_sha256=ev, traffic=traffic, reasons=reasons or [])
    res.record = run.write_record(res, {"zeek_end": end} if end is not None else {})
    return last_call(), res


def recorded(run_id="c1", *, clock=0, sensor="sensor-a", keep="full", sensor_addresses=None, **kw):
    """A capture and its parse, the first look a capture finding comes from; the parse's chain entry."""
    cap, _ = captured(run_id, clock=clock, sensor=sensor, keep=keep, sensor_addresses=sensor_addresses)
    return parsed(cap, run_id, **kw)[0]


def capture_by_kind():
    return {(f["standards"]["type"], f["location"]["host"], f["location"]["port"]): f for f in findings.collect(ENGAGEMENT) if f["lane"] == "capture"}


def test_a_capture_finding_validates(home):
    """Failed before: the lane table has no capture row, so collect lists nothing from the record. A
    real Zeek record of the corpus, through parse.zeek_v1, to findings that validate and that the judge accepts: the judge
    names each one's kind and reproduces it on the same rows."""
    from knight.verify import capture

    zeek = recorded()
    found = capture_by_kind()
    assert sorted(found) == [("capture.plaintext_login", "198.51.100.20", 80), ("capture.plaintext_login", "198.51.100.21", 21),
                             ("capture.weak_tls", "198.51.100.30", 443)]
    rows = parse.zeek_v1(capture_raw())
    for (_kind, address, port), f in found.items():
        assert findings.problems(f) == [], f["id"]
        assert (f["lane"], f["status"], f["basis"], f["target"]) == ("capture", "candidate", "derived", CAPTURE_TARGET)
        assert f["found_by"] == {"lane": "capture", "tool": "zeek", "profile": None, "parser": "zeek_v1"}
        assert f["location"] == {"url": f"tcp://{address}:{port}", "scheme": "tcp", "host": address, "port": port, "path": "/",
                                 "path_truncated": False, "method": "OTHER", "param": None}
        assert [s["chain_seq"] for s in f["sources"]] == [zeek["seq"]]
        assert (f["evidence_excerpt"], f["attack"], f["reproduce"], f["verification"]) == (None, None, {}, None)
        # The judge accepts it: it names the finding's kind, and the same rows show it again.
        assert capture.kind_of(f) is not None
        assert capture.judge(f, CAPTURE_WINDOW, rows, source_window=CAPTURE_WINDOW).result == "reproduced", f["id"]
    http = found[("capture.plaintext_login", "198.51.100.20", 80)]
    assert http["standards"] == {"type": "capture.plaintext_login", "service": "http", "cwe": 319, "side": "orig"}
    assert http["severity"] == {"scale": "capture", "level": "high"}
    assert http["title"] == "A login crossed this segment in plain text over http, to this server's address and port"
    assert "exposed" not in json.dumps(list(found.values()))
    assert http["id"] == findings.capture_finding_id(ENGAGEMENT, "plaintext_login", "198.51.100.20", 80, "http")
    tls = found[("capture.weak_tls", "198.51.100.30", 443)]
    assert tls["standards"] == {"type": "capture.weak_tls", "service": "ssl", "cwe": 326, "tls_version": "TLSv10", "cipher": "TLS_RSA_WITH_AES_128_CBC_SHA"}
    assert tls["severity"] == {"scale": "capture", "level": "medium"}
    # The same server in a later recording is the same finding, with one more source.
    again = recorded("c2")
    assert [s["chain_seq"] for s in capture_by_kind()[("capture.plaintext_login", "198.51.100.20", 80)]["sources"]] == [zeek["seq"], again["seq"]]
    # The schema and the row hold a capture finding to its own shape.
    broken = {
        "a url of another port": {"location": {**http["location"], "url": "tcp://198.51.100.20:81"}},
        "an http url": {"location": {**http["location"], "url": "http://198.51.100.20:80", "scheme": "http"}},
        "a severity the table does not give": {"severity": {"scale": "capture", "level": "medium"}},
        "a TLS word on a login": {"standards": {**http["standards"], "tls_version": "TLSv10"}},
        "a hash of a host name": {"standards": {**http["standards"], "host_sha256": "a" * 64}},
        "another CWE than the table's": {"standards": {**http["standards"], "cwe": 326}},
        "an id of another server": {"id": findings.capture_finding_id(ENGAGEMENT, "plaintext_login", "198.51.100.21", 80, "http")},
        "a basis Knight did not read": {"basis": "observed"},
        "a strong session": {**tls, "standards": {**tls["standards"], "tls_version": "TLSv12", "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}},
    }
    for name, change in broken.items():
        base = tls if name == "a strong session" else http
        assert findings.problems({**base, **change}), name
    # Capture has no not_reproduced, and the schema holds a capture finding to that.
    assert findings.problems({**http, "status": "dropped", "verification": {"result": "not_reproduced", "by": dict(VERIFIER), "time": "2026-12-25T10:00:00Z",
                                                                            "chain_seq": 99, "evidence_sha256": "e" * 64, "reason": "gone"}})
    # A web finding keeps its http location: the tcp scheme is the capture lane's alone.
    scan()
    web_finding = next(f for f in findings.collect(ENGAGEMENT) if f["lane"] == "web")
    assert findings.problems({**web_finding, "location": {**web_finding["location"], "scheme": "tcp"}})


def test_a_plaintext_credential_findings_value_reaches_loot_alone(home):
    """Failed before: no capture row, so no finding to look at. A login's value has one home:
    the sealed recording, which only the engagement's private key opens, as a loot object is kept. zeek_v1 keeps the fact
    and never the value, so no record holds a value to scrub and no loot object is written: the finding, the run records,
    the chain and the listing hold neither the corpus user name nor its password, nor the SHA-256 of either, even from a
    parse whose raw output held both."""
    recording = f"USER {CORPUS_USER}\r\nPASS {CORPUS_PASSWORD}\r\n".encode()
    cap, cap_res = captured("c1", recording=recording)
    zeek, zeek_res = parsed(cap, "c1", raw=capture_raw(hidden=True))
    _cap2, _ = captured("c2", recording=recording + b"again")
    open_rows, _ = parsed(_cap2, "c2")
    found = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "capture"]
    assert {f["standards"]["type"] for f in found} == {"capture.plaintext_login", "capture.weak_tls"}
    secrets = [CORPUS_USER, CORPUS_PASSWORD, *(hashlib.sha256(v.encode()).hexdigest() for v in (CORPUS_USER, CORPUS_PASSWORD))]
    reader = records.open(ENGAGEMENT)
    held = {
        "the findings": json.dumps(found),
        "the chain": audit.read_text(ENGAGEMENT) or "",
        "the capture's record": json.dumps(reader.read_record(cap["data"])),
        "the hidden parse's record": json.dumps(reader.read_record(zeek["data"])),
        "the plain parse's record": json.dumps(reader.read_record(open_rows["data"])),
        "the listing": "\n".join(line for f in found for line in findings.LANES["capture"].listing(f)),
    }
    for where, text in held.items():
        for secret in secrets:
            assert secret not in text, (where, secret[:8])
    # The one place the value is: the sealed recording, opened with the engagement's key.
    assert CORPUS_PASSWORD.encode() in sealed.evidence_bytes(ENGAGEMENT, cap["data"]["evidence_sha256"])
    # No loot object is written for it: nothing a record holds carries the value to scrub.
    loot_folder = records.loot_dir(ENGAGEMENT)
    assert not loot_folder.exists() or not any(loot_folder.iterdir())
    # And no file of the engagement holds either value in plain text on disk: the recording and the records are sealed.
    for path in records.engagement_dir(ENGAGEMENT).rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert CORPUS_PASSWORD.encode() not in data and CORPUS_USER.encode() not in data, path.name


def test_a_login_from_a_knight_container_or_inside_an_engagement_call_to_that_server_makes_no_candidate(home):
    """Failed before: no capture row. A login whose client is at an address a Knight
    call's guard gave its tool is Knight's own, and so is one whose time falls inside one of the engagement's own calls to
    that server: neither is a candidate, and neither is a weak session so seen."""
    sealed.key(ENGAGEMENT)
    rows = parse.zeek_v1(capture_raw())
    started = audit.append(ENGAGEMENT, "call_started", {"call_id": "k1", "run_id": "k1", "lane": "web", "tool": "zap", "plan": None, "daemon": None,
                                                        "target": "198.51.100.20", "address": "198.51.100.20",
                                                        "deadline": "2999-01-01T00:00:00Z"})
    during = started["time"][:19] + "Z"
    # The http login at the time the web call to its server was running; the ftp login and the TLS session as recorded.
    inside = [dict(r, seen=during) if r["resp_address"] == "198.51.100.20" else r for r in rows]
    recorded("c1", rows=inside)
    kinds = sorted(capture_by_kind())
    assert kinds == [("capture.plaintext_login", "198.51.100.21", 21), ("capture.weak_tls", "198.51.100.30", 443)]
    # The same login before any call of the engagement started is no call's: a candidate.
    recorded("c2", rows=rows)
    assert ("capture.plaintext_login", "198.51.100.20", 80) in capture_by_kind()
    own = findings.capture_own(audit.entries(ENGAGEMENT), audit.entries(ENGAGEMENT)[-1]["seq"] + 1)
    assert findings.capture_ours(inside[4], own) and not findings.capture_ours(rows[4], own)


def test_a_row_from_a_knight_containers_address_is_knights_own_only_while_its_call_runs(home):
    """Failed before: no capture row. The client of every core row is 192.0.2.10. A call whose guard
    gave its tool that address makes a row Knight's own while it runs, and not for ever: the same rows seen before the
    call started are candidates, since a client whose network uses Knight's range loses no finding outside our calls.
    Each recording whose rows were left out as Knight's own says how many, so none is left out in silence."""
    sealed.key(ENGAGEMENT)
    started = audit.append(ENGAGEMENT, "call_started", {"call_id": "k1", "run_id": "k1", "lane": "web", "tool": "zap", "plan": None, "daemon": None,
                                                        "target": SCAN["target"], "address": APPROVED, "source": {"address": CAPTURE_TARGET, "reason": None}})
    ev = run.store_evidence(ENGAGEMENT, b"{}")
    own = run.Result("done", {**SCAN, "run_id": "k1", "resolved_address": APPROVED}, evidence_sha256=ev, alerts=[])
    run.write_record(own, {"origin": {"scheme": "http", "port": 3000}, "source_address": CAPTURE_TARGET, "start_entry": started["seq"]})
    during = started["time"][:19] + "Z"
    inside = recorded("c1", rows=[dict(r, seen=during) for r in parse.zeek_v1(capture_raw())])
    assert capture_by_kind() == {}
    facts = sum(1 for r in parse.zeek_v1(capture_raw()) if r["kind"] == "login" or (r["kind"] == "ssl"))
    assert findings.capture_set_aside(ENGAGEMENT) == [(inside["data"]["record"], inside["seq"], findings.CAPTURE_OWN_LEFT, facts)]
    # A recording whose every login and weak session was left out as Knight's own makes the lane hold
    # something, so today's renderer refuses a report over it, and knight ci is not green over logins no finding names.
    assert findings.held_by_lane(ENGAGEMENT, {"capture"}) == {"capture": 1}
    # The same rows as the recording holds them, before the call started: no call of ours ran then.
    recorded("c2")
    assert sorted(capture_by_kind()) == [("capture.plaintext_login", "198.51.100.20", 80), ("capture.plaintext_login", "198.51.100.21", 21),
                                         ("capture.weak_tls", "198.51.100.30", 443)]


@pytest.mark.parametrize("late", [120, -120])
def test_a_capture_whose_sensor_clock_differs_from_knights_yields_no_candidate_and_says_so(home, capsys, late):
    """Failed before: no capture row. Knight's own logins are told apart by time, which compares the
    sensor's clock with Knight's. The same rows, with the sensor's clock 120 seconds late (or early), lie outside the
    capture call by more than the table's margin: the two clocks do not agree, so the capture yields no candidate, and
    knight findings says so in fixed words, never in silence. Within the margin they agree, and the rows are judged."""
    zeek = recorded("c1", clock=-late)
    assert capture_by_kind() == {}
    ((name, seq, said, left),) = findings.capture_set_aside(ENGAGEMENT)
    # The call entry may fall a second after its start, so a late end reads 119 or 120 seconds off.
    off = int(said.rsplit(" by ", 1)[1].split()[0])
    assert (name, seq, left) == (zeek["data"]["record"], zeek["seq"], 0) and abs(late) - 1 <= off <= abs(late)
    assert said == findings.CAPTURE_CLOCK_OFF.format(seconds=off)
    # A weak session is set aside with the logins, and the words say both.
    assert said.startswith("logins or weak sessions were seen and not judged: ")
    assert cli.main(["findings", ENGAGEMENT]) == 1
    assert f"set aside: record {zeek['data']['record']}: {said}" in capsys.readouterr().out
    # The recording set aside counts as the lane holding something, so a renderer that leaves the
    # lane out is refused for it (report.unprinted), and not made green over logins nobody judged.
    assert findings.held_by_lane(ENGAGEMENT, {"capture"}) == {"capture": 1}
    recorded("c2", clock=3)
    assert len(capture_by_kind()) == 3


def test_a_login_to_a_server_the_scope_flags_as_a_decoy_is_marked(home, capsys, monkeypatch):
    """Failed before: no capture row. The login crossed the wire, so the finding stands, and a server
    the signed scope flags as a decoy is marked in words in knight findings, read from the scope in force; with no scope
    given, a line says the decoys were not checked."""
    recorded("c1")
    found = capture_by_kind()
    decoyed = {"engagement": ENGAGEMENT, "flagged_decoys": ["198.51.100.20"], "resolved": {}}
    assert [k for k, f in sorted(found.items()) if findings.capture_decoy(f, decoyed)] == [("capture.plaintext_login", "198.51.100.20", 80)]
    assert findings.capture_decoy(found[("capture.plaintext_login", "198.51.100.20", 80)], {"flagged_decoys": ["198.51.100.0/24"]})
    assert not findings.capture_decoy(found[("capture.plaintext_login", "198.51.100.20", 80)], {"flagged_decoys": []})
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert cli.DECOYS_NOT_CHECKED in capsys.readouterr().out
    # Beside --json the line that says no scope was given goes to stderr, not nowhere.
    assert cli.main(["findings", ENGAGEMENT, "--json"]) == 0
    assert cli.DECOYS_NOT_CHECKED in capsys.readouterr().err
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, read_only=False: decoyed)
    assert cli.main(["findings", ENGAGEMENT, "--scope", "scope.yaml", "--pub", "key.pub"]) == 0
    out = capsys.readouterr().out
    assert out.count(findings.CAPTURE_DECOY) == 1 and cli.DECOYS_NOT_CHECKED not in out
    # And beside --json the mark goes to stderr, naming its finding.
    assert cli.main(["findings", ENGAGEMENT, "--json", "--scope", "scope.yaml", "--pub", "key.pub"]) == 0
    marked = found[("capture.plaintext_login", "198.51.100.20", 80)]["id"]
    assert capsys.readouterr().err.count(f"finding {marked}: {findings.CAPTURE_DECOY}") == 1


def test_the_chain_is_read_once_for_every_parse_record_one_collect_reads(home, monkeypatch):
    """Failed before: no capture row. Recordings with logins in them, one collect: the capture build
    reads and checks the chain once, through the collect's one reader, not once for each record. So a collect over four
    such records reads the chain as often as one over two."""
    read: list[str] = []
    real = records.chain
    monkeypatch.setattr(records, "chain", lambda engagement: read.append(engagement) or real(engagement))

    def reads() -> int:
        del read[:]
        assert len(capture_by_kind()) == 3
        return len(read)

    recorded("c1")
    recorded("c2")
    reads()  # the home's first read of a sealed record reads the chain once more, for the key it opens (records._keys)
    two = reads()
    recorded("c3")
    recorded("c4")
    assert reads() == two


def test_no_capture_finding_holds_a_hash_of_target_text(home):
    """Failed before: no capture row. zeek_v1 keeps host names, URLs, queries and server names as SHA-256 hashes;
    each is a hash of target text, and a short one is guessable, so they stay in the run record. No finding holds one,
    nor Zeek's uid, nor a time, nor the hash of the corpus login's values."""
    recorded()
    rows = parse.zeek_v1(capture_raw())
    target_hashes = {r[k] for r in rows for k in ("host_sha256", "uri_sha256", "server_name_sha256", "query_sha256") if r.get(k)}
    assert target_hashes
    found = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "capture"]
    assert found
    for f in found:
        text = json.dumps({k: v for k, v in f.items() if k != "sources"})
        for h in target_hashes | {hashlib.sha256(v.encode()).hexdigest() for v in (CORPUS_USER, CORPUS_PASSWORD)}:
            assert h not in json.dumps(f), (f["id"], h[:8])
        for word in ("uid", "seen", "_sha256", *(r["uid"] for r in rows)):
            assert word not in text, (f["id"], word)
        # The sources name the record and its evidence alone: hashes of Knight's own record and of Zeek's whole output.
        assert set(f["sources"][0]) == {"run_id", "chain_seq", "record", "record_sha256", "evidence_sha256", "resolved_address"}


def test_a_quiet_start_does_not_hide_a_slow_sensor_clock_so_knights_own_login_stays_knights(home, monkeypatch):
    """Its worked example. Failed before: no capture row; and on the first code the login below was
    the client's. The capture call starts at 10:00:00 by Knight's clock and ends at 10:05:00. The sensor is 40 seconds
    slow, and the segment is quiet until our own scan, which starts at 10:01:00 and signs in to 198.51.100.20 at 10:01:02:
    the sensor writes 10:00:20 and 10:00:22. Both lie inside the capture call, so the clocks agree within the margin, but
    the packets bound the sensor's offset only to the range from 10:00:22 less 10:05:00 to 10:00:20 less 10:00:00. Our
    scan's window, widened by that range and the margin, holds the login: it is Knight's own and no candidate, and the
    recording says one row was left out as Knight's own."""
    clock = ["2030-01-01T09:59:00.000000Z"]
    monkeypatch.setattr(audit, "_now", lambda: clock[0])
    sealed.key(ENGAGEMENT)
    clock[0] = "2030-01-01T10:00:00.000000Z"
    started = audit.append(ENGAGEMENT, "call_started", {"call_id": "c1-capture", "run_id": "c1", "lane": "capture", "tool": "tshark", "plan": None,
                                                        "daemon": None, "target": CAPTURE_TARGET, "address": CAPTURE_TARGET})
    clock[0] = "2030-01-01T10:01:00.000000Z"
    audit.append(ENGAGEMENT, "call_started", {"call_id": "k1", "run_id": "k1", "lane": "web", "tool": "zap", "plan": None, "daemon": None,
                                              "target": "198.51.100.20", "address": "198.51.100.20", "deadline": "2030-01-01T10:02:00Z"})
    clock[0] = "2030-01-01T10:05:00.000000Z"
    ev = run.store_evidence(ENGAGEMENT, b"a quiet recording")
    call = {"engagement": ENGAGEMENT, "run_id": "c1", "lane": "capture", "tool": "tshark", "profile": None, "target": CAPTURE_TARGET,
            "inputs": {"sensor": "sensor-a", "keep": "full", "stop_after": CAPTURE_WINDOW}, "resolved_address": CAPTURE_TARGET}
    kept = [{"link_type": 1, "snaplen": 262144, "packets": 40, "captured_bytes": 4000, "wire_bytes": 4000, "cut_packets": 0, "dropped": 0,
             "first_seen": "2030-01-01T10:00:20Z", "last_seen": "2030-01-01T10:00:22Z", "capture_sha256": ev}]
    run.write_record(run.Result("done", call, evidence_sha256=ev, captures=kept),
                     {"capture": {"sensor": "sensor-a", "keep": "full", "guarded": False, "ended": "duration", "tested": True}, "start_entry": started["seq"]})
    cap = last_call()
    clock[0] = "2030-01-01T10:05:10.000000Z"
    rows = [dict(r, seen="2030-01-01T10:00:22Z") for r in parse.zeek_v1(capture_raw())]
    zeek, _ = parsed(cap, "c1", rows=rows)
    assert sorted(capture_by_kind()) == [("capture.plaintext_login", "198.51.100.21", 21), ("capture.weak_tls", "198.51.100.30", 443)]
    assert findings.capture_set_aside(ENGAGEMENT) == [(zeek["data"]["record"], zeek["seq"], findings.CAPTURE_OWN_LEFT, 1)]
    entries = audit.entries(ENGAGEMENT)
    assert findings.capture_drift(entries, cap, records.open(ENGAGEMENT).read_record(cap["data"])) == (-278, 20)


def test_a_login_no_server_answered_on_makes_no_candidate_and_is_said(home):
    """A login counts only where the server answered on that connection. Failed before: any host on the segment could
    make a high plaintext_login at any server address from one
    side's bytes alone. The read's own stream: one ftp row whose user is <hidden> and that holds no reply code, its login
    record, and a conn row of the same connection whose responder sent nothing. No candidate stands, and knight findings
    and the report count the login left out."""
    raw = "\n".join([
        json.dumps({"_path": "conn", "ts": 1797951605.0, "uid": "CfTpAb1c2d3e4f5g6", "id.orig_h": "192.0.2.66", "id.orig_p": 49300,
                    "id.resp_h": "198.51.100.21", "id.resp_p": 21, "proto": "tcp", "conn_state": "S0", "orig_bytes": 40, "resp_bytes": 0}),
        json.dumps({"_path": "ftp", "ts": 1797951605.0, "uid": "CfTpAb1c2d3e4f5g6", "id.orig_h": "192.0.2.66", "id.orig_p": 49300,
                    "id.resp_h": "198.51.100.21", "id.resp_p": 21, "user": "<hidden>", "password": "<hidden>", "command": "PASS"}),
        '{"_path":"knight_end","rows":2,"packets":3,"violations":0,"gaps":0}']) + "\n"
    rows = parse.zeek_v1(raw.encode())
    assert [r["kind"] for r in rows] == ["conn", "ftp", "login"]
    zeek = recorded("c1", rows=rows)
    assert capture_by_kind() == {}
    assert findings.capture_set_aside(ENGAGEMENT) == [(zeek["data"]["record"], zeek["seq"], findings.CAPTURE_UNANSWERED_LEFT, 1)]
    # The core recording's logins, the servers having answered on each connection, stand as before.
    recorded("c2")
    assert ("capture.plaintext_login", "198.51.100.21", 21) in capture_by_kind()


def at_port_0(rows):
    """The same rows again, each connection another one whose server's port is 0."""
    return [{**row, "uid": "C0" + row["uid"][2:], "resp_port": 0} for row in rows]


@pytest.mark.parametrize("beside", [True, False], ids=["beside-real-ports", "alone"])
def test_a_login_and_a_weak_session_at_port_0_are_counted_and_never_stop_the_list(home, capsys, beside):
    """Failed before: Zeek's parser keeps port 0, a finding's place is a port from 1, and the builder raised on such a row. One login or weak
    session anybody on the segment sends to port 0 stopped the findings and the report of the whole engagement, for good."""
    real = parse.zeek_v1(capture_raw())
    facts = [row for row in real if findings._capture_kind(row) is not None]
    assert {findings._capture_kind(row) for row in facts} == {"plaintext_login", "weak_tls"}
    zeek = recorded("c1", rows=[*(real if beside else []), *at_port_0(real)])
    # The findings at real ports stand as they did, and a row to port 0 makes none.
    want = {(f"capture.{findings._capture_kind(row)}", row["resp_address"], row["resp_port"]) for row in facts} if beside else set()
    assert set(capture_by_kind()) == want
    assert findings.capture_set_aside(ENGAGEMENT) == [(zeek["data"]["record"], zeek["seq"], findings.CAPTURE_PORT_0_LEFT, len(facts))]
    cli.main(["findings", ENGAGEMENT])
    assert f"set aside: record {zeek['data']['record']}: {findings.CAPTURE_PORT_0_LEFT}: {len(facts)}" in capsys.readouterr().out


def test_zeeks_parser_keeps_a_port_of_0_so_one_packet_never_loses_a_recording():
    raw = capture_raw().replace(b'"id.resp_p":21,', b'"id.resp_p":0,').replace(b'"id.resp_p": 21,', b'"id.resp_p": 0,')
    assert raw != capture_raw() and 0 in {row["resp_port"] for row in parse.zeek_v1(raw)}


def test_a_login_to_port_0_that_nobody_answered_is_counted_once_as_unanswered(home):
    """Each row stands in the first line that takes it, as candidates_capture leaves it."""
    logins = [row for row in parse.zeek_v1(capture_raw()) if row["kind"] == "login"]
    zeek = recorded("c1", rows=at_port_0(logins))
    assert logins and capture_by_kind() == {}
    assert findings.capture_set_aside(ENGAGEMENT) == [(zeek["data"]["record"], zeek["seq"], findings.CAPTURE_UNANSWERED_LEFT, len(logins))]


# The names of hosts outside the signed scope that core.jsonl's rows hold: a DNS query name, an HTTP host and path, and a
# TLS server name. Zeek's rows keep them in the sealed evidence, and zeek_v1 keeps them as hashes in the sealed record.
OUTSIDE_NAMES = ("intranet.example.test", "Intranet.Example.Test", "legacy.example.test", "/admin/users", "/admin/")


@pytest.mark.parametrize("end", [["198.51.100.21"], ["192.0.2.10"]], ids=["the-server-side", "the-client-side"])
def test_a_login_with_an_end_at_the_sensors_own_address_is_set_aside_and_counted_never_a_finding(home, capsys, end):
    """The rule, not a filter. Failed before:
    the machine a local sensor belongs to was set aside only inside one of this engagement's calls, so its own traffic
    made findings. The capture's record now names the sensor interface's own addresses, and a row with an end at one of
    them is Knight's own at any time, with no call of ours at all here: never a finding, and counted aloud in knight
    findings and in held_by_lane, so the lane holds something and today's renderer refuses."""
    zeek = recorded("c1", sensor_addresses=end)
    found = capture_by_kind()
    rows = parse.zeek_v1(capture_raw())
    machine = sum(1 for r in rows if findings._capture_kind(r) is not None and end[0] in (r["orig_address"], r["resp_address"]))
    assert machine and all(end[0] not in (k[1],) for k in found)
    if end == ["192.0.2.10"]:
        assert found == {}
    assert (zeek["data"]["record"], zeek["seq"], findings.CAPTURE_SENSOR_LEFT, machine) in findings.capture_set_aside(ENGAGEMENT)
    # held_by_lane counts the lane's findings and each record set aside: here the findings left standing and this record.
    assert findings.held_by_lane(ENGAGEMENT, {"capture"}) == {"capture": len(found) + 1}
    cli.main(["findings", ENGAGEMENT])
    assert f"set aside: record {zeek['data']['record']}: {findings.CAPTURE_SENSOR_LEFT}: {machine}" in capsys.readouterr().out


def test_a_record_whose_last_row_states_violations_or_gaps_says_how_many_violations_and_gaps(home, capsys):
    """Failed before: the last row's counts said nothing to anyone. A parse record
    whose last row states protocol violations or stream gaps (run.py keeps them as `zeek_end`) is said in knight findings,
    with the count, whether or not a login was read on it; a record with none says nothing. Failed before: the words
    said connections, and one connection can hold many of both, so they say what is
    counted."""
    assert findings.CAPTURE_NOT_WHOLE == "protocol violations and stream gaps, on whose connections a login may be missed"
    zeek = recorded("c1", end={"rows": 8, "packets": 40, "violations": 2, "gaps": 1})
    recorded("c2", end={"rows": 8, "packets": 40, "violations": 0, "gaps": 0})
    assert findings.capture_set_aside(ENGAGEMENT) == [(zeek["data"]["record"], zeek["seq"], findings.CAPTURE_NOT_WHOLE, 3)]
    cli.main(["findings", ENGAGEMENT])
    assert f"set aside: record {zeek['data']['record']}: {findings.CAPTURE_NOT_WHOLE}: 3" in capsys.readouterr().out


def test_the_names_of_hosts_outside_the_scope_reach_no_finding_and_no_listing(home, capsys):
    """Such names are printed nowhere, and stay in the sealed record alone.
    Failed before for want of a test: no line held the rule. The DNS name, the HTTP host and path and the
    TLS server name core.jsonl holds, and the SHA-256 of each as zeek_v1 keeps it, reach no finding, no knight findings
    line and no --json output, while the sealed record keeps the hashes."""
    zeek = recorded("c1")
    found = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "capture"]
    assert found
    rows = parse.zeek_v1(capture_raw())
    hashes = {r[k] for r in rows for k in ("host_sha256", "uri_sha256", "server_name_sha256", "query_sha256") if r.get(k)}
    assert hashes <= {v for r in records.open(ENGAGEMENT).read_record(zeek["data"])["traffic"] for v in r.values()}
    cli.main(["findings", ENGAGEMENT])
    listed = capsys.readouterr().out
    cli.main(["findings", ENGAGEMENT, "--json"])
    as_json = capsys.readouterr().out
    for where, text in (("the findings", json.dumps(found)), ("knight findings", listed), ("knight findings --json", as_json)):
        for word in (*OUTSIDE_NAMES, *hashes):
            assert word.lower() not in text.lower(), (where, word[:16])


def test_a_capture_candidate_left_to_a_person_says_that_a_rejection_is_for_good(home):
    """Failed before:
    report section 6 said of a capture candidate with no verdict that "a person closes a capture finding", and nothing of
    what a rejection does."""
    from knight import report
    from knight.verify import capture

    recorded("c1")
    f = next(g for g in findings.collect(ENGAGEMENT) if g["lane"] == "capture")
    why, cited = report._capture_why_candidate(f, [], report.RENDERER)
    assert cited == [] and "a person closes it" not in why and "a person closes a capture finding" not in why
    assert "no later call brings back a finding a person rejected" in why and why.endswith(capture.REJECT_FOR_GOOD)


def test_set_aside_words_say_what_the_recording_shows_and_a_row_is_counted_in_one_line(home):
    """Failed before: "no server answered" said more than a recording knows,
    since a sensor that sees one direction alone shows a real login with no answer too; and a login with no answer inside
    one of our calls was counted twice, as unanswered and again as Knight's own. Now the words say what the recording
    shows, and each row stands in the first line that takes it, as candidates_capture leaves it."""
    from knight.verify import capture

    for words in (findings.CAPTURE_UNANSWERED_LEFT, capture.UNANSWERED):
        assert "no server answered" not in words and "answered nothing" not in words and "shows no answer from the server" in words
    sealed.key(ENGAGEMENT)
    started = audit.append(ENGAGEMENT, "call_started", {"call_id": "k1", "run_id": "k1", "lane": "web", "tool": "zap", "plan": None, "daemon": None,
                                                        "target": "198.51.100.21", "address": "198.51.100.21",
                                                        "deadline": "2999-01-01T00:00:00Z"})
    during = started["time"][:19] + "Z"
    raw = "\n".join([
        json.dumps({"_path": "conn", "ts": 1797951605.0, "uid": "CfTpAb1c2d3e4f5g6", "id.orig_h": "192.0.2.66", "id.orig_p": 49300,
                    "id.resp_h": "198.51.100.21", "id.resp_p": 21, "proto": "tcp", "conn_state": "S0", "orig_bytes": 40, "resp_bytes": 0}),
        json.dumps({"_path": "ftp", "ts": 1797951605.0, "uid": "CfTpAb1c2d3e4f5g6", "id.orig_h": "192.0.2.66", "id.orig_p": 49300,
                    "id.resp_h": "198.51.100.21", "id.resp_p": 21, "user": "<hidden>", "password": "<hidden>", "command": "PASS"}),
        '{"_path":"knight_end","rows":2,"packets":3,"violations":0,"gaps":0}']) + "\n"
    rows = [dict(r, seen=during) for r in parse.zeek_v1(raw.encode())]
    zeek = recorded("c1", rows=rows)
    own = findings.capture_own(audit.entries(ENGAGEMENT), zeek["seq"])
    (login,) = [r for r in rows if r["kind"] == "login"]
    assert findings.capture_ours(login, own)
    assert capture_by_kind() == {}
    assert findings.capture_set_aside(ENGAGEMENT) == [(zeek["data"]["record"], zeek["seq"], findings.CAPTURE_UNANSWERED_LEFT, 1)]


def test_held_by_lane_hands_its_reader_on_to_the_capture_count(home, monkeypatch):
    """Failed before: held_by_lane opened the records
    once and capture_set_aside opened them again. The reader the loop opened is handed on."""
    recorded("c1")
    handed = []
    real = findings.capture_set_aside

    def counting(engagement, upto=None, reader=None):
        handed.append(reader)
        return real(engagement, upto, reader)

    monkeypatch.setattr(findings, "capture_set_aside", counting)
    assert findings.held_by_lane(ENGAGEMENT, {"capture"})
    assert len(handed) == 1 and isinstance(handed[0], records.Reader)


def test_a_capture_finding_says_while_the_sensor_machines_own_addresses_are_not_known(home, capsys):
    """Failed before: while the capture record's `sensor_addresses_from` is the
    stand-in (run.SENSOR_ADDRESSES_STAND_IN), capture_sensor takes no address and the sensor machine's own traffic is not
    set aside, and nothing a person reads said so. Each finding of such a capture now carries one clause, in knight
    findings and beside --json on stderr; a finding of a capture whose record names its addresses carries none."""
    # Failed before: the clause spoke of a login on a weak session's line too. It
    # speaks of the machine's traffic, true of both kinds.
    assert findings.CAPTURE_SENSOR_UNKNOWN.endswith("so that machine's own traffic may stand here") and "login" not in findings.CAPTURE_SENSOR_UNKNOWN
    recorded("c1")
    first = capture_by_kind()
    rows = findings.collect(ENGAGEMENT)
    assert findings.capture_sensor_unknown(ENGAGEMENT, rows) == {f["id"] for f in first.values()}
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert capsys.readouterr().out.count(findings.CAPTURE_SENSOR_UNKNOWN) == len(first)
    assert cli.main(["findings", ENGAGEMENT, "--json"]) == 0
    err = capsys.readouterr().err
    assert all(f"finding {f['id']}: {findings.CAPTURE_SENSOR_UNKNOWN}" in err for f in first.values())


def test_a_capture_whose_record_names_the_sensors_addresses_carries_no_such_clause(home):
    """The other side: addresses read from the machine (here the test fixture's) make no clause."""
    recorded("c1", sensor_addresses=["10.20.0.2"])
    rows = findings.collect(ENGAGEMENT)
    assert [f for f in rows if f["lane"] == "capture"] and findings.capture_sensor_unknown(ENGAGEMENT, rows) == set()
