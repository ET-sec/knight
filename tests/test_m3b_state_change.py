"""The live test: a replay that changes data runs only with its own signature and leaves one change log entry per send.

The finding it resends is hand built, not found by a scan. ZAP's active scan under the lab-1 policy sends only GET requests (docs/SAFETY.md),
and the API scan, whose findings the send profile takes too, is not run here, so this test shows the
send and not the way to it (tests/test_replay.py test_a_person_walks_from_an_api_scan_to_a_send_and_a_race_by_the_commands
walks that on stand-ins). `seed_finding` writes a finished zap/active call into
the engagement's chain with a report built here by hand in the shape ZAP writes, holding one alert seen with POST at
/api/BasketItems, and the run loop's own record writer seals it as it seals a real scan. Nothing in this file claims a
scan found it.

The request is one the lab answers harmlessly: a POST with no body and no session to /api/BasketItems, which Juice Shop
refuses as unauthorized, so it creates nothing. Its change log entry still says what it might have changed and how to
undo it, since Knight records a send, not its effect.

1. The send with no approval is refused, and its `call` entry holds the gate's reason for a replay of exploit work.
2. The send, signed, under a scope with no web_daemon is refused by the daemon rule: exploit class web work runs only on
   knight-net.
3. The send, unsigned, under an autonomous scope that names data_change under allow_never_auto is refused with the
   signed-only reason (decision D9).
4. The send, signed, under the knight-net scope runs once: one `change` in its commit, one `change_outcome` with sent
   true in its call entry, the isolation basis recorded. With a capture witness, every packet went to the approved
   address and port.
5. The same approval a second time is refused, and no second change is logged.

At the end of the file: the race profile's burst against the lab's two single-use
redeem actions in apishop, judged by the race judge. Their own note sits above them.

knight-net is the CI stand-in on Linux or the real VM on macOS, through tests/test_m3b_exit.py's `knight_net` fixture.
Runs with KNIGHT_LAB_TESTS=1 and Docker, in CI's `lab-3` job. Each test signs the lab scope under an engagement id of
its own (livelab.engagement).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

import livelab
import sealed
from knight import audit, changelog, cli, commit, daemons, findings, guard, images, lab, parse, records, run
from knight.verify import web
from test_m3b_exit import LIMITS, PORT, TARGET, address_of, approve, call_entries, knight_net, mac_tools, witnessed  # noqa: F401 - a fixture and helpers

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
PATH = "/api/BasketItems"
EMPTY = hashlib.sha256(b"").hexdigest()
# Hand built in the shape of a ZAP 2.17 JSON report (see the module docstring); never the output of a scan.
HAND_BUILT_REPORT: dict[str, Any] = {"@programName": "ZAP", "@version": "2.17.0", "site": [{
    "@name": f"http://{TARGET}:{PORT}", "@host": TARGET, "@port": str(PORT), "@ssl": "false", "alerts": [{
        "pluginid": "10038", "alertRef": "10038-1", "alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2", "confidence": "3",
        "cweid": "693", "wascid": "15", "desc": "<p>hand built for the M3b part 2 live test</p>",
        "instances": [{"uri": f"http://{TARGET}:{PORT}{PATH}", "method": "POST", "param": "", "attack": "", "evidence": "", "otherinfo": ""}]}]}]}
NEEDS_OWN_SIGNATURE = ("a replay of zap/active is exploit class work and needs its own signed approval: knight approve --call for this replay; a "
                       "standing approval never covers it")
ONLY_ON_NET = "replay/send is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon "
SIGNED_ONLY = ("replay/send changes data or uses credentials, so no standing approval, autonomy level or allow_never_auto entry covers it: it "
               "runs only on its own signed approval")

@pytest.fixture(autouse=True)
def lab_tools(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """As tests/test_m3b_exit.py seeds its homes: livelab's install on Linux, the owner's tools folder on macOS."""
    if livelab.lab_test(request.node):
        files = mac_tools() if sys.platform == "darwin" else livelab.installed_tools(request.getfixturevalue("tmp_path_factory"))
        livelab.seed(monkeypatch, files)


def seed_finding(eng: str, verified: dict[str, Any]) -> dict[str, Any]:
    """The candidate a finished zap/active call on the hand built report leaves in the chain: its record written by the
    run loop's own writer, as a scan's would be, and the empty body member the send pins."""
    sealed.key(eng, scope=verified)
    raw = json.dumps(copy.deepcopy(HAND_BUILT_REPORT)).encode()
    alerts = [{"target": TARGET, **a} for a in parse.zap_json_v1(raw)]
    scanned = {"engagement": eng, "run_id": "m3b2-seed", "lane": "web", "tool": "zap", "profile": "active", "target": TARGET,
               "resolved_address": None, "inputs": {"scheme": "http", "port": PORT, "spider_minutes": 1, "max_depth": 3, "scan_minutes": 2, "policy": "lab-1"}}
    run.write_record(run.Result("done", scanned, evidence_sha256=run.store_evidence(eng, raw), alerts=alerts), {"origin": {"scheme": "http", "port": PORT}})
    (found,) = [f for f in findings.collect(eng) if f["found_by"]["profile"] == "active"]
    assert found["location"]["method"] == "POST" and found["location"]["path"] == PATH
    members = run.paths.home() / "inputs"
    members.mkdir(parents=True, exist_ok=True)
    (members / EMPTY).write_bytes(b"")
    return found


def send_call(tmp: Path, eng: str, run_id: str, finding: dict[str, Any]) -> Path:
    call = tmp / f"{run_id}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "web", "tool": "replay", "profile": "send", "target": TARGET,
                                "inputs": {"finding": finding["id"], "scheme": "http", "port": PORT, "body": EMPTY}}))
    return call


def changes(eng: str) -> list[dict[str, Any]]:
    return changelog.entries(audit.entries(eng))


def test_the_send_with_no_approval_is_refused_and_logs_no_change(knight_net, tmp_path):
    _net, flags, _lanes = knight_net
    eng = livelab.engagement("m3b2-unapproved")
    path, public, verified = livelab.signed(tmp_path, eng, web_daemon="knight-net", limits=LIMITS)
    call = send_call(tmp_path, eng, "m3b2-unapproved", seed_finding(eng, verified))
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), *flags]) == 2
    (entry,) = call_entries(eng, "m3b2-unapproved")
    assert entry["data"]["status"] == "refused" and NEEDS_OWN_SIGNATURE in entry["data"]["reasons"], entry["data"]["reasons"]
    assert changes(eng) == [] and "change_outcome" not in entry["data"]


def test_the_signed_send_under_a_scope_with_no_web_daemon_is_refused_by_the_daemon_rule(knight_net, tmp_path):
    eng = livelab.engagement("m3b2-lanes")
    path, public, verified = livelab.signed(tmp_path, eng, limits=LIMITS)
    assert "web_daemon" not in verified
    call = send_call(tmp_path, eng, "m3b2-lanes", seed_finding(eng, verified))
    signed = approve(path, public, call, tmp_path / "m3b2-lanes-approval.json")
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), "--approval", str(signed)]) == 2
    (entry,) = call_entries(eng, "m3b2-lanes")
    reasons = entry["data"]["reasons"]
    assert entry["data"]["status"] == "refused" and any(r.startswith(ONLY_ON_NET) for r in reasons), reasons
    assert changes(eng) == []


def test_an_autonomous_scope_that_names_data_change_still_refuses_the_unsigned_send(knight_net, tmp_path):
    _net, flags, _lanes = knight_net
    eng = livelab.engagement("m3b2-autonomous")
    path, public, verified = livelab.signed(tmp_path, eng, web_daemon="knight-net", limits=LIMITS,
                                            autonomy={"level": "autonomous", "allow_never_auto": ["data_change"]})
    call = send_call(tmp_path, eng, "m3b2-autonomous", seed_finding(eng, verified))
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), *flags]) == 2
    (entry,) = call_entries(eng, "m3b2-autonomous")
    assert entry["data"]["status"] == "refused" and SIGNED_ONLY in entry["data"]["reasons"], entry["data"]["reasons"]
    assert changes(eng) == []


def test_the_signed_send_on_knight_net_runs_once_and_leaves_one_change_and_its_approval_is_spent(knight_net, tmp_path):
    # The fixture's third member is the lanes daemon it resolved before linking knight-net's socket (None on the Mac):
    # the capture witness's helpers read the capture through it, since a fresh lanes daemon is refused after the link.
    net, flags, lanes = knight_net
    eng = livelab.engagement("m3b2")
    path, public, verified = livelab.signed(tmp_path, eng, web_daemon="knight-net", limits=LIMITS)
    keys = ["--scope", str(path), "--pub", str(public)]
    found = seed_finding(eng, verified)
    call = send_call(tmp_path, eng, "m3b2-send", found)
    signed = approve(path, public, call, tmp_path / "m3b2-approval.json")
    start_ns = time.time_ns()
    assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 0
    witnessed(eng, "m3b2-send", start_ns, PORT, lanes)
    (entry,) = call_entries(eng, "m3b2-send")
    data = entry["data"]
    assert data["status"] == "done" and data["profile"] == "send" and data["approval_basis"] == "signed", data
    basis = "confined_vm_runc" if sys.platform == "darwin" else "ci_stand_in"
    assert data["isolation_basis"] == basis and data["daemon"]["host"] == net.host
    (logged,) = changes(eng)
    change = logged["change"]
    assert (change["kind"], change["tool"], change["profile"], change["method"], change["path"]) == ("replay", "replay", "send", "POST", PATH)
    assert (change["finding"], change["body_bytes"], change["body_sha256"], change["content_type"], change["undo"]) == (found["id"], 0, EMPTY, None, "delete_created")
    assert change["request_sha256"] == data["replay_of"]["request_sha256"]
    # One send went out whole: the tool's line carried the request's hash. The lab answers it, refused or not.
    assert logged["call_entry"] == entry["seq"] and logged["outcome"]["sent"] is True and logged["outcome"]["replied"] is True
    # The same approval a second time: its nonce was spent at the commit, so it is refused and logs nothing more.
    assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 2
    again = call_entries(eng, "m3b2-send")
    assert len(again) == 2 and again[-1]["data"]["status"] == "refused" and "change_outcome" not in again[-1]["data"]
    assert again[-1]["data"]["reasons"] == [commit.already_spent(json.loads(signed.read_text())["nonce"], logged["start_entry"])]
    assert len(changes(eng)) == 1


# --- The race profile against the lab's two single-use redeem actions --------------------------
# A burst of five copies of one redeem request, each call on its own signed approval, on knight-net:
#
# 6. A race call that sends more copies than the scope's rate allows is refused before the gate and logs no change.
# 7. The race on the weak action (apishop's coupon redeem, which checks, waits, then marks with no lock), unsigned, is
#    refused and sends nothing. Signed, it runs: its change names the burst, its outcome counts the five copies, and the
#    race judge (verify.web.judge_race, the race part of catalog/verification.yaml) reads its sealed replies as
#    `reproduced`: more than one copy took the code's one use.
# 8. The race on the guarded action (the gift card redeem, the same steps under one lock), signed, is judged
#    `not_reproduced`: exactly one copy took the use and every other was refused.
#
# As for the send above, each of these findings is hand built, as one of ZAP's active scan. Test 10 at the end of the file
# starts from a real API scan of apishop, whose findings the state profiles take.
# A finished race files a finding of its own, so 7 and 8 then run knight verify, which judges it on the
# replies the chain vouches for and sends nothing, and the finding the request came from stays the candidate it was.
#
# apishop is a service of the lab's `api` profile on the lanes daemon, which on the CI stand-in is knight-net's daemon
# too. On macOS knight-net is its own machine, where apishop is not started, so these three skip there. A code is good
# once for as long as its container lives, so the module starts a fresh apishop once and each test spends its own code.

API = yaml.safe_load((Path(__file__).resolve().parents[1] / "lab" / "answers" / "api.yaml").read_text(encoding="utf-8"))
API_HOST, API_PORT = API["host"], API["port"]
REDEEMS = {row["row"]: row for row in API["race"]}
COPIES = 5
RACE_NEEDS_OWN_SIGNATURE = NEEDS_OWN_SIGNATURE
ABOVE_THE_RATE = ("this race call sends 5 copies at once, more than the 4 requests a second the signed scope allows to one target "
                  "(limits.requests_per_second_per_target); ask for 4 copies or fewer")


def hand_built_redeem_report(path: str) -> dict[str, Any]:
    """A report in the shape ZAP 2.17 writes, built here by hand and never the output of a scan: one alert seen with POST
    at one of apishop's redeem actions."""
    return {"@programName": "ZAP", "@version": "2.17.0", "site": [{
        "@name": f"http://{API_HOST}:{API_PORT}", "@host": API_HOST, "@port": str(API_PORT), "@ssl": "false", "alerts": [{
            "pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
            "desc": "<p>hand built for the M3b part 15 live test</p>",
            "instances": [{"uri": f"http://{API_HOST}:{API_PORT}{path}", "method": "POST", "param": "code", "attack": "'",
                           "evidence": "HTTP/1.1 500 Internal Server Error", "otherinfo": ""}]}]}]}


def seed_redeem(eng: str, verified: dict[str, Any], row: dict[str, Any], code: str) -> tuple[dict[str, Any], str]:
    """The candidate a finished zap/active call on the hand built report leaves in the chain for one redeem action, its
    record written by the run loop's own writer, and the pin of the body member that names `code`."""
    sealed.key(eng, scope=verified)
    raw = json.dumps(hand_built_redeem_report(row["path"])).encode()
    alerts = [{"target": API_HOST, **a} for a in parse.zap_json_v1(raw)]
    scanned = {"engagement": eng, "run_id": "m3b15-seed", "lane": "web", "tool": "zap", "profile": "active", "target": API_HOST,
               "resolved_address": None, "inputs": {"scheme": "http", "port": API_PORT, "spider_minutes": 1, "max_depth": 3, "scan_minutes": 2, "policy": "lab-1"}}
    run.write_record(run.Result("done", scanned, evidence_sha256=run.store_evidence(eng, raw), alerts=alerts), {"origin": {"scheme": "http", "port": API_PORT}})
    (found,) = [f for f in findings.collect(eng) if f["found_by"]["profile"] == "active"]
    assert (found["location"]["method"], found["location"]["path"]) == (row["method"], row["path"]) and web.race_row(found) is not None
    body = json.dumps({row["input"]: code}).encode()
    pin = hashlib.sha256(body).hexdigest()
    members = run.paths.home() / "inputs"
    members.mkdir(parents=True, exist_ok=True)
    (members / pin).write_bytes(body)
    return found, pin


def race_call(tmp: Path, eng: str, run_id: str, finding: dict[str, Any], pin: str) -> Path:
    """One race call with the profile's defaults: five copies, one use allowed, a JSON body."""
    call = tmp / f"{run_id}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "web", "tool": "replay", "profile": "race", "target": API_HOST,
                                "inputs": {"finding": finding["id"], "scheme": "http", "port": API_PORT, "body": pin}}))
    return call


def race_scope(tmp: Path, eng: str, rate: int = LIMITS["requests_per_second_per_target"]) -> tuple[Path, Path, dict[str, Any]]:
    """The lab scope on knight-net with apishop beside Juice Shop as a target, at `rate` requests a second to one target."""
    return livelab.signed(tmp, eng, web_daemon="knight-net", limits={"requests_per_second_per_target": rate}, targets=[TARGET, API_HOST])


def replies_of(eng: str, run_id: str) -> list[dict[str, Any]]:
    """The copies' replies in the one finished record of `run_id` the chain vouches for, as the race parser read them."""
    _head, vouched = records.open(eng).vouched_records(statuses=("done",), run_id=run_id)
    (body,) = [body for _entry, data, body in vouched if data.get("tool") == "replay"]
    return body["responses"]


def judged_race(eng: str, keys: list[str], found: dict[str, Any], *, exits: int) -> dict[str, Any]:
    """The race's own finding once `knight verify` judged it, which made no call and left finding `found` as it was."""
    before = len([e for e in audit.entries(eng) if e["kind"] in ("call", "call_started")])
    (raced,) = [f for f in findings.collect(eng) if findings.judged_kind(f) is findings.RACE_KIND]
    assert raced["standards"]["scan_finding"] == found["id"]
    assert cli.main(["verify", eng, *keys, "--run-id", "m3b15-judge", "--finding", raced["id"]]) == exits
    assert len([e for e in audit.entries(eng) if e["kind"] in ("call", "call_started")]) == before
    now = {f["id"]: f for f in findings.collect(eng)}
    assert now[found["id"]] == found
    return now[raced["id"]]


@pytest.fixture(scope="module")
def fresh_apishop(tmp_path_factory: pytest.TempPathFactory) -> None:
    """apishop started anew, once for this module, so every code is unused: its container is removed first, since a
    code spent by an earlier session stays spent while the container lives. Under a home of its own
    (livelab.module_home), since pytest sets this fixture up before tests/conftest.py's private home."""
    with livelab.module_home(tmp_path_factory, "fresh-apishop"):
        livelab.remove_services(lab.API)
        lab.up(api=True)
        assert lab.status().get("apishop") == "healthy", lab.status()


@pytest.fixture
def race_net(request: pytest.FixtureRequest) -> tuple[daemons.Daemon, list[str], daemons.Daemon | None]:
    """knight_net with a fresh apishop up on its daemon, as tests/live/test_oast_live.py's oast_net puts the oast
    services there: apishop starts before knight_net links knight-net's socket to the lanes daemon's, since lab.up
    resolves the lanes daemon itself and is refused after the link."""
    if sys.platform == "darwin":
        pytest.skip("the lab's apishop is not started inside the knight-net machine; the CI stand-in runs this")
    request.getfixturevalue("fresh_apishop")
    return request.getfixturevalue("knight_net")


def test_a_race_above_the_scopes_rate_is_refused_before_the_gate_and_logs_no_change(race_net, tmp_path):
    _net, flags, _lanes = race_net
    eng = livelab.engagement("m3b15-rate")
    row = REDEEMS["coupon_redeem"]
    path, public, verified = race_scope(tmp_path, eng, rate=COPIES - 1)
    found, pin = seed_redeem(eng, verified, row, row["codes"][3])
    call = race_call(tmp_path, eng, "m3b15-rate", found, pin)
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), *flags]) == 2
    (entry,) = call_entries(eng, "m3b15-rate")
    assert entry["data"]["status"] == "refused" and entry["data"]["reasons"] == [ABOVE_THE_RATE], entry["data"]["reasons"]
    assert changes(eng) == [] and "change_outcome" not in entry["data"]


def test_the_race_on_the_weak_redeem_is_refused_unsigned_and_signed_is_judged_a_race(race_net, tmp_path):
    net, flags, lanes = race_net
    eng = livelab.engagement("m3b15-weak")
    row = REDEEMS["coupon_redeem"]
    assert row["guarded"] is False
    path, public, verified = race_scope(tmp_path, eng)
    keys = ["--scope", str(path), "--pub", str(public)]
    found, pin = seed_redeem(eng, verified, row, row["codes"][0])
    # Unsigned: refused by the rule for a replay of exploit work, with no change logged.
    unsigned = race_call(tmp_path, eng, "m3b15-unsigned", found, pin)
    assert cli.main(["run", *keys, "--call", str(unsigned), *flags]) == 2
    (refused,) = call_entries(eng, "m3b15-unsigned")
    assert refused["data"]["status"] == "refused" and RACE_NEEDS_OWN_SIGNATURE in refused["data"]["reasons"], refused["data"]["reasons"]
    assert changes(eng) == []
    # Signed: the burst runs once on knight-net.
    call = race_call(tmp_path, eng, "m3b15-weak", found, pin)
    signed = approve(path, public, call, tmp_path / "m3b15-weak-approval.json")
    start_ns = time.time_ns()
    assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 0
    witnessed(eng, "m3b15-weak", start_ns, API_PORT, lanes)
    (entry,) = call_entries(eng, "m3b15-weak")
    data = entry["data"]
    assert data["status"] == "done" and data["profile"] == "race" and data["approval_basis"] == "signed", data
    assert data["isolation_basis"] == "ci_stand_in" and data["daemon"]["host"] == net.host
    (logged,) = changes(eng)
    change = logged["change"]
    assert (change["kind"], change["tool"], change["profile"], change["method"], change["path"]) == ("replay", "replay", "race", "POST", row["path"])
    assert (change["finding"], change["burst"], change["body_sha256"], change["content_type"]) == (found["id"], COPIES, pin, "application/json")
    assert change["request_sha256"] == data["replay_of"]["request_sha256"]
    replies = replies_of(eng, "m3b15-weak")
    statuses = [r["status"] for r in replies]
    assert logged["call_entry"] == entry["seq"] and logged["outcome"] == {
        "sent": True, "status": statuses[0], "replied": True, "copies_sent": COPIES, "statuses": statuses}, logged["outcome"]
    # The judge reads a race: every copy arrived and more than one took the code's one use. Had the unsigned call sent
    # anything, the code would have been spent and no copy here could have taken it.
    verdict = web.judge_race(found, replies, copies=COPIES, limit=1, request_sha256=change["request_sha256"])
    assert verdict.result == "reproduced" and verdict.successes >= 2, (verdict.reason, statuses)
    # It rests on the shop's own count too, which the row names and the harness passed.
    assert "and the action's uses went from" in verdict.reason, verdict.reason
    assert verdict.criteria_sha256 == web.race_table().sha256
    raced = judged_race(eng, keys, found, exits=0)
    assert raced["status"] == "verified" and verdict.reason in raced["verification"]["reason"], raced["verification"]


def test_the_race_on_the_guarded_redeem_takes_one_use_and_is_judged_not_a_race(race_net, tmp_path):
    _net, flags, _lanes = race_net
    eng = livelab.engagement("m3b15-guarded")
    row = REDEEMS["gift_card_redeem"]
    assert row["guarded"] is True
    path, public, verified = race_scope(tmp_path, eng)
    keys = ["--scope", str(path), "--pub", str(public)]
    found, pin = seed_redeem(eng, verified, row, row["codes"][0])
    call = race_call(tmp_path, eng, "m3b15-guarded", found, pin)
    signed = approve(path, public, call, tmp_path / "m3b15-guarded-approval.json")
    assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 0
    (entry,) = call_entries(eng, "m3b15-guarded")
    assert entry["data"]["status"] == "done" and entry["data"]["profile"] == "race", entry["data"]
    (logged,) = changes(eng)
    replies = replies_of(eng, "m3b15-guarded")
    statuses = [r["status"] for r in replies]
    assert logged["change"]["burst"] == COPIES and logged["outcome"]["copies_sent"] == COPIES and logged["outcome"]["statuses"] == statuses
    # One copy took the use and the other four got the refusal the row names.
    assert sorted(statuses) == [200] + [409] * (COPIES - 1), statuses
    verdict = web.judge_race(found, replies, copies=COPIES, limit=1, request_sha256=logged["change"]["request_sha256"])
    assert (verdict.result, verdict.successes) == ("not_reproduced", 1), verdict.reason
    assert "and the action's uses went from" in verdict.reason, verdict.reason
    # One clean burst drops nothing: the race was not shown, and its finding stays a candidate.
    assert judged_race(eng, keys, found, exits=1)["status"] == "candidate"
    (written,) = [e for e in audit.entries(eng) if e["kind"] in findings.VERDICTS]
    assert written["kind"] == "finding_replay_inconclusive" and written["data"]["reason"].startswith("not shown in 1 burst; ")


# 9. The same two bursts with each real piece joined by the test, wherever Docker and the lab run, as
#    tests/live/test_zap_api_live.py runs its scans: the built replay image, started by hand in the network namespace of
#    the guard Knight starts for a call, open to apishop's address on its one port; the real apishop; Knight's race
#    parser and the race judge. A workstation has no CI runner marker, so tests 6 to 8 skip there and this one is the
#    live proof of the burst itself: five copies from one container to another, released by their last bytes, take more
#    than one use of a code on the weak action and exactly one on the guarded one. It makes no call through the gate,
#    so it proves nothing about the approval, the change log or the rate; tests 6 to 8 and tests/test_replay.py hold
#    those.

REPLAY_SECCOMP = Path(__file__).resolve().parents[1] / "sandbox/seccomp" / "replay.json"


def burst_by_hand(row: dict[str, Any], code: str) -> tuple[list[dict[str, Any]], str]:
    """One burst of COPIES copies of the redeem request for `code`, from the replay image behind a guard: the replies
    as the race parser reads the tool's lines, and the hash of the request the copies must carry."""
    lanes = daemons.lanes()
    eng = livelab.engagement("m3b15-hand")
    address = address_of(f"{lab.PROJECT}-apishop-1", lanes)
    tag = images.ensure("replay", daemon=lanes)
    body = json.dumps({row["input"]: code}).encode()
    host = f"{API_HOST}:{API_PORT}"
    _sent, sha256 = findings.request_bytes(row["method"], row["path"], host, "application/json", body)
    name = guard.start(address, lab.NETWORK, f"knight-test-race-guard-{eng}", "race", eng, "web", port=API_PORT, daemon=lanes)
    tool = f"knight-test-race-{eng}"
    try:
        out = livelab.docker(
            "run", "--rm", "--name", tool, "--network", f"container:{name}", "--read-only", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--security-opt", f"seccomp={REPLAY_SECCOMP}", "--memory", "128m", "--pids-limit", "16", tag,
            "--address", address, "--host-header", host, "--target", API_HOST, "--scheme", "http", "--port", str(API_PORT),
            "--method", row["method"], "--path", row["path"], "--sends", str(COPIES), "--ordinal", "1", "--gap", "0", "--state", "--burst",
            "--limit", "1", "--uses", web.race_uses({"location": {"method": row["method"], "path": row["path"]}}),
            "--body-b64", findings.REPLAY_BODY_PREFIX + base64.b64encode(body).decode("ascii"),
            "--body-sha256", hashlib.sha256(body).hexdigest(), "--content-type", "application/json",
            daemon=lanes, text=False, timeout=120,
        )
    finally:
        livelab.docker("rm", "-f", tool, daemon=lanes)
        guard.stop(name, daemon=lanes)
    assert out.returncode == 0, out.stderr[-2000:]
    return parse.parse("replay_burst_v1", out.stdout), sha256


@pytest.mark.parametrize(("name", "result"), [("coupon_redeem", "reproduced"), ("gift_card_redeem", "not_reproduced")])
def test_the_replay_images_burst_behind_the_guard_races_the_weak_redeem_and_not_the_guarded_one(name, result, fresh_apishop):
    row = REDEEMS[name]
    finding = {"location": {"scheme": "http", "method": row["method"], "path": row["path"]}}
    replies, sha256 = burst_by_hand(row, row["codes"][1])
    statuses = [r["status"] for r in replies]
    verdict = web.judge_race(finding, replies, copies=COPIES, limit=1, request_sha256=sha256)
    assert verdict.result == result, (verdict.reason, statuses)
    if row["guarded"]:
        assert verdict.successes == 1 and sorted(statuses) == [200] + [409] * (COPIES - 1), statuses
    else:
        assert verdict.successes >= 2 and set(statuses) <= {200, 409}, statuses
    # The shop's own count grew by exactly the copies that took the use, read once for the whole burst.
    # The module's other tests share this shop, so the growth is read, not the count.
    ((before, after),) = {(r["uses_before"], r["uses_after"]) for r in replies}
    assert type(before) is int and after - before == verdict.successes, (before, after, verdict.reason)
    # The code is spent: the same burst again finds no use to take and the count stays, which the judge leaves a
    # candidate.
    again, _ = burst_by_hand(row, row["codes"][1])
    spent = web.judge_race(finding, again, copies=COPIES, limit=1, request_sha256=sha256)
    assert (spent.result, spent.successes, [r["status"] for r in again]) == ("inconclusive", 0, [409] * COPIES), spent.reason
    assert {(r["uses_before"], r["uses_after"]) for r in again} == {(after, after)}


# 10. The road whole, from a real scan (owed): ZAP's API scan of apishop's own definition, signed,
#     on knight-net, reports the coupon redeem, whose lookup joins the code into its SQL. That finding, no hand built one,
#     is raced on a signature of its own, and knight verify gives the race its verdict. The definition names no code, so
#     the scan spends none, and the injection the scan saw stays the candidate it was.

DEFINITION = next(d for d in API["definitions"] if d["kind"] == "openapi" and d["format"] == "json")
DEFINITION_FILE = Path(__file__).resolve().parents[1] / DEFINITION["file"]


def api_entry() -> dict[str, Any]:
    """The scope's entry for apishop's OpenAPI file, pinned by the file's own hash and length."""
    held = DEFINITION_FILE.read_bytes()
    return {"id": "apishop", "target": API_HOST, "scheme": "http", "port": API_PORT, "base_path": DEFINITION["base_path"], "kind": DEFINITION["kind"],
            "format": DEFINITION["format"], "sha256": hashlib.sha256(held).hexdigest(), "bytes": len(held), "methods": ["read", "write"], "values": ["fixed"]}


def scan_call(tmp: Path, eng: str, run_id: str) -> Path:
    """One API scan of that definition with the word `write`, which sends the redeem actions' POST and no DELETE."""
    call = tmp / f"{run_id}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "web", "tool": "zap", "profile": "api", "target": API_HOST,
                                "inputs": {"scheme": "http", "port": API_PORT, "definition": api_entry()["sha256"], "methods": "write", "scan_minutes": 3}}))
    return call


def test_the_race_that_starts_from_a_real_api_scan_gets_its_verdict_from_knight_verify(race_net, tmp_path):
    _net, flags, _lanes = race_net
    eng = livelab.engagement("m3b15-scan")
    row = REDEEMS["coupon_redeem"]
    path, public, _verified = livelab.signed(tmp_path, eng, web_daemon="knight-net", limits={"requests_per_second_per_target": 10}, targets=[TARGET, API_HOST],
                                             api_definitions=[api_entry()])
    keys = ["--scope", str(path), "--pub", str(public)]
    body = tmp_path / "body.json"
    body.write_text(json.dumps({row["input"]: row["codes"][2]}))
    for held in (DEFINITION_FILE, body):
        assert cli.main(["input", "add", str(held)]) == 0
    scan = scan_call(tmp_path, eng, "m3b15-scan")
    signed = approve(path, public, scan, tmp_path / "scan-approval.json")
    assert cli.main(["run", *keys, "--call", str(scan), "--approval", str(signed), *flags]) == 0
    seen = [f for f in findings.collect(eng) if (f["location"]["method"], f["location"]["path"]) == (row["method"], row["path"])]
    found = next(f for f in seen if f["standards"]["zap_plugin_id"] == 40018)
    assert found["found_by"]["profile"] == "api" and found["status"] == "candidate"
    call = race_call(tmp_path, eng, "m3b15-raced", found, hashlib.sha256(body.read_bytes()).hexdigest())
    signed = approve(path, public, call, tmp_path / "race-approval.json")
    assert cli.main(["run", *keys, "--call", str(call), "--approval", str(signed), *flags]) == 0
    raced = judged_race(eng, keys, found, exits=0)
    assert raced["status"] == "verified" and raced["verification"]["reason"].startswith("1 of 1 burst won the race; "), raced["verification"]
