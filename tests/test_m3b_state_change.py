"""The live test: a replay that changes data runs only with its own signature and leaves one change log entry per send.

The finding it resends is hand built, not found by a scan. ZAP's active scan under the lab-1 policy sends only GET requests (docs/SAFETY.md),
so no real scan of the lab leaves a finding the send profile takes. `seed_finding` writes a finished zap/active call into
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

knight-net is the CI stand-in on Linux or the real VM on macOS, through tests/test_m3b_exit.py's `knight_net` fixture.
Runs with KNIGHT_LAB_TESTS=1 and Docker, in CI's `lab-3` job. Each test signs the lab scope under an engagement id of
its own (livelab.engagement).
"""

from __future__ import annotations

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

import livelab
import sealed
from knight import audit, changelog, cli, commit, findings, parse, run
from test_m3b_exit import LIMITS, PORT, TARGET, approve, call_entries, knight_net, mac_tools, witnessed  # noqa: F401 - a fixture and helpers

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
